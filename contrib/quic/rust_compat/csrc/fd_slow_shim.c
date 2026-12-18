/* Minimal loopback UDP shim over the composable fd_slow API for live
   quinn <-> fd_slow wire interoperability testing. */

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "util/fd_util.h"
#include "ballet/ed25519/fd_ed25519.h"
#include "ballet/sha512/fd_sha512.h"
#include "waltz/slow/fd_slow_conn.h"
#include "waltz/slow/fd_slow_ip_guard.h"
#include "waltz/slow/fd_slow_qos.h"
#include "waltz/slow/fd_slow_retry.h"
#include "waltz/slow/fd_slow_tx.h"
#include "waltz/slow/fd_wheel.h"

#define SHIM_CONN_CNT        (8U)
#define SHIM_HS_CNT          (4U)
#define SHIM_INFLIGHT_PAGES  (64U)
#define SHIM_MAX_INFLIGHT_PC (32U)
#define SHIM_RX_RING_CNT     (64UL)
#define SHIM_ACK_DELAY_NS    (25000000L)
#define SHIM_RETRY_TTL_NS    (30000000000L)
#define SHIM_HS_TTL_NS       (5000000000L)
#define SHIM_MAX_STREAMS     (16U)
#define SHIM_STREAM_BUF_CAP  (16384UL)
#define SHIM_MAX_DGRAMS      (32U)
#define SHIM_DGRAM_BUF_CAP   (1500UL)
#define SHIM_STREAM_CHUNK_SZ (1000UL)

typedef struct fd_slow_shim_stats {
  uint64_t conn_created_cnt;
  uint64_t hs_complete_cnt;
  uint64_t conn_closed_cnt;
  uint64_t conn_retry_cnt;
  uint64_t conn_err_retry_fail_cnt;
  uint64_t pkt_rx_cnt;
  uint64_t pkt_tx_cnt;
  uint64_t key_update_tx_cnt;
  uint64_t key_update_rx_cnt;
  uint64_t key_update_err_cnt;
  uint64_t aead_limit_err_cnt;
  uint64_t stream_rx_frames;
  uint64_t stream_rx_bytes;
  uint64_t dgram_rx_cnt;
  uint64_t dgram_rx_bytes;
  uint64_t last_conn_our_cid;
  uint64_t last_retry_rscid;
  uint64_t close_err_code;
  uint32_t conn_state;
  uint32_t hs_confirmed;
  uint32_t has_peer_pubkey;
  uint32_t inflight_cnt;
  uint8_t  peer_pubkey[ 32 ];
  uint8_t  self_pubkey[ 32 ];
} fd_slow_shim_stats_t;

struct shim_rx_stream {
  int      used;
  uint64_t stream_id;
  uint64_t max_end;
  uint64_t bytes_rcvd;
  int      fin_rcvd;
  uint64_t fin_off;
  uint8_t  buf[ SHIM_STREAM_BUF_CAP ];
};

struct shim_rx_dgram {
  uint64_t sz;
  uint8_t  buf[ SHIM_DGRAM_BUF_CAP ];
};

struct shim_signer {
  fd_sha512_t sha512[ 1 ];
  uchar       public_key[ 32 ];
  uchar       private_key[ 32 ];
};

typedef struct fd_slow_shim_ep {
  int                       is_server;
  int                       retry_enabled;
  uint64_t                  max_dgram_sz;
  long                      idle_timeout_ns;

  int                       sock_fd;
  uint32_t                  self_ip4;  /* network byte order (127.0.0.1) */
  uint16_t                  self_port; /* host byte order */

  pthread_mutex_t           mu;
  pthread_t                 thread;
  int                       stop;

  void *                    arena;
  struct shim_signer        signer;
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
  uint                      hs_free_head;
  uint                      cid_tbl_cnt;
  ulong                     odcid_ele_max;

  fd_slow_conn_t *          active_conn;
  fd_slow_shim_stats_t      stats;

  struct shim_rx_stream     streams[ SHIM_MAX_STREAMS ];
  uint32_t                  stream_cnt;
  struct shim_rx_dgram      dgrams[ SHIM_MAX_DGRAMS ];
  uint32_t                  dgram_cnt;
} fd_slow_shim_ep_t;

static pthread_once_t g_boot_once = PTHREAD_ONCE_INIT;

static void
shim_do_boot( void ) {
  setenv( "FD_LOG_PATH", "", 0 );
  setenv( "FD_LOG_LEVEL_LOGFILE", "0", 0 );
  setenv( "FD_LOG_LEVEL_STDERR", "4", 0 );
  int    argc   = 1;
  char   arg0[] = "fd_slow_shim";
  char * argv_a[ 2 ] = { arg0, NULL };
  char ** argv = argv_a;
  fd_boot( &argc, &argv );
}

void
fd_slow_shim_boot( void ) {
  pthread_once( &g_boot_once, shim_do_boot );
}

static void
shim_sign_fn( void *        _ctx,
              uchar *       signature,
              uchar const * payload ) {
  struct shim_signer * ctx = (struct shim_signer *)_ctx;
  fd_ed25519_sign( signature, payload, FD_TLS_CV_SIGN_SZ,
                   ctx->public_key, ctx->private_key, ctx->sha512 );
}

static void
shim_sleep_ms( long ms ) {
  struct timespec ts = { .tv_sec = ms / 1000L, .tv_nsec = (ms % 1000L) * 1000000L };
  (void)nanosleep( &ts, NULL );
}

static void
shim_sendto( fd_slow_shim_ep_t * ep,
             uint                peer_ip4,
             ushort              peer_port,
             uchar const *       buf,
             ulong               sz ) {
  if( !sz ) return;
  struct sockaddr_in dst;
  fd_memset( &dst, 0, sizeof(dst) );
  dst.sin_family      = AF_INET;
  dst.sin_port        = fd_ushort_bswap( peer_port );
  dst.sin_addr.s_addr = peer_ip4;
  ssize_t rc = sendto( ep->sock_fd, buf, sz, 0, (struct sockaddr const *)&dst, sizeof(dst) );
  if( rc > 0 ) ep->stats.pkt_tx_cnt++;
}

static fd_wheel_timer_t *
shim_timer_slot( fd_slow_shim_ep_t * ep,
                 uint                conn_idx,
                 uint                kind ) {
  return &ep->timer_pool[ (ulong)conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
}

static void
shim_arm_timer( fd_slow_shim_ep_t * ep,
                fd_slow_conn_t *    conn,
                uint                kind,
                long                deadline ) {
  fd_wheel_timer_t * t = shim_timer_slot( ep, conn->conn_idx, kind );
  uint armed = (kind == FD_SLOW_TIMER_PTO_LOSS) ? conn->timer_pto_armed :
               (kind == FD_SLOW_TIMER_ACK)      ? conn->timer_ack_armed :
                                                  conn->timer_idle_armed;
  if( armed && deadline != LONG_MAX &&
      (t->deadline == deadline || (kind == FD_SLOW_TIMER_IDLE && t->deadline <= deadline)) ) {
    return;
  }
  if( armed ) fd_wheel_remove( &ep->wheel, t );
  if( deadline == LONG_MAX ) {
    if( kind == FD_SLOW_TIMER_PTO_LOSS ) conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK ) conn->timer_ack_armed  = 0U;
    else                                 conn->timer_idle_armed = 0U;
    return;
  }
  t->deadline = deadline;
  fd_wheel_insert( &ep->wheel, t );
  if( kind == FD_SLOW_TIMER_PTO_LOSS ) conn->timer_pto_armed  = 1U;
  else if( kind == FD_SLOW_TIMER_ACK ) conn->timer_ack_armed  = 1U;
  else                                 conn->timer_idle_armed = 1U;
}

static void
shim_disarm_all_timers( fd_slow_shim_ep_t * ep,
                        fd_slow_conn_t *    conn ) {
  shim_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
  shim_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
  shim_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     LONG_MAX );
}

static void
shim_sync_timers( fd_slow_shim_ep_t * ep,
                  fd_slow_conn_t *    conn,
                  long                now ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID || conn->state == FD_SLOW_CONN_STATE_DEAD ) {
    shim_disarm_all_timers( ep, conn );
    return;
  }
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    shim_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
    shim_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
    shim_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     conn->drain_deadline );
    return;
  }

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;

  long idl = fd_slow_conn_next_idle_deadline( conn, hs, SHIM_HS_TTL_NS );
  shim_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE, idl );

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
    long adl = (conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE) ? now : conn->ack_rx.ack_deadline;
    shim_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, adl );
  } else {
    shim_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, LONG_MAX );
  }

  long pdl = fd_slow_conn_next_pto_deadline( conn, hs, ep->inflight_pool, now );
  shim_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, pdl );
}

static void
shim_release_hs( fd_slow_shim_ep_t * ep,
                 fd_slow_conn_t *    conn,
                 int                 skip_ip_guard_release ) {
  if( conn->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint           hs_idx = conn->hs_idx;
  fd_slow_hs_t * hs     = &ep->hs_pool[ hs_idx ];

  if( ep->is_server ) {
    fd_slow_odcid_map_remove_hs( &ep->odcid_map, conn, hs );
  }
  fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
  conn->hs_idx = FD_SLOW_IDX_NULL;

  if( ep->is_server ) {
    if( !skip_ip_guard_release ) fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
  } else {
    hs->free_next    = ep->hs_free_head;
    ep->hs_free_head = hs_idx;
  }
}

static void
shim_finalize_conn( fd_slow_shim_ep_t * ep,
                    fd_slow_conn_t *    conn,
                    int                 skip_ip_guard_release ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID ) return;
  uint idx = conn->conn_idx;

  shim_disarm_all_timers( ep, conn );
  shim_release_hs( ep, conn, skip_ip_guard_release );
  if( conn->in_cid_map ) {
    fd_slow_cid_map_remove( &ep->cid_map, conn->conn_idx, conn->our_cid );
    conn->in_cid_map = 0U;
  }

  ep->stats.conn_closed_cnt++;
  if( ep->active_conn == conn ) {
    ep->stats.conn_state = FD_SLOW_CONN_STATE_DEAD;
    ep->active_conn      = NULL;
  }

  fd_slow_conn_fini( conn, ep->inflight_pool );
  conn->free_next    = ep->conn_free_head;
  ep->conn_free_head = idx;
}

static void
shim_close_conn( fd_slow_shim_ep_t * ep,
                 fd_slow_conn_t *    conn,
                 ulong               err_code,
                 int                 is_app,
                 long                now ) {
  if( !conn || conn->state == FD_SLOW_CONN_STATE_INVALID ||
      conn->state == FD_SLOW_CONN_STATE_CLOSING ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD ) return;

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong sz = fd_slow_tx_conn_close( conn, hs, buf, sizeof(buf), err_code, 0UL, is_app, NULL );
  if( sz ) shim_sendto( ep, conn->peer_ip4, conn->peer_port, buf, sz );
  fd_slow_conn_enter_closing( conn, err_code, 0UL, is_app, now );
  ep->stats.close_err_code = err_code;
  shim_sync_timers( ep, conn, now );
}

static void
shim_tx_1rtt_ctrl( fd_slow_shim_ep_t * ep,
                   fd_slow_conn_t *    conn,
                   long                now ) {
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  uint  prev_kp = conn->key_phase;
  ulong sz      = fd_slow_tx_1rtt_ctrl( conn, buf, sizeof(buf), ep->inflight_pool,
                                        SHIM_MAX_INFLIGHT_PC, now );
  if( conn->key_phase != prev_kp ) ep->stats.key_update_tx_cnt++;
  if( sz ) shim_sendto( ep, conn->peer_ip4, conn->peer_port, buf, sz );
}

static void
shim_flush_hs_tx( fd_slow_shim_ep_t * ep,
                  fd_slow_conn_t *    conn,
                  long                now ) {
  if( conn->hs_idx != FD_SLOW_IDX_NULL &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    for( uint iter=0U; iter<16U; iter++ ) {
      ulong sz = fd_slow_hs_tx_pkt( conn, hs, buf, sizeof(buf),
                                    ep->inflight_pool, SHIM_MAX_INFLIGHT_PC,
                                    now, NULL );
      if( !sz ) break;
      shim_sendto( ep, conn->peer_ip4, conn->peer_port, buf, sz );
    }
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !conn->established_notified ) {
    conn->established_notified = 1U;
    ep->stats.hs_complete_cnt++;
    ep->stats.has_peer_pubkey = conn->has_peer_pubkey;
    if( conn->has_peer_pubkey ) fd_memcpy( ep->stats.peer_pubkey, conn->peer_pubkey, 32UL );
    ep->active_conn = conn;
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    if( !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      shim_release_hs( ep, conn, 0 );
    }
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE &&
      (conn->hs_done_queued || conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE ||
       conn->send_max_data || conn->send_max_streams_uni ||
       conn->send_path_response || conn->send_ping) ) {
    shim_tx_1rtt_ctrl( ep, conn, now );
  }

  shim_sync_timers( ep, conn, now );
}

static void
shim_record_stream( fd_slow_shim_ep_t * ep,
                    uint64_t            stream_id,
                    uint64_t            off,
                    uint8_t const *     data,
                    uint64_t            sz,
                    int                 fin ) {
  ep->stats.stream_rx_frames++;
  ep->stats.stream_rx_bytes += sz;

  struct shim_rx_stream * st = NULL;
  for( uint32_t i=0U; i<ep->stream_cnt; i++ ) {
    if( ep->streams[ i ].stream_id == stream_id ) {
      st = &ep->streams[ i ];
      break;
    }
  }
  if( !st && ep->stream_cnt < SHIM_MAX_STREAMS ) {
    st = &ep->streams[ ep->stream_cnt++ ];
    fd_memset( st, 0, sizeof(*st) );
    st->used      = 1;
    st->stream_id = stream_id;
  }
  if( !st ) return;

  if( sz && off <= SHIM_STREAM_BUF_CAP && sz <= SHIM_STREAM_BUF_CAP - off ) {
    fd_memcpy( st->buf + off, data, sz );
    if( off + sz > st->max_end ) st->max_end = off + sz;
  }
  st->bytes_rcvd += sz;
  if( fin ) {
    st->fin_rcvd = 1;
    st->fin_off  = off + sz;
  }
}

static void
shim_rx_1rtt( fd_slow_shim_ep_t * ep,
              uint                src_ip4,
              ushort              src_port,
              uchar const *       buf,
              ulong               sz,
              long                now ) {
  if( sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) return;
  ulong dcid = FD_LOAD( ulong, buf + 1UL );
  fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
  if( !conn ) return;
  if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) return;

  uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
  if( sz > sizeof(work) ) return;
  fd_memcpy( work, buf, sz );

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, work, sz, now, &pn, &payload, &payload_sz );
  if( rc == FD_SLOW_RX_OK_KEY_UPDATE ) {
    ep->stats.key_update_rx_cnt++;
  } else if( rc != FD_SLOW_RX_OK ) {
    if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      ep->stats.key_update_err_cnt++;
      shim_close_conn( ep, conn, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      ep->stats.aead_limit_err_cnt++;
      shim_close_conn( ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      shim_close_conn( ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    }
    return;
  }

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int fr            = 0;
  int ack_eliciting = 0;
  int skip_ack      = 0;

  while( (fr = fd_slow_frame_iter_next( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;

    switch( f.type ) {
    case FD_SLOW_FRAME_STREAM: {
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off,
                                               f.stream.sz, f.stream.fin );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        shim_close_conn( ep, conn, err, 0, now );
        return;
      }
      shim_record_stream( ep, f.stream.stream_id, f.stream.off,
                          f.stream.data, f.stream.sz, (int)f.stream.fin );
      break;
    }

    case FD_SLOW_FRAME_DATAGRAM: {
      if( FD_UNLIKELY( conn->rx_max_dgram_sz == 0UL || f.dgram.sz > conn->rx_max_dgram_sz ) ) {
        shim_close_conn( ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      ep->stats.dgram_rx_cnt++;
      ep->stats.dgram_rx_bytes += f.dgram.sz;
      if( ep->dgram_cnt < SHIM_MAX_DGRAMS && f.dgram.sz <= SHIM_DGRAM_BUF_CAP ) {
        struct shim_rx_dgram * dg = &ep->dgrams[ ep->dgram_cnt++ ];
        dg->sz = f.dgram.sz;
        if( f.dgram.sz ) fd_memcpy( dg->buf, f.dgram.data, f.dgram.sz );
      }
      break;
    }

    case FD_SLOW_FRAME_ACK: {
      if( FD_UNLIKELY( fd_slow_conn_on_ack( conn, &f.ack, ep->inflight_pool, now, NULL ) < 0 ) ) {
        shim_close_conn( ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      (void)fd_slow_conn_detect_loss( conn, ep->inflight_pool, now, NULL );
      break;
    }

    default: {
      int  frame_skip = 0;
      uint err        = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        shim_close_conn( ep, conn, err, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    shim_close_conn( ep, conn, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    return;
  }

  if( conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    ep->stats.close_err_code = conn->close_err_code;
    shim_sync_timers( ep, conn, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, SHIM_ACK_DELAY_NS );
  }

  if( !conn->is_server && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    shim_release_hs( ep, conn, 0 );
  }

  if( conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE || conn->hs_done_queued ||
      conn->send_max_data || conn->send_max_streams_uni ||
      conn->send_path_response || conn->send_ping ) {
    shim_tx_1rtt_ctrl( ep, conn, now );
  }

  shim_sync_timers( ep, conn, now );
}

static void
shim_process_lh_dgram( fd_slow_shim_ep_t * ep,
                       uint                src_ip4,
                       ushort              src_port,
                       uchar const *       dgram,
                       ulong               dgram_sz,
                       long                now ) {
  int retry_sent_this_dgram = 0;
  int counted_dgram_rx      = 0;

  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dgram, dgram_sz, FD_SLOW_CID_SZ );
  uchar const * pkt    = NULL;
  ulong         pkt_sz = 0UL;
  uint          ptype  = 0U;

  while( fd_slow_coalesce_next( &cit, &pkt, &pkt_sz, &ptype ) > 0 ) {
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      shim_rx_1rtt( ep, src_ip4, src_port, pkt, pkt_sz, now );
      break;
    }

    if( ptype == FD_SLOW_PKT_RETRY ) {
      if( ep->is_server ) continue;
      fd_slow_retry_pkt_t rp;
      if( !fd_slow_parse_retry( &rp, pkt, pkt_sz ) ) continue;
      if( rp.dcid_len != FD_SLOW_CID_SZ ) continue;
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool,
                                                     FD_LOAD( ulong, rp.dcid ) );
      if( !conn || conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) continue;
      fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
      if( fd_slow_hs_rx_client_retry( conn, hs, pkt, pkt_sz, ep->inflight_pool ) == 0 ) {
        ep->stats.conn_retry_cnt++;
        shim_flush_hs_tx( ep, conn, now );
      }
      continue;
    }

    if( ptype == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ipkt;
      if( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) continue;

      fd_slow_conn_t * conn = NULL;
      if( ipkt.dcid_len == FD_SLOW_CID_SZ ) {
        conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, ipkt.dcid ) );
      }
      if( !conn && ep->is_server ) {
        uint cidx = fd_slow_odcid_map_query_idx( &ep->odcid_map, src_ip4, src_port,
                                                 ipkt.dcid, ipkt.dcid_len );
        if( cidx != FD_SLOW_IDX_NULL ) conn = &ep->conn_pool[ cidx ];
      }

      if( conn ) {
        if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) continue;
        if( conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
        fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        if( pkt_sz > sizeof(work) ) continue;
        fd_memcpy( work, pkt, pkt_sz );
        ulong err_code = 0UL, err_ftype = 0UL;
        int rc = fd_slow_hs_rx_initial( conn, hs, &ipkt, work, pkt_sz, dgram_sz,
                                        &counted_dgram_rx, ep->inflight_pool, now,
                                        &err_code, &err_ftype );
        if( rc == FD_SLOW_RX_OK ) {
          shim_flush_hs_tx( ep, conn, now );
        } else if( rc == FD_SLOW_RX_CLOSED ) {
          ep->stats.close_err_code = conn->close_err_code;
          shim_sync_timers( ep, conn, now );
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          ep->stats.aead_limit_err_cnt++;
          shim_close_conn( ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          shim_close_conn( ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        }
        continue;
      }

      if( !ep->is_server ) continue;
      if( dgram_sz < FD_SLOW_MTU_MIN ) continue;

      int   addr_validated = 0;
      uchar tok_odcid[ FD_SLOW_CID_SZ_MAX ];
      ulong tok_odcid_len = 0UL;
      ulong opt_rscid     = 0UL;

      if( ipkt.token_len > 0UL ) {
        if( ipkt.dcid_len != FD_SLOW_CID_SZ ) {
          ep->stats.conn_err_retry_fail_cnt++;
          return;
        }
        ulong pkt_dcid = FD_LOAD( ulong, ipkt.dcid );
        int trc = fd_slow_retry_token_verify(
            ep->retry, pkt + ipkt.token_off, ipkt.token_len,
            src_ip4, src_port, pkt_dcid, now, SHIM_RETRY_TTL_NS,
            tok_odcid, &tok_odcid_len, &opt_rscid );
        if( trc == FD_SLOW_RETRY_OK ) {
          addr_validated             = 1;
          ep->stats.last_retry_rscid = opt_rscid;
        } else if( trc == FD_SLOW_RETRY_ERR_EXPIRED ) {
          ep->stats.conn_err_retry_fail_cnt++;
          uchar cbuf[ FD_SLOW_UDP_PAYLOAD_MAX ];
          ulong scid = fd_chacha_rng_ulong( ep->rng );
          ulong csz  = fd_slow_tx_invalid_token( cbuf, sizeof(cbuf), &ipkt, scid );
          if( csz ) shim_sendto( ep, src_ip4, src_port, cbuf, csz );
          return;
        } else {
          ep->stats.conn_err_retry_fail_cnt++;
          return;
        }
      } else if( ep->retry_enabled ) {
        if( !retry_sent_this_dgram ) {
          ulong rscid = fd_chacha_rng_ulong( ep->rng );
          if( !rscid ) rscid = 1UL;
          uchar rscid_b[ FD_SLOW_CID_SZ ];
          FD_STORE( ulong, rscid_b, rscid );
          uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
          ulong tsz = fd_slow_retry_token_mint(
              ep->retry, tok, src_ip4, src_port, rscid, ipkt.dcid, ipkt.dcid_len,
              now, SHIM_RETRY_TTL_NS );
          if( tsz ) {
            uchar rbuf[ 512 ];
            ulong rsz = fd_slow_enc_retry_pkt(
                rbuf, sizeof(rbuf), ipkt.dcid, ipkt.dcid_len,
                ipkt.scid, ipkt.scid_len, rscid_b, FD_SLOW_CID_SZ, tok, tsz );
            if( rsz ) {
              shim_sendto( ep, src_ip4, src_port, rbuf, rsz );
              ep->stats.conn_retry_cnt++;
              retry_sent_this_dgram = 1;
            }
          }
        }
        return;
      }

      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) continue;
      fd_memcpy( work, pkt, pkt_sz );
      ulong         pn         = 0UL;
      uchar const * payload    = NULL;
      ulong         payload_sz = 0UL;
      if( !fd_slow_hs_server_trial_initial( &ipkt, work, pkt_sz, &pn, &payload, &payload_sz ) ) {
        continue;
      }

      uint hs_idx      = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evicted_idx = FD_SLOW_IP_GUARD_IDX_NULL;
      int  admit       = fd_slow_ip_guard_admit( ep->ip_guard, src_ip4, addr_validated,
                                                 now, &hs_idx, &evicted_idx );
      if( admit != FD_SLOW_IP_GUARD_OK ) continue;

      if( evicted_idx != FD_SLOW_IP_GUARD_IDX_NULL ) {
        fd_slow_hs_t * vhs = &ep->hs_pool[ evicted_idx ];
        if( vhs->active && vhs->conn_idx < SHIM_CONN_CNT ) {
          shim_finalize_conn( ep, &ep->conn_pool[ vhs->conn_idx ], 1 );
        }
      }
      if( ep->conn_free_head == FD_SLOW_IDX_NULL ) {
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        continue;
      }

      uint cidx          = ep->conn_free_head;
      conn               = &ep->conn_pool[ cidx ];
      ep->conn_free_head = conn->free_next;
      conn->free_next    = FD_SLOW_IDX_NULL;

      ulong our_cid = 0UL;
      if( FD_UNLIKELY( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) < 0 ) ) {
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        continue;
      }

      fd_slow_conn_init( conn, cidx, our_cid, src_ip4, src_port, ep->self_ip4, ep->self_port,
                         1 /* is_server */,
                         262144UL, 65536UL, 32UL, ep->max_dgram_sz,
                         ep->idle_timeout_ns, now );
      conn->in_cid_map            = 1U;
      ep->stats.conn_created_cnt++;
      ep->stats.last_conn_our_cid = our_cid;
      ep->active_conn             = conn;

      fd_slow_hs_t * hs        = &ep->hs_pool[ hs_idx ];
      uchar const *  odcid_p   = addr_validated ? tok_odcid     : ipkt.dcid;
      ulong          odcid_len = addr_validated ? tok_odcid_len : ipkt.dcid_len;
      if( fd_slow_hs_server_init( conn, hs, ep->tls, hs_idx, &ipkt, odcid_p, odcid_len,
                                  opt_rscid, addr_validated, dgram_sz,
                                  SHIM_ACK_DELAY_NS, now ) < 0 ||
          fd_slow_odcid_map_insert_hs( &ep->odcid_map, conn, hs ) < 0 ) {
        fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
        conn->hs_idx = FD_SLOW_IDX_NULL;
        fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        fd_slow_conn_fini( conn, ep->inflight_pool );
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        continue;
      }
      counted_dgram_rx = 1;

      ulong err_code = 0UL, err_ftype = 0UL;
      int rc = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, pn, payload, payload_sz,
                                     ep->inflight_pool, now, &err_code, &err_ftype );
      if( rc == FD_SLOW_RX_OK ) {
        shim_flush_hs_tx( ep, conn, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        ep->stats.close_err_code = conn->close_err_code;
        shim_sync_timers( ep, conn, now );
      } else {
        shim_close_conn( ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }

    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hpkt;
      if( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) continue;
      if( hpkt.dcid_len != FD_SLOW_CID_SZ ) continue;
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool,
                                                     FD_LOAD( ulong, hpkt.dcid ) );
      if( !conn || conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) continue;

      fd_slow_hs_t * hs      = &ep->hs_pool[ conn->hs_idx ];
      int            was_val = (int)hs->addr_validated;
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) continue;
      fd_memcpy( work, pkt, pkt_sz );
      ulong err_code = 0UL, err_ftype = 0UL;
      int rc = fd_slow_hs_rx_handshake( conn, hs, &hpkt, work, pkt_sz,
                                        ep->inflight_pool, now, &err_code, &err_ftype );
      if( ep->is_server && !was_val && hs->addr_validated ) {
        fd_slow_ip_guard_mark_verified( ep->ip_guard, conn->hs_idx, now );
      }
      if( rc == FD_SLOW_RX_OK ) {
        shim_flush_hs_tx( ep, conn, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        ep->stats.close_err_code = conn->close_err_code;
        shim_sync_timers( ep, conn, now );
      } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
        ep->stats.aead_limit_err_cnt++;
        shim_close_conn( ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
      } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
        shim_close_conn( ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }
  }
}

static void
shim_service_lh_and_timers( fd_slow_shim_ep_t * ep,
                            long                now ) {
  for( ulong done=0UL; done<64UL; done++ ) {
    fd_slow_qos_slot_t const * sl   = NULL;
    uint                       tier = FD_SLOW_QOS_TIER_DROP;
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
    ulong  sz  = (ulong)sl->sz;
    uchar  tmp[ FD_SLOW_UDP_PAYLOAD_MAX ];
    if( sz > sizeof(tmp) ) sz = sizeof(tmp);
    fd_memcpy( tmp, sl->buf, sz );
    fd_slow_qos_consume_lh( ep->qos, tier );
    shim_process_lh_dgram( ep, sip, sp, tmp, sz, now );
  }

  fd_wheel_timer_t * t;
  for( uint fired=0U; fired<64U && (t = fd_wheel_pop_expired( &ep->wheel, now )) != NULL; fired++ ) {
    uint slot_idx = (uint)( t - ep->timer_pool );
    uint cidx     = slot_idx / FD_SLOW_TIMER_PER_CONN;
    uint kind     = slot_idx % FD_SLOW_TIMER_PER_CONN;
    if( cidx >= SHIM_CONN_CNT ) continue;
    fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
    if( kind == FD_SLOW_TIMER_PTO_LOSS ) conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK ) conn->timer_ack_armed  = 0U;
    else                                 conn->timer_idle_armed = 0U;
    if( conn->state == FD_SLOW_CONN_STATE_INVALID ) continue;

    if( kind == FD_SLOW_TIMER_IDLE ) {
      if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
        if( now >= conn->drain_deadline ) shim_finalize_conn( ep, conn, 0 );
        else                              shim_sync_timers( ep, conn, now );
      } else {
        int expired = (now >= conn->idle_deadline);
        if( !expired && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING && conn->hs_idx != FD_SLOW_IDX_NULL ) {
          fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
          if( hs->birthtime <= LONG_MAX - SHIM_HS_TTL_NS && now >= hs->birthtime + SHIM_HS_TTL_NS ) {
            expired = 1;
          }
        }
        if( expired ) {
          shim_finalize_conn( ep, conn, 0 );
        } else {
          if( fd_slow_conn_on_keepalive( conn, now ) ) {
            shim_tx_1rtt_ctrl( ep, conn, now );
          }
          shim_sync_timers( ep, conn, now );
        }
      }
    } else if( kind == FD_SLOW_TIMER_ACK ) {
      if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        shim_tx_1rtt_ctrl( ep, conn, now );
      }
      shim_sync_timers( ep, conn, now );
    } else if( kind == FD_SLOW_TIMER_PTO_LOSS ) {
      fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
      (void)fd_slow_conn_on_pto( conn, hs, ep->inflight_pool, now );
      shim_flush_hs_tx( ep, conn, now );
    }
  }
}

static void *
shim_service_thread( void * arg ) {
  fd_slow_shim_ep_t * ep = (fd_slow_shim_ep_t *)arg;
  struct pollfd pfd = { .fd = ep->sock_fd, .events = POLLIN };
  uchar rx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];

  for(;;) {
    (void)poll( &pfd, 1, 1 );

    pthread_mutex_lock( &ep->mu );
    if( ep->stop ) {
      pthread_mutex_unlock( &ep->mu );
      break;
    }

    for(;;) {
      struct sockaddr_in from;
      socklen_t from_len = sizeof(from);
      ssize_t n = recvfrom( ep->sock_fd, rx_buf, sizeof(rx_buf), MSG_DONTWAIT,
                            (struct sockaddr *)&from, &from_len );
      if( n <= 0 ) break;
      long   now      = fd_log_wallclock();
      uint   src_ip4  = from.sin_addr.s_addr;
      ushort src_port = fd_ushort_bswap( from.sin_port );
      ep->stats.pkt_rx_cnt++;
      uint tier = fd_slow_qos_ingest( ep->qos, src_ip4, src_port, ep->self_ip4, ep->self_port,
                                      rx_buf, (ulong)n, now );
      if( tier == FD_SLOW_QOS_TIER_1RTT ) {
        shim_rx_1rtt( ep, src_ip4, src_port, rx_buf, (ulong)n, now );
      }
    }

    shim_service_lh_and_timers( ep, fd_log_wallclock() );
    pthread_mutex_unlock( &ep->mu );
  }
  return NULL;
}

static ulong
shim_ep_align( void ) {
  ulong a = 64UL;
  if( alignof(fd_slow_conn_t)       > a ) a = alignof(fd_slow_conn_t);
  if( alignof(fd_slow_hs_t)         > a ) a = alignof(fd_slow_hs_t);
  if( fd_slow_inflight_pool_align() > a ) a = fd_slow_inflight_pool_align();
  if( fd_slow_odcid_map_align()     > a ) a = fd_slow_odcid_map_align();
  if( fd_slow_ip_guard_align()      > a ) a = fd_slow_ip_guard_align();
  if( fd_slow_qos_align()           > a ) a = fd_slow_qos_align();
  return a;
}

fd_slow_shim_ep_t *
fd_slow_shim_ep_new( int      is_server,
                     int      retry_enabled,
                     uint64_t max_dgram_sz,
                     uint64_t idle_timeout_ms ) {
  fd_slow_shim_boot();

  ulong ep_align = alignof(fd_slow_shim_ep_t);
  if( ep_align < 128UL ) ep_align = 128UL;
  fd_slow_shim_ep_t * ep = NULL;
  if( posix_memalign( (void **)&ep, ep_align, sizeof(fd_slow_shim_ep_t) ) != 0 || !ep ) return NULL;
  fd_memset( ep, 0, sizeof(fd_slow_shim_ep_t) );

  ep->is_server       = is_server ? 1 : 0;
  ep->retry_enabled   = retry_enabled ? 1 : 0;
  ep->max_dgram_sz    = max_dgram_sz;
  ep->idle_timeout_ns = (long)idle_timeout_ms * 1000000L;

  int fd = socket( AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0 );
  if( fd < 0 ) { free( ep ); return NULL; }

  struct sockaddr_in bind_addr;
  fd_memset( &bind_addr, 0, sizeof(bind_addr) );
  bind_addr.sin_family      = AF_INET;
  bind_addr.sin_port        = 0;
  bind_addr.sin_addr.s_addr = htonl( INADDR_LOOPBACK );
  if( bind( fd, (struct sockaddr const *)&bind_addr, sizeof(bind_addr) ) < 0 ) {
    close( fd );
    free( ep );
    return NULL;
  }

  struct sockaddr_in local_addr;
  socklen_t local_len = sizeof(local_addr);
  if( getsockname( fd, (struct sockaddr *)&local_addr, &local_len ) < 0 ) {
    close( fd );
    free( ep );
    return NULL;
  }
  ep->sock_fd   = fd;
  ep->self_ip4  = local_addr.sin_addr.s_addr;
  ep->self_port = fd_ushort_bswap( local_addr.sin_port );

  ep->cid_tbl_cnt   = 16U;
  ep->odcid_ele_max = fd_slow_odcid_map_ele_max_est( SHIM_HS_CNT );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_conn_t),     (ulong)SHIM_CONN_CNT * sizeof(fd_slow_conn_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),       (ulong)SHIM_HS_CNT * sizeof(fd_slow_hs_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( SHIM_INFLIGHT_PAGES ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t),   (ulong)SHIM_CONN_CNT * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t), (ulong)ep->cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(),   fd_slow_odcid_map_footprint( ep->odcid_ele_max ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(),    fd_slow_ip_guard_footprint( SHIM_HS_CNT ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(),         fd_slow_qos_footprint( SHIM_RX_RING_CNT, SHIM_RX_RING_CNT ) );
  ulong arena_sz = FD_LAYOUT_FINI( l, shim_ep_align() );

  if( posix_memalign( &ep->arena, shim_ep_align(), arena_sz ) != 0 ) {
    close( fd );
    free( ep );
    return NULL;
  }
  fd_memset( ep->arena, 0, arena_sz );

  FD_SCRATCH_ALLOC_INIT( al, ep->arena );
  ep->conn_pool = (fd_slow_conn_t *)FD_SCRATCH_ALLOC_APPEND( al, alignof(fd_slow_conn_t), (ulong)SHIM_CONN_CNT * sizeof(fd_slow_conn_t) );
  ep->hs_pool   = (fd_slow_hs_t *)FD_SCRATCH_ALLOC_APPEND( al, alignof(fd_slow_hs_t), (ulong)SHIM_HS_CNT * sizeof(fd_slow_hs_t) );
  void * inf_m  = FD_SCRATCH_ALLOC_APPEND( al, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( SHIM_INFLIGHT_PAGES ) );
  ep->timer_pool = (fd_wheel_timer_t *)FD_SCRATCH_ALLOC_APPEND( al, alignof(fd_wheel_timer_t), (ulong)SHIM_CONN_CNT * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  fd_slow_cid_entry_t * cid_tbl = (fd_slow_cid_entry_t *)FD_SCRATCH_ALLOC_APPEND( al, alignof(fd_slow_cid_entry_t), (ulong)ep->cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  void * odc_m  = FD_SCRATCH_ALLOC_APPEND( al, fd_slow_odcid_map_align(), fd_slow_odcid_map_footprint( ep->odcid_ele_max ) );
  void * ipg_m  = FD_SCRATCH_ALLOC_APPEND( al, fd_slow_ip_guard_align(), fd_slow_ip_guard_footprint( SHIM_HS_CNT ) );
  void * qos_m  = FD_SCRATCH_ALLOC_APPEND( al, fd_slow_qos_align(), fd_slow_qos_footprint( SHIM_RX_RING_CNT, SHIM_RX_RING_CNT ) );
  (void)FD_SCRATCH_ALLOC_FINI( al, shim_ep_align() );

  /* Seed ChaCha20 CSPRNG */
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ep->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == ep->rng );
  uchar seed[ 32 ];
  FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
  fd_chacha_rng_init( ep->rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( seed, sizeof(seed) );

  /* Generate Ed25519 identity keypair */
  FD_TEST( fd_sha512_join( fd_sha512_new( ep->signer.sha512 ) ) == ep->signer.sha512 );
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_STORE( ulong, ep->signer.private_key + i*8UL, fd_chacha_rng_ulong( ep->rng ) );
  }
  fd_ed25519_public_from_private( ep->signer.public_key, ep->signer.private_key, ep->signer.sha512 );
  fd_memcpy( ep->stats.self_pubkey, ep->signer.public_key, 32UL );

  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "solana-tpu" );
  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng            = ep->rng;
  tcfg.signer.ctx     = &ep->signer;
  tcfg.signer.sign_fn = shim_sign_fn;
  fd_memcpy( tcfg.cert_public_key, ep->signer.public_key, 32UL );
  tcfg.alpn           = alpn;
  tcfg.alpn_sz        = alpn_sz;
  tcfg.has_cert       = 1U;
  FD_TEST( fd_slow_tls_init( ep->tls, &tcfg ) == ep->tls );

  /* Retry engine */
  uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ], riv[ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  FD_TEST( fd_slow_retry_init( ep->retry, rsec, riv,
                               (uint)fd_chacha_rng_ulong( ep->rng ),
                               fd_chacha_rng_ulong( ep->rng ),
                               fd_chacha_rng_ulong( ep->rng ) ) == ep->retry );
  fd_memzero_explicit( rsec, sizeof(rsec) );
  fd_memzero_explicit( riv,  sizeof(riv)  );

  long now = fd_log_wallclock();
  FD_TEST( fd_wheel_new( &ep->wheel, ep->timer_pool, now ) == &ep->wheel );
  ep->inflight_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_m, SHIM_INFLIGHT_PAGES ) );
  FD_TEST( ep->inflight_pool != NULL );

  fd_slow_cid_map_init( &ep->cid_map, cid_tbl, ep->cid_tbl_cnt, ep->rng );
  FD_TEST( fd_slow_odcid_map_init( &ep->odcid_map, odc_m, ep->odcid_ele_max,
                                   fd_slow_odcid_map_probe_max_default( ep->odcid_ele_max ),
                                   fd_chacha_rng_ulong( ep->rng ) ) == &ep->odcid_map );

  fd_slow_ip_guard_cfg_t ipg_cfg = {
    .max_hs                  = SHIM_HS_CNT,
    .max_hs_per_ip           = SHIM_HS_CNT,
    .max_hs_per_slash24      = SHIM_HS_CNT,
    .per_ip_evict_min_age_ns = 200000000L,
    .unverified_ttl_ns       = 2000000000L,
    .hs_ttl_ns               = SHIM_HS_TTL_NS,
  };
  ep->ip_guard = fd_slow_ip_guard_new( ipg_m, &ipg_cfg,
                                       fd_chacha_rng_ulong( ep->rng ),
                                       fd_chacha_rng_ulong( ep->rng ) );
  FD_TEST( ep->ip_guard != NULL );

  ep->qos = fd_slow_qos_new( qos_m, SHIM_RX_RING_CNT, SHIM_RX_RING_CNT, 64UL, ep->is_server );
  FD_TEST( ep->qos != NULL );

  ep->conn_free_head = 0U;
  for( uint i=0U; i<SHIM_CONN_CNT; i++ ) {
    ep->conn_pool[ i ].conn_idx  = i;
    ep->conn_pool[ i ].hs_idx    = FD_SLOW_IDX_NULL;
    ep->conn_pool[ i ].state     = FD_SLOW_CONN_STATE_INVALID;
    ep->conn_pool[ i ].free_next = (i + 1U < SHIM_CONN_CNT) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }
  ep->hs_free_head = 0U;
  for( uint i=0U; i<SHIM_HS_CNT; i++ ) {
    ep->hs_pool[ i ].hs_idx    = i;
    ep->hs_pool[ i ].conn_idx  = FD_SLOW_IDX_NULL;
    ep->hs_pool[ i ].active    = 0U;
    ep->hs_pool[ i ].free_next = (i + 1U < SHIM_HS_CNT) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }

  pthread_mutex_init( &ep->mu, NULL );
  FD_TEST( pthread_create( &ep->thread, NULL, shim_service_thread, ep ) == 0 );
  return ep;
}

uint16_t
fd_slow_shim_ep_port( fd_slow_shim_ep_t const * ep ) {
  return ep ? ep->self_port : 0;
}

int
fd_slow_shim_ep_connect( fd_slow_shim_ep_t * ep,
                         uint16_t            peer_port,
                         uint8_t const *     opt_pin_pubkey ) {
  if( !ep || ep->is_server ) return -1;
  pthread_mutex_lock( &ep->mu );

  if( ep->conn_free_head == FD_SLOW_IDX_NULL || ep->hs_free_head == FD_SLOW_IDX_NULL ) {
    pthread_mutex_unlock( &ep->mu );
    return -1;
  }

  uint cidx             = ep->conn_free_head;
  fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
  ep->conn_free_head    = conn->free_next;
  conn->free_next       = FD_SLOW_IDX_NULL;

  uint hidx         = ep->hs_free_head;
  fd_slow_hs_t * hs = &ep->hs_pool[ hidx ];
  ep->hs_free_head  = hs->free_next;
  hs->free_next     = FD_SLOW_IDX_NULL;

  ulong our_cid = 0UL;
  if( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) < 0 ) {
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    pthread_mutex_unlock( &ep->mu );
    return -1;
  }

  uchar odcid[ FD_SLOW_CID_SZ ];
  FD_STORE( ulong, odcid, fd_chacha_rng_ulong( ep->rng ) );

  long now = fd_log_wallclock();
  fd_slow_conn_init( conn, cidx, our_cid, ep->self_ip4, peer_port, ep->self_ip4, ep->self_port,
                     0 /* is_server */,
                     262144UL, 65536UL, 32UL, ep->max_dgram_sz,
                     ep->idle_timeout_ns, now );
  conn->in_cid_map            = 1U;
  ep->stats.conn_created_cnt++;
  ep->stats.last_conn_our_cid = our_cid;
  ep->active_conn             = conn;

  if( fd_slow_hs_client_init( conn, hs, ep->tls, hidx, odcid, opt_pin_pubkey,
                              SHIM_ACK_DELAY_NS, now ) < 0 ) {
    fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
    conn->in_cid_map = 0U;
    fd_slow_conn_fini( conn, ep->inflight_pool );
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    ep->active_conn    = NULL;
    pthread_mutex_unlock( &ep->mu );
    return -1;
  }

  shim_flush_hs_tx( ep, conn, now );
  pthread_mutex_unlock( &ep->mu );
  return 0;
}

static int
shim_send_stream_frame_locked( fd_slow_shim_ep_t * ep,
                               fd_slow_conn_t *    conn,
                               ulong               stream_id,
                               ulong               off,
                               uchar const *       data,
                               ulong               sz,
                               int                 fin,
                               long                now ) {
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE || !conn->has_app_keys ) return -2;
  if( (stream_id >> 2) >= conn->tx_max_streams_uni ||
      off + sz > conn->tx_init_max_stream_data_uni ||
      conn->tx_data_sent > conn->tx_max_data ||
      sz > conn->tx_max_data - conn->tx_data_sent ) {
    return 1; /* backpressure */
  }
  if( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) return 1;

  ulong pn_save = conn->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, ep->inflight_pool,
      &conn->inflight_page_cnt, SHIM_MAX_INFLIGHT_PC,
      pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_STREAM,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
  if( !ele ) return 1;

  ulong max_pkt = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
  if( max_pkt > FD_SLOW_UDP_PAYLOAD_MAX ) max_pkt = FD_SLOW_UDP_PAYLOAD_MAX;

  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  uint prev_kp = conn->key_phase;
  if( !fd_slow_tx_1rtt_begin( &pkt, buf, max_pkt, conn, now ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool,
                             &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -3;
  }
  if( conn->key_phase != prev_kp ) ep->stats.key_update_tx_cnt++;

  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL ) {
    if( fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now,
                            (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                            FD_SLOW_ACK_RANGE_DEF ) > 0UL ) {
      fd_slow_ack_on_ack_sent( &conn->ack_rx );
      if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
    }
  }

  ulong fsz = fd_slow_tx_pkt_stream( &pkt, stream_id, off, data, sz, fin, 0 );
  if( !fsz ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool,
                             &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -4;
  }
  ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( !enc_sz ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool,
                             &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -5;
  }

  ele->pkt_bytes        = (ushort)enc_sz;
  ele->stream.stream_id = stream_id;
  ele->stream.off       = (uint)off;
  ele->stream.sz        = (uint)sz;
  ele->stream.fin       = fin ? 1U : 0U;
  conn->tx_data_sent   += sz;
  fd_slow_cc_on_sent( &conn->cc, enc_sz );
  fd_slow_conn_on_1rtt_tx( conn, now );

  shim_sendto( ep, conn->peer_ip4, conn->peer_port, buf, enc_sz );
  shim_sync_timers( ep, conn, now );
  return 0;
}

int
fd_slow_shim_ep_send_stream( fd_slow_shim_ep_t * ep,
                             uint8_t const *     data,
                             uint64_t            sz,
                             uint64_t *          out_stream_id ) {
  if( !ep || (sz && !data) ) return -1;

  pthread_mutex_lock( &ep->mu );
  fd_slow_conn_t * conn = ep->active_conn;
  if( !conn || conn->state != FD_SLOW_CONN_STATE_ACTIVE ) {
    pthread_mutex_unlock( &ep->mu );
    return -2;
  }
  ulong sid = conn->tx_next_uni_stream_id;
  conn->tx_next_uni_stream_id += 4UL;
  if( out_stream_id ) *out_stream_id = sid;
  pthread_mutex_unlock( &ep->mu );

  ulong off = 0UL;
  int   sent_any = 0;
  while( off < sz || !sent_any ) {
    ulong chunk = sz - off;
    if( chunk > SHIM_STREAM_CHUNK_SZ ) chunk = SHIM_STREAM_CHUNK_SZ;
    int fin = (off + chunk == sz) ? 1 : 0;

    int rc = 1;
    for( int tries=0; tries<2000; tries++ ) {
      pthread_mutex_lock( &ep->mu );
      conn = ep->active_conn;
      if( !conn || conn->state != FD_SLOW_CONN_STATE_ACTIVE ) {
        pthread_mutex_unlock( &ep->mu );
        return -2;
      }
      rc = shim_send_stream_frame_locked( ep, conn, sid, off, data + off, chunk, fin,
                                          fd_log_wallclock() );
      pthread_mutex_unlock( &ep->mu );
      if( rc <= 0 ) break;
      shim_sleep_ms( 1L );
    }
    if( rc != 0 ) return rc;
    off += chunk;
    sent_any = 1;
  }
  return 0;
}

int
fd_slow_shim_ep_send_dgram( fd_slow_shim_ep_t * ep,
                            uint8_t const *     data,
                            uint64_t            sz ) {
  if( !ep || (sz && !data) ) return -1;

  for( int tries=0; tries<2000; tries++ ) {
    pthread_mutex_lock( &ep->mu );
    fd_slow_conn_t * conn = ep->active_conn;
    if( !conn || conn->state != FD_SLOW_CONN_STATE_ACTIVE || !conn->has_app_keys ) {
      pthread_mutex_unlock( &ep->mu );
      return -2;
    }
    if( conn->tx_max_dgram_sz == 0UL || sz + 1UL > conn->tx_max_dgram_sz ) {
      pthread_mutex_unlock( &ep->mu );
      return -3;
    }
    if( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) {
      pthread_mutex_unlock( &ep->mu );
      shim_sleep_ms( 1L );
      continue;
    }

    long  now     = fd_log_wallclock();
    ulong pn_save = conn->tx_pktnum;
    fd_slow_inflight_t * ele = fd_slow_inflight_insert(
        &conn->inflight, ep->inflight_pool,
        &conn->inflight_page_cnt, SHIM_MAX_INFLIGHT_PC,
        pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_DGRAM,
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
    if( !ele ) {
      pthread_mutex_unlock( &ep->mu );
      shim_sleep_ms( 1L );
      continue;
    }

    ulong max_pkt = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
    if( max_pkt > FD_SLOW_UDP_PAYLOAD_MAX ) max_pkt = FD_SLOW_UDP_PAYLOAD_MAX;

    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t pkt;
    uint prev_kp = conn->key_phase;
    if( !fd_slow_tx_1rtt_begin( &pkt, buf, max_pkt, conn, now ) ) {
      fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool,
                               &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
      pthread_mutex_unlock( &ep->mu );
      return -4;
    }
    if( conn->key_phase != prev_kp ) ep->stats.key_update_tx_cnt++;

    if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL ) {
      if( fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now,
                              (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                              FD_SLOW_ACK_RANGE_DEF ) > 0UL ) {
        fd_slow_ack_on_ack_sent( &conn->ack_rx );
        if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
      }
    }

    ulong fsz = fd_slow_tx_pkt_dgram( &pkt, data, sz, 0 );
    if( !fsz ) {
      fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool,
                               &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
      pthread_mutex_unlock( &ep->mu );
      return -5;
    }
    ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
    if( !enc_sz ) {
      fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool,
                               &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
      pthread_mutex_unlock( &ep->mu );
      return -6;
    }

    ele->pkt_bytes = (ushort)enc_sz;
    fd_slow_cc_on_sent( &conn->cc, enc_sz );
    fd_slow_conn_on_1rtt_tx( conn, now );
    shim_sendto( ep, conn->peer_ip4, conn->peer_port, buf, enc_sz );
    shim_sync_timers( ep, conn, now );
    pthread_mutex_unlock( &ep->mu );
    return 0;
  }
  return -7;
}

int
fd_slow_shim_ep_key_update( fd_slow_shim_ep_t * ep ) {
  if( !ep ) return -1;
  pthread_mutex_lock( &ep->mu );
  fd_slow_conn_t * conn = ep->active_conn;
  if( !conn || conn->state != FD_SLOW_CONN_STATE_ACTIVE || !conn->hs_confirmed ) {
    pthread_mutex_unlock( &ep->mu );
    return -2;
  }
  int rc = fd_slow_conn_initiate_key_update( conn, fd_log_wallclock() );
  if( rc == 0 ) ep->stats.key_update_tx_cnt++;
  pthread_mutex_unlock( &ep->mu );
  return rc;
}

int
fd_slow_shim_ep_close( fd_slow_shim_ep_t * ep,
                       uint64_t            err_code,
                       int                 is_app ) {
  if( !ep ) return -1;
  pthread_mutex_lock( &ep->mu );
  fd_slow_conn_t * conn = ep->active_conn;
  if( conn ) shim_close_conn( ep, conn, err_code, is_app, fd_log_wallclock() );
  pthread_mutex_unlock( &ep->mu );
  return 0;
}

void
fd_slow_shim_ep_stats( fd_slow_shim_ep_t *    ep,
                       fd_slow_shim_stats_t * out ) {
  if( !ep || !out ) return;
  pthread_mutex_lock( &ep->mu );
  *out = ep->stats;
  if( ep->active_conn ) {
    out->conn_state   = ep->active_conn->state;
    out->hs_confirmed = ep->active_conn->hs_confirmed;
    out->inflight_cnt = ep->active_conn->inflight_page_cnt;
  }
  pthread_mutex_unlock( &ep->mu );
}

uint32_t
fd_slow_shim_ep_stream_cnt( fd_slow_shim_ep_t * ep ) {
  if( !ep ) return 0U;
  pthread_mutex_lock( &ep->mu );
  uint32_t n = ep->stream_cnt;
  pthread_mutex_unlock( &ep->mu );
  return n;
}

int
fd_slow_shim_ep_get_stream( fd_slow_shim_ep_t * ep,
                            uint32_t            idx,
                            uint64_t *          out_stream_id,
                            uint8_t *           out_buf,
                            uint64_t            out_cap,
                            uint64_t *          out_sz,
                            int *               out_fin ) {
  if( !ep ) return -1;
  pthread_mutex_lock( &ep->mu );
  if( idx >= ep->stream_cnt ) {
    pthread_mutex_unlock( &ep->mu );
    return -1;
  }
  struct shim_rx_stream const * st = &ep->streams[ idx ];
  if( out_stream_id ) *out_stream_id = st->stream_id;
  if( out_fin )       *out_fin       = st->fin_rcvd;
  uint64_t len = st->fin_rcvd ? st->fin_off : st->max_end;
  if( out_sz ) *out_sz = len;
  if( out_buf && len ) {
    uint64_t cpy = len < out_cap ? len : out_cap;
    fd_memcpy( out_buf, st->buf, cpy );
  }
  pthread_mutex_unlock( &ep->mu );
  return 0;
}

uint32_t
fd_slow_shim_ep_dgram_cnt( fd_slow_shim_ep_t * ep ) {
  if( !ep ) return 0U;
  pthread_mutex_lock( &ep->mu );
  uint32_t n = ep->dgram_cnt;
  pthread_mutex_unlock( &ep->mu );
  return n;
}

int
fd_slow_shim_ep_get_dgram( fd_slow_shim_ep_t * ep,
                           uint32_t            idx,
                           uint8_t *           out_buf,
                           uint64_t            out_cap,
                           uint64_t *          out_sz ) {
  if( !ep ) return -1;
  pthread_mutex_lock( &ep->mu );
  if( idx >= ep->dgram_cnt ) {
    pthread_mutex_unlock( &ep->mu );
    return -1;
  }
  struct shim_rx_dgram const * dg = &ep->dgrams[ idx ];
  if( out_sz ) *out_sz = dg->sz;
  if( out_buf && dg->sz ) {
    uint64_t cpy = dg->sz < out_cap ? dg->sz : out_cap;
    fd_memcpy( out_buf, dg->buf, cpy );
  }
  pthread_mutex_unlock( &ep->mu );
  return 0;
}

void
fd_slow_shim_ep_free( fd_slow_shim_ep_t * ep ) {
  if( !ep ) return;

  pthread_mutex_lock( &ep->mu );
  ep->stop = 1;
  pthread_mutex_unlock( &ep->mu );
  pthread_join( ep->thread, NULL );

  for( uint i=0U; i<SHIM_CONN_CNT; i++ ) {
    if( ep->conn_pool[ i ].state != FD_SLOW_CONN_STATE_INVALID ) {
      shim_finalize_conn( ep, &ep->conn_pool[ i ], 0 );
    }
  }

  fd_wheel_delete( &ep->wheel );
  fd_slow_cid_map_fini( &ep->cid_map );
  fd_slow_odcid_map_fini( &ep->odcid_map );
  fd_slow_retry_fini( ep->retry );
  fd_slow_tls_fini( ep->tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( ep->rng ) );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ep->inflight_pool ) );
  fd_slow_ip_guard_delete( ep->ip_guard );
  fd_slow_qos_delete( ep->qos );
  fd_sha512_delete( fd_sha512_leave( ep->signer.sha512 ) );
  fd_memzero_explicit( ep->signer.private_key, sizeof(ep->signer.private_key) );

  pthread_mutex_destroy( &ep->mu );
  close( ep->sock_fd );
  free( ep->arena );
  free( ep );
}
