/* _GNU_SOURCE for recvmmsg and sendmmsg */
#define _GNU_SOURCE

#include "../../../../disco/metrics/fd_metrics.h"
#include "../../../../disco/fd_clock_tile.h"
#include "../../../../disco/topo/fd_topo.h"
#include "../../../../ballet/txn/fd_txn.h"
#include "../../../../waltz/slow/fd_slow_conn.h"
#include "../../../../waltz/slow/fd_slow_tx.h"
#include "../../../../waltz/tls/test_tls_helper.h"

#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* max number of buffers batched for receive */
#define IO_VEC_CNT 128

/* longest time a transaction waits for its QUIC packet to fill */
#define QUIC_COALESCE_NS (100000L)

/* Client-initiated unidirectional stream type bits (RFC 9000 §2.1) */
#define BENCHS_STREAM_TYPE_UNI_CLIENT (2UL)

/* QUIC client sizing */
#define BENCHS_CONN_MAX        (1UL)
#define BENCHS_INFLIGHT_PAGES  (128U)
#define BENCHS_ACK_DELAY_NS    (25000000L)
#define BENCHS_IDLE_TIMEOUT_NS (0L)               /* disabled per RFC 9000 §10.1 */
#define BENCHS_HS_TTL_NS       (5000L * 1000000L) /* 5 s handshake timeout */

typedef struct {
  ulong round_robin_cnt;
  ulong round_robin_id;

  ulong packet_cnt;

  ulong         conn_cnt;
  int           conn_fd[ 128UL ];
  struct pollfd poll_fd[ 128UL ];

  fd_tls_test_sign_ctx_t    test_signer[1];
  int                       no_quic;
  uint                      quic_ip;     /* network byte order */
  ushort                    quic_port;   /* host byte order */
  ushort                    self_port;   /* host byte order */

  /* Packed boolean flags */
  uint                      conn_active : 1;
  uint                      hs_active   : 1;
  uint                      hs_logged   : 1;
  uint                      service_ratio_idx;

  /* QUIC client connection state */
  fd_chacha_rng_t           chacha_rng[1];
  fd_slow_tls_t             slow_tls[1];
  fd_slow_conn_t            slow_conns[ BENCHS_CONN_MAX ];
  fd_slow_hs_t              slow_hs[ BENCHS_CONN_MAX ];
  fd_slow_inflight_page_t * inflight_pool;

  ulong            stream_id;      /* stream of the next transaction */
  long             flush_ts;       /* seal the packet being filled at this time */
  uchar            stream_pkt[ FD_SLOW_UDP_PAYLOAD_MAX ]; /* coalesced STREAM frames */
  ulong            stream_used;    /* encoded frame bytes in stream_pkt */
  ulong            stream_data_sz; /* transaction payload bytes in stream_pkt */
  ulong            dropped_cnt;

  long            now;  /* current time in ns */
  fd_clock_tile_t clock[1];

  /* vector receive / transmit members (raw UDP payloads).
     rx_bufs include FD_SLOW_BUF_PAD tail slack for *_padded frame iteration. */
  struct mmsghdr rx_msgs[IO_VEC_CNT];
  struct mmsghdr tx_msgs[IO_VEC_CNT];
  struct iovec   rx_iovecs[IO_VEC_CNT];
  struct iovec   tx_iovecs[IO_VEC_CNT];
  uchar          rx_bufs[IO_VEC_CNT][ 2048UL + FD_SLOW_BUF_PAD ];
  uchar          tx_bufs[IO_VEC_CNT][ 2048UL ];

  ulong tx_idx;

  fd_wksp_t * mem;
} fd_benchs_ctx_t;

static void
quic_tx_send( fd_benchs_ctx_t * ctx ) {
  if( FD_LIKELY( ctx->tx_idx ) ) {
    int rtn = sendmmsg( ctx->conn_fd[0], ctx->tx_msgs, (uint)ctx->tx_idx, 0 );
    if( FD_UNLIKELY( rtn < 0 ) ) {
      FD_LOG_NOTICE(( "Error occurred in sendmmsg. Error: %d %s",
          errno, strerror( errno ) ));
    }
    ctx->tx_idx = 0UL;
  }
}

/* quic_tx_push queues the first sz bytes of tx_bufs[ tx_idx ] for
   sending. */

static void
quic_tx_push( fd_benchs_ctx_t * ctx,
              ulong             sz ) {
  ulong tx_idx = ctx->tx_idx;
  ctx->tx_iovecs[tx_idx] = (struct iovec) {
    .iov_base = ctx->tx_bufs[tx_idx],
    .iov_len  = sz
  };
  ctx->tx_msgs[tx_idx] = (struct mmsghdr) {
    .msg_hdr = {
      .msg_iov    = &ctx->tx_iovecs[tx_idx],
      .msg_iovlen = 1,
    }
  };
  ctx->tx_idx = tx_idx+1UL;
}

static inline uchar *
benchs_tx_buf( fd_benchs_ctx_t * ctx ) {
  if( FD_UNLIKELY( ctx->tx_idx == IO_VEC_CNT ) ) quic_tx_send( ctx );
  return ctx->tx_bufs[ ctx->tx_idx ];
}

static void
benchs_reset_conn( fd_benchs_ctx_t * ctx ) {
  fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];
  if( ctx->hs_active ) {
    fd_slow_hs_fini( &ctx->slow_hs[ 0 ], ctx->inflight_pool, &conn->cc );
    ctx->hs_active = 0U;
  }
  if( ctx->conn_active ) {
    fd_slow_conn_fini( conn, ctx->inflight_pool );
    ctx->conn_active = 0U;
  }
  ctx->hs_logged      = 0U;
  ctx->stream_used    = 0UL;
  ctx->stream_data_sz = 0UL;
  ctx->flush_ts       = LONG_MAX;
}

static void
benchs_close_conn( fd_benchs_ctx_t * ctx,
                   ulong             err_code,
                   ulong             frame_type,
                   int               is_app,
                   long              now ) {
  if( !ctx->conn_active ) return;
  fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING  ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD     ||
      conn->state == FD_SLOW_CONN_STATE_INVALID ) return;

  fd_slow_hs_t * hs  = ctx->hs_active ? &ctx->slow_hs[ 0 ] : NULL;
  uchar *        out = benchs_tx_buf( ctx );
  ulong          sz  = fd_slow_tx_conn_close( conn, hs, out, FD_SLOW_UDP_PAYLOAD_MAX,
                                              err_code, frame_type, is_app, NULL );
  if( sz ) quic_tx_push( ctx, sz );
  fd_slow_conn_enter_closing( conn, err_code, is_app, now );
}

static void
benchs_flush_ctrl_tx( fd_benchs_ctx_t * ctx,
                      long              now ) {
  if( !ctx->conn_active ) return;
  fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];

  if( ctx->hs_active &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ctx->slow_hs[ 0 ];
    for( uint iter=0U; iter<16U; iter++ ) {
      uchar * out = benchs_tx_buf( ctx );
      ulong   sz  = fd_slow_hs_tx_pkt( conn, hs, out, FD_SLOW_UDP_PAYLOAD_MAX,
                                       ctx->inflight_pool, BENCHS_INFLIGHT_PAGES, now, NULL );
      if( !sz ) break;
      quic_tx_push( ctx, sz );
    }
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !ctx->hs_logged ) {
    ctx->hs_logged = 1U;
    FD_LOG_NOTICE(( "client handshake complete" ));
  }

  if( ctx->hs_active && conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed ) {
    fd_slow_hs_t * hs = &ctx->slow_hs[ 0 ];
    if( !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      fd_slow_hs_fini( hs, ctx->inflight_pool, &conn->cc );
      conn->hs_idx   = FD_SLOW_IDX_NULL;
      ctx->hs_active = 0U;
    }
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    uchar * out = benchs_tx_buf( ctx );
    ulong   sz  = fd_slow_tx_1rtt_ctrl( conn, out, FD_SLOW_UDP_PAYLOAD_MAX,
                                        ctx->inflight_pool, BENCHS_INFLIGHT_PAGES, now );
    if( sz ) quic_tx_push( ctx, sz );
  }
}

/* benchs_rx_1rtt decrypts and processes a 1-RTT packet in-place.
   Caller MUST guarantee at least FD_SLOW_BUF_PAD readable tail bytes
   past pkt_buf + pkt_sz. */

static void
benchs_rx_1rtt( fd_benchs_ctx_t * ctx,
                uchar *           pkt_buf,
                ulong             pkt_sz,
                long              now ) {
  if( FD_UNLIKELY( !ctx->conn_active ) ) return;
  fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];
  if( FD_UNLIKELY( pkt_sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) ) return;
  if( FD_UNLIKELY( FD_LOAD( ulong, pkt_buf + 1UL ) != conn->our_cid ) )     return;

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, pkt_buf, pkt_sz, now, &pn, &payload, &payload_sz );
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK && rc != FD_SLOW_RX_OK_KEY_UPDATE ) ) {
    if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      benchs_close_conn( ctx, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0UL, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      benchs_close_conn( ctx, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      benchs_close_conn( ctx, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL, 0, now );
    }
    return;
  }

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int fr            = 0;
  int ack_eliciting = 0;
  int skip_ack      = 0;

  while( (fr = fd_slow_frame_iter_next_padded( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;

    switch( f.type ) {
    case FD_SLOW_FRAME_ACK: {
      if( FD_UNLIKELY( fd_slow_conn_on_ack( conn, &f.ack, ctx->inflight_pool, now, NULL ) < 0 ) ) {
        benchs_close_conn( ctx, FD_SLOW_ERR_PROTOCOL_VIOLATION, FD_SLOW_FRAME_ACK, 0, now );
        return;
      }
      (void)fd_slow_conn_detect_loss( conn, ctx->inflight_pool, now, NULL );
      break;
    }

    case FD_SLOW_FRAME_STREAM: {
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off, f.stream.sz );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        benchs_close_conn( ctx, err, FD_SLOW_FRAME_STREAM, 0, now );
        return;
      }
      break;
    }

    case FD_SLOW_FRAME_DATAGRAM: {
      if( FD_UNLIKELY( conn->rx_max_dgram_sz == 0UL || f.dgram.wire_sz > conn->rx_max_dgram_sz ) ) {
        benchs_close_conn( ctx, FD_SLOW_ERR_PROTOCOL_VIOLATION, FD_SLOW_FRAME_DATAGRAM, 0, now );
        return;
      }
      break;
    }

    default: {
      int frame_skip = 0;
      uint err = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        benchs_close_conn( ctx, err, (ulong)f.type, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_DRAINING ) ) return;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    benchs_close_conn( ctx, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL, 0, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, BENCHS_ACK_DELAY_NS );
  }
  benchs_flush_ctrl_tx( ctx, now );
}

static void
benchs_rx_dgram( fd_benchs_ctx_t * ctx,
                 uchar *           dgram,
                 ulong             dgram_sz,
                 long              now ) {
  if( FD_UNLIKELY( !ctx->conn_active || !dgram_sz || dgram_sz > FD_SLOW_UDP_PAYLOAD_MAX ) ) return;

  /* Single 1-RTT Short Header packet decrypted in-place */
  if( FD_LIKELY( !fd_slow_h0_hdr_form( dgram[ 0 ] ) ) ) {
    benchs_rx_1rtt( ctx, dgram, dgram_sz, now );
    return;
  }

  fd_slow_conn_t * conn             = &ctx->slow_conns[ 0 ];
  int              counted_dgram_rx = 0;

  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dgram, dgram_sz, FD_SLOW_CID_SZ );
  uchar const * cpkt = NULL;
  ulong         psz  = 0UL;
  uint          pt   = 0U;

  while( fd_slow_coalesce_next( &cit, &cpkt, &psz, &pt ) > 0 ) {
    if( FD_UNLIKELY( psz > FD_SLOW_UDP_PAYLOAD_MAX ) ) continue;
    uchar work[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ];
    fd_memcpy( work, cpkt, psz );
    fd_memset( work + psz, 0, FD_SLOW_BUF_PAD );

    if( pt == FD_SLOW_PKT_ONE_RTT ) {
      benchs_rx_1rtt( ctx, work, psz, now );
      break;
    }

    if( !ctx->hs_active ) continue;
    fd_slow_hs_t * hs = &ctx->slow_hs[ 0 ];
    ulong ec = 0UL, ft = 0UL;

    if( pt == FD_SLOW_PKT_RETRY ) {
      fd_slow_retry_pkt_t rp;
      if( fd_slow_parse_retry( &rp, work, psz ) &&
          rp.dcid_len == FD_SLOW_CID_SZ &&
          FD_LOAD( ulong, rp.dcid ) == conn->our_cid &&
          fd_slow_hs_rx_client_retry( conn, hs, work, psz, ctx->inflight_pool ) == 0 ) {
        benchs_flush_ctrl_tx( ctx, now );
      }
    } else if( pt == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ip;
      if( fd_slow_parse_initial( &ip, work, psz ) &&
          ip.dcid_len == FD_SLOW_CID_SZ &&
          FD_LOAD( ulong, ip.dcid ) == conn->our_cid ) {
        int rc = fd_slow_hs_rx_initial( conn, hs, &ip, work, psz, dgram_sz,
                                        &counted_dgram_rx, ctx->inflight_pool, now, &ec, &ft );
        if( rc == FD_SLOW_RX_OK ) {
          benchs_flush_ctrl_tx( ctx, now );
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          benchs_close_conn( ctx, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          benchs_close_conn( ctx, ec ? ec : FD_SLOW_ERR_PROTOCOL_VIOLATION, ft, 0, now );
        }
      }
    } else if( pt == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hp;
      if( fd_slow_parse_handshake( &hp, work, psz ) &&
          hp.dcid_len == FD_SLOW_CID_SZ &&
          FD_LOAD( ulong, hp.dcid ) == conn->our_cid ) {
        int rc = fd_slow_hs_rx_handshake( conn, hs, &hp, work, psz,
                                          ctx->inflight_pool, now, &ec, &ft );
        if( rc == FD_SLOW_RX_OK ) {
          benchs_flush_ctrl_tx( ctx, now );
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          benchs_close_conn( ctx, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          benchs_close_conn( ctx, ec ? ec : FD_SLOW_ERR_PROTOCOL_VIOLATION, ft, 0, now );
        }
      }
    }
  }
}

static void
benchs_service_timers( fd_benchs_ctx_t * ctx,
                       long              now ) {
  if( !ctx->conn_active ) return;
  fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];
  fd_slow_hs_t *   hs   = ctx->hs_active ? &ctx->slow_hs[ 0 ] : NULL;

  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    if( now >= conn->drain_deadline ) {
      benchs_reset_conn( ctx );
    }
  } else if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    if( now >= conn->idle_deadline ||
        (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING && hs &&
         hs->birthtime <= LONG_MAX - BENCHS_HS_TTL_NS && now >= hs->birthtime + BENCHS_HS_TTL_NS) ) {
      benchs_reset_conn( ctx );
      return;
    }
    if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_on_keepalive( conn, now ) ) {
      benchs_flush_ctrl_tx( ctx, now );
    }
    long pto_dl = fd_slow_conn_next_pto_deadline( conn, hs, ctx->inflight_pool, now );
    if( pto_dl != LONG_MAX && now >= pto_dl ) {
      (void)fd_slow_conn_on_pto( conn, hs, ctx->inflight_pool, now );
      if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
        benchs_reset_conn( ctx );
        return;
      }
      benchs_flush_ctrl_tx( ctx, now );
    } else if( conn->state == FD_SLOW_CONN_STATE_ACTIVE &&
               fd_slow_ack_should_send( &conn->ack_rx, now ) ) {
      benchs_flush_ctrl_tx( ctx, now );
    }
  }
}

static int
benchs_connect( fd_benchs_ctx_t * ctx,
                long              now ) {
  fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];
  fd_slow_hs_t *   hs   = &ctx->slow_hs[ 0 ];

  ulong our_cid = fd_chacha_rng_ulong( ctx->chacha_rng );
  if( !our_cid ) our_cid = 1UL;
  uchar odcid[ FD_SLOW_CID_SZ ];
  ulong odcid_u = fd_chacha_rng_ulong( ctx->chacha_rng );
  FD_STORE( ulong, odcid, odcid_u );

  fd_slow_conn_init( conn, 0U, our_cid,
                     ctx->quic_ip, ctx->quic_port,
                     0U, ctx->self_port,
                     0, /* is_server */
                     65536UL, 4096UL, 16UL, 0UL,
                     BENCHS_IDLE_TIMEOUT_NS, now );

  if( FD_UNLIKELY( fd_slow_hs_client_init( conn, hs, ctx->slow_tls,
                                           0U, odcid, NULL,
                                           BENCHS_ACK_DELAY_NS, now ) < 0 ) ) {
    fd_slow_conn_fini( conn, ctx->inflight_pool );
    return 0;
  }

  ctx->conn_active    = 1U;
  ctx->hs_active      = 1U;
  ctx->hs_logged      = 0U;
  ctx->stream_id      = BENCHS_STREAM_TYPE_UNI_CLIENT;
  ctx->stream_used    = 0UL;
  ctx->stream_data_sz = 0UL;
  ctx->flush_ts       = LONG_MAX;

  benchs_flush_ctrl_tx( ctx, now );
  return 1;
}

static void
service_quic( fd_benchs_ctx_t * ctx,
              long              now ) {
  if( !ctx->no_quic ) {
    /* Receive raw QUIC UDP payloads directly into rx_bufs */
    int poll_rc = poll( ctx->poll_fd, ctx->conn_cnt, 0 );
    if( FD_LIKELY( poll_rc == 0 ) ) {
      return;
    }
    if( FD_UNLIKELY( poll_rc == -1 ) ) {
      if( FD_UNLIKELY( errno == EINTR ) ) return;
      FD_LOG_ERR(( "Error occurred during poll: %d %s", errno,
            strerror( errno ) ));
    }

    for( ulong j = 0UL; j < ctx->conn_cnt; ++j ) {
      int revents = ctx->poll_fd[j].revents;
      if( FD_LIKELY( revents & POLLIN ) ) {
        struct timespec timeout = {0};
        int retval = recvmmsg( ctx->poll_fd[j].fd, ctx->rx_msgs, IO_VEC_CNT, 0, &timeout );
        if( FD_UNLIKELY( retval < 0 ) ) {
          FD_LOG_ERR(( "Error occurred on recvmmsg: %d %s", errno, strerror( errno ) ));
        }
        for( ulong k = 0UL; k < (ulong)retval; k++ ) {
          benchs_rx_dgram( ctx, ctx->rx_bufs[ k ], (ulong)ctx->rx_msgs[ k ].msg_len, now );
        }
      } else if( FD_UNLIKELY( revents & POLLERR ) ) {
        int error = 0;
        socklen_t errlen = sizeof(error);

        if( getsockopt( ctx->poll_fd[j].fd, SOL_SOCKET, SO_ERROR, (void *)&error, &errlen ) == -1 ) {
          FD_LOG_ERR(( "Unknown error on socket" ));
        } else {
          FD_LOG_ERR(( "Error on socket: %d %s", error, strerror( error ) ));
        }
      }
    }
  }
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return fd_ulong_max( fd_slow_inflight_pool_align(), alignof( fd_benchs_ctx_t ) );
}

static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_benchs_ctx_t ), sizeof( fd_benchs_ctx_t ) );
  if( !tile->benchs.no_quic ) {
    l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(),
                             fd_slow_inflight_pool_footprint( BENCHS_INFLIGHT_PAGES ) );
  }
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
metrics_write( fd_benchs_ctx_t * ctx ) {
  FD_MCNT_SET( BENCHS, TXN_TX,      ctx->packet_cnt );
  FD_MCNT_SET( BENCHS, TXN_DROPPED, ctx->dropped_cnt );
}

/* benchs_stream_frame_cap returns the max bytes of coalesced STREAM
   frames that safely fit in one 1-RTT packet on conn. */

static inline ulong
benchs_stream_frame_cap( fd_slow_conn_t const * conn ) {
  ulong max_sz = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
  if( max_sz > FD_SLOW_UDP_PAYLOAD_MAX ) max_sz = FD_SLOW_UDP_PAYLOAD_MAX;
  ulong hdr_max = 1UL + (ulong)conn->peer_cid.len + 4UL + FD_SLOW_TAG_SZ;
  return (max_sz > hdr_max) ? (max_sz - hdr_max) : 0UL;
}

/* benchs_tx_stream_seal encrypts the coalesced STREAM frames in
   ctx->stream_pkt directly into ctx->tx_bufs[ ctx->tx_idx ] as a
   single 1-RTT packet and queues it for sendmmsg. */

static void
benchs_tx_stream_seal( fd_benchs_ctx_t * ctx ) {
  if( FD_UNLIKELY( !ctx->conn_active || !ctx->stream_used ) ) return;

  fd_slow_conn_t * conn     = &ctx->slow_conns[ 0 ];
  ulong            frame_sz = ctx->stream_used;
  ulong            data_sz  = ctx->stream_data_sz;
  ctx->stream_used    = 0UL;
  ctx->stream_data_sz = 0UL;
  ctx->flush_ts       = LONG_MAX;

  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE || !conn->has_app_keys ) ) {
    return;
  }

  uchar * out_buf = benchs_tx_buf( ctx );
  ulong   max_sz  = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
  if( max_sz > FD_SLOW_UDP_PAYLOAD_MAX ) max_sz = FD_SLOW_UDP_PAYLOAD_MAX;

  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, out_buf, max_sz, conn, ctx->now ) ) ) {
    return;
  }

  /* Append coalesced STREAM frames FIRST (all encoded with with_len=1)
     so a multi-range ACK can never crowd out or drop the transaction batch. */
  if( FD_UNLIKELY( frame_sz > fd_slow_tx_pkt_rem( &pkt ) ) ) return;
  fd_memcpy( pkt.buf + pkt.payload_off, ctx->stream_pkt, frame_sz );
  pkt.payload_off  += frame_sz;
  pkt.ack_eliciting = 1U;

  /* Piggyback pending ACK in whatever space remains (writes 0B if full) */
  int sent_ack = 0;
  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > 0UL ) {
    sent_ack = fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, ctx->now,
                                   (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                                   FD_SLOW_ACK_RANGE_DEF ) > 0UL;
  }

  ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( FD_UNLIKELY( !enc_sz ) ) return;

  quic_tx_push( ctx, enc_sz );
  conn->tx_data_sent += data_sz;
  fd_slow_conn_on_1rtt_tx( conn, ctx->now );
  conn->last_ae_tx_ts = ctx->now;
  if( sent_ack ) {
    fd_slow_ack_on_ack_sent( &conn->ack_rx );
    conn->key_phase_ack_sent = 1U;
  }

  /* Track in inflight pool when space allows so ACKs refresh RTT and
     keep largest_acked_pn advancing. */
  uchar flags = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, ctx->inflight_pool,
      &conn->inflight_page_cnt, BENCHS_INFLIGHT_PAGES,
      pkt.pktnum, ctx->now, (ushort)enc_sz, FD_SLOW_INFLIGHT_TYPE_STREAM, flags );
  if( ele ) {
    ele->stream.stream_id = (ctx->stream_id >= 4UL) ? (ctx->stream_id - 4UL) : 0UL;
    ele->stream.off       = 0U;
    ele->stream.sz        = (uint)(data_sz & 0xffffU);
    ele->stream.fin       = 1U;
    fd_slow_cc_on_sent( &conn->cc, enc_sz );
  }
}

/* quic_tx_flush seals the packet of coalesced transactions and sends
   all queued packets. */

static void
quic_tx_flush( fd_benchs_ctx_t * ctx ) {
  benchs_tx_stream_seal( ctx );
  quic_tx_send( ctx );
}

static inline int
before_frag( fd_benchs_ctx_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig ) {
  (void)in_idx;
  (void)sig;

  ctx->now = fd_clock_tile_now( ctx->clock );

  return (int)( (seq%ctx->round_robin_cnt)!=ctx->round_robin_id );
}

static inline void
during_frag( fd_benchs_ctx_t * ctx,
             ulong             in_idx FD_PARAM_UNUSED,
             ulong             seq    FD_PARAM_UNUSED,
             ulong             sig    FD_PARAM_UNUSED,
             ulong             chunk,
             ulong             sz,
             ulong             ctl    FD_PARAM_UNUSED ) {
  if( ctx->no_quic ) {

    if( FD_UNLIKELY( -1==send( ctx->conn_fd[ ctx->packet_cnt % ctx->conn_cnt ], fd_chunk_to_laddr( ctx->mem, chunk ), sz, 0 ) ) )
      FD_LOG_ERR(( "send() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    ctx->packet_cnt++;
  } else {
    /* allows to accumulate multiple transactions before creating a UDP datagram */
    if( FD_UNLIKELY( ctx->service_ratio_idx++ == 8U ) ) {
      ctx->service_ratio_idx = 0U;
      quic_tx_send( ctx );
      service_quic( ctx, ctx->now );
      benchs_service_timers( ctx, ctx->now );
      quic_tx_send( ctx );
    }

    if( FD_UNLIKELY( !ctx->conn_active ) ) {
      ctx->dropped_cnt++;

      if( FD_UNLIKELY( !benchs_connect( ctx, ctx->now ) ) ) {
        service_quic( ctx, ctx->now );
        benchs_service_timers( ctx, ctx->now );
        quic_tx_send( ctx );
        return;
      }

      FD_LOG_NOTICE(( "connection created on port %hu", ctx->quic_port ));
      quic_tx_send( ctx );
      service_quic( ctx, ctx->now );
      benchs_service_timers( ctx, ctx->now );
      quic_tx_send( ctx );
      return;
    }

    fd_slow_conn_t * conn = &ctx->slow_conns[ 0 ];
    if( FD_UNLIKELY( sz > FD_TXN_MTU ) ) {
      FD_LOG_ERR(( "transaction too large for one QUIC packet (%lu bytes, max %lu)", sz, (ulong)FD_TXN_MTU ));
    }

    /* Ensure connection is established and peer flow control allows this stream */
    if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ||
                     !conn->has_app_keys ||
                     (ctx->stream_id >> 2) >= conn->tx_max_streams_uni ||
                     sz > conn->tx_init_max_stream_data_uni ||
                     conn->tx_data_sent + ctx->stream_data_sz > conn->tx_max_data ||
                     sz > conn->tx_max_data - conn->tx_data_sent - ctx->stream_data_sz ) ) {
      ctx->dropped_cnt++;
      quic_tx_flush( ctx );
      service_quic( ctx, ctx->now );
      benchs_service_timers( ctx, ctx->now );
      quic_tx_send( ctx );
      return;
    }

    uchar const * txn = fd_chunk_to_laddr( ctx->mem, chunk );
    ulong frame_cap   = benchs_stream_frame_cap( conn );
    ulong enc_n       = 0UL;

    if( ctx->stream_used < frame_cap ) {
      enc_n = fd_slow_enc_stream(
          ctx->stream_pkt + ctx->stream_used, frame_cap - ctx->stream_used,
          ctx->stream_id, 0UL, txn, sz, 1, 1 );
    }
    if( !enc_n && ctx->stream_used > 0UL ) {
      /* Current packet is full: seal it and start a fresh one */
      benchs_tx_stream_seal( ctx );
      enc_n = fd_slow_enc_stream(
          ctx->stream_pkt, frame_cap,
          ctx->stream_id, 0UL, txn, sz, 1, 1 );
    }

    if( FD_LIKELY( enc_n > 0UL ) ) {
      ctx->stream_used    += enc_n;
      ctx->stream_data_sz += sz;
      if( ctx->flush_ts == LONG_MAX ) ctx->flush_ts = ctx->now + QUIC_COALESCE_NS;
      ctx->stream_id += 4UL;
      ctx->packet_cnt++;
    } else {
      ctx->dropped_cnt++;
      quic_tx_flush( ctx );
      service_quic( ctx, ctx->now );
      benchs_service_timers( ctx, ctx->now );
      quic_tx_send( ctx );
    }
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  /* call wallclock so glibc loads VDSO, which requires calling mmap while
     privileged */
  fd_log_wallclock();

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_benchs_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_benchs_ctx_t ), sizeof( fd_benchs_ctx_t ) );
  fd_memset( ctx, 0, sizeof(fd_benchs_ctx_t) );

  int no_quic = ctx->no_quic = tile->benchs.no_quic;
  ushort port = 12000;

  ulong quic_cnt = tile->benchs.conn_cnt; /* [layout] quic_tile_count */
  ctx->conn_cnt = quic_cnt;
  if( !no_quic ) ctx->conn_cnt = 1;
  FD_TEST( ctx->conn_cnt <=sizeof(ctx->conn_fd)/sizeof(*ctx->conn_fd) );
  ctx->quic_ip   = tile->benchs.send_to_ip_addr;
  ctx->quic_port = tile->benchs.send_to_port;
  for( ulong i=0UL; i<ctx->conn_cnt ; i++ ) {
    int conn_fd = socket( AF_INET, SOCK_DGRAM, 0 );
    if( FD_UNLIKELY( -1==conn_fd ) ) FD_LOG_ERR(( "socket() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    int recvbuff = 8<<20;

    if( setsockopt( conn_fd, SOL_SOCKET, SO_RCVBUF, &recvbuff, sizeof(recvbuff) ) < 0 ) {
      FD_LOG_ERR(( "Error setting receive buffer size. Error: %d %s", errno, strerror( errno ) ));
    }

    int sendbuff = 8<<20;
    if( setsockopt( conn_fd, SOL_SOCKET, SO_SNDBUF, &sendbuff, sizeof(sendbuff) ) < 0 ) {
      FD_LOG_ERR(( "Error setting transmit buffer size. Error: %d %s", errno, strerror( errno ) ));
    }

    ulong  quic_idx   = (tile->kind_id*ctx->conn_cnt + i)%quic_cnt;
    ushort found_port = 0;
    for( ; port<65535; port++ ) {
      if( fd_disco_netmux_sig_hash( fd_disco_netmux_sig( ctx->quic_ip, port, 0U, 0UL, 42UL ) )%quic_cnt!=quic_idx ) continue;
      struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = fd_ushort_bswap( port ),
        .sin_addr.s_addr = fd_uint_bswap( INADDR_ANY ),
      };
      if( FD_UNLIKELY( -1!=bind( conn_fd, fd_type_pun( &addr ), sizeof(addr) ) ) ) {
        found_port = port;
        break;
      }
      if( FD_UNLIKELY( EADDRINUSE!=errno ) ) FD_LOG_ERR(( "bind() failed (%i-%s)", errno, fd_io_strerror( errno ) ) );
    }
    if( FD_UNLIKELY( !found_port ) ) FD_LOG_ERR(( "bind() failed to find a src port" ));
    FD_LOG_INFO(( "src port %hu -> quic tile %lu", found_port, quic_idx ));

    struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = fd_ushort_bswap( tile->benchs.send_to_port ),
      .sin_addr.s_addr = tile->benchs.send_to_ip_addr,
    };
    if( FD_UNLIKELY( -1==connect( conn_fd, fd_type_pun( &addr ), sizeof(addr) ) ) ) FD_LOG_ERR(( "connect() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    ctx->conn_fd[ i ] = conn_fd;
    if( !no_quic ) {
      ctx->self_port         = found_port;
      ctx->poll_fd[i].fd     = conn_fd;
      ctx->poll_fd[i].events = POLLIN;
    }
    port++;
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_benchs_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_benchs_ctx_t ), sizeof( fd_benchs_ctx_t ) );

  ctx->packet_cnt = 0UL;

  ctx->round_robin_id = tile->kind_id;
  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, "benchs" );

  ctx->mem = topo->workspaces[ topo->objs[ topo->links[ tile->in_link_id[ 0UL ] ].dcache_obj_id ].wksp_id ].wksp;

  fd_clock_tile_t * clock = ctx->clock;
  fd_clock_tile_init( clock );
  ctx->now = fd_clock_tile_now( clock );

  if( !ctx->no_quic ) {
    ulong pool_fp = fd_slow_inflight_pool_footprint( BENCHS_INFLIGHT_PAGES );
    if( FD_UNLIKELY( !pool_fp ) ) FD_LOG_ERR(( "invalid QUIC inflight pool parameters" ));
    void * pool_mem = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_inflight_pool_align(), pool_fp );
    ctx->inflight_pool = fd_slow_inflight_pool_join(
        fd_slow_inflight_pool_new( pool_mem, BENCHS_INFLIGHT_PAGES ) );
    if( FD_UNLIKELY( !ctx->inflight_pool ) ) FD_LOG_ERR(( "fd_slow_inflight_pool_join failed" ));

    /* FIXME this always results in the same private key */
    fd_rng_t _rng[1];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 4242424242U, 0UL ) );
    fd_tls_test_sign_ctx( ctx->test_signer, rng );

    if( FD_UNLIKELY( fd_chacha_rng_join( fd_chacha_rng_new( ctx->chacha_rng, FD_CHACHA_RNG_MODE_SHIFT ) ) != ctx->chacha_rng ) ) {
      FD_LOG_ERR(( "fd_chacha_rng_join failed" ));
    }
    uchar seed[ 32 ];
    FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
    fd_chacha_rng_init( ctx->chacha_rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
    fd_memzero_explicit( seed, sizeof(seed) );
    fd_rng_delete( fd_rng_leave( rng ) );

    uchar alpn[ 32 ];
    ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "solana-tpu" );
    fd_slow_tls_cfg_t tcfg;
    fd_memset( &tcfg, 0, sizeof(tcfg) );
    tcfg.rng      = ctx->chacha_rng;
    tcfg.signer   = fd_tls_test_sign( ctx->test_signer );
    fd_memcpy( tcfg.cert_public_key, ctx->test_signer->public_key, 32UL );
    tcfg.alpn     = alpn;
    tcfg.alpn_sz  = alpn_sz;
    tcfg.has_cert = 1U;

    if( FD_UNLIKELY( !fd_slow_tls_init( ctx->slow_tls, &tcfg ) ) ) {
      FD_LOG_ERR(( "fd_slow_tls_init failed" ));
    }

    ctx->conn_active    = 0U;
    ctx->hs_active      = 0U;
    ctx->hs_logged      = 0U;
    ctx->tx_idx         = 0UL;
    ctx->flush_ts       = LONG_MAX;
    ctx->stream_used    = 0UL;
    ctx->stream_data_sz = 0UL;

    /* Receive directly into rx_bufs with FD_SLOW_BUF_PAD tail slack preserved */
    for( ulong i = 0UL; i < IO_VEC_CNT; i++ ) {
      ctx->rx_iovecs[i] = (struct iovec) {
        .iov_base = ctx->rx_bufs[i],
        .iov_len  = 2048UL
      };
      ctx->rx_msgs[i] = (struct mmsghdr) {
        .msg_hdr = {
          .msg_iov    = &ctx->rx_iovecs[i],
          .msg_iovlen = 1
        }
      };
    }
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, 1UL );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static void
during_housekeeping( fd_benchs_ctx_t * ctx ) {
  if( !ctx->no_quic ) {
    long now = fd_clock_tile_now( ctx->clock );
    ctx->now = now;
    if( now >= ctx->flush_ts ) quic_tx_flush( ctx );
    service_quic( ctx, now );
    benchs_service_timers( ctx, now );
    quic_tx_send( ctx );
  }
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }
}

#define STEM_BURST (1UL)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_benchs_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_benchs_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping

#include "../../../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_benchs = {
  .name                     = "benchs",
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
