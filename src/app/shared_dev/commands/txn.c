#include "../../shared/fd_config.h"
#include "../../shared/fd_action.h"

#include "../../platform/fd_sys_util.h"
#include "../../platform/fd_net_util.h"
#include "../../shared/commands/ready.h"
#include "../../../ballet/base64/fd_base64.h"
#include "../../../ballet/txn/fd_txn.h"
#include "../../../waltz/slow/fd_slow_conn.h"
#include "../../../waltz/slow/fd_slow_tx.h"
#include "../../../waltz/tls/test_tls_helper.h"
#include "../../../util/net/fd_ip4.h"

#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

FD_IMPORT_BINARY(sample_transaction, "src/app/shared_dev/commands/quic_txn.bin");

#define MAX_TXN_COUNT       (128)
#define TXN_INFLIGHT_PAGES  (16U)
#define TXN_ACK_DELAY_NS    (25000000L)
#define TXN_IDLE_TIMEOUT_NS (0L)               /* disabled per RFC 9000 §10.1 */
#define TXN_HS_TTL_NS       (5000L * 1000000L) /* 5 s handshake timeout */
#define TXN_SEND_WAIT_NS    (5000L * 1000000L) /* 5 s no-progress send bound */
#define TXN_ACK_WAIT_NS     (5000L * 1000000L) /* 5 s CLI ACK wait bound */

struct txn_payload {
  uchar const * buf;
  ulong         buf_sz;
};

struct txn_client {
  int                       sock_fd;
  uint                      dst_ip;
  ushort                    dst_port;
  ushort                    self_port;

  uint                      hs_active   : 1;
  uint                      hs_complete : 1;
  uint                      conn_final  : 1;

  fd_chacha_rng_t           chacha_rng[1];
  fd_slow_tls_t             tls[1];
  fd_slow_conn_t            conn[1];
  fd_slow_hs_t              hs[1];
  fd_slow_inflight_page_t * inflight_pool;
  uchar __attribute__((aligned(128)))
    inflight_mem[ TXN_INFLIGHT_PAGES * sizeof(fd_slow_inflight_page_t) + 4096UL ];

  /* Packet numbers of the stream packets awaiting an ack */
  ulong                     pkt_num[ MAX_TXN_COUNT ];
  ulong                     pkt_cnt;
  ulong                     pkt_acked;
};

void
txn_cmd_args( int *    pargc,
              char *** pargv,
              args_t * args ) {
  args->txn.payload_base64 = fd_env_strip_cmdline_cstr( pargc, pargv, "--payload-base64-encoded", NULL, NULL );
  args->txn.count = fd_env_strip_cmdline_ulong( pargc, pargv, "--count", NULL, 1 );
  if( FD_UNLIKELY( !args->txn.count || args->txn.count > MAX_TXN_COUNT ) )
    FD_LOG_ERR(( "count must be between 1 and %d", MAX_TXN_COUNT ));

  args->txn.dst_ip = fd_env_strip_cmdline_cstr( pargc, pargv, "--dst-ip", NULL, 0 );
  args->txn.dst_port = fd_env_strip_cmdline_ushort( pargc, pargv, "--dst-port", NULL, 0 );
}

static void
txn_sendto( struct txn_client * cli,
            uchar const *       pkt,
            ulong               pkt_sz ) {
  struct sockaddr_in dst = {
    .sin_family      = AF_INET,
    .sin_port        = fd_ushort_bswap( cli->dst_port ),
    .sin_addr.s_addr = cli->dst_ip,
  };
  ssize_t rc = sendto( cli->sock_fd, pkt, pkt_sz, 0, fd_type_pun( &dst ), sizeof(dst) );
  if( FD_UNLIKELY( rc < 0 && errno != EAGAIN && errno != EWOULDBLOCK ) ) {
    FD_LOG_WARNING(( "sendto() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

static void
txn_close_conn( struct txn_client * cli,
                ulong               err_code,
                ulong               frame_type,
                int                 is_app,
                long                now ) {
  fd_slow_conn_t * conn = cli->conn;
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING  ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD     ||
      conn->state == FD_SLOW_CONN_STATE_INVALID ) return;

  fd_slow_hs_t * hs = cli->hs_active ? cli->hs : NULL;
  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong sz = fd_slow_tx_conn_close( conn, hs, tx_buf, sizeof(tx_buf),
                                    err_code, frame_type, is_app, NULL );
  if( sz ) txn_sendto( cli, tx_buf, sz );
  fd_slow_conn_enter_closing( conn, err_code, is_app, now );
}

static void
txn_flush_tx( struct txn_client * cli,
              long                now ) {
  fd_slow_conn_t * conn = cli->conn;
  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];

  if( cli->hs_active &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    for( uint iter=0U; iter<16U; iter++ ) {
      ulong sz = fd_slow_hs_tx_pkt( conn, cli->hs, tx_buf, sizeof(tx_buf),
                                    cli->inflight_pool, TXN_INFLIGHT_PAGES, now, NULL );
      if( !sz ) break;
      txn_sendto( cli, tx_buf, sz );
    }
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !cli->hs_complete ) {
    cli->hs_complete = 1U;
  }

  if( cli->hs_active && conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed &&
      !fd_slow_tls_tx_has_pending( &cli->hs->tls, FD_SLOW_ENC_INITIAL ) &&
      !fd_slow_tls_tx_has_pending( &cli->hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
    fd_slow_hs_fini( cli->hs, cli->inflight_pool, &conn->cc );
    conn->hs_idx   = FD_SLOW_IDX_NULL;
    cli->hs_active = 0U;
  }

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    ulong csz = fd_slow_tx_1rtt_ctrl( conn, tx_buf, sizeof(tx_buf),
                                      cli->inflight_pool, TXN_INFLIGHT_PAGES, now );
    if( csz ) txn_sendto( cli, tx_buf, csz );
  }
}

/* txn_rx_1rtt decrypts and processes a 1-RTT packet in-place.
   Caller MUST guarantee at least FD_SLOW_BUF_PAD readable tail bytes
   past pkt_buf + pkt_sz. */

static void
txn_rx_1rtt( struct txn_client * cli,
             uchar *             pkt_buf,
             ulong               pkt_sz,
             long                now ) {
  fd_slow_conn_t * conn = cli->conn;
  if( FD_UNLIKELY( pkt_sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) ) return;
  if( FD_UNLIKELY( FD_LOAD( ulong, pkt_buf + 1UL ) != conn->our_cid ) )     return;

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, pkt_buf, pkt_sz, now, &pn, &payload, &payload_sz );
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK && rc != FD_SLOW_RX_OK_KEY_UPDATE ) ) {
    if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      txn_close_conn( cli, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0UL, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      txn_close_conn( cli, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      txn_close_conn( cli, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL, 0, now );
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
      if( FD_UNLIKELY( f.ack.largest_acked >= conn->tx_pktnum ) ) {
        txn_close_conn( cli, FD_SLOW_ERR_PROTOCOL_VIOLATION, FD_SLOW_FRAME_ACK, 0, now );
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
        fd_slow_inflight_t acked;
        while( fd_slow_inflight_ack_range_pop(
                   &cur, &conn->inflight, cli->inflight_pool,
                   &conn->inflight_page_cnt, lo, hi, &ares, &acked ) ) {
          if( acked.type == FD_SLOW_INFLIGHT_TYPE_STREAM ) {
            for( ulong i=0UL; i<cli->pkt_cnt; i++ ) {
              if( cli->pkt_num[ i ] == acked.pktnum ) {
                cli->pkt_num[ i ] = ULONG_MAX;
                cli->pkt_acked++;
                break;
              }
            }
          }
        }
      }

      fd_slow_conn_ack_finish( conn, &f.ack, &ares, now );
      (void)fd_slow_conn_detect_loss( conn, cli->inflight_pool, now, NULL );
      break;
    }

    case FD_SLOW_FRAME_STREAM: {
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off, f.stream.sz );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        txn_close_conn( cli, err, FD_SLOW_FRAME_STREAM, 0, now );
        return;
      }
      break;
    }

    case FD_SLOW_FRAME_DATAGRAM: {
      if( FD_UNLIKELY( conn->rx_max_dgram_sz == 0UL || f.dgram.wire_sz > conn->rx_max_dgram_sz ) ) {
        txn_close_conn( cli, FD_SLOW_ERR_PROTOCOL_VIOLATION, FD_SLOW_FRAME_DATAGRAM, 0, now );
        return;
      }
      break;
    }

    default: {
      int frame_skip = 0;
      uint err = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        txn_close_conn( cli, err, (ulong)f.type, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_DRAINING ) ) return;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    txn_close_conn( cli, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL, 0, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, TXN_ACK_DELAY_NS );
  }
  txn_flush_tx( cli, now );
}

/* txn_rx_dgram processes an incoming UDP datagram.
   Caller MUST guarantee at least FD_SLOW_BUF_PAD readable tail bytes
   past dgram + dgram_sz. */

static void
txn_rx_dgram( struct txn_client * cli,
              uchar *             dgram,
              ulong               dgram_sz,
              long                now ) {
  if( FD_UNLIKELY( !dgram_sz || dgram_sz > FD_SLOW_UDP_PAYLOAD_MAX ) ) return;

  /* Single 1-RTT Short Header packet */
  if( FD_LIKELY( !fd_slow_h0_hdr_form( dgram[ 0 ] ) ) ) {
    txn_rx_1rtt( cli, dgram, dgram_sz, now );
    return;
  }

  int counted_dgram_rx = 0;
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
      txn_rx_1rtt( cli, work, psz, now );
      break;
    }

    if( !cli->hs_active ) continue;

    ulong ec = 0UL, ft = 0UL;
    if( pt == FD_SLOW_PKT_RETRY ) {
      fd_slow_retry_pkt_t rp;
      if( fd_slow_parse_retry( &rp, work, psz ) &&
          rp.dcid_len == FD_SLOW_CID_SZ &&
          FD_LOAD( ulong, rp.dcid ) == cli->conn->our_cid &&
          fd_slow_hs_rx_client_retry( cli->conn, cli->hs, work, psz, cli->inflight_pool ) == 0 ) {
        txn_flush_tx( cli, now );
      }
    } else if( pt == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ip;
      if( fd_slow_parse_initial( &ip, work, psz ) &&
          ip.dcid_len == FD_SLOW_CID_SZ &&
          FD_LOAD( ulong, ip.dcid ) == cli->conn->our_cid ) {
        int rc = fd_slow_hs_rx_initial( cli->conn, cli->hs, &ip, work, psz, dgram_sz,
                                        &counted_dgram_rx, cli->inflight_pool, now, &ec, &ft );
        if( rc == FD_SLOW_RX_OK ) {
          txn_flush_tx( cli, now );
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          txn_close_conn( cli, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          txn_close_conn( cli, ec ? ec : FD_SLOW_ERR_PROTOCOL_VIOLATION, ft, 0, now );
        }
      }
    } else if( pt == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hp;
      if( fd_slow_parse_handshake( &hp, work, psz ) &&
          hp.dcid_len == FD_SLOW_CID_SZ &&
          FD_LOAD( ulong, hp.dcid ) == cli->conn->our_cid ) {
        int rc = fd_slow_hs_rx_handshake( cli->conn, cli->hs, &hp, work, psz,
                                          cli->inflight_pool, now, &ec, &ft );
        if( rc == FD_SLOW_RX_OK ) {
          txn_flush_tx( cli, now );
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          txn_close_conn( cli, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          txn_close_conn( cli, ec ? ec : FD_SLOW_ERR_PROTOCOL_VIOLATION, ft, 0, now );
        }
      }
    }
  }
}

static void
txn_client_step( struct txn_client * cli,
                 int                 poll_ms ) {
  struct pollfd pfd = {
    .fd     = cli->sock_fd,
    .events = POLLIN,
  };
  int rc = poll( &pfd, 1, poll_ms );
  if( FD_UNLIKELY( rc < 0 && errno != EINTR ) ) {
    FD_LOG_ERR(( "poll() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( rc > 0 && (pfd.revents & POLLIN) ) {
    uchar rx_buf[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ];
    for(;;) {
      struct sockaddr_in from;
      socklen_t from_len = sizeof(from);
      ssize_t n = recvfrom( cli->sock_fd, rx_buf, FD_SLOW_UDP_PAYLOAD_MAX, MSG_DONTWAIT,
                            fd_type_pun( &from ), &from_len );
      if( n < 0 ) {
        if( errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ) break;
        FD_LOG_ERR(( "recvfrom() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      }
      if( n > 0 ) {
        if( from.sin_addr.s_addr != cli->dst_ip ||
            fd_ushort_bswap( from.sin_port ) != cli->dst_port ) continue;
        fd_memset( rx_buf + (ulong)n, 0, FD_SLOW_BUF_PAD );
        txn_rx_dgram( cli, rx_buf, (ulong)n, fd_log_wallclock() );
      }
    }
  }

  long             now  = fd_log_wallclock();
  fd_slow_conn_t * conn = cli->conn;
  fd_slow_hs_t *   hs   = cli->hs_active ? cli->hs : NULL;

  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    if( now >= conn->drain_deadline ) {
      cli->conn_final = 1U;
    }
  } else if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    if( now >= conn->idle_deadline ||
        (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING && hs &&
         hs->birthtime <= LONG_MAX - TXN_HS_TTL_NS && now >= hs->birthtime + TXN_HS_TTL_NS) ) {
      cli->conn_final = 1U;
      return;
    }
    if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_on_keepalive( conn, now ) ) {
      txn_flush_tx( cli, now );
    }
    long pto_dl = fd_slow_conn_next_pto_deadline( conn, hs, cli->inflight_pool, now );
    if( pto_dl != LONG_MAX && now >= pto_dl ) {
      (void)fd_slow_conn_on_pto( conn, hs, cli->inflight_pool, now );
      txn_flush_tx( cli, now );
    } else if( conn->state == FD_SLOW_CONN_STATE_ACTIVE &&
               fd_slow_ack_should_send( &conn->ack_rx, now ) ) {
      txn_flush_tx( cli, now );
    }
  }
}

/* Returns 0 on success, 1 on transient backpressure (flow ctrl / cwnd /
   inflight full), or -1 on fatal send error. */

static int
txn_send_uni_stream( struct txn_client * cli,
                     uchar const *       data,
                     ulong               sz,
                     ulong *             out_pkt_num,
                     long                now ) {
  fd_slow_conn_t * conn = cli->conn;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE || !conn->has_app_keys ) ) return -1;

  if( FD_UNLIKELY( sz > conn->tx_init_max_stream_data_uni || conn->tx_max_streams_uni == 0UL ) ) {
    return -1;
  }

  ulong sid = conn->tx_next_uni_stream_id;
  if( (sid >> 2) >= conn->tx_max_streams_uni ||
      conn->tx_data_sent > conn->tx_max_data ||
      sz > conn->tx_max_data - conn->tx_data_sent ) {
    return 1;
  }

  if( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) return 1;

  ulong pn_save = conn->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, cli->inflight_pool,
      &conn->inflight_page_cnt, TXN_INFLIGHT_PAGES,
      pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_STREAM,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
  if( !ele ) return 1;

  ulong max_pkt = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
  if( max_pkt > FD_SLOW_UDP_PAYLOAD_MAX ) max_pkt = FD_SLOW_UDP_PAYLOAD_MAX;

  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, tx_buf, max_pkt, conn, now ) ) ) {
    fd_slow_inflight_remove( &conn->inflight, cli->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -1;
  }

  /* Append STREAM frame first so piggybacked ACK cannot crowd it out */
  int   want_ack = (conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE);
  ulong fsz      = fd_slow_tx_pkt_stream( &pkt, sid, 0UL, data, sz, 1, want_ack );
  if( FD_UNLIKELY( !fsz && want_ack ) ) {
    want_ack = 0;
    fsz      = fd_slow_tx_pkt_stream( &pkt, sid, 0UL, data, sz, 1, 0 );
  }
  if( FD_UNLIKELY( !fsz ) ) {
    fd_slow_inflight_remove( &conn->inflight, cli->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -1;
  }

  int sent_ack = 0;
  if( want_ack && fd_slow_tx_pkt_rem( &pkt ) > 0UL ) {
    sent_ack = fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now,
                                   (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                                   FD_SLOW_ACK_RANGE_DEF ) > 0UL;
  }

  ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( FD_UNLIKELY( !enc_sz ) ) {
    fd_slow_inflight_remove( &conn->inflight, cli->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -1;
  }

  if( sent_ack ) {
    fd_slow_ack_on_ack_sent( &conn->ack_rx );
    if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
  }

  ele->pkt_bytes        = (ushort)enc_sz;
  ele->stream.stream_id = sid;
  ele->stream.off       = 0U;
  ele->stream.sz        = (uint)(sz & 0xffffU);
  ele->stream.fin       = 1U;
  conn->tx_next_uni_stream_id += 4UL;
  conn->tx_data_sent          += sz;
  fd_slow_cc_on_sent( &conn->cc, enc_sz );
  fd_slow_conn_on_1rtt_tx( conn, now );
  conn->last_ae_tx_ts = now;

  txn_sendto( cli, tx_buf, enc_sz );
  *out_pkt_num = pkt.pktnum;
  return 0;
}

static void
send_quic_transactions( struct txn_client *        cli,
                        ulong                      count,
                        struct txn_payload const * pkt ) {
  long now = fd_log_wallclock();

  ulong our_cid = fd_chacha_rng_ulong( cli->chacha_rng );
  if( !our_cid ) our_cid = 1UL;
  uchar odcid[ FD_SLOW_CID_SZ ];
  ulong odcid_u = fd_chacha_rng_ulong( cli->chacha_rng );
  FD_STORE( ulong, odcid, odcid_u );

  fd_slow_conn_init( cli->conn,
                     0U,
                     our_cid,
                     cli->dst_ip, cli->dst_port,
                     0U, cli->self_port,
                     0, /* is_server */
                     65536UL,
                     4096UL,
                     16UL,
                     0UL,
                     TXN_IDLE_TIMEOUT_NS,
                     now );
  FD_TEST( fd_slow_hs_client_init( cli->conn, cli->hs, cli->tls,
                                   0U, odcid, NULL, TXN_ACK_DELAY_NS, now ) == 0 );
  cli->hs_active = 1U;
  txn_flush_tx( cli, now );

  while( FD_LIKELY( !( cli->hs_complete || cli->conn_final ) ) ) {
    txn_client_step( cli, 1 );
  }
  if( FD_UNLIKELY( cli->conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) {
    FD_LOG_ERR(( "unable to connect to QUIC endpoint at " FD_IP4_ADDR_FMT ":%hu, is it running? state is %u",
                 FD_IP4_ADDR_FMT_ARGS(cli->dst_ip), cli->dst_port, (uint)cli->conn->state ));
  }

  /* One unidirectional stream per transaction */
  for( ulong sent=0UL; sent<count && !cli->conn_final; sent++ ) {
    struct txn_payload const * chunk = pkt + sent;
    ulong pkt_num = 0UL;

    long send_deadline = fd_log_wallclock() + TXN_SEND_WAIT_NS;
    for(;;) {
      long ts = fd_log_wallclock();
      int  rc = txn_send_uni_stream( cli, chunk->buf, chunk->buf_sz, &pkt_num, ts );
      if( FD_LIKELY( rc == 0 ) ) break;
      if( rc > 0 ) {
        if( FD_UNLIKELY( ts >= send_deadline ) ) {
          FD_LOG_ERR(( "timed out waiting to send transaction (%lu bytes)", chunk->buf_sz ));
        }
        /* Wait for peer ACKs / MAX_STREAMS / MAX_DATA */
        txn_client_step( cli, 1 );
        if( FD_UNLIKELY( cli->conn_final ) ) break;
        continue;
      }
      FD_LOG_ERR(( "failed to send transaction (%lu bytes, err=%d)", chunk->buf_sz, rc ));
    }
    if( FD_UNLIKELY( cli->conn_final ) ) break;

    cli->pkt_num[ cli->pkt_cnt++ ] = pkt_num;
    txn_client_step( cli, 0 );
  }

  /* Bound ACK wait so an unresponsive peer does not hang the CLI tool */
  long ack_wait_deadline = fd_log_wallclock() + TXN_ACK_WAIT_NS;
  while( FD_LIKELY( cli->pkt_acked != cli->pkt_cnt && !cli->conn_final &&
                    fd_log_wallclock() < ack_wait_deadline ) ) {
    txn_client_step( cli, 1 );
  }
  if( FD_UNLIKELY( cli->pkt_acked != cli->pkt_cnt ) ) {
    FD_LOG_WARNING(( "%lu of %lu packets were not acknowledged", cli->pkt_cnt - cli->pkt_acked, cli->pkt_cnt ));
  }

  /* Close and wait for connection to complete */
  if( !cli->conn_final ) {
    txn_close_conn( cli, FD_SLOW_ERR_NO_ERROR, 0UL, 0, fd_log_wallclock() );
    while( !cli->conn_final ) {
      txn_client_step( cli, 1 );
    }
  }

  if( cli->hs_active ) {
    fd_slow_hs_fini( cli->hs, cli->inflight_pool, &cli->conn->cc );
    cli->hs_active = 0U;
  }
  fd_slow_conn_fini( cli->conn, cli->inflight_pool );
}

void
txn_cmd_fn( args_t *   args,
            config_t * config ) {
  /* wait until validator is ready to receive txns before sending */
  args_t ready_args = {0};
  ready_cmd_fn( &ready_args, config );

  /* POSIX UDP socket */
  int sock_fd = socket( AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0 );
  if( FD_UNLIKELY( sock_fd < 0 ) ) {
    FD_LOG_ERR(( "socket() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  struct sockaddr_in bind_addr = {
    .sin_family      = AF_INET,
    .sin_port        = 0,
    .sin_addr.s_addr = INADDR_ANY,
  };
  if( FD_UNLIKELY( bind( sock_fd, fd_type_pun( &bind_addr ), sizeof(bind_addr) ) < 0 ) ) {
    FD_LOG_ERR(( "bind() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  struct sockaddr_in local_addr;
  socklen_t local_len = sizeof(local_addr);
  if( FD_UNLIKELY( getsockname( sock_fd, fd_type_pun( &local_addr ), &local_len ) < 0 ) ) {
    FD_LOG_ERR(( "getsockname() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  uint dst_ip = config->net.ip_addr;
  if( FD_UNLIKELY( args->txn.dst_ip ) )
    if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( args->txn.dst_ip, &dst_ip ) ) ) FD_LOG_ERR(( "invalid --dst-ip" ));

  ushort dst_port = config->tiles.quic.quic_transaction_listen_port;
  if( FD_UNLIKELY( args->txn.dst_port ) ) dst_port = args->txn.dst_port;

  struct txn_client cli;
  fd_memset( &cli, 0, sizeof(cli) );
  cli.sock_fd   = sock_fd;
  cli.dst_ip    = dst_ip;
  cli.dst_port  = dst_port;
  cli.self_port = fd_ushort_bswap( local_addr.sin_port );

  /* Local inflight pool for ACK tracking */
  FD_TEST( fd_slow_inflight_pool_align() <= 128UL );
  FD_TEST( fd_slow_inflight_pool_footprint( TXN_INFLIGHT_PAGES ) <= sizeof(cli.inflight_mem) );
  cli.inflight_pool = fd_slow_inflight_pool_join(
      fd_slow_inflight_pool_new( cli.inflight_mem, TXN_INFLIGHT_PAGES ) );
  FD_TEST( cli.inflight_pool );

  /* Signer & ChaCha20 CSPRNG */
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  fd_tls_test_sign_ctx_t sign_ctx[1];
  fd_tls_test_sign_ctx( sign_ctx, rng );

  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( cli.chacha_rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == cli.chacha_rng );
  uchar seed[ 32 ];
  FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
  fd_chacha_rng_init( cli.chacha_rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( seed, sizeof(seed) );

  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "solana-tpu" );
  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng      = cli.chacha_rng;
  tcfg.signer   = fd_tls_test_sign( sign_ctx );
  fd_memcpy( tcfg.cert_public_key, sign_ctx->public_key, 32UL );
  tcfg.alpn     = alpn;
  tcfg.alpn_sz  = alpn_sz;
  tcfg.has_cert = 1U;
  FD_TEST( fd_slow_tls_init( cli.tls, &tcfg ) == cli.tls );

  struct txn_payload pkt[ MAX_TXN_COUNT ];

  if( FD_LIKELY( !args->txn.payload_base64 ) ) {
    FD_LOG_INFO(( "Transaction payload not specified, using hardcoded sample payload" ));
    for( ulong i=0UL; i<args->txn.count; i++ ) {
      pkt[ i ].buf    = sample_transaction;
      pkt[ i ].buf_sz = sample_transaction_sz;
    }
  } else {
    ulong payload_b64_sz = strlen( args->txn.payload_base64 );

    static uchar buf[ 1UL << 15UL ];
    if( FD_UNLIKELY( FD_BASE64_DEC_SZ( payload_b64_sz ) > sizeof(buf) ) )
      FD_LOG_ERR(( "Input payload is too large (max %lu bytes)", sizeof(buf) ));

    long buf_sz = fd_base64_decode( buf, args->txn.payload_base64, payload_b64_sz );
    if( FD_UNLIKELY( buf_sz<0L ) ) FD_LOG_ERR(( "bad payload input `%s`", args->txn.payload_base64 ));
    if( FD_UNLIKELY( (ulong)buf_sz > FD_TXN_MTU ) )
      FD_LOG_ERR(( "Transaction is too large to send in one QUIC packet (%ld bytes, max %lu)", buf_sz, (ulong)FD_TXN_MTU ));

    for( ulong i=0UL; i<args->txn.count; i++ ) {
      pkt[ i ].buf    = buf;
      pkt[ i ].buf_sz = (ulong)buf_sz;
    }
  }

  FD_LOG_NOTICE(( "sending %lu transactions to " FD_IP4_ADDR_FMT ":%hu", args->txn.count, FD_IP4_ADDR_FMT_ARGS(dst_ip), dst_port ));

  send_quic_transactions( &cli, args->txn.count, pkt );

  close( sock_fd );
  fd_slow_tls_fini( cli.tls );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( cli.inflight_pool ) );
  fd_chacha_rng_delete( fd_chacha_rng_leave( cli.chacha_rng ) );
  fd_rng_delete( fd_rng_leave( rng ) );
  fd_sys_util_exit_group( 0 );
}

action_t fd_action_txn = {
  .name = "txn",
  .args = txn_cmd_args,
  .fn   = txn_cmd_fn,
  .description = "Send a transaction to a running development validator (see the `dev` command)",
  .usage = "txn [OPTIONS]"
};
