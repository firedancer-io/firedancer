#ifndef HEADER_fd_src_discof_votor_fd_votor_quic_private_h
#define HEADER_fd_src_discof_votor_fd_votor_quic_private_h

/* fd_votor_quic_private.h is the interface between the votor tile
   (fd_votor_tile.c) and its QUIC engine (fd_votor_quic.c). */

#include "../../flamenco/fd_flamenco_base.h"
#include "../../waltz/slow/fd_slow_conn.h"
#include "../../waltz/slow/fd_slow_qos.h"
#include "../../waltz/slow/fd_slow_ip_guard.h"
#include "../../waltz/slow/fd_wheel.h"

#define QUIC_IDLE_TIMEOUT_NS       (5L*1000L*1000L*1000L) /* 5 s dead-peer detection on mTLS validator mesh */
#define QUIC_CLIENT_KEEPALIVE_NS   (2L*1000L*1000L*1000L) /* 2 s client 1-RTT PING keepalive (< idle_timeout / 2) */
#define QUIC_SERVER_OFFLIST_HS_MAX (8U)                   /* max concurrent server handshakes from non-gossip IPs (NAT/multi-homed) */

/* Post-AEAD per-peer incoming message rate limits (token bucket).
   Alpenglow produces ~25 consensus msgs/s per validator normally (and
   ~50 msgs/s during catchup/standstill).  500 DATAGRAMs/s (512 burst)
   and 1000 1-RTT pkts/s (512 burst) give headroom for multi-slot
   catchup while bounding a compromised validator's CPU impact across
   all its connections and reconnects. */
#define VOTOR_RX_DGRAM_RL_BURST        (512U)
#define VOTOR_RX_DGRAM_RL_NS_PER_TOKEN (2000000L) /* 500 DATAGRAMs / sec */

#define VOTOR_RX_PKT_RL_BURST          (512U)
#define VOTOR_RX_PKT_RL_NS_PER_TOKEN   (1000000L) /* 1000 1-RTT pkts / sec */

struct votor_quic_limits {
  uint  conn_cnt;
  uint  handshake_cnt;
  uint  max_hs_per_ip;
  uint  max_hs_per_slash24;
  uint  inflight_page_cnt;
  uint  max_inflight_pages_per_conn;
  ulong rx_hs_ring_cnt;
  ulong rx_init_ring_cnt;
};
typedef struct votor_quic_limits votor_quic_limits_t;

struct votor_rx_rl {
  long ts;     /* last refill quantum timestamp (ns) */
  uint tokens; /* remaining burst tokens */
};
typedef struct votor_rx_rl votor_rx_rl_t;

struct votor_conn_meta {
  fd_pubkey_t   peer_id;
  votor_rx_rl_t dgram_rl; /* fallback per-conn DATAGRAM RL when peer == NULL */
  votor_rx_rl_t pkt_rl;   /* fallback per-conn 1-RTT pkt RL when peer == NULL */
  uint          lru_prev;
  uint          lru_next;
  uint          has_peer_id    : 1;
  uint          in_lru         : 1;
  uint          hs_offlist     : 1;
  uint          in_closing     : 1;
  uint          closing_has_hs : 1;
};
typedef struct votor_conn_meta votor_conn_meta_t;

struct votor_quic_metrics {
  ulong conn_created_cnt;
  ulong conn_closing_cnt;
  ulong conn_closing_hs_cnt;
  ulong conn_closed_cnt;
  ulong conn_aborted_cnt;
  ulong conn_timeout_cnt;
  ulong conn_lru_evicted_cnt;
  ulong conn_err_no_slots_cnt;
  ulong conn_retry_cnt;
  ulong conn_err_retry_fail_cnt;
  ulong conn_err_retry_expired_cnt;
  ulong conn_err_retry_replay_cnt;

  ulong hs_active_cnt;
  ulong hs_evicted_cnt;
  ulong hs_err_pool_full_cnt;
  ulong hs_err_peer_limit_cnt;

  ulong pkt_tx_cnt;
  ulong pkt_tx_byte_cnt;
  ulong pkt_dup_cnt;
  ulong pkt_wrong_src_cnt;
  ulong pkt_undersz_cnt;
  ulong pkt_oversz_cnt;
  ulong pkt_quic_hdr_err_cnt;
  ulong pkt_verneg_cnt;
  ulong pkt_decrypt_fail_cnt[ FD_SLOW_ENC_CNT ];
  ulong pkt_no_key_cnt      [ FD_SLOW_ENC_CNT ];
  ulong pkt_no_conn_cnt     [ FD_SLOW_ENC_CNT ];
  ulong pkt_retx_by_lvl_cnt [ FD_SLOW_ENC_CNT ];

  ulong frame_rx_cnt[ 32 ];
  ulong frame_rx_err_cnt;
  ulong dgram_rx_cnt;
  ulong dgram_rx_rl_drop_cnt;
  ulong pkt_rx_rl_drop_cnt;

  ulong amplification_blocked_cnt;
};
typedef struct votor_quic_metrics votor_quic_metrics_t;

struct __attribute__((aligned(64))) votor_quic_ep {
  votor_quic_limits_t       limits;
  votor_quic_metrics_t      metrics;

  uint                      is_server       : 1;
  uint                      retry_enabled   : 1;
  uint                      has_client_cert : 1;
  uint                      req_client_cert : 1;
  uint                      tx_discard      : 1;

  long                      idle_timeout_ns;
  long                      keepalive_ns;
  long                      ack_delay_ns;
  long                      retry_ttl_ns;
  long                      retry_rotate_ns;
  long                      hs_ttl_ns;
  long                      per_ip_evict_min_age_ns;
  long                      unverified_ttl_ns;
  ulong                     max_dgram_frame_sz;
  ulong                     max_long_hdr_per_tick;
  uint                      timer_budget_per_tick;
  long                      last_retry_rotate_ts;

  uchar                     identity_pubkey[ 32 ];

  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_slow_retry_t           retry[ 1 ];
  fd_wheel_t                wheel;

  fd_slow_conn_t *          conn_pool;
  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inflight_pool;
  fd_wheel_timer_t *        timer_pool;
  votor_conn_meta_t *       meta_pool;
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_qos_t *           qos;

  fd_slow_cid_map_t         cid_map;
  fd_slow_odcid_map_t       odcid_map;

  uint                      conn_free_head;
  uint                      conn_free_cnt;
  uint                      lru_head;
  uint                      lru_tail;
  uint                      lru_cnt;
  uint                      hs_free_head;
  uint                      offlist_hs_cnt;
};
typedef struct votor_quic_ep votor_quic_ep_t;

typedef struct fd_votor_tile fd_votor_tile_t;

FD_PROTOTYPES_BEGIN

/* Tile hooks called by the QUIC engine (fd_votor_tile.c) */

uchar *
votor_quic_tx_buf_acquire( fd_votor_tile_t * ctx,
                           votor_quic_ep_t * ep,
                           uchar             fallback[ FD_SLOW_UDP_PAYLOAD_MAX ],
                           ulong *           inout_max,
                           int *             out_is_dcache );

void
votor_quic_tx_buf_commit( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          uint              peer_ip4,
                          ushort            peer_port,
                          uint              self_ip4,
                          ushort            self_port,
                          uchar *           buf,
                          ulong             pkt_sz,
                          int               is_dcache );

void
quic_client_conn_final( fd_votor_tile_t * ctx,
                        fd_slow_conn_t *  conn );

void
quic_client_conn_hs_complete( fd_votor_tile_t * ctx,
                              fd_slow_conn_t *  conn,
                              uchar const *     peer_pubkey,
                              int               has_peer_pubkey );

void
quic_client_ack_range( fd_votor_tile_t * ctx,
                       fd_slow_conn_t *  conn,
                       ulong             pkt_num_lo,
                       ulong             pkt_num_hi );

void
quic_server_conn_hs_complete( fd_votor_tile_t * ctx,
                              fd_slow_conn_t *  conn,
                              uchar const *     peer_pubkey,
                              int               has_peer_pubkey );

void
quic_server_conn_final( fd_votor_tile_t * ctx,
                        fd_slow_conn_t *  conn );

void
quic_server_datagram_rx( fd_votor_tile_t * ctx,
                         fd_slow_conn_t *  conn,
                         uchar const *     data,
                         ulong             data_sz );

/* quic_conn_rx_rl points *pkt_rl and *dgram_rl at the rate limiters of
   conn's peer.  Leaves them as is if the peer is unavailable. */

void
quic_conn_rx_rl( fd_votor_tile_t *      ctx,
                 fd_slow_conn_t const * conn,
                 votor_rx_rl_t **       pkt_rl,
                 votor_rx_rl_t **       dgram_rl,
                 long                   now );

FD_FN_PURE int
peer_ip_allowlist_contains( fd_votor_tile_t const * ctx,
                            uint                    ip4 );

/* QUIC engine (fd_votor_quic.c) */

FD_FN_CONST ulong
votor_quic_ep_align( void );

FD_FN_PURE ulong
votor_quic_ep_footprint( votor_quic_limits_t const * lim,
                         int                         is_server );

votor_quic_ep_t *
votor_quic_ep_init( void *                      mem,
                    votor_quic_limits_t const * lim,
                    int                         is_server,
                    int                         retry_enabled,
                    fd_tls_sign_t               signer,
                    uchar const                 identity_pubkey[ 32 ],
                    uchar const *               opt_seed,
                    int                         tx_discard,
                    long                        now );

void
votor_quic_finalize_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          int               skip_ip_guard_release );

void
votor_quic_ep_close_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          ulong             err_code,
                          int               is_app,
                          long              now );

void
votor_quic_process_lh_dgram( fd_votor_tile_t * ctx,
                             votor_quic_ep_t * ep,
                             uint              src_ip4,
                             ushort            src_port,
                             uint              dst_ip4,
                             ushort            dst_port,
                             uchar const *     dgram,
                             ulong             dgram_sz,
                             long              now );

fd_slow_conn_t *
votor_quic_ep_connect( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       uchar const *     opt_pin_pubkey,
                       long              now );

/* buf[0..sz) must be writable with at least FD_SLOW_BUF_PAD readable
   tail slack bytes past buf + sz for in-place 1-RTT decrypt and
   *_padded frame decoding. */

uint
votor_quic_ep_rx_pkt( fd_votor_tile_t * ctx,
                      votor_quic_ep_t * ep,
                      uint              src_ip4,
                      ushort            src_port,
                      uint              dst_ip4,
                      ushort            dst_port,
                      uchar *           buf,
                      ulong             sz,
                      long              now );

ulong
votor_quic_ep_service_lh( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          ulong             max_pkts,
                          long              now );

uint
votor_quic_ep_service_timers( fd_votor_tile_t * ctx,
                              votor_quic_ep_t * ep,
                              long              now );

int
votor_quic_ep_send_dgram( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          uchar const *     data,
                          ulong             sz,
                          ulong *           opt_out_pn,
                          long              now );

static inline void
votor_rx_rl_init( votor_rx_rl_t * rl,
                  uint            burst,
                  long            now ) {
  rl->ts     = now;
  rl->tokens = burst;
}

static inline void
votor_quic_flush_qos_lh( votor_quic_ep_t * ep ) {
  if( FD_UNLIKELY( !ep || !ep->qos ) ) return;
  ep->qos->hs_head   = ep->qos->hs_tail;
  ep->qos->init_head = ep->qos->init_tail;
}

static inline long
votor_quic_ep_next_wakeup( votor_quic_ep_t const * ep,
                           int                     lh_ok ) {
  if( lh_ok && fd_slow_qos_has_pending_lh( ep->qos ) ) return 0L;
  return fd_wheel_next_deadline( &ep->wheel );
}

static inline void
votor_quic_ep_set_identity_pubkey( votor_quic_ep_t * ep,
                                   uchar const       pubkey[ 32 ] ) {
  fd_memcpy( ep->identity_pubkey, pubkey, 32UL );
  int regen = (ep->is_server || ep->has_client_cert) ? 1 : 0;
  fd_slow_tls_set_identity_pubkey( ep->tls, pubkey, regen );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_votor_fd_votor_quic_private_h */
