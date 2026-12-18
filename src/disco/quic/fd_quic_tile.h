#ifndef HEADER_fd_src_disco_quic_fd_quic_tile_h
#define HEADER_fd_src_disco_quic_fd_quic_tile_h

/* fd_quic_tile.h -- QUIC TPU tile state and connection pool */

#include "fd_tpu.h"
#include "../stem/fd_stem.h"
#include "../topo/fd_topo.h"
#include "../net/fd_net_tile.h"
#include "../fd_clock_tile.h"
#include "../../waltz/slow/fd_slow_conn.h"
#include "../../waltz/slow/fd_slow_tx.h"
#include "../../waltz/slow/fd_slow_qos.h"
#include "../../waltz/slow/fd_slow_ip_guard.h"
#include "../../waltz/slow/fd_slow_retry.h"
#include "../../waltz/slow/fd_wheel.h"
#include "../../util/hist/fd_histf.h"
#include "../../util/io/fd_io.h"

extern fd_topo_run_tile_t fd_tile_quic;

/* Maximum concurrent incomplete fragmented TPU reassembly slots held
   by a single connection (power of 2). */

#define FD_QUIC_REASM_PER_CONN_MAX (4U)

/* Eviction list membership for fd_tpu_conn_t. */

#define FD_QUIC_EVICT_CLOSING (0U)    /* CLOSING / DRAINING (evict ahead of Probation) */
#define FD_QUIC_EVICT_PROB    (1U)    /* Probation FIFO (ACTIVE, 0 published txns) */
#define FD_QUIC_EVICT_MAIN    (2U)    /* Main LRU (ACTIVE, >=1 published txn) */
#define FD_QUIC_EVICT_CNT     (3U)
#define FD_QUIC_EVICT_NONE    (0xffU)

/* fd_tpu_conn_t holds per-connection TPU state embedding a QUIC
   connection, intrusive eviction list links, and a bounded reassembly
   slot ring. */

struct __attribute__((aligned(64))) fd_tpu_conn {
  fd_slow_conn_t conn[ 1 ];
  uint           next_free;
  uint           lru_prev;
  uint           lru_next;
  uint           reasm_slots[ FD_QUIC_REASM_PER_CONN_MAX ];
  uchar          reasm_cnt;
  uchar          reasm_head;
  uchar          evict_list; /* FD_QUIC_EVICT_* */
};

typedef struct fd_tpu_conn fd_tpu_conn_t;

typedef struct {
  fd_tpu_reasm_t * reasm;
  ulong            reasm_seed;
  uchar            slow_seed[ 32 ];

  fd_stem_context_t * stem;

  long            now; /* current time in ns */
  fd_clock_tile_t clock[ 1 ];

  /* QUIC server state */
  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_slow_retry_t           retry[ 1 ];
  fd_wheel_t                wheel[ 1 ];
  fd_slow_cid_map_t         cid_map[ 1 ];
  fd_slow_odcid_map_t       odcid_map[ 1 ];

  fd_tpu_conn_t *           conn_pool;
  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inflight_pool;
  fd_wheel_timer_t *        timer_pool;
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_qos_t *           qos;

  uint                      conn_cnt;
  uint                      hs_cnt;
  uint                      inflight_page_cnt;
  uint                      max_inflight_pages_per_conn;
  uint                      conn_free_head;
  uint                      conn_free_cnt;
  struct {
    uint head; /* newest / MRU conn idx, or FD_SLOW_IDX_NULL */
    uint tail; /* oldest / LRU conn idx (evict first), or FD_SLOW_IDX_NULL */
    uint cnt;
  } evict[ FD_QUIC_EVICT_CNT ];

  long                      idle_timeout_ns;
  long                      ack_delay_ns;
  long                      last_retry_rotate_ts;

  ushort                    tx_ip4_id;   /* outgoing IPv4 identification counter */

  uint                      retry_enabled : 1; /* 1=Retry on, 0=Retry off */

# define ED25519_PRIV_KEY_SZ (32)
# define ED25519_PUB_KEY_SZ  (32)
  uchar                     tls_priv_key[ ED25519_PRIV_KEY_SZ ];
  uchar                     tls_pub_key [ ED25519_PUB_KEY_SZ  ];
  fd_sha512_t               sha512[ 1 ]; /* used for signing */

  /* RX packet buffer with FD_SLOW_BUF_PAD (64B) tail slack for
     in-place 1-RTT decryption and *_padded frame decoding. */
  uchar                     buffer[ FD_NET_MTU + FD_SLOW_BUF_PAD ];

  ulong                     round_robin_cnt;
  ulong                     round_robin_id;

  fd_net_rx_bounds_t        net_in_bounds[ FD_TOPO_MAX_TILE_IN_LINKS ];

  fd_wksp_t *               net_out_mem;
  ulong                     net_out_chunk0;
  ulong                     net_out_wmark;
  ulong                     net_out_chunk;

  fd_wksp_t *               verify_out_mem;

  long                      keylog_next_flush;
  int                       keylog_fd;
  fd_io_buffered_ostream_t  keylog_stream;
  char                      keylog_buf[ 4096 ];

  struct {
    /* TPU / reassembly / net metrics */
    ulong      txns_received_udp;
    ulong      txns_received_quic_fast;
    ulong      txns_received_quic_frag;
    ulong      frag_ok_cnt;
    ulong      frag_gap_cnt;
    ulong      frag_dup_cnt;
    long       reasm_active;
    ulong      reasm_overrun;
    ulong      reasm_abandoned;
    ulong      reasm_started;
    ulong      udp_pkt_too_small;
    ulong      udp_pkt_too_large;
    ulong      quic_txn_too_small;
    ulong      quic_txn_too_large;
    ulong      net_rx_pkt_cnt;
    ulong      net_rx_byte_cnt;
    ulong      net_tx_pkt_cnt;
    ulong      net_tx_byte_cnt;
    ulong      pkt_net_hdr_err_cnt;

    /* QUIC protocol metrics */
    ulong      conn_created_cnt;
    ulong      conn_active_cnt;
    ulong      conn_closed_cnt;
    ulong      conn_aborted_cnt;
    ulong      conn_timeout_cnt;
    ulong      conn_lru_evicted_cnt;
    ulong      conn_retry_cnt;
    ulong      conn_err_no_slots_cnt;
    ulong      conn_err_retry_fail_cnt;
    ulong      conn_err_retry_expired_cnt;
    ulong      conn_err_retry_replay_cnt;

    ulong      hs_created_cnt;
    ulong      hs_active_cnt;
    ulong      hs_evicted_cnt;
    ulong      hs_err_pool_full_cnt;
    ulong      hs_err_ip_limit_cnt;
    ulong      hs_err_subnet_limit_cnt;

    ulong      pkt_decrypt_fail_cnt[ FD_SLOW_ENC_CNT ];
    ulong      pkt_no_key_cnt      [ FD_SLOW_ENC_CNT ];
    ulong      pkt_no_conn_cnt     [ FD_SLOW_ENC_CNT ];
    ulong      pkt_undersz_cnt;
    ulong      pkt_oversz_cnt;
    ulong      pkt_wrong_src_cnt;
    ulong      pkt_quic_hdr_err_cnt;
    ulong      pkt_verneg_cnt;
    ulong      pkt_dup_cnt;
    ulong      pkt_retransmissions_cnt;

    ulong      stream_rx_event_cnt;
    ulong      stream_rx_byte_cnt;
    ulong      frame_rx_cnt[ 64 ];
    ulong      frame_rx_err_cnt;
    ulong      dgram_rx_cnt;

    ulong      key_update_tx_cnt;
    ulong      key_update_rx_cnt;
    ulong      key_update_err_cnt;
    ulong      aead_limit_err_cnt;
    ulong      amplification_blocked_cnt;

    fd_histf_t service_duration[ 1 ];
    fd_histf_t receive_duration[ 1 ];
  } metrics;
} fd_quic_ctx_t;

#endif /* HEADER_fd_src_disco_quic_fd_quic_tile_h */
