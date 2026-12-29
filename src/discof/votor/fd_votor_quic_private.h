#ifndef HEADER_fd_src_discof_votor_fd_votor_quic_private_h
#define HEADER_fd_src_discof_votor_fd_votor_quic_private_h

/* fd_votor_quic_private.h is the interface between the votor tile
   (fd_votor_tile.c) and its QUIC engine (fd_votor_quic.c). */

#include "../../flamenco/fd_flamenco_base.h"
#include "../../waltz/slow/fd_slow_conn.h"
#include "../../waltz/slow/fd_slow_qos.h"
#include "../../waltz/slow/fd_slow_ip_guard.h"
#include "../../waltz/slow/fd_slow_retry.h"
#include "../../waltz/slow/fd_slow_timer.h"
#include "../../waltz/slow/fd_wheel.h"

/* Dead peer detection on the validator mesh.  Clients PING more than
   twice per timeout to keep idle conns alive. */
#define QUIC_IDLE_TIMEOUT_NS     (5L*1000L*1000L*1000L) /* 5 s */
#define QUIC_CLIENT_KEEPALIVE_NS (2L*1000L*1000L*1000L) /* 2 s */

#define QUIC_HS_TTL_NS              (FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS)
#define QUIC_RETRY_TTL_NS           (30L*1000L*1000L*1000L) /* 30 s */
#define QUIC_SERVER_DGRAM_FRAME_MAX (1280UL)

/* Rate limits of the packets that a peer sends us, across all of its
   conns.  Alpenglow produces ~25 consensus msgs/s per validator, and ~50
   msgs/s during catchup or standstill. */
#define VOTOR_RX_DGRAM_RL_BURST        (512U)
#define VOTOR_RX_DGRAM_RL_NS_PER_TOKEN (2000000L) /* 500 DATAGRAMs/s */

#define VOTOR_RX_PKT_RL_BURST          (512U)
#define VOTOR_RX_PKT_RL_NS_PER_TOKEN   (1000000L) /* 1000 1-RTT pkts/s */

struct votor_quic_limits {
  uint  conn_cnt;
  uint  handshake_cnt;
  uint  max_hs_per_ip;
  uint  inflight_page_cnt;
  uint  max_inflight_pages_per_conn;
  ulong rx_hs_ring_cnt;
  ulong rx_init_ring_cnt;
};
typedef struct votor_quic_limits votor_quic_limits_t;

/* votor_rx_rl_t is a token bucket.  A zeroed bucket is full on first
   use. */

struct votor_rx_rl {
  long ts;     /* last refill time (ns) */
  uint tokens; /* remaining burst tokens */
};
typedef struct votor_rx_rl votor_rx_rl_t;

struct votor_conn_meta {
  fd_pubkey_t   peer_id;  /* valid if has_peer */
  votor_rx_rl_t dgram_rl; /* rate limits while the conn has no peer */
  votor_rx_rl_t pkt_rl;
  uint          free_next;
  uint          has_peer             : 1; /* 1 while attached to the peer with key peer_id */
  uint          established_notified : 1;
};
typedef struct votor_conn_meta votor_conn_meta_t;

/* votor_quic_ep_t is a QUIC client or server endpoint. */

struct __attribute__((aligned(64))) votor_quic_ep {
  votor_quic_limits_t       limits;

  uint                      is_server     : 1;
  uint                      retry_enabled : 1; /* 1 if new clients must validate their address first */

  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_wheel_t                wheel;

  fd_slow_conn_t *          conn_pool;
  votor_conn_meta_t *       meta_pool; /* parallel to conn_pool */
  uint                      conn_free_head;
  uint                      conn_free_cnt;
  uint                      conn_closing_cnt;
  uint                      conn_closing_hs_cnt;
  uint                      hs_active_cnt;

  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inflight_pool;
  fd_slow_qos_t *           qos;
  fd_slow_cid_map_t         cid_map;

  /* Client only */
  uint *                    hs_free_next;
  uint                      hs_free_head;

  /* Server only.  ip_guard allocates handshake slots. */
  fd_slow_retry_t           retry[ 1 ];
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_odcid_map_t *     odcid_map;

  uchar                     tx_scratch[ FD_SLOW_UDP_PAYLOAD_MAX ]; /* packets built without a net link */
};
typedef struct votor_quic_ep votor_quic_ep_t;

typedef struct fd_votor_tile fd_votor_tile_t;

FD_PROTOTYPES_BEGIN

/* Tile hooks called by the QUIC engine (fd_votor_tile.c) */

/* votor_quic_tx_buf returns a buffer for the next outgoing packet with
   space for FD_SLOW_UDP_PAYLOAD_MAX bytes.  Returns NULL if the tile
   cannot send right now. */

uchar *
votor_quic_tx_buf( fd_votor_tile_t * ctx,
                   votor_quic_ep_t * ep );

/* votor_quic_tx_publish sends the packet of pkt_sz bytes that was
   written to votor_quic_tx_buf.  No-op if pkt_sz is zero. */

void
votor_quic_tx_publish( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       ulong             pkt_sz );

/* quic_{client,server}_conn_hs_complete handle a conn that completed its
   handshake.  peer_pubkey is the identity that the peer proved to hold,
   or NULL if it did not present one. */

void
quic_client_conn_hs_complete( fd_votor_tile_t * ctx,
                              fd_slow_conn_t *  conn,
                              uchar const *     peer_pubkey );

void
quic_server_conn_hs_complete( fd_votor_tile_t * ctx,
                              fd_slow_conn_t *  conn,
                              uchar const *     peer_pubkey );

/* quic_{client,server}_conn_final handle a conn that is about to be
   freed. */

void
quic_client_conn_final( fd_votor_tile_t * ctx,
                        fd_slow_conn_t *  conn );

void
quic_server_conn_final( fd_votor_tile_t * ctx,
                        fd_slow_conn_t *  conn );

void
quic_client_ack_range( fd_votor_tile_t * ctx,
                       fd_slow_conn_t *  conn,
                       ulong             pkt_num_lo,
                       ulong             pkt_num_hi );

void
quic_server_datagram_rx( fd_votor_tile_t * ctx,
                         fd_slow_conn_t *  conn,
                         uchar const *     data,
                         ulong             data_sz );

/* quic_conn_rx_rl points *pkt_rl and *dgram_rl at the rate limiters of
   conn's peer.  Leaves them as is if conn has no peer. */

void
quic_conn_rx_rl( fd_votor_tile_t *      ctx,
                 fd_slow_conn_t const * conn,
                 votor_rx_rl_t **       pkt_rl,
                 votor_rx_rl_t **       dgram_rl );

/* QUIC engine (fd_votor_quic.c) */

FD_FN_CONST ulong
votor_quic_ep_align( void );

FD_FN_PURE ulong
votor_quic_ep_footprint( votor_quic_limits_t const * lim,
                         int                         is_server );

/* votor_quic_ep_init creates an endpoint in mem.  opt_seed seeds the
   RNG, or is NULL to seed it securely. */

votor_quic_ep_t *
votor_quic_ep_init( void *                      mem,
                    votor_quic_limits_t const * lim,
                    int                         is_server,
                    int                         retry_enabled,
                    fd_tls_sign_t               signer,
                    uchar const                 identity_pubkey[ 32 ],
                    uchar const *               opt_seed,
                    long                        now );

/* votor_quic_conn_alloc creates a conn without a handshake.  Counts a
   rejection and returns NULL if none is available. */

fd_slow_conn_t *
votor_quic_conn_alloc( votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       long              now );

/* votor_quic_finalize_conn frees a conn and everything it holds, without
   notifying the peer. */

void
votor_quic_finalize_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn );

/* votor_quic_ep_close_conn sends CONNECTION_CLOSE and starts closing
   conn.  No-op if conn is already closing. */

void
votor_quic_ep_close_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          ulong             err_code,
                          int               is_app,
                          long              now );

/* votor_quic_ep_connect starts a handshake with a server, which fails
   unless the server holds the identity opt_pin_pubkey (if not NULL).
   Returns NULL if no conn is available. */

fd_slow_conn_t *
votor_quic_ep_connect( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       uchar const *     opt_pin_pubkey,
                       long              now );

/* votor_quic_ep_rx_pkt processes a 1-RTT datagram, decrypting it in
   place in buf.  Queues other datagrams for votor_quic_ep_service_lh.
   Returns the QoS tier of the datagram. */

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

/* votor_quic_ep_service_lh processes one queued datagram.  Returns 1 if
   there was one, 0 otherwise. */

int
votor_quic_ep_service_lh( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          long              now );

/* votor_quic_ep_service_timers rotates the Retry secret and handles
   expired conn timers.  Returns the number of timers handled. */

uint
votor_quic_ep_service_timers( fd_votor_tile_t * ctx,
                              votor_quic_ep_t * ep,
                              long              now );

/* votor_quic_ep_send_dgram sends data in a DATAGRAM frame.  Returns the
   number of the packet that carries it, or FD_SLOW_PN_NONE if conn
   cannot send it right now. */

ulong
votor_quic_ep_send_dgram( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          uchar const *     data,
                          ulong             sz,
                          long              now );

/* votor_quic_flush_qos_lh discards all queued datagrams. */

static inline void
votor_quic_flush_qos_lh( votor_quic_ep_t * ep ) {
  fd_slow_qos_t * qos = ep->qos;
  qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].head = qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].tail;
  qos->ring[ FD_SLOW_QOS_TIER_INITIAL   ].head = qos->ring[ FD_SLOW_QOS_TIER_INITIAL   ].tail;
}

/* votor_quic_ep_next_wakeup returns the time at which ep next needs
   service.  lh_ok is 1 if the caller can process queued datagrams. */

static inline long
votor_quic_ep_next_wakeup( votor_quic_ep_t const * ep,
                           int                     lh_ok ) {
  if( lh_ok && fd_slow_qos_has_pending_lh( ep->qos ) ) return 0L;
  return fd_wheel_next_deadline( &ep->wheel );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_votor_fd_votor_quic_private_h */
