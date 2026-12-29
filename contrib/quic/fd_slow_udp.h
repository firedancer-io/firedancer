#ifndef HEADER_fd_contrib_quic_fd_slow_udp_h
#define HEADER_fd_contrib_quic_fd_slow_udp_h

/* fd_slow_udp.h -- Shared UDP loopback driver for QUIC compat harnesses

   Wraps fd_slow connection, handshake, timer, Retry, and QoS state in a
   single endpoint driven either over a non-blocking IPv4 UDP socket or
   via caller-supplied packet callbacks.  Intended for the Rust, Agave,
   and Go compatibility test harnesses. */

#include <firedancer/util/fd_util_base.h>

#define FD_SLOW_UDP_ROLE_CLIENT      (0)
#define FD_SLOW_UDP_ROLE_SERVER      (1)

#define FD_SLOW_UDP_CONN_INVALID     (0U)
#define FD_SLOW_UDP_CONN_HANDSHAKING (1U)
#define FD_SLOW_UDP_CONN_ACTIVE      (2U)
#define FD_SLOW_UDP_CONN_CLOSING     (3U)
#define FD_SLOW_UDP_CONN_DRAINING    (4U)
#define FD_SLOW_UDP_CONN_DEAD        (5U)
#define FD_SLOW_UDP_IDX_NULL         (0xffffffffU)

typedef struct fd_slow_udp fd_slow_udp_t;

typedef void
(*fd_slow_udp_stream_rx_fn)( void *        ctx,
                             uint          conn_idx,
                             ulong         stream_id,
                             ulong         off,
                             uchar const * data,
                             ulong         data_sz,
                             int           fin );

typedef void
(*fd_slow_udp_tx_fn)( void *        ctx,
                      uint          src_ip4,
                      ushort        src_port,
                      uint          dst_ip4,
                      ushort        dst_port,
                      uchar const * data,
                      ulong         data_sz );

struct fd_slow_udp_cfg {
  int                      role;              /* FD_SLOW_UDP_ROLE_{CLIENT,SERVER} */
  int                      retry;             /* server Retry toggle (0 or 1) */
  uint                     bind_ip4;          /* net byte order (0 uses 127.0.0.1) */
  ushort                   bind_port;         /* host byte order (0 uses ephemeral) */
  uint                     conn_cnt;          /* 0 uses 16 */
  uint                     handshake_cnt;     /* 0 uses 16 */
  uint                     inflight_page_cnt; /* 0 uses 256 */
  long                     idle_timeout_ns;   /* 0 uses 10 s */
  char const *             alpn;              /* NULL uses "solana-tpu" */
  char const *             pcap_path;         /* NULL or "" disables pcapng */
  ulong                    seed;              /* 0 uses deterministic default */
  fd_slow_udp_stream_rx_fn stream_rx_fn;
  void *                   stream_rx_ctx;
  fd_slow_udp_tx_fn        tx_fn;             /* non-NULL uses raw loopback (no socket) */
  void *                   tx_ctx;
};
typedef struct fd_slow_udp_cfg fd_slow_udp_cfg_t;

struct fd_slow_udp_metrics {
  ulong conn_created_cnt;
  ulong conn_active_cnt;
  ulong conn_closed_cnt;
  ulong conn_retry_cnt;
  ulong conn_err_retry_fail_cnt;
  ulong hs_created_cnt;
  ulong hs_err_alloc_fail_cnt;
  ulong stream_rx_cnt;
  ulong stream_rx_bytes;
  ulong pkt_rx_cnt;
  ulong pkt_rx_bytes;
  ulong pkt_tx_cnt;
  ulong pkt_tx_bytes;
};
typedef struct fd_slow_udp_metrics fd_slow_udp_metrics_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_udp_create allocates and initializes a QUIC endpoint from
   *cfg at timestamp now.  Returns the new endpoint on success, or NULL
   if *cfg is invalid or socket or memory setup fails. */

fd_slow_udp_t *
fd_slow_udp_create( fd_slow_udp_cfg_t const * cfg,
                    long                      now );

/* fd_slow_udp_destroy tears down *ep, closes any open UDP socket and
   pcapng file, zeroizes secret key material, and frees all memory. */

void
fd_slow_udp_destroy( fd_slow_udp_t * ep );

/* fd_slow_udp_local_port returns the bound local UDP port of *ep in
   host byte order, or 0 if ep is NULL. */

ushort
fd_slow_udp_local_port( fd_slow_udp_t const * ep );

/* fd_slow_udp_local_ip4 returns the bound local IPv4 address of *ep in
   network byte order, or 0 if ep is NULL. */

uint
fd_slow_udp_local_ip4( fd_slow_udp_t const * ep );

/* fd_slow_udp_identity_pubkey copies the 32-byte Ed25519 TLS identity
   public key of *ep into out_pubkey. */

void
fd_slow_udp_identity_pubkey( fd_slow_udp_t const * ep,
                             uchar                 out_pubkey[ 32 ] );

/* fd_slow_udp_metrics copies the cumulative counters of *ep into
   *out. */

void
fd_slow_udp_metrics( fd_slow_udp_t const *   ep,
                     fd_slow_udp_metrics_t * out );

/* fd_slow_udp_rx_pkt ingests a single UDP datagram addressed from
   (src_ip4, src_port) to (dst_ip4, dst_port) at timestamp now. */

void
fd_slow_udp_rx_pkt( fd_slow_udp_t * ep,
                    uint            src_ip4,
                    ushort          src_port,
                    uint            dst_ip4,
                    ushort          dst_port,
                    uchar const *   buf,
                    ulong           sz,
                    long            now );

/* fd_slow_udp_service drains pending socket datagrams, deferred
   handshake packets, and expired timers on *ep at timestamp now. */

void
fd_slow_udp_service( fd_slow_udp_t * ep,
                     long            now );

/* fd_slow_udp_connect initiates a client QUIC connection from *ep to
   (peer_ip4, peer_port) at timestamp now.  Returns the connection slot
   index on success, or FD_SLOW_UDP_IDX_NULL on failure. */

uint
fd_slow_udp_connect( fd_slow_udp_t * ep,
                     uint            peer_ip4,
                     ushort          peer_port,
                     long            now );

/* fd_slow_udp_conn_state returns the FD_SLOW_UDP_CONN_* state of
   connection slot conn_idx on *ep, or FD_SLOW_UDP_CONN_INVALID if
   out of range. */

uint
fd_slow_udp_conn_state( fd_slow_udp_t const * ep,
                        uint                  conn_idx );

/* fd_slow_udp_send_uni_stream sends a single-packet unidirectional
   stream on connection conn_idx at timestamp now.  Returns 0 on
   success, or a negative error code on failure. */

int
fd_slow_udp_send_uni_stream( fd_slow_udp_t * ep,
                             uint            conn_idx,
                             uchar const *   data,
                             ulong           data_sz,
                             int             fin,
                             long            now );

/* fd_slow_udp_close_conn transmits CONNECTION_CLOSE with err_code on
   connection conn_idx and enters the closing state at timestamp now. */

void
fd_slow_udp_close_conn( fd_slow_udp_t * ep,
                        uint            conn_idx,
                        ulong           err_code,
                        int             is_app,
                        long            now );

FD_PROTOTYPES_END

#endif /* HEADER_fd_contrib_quic_fd_slow_udp_h */
