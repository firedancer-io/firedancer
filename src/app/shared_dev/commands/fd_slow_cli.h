#ifndef HEADER_fd_src_app_shared_dev_commands_fd_slow_cli_h
#define HEADER_fd_src_app_shared_dev_commands_fd_slow_cli_h

/* fd_slow_cli.h -- Single-connection QUIC v1 client for dev commands

   Drives one outbound fd_slow connection with an ephemeral identity.
   The caller owns the UDP socket: it passes received datagrams to
   fd_slow_cli_rx, and sends the datagrams that the tx functions write
   into its buffers.  Lost stream data is not retransmitted.

   Timestamps are in nanoseconds and may use any clock, as long as all
   calls use the same one. */

#include "../../../waltz/slow/fd_slow_conn.h"
#include "../../../waltz/slow/fd_slow_tx.h"
#include "../../../ballet/sha512/fd_sha512.h"

#define FD_SLOW_CLI_INFLIGHT_PAGE_MAX (64U)
#define FD_SLOW_CLI_ACK_DELAY_NS      (  25000000L) /* 25 ms */
#define FD_SLOW_CLI_HS_TTL_NS         (5000000000L) /* 5 s */

/* FD_SLOW_CLI_STREAM_HDR_MAX is the max encoded size of a STREAM frame
   excluding its data. */

#define FD_SLOW_CLI_STREAM_HDR_MAX (25UL)

/* fd_slow_cli_t holds the client and its connection.  There is no
   connection while conn->state is FD_SLOW_CONN_STATE_INVALID. */

struct fd_slow_cli {
  fd_slow_conn_t  conn[ 1 ];
  fd_slow_hs_t    hs  [ 1 ];
  fd_slow_tls_t   tls [ 1 ];
  fd_chacha_rng_t rng [ 1 ];

  /* Ephemeral Ed25519 identity */
  fd_sha512_t sha512[ 1 ];
  uchar       public_key [ 32 ];
  uchar       private_key[ 32 ];

  /* CONNECTION_CLOSE waiting to be sent */
  int   close_pending;
  ulong close_err;
  ulong close_frame_type;

  /* Stream packets of the current or most recent connection */
  ulong stream_pkts_sent;
  ulong stream_pkts_acked;

  /* Memory for an fd_slow_inflight_pool (128 byte header, then pages) */
  fd_slow_inflight_page_t * inflight_pool;
  uchar inflight_mem[ 128UL + FD_SLOW_CLI_INFLIGHT_PAGE_MAX*sizeof(fd_slow_inflight_page_t) ]
        __attribute__((aligned(128)));
};

typedef struct fd_slow_cli fd_slow_cli_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_cli_init initializes cli with a random identity and the given
   ALPN protocol name.  Returns cli on success, or NULL on failure. */

fd_slow_cli_t *
fd_slow_cli_init( fd_slow_cli_t * cli,
                  char const *    alpn );

/* fd_slow_cli_fini drops any connection without notifying the peer and
   erases all key material. */

void
fd_slow_cli_fini( fd_slow_cli_t * cli );

/* fd_slow_cli_connect drops any connection and starts a new one to a
   peer (IP in network, port in host byte order).  Returns 0 or -1. */

int
fd_slow_cli_connect( fd_slow_cli_t * cli,
                     uint            peer_ip4,
                     ushort          peer_port,
                     long            now );

/* fd_slow_cli_close queues a CONNECTION_CLOSE with a transport error
   code and the frame type that caused it, or 0 if none. */

void
fd_slow_cli_close( fd_slow_cli_t * cli,
                   ulong           err_code,
                   ulong           frame_type );

/* fd_slow_cli_rx processes a UDP datagram, decrypting it in place. */

void
fd_slow_cli_rx( fd_slow_cli_t * cli,
                uchar *         dgram,
                ulong           dgram_sz,
                long            now );

/* fd_slow_cli_tx_next services timers and writes the next non-stream
   packet to dst.  Returns its size, or 0 if there is nothing to send. */

ulong
fd_slow_cli_tx_next( fd_slow_cli_t * cli,
                     uchar *         dst,
                     ulong           dst_max,
                     long            now );

/* fd_slow_cli_tx_stream writes a packet carrying encoded STREAM frames
   with data_sz total stream bytes to dst.  Each frame must have an
   explicit length, as an ACK frame may follow.  The caller must first
   check flow control and congestion control.  Returns the packet size,
   or 0 on failure. */

ulong
fd_slow_cli_tx_stream( fd_slow_cli_t * cli,
                       uchar const *   frames,
                       ulong           frames_sz,
                       ulong           data_sz,
                       uchar *         dst,
                       ulong           dst_max,
                       long            now );

/* fd_slow_cli_frame_max returns the max bytes of frames that fit in one
   packet.  Assumes the connection is active. */

FD_FN_PURE static inline ulong
fd_slow_cli_frame_max( fd_slow_cli_t const * cli ) {
  ulong hdr_max = 1UL + (ulong)cli->conn->peer_cid.len + 4UL;
  return cli->conn->peer_max_udp_payload - hdr_max - FD_SLOW_TAG_SZ;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_app_shared_dev_commands_fd_slow_cli_h */
