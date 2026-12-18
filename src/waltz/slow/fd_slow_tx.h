#ifndef HEADER_fd_src_waltz_slow_fd_slow_tx_h
#define HEADER_fd_src_waltz_slow_fd_slow_tx_h

/* fd_slow_tx.h -- Direct-buffer QUIC v1 and RFC 9221 packet builder

   Encodes headers and frames directly into caller-owned TX buffers,
   backpatching Long Header Length fields in-place and applying AEAD and
   header protection on finish.  Enforces RFC 9000/9001 padding,
   anti-amplification, close-level, and TX AEAD key-update limits. */

#include "fd_slow_conn.h"
#include "fd_slow_crypto.h"

/* In-progress QUIC packet builder (supports coalescing in one datagram) */

struct fd_slow_tx_pkt {
  uchar *         buf;
  ulong           buf_max;        /* max encrypted size including 16B tag */
  ulong           hdr_sz;         /* unprotected header length */
  ulong           pktnum_off;     /* offset of PN field from buf */
  ulong           len_field_off;  /* offset of 2B Length varint (Long Hdr) */
  ulong           payload_off;    /* current write cursor (>= hdr_sz) */
  ulong           pktnum;
  uint            pn_len              : 3; /* 1..4 */
  uint            enc_level           : 2; /* FD_SLOW_ENC_{INITIAL,HANDSHAKE,APP} */
  uint            ack_eliciting       : 1;
  uint            in_flight           : 1;
  uint            has_unbounded_frame : 1; /* with_len==0 STREAM/DATAGRAM at end */
  fd_slow_key_t * key;
  ulong *         tx_pn_ptr;      /* incremented on successful finish */
};

typedef struct fd_slow_tx_pkt fd_slow_tx_pkt_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_tx_pkt_begin initializes a packet builder at buf[0..buf_max)
   for conn at enc_level (Initial, Handshake, or App).  Writes the
   unprotected QUIC header directly into buf.
   Returns 1 on success, 0 if keys unavailable, PN/AEAD limit reached,
   or buf_max is too small. */

int
fd_slow_tx_pkt_begin( fd_slow_tx_pkt_t * pkt,
                      uchar *            buf,
                      ulong              buf_max,
                      fd_slow_conn_t *   conn,
                      fd_slow_hs_t *     hs,
                      uint               enc_level );

/* fd_slow_tx_1rtt_begin starts a 1-RTT packet into buf, initiating a
   key update near the AEAD confidentiality limit.  Returns 1 on success
   or 0 if keys are unavailable or an AEAD or packet-number limit hit. */

int
fd_slow_tx_1rtt_begin( fd_slow_tx_pkt_t * pkt,
                       uchar *            buf,
                       ulong              buf_max,
                       fd_slow_conn_t *   conn,
                       long               now );

/* fd_slow_tx_pkt_rem returns the maximum frame bytes that can still be
   appended to pkt (reserving 16 bytes for the AEAD MAC tag). */

FD_FN_PURE static inline ulong
fd_slow_tx_pkt_rem( fd_slow_tx_pkt_t const * pkt ) {
  if( FD_UNLIKELY( !pkt || pkt->buf_max < pkt->payload_off + FD_SLOW_TAG_SZ ) ) return 0UL;
  return pkt->buf_max - pkt->payload_off - FD_SLOW_TAG_SZ;
}

/* fd_slow_tx_pkt_payload_sz returns the frame bytes appended so far. */

FD_FN_PURE static inline ulong
fd_slow_tx_pkt_payload_sz( fd_slow_tx_pkt_t const * pkt ) {
  return pkt ? (pkt->payload_off - pkt->hdr_sz) : 0UL;
}

/* Frame append helpers ***********************************************/

/* fd_slow_tx_pkt_ack appends an ACK frame encoded from ack into pkt.
   Returns frame bytes written, or 0 if no room or nothing to ACK. */

ulong
fd_slow_tx_pkt_ack( fd_slow_tx_pkt_t *    pkt,
                    fd_slow_ack_t const * ack,
                    long                  now,
                    uint                  ack_delay_exp,
                    uint                  max_ranges );

/* fd_slow_tx_pkt_crypto appends a CRYPTO frame into pkt.  Returns frame
   bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_crypto( fd_slow_tx_pkt_t * pkt,
                       ulong              off,
                       uchar const *      data,
                       ulong              data_sz );

/* fd_slow_tx_pkt_stream appends a STREAM frame into pkt.  Returns frame
   bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_stream( fd_slow_tx_pkt_t * pkt,
                       ulong              stream_id,
                       ulong              off,
                       uchar const *      data,
                       ulong              data_sz,
                       int                fin,
                       int                with_len );

/* fd_slow_tx_pkt_dgram appends an RFC 9221 DATAGRAM frame into pkt.
   Returns frame bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_dgram( fd_slow_tx_pkt_t * pkt,
                      uchar const *      data,
                      ulong              data_sz,
                      int                with_len );

/* fd_slow_tx_pkt_max_data appends a MAX_DATA frame into pkt.  Returns
   frame bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_max_data( fd_slow_tx_pkt_t * pkt,
                         ulong              max_data );

/* fd_slow_tx_pkt_max_streams_uni appends a unidirectional MAX_STREAMS
   frame into pkt.  Returns frame bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_max_streams_uni( fd_slow_tx_pkt_t * pkt,
                                ulong              max_streams );

/* fd_slow_tx_pkt_hs_done appends a HANDSHAKE_DONE frame into pkt.
   Returns frame bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_hs_done( fd_slow_tx_pkt_t * pkt );

/* fd_slow_tx_pkt_ping appends a PING frame into pkt.  Returns frame
   bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_ping( fd_slow_tx_pkt_t * pkt );

/* fd_slow_tx_pkt_path_response appends a PATH_RESPONSE frame into pkt.
   Returns frame bytes written, or 0 if no room. */

ulong
fd_slow_tx_pkt_path_response( fd_slow_tx_pkt_t * pkt,
                              uchar const        data[ 8 ] );

/* fd_slow_tx_pkt_conn_close appends a transport or application
   CONNECTION_CLOSE frame into pkt.  Returns frame bytes written, or 0
   if no room or disallowed at the packet's encryption level. */

ulong
fd_slow_tx_pkt_conn_close( fd_slow_tx_pkt_t * pkt,
                           ulong              err_code,
                           ulong              frame_type,
                           int                is_app );

/* fd_slow_tx_pkt_finish pads pkt to meet RFC 9001 HP sample size and
   min_total_sz, backpatches Long Header Length, encrypts in-place, and
   advances *pkt->tx_pn_ptr.  Returns encrypted size, or 0 on failure. */

ulong
fd_slow_tx_pkt_finish( fd_slow_tx_pkt_t * pkt,
                       ulong              min_total_sz );

/* fd_slow_tx_1rtt_finish finishes and encrypts a 1-RTT packet with no
   minimum datagram padding.  Returns encrypted size, or 0 on failure. */

static inline ulong
fd_slow_tx_1rtt_finish( fd_slow_tx_pkt_t * pkt ) {
  return fd_slow_tx_pkt_finish( pkt, 0UL );
}

/* Direct caller-buffer TX helpers ************************************/

/* fd_slow_hs_tx_pkt builds one pending Initial or Handshake packet into
   buf, enforcing anti-amplification, 1200-byte client Initial padding,
   and inflight tracking.  Returns encrypted byte count, or 0UL. */

ulong
fd_slow_hs_tx_pkt( fd_slow_conn_t *          conn,
                   fd_slow_hs_t *            hs,
                   uchar *                   buf,
                   ulong                     buf_max,
                   fd_slow_inflight_page_t * inflight_pool,
                   uint                      max_inflight_pages,
                   long                      now,
                   int *                     out_amp_blocked );

/* fd_slow_tx_1rtt_ctrl builds 1 1-RTT control packet into caller's
   buf[0..buf_max) if any control frame is pending (ACK, HANDSHAKE_DONE,
   MAX_DATA, MAX_STREAMS_UNI, PATH_RESPONSE, PING).  Clears sent flags,
   records inflight if ack-eliciting (when inflight_pool != NULL), and
   returns encrypted byte count (or 0UL if nothing pending). */

ulong
fd_slow_tx_1rtt_ctrl( fd_slow_conn_t *          conn,
                      uchar *                   buf,
                      ulong                     buf_max,
                      fd_slow_inflight_page_t * inflight_pool,
                      uint                      max_inflight_pages,
                      long                      now );

/* fd_slow_tx_conn_close builds 1 CONNECTION_CLOSE packet at the highest
   available encryption level into caller's buf[0..buf_max), respecting
   RFC 9000 §12.5 (no APP_CLOSE before 1-RTT), RFC 9000 §8.1 3x server
   budget, and RFC 9000 §14.1 1200B client Initial padding.
   Returns encrypted byte count (>0) or 0UL if unable to send. */

ulong
fd_slow_tx_conn_close( fd_slow_conn_t * conn,
                       fd_slow_hs_t *   hs,
                       uchar *          buf,
                       ulong            buf_max,
                       ulong            err_code,
                       ulong            frame_type,
                       int              is_app,
                       int *            out_amp_blocked );

/* fd_slow_tx_invalid_token builds a stateless server Initial
   CONNECTION_CLOSE(INVALID_TOKEN) packet into buf[0..buf_max) in
   response to an expired Retry token.  Returns byte count (>0) or 0UL. */

ulong
fd_slow_tx_invalid_token( uchar *                       buf,
                          ulong                         buf_max,
                          fd_slow_initial_pkt_t const * ipkt,
                          ulong                         server_scid );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_tx_h */
