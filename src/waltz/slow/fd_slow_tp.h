#ifndef HEADER_fd_src_waltz_slow_fd_slow_tp_h
#define HEADER_fd_src_waltz_slow_fd_slow_tp_h

/* fd_slow_tp.h -- QUIC v1 transport parameter encoding and decoding */

#include "fd_slow_base.h"

/* Transport Parameter wire IDs */

#define FD_SLOW_TP_ORIG_DCID                 (0x00UL)
#define FD_SLOW_TP_MAX_IDLE_TIMEOUT          (0x01UL)
#define FD_SLOW_TP_STATELESS_RESET_TOKEN     (0x02UL)
#define FD_SLOW_TP_MAX_UDP_PAYLOAD_SIZE      (0x03UL)
#define FD_SLOW_TP_INIT_MAX_DATA             (0x04UL)
#define FD_SLOW_TP_INIT_MAX_STREAM_BIDI_LOC  (0x05UL)
#define FD_SLOW_TP_INIT_MAX_STREAM_BIDI_REM  (0x06UL)
#define FD_SLOW_TP_INIT_MAX_STREAM_UNI       (0x07UL)
#define FD_SLOW_TP_INIT_MAX_STREAMS_BIDI     (0x08UL)
#define FD_SLOW_TP_INIT_MAX_STREAMS_UNI      (0x09UL)
#define FD_SLOW_TP_ACK_DELAY_EXPONENT        (0x0aUL)
#define FD_SLOW_TP_MAX_ACK_DELAY             (0x0bUL)
#define FD_SLOW_TP_DISABLE_ACTIVE_MIGRATION  (0x0cUL)
#define FD_SLOW_TP_PREFERRED_ADDRESS         (0x0dUL)
#define FD_SLOW_TP_ACTIVE_CID_LIMIT          (0x0eUL)
#define FD_SLOW_TP_INIT_SCID                 (0x0fUL)
#define FD_SLOW_TP_RETRY_SCID                (0x10UL)
#define FD_SLOW_TP_MAX_DATAGRAM_FRAME_SIZE   (0x20UL) /* RFC 9221 */

/* Presence bitmask flags in fd_slow_tp_t.present_mask */

#define FD_SLOW_TP_BIT_ORIG_DCID                (1U <<  0)
#define FD_SLOW_TP_BIT_MAX_IDLE_TIMEOUT         (1U <<  1)
#define FD_SLOW_TP_BIT_STATELESS_RESET_TOKEN    (1U <<  2)
#define FD_SLOW_TP_BIT_MAX_UDP_PAYLOAD_SIZE     (1U <<  3)
#define FD_SLOW_TP_BIT_INIT_MAX_DATA            (1U <<  4)
#define FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_LOC (1U <<  5)
#define FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_REM (1U <<  6)
#define FD_SLOW_TP_BIT_INIT_MAX_STREAM_UNI      (1U <<  7)
#define FD_SLOW_TP_BIT_INIT_MAX_STREAMS_BIDI    (1U <<  8)
#define FD_SLOW_TP_BIT_INIT_MAX_STREAMS_UNI     (1U <<  9)
#define FD_SLOW_TP_BIT_ACK_DELAY_EXPONENT       (1U << 10)
#define FD_SLOW_TP_BIT_MAX_ACK_DELAY            (1U << 11)
#define FD_SLOW_TP_BIT_DISABLE_ACTIVE_MIGRATION (1U << 12)
#define FD_SLOW_TP_BIT_PREFERRED_ADDRESS        (1U << 13)
#define FD_SLOW_TP_BIT_ACTIVE_CID_LIMIT         (1U << 14)
#define FD_SLOW_TP_BIT_INIT_SCID                (1U << 15)
#define FD_SLOW_TP_BIT_RETRY_SCID               (1U << 16)
#define FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE  (1U << 17)

/* RFC 9000 §18.2 defaults & bounds */

#define FD_SLOW_TP_DEFAULT_MAX_UDP_PAYLOAD_SIZE (65527UL)
#define FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT   (3UL)
#define FD_SLOW_TP_DEFAULT_MAX_ACK_DELAY        (25UL)    /* ms */
#define FD_SLOW_TP_DEFAULT_ACTIVE_CID_LIMIT     (2UL)

struct fd_slow_tp {
  uint          present_mask;

  fd_slow_cid_t orig_dcid;
  fd_slow_cid_t init_scid;
  fd_slow_cid_t retry_scid;
  uchar         stateless_reset_token[ 16 ];

  ulong         max_idle_timeout;           /* ms (0 = disabled) */
  ulong         max_udp_payload_size;       /* >= 1200, default 65527 */
  ulong         initial_max_data;
  ulong         initial_max_stream_data_bidi_local;
  ulong         initial_max_stream_data_bidi_remote;
  ulong         initial_max_stream_data_uni;
  ulong         initial_max_streams_bidi;   /* <= 2^60 */
  ulong         initial_max_streams_uni;    /* <= 2^60 */
  ulong         ack_delay_exponent;         /* <= 20, default 3 */
  ulong         max_ack_delay;              /* < 16384 ms, default 25 */
  ulong         active_connection_id_limit; /* >= 2, default 2 */
  ulong         max_datagram_frame_size;    /* RFC 9221 (0 = disabled) */
  uchar         disable_active_migration;   /* 1 if present */
};

typedef struct fd_slow_tp fd_slow_tp_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_tp_init_defaults initializes *tp with RFC 9000 §18.2 default
   values and present_mask = 0. */

void
fd_slow_tp_init_defaults( fd_slow_tp_t * tp );

/* fd_slow_tp_dec decodes QUIC transport parameters from buf[0..sz)
   into *out, enforcing RFC 9000 duplicate, role, and numeric bounds
   while skipping unknown IDs.  Returns FD_SLOW_ERR_NO_ERROR or
   FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR. */

int
fd_slow_tp_dec( fd_slow_tp_t * out,
                uchar const *  buf,
                ulong          sz,
                int            peer_is_server );

/* fd_slow_tp_enc encodes all parameters marked in tp->present_mask into
   out[0..out_max).  Validates server-only parameters when !is_server
   and RFC 9000 §18.2 bounds.  Returns bytes written, or 0 on error or
   insufficient space. */

ulong
fd_slow_tp_enc( uchar *              out,
                ulong                out_max,
                fd_slow_tp_t const * tp,
                int                  is_server );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_tp_h */
