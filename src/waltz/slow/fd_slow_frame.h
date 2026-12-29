#ifndef HEADER_fd_src_waltz_slow_fd_slow_frame_h
#define HEADER_fd_src_waltz_slow_fd_slow_frame_h

/* fd_slow_frame.h -- QUIC v1 and RFC 9221 frame parsing and encoding */

#include "fd_slow_base.h"

#define FD_SLOW_FRAME_ACK_RANGE_MAX (64UL)  /* Max decoded ACK ranges per ACK frame */
#define FD_SLOW_FRAME_CNT_MAX       (64UL)  /* Max non-PADDING frames per packet */
#define FD_SLOW_FRAME_ACK_CNT_MAX   ( 2U )  /* Max ACK frames per packet */

/* Canonicalized QUIC frame types */

#define FD_SLOW_FRAME_PADDING              (0x00U)
#define FD_SLOW_FRAME_PING                 (0x01U)
#define FD_SLOW_FRAME_ACK                  (0x02U) /* covers 0x02 & 0x03 (has_ecn) */
#define FD_SLOW_FRAME_RESET_STREAM         (0x04U)
#define FD_SLOW_FRAME_STOP_SENDING         (0x05U)
#define FD_SLOW_FRAME_CRYPTO               (0x06U)
#define FD_SLOW_FRAME_NEW_TOKEN            (0x07U)
#define FD_SLOW_FRAME_STREAM               (0x08U) /* covers 0x08..0x0f */
#define FD_SLOW_FRAME_MAX_DATA             (0x10U)
#define FD_SLOW_FRAME_MAX_STREAM_DATA      (0x11U)
#define FD_SLOW_FRAME_MAX_STREAMS_BIDI     (0x12U)
#define FD_SLOW_FRAME_MAX_STREAMS_UNI      (0x13U)
#define FD_SLOW_FRAME_DATA_BLOCKED         (0x14U)
#define FD_SLOW_FRAME_STREAM_DATA_BLOCKED  (0x15U)
#define FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI (0x16U)
#define FD_SLOW_FRAME_STREAMS_BLOCKED_UNI  (0x17U)
#define FD_SLOW_FRAME_NEW_CID              (0x18U)
#define FD_SLOW_FRAME_RETIRE_CID           (0x19U)
#define FD_SLOW_FRAME_PATH_CHALLENGE       (0x1aU)
#define FD_SLOW_FRAME_PATH_RESPONSE        (0x1bU)
#define FD_SLOW_FRAME_CONN_CLOSE_QUIC      (0x1cU)
#define FD_SLOW_FRAME_CONN_CLOSE_APP       (0x1dU)
#define FD_SLOW_FRAME_HANDSHAKE_DONE       (0x1eU)
#define FD_SLOW_FRAME_DATAGRAM             (0x30U) /* covers 0x30 & 0x31 (RFC 9221) */

/* fd_slow_frame_ack_t is a decoded QUIC ACK frame. */

struct fd_slow_frame_ack {
  ulong         largest_acked;
  ulong         ack_delay;
  ulong         range_cnt;   /* number of additional (gap, len) ranges */
  ulong         first_range;
  uchar const * ranges_ptr;  /* wire bytes for additional ranges */
  ulong         ranges_sz;
  ulong         ect0;
  ulong         ect1;
  ulong         ecn_ce;
  uchar         has_ecn;     /* 1 if ect0, ect1, and ecn_ce were sent */
};

typedef struct fd_slow_frame_ack fd_slow_frame_ack_t;

/* fd_slow_frame_t is a decoded QUIC frame. */

struct fd_slow_frame {
  uchar type; /* FD_SLOW_FRAME_* */
  union {
    struct {
      ulong sz; /* coalesced contiguous PADDING bytes */
    } padding;

    fd_slow_frame_ack_t ack;

    struct {
      ulong stream_id;
      ulong app_err_code;
      ulong final_size;
    } reset_stream;

    struct {
      ulong stream_id;
      ulong app_err_code;
    } stop_sending;

    struct {
      ulong         off;
      ulong         sz;
      uchar const * data;
    } crypto;

    struct {
      ulong         sz;
      uchar const * token;
    } new_token;

    struct {
      ulong         stream_id;
      ulong         off;
      ulong         sz;
      uchar const * data;
      uchar         fin;
    } stream;

    struct {
      ulong max_data;
    } max_data;

    struct {
      ulong stream_id;
      ulong max_stream_data;
    } max_stream_data;

    struct {
      ulong max_streams;
    } max_streams;

    struct {
      ulong         seq;
      ulong         retire_prior_to;
      fd_slow_cid_t cid;
      uchar         reset_token[ 16 ];
    } new_cid;

    struct {
      ulong seq;
    } retire_cid;

    struct {
      uchar data[ 8 ];
    } path; /* PATH_CHALLENGE and PATH_RESPONSE */

    struct {
      ulong         err_code;
      ulong         frame_type; /* valid only for CONN_CLOSE_QUIC */
      ulong         reason_sz;
      uchar const * reason;
    } conn_close;

    struct {
      ulong         sz;      /* payload bytes */
      uchar const * data;
      ulong         wire_sz; /* includes type and optional length (RFC 9221 Section 3) */
    } dgram;
  };
};

typedef struct fd_slow_frame fd_slow_frame_t;

/* fd_slow_ack_range_iter_t iterates descending [lo, hi] ACK ranges. */

struct fd_slow_ack_range_iter {
  uchar const * ptr;        /* wire bytes after the range [lo, hi] */
  ulong         rem_sz;
  ulong         rem_ranges; /* ranges left to yield, including [lo, hi] */
  ulong         lo;
  ulong         hi;
};

typedef struct fd_slow_ack_range_iter fd_slow_ack_range_iter_t;

/* Packet-level frame iterator enforcing non-empty packet & frame cap */

struct fd_slow_frame_iter {
  uchar const * buf;
  ulong         sz;
  ulong         off;
  uint          frame_cnt;       /* non-PADDING frames decoded so far */
  uint          total_frame_cnt; /* including PADDING */
  uint          ack_cnt;         /* ACK frames decoded so far */
  uint          max_frames;      /* default FD_SLOW_FRAME_CNT_MAX */
  uint          enc_level;       /* FD_SLOW_ENC_* */
  uint          err;             /* FD_SLOW_ERR_* on failure */
};

typedef struct fd_slow_frame_iter fd_slow_frame_iter_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_frame_is_ack_eliciting returns 1 if the frame type is
   ACK-eliciting per RFC 9000 Section 13.2, and 0 otherwise. */

FD_FN_CONST static inline int
fd_slow_frame_is_ack_eliciting( uchar type ) {
  /* Non-ACK-eliciting types: PADDING(0), ACK(2), CONN_CLOSE_QUIC(0x1c),
     CONN_CLOSE_APP(0x1d). */
  ulong const non_ae_mask = (1UL << FD_SLOW_FRAME_PADDING)
                          | (1UL << FD_SLOW_FRAME_ACK)
                          | (1UL << FD_SLOW_FRAME_CONN_CLOSE_QUIC)
                          | (1UL << FD_SLOW_FRAME_CONN_CLOSE_APP);
  return (int)( type >= 64U || !((non_ae_mask >> type) & 1UL) );
}

/* fd_slow_frame_dec decodes one QUIC frame from buf at enc_level,
   coalescing contiguous PADDING bytes.  Returns bytes consumed, or 0 on
   error (out is undefined).  Sets *err_out to FD_SLOW_ERR_*. */

ulong
fd_slow_frame_dec( fd_slow_frame_t * out,
                   uchar const *     buf,
                   ulong             sz,
                   uint              enc_level,
                   uint *            err_out );

/* fd_slow_ack_range_dec decodes the (gap, length) pair of an additional
   ACK range from buf.  On entry, *lo is the smallest packet number of
   the preceding range.  Sets [*lo, *hi] to the decoded range and returns
   bytes consumed, or returns 0 if malformed. */

static inline ulong
fd_slow_ack_range_dec( uchar const * buf,
                       ulong         sz,
                       ulong *       lo,
                       ulong *       hi ) {
  ulong gap = 0UL;
  ulong len = 0UL;
  ulong n0  = fd_slow_varint_dec( buf, sz, &gap );
  if( FD_UNLIKELY( !n0 ) ) return 0UL;
  ulong n1  = fd_slow_varint_dec( buf + n0, sz - n0, &len );
  if( FD_UNLIKELY( !n1 ) ) return 0UL;
  if( FD_UNLIKELY( gap + len + 2UL > *lo ) ) return 0UL;
  *hi = *lo - gap - 2UL;
  *lo = *hi - len;
  return n0 + n1;
}

/* fd_slow_ack_range_iter_init initializes an iterator over the
   descending packet number ranges of a validated ACK frame, capped at
   max_ranges additional ranges. */

static inline void
fd_slow_ack_range_iter_init( fd_slow_ack_range_iter_t *  iter,
                             fd_slow_frame_ack_t const * ack,
                             ulong                       max_ranges ) {
  __CPROVER_assert( ack->first_range <= ack->largest_acked, "validated ACK first_range <= largest_acked" );
  max_ranges       = fd_ulong_min( max_ranges, FD_SLOW_FRAME_ACK_RANGE_MAX - 1UL );
  iter->ptr        = ack->ranges_ptr;
  iter->rem_sz     = ack->ranges_sz;
  iter->rem_ranges = 1UL + fd_ulong_min( ack->range_cnt, max_ranges );
  iter->lo         = ack->largest_acked - ack->first_range;
  iter->hi         = ack->largest_acked;
}

/* fd_slow_ack_range_iter_next yields the next descending packet number
   range into out_lo and out_hi.  Returns 1 if a range was yielded, or 0
   when done. */

static inline int
fd_slow_ack_range_iter_next( fd_slow_ack_range_iter_t * iter,
                             ulong *                    out_lo,
                             ulong *                    out_hi ) {
  if( !iter->rem_ranges ) return 0;
  *out_lo = iter->lo;
  *out_hi = iter->hi;
  if( --iter->rem_ranges ) {
    ulong n = fd_slow_ack_range_dec( iter->ptr, iter->rem_sz, &iter->lo, &iter->hi );
    if( FD_UNLIKELY( !n ) ) iter->rem_ranges = 0UL;
    iter->ptr    += n;
    iter->rem_sz -= n;
  }
  return 1;
}

/* fd_slow_frame_iter_init initializes a packet-level frame iterator
   over buf at enc_level with a cap of max_frames non-PADDING frames per
   packet (0 selects FD_SLOW_FRAME_CNT_MAX). */

static inline void
fd_slow_frame_iter_init( fd_slow_frame_iter_t * iter,
                         uchar const *          buf,
                         ulong                  sz,
                         uint                   enc_level,
                         uint                   max_frames ) {
  *iter = (fd_slow_frame_iter_t) {
    .buf        = buf,
    .sz         = sz,
    .max_frames = max_frames ? max_frames : (uint)FD_SLOW_FRAME_CNT_MAX,
    .enc_level  = enc_level
  };
}

/* fd_slow_frame_iter_next decodes the next frame while enforcing
   non-empty packets and the frame caps.  Returns 1 if a frame was
   decoded, 0 at end of packet, or -1 on error (sets iter->err). */

static inline int
fd_slow_frame_iter_next( fd_slow_frame_iter_t * iter,
                         fd_slow_frame_t *      out ) {
  if( iter->off >= iter->sz ) {
    if( FD_LIKELY( iter->sz ) ) return 0;
    iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return -1;
  }

  uint  err; /* local so that iter can live in registers */
  ulong n = fd_slow_frame_dec( out, iter->buf + iter->off, iter->sz - iter->off, iter->enc_level, &err );
  if( FD_UNLIKELY( !n ) ) {
    iter->err = err;
    return -1;
  }

  iter->off += n;
  iter->total_frame_cnt++;
  iter->frame_cnt += (uint)( out->type != FD_SLOW_FRAME_PADDING );
  iter->ack_cnt   += (uint)( out->type == FD_SLOW_FRAME_ACK );
  if( FD_UNLIKELY( (ulong)iter->total_frame_cnt > 2UL*(ulong)iter->max_frames ||
                   iter->frame_cnt > iter->max_frames                         ||
                   iter->ack_cnt   > FD_SLOW_FRAME_ACK_CNT_MAX ) ) {
    iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return -1;
  }
  return 1;
}

/* Frame Encoders */

/* fd_slow_enc_ping encodes a PING frame into out.  Returns bytes
   written, or 0 on insufficient space. */

ulong
fd_slow_enc_ping( uchar * out,
                  ulong   out_max );

/* fd_slow_enc_crypto encodes a CRYPTO frame into out.  Returns bytes
   written, or 0 on error. */

ulong
fd_slow_enc_crypto( uchar *       out,
                    ulong         out_max,
                    ulong         off,
                    uchar const * data,
                    ulong         data_sz );

/* fd_slow_enc_stream encodes a STREAM frame into out.  Returns bytes
   written, or 0 on error. */

ulong
fd_slow_enc_stream( uchar *       out,
                    ulong         out_max,
                    ulong         stream_id,
                    ulong         off,
                    uchar const * data,
                    ulong         data_sz,
                    int           fin,
                    int           with_len );

/* fd_slow_enc_retire_cid encodes a RETIRE_CONNECTION_ID frame into out.
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_retire_cid( uchar * out,
                        ulong   out_max,
                        ulong   seq );

/* fd_slow_enc_path_response encodes a PATH_RESPONSE frame into out.
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_path_response( uchar *     out,
                           ulong       out_max,
                           uchar const data[ 8 ] );

/* fd_slow_enc_conn_close_quic encodes a QUIC transport CONNECTION_CLOSE
   frame into out.  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_conn_close_quic( uchar *       out,
                             ulong         out_max,
                             ulong         err_code,
                             ulong         frame_type,
                             uchar const * reason,
                             ulong         reason_sz );

/* fd_slow_enc_conn_close_app encodes an application CONNECTION_CLOSE
   frame into out.  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_conn_close_app( uchar *       out,
                            ulong         out_max,
                            ulong         err_code,
                            uchar const * reason,
                            ulong         reason_sz );

/* fd_slow_enc_hs_done encodes a HANDSHAKE_DONE frame into out.  Returns
   bytes written, or 0 on insufficient space. */

ulong
fd_slow_enc_hs_done( uchar * out,
                     ulong   out_max );

/* fd_slow_enc_dgram encodes an RFC 9221 DATAGRAM frame into out.
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_dgram( uchar *       out,
                   ulong         out_max,
                   uchar const * data,
                   ulong         data_sz,
                   int           with_len );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_frame_h */
