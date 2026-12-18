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
  uint          has_ecn : 1;
  uint          _rsvd   : 31;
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
      uint          fin   : 1;
      uint          _rsvd : 31;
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
      ulong seq;
      ulong retire_prior_to;
      uint  cid_len : 5;
      uint  _rsvd   : 27;
      uchar cid[ FD_SLOW_CID_SZ_MAX ];
      uchar reset_token[ 16 ];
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
      ulong         sz;
      uchar const * data;
    } dgram;
  };
};

typedef struct fd_slow_frame fd_slow_frame_t;

/* fd_slow_ack_range_iter_t iterates descending [lo, hi] ACK ranges. */

struct fd_slow_ack_range_iter {
  uchar const * ptr;
  ulong         rem_sz;
  ulong         rem_ranges;
  ulong         smallest;
  ulong         first_lo;
  ulong         first_hi;
  uint          emitted_first : 1;
  uint          _rsvd         : 31;
};

typedef struct fd_slow_ack_range_iter fd_slow_ack_range_iter_t;

/* fd_slow_ack_range_t is defined in fd_slow_base.h. */

/* Packet-level frame iterator enforcing non-empty packet & frame cap */

struct fd_slow_frame_iter {
  uchar const * buf;
  ulong         sz;
  ulong         off;
  uint          frame_cnt;       /* non-PADDING frames decoded so far */
  uint          total_frame_cnt; /* including PADDING */
  uint          max_frames;      /* default FD_SLOW_FRAME_CNT_MAX */
  uint          err       : 16;  /* FD_SLOW_ERR_* on failure */
  uint          enc_level : 3;   /* FD_SLOW_ENC_* (4 = invalid) */
  uint          ack_cnt   : 3;   /* ACK frames decoded so far */
  uint          _rsvd     : 10;
};

typedef struct fd_slow_frame_iter fd_slow_frame_iter_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_frame_is_ack_eliciting returns 1 iff frame type is
   ACK-eliciting per RFC 9000 Section 13.2. */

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

/* fd_slow_frame_dec decodes one QUIC frame from buf[0..sz) at
   enc_level, coalescing contiguous PADDING bytes.  Returns bytes
   consumed, or 0 on error with *err_out (if non-NULL) set. */

ulong
fd_slow_frame_dec( fd_slow_frame_t * out,
                   uchar const *     buf,
                   ulong             sz,
                   uint              enc_level,
                   uint *            err_out );

/* fd_slow_frame_dec_padded decodes one QUIC frame like
   fd_slow_frame_dec, requiring FD_SLOW_BUF_PAD readable bytes past
   buf + sz when sz > 0. */

ulong
fd_slow_frame_dec_padded( fd_slow_frame_t * out,
                          uchar const *     buf,
                          ulong             sz,
                          uint              enc_level,
                          uint *            err_out );

/* fd_slow_ack_range_iter_init initializes an iterator over descending
   [lo, hi] packet number ranges of a validated ACK frame, capped at
   max_ranges additional ranges. */

static inline void
fd_slow_ack_range_iter_init( fd_slow_ack_range_iter_t *  iter,
                             fd_slow_frame_ack_t const * ack,
                             ulong                       max_ranges ) {
  ulong addl_cap = FD_SLOW_FRAME_ACK_RANGE_MAX - 1UL;
  if( max_ranges > addl_cap ) max_ranges = addl_cap;
  ulong cap = ack->range_cnt < max_ranges ? ack->range_cnt : max_ranges;
  __CPROVER_assert( ack->first_range <= ack->largest_acked, "validated ACK first_range <= largest_acked" );
  ulong first_lo      = ack->largest_acked - ack->first_range;
  iter->ptr           = ack->ranges_ptr;
  iter->rem_sz        = ack->ranges_sz;
  iter->rem_ranges    = cap;
  iter->smallest      = first_lo;
  iter->first_lo      = first_lo;
  iter->first_hi      = ack->largest_acked;
  iter->emitted_first = 0U;
  iter->_rsvd         = 0U;
}

/* fd_slow_ack_range_iter_next yields the next descending [lo, hi]
   range.  Returns 1 if a range was yielded, 0 when done. */

static inline int
fd_slow_ack_range_iter_next( fd_slow_ack_range_iter_t * iter,
                             ulong *                    out_lo,
                             ulong *                    out_hi ) {
  if( !iter->emitted_first ) {
    iter->emitted_first = 1U;
    *out_lo = iter->first_lo;
    *out_hi = iter->first_hi;
    return 1;
  }
  if( !iter->rem_ranges ) return 0;

  ulong gap = 0UL;
  ulong len = 0UL;
  ulong n1  = fd_slow_varint_dec( iter->ptr, iter->rem_sz, &gap );
  if( FD_UNLIKELY( !n1 ) ) {
    iter->rem_ranges = 0UL;
    return 0;
  }
  iter->ptr    += n1;
  iter->rem_sz -= n1;

  ulong n2  = fd_slow_varint_dec( iter->ptr, iter->rem_sz, &len );
  if( FD_UNLIKELY( !n2 ) ) {
    iter->rem_ranges = 0UL;
    return 0;
  }
  iter->ptr    += n2;
  iter->rem_sz -= n2;

  if( FD_UNLIKELY( iter->smallest < 2UL || gap > iter->smallest - 2UL ) ) {
    iter->rem_ranges = 0UL;
    return 0;
  }
  ulong hi = iter->smallest - gap - 2UL;
  if( FD_UNLIKELY( len > hi ) ) {
    iter->rem_ranges = 0UL;
    return 0;
  }
  ulong lo = hi - len;
  iter->smallest = lo;
  iter->rem_ranges--;
  *out_lo = lo;
  *out_hi = hi;
  return 1;
}

/* fd_slow_frame_iter_init initializes a packet-level frame iterator
   over buf[0..sz) at enc_level with a per-packet cap of max_frames
   non-PADDING frames (0 uses FD_SLOW_FRAME_CNT_MAX). */

static inline void
fd_slow_frame_iter_init( fd_slow_frame_iter_t * iter,
                         uchar const *          buf,
                         ulong                  sz,
                         uint                   enc_level,
                         uint                   max_frames ) {
  iter->buf             = buf;
  iter->sz              = sz;
  iter->off             = 0UL;
  iter->frame_cnt       = 0U;
  iter->total_frame_cnt = 0U;
  iter->max_frames      = max_frames ? max_frames : (uint)FD_SLOW_FRAME_CNT_MAX;
  iter->err             = FD_SLOW_ERR_NO_ERROR;
  iter->enc_level       = (enc_level <= 3U) ? (enc_level & 7U) : 4U;
  iter->ack_cnt         = 0U;
  iter->_rsvd           = 0U;
}

/* fd_slow_frame_iter_next decodes the next frame in the packet.
   Returns 1 on valid frame, 0 when all bytes are consumed, or
   -1 on error (with iter->err set to FD_SLOW_ERR_*).  Rejects empty
   packets (sz == 0) with FD_SLOW_ERR_PROTOCOL_VIOLATION and enforces
   iter->max_frames non-PADDING frames per packet. */

static inline int
fd_slow_frame_iter_next( fd_slow_frame_iter_t * iter,
                         fd_slow_frame_t *      out ) {
  if( iter->off >= iter->sz ) {
    if( FD_UNLIKELY( !iter->total_frame_cnt ) ) {
      iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
      return -1;
    }
    return 0;
  }

  uint err = FD_SLOW_ERR_NO_ERROR;
  ulong n = fd_slow_frame_dec(
      out, iter->buf + iter->off, iter->sz - iter->off, (uint)iter->enc_level, &err );
  if( FD_UNLIKELY( !n ) ) {
    iter->err = err & 0xffffU;
    return -1;
  }

  iter->off += n;
  uint tot = iter->total_frame_cnt + 1U;
  iter->total_frame_cnt = tot;
  if( FD_UNLIKELY( (ulong)tot > (ulong)iter->max_frames * 2UL ) ) {
    iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return -1;
  }
  if( out->type != FD_SLOW_FRAME_PADDING ) {
    uint fc = iter->frame_cnt + 1U;
    iter->frame_cnt = fc;
    if( FD_UNLIKELY( fc > iter->max_frames ) ) {
      iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
      return -1;
    }
    if( FD_UNLIKELY( out->type == FD_SLOW_FRAME_ACK ) ) {
      uint ac = iter->ack_cnt + 1U;
      if( FD_UNLIKELY( ac > FD_SLOW_FRAME_ACK_CNT_MAX ) ) {
        iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
        return -1;
      }
      iter->ack_cnt = ac & 7U;
    }
  }
  return 1;
}

/* fd_slow_frame_iter_next_padded is the FD_SLOW_BUF_PAD tail-slack
   variant of fd_slow_frame_iter_next (enforced under CBMC). */

static inline int
fd_slow_frame_iter_next_padded( fd_slow_frame_iter_t * iter,
                                fd_slow_frame_t *      out ) {
  if( iter->off >= iter->sz ) {
    if( FD_UNLIKELY( !iter->total_frame_cnt ) ) {
      iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
      return -1;
    }
    return 0;
  }

  __CPROVER_assert( iter->sz <= ULONG_MAX - FD_SLOW_BUF_PAD, "padded iter sz overflow" );
  __CPROVER_assert( __CPROVER_r_ok( iter->buf + iter->off, (iter->sz - iter->off) + FD_SLOW_BUF_PAD ),
                    "padded iter buf readable" );
  uint err = FD_SLOW_ERR_NO_ERROR;
  ulong n = fd_slow_frame_dec_padded(
      out, iter->buf + iter->off, iter->sz - iter->off, (uint)iter->enc_level, &err );
  if( FD_UNLIKELY( !n ) ) {
    iter->err = err & 0xffffU;
    return -1;
  }

  iter->off += n;
  uint tot = iter->total_frame_cnt + 1U;
  iter->total_frame_cnt = tot;
  if( FD_UNLIKELY( (ulong)tot > (ulong)iter->max_frames * 2UL ) ) {
    iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return -1;
  }
  if( out->type != FD_SLOW_FRAME_PADDING ) {
    uint fc = iter->frame_cnt + 1U;
    iter->frame_cnt = fc;
    if( FD_UNLIKELY( fc > iter->max_frames ) ) {
      iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
      return -1;
    }
    if( FD_UNLIKELY( out->type == FD_SLOW_FRAME_ACK ) ) {
      uint ac = iter->ack_cnt + 1U;
      if( FD_UNLIKELY( ac > FD_SLOW_FRAME_ACK_CNT_MAX ) ) {
        iter->err = FD_SLOW_ERR_PROTOCOL_VIOLATION;
        return -1;
      }
      iter->ack_cnt = ac & 7U;
    }
  }
  return 1;
}

/* Frame Encoders *****************************************************/

/* fd_slow_enc_padding encodes pad_sz PADDING bytes into out[0..out_max).
   Returns bytes written, or 0 on insufficient space. */

ulong
fd_slow_enc_padding( uchar * out,
                     ulong   out_max,
                     ulong   pad_sz );

/* fd_slow_enc_ping encodes a PING frame into out[0..out_max).  Returns
   bytes written, or 0 on insufficient space. */

ulong
fd_slow_enc_ping( uchar * out,
                  ulong   out_max );

/* fd_slow_enc_ack encodes an ACK frame from range_cnt >= 1 strictly
   descending, non-adjacent [lo, hi] ranges into out[0..out_max).
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_ack( uchar *                     out,
                 ulong                       out_max,
                 fd_slow_ack_range_t const * ranges,
                 ulong                       range_cnt,
                 ulong                       ack_delay );

/* fd_slow_enc_reset_stream encodes a RESET_STREAM frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_reset_stream( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code,
                          ulong   final_size );

/* fd_slow_enc_stop_sending encodes a STOP_SENDING frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_stop_sending( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code );

/* fd_slow_enc_crypto encodes a CRYPTO frame into out[0..out_max).
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_crypto( uchar *       out,
                    ulong         out_max,
                    ulong         off,
                    uchar const * data,
                    ulong         data_sz );

/* fd_slow_enc_stream encodes a STREAM frame into out[0..out_max).
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_stream( uchar *       out,
                    ulong         out_max,
                    ulong         stream_id,
                    ulong         off,
                    uchar const * data,
                    ulong         data_sz,
                    int           fin,
                    int           with_len );

/* fd_slow_enc_max_data encodes a MAX_DATA frame into out[0..out_max).
   Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_max_data( uchar * out,
                      ulong   out_max,
                      ulong   max_data );

/* fd_slow_enc_max_stream_data encodes a MAX_STREAM_DATA frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_max_stream_data( uchar * out,
                             ulong   out_max,
                             ulong   stream_id,
                             ulong   max_stream_data );

/* fd_slow_enc_max_streams encodes a MAX_STREAMS frame (uni when is_uni
   is non-zero, else bidi) into out[0..out_max).  Returns bytes written,
   or 0 on error. */

ulong
fd_slow_enc_max_streams( uchar * out,
                         ulong   out_max,
                         int     is_uni,
                         ulong   max_streams );

/* fd_slow_enc_data_blocked encodes a DATA_BLOCKED frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_data_blocked( uchar * out,
                          ulong   out_max,
                          ulong   max_data );

/* fd_slow_enc_stream_data_blocked encodes a STREAM_DATA_BLOCKED frame
   into out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_stream_data_blocked( uchar * out,
                                 ulong   out_max,
                                 ulong   stream_id,
                                 ulong   max_stream_data );

/* fd_slow_enc_streams_blocked encodes a STREAMS_BLOCKED frame (uni when
   is_uni is non-zero, else bidi) into out[0..out_max).  Returns bytes
   written, or 0 on error. */

ulong
fd_slow_enc_streams_blocked( uchar * out,
                             ulong   out_max,
                             int     is_uni,
                             ulong   max_streams );

/* fd_slow_enc_new_cid encodes a NEW_CONNECTION_ID frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_new_cid( uchar *       out,
                     ulong         out_max,
                     ulong         seq,
                     ulong         retire_prior_to,
                     uchar const * cid,
                     ulong         cid_len,
                     uchar const   reset_token[ 16 ] );

/* fd_slow_enc_retire_cid encodes a RETIRE_CONNECTION_ID frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_retire_cid( uchar * out,
                        ulong   out_max,
                        ulong   seq );

/* fd_slow_enc_path_challenge encodes a PATH_CHALLENGE frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_path_challenge( uchar *     out,
                            ulong       out_max,
                            uchar const data[ 8 ] );

/* fd_slow_enc_path_response encodes a PATH_RESPONSE frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_path_response( uchar *     out,
                           ulong       out_max,
                           uchar const data[ 8 ] );

/* fd_slow_enc_conn_close_quic encodes a QUIC transport CONNECTION_CLOSE
   frame (0x1c) into out[0..out_max).  Returns bytes written, or 0 on
   error. */

ulong
fd_slow_enc_conn_close_quic( uchar *       out,
                             ulong         out_max,
                             ulong         err_code,
                             ulong         frame_type,
                             uchar const * reason,
                             ulong         reason_sz );

/* fd_slow_enc_conn_close_app encodes an application CONNECTION_CLOSE
   frame (0x1d) into out[0..out_max).  Returns bytes written, or 0 on
   error. */

ulong
fd_slow_enc_conn_close_app( uchar *       out,
                            ulong         out_max,
                            ulong         err_code,
                            uchar const * reason,
                            ulong         reason_sz );

/* fd_slow_enc_hs_done encodes a HANDSHAKE_DONE frame into
   out[0..out_max).  Returns bytes written, or 0 on insufficient space. */

ulong
fd_slow_enc_hs_done( uchar * out,
                     ulong   out_max );

/* fd_slow_enc_dgram encodes an RFC 9221 DATAGRAM frame into
   out[0..out_max).  Returns bytes written, or 0 on error. */

ulong
fd_slow_enc_dgram( uchar *       out,
                   ulong         out_max,
                   uchar const * data,
                   ulong         data_sz,
                   int           with_len );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_frame_h */
