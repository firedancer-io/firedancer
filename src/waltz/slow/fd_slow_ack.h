#ifndef HEADER_fd_src_waltz_slow_fd_slow_ack_h
#define HEADER_fd_src_waltz_slow_fd_slow_ack_h

/* fd_slow_ack.h -- QUIC sliding-window anti-replay and ACK encoding

   Tracks a 256-packet sliding window per packet number space in fixed
   64-byte state.  Call fd_slow_ack_is_dup before AEAD decryption and
   fd_slow_ack_recv only after AEAD decryption succeeds so forged
   packets cannot shift the replay window or desync packet numbers. */

#include "fd_slow_base.h"
#include "../../util/bits/fd_bits.h"

#define FD_SLOW_ACK_WIN_WORDS  (4UL)
#define FD_SLOW_ACK_WIN_BITS   (256UL)
#define FD_SLOW_ACK_PN_NONE    (ULONG_MAX)
#define FD_SLOW_ACK_PN_MAX     ((1UL << 62) - 1UL)
#define FD_SLOW_ACK_RANGE_DEF  (16U)

#define FD_SLOW_ACK_NONE       (0U)
#define FD_SLOW_ACK_DELAYED    (1U)
#define FD_SLOW_ACK_IMMEDIATE  (2U)

struct fd_slow_ack {
  ulong largest_rx_pn;                  /* highest authenticated PN seen (ULONG_MAX = none) */
  ulong mask[ FD_SLOW_ACK_WIN_WORDS ];  /* bit k (0..255) == 1 iff PN (largest_rx_pn - k) received */
  long  largest_rx_ts;                  /* RX timestamp (ns) of largest_rx_pn */
  long  ack_deadline;                   /* delayed-ACK deadline (ns), LONG_MAX if none */
  uint  ack_eliciting_cnt;              /* ACK-eliciting pkts received since last ACK sent */
  uint  ack_needed : 2;                 /* FD_SLOW_ACK_{NONE,DELAYED,IMMEDIATE} */
  uint  _rsvd      : 30;
};

typedef struct fd_slow_ack fd_slow_ack_t;

FD_STATIC_ASSERT( sizeof(fd_slow_ack_t) == 64UL, fengshui );

/* fd_slow_ack_range_t and FD_SLOW_ACK_RANGE_MAX are defined in
   fd_slow_base.h. */

FD_PROTOTYPES_BEGIN

/* fd_slow_ack_init initializes an RX ACK and anti-replay tracker to
   empty and returns ack. */

static inline fd_slow_ack_t *
fd_slow_ack_init( fd_slow_ack_t * ack ) {
  ack->largest_rx_pn     = FD_SLOW_ACK_PN_NONE;
  ack->mask[ 0 ]         = 0UL;
  ack->mask[ 1 ]         = 0UL;
  ack->mask[ 2 ]         = 0UL;
  ack->mask[ 3 ]         = 0UL;
  ack->largest_rx_ts     = 0L;
  ack->ack_deadline      = LONG_MAX;
  ack->ack_eliciting_cnt = 0U;
  ack->ack_needed        = FD_SLOW_ACK_NONE;
  ack->_rsvd             = 0U;
  return ack;
}

/* fd_slow_ack_is_dup returns 1 if pn is invalid (>= 2^62), already
   recorded, or older than the 256-packet sliding window; 0 otherwise.
   Safe to call read-only before AEAD decryption. */

FD_FN_PURE static inline int
fd_slow_ack_is_dup( fd_slow_ack_t const * ack,
                    ulong                 pn ) {
  if( FD_UNLIKELY( pn > FD_SLOW_ACK_PN_MAX ) ) return 1;
  ulong hi = ack->largest_rx_pn;
  if( FD_UNLIKELY( hi == FD_SLOW_ACK_PN_NONE ) ) return 0;
  if( pn > hi ) return 0;
  ulong delta = hi - pn;
  if( FD_UNLIKELY( delta >= FD_SLOW_ACK_WIN_BITS ) ) return 1;
  return (int)((ack->mask[ delta >> 6 ] >> (delta & 63UL)) & 1UL);
}

/* fd_slow_ack_should_send returns 1 if an ACK frame is due at now
   (immediate ACK pending or delayed-ACK deadline reached). */

FD_FN_PURE static inline int
fd_slow_ack_should_send( fd_slow_ack_t const * ack,
                         long                  now ) {
  uint need = ack->ack_needed;
  if( FD_LIKELY( need == FD_SLOW_ACK_NONE ) ) return 0;
  return need == FD_SLOW_ACK_IMMEDIATE || now >= ack->ack_deadline;
}

/* fd_slow_ack_on_ack_sent clears pending ACK state after an ACK frame
   has been serialized into an outgoing packet. */

static inline void
fd_slow_ack_on_ack_sent( fd_slow_ack_t * ack ) {
  ack->ack_eliciting_cnt = 0U;
  ack->ack_needed        = FD_SLOW_ACK_NONE;
  ack->ack_deadline      = LONG_MAX;
}

/* fd_slow_ack_recv records an authenticated packet number pn received
   at now and updates delayed/immediate ACK scheduling (call only after
   AEAD decryption succeeds).  Returns 1 if newly recorded, 0 if
   invalid, duplicate, or below the window. */

int
fd_slow_ack_recv( fd_slow_ack_t * ack,
                  ulong           pn,
                  long            now,
                  int             ack_eliciting,
                  long            max_ack_delay_ns );

/* fd_slow_ack_extract_ranges extracts up to max_ranges descending
   contiguous [lo, hi] packet number ranges into out_ranges.  Returns
   the number of ranges written. */

uint
fd_slow_ack_extract_ranges( fd_slow_ack_t const * ack,
                            fd_slow_ack_range_t * out_ranges,
                            uint                  max_ranges );

/* fd_slow_ack_encode_ranges encodes an RFC 9000 ACK frame (0x02) with
   up to max_ranges descending ranges into out[0..out_max) without
   clearing pending ACK state.  Returns bytes written, or 0 on empty
   tracker or insufficient space. */

ulong
fd_slow_ack_encode_ranges( fd_slow_ack_t const * ack,
                           uchar *               out,
                           ulong                 out_max,
                           long                  now,
                           uint                  ack_delay_exp,
                           uint                  max_ranges );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_ack_h */
