#ifndef HEADER_fd_src_waltz_slow_fd_slow_loss_h
#define HEADER_fd_src_waltz_slow_fd_slow_loss_h

/* fd_slow_loss.h -- RFC 9002 RTT, loss delay, PTO, and NewReno CC */

#include "fd_slow_base.h"
#include "../../util/bits/fd_bits.h"

#define FD_SLOW_INITIAL_RTT_NS           (333000000L) /* RFC 9002 Section 6.2.2 (333 ms) */
#define FD_SLOW_GRANULARITY_NS           (  1000000L) /* RFC 9002 kGranularity (1 ms) */
#define FD_SLOW_DEFAULT_MAX_ACK_DELAY_NS ( 25000000L) /* RFC 9000 Section 18.2 (25 ms) */
#define FD_SLOW_PTO_CNT_MAX              (8U)         /* cap exponential backoff at 256x */
#define FD_SLOW_PERSISTENT_CONG_THRESH   (3L)         /* RFC 9002 kPersistentCongestionThreshold */
#define FD_SLOW_CC_CWND_MAX              (64UL<<20)   /* 64 MiB hard cap on cwnd */
#define FD_SLOW_CC_MIN_DGRAM_SZ          (1200UL)     /* RFC 9000 minimum QUIC MTU */
#define FD_SLOW_CC_MAX_DGRAM_SZ          (65527UL)    /* max UDPv4 payload size */

/* fd_slow_rtt_t holds RFC 9002 Section 5 RTT estimator state (ns). */

struct fd_slow_rtt {
  long  min_rtt;       /* smallest observed RTT without ack_delay adjustment (LONG_MAX = none) */
  long  smoothed_rtt;  /* exponentially weighted moving average RTT */
  long  rttvar;        /* RTT mean deviation */
  long  latest_rtt;    /* most recent RTT sample (0 before first sample) */
  long  first_rtt_ts;  /* timestamp of first valid RTT sample (for persistent congestion) */
  uint  has_sample : 1;/* 0 until first valid sample */
};

typedef struct fd_slow_rtt fd_slow_rtt_t;

FD_STATIC_ASSERT( sizeof(fd_slow_rtt_t) == 48UL, fengshui );

/* fd_slow_cc_t holds RFC 9002 Section 7 NewReno congestion control and
   token-bucket pacing state. */

struct fd_slow_cc {
  ulong cwnd;              /* congestion window (bytes) */
  ulong ssthresh;          /* slow-start threshold (bytes; ULONG_MAX initially) */
  ulong bytes_in_flight;   /* unacknowledged in-flight bytes */
  ulong max_dgram_sz;      /* max UDP payload size (bytes, [1200, 65527]) */
  ulong min_cwnd;          /* 2 * max_dgram_sz (RFC 9002 Section 7.2) */
  ulong init_cwnd;         /* min(10*max_dgram_sz, max(14720, 2*max_dgram_sz)) */
  ulong ca_rem;            /* fractional Congestion Avoidance accumulator (mod cwnd) */
  long  recovery_start_ts; /* start of congestion recovery period (LONG_MIN = none) */
  ulong pace_tokens;       /* token-bucket pacing credits (bytes) */
  ulong pace_burst_max;    /* maximum burst credits (bytes) */
  ulong pace_rem;          /* fractional pacing refill accumulator (mod 4*srtt) */
  long  pace_last_ts;      /* last timestamp when pace_tokens was refilled */
  uint  pto_cnt;           /* consecutive PTOs without ACK progress */
  uint  _pad;
};

typedef struct fd_slow_cc fd_slow_cc_t;

FD_STATIC_ASSERT( sizeof(fd_slow_cc_t) == 104UL, fengshui );

FD_PROTOTYPES_BEGIN

/* RTT Estimator (RFC 9002 Section 5) *********************************/

/* fd_slow_rtt_init initializes *rtt to RFC 9002 initial defaults. */

void
fd_slow_rtt_init( fd_slow_rtt_t * rtt );

/* fd_slow_rtt_update incorporates a new RTT sample (latest_rtt_ns =
   now - largest_acked_sent_ts).  ack_delay_ns is clamped to
   max_ack_delay_ns when handshake_confirmed != 0, and is only
   subtracted when latest_rtt_ns >= min_rtt + clamped_ack_delay (RFC
   9002 Section 5.3).  Non-positive latest_rtt_ns is clamped to 1 ns. */

void
fd_slow_rtt_update( fd_slow_rtt_t * rtt,
                    long            latest_rtt_ns,
                    long            ack_delay_ns,
                    long            max_ack_delay_ns,
                    int             handshake_confirmed,
                    long            now );

/* fd_slow_loss_delay computes RFC 9002 Section 6.1.2 time threshold:
   max(9/8 * max(latest_rtt, smoothed_rtt), kGranularity (1 ms)). */

FD_FN_PURE static inline long
fd_slow_loss_delay( fd_slow_rtt_t const * rtt ) {
  long base = fd_long_max( rtt->latest_rtt, rtt->smoothed_rtt );
  if( base <= 0L ) return FD_SLOW_GRANULARITY_NS;
  long extra = base >> 3;
  long delay = (base > LONG_MAX - extra) ? LONG_MAX : (base + extra);
  return fd_long_max( delay, FD_SLOW_GRANULARITY_NS );
}

/* fd_slow_pto_ns computes RFC 9002 Section 6.2.1 Probe Timeout:
   (smoothed_rtt + max(4 * rttvar, 1 ms) + max_ack_delay) << min(pto_cnt, 8).
   include_max_ack_delay should be 1 for Application Data (1-RTT) and 0
   for Initial/Handshake per RFC 9002 Section 6.2.1. */

FD_FN_PURE long
fd_slow_pto_ns( fd_slow_rtt_t const * rtt,
                long                  max_ack_delay_ns,
                int                   include_max_ack_delay,
                uint                  pto_cnt );

/* fd_slow_persistent_congestion_period computes RFC 9002 Section 7.6.1:
   (smoothed_rtt + max(4 * rttvar, 1 ms) + max_ack_delay) * 3. */

FD_FN_PURE long
fd_slow_persistent_congestion_period( fd_slow_rtt_t const * rtt,
                                      long                  max_ack_delay_ns );

/* Congestion Control & Token-Bucket Pacing (RFC 9002 Section 7) ******/

/* fd_slow_cc_init initializes *cc for max_dgram_sz at timestamp now. */

void
fd_slow_cc_init( fd_slow_cc_t * cc,
                 ulong          max_dgram_sz,
                 long           now );

/* fd_slow_cc_can_send returns 1 iff sending pkt_bytes fits within cwnd. */

FD_FN_PURE static inline int
fd_slow_cc_can_send( fd_slow_cc_t const * cc,
                     ulong                pkt_bytes ) {
  return pkt_bytes <= cc->cwnd && cc->bytes_in_flight <= cc->cwnd - pkt_bytes;
}

/* fd_slow_cc_in_recovery returns 1 iff sent_ts falls within the current
   congestion recovery period (RFC 9002 Section 7.3.2). */

FD_FN_PURE static inline int
fd_slow_cc_in_recovery( fd_slow_cc_t const * cc,
                        long                 sent_ts ) {
  return sent_ts <= cc->recovery_start_ts;
}

/* fd_slow_cc_on_sent accounts for an in-flight packet transmission and
   consumes pacing tokens. */

void
fd_slow_cc_on_sent( fd_slow_cc_t * cc,
                    ulong          pkt_bytes );

/* fd_slow_cc_on_acked updates bytes_in_flight, resets pto_cnt, and
   grows cwnd (Slow Start or Congestion Avoidance) unless app_limited or
   largest_acked_sent_ts is inside the current recovery period. */

void
fd_slow_cc_on_acked( fd_slow_cc_t * cc,
                     ulong          acked_bytes,
                     long           largest_acked_sent_ts,
                     int            app_limited );

/* fd_slow_cc_on_lost decrements bytes_in_flight and, if
   largest_lost_sent_ts > recovery_start_ts, enters a new recovery
   period (halving cwnd down to >= min_cwnd and setting ssthresh). */

void
fd_slow_cc_on_lost( fd_slow_cc_t * cc,
                    ulong          lost_bytes,
                    long           largest_lost_sent_ts,
                    long           now );

/* fd_slow_cc_on_persistent_congestion checks RFC 9002 Section 7.6.2
   persistent congestion over a contiguous loss span
   [earliest_lost_sent_ts, latest_lost_sent_ts].  If triggered, resets
   cwnd = min_cwnd, exits recovery, and returns 1; else returns 0. */

int
fd_slow_cc_on_persistent_congestion( fd_slow_cc_t *        cc,
                                     fd_slow_rtt_t const * rtt,
                                     long                  max_ack_delay_ns,
                                     long                  earliest_lost_sent_ts,
                                     long                  latest_lost_sent_ts );

/* fd_slow_cc_on_pto increments consecutive PTO count (saturating at
   UINT_MAX; fd_slow_pto_ns bounds the shift to FD_SLOW_PTO_CNT_MAX). */

static inline void
fd_slow_cc_on_pto( fd_slow_cc_t * cc ) {
  if( cc->pto_cnt < UINT_MAX ) cc->pto_cnt++;
}

/* fd_slow_cc_pace_refill refills pacing tokens up to now at rate
   1.25 * cwnd / max(smoothed_rtt, 1 ms) (RFC 9002 Section 7.7). */

void
fd_slow_cc_pace_refill( fd_slow_cc_t *        cc,
                        fd_slow_rtt_t const * rtt,
                        long                  now );

/* fd_slow_cc_pace_next_ts refills tokens up to now and returns the
   earliest timestamp >= now at which pkt_bytes may be transmitted.
   Returns now if sufficient tokens are already available. */

long
fd_slow_cc_pace_next_ts( fd_slow_cc_t *        cc,
                         fd_slow_rtt_t const * rtt,
                         ulong                 pkt_bytes,
                         long                  now );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_loss_h */
