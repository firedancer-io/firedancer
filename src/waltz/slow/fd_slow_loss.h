#ifndef HEADER_fd_src_waltz_slow_fd_slow_loss_h
#define HEADER_fd_src_waltz_slow_fd_slow_loss_h

/* fd_slow_loss.h -- RFC 9002 RTT, loss delay, PTO, and NewReno CC

   Implements the QUIC loss recovery timers and NewReno congestion
   controller in nanosecond integer arithmetic.  Callers feed RTT
   samples, sends, acknowledgements, and losses to compute loss delays,
   probe timeouts, and congestion window bounds. */

#include "fd_slow_base.h"
#include "../../util/bits/fd_sat.h"

#define FD_SLOW_INITIAL_RTT_NS           (333000000L) /* RFC 9002 Section 6.2.2 (333 ms) */
#define FD_SLOW_GRANULARITY_NS           (  1000000L) /* RFC 9002 kGranularity (1 ms) */
#define FD_SLOW_PTO_CNT_MAX              (8U)         /* cap exponential backoff at 256x */
#define FD_SLOW_PERSISTENT_CONG_THRESH   (3L)         /* RFC 9002 kPersistentCongestionThreshold */
#define FD_SLOW_CC_CWND_MAX              (64UL<<20)   /* 64 MiB hard cap on cwnd */
#define FD_SLOW_CC_CWND_MIN              (2UL*FD_SLOW_MTU_MIN) /* RFC 9002 Section 7.2 */

/* fd_slow_rtt_t holds RFC 9002 Section 5 RTT estimator state in
   nanoseconds. */

struct fd_slow_rtt {
  long  min_rtt;        /* smallest unadjusted RTT seen, or LONG_MAX */
  long  smoothed_rtt;   /* exponentially weighted moving average RTT */
  long  rttvar;         /* RTT mean deviation */
  long  latest_rtt;     /* most recent RTT sample (>0), or 0 before the first */
  long  first_rtt_ts;   /* timestamp of first valid RTT sample */
};

typedef struct fd_slow_rtt fd_slow_rtt_t;

FD_STATIC_ASSERT( sizeof(fd_slow_rtt_t) == 40UL, fengshui );

/* fd_slow_cc_t holds RFC 9002 Section 7 NewReno congestion control
   state. */

struct fd_slow_cc {
  ulong cwnd;              /* congestion window in bytes */
  ulong ssthresh;          /* slow-start threshold in bytes */
  ulong bytes_in_flight;   /* unacknowledged in-flight bytes */
  ulong ca_rem;            /* fractional congestion avoidance remainder */
  long  recovery_start_ts; /* start of current recovery period, or LONG_MIN */
  uint  pto_cnt;           /* consecutive PTOs without ACK progress */
};

typedef struct fd_slow_cc fd_slow_cc_t;

FD_STATIC_ASSERT( sizeof(fd_slow_cc_t) == 48UL, fengshui );

FD_PROTOTYPES_BEGIN

/* RTT Estimator (RFC 9002 Section 5) *********************************/

/* fd_slow_rtt_init resets rtt to RFC 9002 initial defaults. */

void
fd_slow_rtt_init( fd_slow_rtt_t * rtt );

/* fd_slow_rtt_update incorporates a new RTT sample per RFC 9002
   Section 5.3, adjusting for peer ACK delay after confirmation. */

void
fd_slow_rtt_update( fd_slow_rtt_t * rtt,
                    long            latest_rtt_ns,
                    long            ack_delay_ns,
                    long            max_ack_delay_ns,
                    int             handshake_confirmed,
                    long            now );

/* fd_slow_loss_delay returns the RFC 9002 Section 6.1.2 time-loss
   threshold in nanoseconds, floored at the timer granularity. */

FD_FN_PURE static inline long
fd_slow_loss_delay( fd_slow_rtt_t const * rtt ) {
  long base = fd_long_max( rtt->latest_rtt, rtt->smoothed_rtt );
  return fd_long_max( fd_long_sat_add( base, base >> 3 ), FD_SLOW_GRANULARITY_NS );
}

/* fd_slow_pto_ns returns the RFC 9002 Section 6.2.1 probe timeout in
   nanoseconds with exponential backoff.  max_ack_delay_ns is zero for
   the Initial and Handshake packet number spaces. */

FD_FN_PURE long
fd_slow_pto_ns( fd_slow_rtt_t const * rtt,
                long                  max_ack_delay_ns,
                uint                  pto_cnt );

/* fd_slow_persistent_congestion_period returns the RFC 9002 Section
   7.6.1 persistent congestion duration in nanoseconds. */

FD_FN_PURE long
fd_slow_persistent_congestion_period( fd_slow_rtt_t const * rtt,
                                      long                  max_ack_delay_ns );

/* Congestion Control (RFC 9002 Section 7) ****************************/

/* fd_slow_cc_init resets cc to a window of 10 datagrams.  The controller
   assumes datagrams of FD_SLOW_MTU_MIN bytes. */

void
fd_slow_cc_init( fd_slow_cc_t * cc );

/* fd_slow_cc_can_send returns 1 if sending pkt_bytes fits within the
   current congestion window, 0 otherwise. */

FD_FN_PURE static inline int
fd_slow_cc_can_send( fd_slow_cc_t const * cc,
                     ulong                pkt_bytes ) {
  return pkt_bytes <= cc->cwnd && cc->bytes_in_flight <= cc->cwnd - pkt_bytes;
}

/* fd_slow_cc_on_sent adds pkt_bytes to the in-flight byte count. */

static inline void
fd_slow_cc_on_sent( fd_slow_cc_t * cc,
                    ulong          pkt_bytes ) {
  cc->bytes_in_flight = fd_ulong_sat_add( cc->bytes_in_flight, pkt_bytes );
}

/* fd_slow_cc_on_acked retires acknowledged bytes, resets PTO backoff,
   and grows cwnd unless still in recovery. */

void
fd_slow_cc_on_acked( fd_slow_cc_t * cc,
                     ulong          acked_bytes,
                     long           largest_acked_sent_ts );

/* fd_slow_cc_on_lost retires lost bytes and starts a new recovery
   period if the loss occurred after the previous recovery began. */

void
fd_slow_cc_on_lost( fd_slow_cc_t * cc,
                    ulong          lost_bytes,
                    long           largest_lost_sent_ts,
                    long           now );

/* fd_slow_cc_on_persistent_congestion collapses cwnd to its minimum
   if the span of a run of lost packets establishes persistent congestion
   (RFC 9002 Section 7.6.2). */

void
fd_slow_cc_on_persistent_congestion( fd_slow_cc_t *        cc,
                                     fd_slow_rtt_t const * rtt,
                                     long                  max_ack_delay_ns,
                                     long                  earliest_lost_sent_ts,
                                     long                  latest_lost_sent_ts );

/* fd_slow_cc_on_pto increments the consecutive PTO backoff counter. */

static inline void
fd_slow_cc_on_pto( fd_slow_cc_t * cc ) {
  cc->pto_cnt = fd_uint_sat_add( cc->pto_cnt, 1U );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_loss_h */
