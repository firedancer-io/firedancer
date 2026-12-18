#include "fd_slow_loss.h"

void
fd_slow_rtt_init( fd_slow_rtt_t * rtt ) {
  fd_memset( rtt, 0, sizeof(*rtt) );
  rtt->min_rtt      = LONG_MAX;
  rtt->smoothed_rtt = FD_SLOW_INITIAL_RTT_NS;
  rtt->rttvar       = FD_SLOW_INITIAL_RTT_NS / 2L;
}

void
fd_slow_rtt_update( fd_slow_rtt_t * rtt,
                    long            latest_rtt_ns,
                    long            ack_delay_ns,
                    long            max_ack_delay_ns,
                    int             handshake_confirmed,
                    long            now ) {
  if( FD_UNLIKELY( latest_rtt_ns <= 0L ) ) latest_rtt_ns = 1L;
  rtt->latest_rtt = latest_rtt_ns;

  if( FD_UNLIKELY( !rtt->has_sample ) ) {
    rtt->min_rtt      = latest_rtt_ns;
    rtt->smoothed_rtt = latest_rtt_ns;
    rtt->rttvar       = latest_rtt_ns / 2L;
    rtt->first_rtt_ts = now;
    rtt->has_sample   = 1;
    return;
  }

  rtt->min_rtt = fd_long_min( rtt->min_rtt, latest_rtt_ns );

  /* RFC 9002 Section 5.3: clamp ack_delay to max_ack_delay after
     handshake confirmation; only subtract if result >= min_rtt. */
  long adj_delay = ack_delay_ns > 0L ? ack_delay_ns : 0L;
  if( handshake_confirmed && max_ack_delay_ns >= 0L ) {
    adj_delay = fd_long_min( adj_delay, max_ack_delay_ns );
  }

  long adjusted_rtt = latest_rtt_ns;
  if( (ulong)latest_rtt_ns >= (ulong)rtt->min_rtt + (ulong)adj_delay &&
      (ulong)rtt->min_rtt + (ulong)adj_delay >= (ulong)rtt->min_rtt ) {
    adjusted_rtt = latest_rtt_ns - adj_delay;
  }

  /* RFC 9002 Section 5.3:
       rttvar_sample = abs(smoothed_rtt - adjusted_rtt)
       rttvar        = 3/4 * rttvar + 1/4 * rttvar_sample
       smoothed_rtt  = 7/8 * smoothed_rtt + 1/8 * adjusted_rtt */
  long diff     = adjusted_rtt >= rtt->smoothed_rtt
                ? (adjusted_rtt - rtt->smoothed_rtt)
                : (rtt->smoothed_rtt - adjusted_rtt);
  rtt->rttvar       = (long)((((__int128)3 * (__int128)rtt->rttvar)       + (__int128)diff)         / 4);
  rtt->smoothed_rtt = (long)((((__int128)7 * (__int128)rtt->smoothed_rtt) + (__int128)adjusted_rtt) / 8);
}

long
fd_slow_pto_ns( fd_slow_rtt_t const * rtt,
                long                  max_ack_delay_ns,
                int                   include_max_ack_delay,
                uint                  pto_cnt ) {
  __int128 var_term = (__int128)4 * (__int128)rtt->rttvar;
  if( var_term < (__int128)FD_SLOW_GRANULARITY_NS ) {
    var_term = (__int128)FD_SLOW_GRANULARITY_NS;
  }
  __int128 pto = (__int128)rtt->smoothed_rtt + var_term;
  if( include_max_ack_delay && max_ack_delay_ns > 0L ) {
    pto += (__int128)max_ack_delay_ns;
  }
  uint shift = fd_uint_min( pto_cnt, FD_SLOW_PTO_CNT_MAX );
  pto <<= shift;
  if( pto > (__int128)(LONG_MAX / 2L) ) return LONG_MAX / 2L;
  return (long)pto;
}

long
fd_slow_persistent_congestion_period( fd_slow_rtt_t const * rtt,
                                      long                  max_ack_delay_ns ) {
  long pto_base = fd_slow_pto_ns( rtt, max_ack_delay_ns, 1, 0U );
  if( pto_base > (LONG_MAX / 2L) / FD_SLOW_PERSISTENT_CONG_THRESH ) {
    return LONG_MAX / 2L;
  }
  return pto_base * FD_SLOW_PERSISTENT_CONG_THRESH;
}

void
fd_slow_cc_init( fd_slow_cc_t * cc,
                 ulong          max_dgram_sz,
                 long           now ) {
  if( max_dgram_sz < FD_SLOW_CC_MIN_DGRAM_SZ ) {
    max_dgram_sz = FD_SLOW_CC_MIN_DGRAM_SZ;
  } else if( max_dgram_sz > FD_SLOW_CC_MAX_DGRAM_SZ ) {
    max_dgram_sz = FD_SLOW_CC_MAX_DGRAM_SZ;
  }
  ulong min_cwnd  = 2UL * max_dgram_sz;
  ulong init_cwnd = fd_ulong_min( 10UL * max_dgram_sz, fd_ulong_max( 14720UL, min_cwnd ) );

  cc->cwnd              = init_cwnd;
  cc->ssthresh          = ULONG_MAX;
  cc->bytes_in_flight   = 0UL;
  cc->max_dgram_sz      = max_dgram_sz;
  cc->min_cwnd          = min_cwnd;
  cc->init_cwnd         = init_cwnd;
  cc->ca_rem            = 0UL;
  cc->recovery_start_ts = LONG_MIN;
  cc->pace_burst_max    = 10UL * max_dgram_sz;
  cc->pace_tokens       = cc->pace_burst_max;
  cc->pace_rem          = 0UL;
  cc->pace_last_ts      = now;
  cc->pto_cnt           = 0U;
  cc->_pad              = 0U;
}

void
fd_slow_cc_on_sent( fd_slow_cc_t * cc,
                    ulong          pkt_bytes ) {
  if( cc->bytes_in_flight <= ULONG_MAX - pkt_bytes ) {
    cc->bytes_in_flight += pkt_bytes;
  } else {
    cc->bytes_in_flight = ULONG_MAX;
  }
  cc->pace_tokens = (pkt_bytes >= cc->pace_tokens) ? 0UL : (cc->pace_tokens - pkt_bytes);
}

void
fd_slow_cc_on_acked( fd_slow_cc_t * cc,
                     ulong          acked_bytes,
                     long           largest_acked_sent_ts,
                     int            app_limited ) {
  cc->bytes_in_flight = (acked_bytes >= cc->bytes_in_flight)
                      ? 0UL : (cc->bytes_in_flight - acked_bytes);
  cc->pto_cnt = 0U;

  if( !acked_bytes || app_limited ) return;
  if( fd_slow_cc_in_recovery( cc, largest_acked_sent_ts ) ) return;

  if( cc->cwnd < cc->ssthresh ) {
    /* Slow start (RFC 9002 Section 7.3.1) */
    ulong next = cc->cwnd + acked_bytes;
    if( next < cc->cwnd || next > FD_SLOW_CC_CWND_MAX ) next = FD_SLOW_CC_CWND_MAX;
    cc->cwnd = next;
  } else {
    /* Congestion avoidance (RFC 9002 Section 7.3.3) with fractional
       remainder accumulation so large cwnd (> max_dgram_sz^2) never
       stalls under 1-packet ACKs. */
    __uint128_t num = (__uint128_t)cc->max_dgram_sz * (__uint128_t)acked_bytes +
                      (__uint128_t)cc->ca_rem;
    ulong inc       = (ulong)(num / (__uint128_t)cc->cwnd);
    cc->ca_rem      = (ulong)(num % (__uint128_t)cc->cwnd);
    ulong next      = cc->cwnd + inc;
    if( next < cc->cwnd || next > FD_SLOW_CC_CWND_MAX ) {
      next       = FD_SLOW_CC_CWND_MAX;
      cc->ca_rem = 0UL;
    }
    cc->cwnd = next;
  }
}

void
fd_slow_cc_on_lost( fd_slow_cc_t * cc,
                    ulong          lost_bytes,
                    long           largest_lost_sent_ts,
                    long           now ) {
  cc->bytes_in_flight = (lost_bytes >= cc->bytes_in_flight)
                      ? 0UL : (cc->bytes_in_flight - lost_bytes);

  /* RFC 9002 Section 7.3.2: start new recovery period only if the
     largest lost packet was sent after recovery_start_ts. */
  if( largest_lost_sent_ts > cc->recovery_start_ts ) {
    cc->recovery_start_ts = now;
    cc->cwnd              = fd_ulong_max( cc->cwnd >> 1, cc->min_cwnd );
    cc->ssthresh          = cc->cwnd;
    cc->ca_rem            = 0UL;
  }
}

int
fd_slow_cc_on_persistent_congestion( fd_slow_cc_t *        cc,
                                     fd_slow_rtt_t const * rtt,
                                     long                  max_ack_delay_ns,
                                     long                  earliest_lost_sent_ts,
                                     long                  latest_lost_sent_ts ) {
  if( !rtt->has_sample ) return 0;
  if( earliest_lost_sent_ts < rtt->first_rtt_ts ) return 0;
  if( latest_lost_sent_ts <= earliest_lost_sent_ts ) return 0;

  long period = fd_slow_persistent_congestion_period( rtt, max_ack_delay_ns );
  ulong span  = (ulong)latest_lost_sent_ts - (ulong)earliest_lost_sent_ts;
  if( span > (ulong)period ) {
    cc->cwnd              = cc->min_cwnd;
    cc->ca_rem            = 0UL;
    cc->recovery_start_ts = LONG_MIN;
    return 1;
  }
  return 0;
}

void
fd_slow_cc_pace_refill( fd_slow_cc_t *        cc,
                        fd_slow_rtt_t const * rtt,
                        long                  now ) {
  if( now <= cc->pace_last_ts ) return;
  if( cc->pace_tokens >= cc->pace_burst_max ) {
    cc->pace_rem     = 0UL;
    cc->pace_last_ts = now;
    return;
  }

  ulong dt   = (ulong)now - (ulong)cc->pace_last_ts;
  long  srtt = fd_long_max( rtt->smoothed_rtt, FD_SLOW_GRANULARITY_NS );
  if( FD_UNLIKELY( srtt > LONG_MAX / 4L ) ) srtt = LONG_MAX / 4L;
  ulong den  = 4UL * (ulong)srtt;

  /* Pacing rate = 1.25 * cwnd / srtt = (5 * cwnd) / (4 * srtt) bytes/ns.
     Preserve fractional numerator remainder so tight sub-microsecond
     tile polling never discards elapsed dt or livelocks at 0 tokens. */
  __uint128_t num   = (__uint128_t)dt * (__uint128_t)5U * (__uint128_t)cc->cwnd +
                      (__uint128_t)cc->pace_rem;
  __uint128_t add   = num / (__uint128_t)den;
  ulong       space = cc->pace_burst_max - cc->pace_tokens;

  if( add >= (__uint128_t)space ) {
    cc->pace_tokens = cc->pace_burst_max;
    cc->pace_rem    = 0UL;
  } else {
    cc->pace_tokens += (ulong)add;
    cc->pace_rem     = (ulong)(num % (__uint128_t)den);
  }
  cc->pace_last_ts = now;
}

long
fd_slow_cc_pace_next_ts( fd_slow_cc_t *        cc,
                         fd_slow_rtt_t const * rtt,
                         ulong                 pkt_bytes,
                         long                  now ) {
  fd_slow_cc_pace_refill( cc, rtt, now );
  if( cc->pace_tokens >= pkt_bytes ) return now;

  ulong deficit = pkt_bytes - cc->pace_tokens;
  long  srtt    = fd_long_max( rtt->smoothed_rtt, FD_SLOW_GRANULARITY_NS );
  if( FD_UNLIKELY( srtt > LONG_MAX / 4L ) ) srtt = LONG_MAX / 4L;

  __uint128_t num  = (__uint128_t)deficit * (__uint128_t)4U * (__uint128_t)srtt;
  if( num > (__uint128_t)cc->pace_rem ) num -= (__uint128_t)cc->pace_rem;
  else                                  num  = 1U;
  __uint128_t den  = (__uint128_t)5U * (__uint128_t)cc->cwnd;
  __uint128_t wait = (num + den - 1U) / den;

  __int128 sum = (__int128)now + (__int128)wait;
  if( wait > (__uint128_t)ULONG_MAX / 2U || sum > (__int128)LONG_MAX ) return LONG_MAX;
  return (long)sum;
}
