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

  if( FD_UNLIKELY( !rtt->latest_rtt ) ) {
    rtt->latest_rtt   = latest_rtt_ns;
    rtt->min_rtt      = latest_rtt_ns;
    rtt->smoothed_rtt = latest_rtt_ns;
    rtt->rttvar       = latest_rtt_ns / 2L;
    rtt->first_rtt_ts = now;
    return;
  }

  rtt->latest_rtt = latest_rtt_ns;
  rtt->min_rtt    = fd_long_min( rtt->min_rtt, latest_rtt_ns );

  /* Clamp peer ACK delay once confirmed; subtract only above min_rtt. */
  long adj_delay = ack_delay_ns > 0L ? ack_delay_ns : 0L;
  if( handshake_confirmed && max_ack_delay_ns >= 0L ) {
    adj_delay = fd_long_min( adj_delay, max_ack_delay_ns );
  }

  long adjusted_rtt = latest_rtt_ns;
  if( latest_rtt_ns - rtt->min_rtt >= adj_delay ) adjusted_rtt -= adj_delay;

  /* Update rttvar and smoothed_rtt using RFC 9002 Section 5.3 weights
     without overflowing intermediate sums. */
  ulong rv  = (ulong)rtt->rttvar;
  ulong sr  = (ulong)rtt->smoothed_rtt;
  ulong adj = (ulong)adjusted_rtt;
  ulong d   = fd_ulong_max( sr, adj ) - fd_ulong_min( sr, adj );
  rtt->rttvar       = (long)(3UL * (rv >> 2) + (d   >> 2) + ((3UL * (rv & 3UL) + (d   & 3UL)) >> 2));
  rtt->smoothed_rtt = (long)(7UL * (sr >> 3) + (adj >> 3) + ((7UL * (sr & 7UL) + (adj & 7UL)) >> 3));
}

long
fd_slow_pto_ns( fd_slow_rtt_t const * rtt,
                long                  max_ack_delay_ns,
                uint                  pto_cnt ) {
  ulong const cap = (ulong)(LONG_MAX / 2L);

  ulong var = fd_ulong_sat_mul( 4UL, (ulong)fd_long_max( rtt->rttvar, 0L ) );
  ulong pto = fd_ulong_max( var, (ulong)FD_SLOW_GRANULARITY_NS );
  pto = fd_ulong_sat_add( pto, (ulong)fd_long_max( rtt->smoothed_rtt, 0L ) );
  pto = fd_ulong_sat_add( pto, (ulong)fd_long_max( max_ack_delay_ns,  0L ) );

  uint shift = fd_uint_min( pto_cnt, FD_SLOW_PTO_CNT_MAX );
  return (long)( pto > (cap >> shift) ? cap : pto << shift );
}

long
fd_slow_persistent_congestion_period( fd_slow_rtt_t const * rtt,
                                      long                  max_ack_delay_ns ) {
  long pto = fd_slow_pto_ns( rtt, max_ack_delay_ns, 0U );
  return fd_long_min( fd_long_sat_mul( pto, FD_SLOW_PERSISTENT_CONG_THRESH ), LONG_MAX / 2L );
}

void
fd_slow_cc_init( fd_slow_cc_t * cc ) {
  cc->cwnd              = 10UL * FD_SLOW_MTU_MIN; /* RFC 9002 Section 7.2 */
  cc->ssthresh          = ULONG_MAX;
  cc->bytes_in_flight   = 0UL;
  cc->ca_rem            = 0UL;
  cc->recovery_start_ts = LONG_MIN;
  cc->pto_cnt           = 0U;
}

void
fd_slow_cc_on_acked( fd_slow_cc_t * cc,
                     ulong          acked_bytes,
                     long           largest_acked_sent_ts ) {
  cc->bytes_in_flight = fd_ulong_sat_sub( cc->bytes_in_flight, acked_bytes );
  cc->pto_cnt         = 0U;

  if( !acked_bytes || largest_acked_sent_ts <= cc->recovery_start_ts ) return;

  ulong inc = acked_bytes; /* slow start (RFC 9002 Section 7.3.1) */
  if( cc->cwnd >= cc->ssthresh ) {
    /* Congestion avoidance (RFC 9002 Section 7.3.3).  Carry the division
       remainder so that large windows still grow under single-packet
       ACKs.  Since cwnd<=2^26, a saturated sum gives inc>=2^37, which
       puts cwnd at its cap just like the exact sum. */
    ulong sum = fd_ulong_sat_add( fd_ulong_sat_mul( FD_SLOW_MTU_MIN, acked_bytes ), cc->ca_rem );
    inc        = sum / cc->cwnd;
    cc->ca_rem = sum % cc->cwnd;
  }
  cc->cwnd = fd_ulong_min( fd_ulong_sat_add( cc->cwnd, inc ), FD_SLOW_CC_CWND_MAX );
}

void
fd_slow_cc_on_lost( fd_slow_cc_t * cc,
                    ulong          lost_bytes,
                    long           largest_lost_sent_ts,
                    long           now ) {
  cc->bytes_in_flight = fd_ulong_sat_sub( cc->bytes_in_flight, lost_bytes );

  /* Start a new recovery period only for losses sent after the previous one. */
  if( largest_lost_sent_ts > cc->recovery_start_ts ) {
    cc->recovery_start_ts = now;
    cc->cwnd              = fd_ulong_max( cc->cwnd >> 1, FD_SLOW_CC_CWND_MIN );
    cc->ssthresh          = cc->cwnd;
    cc->ca_rem            = 0UL;
  }
}

void
fd_slow_cc_on_persistent_congestion( fd_slow_cc_t *        cc,
                                     fd_slow_rtt_t const * rtt,
                                     long                  max_ack_delay_ns,
                                     long                  earliest_lost_sent_ts,
                                     long                  latest_lost_sent_ts ) {
  if( !rtt->latest_rtt || earliest_lost_sent_ts < rtt->first_rtt_ts ) return;
  if( latest_lost_sent_ts <= earliest_lost_sent_ts ) return;

  ulong span = (ulong)latest_lost_sent_ts - (ulong)earliest_lost_sent_ts;
  if( span <= (ulong)fd_slow_persistent_congestion_period( rtt, max_ack_delay_ns ) ) return;
  cc->cwnd              = FD_SLOW_CC_CWND_MIN;
  cc->ca_rem            = 0UL;
  cc->recovery_start_ts = LONG_MIN;
}
