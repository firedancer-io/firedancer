#include "fd_slow_loss.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

#define MS(x) ((long)(x) * 1000000L)

FD_UNIT_TEST( rtt_initial_and_first_sample ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );

  FD_TEST( !rtt->has_sample );
  FD_TEST( rtt->min_rtt==LONG_MAX );
  FD_TEST( rtt->smoothed_rtt==FD_SLOW_INITIAL_RTT_NS );
  FD_TEST( rtt->rttvar==FD_SLOW_INITIAL_RTT_NS / 2L );
  FD_TEST( rtt->latest_rtt==0L );

  /* Loss delay before first sample: 9/8 * 333ms = 374.625ms */
  FD_TEST( fd_slow_loss_delay( rtt )==FD_SLOW_INITIAL_RTT_NS + (FD_SLOW_INITIAL_RTT_NS >> 3) );

  /* First sample: 40 ms at t=100ms */
  fd_slow_rtt_update( rtt, MS(40), MS(10), MS(25), 0, MS(100) );
  FD_TEST( rtt->has_sample==1 );
  FD_TEST( rtt->min_rtt==MS(40) );
  FD_TEST( rtt->smoothed_rtt==MS(40) );
  FD_TEST( rtt->rttvar==MS(20) );
  FD_TEST( rtt->latest_rtt==MS(40) );
  FD_TEST( rtt->first_rtt_ts==MS(100) );
}

FD_UNIT_TEST( rtt_ack_delay_clamping_and_min_rtt_guard ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );

  /* Sample 1: 40 ms */
  fd_slow_rtt_update( rtt, MS(40), 0L, MS(25), 1, MS(100) );
  FD_TEST( rtt->min_rtt==MS(40) );
  FD_TEST( rtt->smoothed_rtt==MS(40) );
  FD_TEST( rtt->rttvar==MS(20) );

  /* Sample 2: latest_rtt=80ms, peer claims huge ack_delay=100ms, handshake_confirmed=1, max_ack_delay=25ms.
     Clamped ack_delay = 25ms. 80 - 25 = 55 >= min_rtt (40) -> adjusted_rtt = 55ms.
     diff = |55 - 40| = 15ms.
     rttvar = (3*20 + 15)/4 = 18.75ms = 18750000 ns.
     smoothed_rtt = (7*40 + 55)/8 = 41.875ms = 41875000 ns. */
  fd_slow_rtt_update( rtt, MS(80), MS(100), MS(25), 1, MS(200) );
  FD_TEST( rtt->min_rtt==MS(40) );
  FD_TEST( rtt->rttvar==18750000L );
  FD_TEST( rtt->smoothed_rtt==41875000L );

  /* Sample 3: latest_rtt=45ms, ack_delay=10ms -> 45 - 10 = 35 < min_rtt (40)
     Per RFC 9002 Section 5.3, do not subtract ack_delay: adjusted_rtt = 45ms */
  long prev_srtt = rtt->smoothed_rtt;
  long prev_var  = rtt->rttvar;
  fd_slow_rtt_update( rtt, MS(45), MS(10), MS(25), 1, MS(300) );
  long diff = MS(45) - prev_srtt;
  FD_TEST( rtt->rttvar==(3L * prev_var + diff) / 4L );
  FD_TEST( rtt->smoothed_rtt==(7L * prev_srtt + MS(45)) / 8L );

  /* Sample 4: max_ack_delay_ns == 0 clamps ack_delay to 0 after handshake confirmation */
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, MS(40), 0L, 0L, 1, MS(10) );
  fd_slow_rtt_update( rtt, MS(80), MS(20), 0L, 1, MS(20) );
  /* ack_delay clamped to 0 -> adjusted_rtt == 80ms -> smoothed_rtt = (7*40 + 80)/8 = 45ms */
  FD_TEST( rtt->smoothed_rtt==MS(45) );

  /* Sample 5: new lower min_rtt = 100us -> loss_delay clamped to >= kGranularity (1ms) */
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, 100000L, 0L, MS(25), 1, MS(10) );
  FD_TEST( fd_slow_loss_delay( rtt )==FD_SLOW_GRANULARITY_NS );
}

FD_UNIT_TEST( pto_and_exponential_backoff ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );

  /* Sample: 40 ms -> srtt = 40ms, rttvar = 20ms -> 4*rttvar = 80ms */
  fd_slow_rtt_update( rtt, MS(40), 0L, MS(25), 1, MS(100) );

  /* Initial/HS PTO (exclude max_ack_delay): 40 + 80 = 120 ms */
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 0, 0U )==MS(120) );
  /* 1-RTT PTO (include max_ack_delay=25ms): 40 + 80 + 25 = 145 ms */
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 0U )==MS(145) );
  /* Exponential backoff */
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 1U )==MS(290) );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 2U )==MS(580) );
  /* Bounded at FD_SLOW_PTO_CNT_MAX (8 -> 256x) to avoid shift UB at pto_cnt=1000 */
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 8U )==MS(145) * 256L );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 1000U )==MS(145) * 256L );

  /* Persistent congestion period = 3 * 145ms = 435ms */
  FD_TEST( fd_slow_persistent_congestion_period( rtt, MS(25) )==MS(435) );

  /* Small rttvar uses kGranularity (1ms) floor: srtt=200us, rttvar=100us -> max(400us, 1ms)=1ms */
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, 200000L, 0L, MS(25), 1, MS(10) );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 0, 0U )==1200000L );
}

FD_UNIT_TEST( cc_newreno_slow_start_recovery_and_avoidance ) {
  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL, MS(0) );

  /* init_cwnd = min(10*1200, max(14720, 2400)) = 12000 */
  FD_TEST( cc->cwnd==12000UL );
  FD_TEST( cc->min_cwnd==2400UL );
  FD_TEST( cc->ssthresh==ULONG_MAX );
  FD_TEST( cc->bytes_in_flight==0UL );
  FD_TEST( fd_slow_cc_can_send( cc, 12000UL ) );
  FD_TEST( !fd_slow_cc_can_send( cc, 12001UL ) );

  /* Send 3 packets (3600 B) */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_sent( cc, 1200UL );
  FD_TEST( cc->bytes_in_flight==3600UL );

  /* ACK 2400 B in slow start -> cwnd grows by 2400 to 14400 */
  fd_slow_cc_on_pto( cc );
  fd_slow_cc_on_pto( cc );
  FD_TEST( cc->pto_cnt==2U );
  fd_slow_cc_on_acked( cc, 2400UL, MS(10), 0 );
  FD_TEST( cc->bytes_in_flight==1200UL );
  FD_TEST( cc->cwnd==14400UL );
  FD_TEST( cc->pto_cnt==0U ); /* ACK progress resets PTO backoff */

  /* App-limited ACK does NOT grow cwnd */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_acked( cc, 1200UL, MS(20), 1 );
  FD_TEST( cc->cwnd==14400UL );

  /* Loss event at t=50ms for packet sent at t=30ms -> halves cwnd to 7200, sets ssthresh=7200 */
  fd_slow_cc_on_lost( cc, 1200UL, MS(30), MS(50) );
  FD_TEST( cc->bytes_in_flight==0UL );
  FD_TEST( cc->cwnd==7200UL );
  FD_TEST( cc->ssthresh==7200UL );
  FD_TEST( cc->recovery_start_ts==MS(50) );

  /* Second loss for packet sent at t=40ms (<= recovery_start_ts=50ms) must not halve cwnd again */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_lost( cc, 1200UL, MS(40), MS(55) );
  FD_TEST( cc->cwnd==7200UL );

  /* ACK for packet sent during recovery (<= 50ms) MUST NOT grow cwnd */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_acked( cc, 1200UL, MS(50), 0 );
  FD_TEST( cc->cwnd==7200UL );

  /* ACK for packet sent AFTER recovery (t=60ms > 50ms) enters Congestion Avoidance:
     cwnd += (1200 * 1200) / 7200 = +200 -> 7400 */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_acked( cc, 1200UL, MS(60), 0 );
  FD_TEST( cc->cwnd==7400UL );

  /* Repeated losses floor cwnd at min_cwnd (2400) */
  fd_slow_cc_on_lost( cc, 0UL, MS(70), MS(80) );
  FD_TEST( cc->cwnd==3700UL );
  fd_slow_cc_on_lost( cc, 0UL, MS(90), MS(100) );
  FD_TEST( cc->cwnd==2400UL );
  fd_slow_cc_on_lost( cc, 0UL, MS(110), MS(120) );
  FD_TEST( cc->cwnd==2400UL );
}

FD_UNIT_TEST( cc_persistent_congestion ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, MS(40), 0L, MS(25), 1, MS(100) );
  /* PC period = 435ms */

  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL, MS(0) );
  cc->cwnd = 24000UL;
  cc->recovery_start_ts = MS(200);

  /* Span starting BEFORE first_rtt_ts (100ms) -> must NOT trigger */
  FD_TEST( fd_slow_cc_on_persistent_congestion( cc, rtt, MS(25), MS(50), MS(1000) )==0 );
  FD_TEST( cc->cwnd==24000UL );

  /* Span <= 435ms -> must NOT trigger */
  FD_TEST( fd_slow_cc_on_persistent_congestion( cc, rtt, MS(25), MS(100), MS(535) )==0 );
  FD_TEST( cc->cwnd==24000UL );

  /* Span > 435ms (436ms) -> MUST collapse cwnd to min_cwnd and reset recovery */
  FD_TEST( fd_slow_cc_on_persistent_congestion( cc, rtt, MS(25), MS(100), MS(536) )==1 );
  FD_TEST( cc->cwnd==cc->min_cwnd );
  FD_TEST( cc->recovery_start_ts==LONG_MIN );
}

FD_UNIT_TEST( cc_token_bucket_pacing ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, MS(40), 0L, MS(25), 1, MS(0) );

  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL, MS(0) );
  /* cwnd = 12000, srtt = 40ms -> rate = 1.25 * 12000 / 40ms = 15000 B / 40ms = 375 B / ms */

  /* Initial burst allows 10 * 1200 = 12000 B immediately */
  for( uint i=0U; i<10U; i++ ) {
    FD_TEST( fd_slow_cc_pace_next_ts( cc, rtt, 1200UL, MS(0) )==MS(0) );
    fd_slow_cc_on_sent( cc, 1200UL );
  }
  FD_TEST( cc->pace_tokens==0UL );

  /* Next 1200 B needs 1200 / 375 ms = 3.2 ms = 3200000 ns */
  long next_ts = fd_slow_cc_pace_next_ts( cc, rtt, 1200UL, MS(0) );
  FD_TEST( next_ts==3200000L );

  /* At t = 3.2ms, refill yields exactly 1200 B -> can send immediately */
  FD_TEST( fd_slow_cc_pace_next_ts( cc, rtt, 1200UL, 3200000L )==3200000L );
  FD_TEST( cc->pace_tokens==1200UL );

  /* Backward clock does not corrupt pace_tokens or pace_last_ts */
  fd_slow_cc_pace_refill( cc, rtt, MS(0) );
  FD_TEST( cc->pace_tokens==1200UL );
  FD_TEST( cc->pace_last_ts==3200000L );

  /* Long idle saturates at pace_burst_max (12000 B) and resets pace_rem */
  fd_slow_cc_pace_refill( cc, rtt, MS(10000) );
  FD_TEST( cc->pace_tokens==cc->pace_burst_max );
  FD_TEST( cc->pace_rem==0UL );

  /* Overflow-safe negative now in pace_next_ts and max_dgram_sz clamping */
  fd_slow_cc_init( cc, ULONG_MAX, -1000L );
  FD_TEST( cc->max_dgram_sz==FD_SLOW_CC_MAX_DGRAM_SZ );
  fd_slow_cc_on_sent( cc, cc->pace_burst_max );
  long neg_next = fd_slow_cc_pace_next_ts( cc, rtt, 1200UL, -1000L );
  FD_TEST( neg_next > -1000L );
}

/* Regression test: tight sub-microsecond tile polling (500 ns) MUST NOT
   discard elapsed dt and livelock pace_tokens at 0 B/s. */
FD_UNIT_TEST( cc_pace_tight_polling ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, MS(100), 0L, MS(25), 1, 0L );

  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1472UL, 0L );
  /* cwnd = 14720 B, srtt = 100 ms -> rate = 1.25 * 14720 / 100ms = 184 B / ms (1 B per 5.43 us) */
  FD_TEST( cc->cwnd==14720UL );
  fd_slow_cc_on_sent( cc, cc->pace_burst_max );
  FD_TEST( cc->pace_tokens==0UL );

  /* Poll every 500 ns for 10 ms (20,000 polls, each individually < 1 byte) */
  long now = 0L;
  for( uint i=0U; i<20000U; i++ ) {
    now += 500L;
    fd_slow_cc_pace_refill( cc, rtt, now );
  }
  /* Exact expected tokens over 10 ms: 10 * 184 = 1840 B */
  FD_TEST( cc->pace_tokens==1840UL );
  FD_TEST( cc->pace_rem==0UL );
}

/* Regression test: Congestion Avoidance at large cwnd (> max_dgram_sz^2)
   with 1-packet ACKs MUST grow by ~max_dgram_sz per RTT (no stall). */
FD_UNIT_TEST( cc_ca_large_cwnd_no_stall ) {
  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL, 0L );

  ulong const start_cwnd = 4UL << 20; /* 4 MiB (> 1200^2 = 1.44 MiB) */
  cc->cwnd     = start_cwnd;
  cc->ssthresh = start_cwnd;

  /* Deliver 1 RTT worth of 1200B single-packet ACKs */
  ulong n_pkts = start_cwnd / 1200UL;
  for( ulong i=0UL; i<n_pkts; i++ ) {
    fd_slow_cc_on_sent( cc, 1200UL );
    fd_slow_cc_on_acked( cc, 1200UL, MS(10) + (long)i, 0 );
  }
  ulong growth = cc->cwnd - start_cwnd;
  /* Expect ~1200 B growth (within 10 B due to cwnd growing slightly during the RTT) */
  FD_TEST( growth >= 1190UL );
  FD_TEST( growth <= 1210UL );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
