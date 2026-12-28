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

  FD_TEST( fd_slow_loss_delay( rtt )==FD_SLOW_INITIAL_RTT_NS + (FD_SLOW_INITIAL_RTT_NS >> 3) );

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

  fd_slow_rtt_update( rtt, MS(40), 0L, MS(25), 1, MS(100) );
  FD_TEST( rtt->min_rtt==MS(40) );
  FD_TEST( rtt->smoothed_rtt==MS(40) );
  FD_TEST( rtt->rttvar==MS(20) );

  /* Confirmed handshake clamps peer ACK delay to max_ack_delay (25 ms). */
  fd_slow_rtt_update( rtt, MS(80), MS(100), MS(25), 1, MS(200) );
  FD_TEST( rtt->min_rtt==MS(40) );
  FD_TEST( rtt->rttvar==18750000L );
  FD_TEST( rtt->smoothed_rtt==41875000L );

  /* Do not subtract ACK delay when doing so would dip below min_rtt. */
  long prev_srtt = rtt->smoothed_rtt;
  long prev_var  = rtt->rttvar;
  fd_slow_rtt_update( rtt, MS(45), MS(10), MS(25), 1, MS(300) );
  long diff = MS(45) - prev_srtt;
  FD_TEST( rtt->rttvar==(3L * prev_var + diff) / 4L );
  FD_TEST( rtt->smoothed_rtt==(7L * prev_srtt + MS(45)) / 8L );

  /* Zero max_ack_delay clamps ACK delay to zero once confirmed. */
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, MS(40), 0L, 0L, 1, MS(10) );
  fd_slow_rtt_update( rtt, MS(80), MS(20), 0L, 1, MS(20) );
  FD_TEST( rtt->smoothed_rtt==MS(45) );

  /* Very small RTT floors loss delay at the 1 ms timer granularity. */
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, 100000L, 0L, MS(25), 1, MS(10) );
  FD_TEST( fd_slow_loss_delay( rtt )==FD_SLOW_GRANULARITY_NS );
}

FD_UNIT_TEST( pto_and_exponential_backoff ) {
  fd_slow_rtt_t rtt[1];
  fd_slow_rtt_init( rtt );

  fd_slow_rtt_update( rtt, MS(40), 0L, MS(25), 1, MS(100) );

  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 0, 0U )==MS(120) );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 0U )==MS(145) );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 1U )==MS(290) );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 2U )==MS(580) );
  /* Backoff caps at FD_SLOW_PTO_CNT_MAX so large counts cannot overflow. */
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 8U )==MS(145) * 256L );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 1, 1000U )==MS(145) * 256L );

  FD_TEST( fd_slow_persistent_congestion_period( rtt, MS(25) )==MS(435) );

  /* Small rttvar floors the variance term at the 1 ms timer granularity. */
  fd_slow_rtt_init( rtt );
  fd_slow_rtt_update( rtt, 200000L, 0L, MS(25), 1, MS(10) );
  FD_TEST( fd_slow_pto_ns( rtt, MS(25), 0, 0U )==1200000L );
}

FD_UNIT_TEST( cc_newreno_slow_start_recovery_and_avoidance ) {
  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL );

  FD_TEST( cc->cwnd==12000UL );
  FD_TEST( cc->min_cwnd==2400UL );
  FD_TEST( cc->ssthresh==ULONG_MAX );
  FD_TEST( cc->bytes_in_flight==0UL );
  FD_TEST( fd_slow_cc_can_send( cc, 12000UL ) );
  FD_TEST( !fd_slow_cc_can_send( cc, 12001UL ) );

  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_sent( cc, 1200UL );
  FD_TEST( cc->bytes_in_flight==3600UL );

  /* Slow start grows cwnd by acknowledged bytes and clears PTO backoff. */
  fd_slow_cc_on_pto( cc );
  fd_slow_cc_on_pto( cc );
  FD_TEST( cc->pto_cnt==2U );
  fd_slow_cc_on_acked( cc, 2400UL, MS(10), 0 );
  FD_TEST( cc->bytes_in_flight==1200UL );
  FD_TEST( cc->cwnd==14400UL );
  FD_TEST( cc->pto_cnt==0U );

  /* App-limited acknowledgements do not grow cwnd. */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_acked( cc, 1200UL, MS(20), 1 );
  FD_TEST( cc->cwnd==14400UL );

  /* First loss halves cwnd and begins a recovery period. */
  fd_slow_cc_on_lost( cc, 1200UL, MS(30), MS(50) );
  FD_TEST( cc->bytes_in_flight==0UL );
  FD_TEST( cc->cwnd==7200UL );
  FD_TEST( cc->ssthresh==7200UL );
  FD_TEST( cc->recovery_start_ts==MS(50) );

  /* Further losses and ACKs from before recovery start leave cwnd unchanged. */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_lost( cc, 1200UL, MS(40), MS(55) );
  FD_TEST( cc->cwnd==7200UL );

  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_acked( cc, 1200UL, MS(50), 0 );
  FD_TEST( cc->cwnd==7200UL );

  /* An ACK for a packet sent after recovery grows cwnd via avoidance. */
  fd_slow_cc_on_sent( cc, 1200UL );
  fd_slow_cc_on_acked( cc, 1200UL, MS(60), 0 );
  FD_TEST( cc->cwnd==7400UL );

  /* Repeated losses never drop cwnd below min_cwnd. */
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

  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL );
  cc->cwnd = 24000UL;
  cc->recovery_start_ts = MS(200);

  /* Spans starting before the first RTT sample or within the threshold ignore PC. */
  FD_TEST( fd_slow_cc_on_persistent_congestion( cc, rtt, MS(25), MS(50), MS(1000) )==0 );
  FD_TEST( cc->cwnd==24000UL );

  FD_TEST( fd_slow_cc_on_persistent_congestion( cc, rtt, MS(25), MS(100), MS(535) )==0 );
  FD_TEST( cc->cwnd==24000UL );

  /* Exceeding the 435 ms threshold collapses cwnd and clears recovery. */
  FD_TEST( fd_slow_cc_on_persistent_congestion( cc, rtt, MS(25), MS(100), MS(536) )==1 );
  FD_TEST( cc->cwnd==cc->min_cwnd );
  FD_TEST( cc->recovery_start_ts==LONG_MIN );
}

/* Single-packet ACKs at a large window still grow by about one datagram per RTT. */
FD_UNIT_TEST( cc_ca_large_cwnd_no_stall ) {
  fd_slow_cc_t cc[1];
  fd_slow_cc_init( cc, 1200UL );

  ulong const start_cwnd = 4UL << 20;
  cc->cwnd     = start_cwnd;
  cc->ssthresh = start_cwnd;

  ulong n_pkts = start_cwnd / 1200UL;
  for( ulong i=0UL; i<n_pkts; i++ ) {
    fd_slow_cc_on_sent( cc, 1200UL );
    fd_slow_cc_on_acked( cc, 1200UL, MS(10) + (long)i, 0 );
  }
  ulong growth = cc->cwnd - start_cwnd;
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
