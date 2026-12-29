#include "fd_slow_qos.h"
#include "fd_slow_pkt.h"
#include "test_slow_enc.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

#define TEST_QOS_MEM_SZ (2UL * 1024UL * 1024UL)
static uchar __attribute__((aligned(FD_SLOW_QOS_ALIGN))) g_qos_mem[ TEST_QOS_MEM_SZ ];

static fd_slow_qos_t *
create_qos( ulong hs_cnt,
            ulong init_cnt,
            int   is_server ) {
  ulong fp = fd_slow_qos_footprint( hs_cnt, init_cnt );
  FD_TEST( fp > 0UL );
  FD_TEST( fp <= sizeof(g_qos_mem) );
  fd_slow_qos_t * q = fd_slow_qos_new( g_qos_mem, hs_cnt, init_cnt, is_server );
  FD_TEST( (void *)q == (void *)g_qos_mem );
  return q;
}

static void
build_1rtt_pkt( uchar * buf,
                ulong   sz,
                uint    seq ) {
  FD_TEST( sz >= FD_SLOW_QOS_1RTT_MIN_SZ );
  fd_memset( buf, 0x11, sz );
  buf[ 0 ] = 0x43U; /* Short header with Fixed Bit set */
  FD_STORE( uint, buf + 1, seq );
}

static void
build_long_hdr_pkt( uchar * buf,
                    ulong   sz,
                    uint    ltype,
                    uint    seq ) {
  FD_TEST( sz >= 24UL );
  fd_memset( buf, (int)( 0x20U + ltype ), sz );
  buf[ 0 ] = (uchar)( 0xc0U | ( ( ltype & 3U ) << 4 ) );
  FD_STORE( uint, buf + 1, fd_uint_bswap( 0x00000001U ) );
  buf[ 5 ] = 8U;
  buf[ 14 ] = 8U;
  FD_STORE( uint, buf + 6, seq );
}

FD_UNIT_TEST( lifecycle_and_validation ) {
  FD_TEST( fd_slow_qos_align() == 64UL );
  FD_TEST( fd_slow_qos_footprint( 0UL, 16UL ) == 0UL );
  FD_TEST( fd_slow_qos_footprint( 16UL, 0UL ) == 0UL );
  FD_TEST( fd_slow_qos_footprint( 15UL, 16UL ) == 0UL );
  FD_TEST( fd_slow_qos_footprint( 16UL, 30UL ) == 0UL );

  FD_TEST( fd_slow_qos_new( NULL, 16UL, 16UL, 1 ) == NULL );
  FD_TEST( fd_slow_qos_new( g_qos_mem + 1, 16UL, 16UL, 1 ) == NULL );
  FD_TEST( fd_slow_qos_new( g_qos_mem, 15UL, 16UL, 1 ) == NULL );
  FD_TEST( fd_slow_qos_delete( NULL ) == NULL );

  fd_slow_qos_t * q = create_qos( 16UL, 16UL, 1 );
  FD_TEST( !fd_slow_qos_has_pending_lh( q ) );
  FD_TEST( fd_slow_qos_peek_lh( q ) == NULL );
  FD_TEST( fd_slow_qos_delete( q ) == g_qos_mem );
}

FD_UNIT_TEST( pre_crypto_classifier ) {
  uchar buf[ 1600 ];

  /* 1-RTT Short Header enforces the 29-byte minimum floor */
  FD_TEST( FD_SLOW_QOS_1RTT_MIN_SZ == 29UL );
  build_1rtt_pkt( buf, 64UL, 1U );
  FD_TEST( fd_slow_qos_classify( buf, 64UL, 1 ) == FD_SLOW_QOS_TIER_1RTT );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_QOS_1RTT_MIN_SZ, 1 ) == FD_SLOW_QOS_TIER_1RTT );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_QOS_1RTT_MIN_SZ - 1UL, 1 ) == FD_SLOW_QOS_TIER_DROP );

  /* Missing Fixed Bit (Short and Long Header) */
  buf[ 0 ] = 0x03U;
  FD_TEST( fd_slow_qos_classify( buf, 64UL, 1 ) == FD_SLOW_QOS_TIER_DROP );
  buf[ 0 ] = 0x80U;
  FD_TEST( fd_slow_qos_classify( buf, 64UL, 1 ) == FD_SLOW_QOS_TIER_DROP );

  /* Handshake routes to Tier 2 on both server and client */
  build_long_hdr_pkt( buf, 100UL, 2U, 1U );
  FD_TEST( fd_slow_qos_classify( buf, 100UL, 1 ) == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_QOS_1RTT_MIN_SZ, 1 ) == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_QOS_1RTT_MIN_SZ - 1UL, 1 ) == FD_SLOW_QOS_TIER_DROP );

  /* Server drops Retry; client routes it to Tier 2 */
  build_long_hdr_pkt( buf, 100UL, 3U, 1U );
  FD_TEST( fd_slow_qos_classify( buf, 100UL, 1 ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( fd_slow_qos_classify( buf, 100UL, 0 ) == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_QOS_1RTT_MIN_SZ, 0 ) == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_QOS_1RTT_MIN_SZ - 1UL, 0 ) == FD_SLOW_QOS_TIER_DROP );

  /* 0-RTT is dropped on both server and client */
  build_long_hdr_pkt( buf, 100UL, 1U, 1U );
  FD_TEST( fd_slow_qos_classify( buf, 100UL, 1 ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( fd_slow_qos_classify( buf, 100UL, 0 ) == FD_SLOW_QOS_TIER_DROP );

  /* Server enforces RFC 9000 Section 14.1 1200-byte Initial floor */
  build_long_hdr_pkt( buf, 1200UL, 0U, 1U );
  FD_TEST( fd_slow_qos_classify( buf, 1200UL, 1 ) == FD_SLOW_QOS_TIER_INITIAL );
  FD_TEST( fd_slow_qos_classify( buf, 1199UL, 1 ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( fd_slow_qos_classify( buf, 1199UL, 0 ) == FD_SLOW_QOS_TIER_INITIAL );

  build_long_hdr_pkt( buf, 1200UL, 0U, 1U );
  FD_STORE( uint, buf + 1, fd_uint_bswap( 0x00000002U ) );
  FD_TEST( fd_slow_qos_classify( buf, 1200UL, 1 ) == FD_SLOW_QOS_TIER_DROP );

  FD_TEST( fd_slow_qos_classify( NULL, 100UL, 1 ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( fd_slow_qos_classify( buf, 0UL, 1 ) == FD_SLOW_QOS_TIER_DROP );

  fd_slow_qos_t * q = create_qos( 8UL, 8UL, 1 );
  build_1rtt_pkt( buf, 64UL, 1U );
  FD_TEST( fd_slow_qos_ingest( q, 1U, 2U, 3U, 4U, buf, FD_SLOW_QOS_SLOT_MTU + 1UL, 10L ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( q->metrics.oversize_drop_cnt == 1UL );
  FD_TEST( q->metrics.hdr_invalid_drop_cnt == 0UL );
  fd_slow_qos_delete( q );
}

struct dispatch_rec {
  uint tier;
  uint seq;
};

struct dispatch_log {
  ulong               cnt;
  struct dispatch_rec rec[ 64 ];
};

static void
record_pkt( struct dispatch_log * log,
            uchar const *         buf,
            uint                  tier ) {
  FD_TEST( log->cnt < 64UL );
  uint seq = ( tier == FD_SLOW_QOS_TIER_1RTT ) ? FD_LOAD( uint, buf + 1 ) : FD_LOAD( uint, buf + 6 );
  log->rec[ log->cnt ].tier = tier;
  log->rec[ log->cnt ].seq  = seq;
  log->cnt++;
}

static ulong
drain_lh_inline( fd_slow_qos_t *       q,
                 ulong                 budget,
                 struct dispatch_log * log ) {
  ulong drained = 0UL;
  while( drained < budget ) {
    fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( q );
    if( !sl ) break;
    uint tier = sl->tier;
    record_pkt( log, sl->buf, tier );
    fd_slow_qos_consume_lh( q, tier );
    drained++;
  }
  return drained;
}

FD_UNIT_TEST( strict_three_tier_ordering ) {
  fd_slow_qos_t * q = create_qos( 16UL, 16UL, 1 );

  uchar bufs[ 9 ][ 1200 ];
  build_long_hdr_pkt( bufs[ 0 ], 1200UL, 0U, 300U );
  build_long_hdr_pkt( bufs[ 1 ],  128UL, 2U, 200U );
  build_long_hdr_pkt( bufs[ 2 ], 1200UL, 0U, 301U );
  build_long_hdr_pkt( bufs[ 3 ],  128UL, 2U, 201U );
  build_1rtt_pkt    ( bufs[ 4 ],   64UL,     100U );
  build_long_hdr_pkt( bufs[ 5 ], 1200UL, 0U, 302U );
  build_1rtt_pkt    ( bufs[ 6 ],   64UL,     101U );
  build_long_hdr_pkt( bufs[ 7 ],  128UL, 2U, 202U );
  build_1rtt_pkt    ( bufs[ 8 ],   64UL,     102U );

  ulong sizes[ 9 ] = { 1200UL, 128UL, 1200UL, 128UL, 64UL, 1200UL, 64UL, 128UL, 64UL };
  struct dispatch_log log = {0};

  /* Ingest all packets and handle 1-RTT inline */
  for( ulong i=0UL; i<9UL; i++ ) {
    uint tier = fd_slow_qos_ingest( q, 0x01020304U, (ushort)(5000U + i), 0x05060708U, 8009U,
                                    bufs[ i ], sizes[ i ], (long)(1000UL + i) );
    if( tier == FD_SLOW_QOS_TIER_1RTT ) {
      record_pkt( &log, bufs[ i ], tier );
    }
  }

  /* Drain Long Headers with Handshake ahead of Initial */
  ulong lh_drained = drain_lh_inline( q, 32UL, &log );
  FD_TEST( lh_drained == 6UL );
  FD_TEST( log.cnt == 9UL );

  uint exp_tier[ 9 ] = {
    FD_SLOW_QOS_TIER_1RTT,      FD_SLOW_QOS_TIER_1RTT,      FD_SLOW_QOS_TIER_1RTT,
    FD_SLOW_QOS_TIER_HANDSHAKE, FD_SLOW_QOS_TIER_HANDSHAKE, FD_SLOW_QOS_TIER_HANDSHAKE,
    FD_SLOW_QOS_TIER_INITIAL,   FD_SLOW_QOS_TIER_INITIAL,   FD_SLOW_QOS_TIER_INITIAL
  };
  uint exp_seq[ 9 ] = { 100U, 101U, 102U, 200U, 201U, 202U, 300U, 301U, 302U };

  for( ulong i=0UL; i<9UL; i++ ) {
    FD_TEST( log.rec[ i ].tier == exp_tier[ i ] );
    FD_TEST( log.rec[ i ].seq  == exp_seq [ i ] );
  }

  fd_slow_qos_delete( q );
}

FD_UNIT_TEST( exact_byte_and_metadata_preservation ) {
  fd_slow_qos_t * q = create_qos( 8UL, 8UL, 1 );

  uchar hs_buf[ 1472 ];
  uchar init_buf[ 1357 ];
  build_long_hdr_pkt( hs_buf,   sizeof(hs_buf),   2U, 0x1111U );
  build_long_hdr_pkt( init_buf, sizeof(init_buf), 0U, 0x2222U );
  for( ulong i=24UL; i<sizeof(hs_buf);   i++ ) hs_buf  [ i ] = (uchar)( ( i * 37UL ) ^ 0xa5UL );
  for( ulong i=24UL; i<sizeof(init_buf); i++ ) init_buf[ i ] = (uchar)( ( i * 53UL ) ^ 0x5aUL );

  FD_TEST( fd_slow_qos_ingest( q, 0x0a010203U, 41234U, 0x0a090807U, 8001U,
                               init_buf, sizeof(init_buf), 9876543210L ) == FD_SLOW_QOS_TIER_INITIAL );
  FD_TEST( fd_slow_qos_ingest( q, 0xc0a80109U, 54321U, 0xc0a80101U, 8002U,
                               hs_buf, sizeof(hs_buf), 1234567890L ) == FD_SLOW_QOS_TIER_HANDSHAKE );

  /* Handshake dequeues ahead of Initial with metadata intact */
  fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( q );
  FD_TEST( sl != NULL );
  FD_TEST( sl->tier     == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( sl->src_ip4  == 0xc0a80109U );
  FD_TEST( sl->src_port == 54321U );
  FD_TEST( sl->dst_ip4  == 0xc0a80101U );
  FD_TEST( sl->dst_port == 8002U );
  FD_TEST( sl->rx_ts    == 1234567890L );
  FD_TEST( sl->sz       == sizeof(hs_buf) );
  FD_TEST( 0 == memcmp( sl->buf, hs_buf, sizeof(hs_buf) ) );
  fd_slow_qos_consume_lh( q, sl->tier );

  sl = fd_slow_qos_peek_lh( q );
  FD_TEST( sl != NULL );
  FD_TEST( sl->tier     == FD_SLOW_QOS_TIER_INITIAL );
  FD_TEST( sl->src_ip4  == 0x0a010203U );
  FD_TEST( sl->src_port == 41234U );
  FD_TEST( sl->dst_ip4  == 0x0a090807U );
  FD_TEST( sl->dst_port == 8001U );
  FD_TEST( sl->rx_ts    == 9876543210L );
  FD_TEST( sl->sz       == sizeof(init_buf) );
  FD_TEST( 0 == memcmp( sl->buf, init_buf, sizeof(init_buf) ) );
  fd_slow_qos_consume_lh( q, sl->tier );

  FD_TEST( fd_slow_qos_peek_lh( q ) == NULL );
  FD_TEST( !fd_slow_qos_has_pending_lh( q ) );

  fd_slow_qos_delete( q );
}

FD_UNIT_TEST( initial_100k_flood_1rtt_unstarved ) {
  /* Flood 100,000 Initials across 100 ticks alongside Handshake and 1-RTT */
  fd_slow_qos_t * q = create_qos( 64UL, 64UL, 1 );

  uchar init_pkt[ 1200 ];
  uchar short_init_pkt[ 512 ];
  uchar hs_pkt  [ 128 ];
  uchar rtt_pkt [ 64 ];
  build_long_hdr_pkt( init_pkt,       sizeof(init_pkt),       0U, 1U );
  build_long_hdr_pkt( short_init_pkt, sizeof(short_init_pkt), 0U, 2U );
  build_long_hdr_pkt( hs_pkt,         sizeof(hs_pkt),         2U, 3U );
  build_1rtt_pkt    ( rtt_pkt,        sizeof(rtt_pkt),            4U );

  ulong rx_1rtt_total = 0UL;
  ulong rx_hs_total   = 0UL;
  ulong rx_init_total = 0UL;

  for( ulong tick=0UL; tick<100UL; tick++ ) {
    ulong tick_1rtt           = 0UL;
    ulong tick_lh             = 0UL;
    int   seen_init_this_tick = 0;

    for( ulong i=0UL; i<1000UL; i++ ) {
      uint t = fd_slow_qos_ingest( q, 0x01010101U, 1234U, 0x02020202U, 8009U,
                                   init_pkt, sizeof(init_pkt), (long)tick );
      FD_TEST( t == FD_SLOW_QOS_TIER_INITIAL );
      FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_INITIAL ) <= 64UL );
    }
    for( ulong i=0UL; i<50UL; i++ ) {
      FD_TEST( fd_slow_qos_ingest( q, 0x01010101U, 1234U, 0x02020202U, 8009U,
                                   short_init_pkt, sizeof(short_init_pkt), (long)tick )
               == FD_SLOW_QOS_TIER_DROP );
    }

    for( ulong i=0UL; i<2UL; i++ ) {
      FD_TEST( fd_slow_qos_ingest( q, 0x03030303U, 4433U, 0x02020202U, 8009U,
                                   hs_pkt, sizeof(hs_pkt), (long)tick )
               == FD_SLOW_QOS_TIER_HANDSHAKE );
    }

    for( ulong i=0UL; i<10UL; i++ ) {
      uint t = fd_slow_qos_ingest( q, 0x04040404U, 9999U, 0x02020202U, 8009U,
                                   rtt_pkt, sizeof(rtt_pkt), (long)tick );
      FD_TEST( t == FD_SLOW_QOS_TIER_1RTT );
      FD_TEST( tick_lh == 0UL );
      tick_1rtt++;
      rx_1rtt_total++;
    }

    FD_TEST( tick_1rtt == 10UL );
    FD_TEST( tick_lh   ==  0UL );

    while( tick_lh < 8UL ) {
      fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( q );
      if( !sl ) break;
      uint tier = sl->tier;
      if( tier == FD_SLOW_QOS_TIER_HANDSHAKE ) {
        FD_TEST( !seen_init_this_tick );
        rx_hs_total++;
      } else {
        FD_TEST( tier == FD_SLOW_QOS_TIER_INITIAL );
        seen_init_this_tick = 1;
        rx_init_total++;
      }
      fd_slow_qos_consume_lh( q, tier );
      tick_lh++;
    }
    FD_TEST( tick_lh == 8UL );
  }

  /* All 1-RTT and Handshake packets survive the Initial flood */
  FD_TEST( rx_1rtt_total == 1000UL );
  FD_TEST( rx_hs_total   ==  200UL );
  FD_TEST( rx_init_total ==  600UL ); /* 6 budget slots per tick after 2 Handshakes */

  FD_TEST( q->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_HANDSHAKE ]            ==      0UL );
  FD_TEST( q->metrics.initial_short_drop_cnt ==   5000UL );
  FD_TEST( q->ring[ FD_SLOW_QOS_TIER_INITIAL ].tail + q->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_INITIAL ] == 100000UL );
  FD_TEST( q->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_INITIAL ] > 99000UL );

  fd_slow_qos_delete( q );
}

FD_UNIT_TEST( ring_wraparound_and_drop_tail ) {
  fd_slow_qos_t * q = create_qos( 8UL, 8UL, 1 );
  uchar pkt[ 64 ];

  /* Overflowing an 8-slot ring drop-tails the excess packets */
  for( uint seq=0U; seq<12U; seq++ ) {
    build_long_hdr_pkt( pkt, sizeof(pkt), 2U, seq );
    fd_slow_qos_ingest( q, 1U, 2U, 3U, 4U, pkt, sizeof(pkt), (long)seq );
  }
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_HANDSHAKE ) == 8UL );
  FD_TEST( q->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_HANDSHAKE ] == 4UL );

  struct dispatch_log log = {0};
  FD_TEST( drain_lh_inline( q, 5UL, &log ) == 5UL );
  for( uint i=0U; i<5U; i++ ) FD_TEST( log.rec[ i ].seq == i );
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_HANDSHAKE ) == 3UL );

  /* Enqueue across ring wraparound and verify FIFO order */
  for( uint seq=100U; seq<105U; seq++ ) {
    build_long_hdr_pkt( pkt, sizeof(pkt), 2U, seq );
    fd_slow_qos_ingest( q, 1U, 2U, 3U, 4U, pkt, sizeof(pkt), (long)seq );
  }
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_HANDSHAKE ) == 8UL );

  log.cnt = 0UL;
  FD_TEST( drain_lh_inline( q, 16UL, &log ) == 8UL );
  uint exp[ 8 ] = { 5U, 6U, 7U, 100U, 101U, 102U, 103U, 104U };
  for( uint i=0U; i<8U; i++ ) FD_TEST( log.rec[ i ].seq == exp[ i ] );
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_HANDSHAKE ) == 0UL );

  fd_slow_qos_delete( q );
}

FD_UNIT_TEST( peek_consume_interleaved_tier_race ) {
  fd_slow_qos_t * q = create_qos( 8UL, 8UL, 1 );

  uchar init_pkt[ 1200 ];
  uchar hs_pkt  [  128 ];
  build_long_hdr_pkt( init_pkt, sizeof(init_pkt), 0U, 777U );
  build_long_hdr_pkt( hs_pkt,   sizeof(hs_pkt),   2U, 888U );

  FD_TEST( fd_slow_qos_ingest( q, 1U, 2U, 3U, 4U, init_pkt, sizeof(init_pkt), 10L ) == FD_SLOW_QOS_TIER_INITIAL );
  fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( q );
  FD_TEST( sl != NULL );
  FD_TEST( sl->tier == FD_SLOW_QOS_TIER_INITIAL );
  uint peeked_tier = sl->tier;

  /* Handshake arrives after Initial was peeked but before consume */
  FD_TEST( fd_slow_qos_ingest( q, 5U, 6U, 7U, 8U, hs_pkt, sizeof(hs_pkt), 20L ) == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_HANDSHAKE )   == 1UL );
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_INITIAL ) == 1UL );

  /* Consuming the peeked tier must pop Initial, leaving Handshake intact */
  fd_slow_qos_consume_lh( q, peeked_tier );
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_INITIAL ) == 0UL );
  FD_TEST( fd_slow_qos_cnt( q, FD_SLOW_QOS_TIER_HANDSHAKE )   == 1UL );

  sl = fd_slow_qos_peek_lh( q );
  FD_TEST( sl != NULL );
  FD_TEST( sl->tier == FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( FD_LOAD( uint, sl->buf + 6 ) == 888U );
  fd_slow_qos_consume_lh( q, sl->tier );
  FD_TEST( !fd_slow_qos_has_pending_lh( q ) );

  fd_slow_qos_delete( q );
}

FD_UNIT_TEST( short_initial_dropped_on_server ) {
  uchar buf[ 1200 ];
  fd_memset( buf, 0xaa, sizeof(buf) );
  uchar dcid[ 8 ] = {1,2,3,4,5,6,7,8};
  uchar scid[ 8 ] = {8,7,6,5,4,3,2,1};

  ulong hdr = fd_slow_enc_initial_hdr( buf, sizeof(buf), dcid, 8UL, scid, 8UL, NULL, 0UL, 24UL, 0UL, 1U );
  FD_TEST( hdr > 0UL );
  ulong init_sz = (hdr - 1UL) + 24UL;
  FD_TEST( init_sz < FD_SLOW_MTU_MIN );

  /* RFC 9000 Section 14.1 drops undersized Initial datagrams on server */
  FD_TEST( fd_slow_qos_classify( buf, init_sz, 1 ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( fd_slow_qos_classify( buf, init_sz, 0 ) == FD_SLOW_QOS_TIER_INITIAL );

  ulong hhdr = fd_slow_enc_handshake_hdr( buf + init_sz, sizeof(buf) - init_sz,
                                          dcid, 8UL, scid, 8UL, 24UL, 0UL, 1U );
  FD_TEST( hhdr > 0UL );
  ulong tot_sz = init_sz + (hhdr - 1UL) + 24UL;
  FD_TEST( tot_sz < FD_SLOW_MTU_MIN );
  FD_TEST( fd_slow_qos_classify( buf, tot_sz, 1 ) == FD_SLOW_QOS_TIER_DROP );
  FD_TEST( fd_slow_qos_classify( buf, FD_SLOW_MTU_MIN, 1 ) == FD_SLOW_QOS_TIER_INITIAL );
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
