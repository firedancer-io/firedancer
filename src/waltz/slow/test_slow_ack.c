#include "fd_slow_ack.h"
#include "test_slow_enc.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

/* dec_varint decodes an RFC 9000 variable-length integer independently
   of the production encoder. */

static ulong
dec_varint( uchar const * buf,
            ulong         sz,
            ulong *       out_v ) {
  if( !sz ) return 0UL;
  uint  tag = buf[ 0 ] >> 6;
  ulong len = 1UL << tag;
  if( sz < len ) return 0UL;
  ulong v = buf[ 0 ] & 0x3fUL;
  for( ulong i=1UL; i<len; i++ ) v = (v << 8) | buf[ i ];
  *out_v = v;
  return len;
}

FD_UNIT_TEST( init_and_empty ) {
  fd_slow_ack_t ack[1];
  fd_slow_ack_init( ack );

  FD_TEST( ack->largest_rx_pn==FD_SLOW_PN_NONE );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_NONE );
  FD_TEST( ack->ack_eliciting_cnt==0U );
  FD_TEST( ack->ack_deadline==LONG_MAX );
  FD_TEST( !fd_slow_ack_should_send( ack, 1000000L ) );

  /* Only invalid packet numbers are rejected before the first packet. */
  FD_TEST( !fd_slow_ack_is_dup( ack, 0UL ) );
  FD_TEST( !fd_slow_ack_is_dup( ack, 12345UL ) );
  FD_TEST( !fd_slow_ack_is_dup( ack, FD_SLOW_PN_MAX ) );
  FD_TEST(  fd_slow_ack_is_dup( ack, FD_SLOW_PN_MAX + 1UL ) );
  FD_TEST(  fd_slow_ack_is_dup( ack, ULONG_MAX ) );

  fd_slow_ack_range_t ranges[ 8 ];
  FD_TEST( fd_slow_ack_extract_ranges( ack, ranges, 8U )==0U );

  uchar wire[ 64 ];
  FD_TEST( fd_slow_ack_encode_ranges( ack, wire, sizeof(wire), 0L, 3U, 16U )==0UL );
}

FD_UNIT_TEST( inorder_and_dedup ) {
  fd_slow_ack_t ack[1];
  fd_slow_ack_init( ack );

  for( ulong pn=0UL; pn<=300UL; pn++ ) {
    FD_TEST( !fd_slow_ack_is_dup( ack, pn ) );
    FD_TEST(  fd_slow_ack_recv( ack, pn, (long)(pn * 1000UL), 1, 25000000L )==1 );
    FD_TEST(  fd_slow_ack_is_dup( ack, pn ) );
    FD_TEST(  fd_slow_ack_recv( ack, pn, (long)(pn * 1000UL), 1, 25000000L )==0 );
  }

  /* Window covers 45 through 300; older packet numbers count as stale. */
  for( ulong pn=0UL; pn<=300UL; pn++ ) {
    FD_TEST( fd_slow_ack_is_dup( ack, pn ) );
  }
  FD_TEST( !fd_slow_ack_is_dup( ack, 301UL ) );

  fd_slow_ack_range_t ranges[ 4 ];
  FD_TEST( fd_slow_ack_extract_ranges( ack, ranges, 4U )==1U );
  FD_TEST( ranges[ 0 ].hi==300UL );
  FD_TEST( ranges[ 0 ].lo==45UL );
}

FD_UNIT_TEST( shift_boundaries ) {
  ulong shifts[] = { 1UL, 63UL, 64UL, 65UL, 127UL, 128UL, 129UL, 191UL, 192UL, 254UL, 255UL, 256UL, 1000UL };

  for( ulong i=0UL; i<sizeof(shifts)/sizeof(shifts[0]); i++ ) {
    fd_slow_ack_t ack[1];
    fd_slow_ack_init( ack );

    ulong base = 10000UL;
    ulong hi   = base + shifts[ i ];
    FD_TEST( fd_slow_ack_recv( ack, base, 100L, 1, 0L )==1 );
    FD_TEST( fd_slow_ack_recv( ack, hi,   200L, 1, 0L )==1 );

    fd_slow_ack_range_t ranges[ 4 ];
    uint n = fd_slow_ack_extract_ranges( ack, ranges, 4U );
    if( shifts[ i ]==1UL ) {
      FD_TEST( n==1U );
      FD_TEST( ranges[ 0 ].hi==hi );
      FD_TEST( ranges[ 0 ].lo==base );
    } else if( shifts[ i ] < 256UL ) {
      FD_TEST( n==2U );
      FD_TEST( ranges[ 0 ].hi==hi );
      FD_TEST( ranges[ 0 ].lo==hi );
      FD_TEST( ranges[ 1 ].hi==base );
      FD_TEST( ranges[ 1 ].lo==base );
      FD_TEST( !fd_slow_ack_is_dup( ack, base + 1UL ) );
      FD_TEST(  fd_slow_ack_recv( ack, base + 1UL, 250L, 1, 0L )==1 );
      FD_TEST(  fd_slow_ack_is_dup( ack, base + 1UL ) );
    } else {
      /* Base fell off the 256-packet window. */
      FD_TEST( n==1U );
      FD_TEST( ranges[ 0 ].hi==hi );
      FD_TEST( ranges[ 0 ].lo==hi );
      FD_TEST( fd_slow_ack_is_dup( ack, base ) );
      FD_TEST( fd_slow_ack_recv( ack, base, 250L, 1, 0L )==0 );
    }
  }
}

FD_UNIT_TEST( out_of_order_and_wire_encoding ) {
  fd_slow_ack_t ack[1];
  fd_slow_ack_init( ack );

  /* Four disjoint ranges separated by gaps of varying width. */
  ulong pns[] = { 0UL, 12UL, 6UL, 10UL, 4UL, 7UL, 11UL };
  for( ulong i=0UL; i<sizeof(pns)/sizeof(pns[0]); i++ ) {
    FD_TEST( fd_slow_ack_recv( ack, pns[ i ], 1000000L + (long)i * 1000L, 1, 25000000L )==1 );
  }
  FD_TEST( ack->largest_rx_pn==12UL );
  FD_TEST( ack->largest_rx_ts==1001000L );

  fd_slow_ack_range_t ranges[ 8 ];
  uint n = fd_slow_ack_extract_ranges( ack, ranges, 8U );
  FD_TEST( n==4U );
  FD_TEST( ranges[ 0 ].hi==12UL );
  FD_TEST( ranges[ 0 ].lo==10UL );
  FD_TEST( ranges[ 1 ].hi== 7UL );
  FD_TEST( ranges[ 1 ].lo== 6UL );
  FD_TEST( ranges[ 2 ].hi== 4UL );
  FD_TEST( ranges[ 2 ].lo== 4UL );
  FD_TEST( ranges[ 3 ].hi== 0UL );
  FD_TEST( ranges[ 3 ].lo== 0UL );

  /* Encode 8 ms after largest_rx_ts with exponent 3 (encoded delay 1000). */
  long  now = ack->largest_rx_ts + 8000000L;
  uchar wire[ 64 ];
  ulong wire_sz = fd_slow_ack_encode_ranges( ack, wire, sizeof(wire), now, 3U, 16U );
  FD_TEST( wire_sz > 0UL );
  FD_TEST( wire[ 0 ]==0x02U );

  ulong off = 1UL;
  ulong v   = 0UL;
  ulong r   = dec_varint( wire + off, wire_sz - off, &v );
  FD_TEST( r );
  FD_TEST( v==12UL );
  off += r;

  r = dec_varint( wire + off, wire_sz - off, &v );
  FD_TEST( r );
  FD_TEST( v==1000UL );
  off += r;

  r = dec_varint( wire + off, wire_sz - off, &v );
  FD_TEST( r );
  FD_TEST( v==3UL );
  off += r;

  r = dec_varint( wire + off, wire_sz - off, &v );
  FD_TEST( r );
  FD_TEST( v==2UL );
  off += r;

  ulong smallest = 12UL - 2UL;
  for( uint i=1U; i<4U; i++ ) {
    ulong gap = 0UL;
    ulong len = 0UL;
    r = dec_varint( wire + off, wire_sz - off, &gap );
    FD_TEST( r );
    off += r;
    r = dec_varint( wire + off, wire_sz - off, &len );
    FD_TEST( r );
    off += r;
    ulong hi = smallest - gap - 2UL;
    ulong lo = hi - len;
    FD_TEST( hi==ranges[ i ].hi );
    FD_TEST( lo==ranges[ i ].lo );
    smallest = lo;
  }
  FD_TEST( off==wire_sz );

  /* Small buffer emits fewer ranges; header-too-small returns 0. */
  ulong tiny_sz = fd_slow_ack_encode_ranges( ack, wire, 6UL, now, 3U, 16U );
  FD_TEST( tiny_sz > 0UL );
  FD_TEST( tiny_sz <= 6UL );
  FD_TEST( fd_slow_ack_encode_ranges( ack, wire, 3UL, now, 3U, 16U )==0UL );
}

FD_UNIT_TEST( adversarial_gap_flood ) {
  /* Alternating even packet numbers stress maximum range fragmentation. */
  fd_slow_ack_t ack[1];
  fd_slow_ack_init( ack );

  for( ulong i=0UL; i<100000UL; i++ ) {
    ulong pn = i * 2UL;
    FD_TEST( !fd_slow_ack_is_dup( ack, pn ) );
    FD_TEST(  fd_slow_ack_recv( ack, pn, (long)i * 1000L, 1, 25000000L )==1 );
  }

  fd_slow_ack_range_t ranges[ FD_SLOW_ACK_RANGE_MAX ];
  uint n_all = fd_slow_ack_extract_ranges( ack, ranges, FD_SLOW_ACK_RANGE_MAX );
  FD_TEST( n_all==128U );
  for( uint i=0U; i<n_all; i++ ) {
    ulong expected = 199998UL - (ulong)i * 2UL;
    FD_TEST( ranges[ i ].hi==expected );
    FD_TEST( ranges[ i ].lo==expected );
  }

  uint n_cap = fd_slow_ack_extract_ranges( ack, ranges, FD_SLOW_ACK_RANGE_DEF );
  FD_TEST( n_cap==FD_SLOW_ACK_RANGE_DEF );

  uchar wire[ 512 ];
  ulong wsz = fd_slow_ack_encode_ranges( ack, wire, sizeof(wire), 100000000L, 3U, FD_SLOW_ACK_RANGE_DEF );
  FD_TEST( wsz > 0UL );
  FD_TEST( wsz <= sizeof(wire) );

  /* Exercise one-to-two-byte range count expansion and tight output bounds. */
  uint const test_caps[] = { 63U, 64U, 65U, 100U, 128U };
  for( ulong c=0UL; c<sizeof(test_caps)/sizeof(test_caps[0]); c++ ) {
    uint  cap = test_caps[ c ];
    ulong sz  = fd_slow_ack_encode_ranges( ack, wire, sizeof(wire), 100000000L, 3U, cap );
    FD_TEST( sz > 0UL );
    FD_TEST( wire[ 0 ] == 0x02U );
    ulong off     = 1UL;
    ulong largest = 0UL;
    ulong delay   = 0UL;
    ulong rcnt    = 0UL;
    ulong fr      = 0UL;
    ulong r       = dec_varint( wire + off, sz - off, &largest );
    FD_TEST( r );
    FD_TEST( largest == 199998UL );
    off += r;

    r = dec_varint( wire + off, sz - off, &delay );
    FD_TEST( r );
    off += r;

    r = dec_varint( wire + off, sz - off, &rcnt );
    FD_TEST( r );
    FD_TEST( rcnt == (ulong)(cap - 1U) );
    off += r;

    r = dec_varint( wire + off, sz - off, &fr );
    FD_TEST( r );
    FD_TEST( fr == 0UL );
    off += r;

    ulong smallest = largest - fr;
    for( uint j=1U; j<cap; j++ ) {
      ulong gap  = 0UL;
      ulong rlen = 0UL;
      r = dec_varint( wire + off, sz - off, &gap );
      FD_TEST( r );
      FD_TEST( gap == 0UL );
      off += r;
      r = dec_varint( wire + off, sz - off, &rlen );
      FD_TEST( r );
      FD_TEST( rlen == 0UL );
      off += r;
      ulong hi = smallest - gap - 2UL;
      ulong lo = hi - rlen;
      FD_TEST( hi == 199998UL - (ulong)j * 2UL );
      FD_TEST( lo == hi );
      smallest = lo;
    }
    FD_TEST( off == sz );

    /* Exact buffer matches; one byte shorter drops trailing ranges. */
    uchar tight_wire[ 512 ];
    FD_TEST( fd_slow_ack_encode_ranges( ack, tight_wire, sz, 100000000L, 3U, cap ) == sz );
    FD_TEST( fd_memeq( tight_wire, wire, sz ) );
    ulong sz_less = fd_slow_ack_encode_ranges( ack, tight_wire, sz - 1UL, 100000000L, 3U, cap );
    FD_TEST( sz_less > 0UL );
    FD_TEST( sz_less <= sz - 1UL );
  }
}

FD_UNIT_TEST( delayed_ack_state_machine ) {
  fd_slow_ack_t ack[1];
  fd_slow_ack_init( ack );

  long const max_delay = 25000000L;

  /* Non-ACK-eliciting packets never schedule an ACK. */
  FD_TEST( fd_slow_ack_recv( ack, 0UL, 1000L, 0, max_delay )==1 );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_NONE );
  FD_TEST( ack->ack_eliciting_cnt==0U );
  FD_TEST( !fd_slow_ack_should_send( ack, 1000000000L ) );

  /* First in-order ACK-eliciting packet schedules a delayed ACK. */
  FD_TEST( fd_slow_ack_recv( ack, 1UL, 1000000L, 1, max_delay )==1 );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_DELAYED );
  FD_TEST( ack->ack_eliciting_cnt==1U );
  FD_TEST( ack->ack_deadline==1000000L + max_delay );
  FD_TEST( !fd_slow_ack_should_send( ack, 1000000L + max_delay - 1L ) );
  FD_TEST(  fd_slow_ack_should_send( ack, 1000000L + max_delay ) );

  /* Second in-order ACK-eliciting packet upgrades to immediate ACK. */
  FD_TEST( fd_slow_ack_recv( ack, 2UL, 2000000L, 1, max_delay )==1 );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_IMMEDIATE );
  FD_TEST( ack->ack_eliciting_cnt==2U );
  FD_TEST( ack->ack_deadline==2000000L );
  FD_TEST(  fd_slow_ack_should_send( ack, 2000000L ) );

  fd_slow_ack_on_ack_sent( ack );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_NONE );
  FD_TEST( ack->ack_eliciting_cnt==0U );
  FD_TEST( !fd_slow_ack_should_send( ack, 999999999L ) );

  /* Forward gap and out-of-order fill-in both trigger immediate ACK. */
  FD_TEST( fd_slow_ack_recv( ack, 5UL, 3000000L, 1, max_delay )==1 );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_IMMEDIATE );
  FD_TEST( ack->ack_deadline==3000000L );
  FD_TEST( fd_slow_ack_should_send( ack, 3000000L ) );
  fd_slow_ack_on_ack_sent( ack );

  FD_TEST( fd_slow_ack_recv( ack, 3UL, 4000000L, 1, max_delay )==1 );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_IMMEDIATE );
  fd_slow_ack_on_ack_sent( ack );

  /* Zero max_ack_delay triggers an immediate ACK on the first packet. */
  FD_TEST( fd_slow_ack_recv( ack, 6UL, 5000000L, 1, 0L )==1 );
  FD_TEST( ack->ack_needed==FD_SLOW_ACK_IMMEDIATE );
  FD_TEST( ack->ack_deadline==5000000L );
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
