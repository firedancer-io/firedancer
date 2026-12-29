#include "fd_slow_ack.h"
#include "fd_slow_frame.h"
#include "../../util/bits/fd_sat.h"

/* varint_enc_u8 writes a small QUIC varint up to 255 in one or two
   bytes, assuming the caller has already verified buffer space. */

static inline ulong
varint_enc_u8( uchar * out,
               uint    v ) {
  __CPROVER_assert( v <= 255U, "ack small varint <= 255" );
  __CPROVER_assert( __CPROVER_w_ok( out, v < 64U ? 1UL : 2UL ), "ack u8 varint out writable" );
  if( FD_LIKELY( v < 64U ) ) {
    out[ 0 ] = (uchar)v;
    return 1UL;
  }
  FD_STORE( ushort, out, (ushort)( 0x0040U | (v << 8) ) );
  return 2UL;
}

/* schedule_ack updates RFC 9000 Section 13.2 delayed-ACK state when an
   ACK-eliciting packet arrives. */

static inline void
schedule_ack( fd_slow_ack_t * ack,
              long            now,
              int             out_of_order,
              long            max_ack_delay_ns ) {
  ack->ack_eliciting_cnt = fd_uint_sat_add( ack->ack_eliciting_cnt, 1U );
  if( ack->ack_eliciting_cnt >= 2U || out_of_order || max_ack_delay_ns <= 0L ) {
    ack->ack_needed   = FD_SLOW_ACK_IMMEDIATE;
    ack->ack_deadline = fd_long_min( ack->ack_deadline, now );
  } else if( ack->ack_needed == FD_SLOW_ACK_NONE ) {
    ack->ack_needed   = FD_SLOW_ACK_DELAYED;
    ack->ack_deadline = fd_long_sat_add( now, max_ack_delay_ns );
  }
}

/* recv_slow handles a first packet other than 0, skipped packet numbers,
   and out-of-order packets.  It is out of line to keep the in-order path
   small. */

static __attribute__((noinline)) int
recv_slow( fd_slow_ack_t * ack,
           ulong           pn,
           long            now,
           int             ack_eliciting,
           long            max_ack_delay_ns ) {
  if( FD_UNLIKELY( fd_slow_ack_is_dup( ack, pn ) ) ) return 0;

  ulong * mask  = ack->mask;
  ulong   hi    = ack->largest_rx_pn;
  int     first = hi == FD_SLOW_PN_NONE;
  if( first || pn > hi ) {
    /* Slide the window forward, top word first */
    ulong words = (pn - hi) >> 6;
    ulong bits  = (pn - hi) & 63UL;
    for( ulong i=FD_SLOW_ACK_WIN_WORDS; i--; ) {
      ulong w1  = i >= words ? mask[ i-words     ] : 0UL;
      ulong w0  = i >  words ? mask[ i-words-1UL ] : 0UL;
      mask[ i ] = (w1 << bits) | ((w0 >> 1) >> (63UL - bits)); /* bits may be 0 */
    }
    ack->largest_rx_pn = hi = pn;
    ack->largest_rx_ts = now;
  }
  ulong delta = hi - pn;
  mask[ delta >> 6 ] |= 1UL << (delta & 63UL);

  if( ack_eliciting ) schedule_ack( ack, now, !first, max_ack_delay_ns );
  return 1;
}

int
fd_slow_ack_recv( fd_slow_ack_t * ack,
                  ulong           pn,
                  long            now,
                  int             ack_eliciting,
                  long            max_ack_delay_ns ) {
  if( FD_UNLIKELY( pn > FD_SLOW_PN_MAX || pn != ack->largest_rx_pn + 1UL ) ) {
    return recv_slow( ack, pn, now, ack_eliciting, max_ack_delay_ns );
  }

  ulong m0 = ack->mask[ 0 ];
  ulong m1 = ack->mask[ 1 ];
  ulong m2 = ack->mask[ 2 ];
  ulong m3 = ack->mask[ 3 ];
  ack->mask[ 0 ]     = (m0 << 1) | 1UL;
  ack->mask[ 1 ]     = (m1 << 1) | (m0 >> 63);
  ack->mask[ 2 ]     = (m2 << 1) | (m1 >> 63);
  ack->mask[ 3 ]     = (m3 << 1) | (m2 >> 63);
  ack->largest_rx_pn = pn;
  ack->largest_rx_ts = now;
  if( ack_eliciting ) schedule_ack( ack, now, 0, max_ack_delay_ns );
  return 1;
}

ulong
fd_slow_ack_encode_ranges( fd_slow_ack_t const * ack,
                           uchar *               out,
                           ulong                 out_max,
                           long                  now,
                           uint                  ack_delay_exp,
                           uint                  max_ranges ) {
  ulong largest = ack->largest_rx_pn;
  if( FD_UNLIKELY( largest == FD_SLOW_PN_NONE || !max_ranges ) ) return 0UL;

  ulong delay_us  = (ulong)fd_long_max( now - ack->largest_rx_ts, 0L ) / 1000UL;
  ulong ack_delay = delay_us >> fd_uint_min( ack_delay_exp, 20U );
  if( FD_UNLIKELY( 2UL + fd_slow_varint_sz( largest ) + fd_slow_varint_sz( ack_delay ) > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_ACK;
  off += fd_slow_varint_enc( out + off, out_max - off, largest );
  off += fd_slow_varint_enc( out + off, out_max - off, ack_delay );
  ulong body = off + 1UL; /* skip the range count */

  /* The window alternates between runs of received and missing packets,
     starting at largest.  The frame body is the length of each run minus
     one, ending with a received run. */
  uint  run_max = 2U*fd_uint_min( max_ranges, FD_SLOW_ACK_RANGE_MAX ) - 1U;
  uint  run_cnt = 0U;
  uint  start   = 0U;   /* window bit at which the current run starts */
  ulong end     = 0UL;  /* end of the last received run in out */
  off = body;
  for( uint i=0U; i<FD_SLOW_ACK_WIN_WORDS; i++ ) {
    ulong w    = ack->mask[ i ];
    ulong next = i+1U<FD_SLOW_ACK_WIN_WORDS ? ack->mask[ i+1U ] : 0UL;
    ulong last = w ^ ( (w >> 1) | (next << 63) ); /* bits at which a run ends */
    for( ; last; last = fd_ulong_pop_lsb( last ) ) {
      uint pos = 64U*i + (uint)fd_ulong_find_lsb( last );
      uint val = pos - start;
      /* The range count takes a second byte from 64 extra ranges on */
      if( FD_UNLIKELY( off + 1UL + (ulong)( val >= 64U ) + (ulong)( run_cnt >= 127U ) > out_max ) ) goto done;
      off  += varint_enc_u8( out + off, val );
      start = pos + 1U;
      run_cnt++;
      if( run_cnt & 1U       ) end = off;
      if( run_cnt == run_max ) goto done;
    }
  }
done:
  if( FD_UNLIKELY( !end ) ) return 0UL;
  uint addl_cnt = (run_cnt - 1U) / 2U;
  if( FD_UNLIKELY( addl_cnt >= 64U ) ) {
    memmove( out + body + 1UL, out + body, end - body );
    end++;
  }
  varint_enc_u8( out + body - 1UL, addl_cnt );
  return end;
}
