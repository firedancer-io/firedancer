#include "fd_slow_ack.h"

/* Unchecked varint encoder; requires v <= FD_SLOW_VARINT_MAX and
   fd_slow_varint_sz(v) writable bytes at out (enforced under CBMC). */

static inline ulong
ack_varint_enc_unchecked( uchar * out,
                          ulong   v ) {
  __CPROVER_assert( v <= FD_SLOW_VARINT_MAX, "varint value <= FD_SLOW_VARINT_MAX" );
  __CPROVER_assert( __CPROVER_w_ok( out, fd_slow_varint_sz( v ) ), "ack varint out writable" );
  if( FD_LIKELY( v < (1UL << 6) ) ) {
    out[ 0 ] = (uchar)v;
    return 1UL;
  }
  if( FD_LIKELY( v < (1UL << 14) ) ) {
    FD_STORE( ushort, out, fd_ushort_bswap( (ushort)( 0x4000U | (uint)v ) ) );
    return 2UL;
  }
  if( FD_LIKELY( v < (1UL << 30) ) ) {
    FD_STORE( uint, out, fd_uint_bswap( 0x80000000U | (uint)v ) );
    return 4UL;
  }
  FD_STORE( ulong, out, fd_ulong_bswap( 0xc000000000000000UL | v ) );
  return 8UL;
}

/* Fast encoder for small varints in [0, 255] (enforced under CBMC).
   1 byte for [0..63], 2 bytes {0x40, (uchar)v} for [64..255]. */

static inline ulong
ack_varint_enc_u8( uchar * out,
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

/* RFC 9000 Section 13.2 delayed ACK state machine helper */

static inline void
ack_update_delayed( fd_slow_ack_t * ack,
                    long            now,
                    int             ack_eliciting,
                    int             out_of_order,
                    long            max_ack_delay_ns ) {
  if( !ack_eliciting ) return;
  uint cnt = ack->ack_eliciting_cnt;
  if( FD_LIKELY( cnt < UINT_MAX ) ) {
    cnt++;
    ack->ack_eliciting_cnt = cnt;
  }
  if( cnt >= 2U || out_of_order || max_ack_delay_ns <= 0L ) {
    ack->ack_needed   = FD_SLOW_ACK_IMMEDIATE;
    ack->ack_deadline = (ack->ack_deadline < now) ? ack->ack_deadline : now;
  } else if( ack->ack_needed == FD_SLOW_ACK_NONE ) {
    ack->ack_needed = FD_SLOW_ACK_DELAYED;
    ulong dl_u = (ulong)now + (ulong)max_ack_delay_ns;
    ack->ack_deadline = (dl_u < (ulong)now || dl_u > (ulong)LONG_MAX) ? LONG_MAX : (long)dl_u;
  }
}

/* Out-of-line handler for first-packet init (largest_rx_pn==NONE) and
   forward gaps (shift >= 2), keeping fd_slow_ack_recv a leaf function
   on the in-order (shift==1) and out-of-order fill-in paths. */

static __attribute__((noinline)) int
fd_slow_ack_recv_gap( fd_slow_ack_t * ack,
                      ulong           pn,
                      long            now,
                      int             ack_eliciting,
                      long            max_ack_delay_ns ) {
  ulong hi = ack->largest_rx_pn;
  int   out_of_order = 0;

  if( hi == FD_SLOW_ACK_PN_NONE ) {
    ack->mask[ 0 ] = 1UL;
    ack->mask[ 1 ] = 0UL;
    ack->mask[ 2 ] = 0UL;
    ack->mask[ 3 ] = 0UL;
  } else {
    ulong shift = pn - hi;
    out_of_order = 1;
    if( shift < 64UL ) {
      ulong m0 = ack->mask[ 0 ];
      ulong m1 = ack->mask[ 1 ];
      ulong m2 = ack->mask[ 2 ];
      ulong m3 = ack->mask[ 3 ];
      ulong rs = 64UL - shift;
      ack->mask[ 3 ] = (m3 << shift) | (m2 >> rs);
      ack->mask[ 2 ] = (m2 << shift) | (m1 >> rs);
      ack->mask[ 1 ] = (m1 << shift) | (m0 >> rs);
      ack->mask[ 0 ] = (m0 << shift) | 1UL;
    } else if( shift >= FD_SLOW_ACK_WIN_BITS ) {
      ack->mask[ 0 ] = 1UL;
      ack->mask[ 1 ] = 0UL;
      ack->mask[ 2 ] = 0UL;
      ack->mask[ 3 ] = 0UL;
    } else {
      ulong ws = shift >> 6;
      ulong bs = shift & 63UL;
      ulong m0 = ack->mask[ 0 ];
      ulong m1 = ack->mask[ 1 ];
      ulong m2 = ack->mask[ 2 ];
      if( bs == 0UL ) {
        if( ws == 1UL ) {
          ack->mask[ 3 ] = m2;
          ack->mask[ 2 ] = m1;
          ack->mask[ 1 ] = m0;
          ack->mask[ 0 ] = 1UL;
        } else if( ws == 2UL ) {
          ack->mask[ 3 ] = m1;
          ack->mask[ 2 ] = m0;
          ack->mask[ 1 ] = 0UL;
          ack->mask[ 0 ] = 1UL;
        } else {
          ack->mask[ 3 ] = m0;
          ack->mask[ 2 ] = 0UL;
          ack->mask[ 1 ] = 0UL;
          ack->mask[ 0 ] = 1UL;
        }
      } else {
        ulong rs = 64UL - bs;
        if( ws == 1UL ) {
          ack->mask[ 3 ] = (m2 << bs) | (m1 >> rs);
          ack->mask[ 2 ] = (m1 << bs) | (m0 >> rs);
          ack->mask[ 1 ] = (m0 << bs);
          ack->mask[ 0 ] = 1UL;
        } else if( ws == 2UL ) {
          ack->mask[ 3 ] = (m1 << bs) | (m0 >> rs);
          ack->mask[ 2 ] = (m0 << bs);
          ack->mask[ 1 ] = 0UL;
          ack->mask[ 0 ] = 1UL;
        } else {
          ack->mask[ 3 ] = (m0 << bs);
          ack->mask[ 2 ] = 0UL;
          ack->mask[ 1 ] = 0UL;
          ack->mask[ 0 ] = 1UL;
        }
      }
    }
  }

  ack->largest_rx_pn = pn;
  ack->largest_rx_ts = now;
  ack_update_delayed( ack, now, ack_eliciting, out_of_order, max_ack_delay_ns );
  return 1;
}

int
fd_slow_ack_recv( fd_slow_ack_t * ack,
                  ulong           pn,
                  long            now,
                  int             ack_eliciting,
                  long            max_ack_delay_ns ) {
  if( FD_UNLIKELY( pn > FD_SLOW_ACK_PN_MAX ) ) return 0;

  ulong hi = ack->largest_rx_pn;
  if( FD_UNLIKELY( hi == FD_SLOW_ACK_PN_NONE ) ) {
    return fd_slow_ack_recv_gap( ack, pn, now, ack_eliciting, max_ack_delay_ns );
  }

  if( FD_LIKELY( pn == hi + 1UL ) ) {
    /* In-order sequential case: shift 256-bit mask left by 1 via scalar
       add/adc chain and set bit 0. */
    ulong m0 = ack->mask[ 0 ];
    ulong m1 = ack->mask[ 1 ];
    ulong m2 = ack->mask[ 2 ];
    ulong m3 = ack->mask[ 3 ];
#if defined(__has_builtin)
#if __has_builtin(__builtin_addcl)
    ulong c0;
    ulong c1;
    ulong c2;
    ulong c3;
    ack->mask[ 0 ]     = __builtin_addcl( m0, m0, 0UL, &c0 ) | 1UL;
    ack->mask[ 1 ]     = __builtin_addcl( m1, m1, c0,  &c1 );
    ack->mask[ 2 ]     = __builtin_addcl( m2, m2, c1,  &c2 );
    ack->mask[ 3 ]     = __builtin_addcl( m3, m3, c2,  &c3 );
    (void)c3;
#else
    ack->mask[ 3 ]     = (m3 << 1) | (m2 >> 63);
    ack->mask[ 2 ]     = (m2 << 1) | (m1 >> 63);
    ack->mask[ 1 ]     = (m1 << 1) | (m0 >> 63);
    ack->mask[ 0 ]     = (m0 << 1) | 1UL;
#endif
#else
    ack->mask[ 3 ]     = (m3 << 1) | (m2 >> 63);
    ack->mask[ 2 ]     = (m2 << 1) | (m1 >> 63);
    ack->mask[ 1 ]     = (m1 << 1) | (m0 >> 63);
    ack->mask[ 0 ]     = (m0 << 1) | 1UL;
#endif
    ack->largest_rx_pn = pn;
    ack->largest_rx_ts = now;
    ack_update_delayed( ack, now, ack_eliciting, 0, max_ack_delay_ns );
    return 1;
  }

  if( pn > hi ) {
    return fd_slow_ack_recv_gap( ack, pn, now, ack_eliciting, max_ack_delay_ns );
  }

  /* Out-of-order fill-in or duplicate within [hi - 255, hi] */
  ulong delta = hi - pn;
  if( FD_UNLIKELY( delta >= FD_SLOW_ACK_WIN_BITS ) ) return 0;
  ulong widx = delta >> 6;
  ulong bit  = 1UL << (delta & 63UL);
  ulong old  = ack->mask[ widx ];
  if( FD_UNLIKELY( old & bit ) ) return 0;
  ack->mask[ widx ] = old | bit;
  ack_update_delayed( ack, now, ack_eliciting, 1, max_ack_delay_ns );
  return 1;
}

uint
fd_slow_ack_extract_ranges( fd_slow_ack_t const * ack,
                            fd_slow_ack_range_t * out_ranges,
                            uint                  max_ranges ) {
  ulong hi_pn = ack->largest_rx_pn;
  if( FD_UNLIKELY( hi_pn == FD_SLOW_ACK_PN_NONE || !max_ranges ) ) {
    return 0U;
  }

  uint cap       = fd_uint_min( max_ranges, FD_SLOW_ACK_RANGE_MAX );
  uint cnt       = 0U;
  int  in_run    = 0;
  uint run_start = 0U;

  /* Single-pass word-by-word register scan: each mask[wi] is loaded
     once; all-zero and all-one words skip 64 bits in 1 compare. */
  for( uint wi=0U; wi<FD_SLOW_ACK_WIN_WORDS; wi++ ) {
    ulong w    = ack->mask[ wi ];
    uint  base = wi << 6;

    if( w == ~0UL ) {
      if( !in_run ) {
        run_start = base;
        in_run    = 1;
      }
      continue;
    }
    if( w == 0UL ) {
      if( in_run ) {
        out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
        out_ranges[ cnt ].lo = hi_pn - (ulong)(base - 1U);
        cnt++;
        if( cnt >= cap ) return cnt;
        in_run = 0;
      }
      continue;
    }

    uint b = 0U;
    if( in_run ) {
      if( !(w & 1UL) ) {
        out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
        out_ranges[ cnt ].lo = hi_pn - (ulong)(base - 1U);
        cnt++;
        if( cnt >= cap ) return cnt;
        in_run = 0;
      } else {
        /* w != ~0UL and bit 0 is 1 -> first 0-bit is in [1, 63] */
        uint z = (uint)fd_ulong_find_lsb( ~w );
        out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
        out_ranges[ cnt ].lo = hi_pn - (ulong)(base + z - 1U);
        cnt++;
        if( cnt >= cap ) return cnt;
        in_run = 0;
        b  = z;
        w >>= z;
      }
    }

    while( w ) {
      uint s = (uint)fd_ulong_find_lsb( w );
      b  += s;
      w >>= s;
      /* Bit 0 of w is now 1; since w != ~0UL (when b==0) or top b bits
         are 0 (when b>0), ~w is guaranteed non-zero and run1 <= 64-b. */
      uint run1 = (uint)fd_ulong_find_lsb( ~w );
      if( b + run1 == 64U ) {
        run_start = base + b;
        in_run    = 1;
        break;
      }
      out_ranges[ cnt ].hi = hi_pn - (ulong)(base + b);
      out_ranges[ cnt ].lo = hi_pn - (ulong)(base + b + run1 - 1U);
      cnt++;
      if( cnt >= cap ) return cnt;
      b  += run1;
      w >>= run1;
    }
  }

  if( in_run && cnt < cap ) {
    out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
    out_ranges[ cnt ].lo = hi_pn - 255UL;
    cnt++;
  }

  return cnt;
}

/* Single-pass ACK frame encoder from the 256-bit bitmap into
   out[0..out_max) without an intermediate ranges array.  For a 256-bit
   bitmap, first_range, gap, and range length are in [0, 255] (1-2
   bytes), ack_range_count is in [0, 127] (1 byte for <= 63, 2 bytes
   for >= 64), and RFC 9000 encodes gap as zero_run_len - 1 and
   range_len as one_run_len - 1. */

ulong
fd_slow_ack_encode_ranges( fd_slow_ack_t const * ack,
                           uchar *               out,
                           ulong                 out_max,
                           long                  now,
                           uint                  ack_delay_exp,
                           uint                  max_ranges ) {
  ulong largest = ack->largest_rx_pn;
  if( FD_UNLIKELY( largest == FD_SLOW_ACK_PN_NONE || !max_ranges ) ) return 0UL;

  ulong w0 = ack->mask[ 0 ];
  if( FD_UNLIKELY( !(w0 & 1UL) ) ) return 0UL;

  /* 1. Compute RFC 9000 Section 19.3 ACK Delay */
  ulong delay_us = 0UL;
  if( now > ack->largest_rx_ts ) {
    delay_us = ((ulong)now - (ulong)ack->largest_rx_ts) / 1000UL;
  }
  uint  exp       = fd_uint_min( ack_delay_exp, 20U );
  ulong ack_delay = delay_us >> exp;
  if( FD_UNLIKELY( ack_delay > FD_SLOW_ACK_PN_MAX ) ) ack_delay = FD_SLOW_ACK_PN_MAX;

  /* 2. Find first contiguous 1-run starting at bit 0 */
  uint wi = 0U;
  uint b  = 0U;
  uint first_ones;
  if( FD_LIKELY( w0 != ~0UL ) ) {
    first_ones = (uint)fd_ulong_find_lsb( ~w0 );
    b = first_ones;
  } else {
    first_ones = 64U;
    wi = 1U;
    while( wi < FD_SLOW_ACK_WIN_WORDS ) {
      ulong w = ack->mask[ wi ];
      if( w != ~0UL ) {
        uint z = (uint)fd_ulong_find_lsb( ~w );
        first_ones += z;
        b = z;
        break;
      }
      first_ones += 64U;
      wi++;
    }
  }

  uint  first_range = first_ones - 1U; /* in [0, 255] */
  ulong hdr_sz      = 1UL
                    + fd_slow_varint_sz( largest )
                    + fd_slow_varint_sz( ack_delay )
                    + 1UL /* initial 1B slot for ack_range_count */
                    + (1UL + (ulong)( first_range >= 64U ));
  if( FD_UNLIKELY( hdr_sz > out_max ) ) return 0UL;

  /* 3. Emit fixed header directly into out */
  ulong off = 0UL;
  out[ off++ ] = 0x02U;
  off += ack_varint_enc_unchecked( out + off, largest );
  off += ack_varint_enc_unchecked( out + off, ack_delay );
  ulong rc_off = off;
  out[ off++ ] = 0U; /* patched at the end */
  off += ack_varint_enc_u8( out + off, first_range );

  uint cap      = fd_uint_min( max_ranges, FD_SLOW_ACK_RANGE_MAX );
  uint addl_cap = cap - 1U;
  uint addl_cnt = 0U;

  /* 4. Stream remaining (gap, len) pairs directly from mask[wi..3] */
  if( addl_cap > 0U && wi < FD_SLOW_ACK_WIN_WORDS ) {
    ulong w = ack->mask[ wi ] >> b;
    /* Current bit (wi*64 + b) is guaranteed to be 0 (start of a gap). */
    while( addl_cnt < addl_cap ) {
      /* Count 0-bits until next 1-bit */
      uint run0;
      if( w ) {
        uint s = (uint)fd_ulong_find_lsb( w );
        run0 = s;
        b   += s;
        w  >>= s;
      } else {
        run0 = 64U - b;
        wi++;
        while( wi < FD_SLOW_ACK_WIN_WORDS && !ack->mask[ wi ] ) {
          run0 += 64U;
          wi++;
        }
        if( wi >= FD_SLOW_ACK_WIN_WORDS ) break;
        w = ack->mask[ wi ];
        uint s = (uint)fd_ulong_find_lsb( w );
        run0 += s;
        b     = s;
        w   >>= s;
      }

      /* Count 1-bits of this ACK range (bit 0 of w is guaranteed 1) */
      uint run1;
      ulong inv = ~w;
      if( b == 0U && !inv ) {
        run1 = 64U;
        wi++;
        while( wi < FD_SLOW_ACK_WIN_WORDS && ack->mask[ wi ] == ~0UL ) {
          run1 += 64U;
          wi++;
        }
        if( wi < FD_SLOW_ACK_WIN_WORDS ) {
          ulong nw = ack->mask[ wi ];
          uint  z  = (uint)fd_ulong_find_lsb( ~nw );
          run1 += z;
          b     = z;
          w     = nw >> z;
        }
      } else {
        uint z = (uint)fd_ulong_find_lsb( inv );
        if( b + z == 64U ) {
          run1 = z;
          wi++;
          while( wi < FD_SLOW_ACK_WIN_WORDS && ack->mask[ wi ] == ~0UL ) {
            run1 += 64U;
            wi++;
          }
          if( wi < FD_SLOW_ACK_WIN_WORDS ) {
            ulong nw = ack->mask[ wi ];
            uint  nz = (uint)fd_ulong_find_lsb( ~nw );
            run1 += nz;
            b     = nz;
            w     = nw >> nz;
          }
        } else {
          run1 = z;
          b   += z;
          w  >>= z;
        }
      }

      uint  gap     = run0 - 1U; /* in [0, 253] */
      uint  rlen    = run1 - 1U; /* in [0, 254] */
      ulong pair_sz = (1UL + (ulong)( gap >= 64U )) + (1UL + (ulong)( rlen >= 64U ));

      if( FD_UNLIKELY( addl_cnt == 63U ) ) {
        /* Expanding ack_range_count from 1B to 2B requires 1 extra byte */
        if( off + 1UL + pair_sz > out_max ) break;
        memmove( out + rc_off + 2UL, out + rc_off + 1UL, off - (rc_off + 1UL) );
        off += 1UL;
      } else {
        if( off + pair_sz > out_max ) break;
      }

      off += ack_varint_enc_u8( out + off, gap );
      off += ack_varint_enc_u8( out + off, rlen );
      addl_cnt++;

      if( wi >= FD_SLOW_ACK_WIN_WORDS ) break;
    }
  }

  /* 5. Patch ack_range_count varint */
  if( FD_LIKELY( addl_cnt < 64U ) ) {
    out[ rc_off ] = (uchar)addl_cnt;
  } else {
    FD_STORE( ushort, out + rc_off, (ushort)( 0x0040U | (addl_cnt << 8) ) );
  }

  return off;
}
