#include "fuzz_slow_common.h"
#include "fd_wheel.h"
#include "fd_slow_ack.h"
#include "fd_slow_inflight.h"
#include "fd_slow_loss.h"

/* Part 1: fd_wheel ***************************************************/

#define WHEEL_POOL_CNT (64U)

struct wheel_cb_ctx {
  fd_wheel_t *       wheel;
  fd_wheel_timer_t * pool;
  ulong *            meta;
  uchar *            in_wheel;
  ulong *            live_cnt;
  long               aligned_now;
  uint               fired_this_call;
};

static void
wheel_reentrant_cb( void *             vctx,
                    fd_wheel_timer_t * timer ) {
  struct wheel_cb_ctx * ctx = (struct wheel_cb_ctx *)vctx;
  uint idx = (uint)( timer - ctx->pool );
  FD_TEST( idx < WHEEL_POOL_CNT );
  FD_TEST( ctx->in_wheel[ idx ] == 1 );
  /* Every fired timer MUST have deadline < aligned_now */
  FD_TEST( timer->deadline < ctx->aligned_now );

  ctx->in_wheel[ idx ] = 0;
  (*ctx->live_cnt)--;
  ctx->fired_this_call++;
  FD_TEST( fd_wheel_cnt( ctx->wheel ) == *ctx->live_cnt );

  /* Re-entrant action encoded in side-table meta[ idx ] */
  ulong m      = ctx->meta[ idx ];
  ulong action = m & 7UL;
  uint  target = (uint)( (m >> 3) & (WHEEL_POOL_CNT - 1UL) );
  long  delta  = (long)( ((m >> 10) & 0x3ffffUL) + 1UL ) * 1000L; /* 1us..262ms */

  if( action == 1UL ) {
    /* Re-entrant sibling remove (including in the same bucket) */
    if( ctx->in_wheel[ target ] ) {
      FD_TEST( fd_wheel_remove( ctx->wheel, &ctx->pool[ target ] ) == &ctx->pool[ target ] );
      ctx->in_wheel[ target ] = 0;
      (*ctx->live_cnt)--;
    }
  } else if( action == 2UL ) {
    /* Re-entrant self re-arm into the future (must NOT fire in current advance) */
    long future = ctx->aligned_now + delta;
    if( future > ctx->aligned_now ) {
      timer->deadline  = future;
      ctx->meta[ idx ] = 0UL; /* avoid infinite self-rearm across loops */
      fd_wheel_insert( ctx->wheel, timer );
      ctx->in_wheel[ idx ] = 1;
      (*ctx->live_cnt)++;
    }
  } else if( action == 3UL ) {
    /* Re-entrant insert of another free timer into the future */
    if( !ctx->in_wheel[ target ] ) {
      long future = ctx->aligned_now + delta;
      if( future > ctx->aligned_now ) {
        ctx->pool[ target ].deadline = future;
        ctx->meta[ target ]          = 0UL;
        fd_wheel_insert( ctx->wheel, &ctx->pool[ target ] );
        ctx->in_wheel[ target ] = 1;
        (*ctx->live_cnt)++;
      }
    }
  } else if( action == 4UL ) {
    /* Re-entrant removal of 2 siblings */
    for( uint k=0U; k<2U; k++ ) {
      uint s = (target + k) & (WHEEL_POOL_CNT - 1U);
      if( ctx->in_wheel[ s ] ) {
        fd_wheel_remove( ctx->wheel, &ctx->pool[ s ] );
        ctx->in_wheel[ s ] = 0;
        (*ctx->live_cnt)--;
      }
    }
  }

  FD_TEST( fd_wheel_cnt( ctx->wheel ) == *ctx->live_cnt );
}

static void
fuzz_wheel( uchar const * data,
            ulong         size ) {
  if( size < 8UL ) return;

  static fd_wheel_t       wheel[ 1 ];
  static fd_wheel_timer_t pool[ WHEEL_POOL_CNT ];
  ulong meta[ WHEEL_POOL_CNT ];
  uchar in_wheel[ WHEEL_POOL_CNT ];
  fd_memset( meta,     0, sizeof(meta) );
  fd_memset( in_wheel, 0, sizeof(in_wheel) );
  ulong live_cnt = 0UL;
  struct wheel_cb_ctx cb_ctx = {
    .wheel           = wheel,
    .pool            = pool,
    .meta            = meta,
    .in_wheel        = in_wheel,
    .live_cnt        = &live_cnt,
    .aligned_now     = 0L,
    .fired_this_call = 0U
  };

  /* Start time in [0, ~1e18) */
  long now = (long)( read_u64_le( data ) & ((1UL << 58) - 1UL) );
  fd_wheel_new( wheel, pool, now );
  FD_TEST( fd_wheel_is_empty( wheel ) );
  FD_TEST( fd_wheel_next_deadline( wheel ) == LONG_MAX );

  uchar const * p   = data + 8UL;
  ulong         rem = size - 8UL;
  uint          ops = 0U;

  while( rem >= 6UL && ops < 128U ) {
    uchar  op = p[ 0 ] % 6U;
    uchar  a1 = p[ 1 ];
    uint   a2 = read_u32_le( p + 2UL );
    p   += 6UL;
    rem -= 6UL;
    ops++;

    switch( op ) {
    case 0U:
    case 1U: { /* Insert */
      uint idx = a1 & (WHEEL_POOL_CNT - 1U);
      if( in_wheel[ idx ] ) break;

      long dl;
      switch( (a1 >> 6) & 3U ) {
      case 0U: /* L0/L1 near future */
        dl = wheel->insert_base + (long)( a2 & 0x3fffffU );
        break;
      case 1U: /* L2/L3 or beyond range (tests clamping) */
        dl = wheel->insert_base + (long)( (ulong)(a2 & 0xffffffU) << 9 );
        break;
      case 2U: /* Past deadline (tests clamping to insert_base) */
        dl = wheel->insert_base - (long)( a2 & 0xfffffU );
        if( dl < 0L ) dl = 0L;
        break;
      default: /* Exact bucket boundary / same-bucket collision */
        dl = wheel->insert_base + (long)(a2 & 7U) * FD_WHEEL_BUCKET( a2 & 3U );
        break;
      }
      if( dl < 0L ) dl = LONG_MAX - 1L;

      (void)fd_wheel_insert_is_safe( wheel, dl );
      pool[ idx ].deadline = dl;
      meta[ idx ]          = (ulong)a2;
      fd_wheel_insert( wheel, &pool[ idx ] );
      in_wheel[ idx ] = 1;
      live_cnt++;
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 2U: { /* Remove */
      uint idx = a1 & (WHEEL_POOL_CNT - 1U);
      if( !in_wheel[ idx ] ) break;
      FD_TEST( fd_wheel_remove( wheel, &pool[ idx ] ) == &pool[ idx ] );
      in_wheel[ idx ] = 0;
      live_cnt--;
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 3U: { /* Budgeted advance (including backward jump & >range 5s+ jump) */
      long step;
      if( (a1 & 7U) == 0U ) {
        step = -(long)( a2 & 0xffffU ); /* backward jump -> must be no-op */
      } else if( (a1 & 7U) == 1U ) {
        step = (long)fd_wheel_range() + (long)( a2 & 0xffffffU ); /* >4.29s jump */
      } else {
        step = (long)( (ulong)(a2 & 0x3fffffU) << (a1 & 7U) );
      }
      long target_now = now;
      if( step > 0L && target_now > LONG_MAX - step - (1L << 24) ) {
        target_now = LONG_MAX - (1L << 24);
      } else if( step < 0L && target_now + step < 0L ) {
        target_now = 0L;
      } else {
        target_now += step;
      }

      uint max_cb = (a1 >> 4) & 7U; /* 0..7 */
      cb_ctx.aligned_now     = (long)fd_ulong_align_dn( (ulong)target_now, (ulong)FD_WHEEL_BUCKET( 0 ) );
      cb_ctx.fired_this_call = 0U;
      long prev_base = wheel->base;
      uint fired = 0U;
      fd_wheel_timer_t * t;
      while( fired < max_cb && (t = fd_wheel_pop_expired( wheel, target_now )) ) {
        wheel_reentrant_cb( &cb_ctx, t );
        fired++;
      }
      FD_TEST( fired <= max_cb );
      FD_TEST( fired == cb_ctx.fired_this_call );
      FD_TEST( wheel->base >= prev_base ); /* base NEVER regresses */
      if( target_now > now ) now = target_now;
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 4U: { /* Unbounded pop_expired drain */
      long step = (long)( (ulong)(a2 & 0x1fffffU) << (a1 & 7U) );
      if( now <= LONG_MAX - step - (1L << 24) ) now += step;
      cb_ctx.aligned_now     = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );
      cb_ctx.fired_this_call = 0U;
      fd_wheel_timer_t * t;
      while( (t = fd_wheel_pop_expired( wheel, now )) ) {
        wheel_reentrant_cb( &cb_ctx, t );
      }
      FD_TEST( wheel->base == wheel->insert_base );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    default: { /* Query next_deadline and optionally advance directly to it */
      long next_dl = fd_wheel_next_deadline( wheel );
      if( live_cnt == 0UL ) {
        FD_TEST( next_dl == LONG_MAX );
      } else {
        if( (a1 & 1U) && next_dl < LONG_MAX - (1L << 24) && next_dl > wheel->base ) {
          int was_caught_up = (wheel->base == wheel->insert_base);
          cb_ctx.aligned_now     = (long)fd_ulong_align_dn( (ulong)next_dl, (ulong)FD_WHEEL_BUCKET( 0 ) );
          cb_ctx.fired_this_call = 0U;
          fd_wheel_timer_t * t;
          while( (t = fd_wheel_pop_expired( wheel, next_dl )) ) {
            wheel_reentrant_cb( &cb_ctx, t );
          }
          if( was_caught_up ) {
            /* Advancing to next_deadline must fire at least one timer */
            FD_TEST( cb_ctx.fired_this_call >= 1U );
          }
          if( next_dl > now ) now = next_dl;
        }
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }
    }

    FD_TEST( fd_wheel_cnt( wheel ) == live_cnt );
    FD_TEST( fd_wheel_is_empty( wheel ) == (live_cnt == 0UL) );
    if( live_cnt == 0UL ) {
      FD_TEST( fd_wheel_next_deadline( wheel ) == LONG_MAX );
    }
  }

  fd_wheel_delete( wheel );
}

/* Part 2: fd_slow_ack ************************************************/

static void
verify_encoded_ack_matches( uchar const *               buf,
                            ulong                       buf_sz,
                            fd_slow_ack_range_t const * ranges,
                            uint                        range_cnt ) {
  FD_TEST( buf_sz >= 5UL );
  FD_TEST( buf[ 0 ] == 0x02U );
  ulong off = 1UL;
  ulong largest     = 0UL;
  ulong delay       = 0UL;
  ulong add_cnt     = 0UL;
  ulong first_range = 0UL;
  ulong n;
  n = fd_slow_varint_dec( buf + off, buf_sz - off, &largest );
  FD_TEST( n );
  off += n;
  n = fd_slow_varint_dec( buf + off, buf_sz - off, &delay );
  FD_TEST( n );
  off += n;
  n = fd_slow_varint_dec( buf + off, buf_sz - off, &add_cnt );
  FD_TEST( n );
  off += n;
  n = fd_slow_varint_dec( buf + off, buf_sz - off, &first_range );
  FD_TEST( n );
  off += n;

  FD_TEST( range_cnt >= 1U );
  FD_TEST( largest == ranges[ 0 ].hi );
  FD_TEST( largest - first_range == ranges[ 0 ].lo );
  FD_TEST( add_cnt + 1UL <= (ulong)range_cnt );

  ulong smallest = ranges[ 0 ].lo;
  for( ulong i=0UL; i<add_cnt; i++ ) {
    ulong gap  = 0UL;
    ulong rlen = 0UL;
    n = fd_slow_varint_dec( buf + off, buf_sz - off, &gap );
    FD_TEST( n );
    off += n;
    n = fd_slow_varint_dec( buf + off, buf_sz - off, &rlen );
    FD_TEST( n );
    off += n;
    FD_TEST( smallest >= 2UL );
    FD_TEST( gap <= smallest - 2UL );
    ulong hi = smallest - gap - 2UL;
    FD_TEST( rlen <= hi );
    ulong lo = hi - rlen;
    FD_TEST( hi == ranges[ i + 1UL ].hi );
    FD_TEST( lo == ranges[ i + 1UL ].lo );
    smallest = lo;
  }
  FD_TEST( off == buf_sz );
}

static void
fuzz_ack( uchar const * data,
          ulong         size ) {
  fd_slow_ack_t ack;
  fd_slow_ack_init( &ack );

  long  now     = 1000000L;
  ulong base_pn = 0UL;

  uchar const * p   = data;
  ulong         rem = size;
  uint          ops = 0U;

  while( rem >= 4UL && ops < 128U ) {
    uchar op = p[ 0 ] % 5U;
    uchar a1 = p[ 1 ];
    ushort a2 = read_u16_le( p + 2UL );
    p   += 4UL;
    rem -= 4UL;
    ops++;

    now += (long)(a1 & 31U) * 1000000L;

    switch( op ) {
    case 0U:
    case 1U: { /* is_dup + recv */
      ulong pn;
      if( (a1 & 7U) == 0U ) {
        pn = FD_SLOW_ACK_PN_MAX + 1UL + (ulong)a2; /* invalid > 2^62-1 */
      } else if( (a1 & 7U) == 1U ) {
        pn = base_pn + (ulong)( a2 & 511U ); /* leap forward */
      } else {
        long delta = (long)(a2 & 511U) - 256L;
        if( delta < 0L && (ulong)(-delta) > base_pn ) pn = 0UL;
        else pn = (ulong)((long)base_pn + delta);
        if( pn > FD_SLOW_ACK_PN_MAX ) pn = FD_SLOW_ACK_PN_MAX;
      }

      int ack_elicit   = (a1 >> 3) & 1;
      long max_ack_del = (a1 & 16U) ? 25000000L : 0L;
      uchar prev_need  = ack.ack_needed;

      int dup_before = fd_slow_ack_is_dup( &ack, pn );
      int added      = fd_slow_ack_recv( &ack, pn, now, ack_elicit, max_ack_del );
      FD_TEST( added == !dup_before );
      if( added ) {
        FD_TEST( fd_slow_ack_is_dup( &ack, pn ) == 1 );
        if( pn > base_pn ) base_pn = pn;
        /* Non-ACK-eliciting packets must never trigger ACK from NONE */
        if( !ack_elicit && prev_need == FD_SLOW_ACK_NONE ) {
          FD_TEST( ack.ack_needed == FD_SLOW_ACK_NONE );
        }
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 2U: { /* should_send + on_ack_sent */
      int should = fd_slow_ack_should_send( &ack, now );
      if( should || (a1 & 1U) ) {
        fd_slow_ack_on_ack_sent( &ack );
        FD_TEST( ack.ack_needed == FD_SLOW_ACK_NONE );
        FD_TEST( ack.ack_eliciting_cnt == 0U );
      }
      break;
    }

    case 3U: { /* extract_ranges + bitmap consistency */
      uint max_r = (uint)( a1 % 130U ); /* covers 0..129 */
      fd_slow_ack_range_t ranges[ FD_SLOW_ACK_RANGE_MAX ];
      uint cnt = fd_slow_ack_extract_ranges( &ack, ranges, max_r );
      FD_TEST( cnt <= max_r );
      FD_TEST( cnt <= FD_SLOW_ACK_RANGE_MAX );

      if( ack.largest_rx_pn == FD_SLOW_ACK_PN_NONE || max_r == 0U ) {
        FD_TEST( cnt == 0U );
      } else {
        FD_TEST( cnt >= 1U );
        FD_TEST( ranges[ 0 ].hi == ack.largest_rx_pn );
        for( uint i=0U; i<cnt; i++ ) {
          FD_TEST( ranges[ i ].lo <= ranges[ i ].hi );
          FD_TEST( ranges[ i ].hi <= ack.largest_rx_pn );
          if( i > 0U ) {
            FD_TEST( ranges[ i - 1U ].lo >= 2UL );
            FD_TEST( ranges[ i ].hi <= ranges[ i - 1U ].lo - 2UL );
          }
          for( ulong q=ranges[ i ].lo; q<=ranges[ i ].hi; q++ ) {
            FD_TEST( fd_slow_ack_is_dup( &ack, q ) == 1 );
          }
        }
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    default: { /* encode_ranges + wire verification */
      uchar out[ 512 ];
      ulong out_max   = (ulong)( a2 % (sizeof(out) + 1UL) );
      uint  delay_exp = (uint)( a1 & 31U ); /* includes >20 clamp check */
      uint  max_r     = (uint)( (a1 >> 4) + 1U );

      ulong enc_sz = fd_slow_ack_encode_ranges( &ack, out, out_max, now, delay_exp, max_r );
      FD_TEST( enc_sz <= out_max );
      if( enc_sz > 0UL ) {
        fd_slow_ack_range_t ranges[ FD_SLOW_ACK_RANGE_MAX ];
        uint rcnt = fd_slow_ack_extract_ranges( &ack, ranges, max_r );
        verify_encoded_ack_matches( out, enc_sz, ranges, rcnt );
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }
    }
  }
}

/* Part 3: fd_slow_inflight *******************************************/

#define INFLIGHT_POOL_PAGES (16U)
#define INFLIGHT_SHADOW_MAX (INFLIGHT_POOL_PAGES * FD_SLOW_INFLIGHT_PAGE_ELE_CNT)

struct shadow_ele {
  ulong  pktnum;
  long   sent_ts;
  ushort pkt_bytes;
  uchar  flags;
  uchar  live;
};

struct cb_count_ctx {
  ulong cnt;
  ulong bytes;
};

static void
inflight_count_cb( void *                     vctx,
                   fd_slow_inflight_t const * ele ) {
  struct cb_count_ctx * c = (struct cb_count_ctx *)vctx;
  c->cnt++;
  if( ele->flags & FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) c->bytes += ele->pkt_bytes;
}

static void
fuzz_inflight( uchar const * data,
               ulong         size ) {
  if( size < 8UL ) return;

  static uchar pool_mem[ 65536UL ] __attribute__((aligned(64)));
  ulong fp = fd_slow_inflight_pool_footprint( INFLIGHT_POOL_PAGES );
  FD_TEST( fp <= sizeof(pool_mem) );
  fd_slow_inflight_page_t * pool =
      fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( pool_mem, INFLIGHT_POOL_PAGES ) );
  FD_TEST( pool );

  fd_slow_inflight_list_t list[ 1 ];
  fd_slow_inflight_list_new( list );
  uint page_cnt  = 0U;
  uint max_pages = 1U + ( data[ 0 ] % INFLIGHT_POOL_PAGES );

  struct shadow_ele sh[ INFLIGHT_SHADOW_MAX ];
  uint sh_cnt = 0U;

  ulong next_pn = (ulong)( data[ 1 ] );
  long  now     = 1000000L;

  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt ) == 0 );

  uchar const * p   = data + 2UL;
  ulong         rem = size - 2UL;
  uint          ops = 0U;

  while( rem >= 5UL && ops < 128U ) {
    uchar  op = p[ 0 ] % 6U;
    uchar  a1 = p[ 1 ];
    uchar  a2 = p[ 2 ];
    ushort a3 = read_u16_le( p + 3UL );
    p   += 5UL;
    rem -= 5UL;
    ops++;

    now += (long)( a1 & 15U ) * 1000000L;

    switch( op ) {
    case 0U:
    case 1U: { /* Insert */
      ulong pn_step = (a1 & 16U) ? 0UL : (1UL + (ulong)( a1 & 7U ));
      if( a1 == 0xffU ) {
        /* Test invalid > 2^62-1 rejection */
        FD_TEST( fd_slow_inflight_insert(
            list, pool, &page_cnt, max_pages,
            FD_SLOW_INFLIGHT_PKTNUM_MAX + 1UL, now, 1200U,
            FD_SLOW_INFLIGHT_TYPE_STREAM, FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) == NULL );
        break;
      }
      ulong  pn    = next_pn + pn_step;
      ushort bytes = (ushort)( a3 % 1500U );
      uchar  type  = (uchar)( 1U + (a2 % 9U) );
      uchar  flags = (uchar)( a2 & 3U );

      fd_slow_inflight_t * ele = fd_slow_inflight_insert(
          list, pool, &page_cnt, max_pages, pn, now, bytes, type, flags );
      if( ele ) {
        FD_TEST( page_cnt <= max_pages );
        next_pn = pn;
        FD_TEST( sh_cnt < INFLIGHT_SHADOW_MAX );
        sh[ sh_cnt++ ] = (struct shadow_ele) {
          .pktnum    = pn,
          .sent_ts   = now,
          .pkt_bytes = bytes,
          .flags     = flags,
          .live      = 1
        };
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 2U: { /* ack_ranges (descending ranges) */
      fd_slow_ack_range_t ranges[ 8 ];
      uint rcnt = 1U + (a1 & 7U);
      ulong hi  = next_pn + (ulong)( a2 & 3U );
      uint  actual = 0U;
      for( uint i=0U; i<rcnt; i++ ) {
        ulong span = (ulong)( (a3 >> (i & 7U)) & 7U );
        ulong lo   = hi > span ? (hi - span) : 0UL;
        ranges[ actual++ ] = (fd_slow_ack_range_t){ .lo = lo, .hi = hi };
        ulong gap = 2UL + (ulong)( (a1 + i) & 7U );
        if( lo < gap ) break;
        hi = lo - gap;
      }

      /* Compute expected ACK stats from shadow */
      ulong exp_cnt   = 0UL;
      ulong exp_bytes = 0UL;
      for( uint j=0U; j<sh_cnt; j++ ) {
        if( !sh[ j ].live ) continue;
        for( uint i=0U; i<actual; i++ ) {
          if( sh[ j ].pktnum >= ranges[ i ].lo && sh[ j ].pktnum <= ranges[ i ].hi ) {
            sh[ j ].live = 0;
            exp_cnt++;
            if( sh[ j ].flags & FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) exp_bytes += sh[ j ].pkt_bytes;
            break;
          }
        }
      }

      fd_slow_inflight_ack_res_t res;
      struct cb_count_ctx cb = { 0 };
      if( a2 & 1U ) {
        fd_slow_inflight_ack_ranges( list, pool, &page_cnt, ranges, actual, &res );
        cb.cnt   = res.acked_cnt;
        cb.bytes = res.acked_bytes;
      } else {
        fd_slow_inflight_ack_res_init( &res );
        fd_slow_inflight_ack_cursor_t cur;
        fd_slow_inflight_ack_cursor_init( &cur, list );
        for( uint i=0U; i<actual; i++ ) {
          fd_slow_inflight_t ele;
          while( fd_slow_inflight_ack_range_pop(
              &cur, list, pool, &page_cnt, ranges[ i ].lo, ranges[ i ].hi, &res, &ele ) ) {
            inflight_count_cb( &cb, &ele );
          }
        }
      }
      FD_TEST( res.acked_cnt   == exp_cnt );
      FD_TEST( res.acked_bytes == exp_bytes );
      FD_TEST( cb.cnt          == exp_cnt );
      FD_TEST( cb.bytes        == exp_bytes );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 3U: { /* loss_pop / detect_lost */
      ulong largest_acked = next_pn > (ulong)(a1 & 15U) ? (next_pn - (ulong)(a1 & 15U)) : next_pn;
      long  loss_delay    = (long)( 1U + (a3 & 0x3ffU) ) * 1000000L;

      ulong exp_cnt   = 0UL;
      ulong exp_bytes = 0UL;
      for( uint j=0U; j<sh_cnt; j++ ) {
        if( !sh[ j ].live ) continue;
        if( sh[ j ].pktnum < largest_acked &&
            ( (largest_acked - sh[ j ].pktnum >= FD_SLOW_INFLIGHT_PKT_THRESHOLD) ||
              (now - sh[ j ].sent_ts >= loss_delay) ) ) {
          sh[ j ].live = 0;
          exp_cnt++;
          if( sh[ j ].flags & FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) exp_bytes += sh[ j ].pkt_bytes;
        }
      }

      fd_slow_inflight_loss_res_t lres;
      struct cb_count_ctx cb = { 0 };
      if( a2 & 1U ) {
        fd_slow_inflight_detect_lost(
            list, pool, &page_cnt, largest_acked, now, loss_delay, &lres );
        cb.cnt   = lres.lost_cnt;
        cb.bytes = lres.lost_bytes;
      } else {
        fd_slow_inflight_loss_res_init( &lres );
        fd_slow_inflight_t ele;
        while( fd_slow_inflight_loss_pop(
            list, pool, &page_cnt, largest_acked, now, loss_delay, &lres, &ele ) ) {
          inflight_count_cb( &cb, &ele );
        }
      }
      FD_TEST( lres.lost_cnt   == exp_cnt );
      FD_TEST( lres.lost_bytes == exp_bytes );
      FD_TEST( cb.cnt          == exp_cnt );
      FD_TEST( cb.bytes        == exp_bytes );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 4U: { /* remove half-open range [p0, p1) */
      ulong p0 = next_pn > (ulong)(a1 & 31U) ? (next_pn - (ulong)(a1 & 31U)) : 0UL;
      ulong p1 = p0 + (ulong)( a2 & 31U );
      for( uint j=0U; j<sh_cnt; j++ ) {
        if( sh[ j ].live && sh[ j ].pktnum >= p0 && sh[ j ].pktnum < p1 ) {
          sh[ j ].live = 0;
        }
      }
      fd_slow_inflight_remove( list, pool, &page_cnt, p0, p1 );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    default: { /* remove_all */
      fd_slow_inflight_remove_all( list, pool, &page_cnt );
      sh_cnt = 0U;
      FD_TEST( page_cnt == 0U );
      FD_TEST( fd_slow_inflight_list_is_empty( list, pool ) );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }
    }

    /* Compact dead prefix in shadow & verify oldest sent_ts + structural invariants */
    long expected_oldest_ts = -1L;
    uint live_total = 0U;
    for( uint j=0U; j<sh_cnt; j++ ) {
      if( sh[ j ].live ) {
        if( expected_oldest_ts == -1L ) expected_oldest_ts = sh[ j ].sent_ts;
        live_total++;
      }
    }
    if( !live_total ) sh_cnt = 0U;

    FD_TEST( fd_slow_inflight_next_sent_ts( list, pool ) == expected_oldest_ts );
    (void)fd_slow_inflight_next_timeout( list, pool, 10000000L );
    FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt ) == 0 );
  }

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( page_cnt == 0U );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt ) == 0 );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) );
}

/* Part 4: fd_slow_loss ***********************************************/

static void
fuzz_loss( uchar const * data,
           ulong         size ) {
  if( size < 16UL ) return;

  fd_slow_rtt_t rtt;
  fd_slow_cc_t  cc;
  fd_slow_rtt_init( &rtt );

  ulong init_dgram = read_u64_le( data );
  long  now        = (long)read_u64_le( data + 8UL );
  fd_slow_cc_init( &cc, init_dgram, now );

  FD_TEST( cc.max_dgram_sz >= FD_SLOW_CC_MIN_DGRAM_SZ );
  FD_TEST( cc.max_dgram_sz <= FD_SLOW_CC_MAX_DGRAM_SZ );
  FD_TEST( cc.cwnd >= cc.min_cwnd );
  FD_TEST( cc.cwnd <= FD_SLOW_CC_CWND_MAX );

  uchar const * p   = data + 16UL;
  ulong         rem = size - 16UL;
  uint          ops = 0U;

  while( rem >= 12UL && ops < 128U ) {
    uchar op = p[ 0 ] % 7U;
    uchar a1 = p[ 1 ];
    ushort a2 = read_u16_le( p + 2UL );
    long   v0 = (long)read_u64_le( p + 4UL );
    p   += 12UL;
    rem -= 12UL;
    ops++;

    switch( op ) {
    case 0U: { /* rtt_update */
      long latest_rtt  = v0;
      long ack_delay   = (long)a2 * 100000L;
      long max_ack_del = (a1 & 1U) ? -(long)a2 : ((long)a2 * 1000000L);
      int  confirmed   = (a1 >> 1) & 1;
      fd_slow_rtt_update( &rtt, latest_rtt, ack_delay, max_ack_del, confirmed, now );
      FD_TEST( rtt.has_sample == 1 );
      FD_TEST( rtt.smoothed_rtt >= 1L );
      FD_TEST( rtt.rttvar >= 0L );
      FD_TEST( rtt.min_rtt >= 1L );
      long ld = fd_slow_loss_delay( &rtt );
      FD_TEST( ld >= FD_SLOW_GRANULARITY_NS );
      long pto = fd_slow_pto_ns( &rtt, max_ack_del, (a1 >> 2) & 1, cc.pto_cnt );
      FD_TEST( pto > 0L );
      FD_TEST( pto <= LONG_MAX / 2L );
      long pcp = fd_slow_persistent_congestion_period( &rtt, max_ack_del );
      FD_TEST( pcp > 0L );
      FD_TEST( pcp <= LONG_MAX / 2L );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 1U: { /* on_sent */
      ulong bytes = (a1 & 1U) ? (ulong)a2 : (ulong)v0;
      (void)fd_slow_cc_can_send( &cc, bytes );
      fd_slow_cc_on_sent( &cc, bytes );
      break;
    }

    case 2U: { /* on_acked */
      ulong acked = (a1 & 1U) ? (ulong)a2 : ((ulong)v0 & 0xffffffUL);
      long  sent  = now - (long)(a2 & 0xfffU) * 1000L;
      fd_slow_cc_on_acked( &cc, acked, sent, (a1 >> 1) & 1 );
      FD_TEST( cc.pto_cnt == 0U );
      break;
    }

    case 3U: { /* on_lost */
      ulong lost = (a1 & 1U) ? (ulong)a2 : ((ulong)v0 & 0xffffffUL);
      long  sent = now - (long)(a2 & 0xfffU) * 1000L;
      fd_slow_cc_on_lost( &cc, lost, sent, now );
      break;
    }

    case 4U: { /* on_persistent_congestion */
      long max_ack_del = (long)(a2 & 0xffU) * 1000000L;
      long t0 = rtt.first_rtt_ts + (long)(a1 & 15U) * 1000000L;
      long t1 = t0 + (v0 & 0x3ffffffffL);
      int  pc = fd_slow_cc_on_persistent_congestion( &cc, &rtt, max_ack_del, t0, t1 );
      if( pc ) {
        FD_TEST( cc.cwnd == cc.min_cwnd );
        FD_TEST( cc.recovery_start_ts == LONG_MIN );
      }
      break;
    }

    case 5U: { /* on_pto */
      fd_slow_cc_on_pto( &cc );
      long pto = fd_slow_pto_ns( &rtt, FD_SLOW_DEFAULT_MAX_ACK_DELAY_NS, a1 & 1, cc.pto_cnt );
      FD_TEST( pto > 0L );
      FD_TEST( pto <= LONG_MAX / 2L );
      break;
    }

    default: { /* pace_refill & pace_next_ts (including negative & tight-poll timestamps) */
      if( (a1 & 3U) == 0U ) {
        now = v0; /* arbitrary signed long timestamp */
      } else {
        long dt = (long)( a2 + 1U ) * ((a1 & 4U) ? 500L : 1000000L);
        if( now <= LONG_MAX - dt ) now += dt;
      }
      fd_slow_cc_pace_refill( &cc, &rtt, now );
      FD_TEST( cc.pace_tokens <= cc.pace_burst_max );
      ulong req = (ulong)( a2 % 16384U );
      long next_ts = fd_slow_cc_pace_next_ts( &cc, &rtt, req, now );
      FD_TEST( next_ts >= now );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }
    }

    /* Core CC invariants on every step */
    FD_TEST( cc.cwnd >= cc.min_cwnd );
    FD_TEST( cc.cwnd <= FD_SLOW_CC_CWND_MAX );
    FD_TEST( cc.pace_tokens <= cc.pace_burst_max );
  }
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( !size ) return 0;

  uchar mode = data[ 0 ] & 3U;
  uchar const * sub    = data + 1UL;
  ulong         sub_sz = size - 1UL;

  switch( mode ) {
  case 0U:
    fuzz_wheel( sub, sub_sz );
    break;
  case 1U:
    fuzz_ack( sub, sub_sz );
    break;
  case 2U:
    fuzz_inflight( sub, sub_sz );
    break;
  default:
    fuzz_loss( sub, sub_sz );
    break;
  }

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
