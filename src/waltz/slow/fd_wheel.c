#include "fd_wheel.h"
#include "../../util/log/fd_log.h"

fd_wheel_t *
fd_wheel_new( fd_wheel_t *       wheel,
              fd_wheel_timer_t * pool,
              long               now ) {
  for( ulong i=0UL; i<FD_WHEEL_LEVEL_CNT; i++ ) {
    for( ulong j=0UL; j<FD_WHEEL_BUCKET_CNT; j++ ) {
      wheel->map[ i ][ j ] = FD_WHEEL_IDX_NULL;
    }
    for( ulong w=0UL; w<FD_WHEEL_BITMAP_WORDS; w++ ) {
      wheel->non_empty[ i ][ w ] = 0UL;
    }
  }
  long aligned        = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );
  wheel->pool         = pool;
  wheel->base         = aligned;
  wheel->insert_base  = aligned;
  wheel->drain_target = LONG_MIN;
  wheel->timer_cnt    = 0UL;
  wheel->drain_lvl    = 0U;
  wheel->drain_step   = 0U;
  wheel->drain_next   = FD_WHEEL_IDX_NULL;
  wheel->drain_in_bkt = 0U;
  return wheel;
}

void *
fd_wheel_delete( fd_wheel_t * wheel ) {
  wheel->pool         = NULL;
  wheel->base         = LONG_MAX;
  wheel->insert_base  = LONG_MAX;
  wheel->drain_target = LONG_MIN;
  wheel->timer_cnt    = 0UL;
  wheel->drain_lvl    = 0U;
  wheel->drain_step   = 0U;
  wheel->drain_next   = FD_WHEEL_IDX_NULL;
  wheel->drain_in_bkt = 0U;
  return wheel;
}

/* Level selection using clz/find_msb with exact borrow adjustment so
   (dead_b - base_b) < FD_WHEEL_BUCKET_CNT holds for the selected level
   whenever deadline < top_base + fd_wheel_range(). */

static inline uint
wheel_level( long base,
             long deadline ) {
  ulong d   = (ulong)deadline - (ulong)base;
  uint  lvl = (uint)fd_ulong_find_msb( (d >> (FD_WHEEL_LG_GRANULE + FD_WHEEL_LG_BUCKET_CNT - FD_WHEEL_LG_STEP)) | 1UL )
              / (uint)FD_WHEEL_LG_STEP;
  lvl = fd_uint_min( lvl, FD_WHEEL_LEVEL_CNT - 1U );
  ulong shift  = (ulong)FD_WHEEL_SHIFT( lvl );
  ulong base_b = (ulong)base     >> shift;
  ulong dead_b = (ulong)deadline >> shift;
  lvl += (uint)( lvl < FD_WHEEL_LEVEL_CNT - 1U && (dead_b - base_b) >= (ulong)FD_WHEEL_BUCKET_CNT );
  return lvl;
}

void
fd_wheel_insert( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer ) {
  fd_wheel_timer_t * pool   = wheel->pool;
  ulong              idx_ul = (ulong)( timer - pool );
  FD_CHECK_CRIT( idx_ul < (ulong)FD_WHEEL_IDX_NULL, "timer index out of range" );
  uint               idx    = (uint)idx_ul;

  long base = wheel->insert_base;
  if( FD_UNLIKELY( timer->deadline < base ) ) {
    timer->deadline = base;
  }
  ulong top_bucket = (ulong)FD_WHEEL_BUCKET( FD_WHEEL_LEVEL_CNT - 1 );
  ulong top_base   = (ulong)base & ~(top_bucket - 1UL);
  ulong max_dead_u = top_base + (ulong)FD_WHEEL_RANGE( FD_WHEEL_LEVEL_CNT - 1 ) - 1UL;
  if( FD_UNLIKELY( max_dead_u < top_base || max_dead_u > (ulong)LONG_MAX ) ) {
    max_dead_u = (ulong)LONG_MAX;
  }
  if( FD_UNLIKELY( (ulong)timer->deadline > max_dead_u ) ) {
    timer->deadline = (long)max_dead_u;
  }

  uint level = wheel_level( base, timer->deadline );
  uint slot  = FD_WHEEL_SLOT( level, timer->deadline );
  FD_DCHECK_CRIT( level < FD_WHEEL_LEVEL_CNT, "unreachable" );

  timer->level = level & 0x3U;
  timer->prev  = FD_WHEEL_IDX_NULL;
  timer->next  = wheel->map[ level ][ slot ];
  if( timer->next != FD_WHEEL_IDX_NULL ) {
    pool[ timer->next ].prev = idx & FD_WHEEL_IDX_NULL;
  }
  wheel->map[ level ][ slot ] = idx;
  wheel->non_empty[ level ][ slot >> 6 ] |= (1UL << (slot & 63U));
  wheel->timer_cnt++;
}

fd_wheel_timer_t *
fd_wheel_remove( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer ) {
  fd_wheel_timer_t * pool = wheel->pool;
  uint               idx  = (uint)( timer - pool );

  uint level = (uint)timer->level;
  uint slot  = FD_WHEEL_SLOT( level, timer->deadline );
  FD_CHECK_CRIT( level < FD_WHEEL_LEVEL_CNT, "corruption detected" );
  FD_CHECK_CRIT( wheel->timer_cnt > 0UL,     "corruption detected" );

  uint prev = timer->prev;
  uint next = timer->next;

  if( prev != FD_WHEEL_IDX_NULL ) {
    FD_CHECK_CRIT( pool[ prev ].level == level, "corruption detected" );
    FD_CHECK_CRIT( pool[ prev ].next  == idx,   "corruption detected" );
    pool[ prev ].next = next;
  } else {
    FD_CHECK_CRIT( wheel->map[ level ][ slot ] == idx, "corruption detected" );
    wheel->map[ level ][ slot ] = next;
    if( next == FD_WHEEL_IDX_NULL ) {
      wheel->non_empty[ level ][ slot >> 6 ] &= ~(1UL << (slot & 63U));
    }
  }
  if( next != FD_WHEEL_IDX_NULL ) {
    FD_CHECK_CRIT( pool[ next ].level == level, "corruption detected" );
    FD_CHECK_CRIT( pool[ next ].prev  == idx,   "corruption detected" );
    pool[ next ].prev = prev & FD_WHEEL_IDX_NULL;
  }

  if( FD_UNLIKELY( wheel->drain_in_bkt && idx == wheel->drain_next ) ) {
    wheel->drain_next = next;
  }

  timer->prev = FD_WHEEL_IDX_NULL;
  timer->next = FD_WHEEL_IDX_NULL;
  wheel->timer_cnt--;
  return timer;
}

long
fd_wheel_next_deadline( fd_wheel_t const * wheel ) {
  if( FD_UNLIKELY( !wheel->timer_cnt ) ) return LONG_MAX;

  long best = LONG_MAX;
  long base = wheel->base;

  for( uint lvl=0U; lvl<FD_WHEEL_LEVEL_CNT; lvl++ ) {
    ulong bucket     = (ulong)FD_WHEEL_BUCKET( lvl );
    ulong u_cur      = (ulong)base & ~(bucket - 1UL);
    uint  start_slot = (uint)((u_cur >> FD_WHEEL_SHIFT( lvl )) & (FD_WHEEL_BUCKET_CNT - 1U));
    uint  w0         = start_slot >> 6;
    uint  b0         = start_slot & 63U;

    uint found_slot = UINT_MAX;

    ulong m = wheel->non_empty[ lvl ][ w0 ] & (~0UL << b0);
    if( m ) {
      found_slot = (w0 << 6) | (uint)fd_ulong_find_lsb( m );
    } else {
      for( uint k=1U; k<FD_WHEEL_BITMAP_WORDS; k++ ) {
        uint  w  = (w0 + k) & (FD_WHEEL_BITMAP_WORDS - 1U);
        ulong mw = wheel->non_empty[ lvl ][ w ];
        if( mw ) {
          found_slot = (w << 6) | (uint)fd_ulong_find_lsb( mw );
          break;
        }
      }
      if( found_slot == UINT_MAX && b0 > 0U ) {
        ulong ml = wheel->non_empty[ lvl ][ w0 ] & ((1UL << b0) - 1UL);
        if( ml ) {
          found_slot = (w0 << 6) | (uint)fd_ulong_find_lsb( ml );
        }
      }
    }

    if( found_slot == UINT_MAX ) continue;

    uint  offset = (found_slot - start_slot) & (FD_WHEEL_BUCKET_CNT - 1U);
    ulong span   = ((ulong)offset + 1UL) << FD_WHEEL_SHIFT( lvl );
    ulong cand_u = u_cur + span;
    long  cand   = (cand_u < u_cur || cand_u > (ulong)LONG_MAX) ? LONG_MAX : (long)cand_u;
    if( cand < best ) best = cand;
  }

  if( FD_UNLIKELY( base < wheel->insert_base && best > wheel->insert_base ) ) {
    best = wheel->insert_base;
  }

  return best;
}

fd_wheel_timer_t *
fd_wheel_pop_expired( fd_wheel_t * wheel,
                      long         now ) {
  long aligned_now = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );

  for(;;) {
    if( FD_UNLIKELY( !wheel->timer_cnt ) ) {
      if( aligned_now > wheel->base )        wheel->base        = aligned_now;
      if( aligned_now > wheel->insert_base ) wheel->insert_base = aligned_now;
      wheel->drain_target = LONG_MIN;
      wheel->drain_lvl    = 0U;
      wheel->drain_step   = 0U;
      wheel->drain_next   = FD_WHEEL_IDX_NULL;
      wheel->drain_in_bkt = 0U;
      return NULL;
    }

    if( wheel->drain_target == LONG_MIN || FD_UNLIKELY( aligned_now < wheel->drain_target ) ) {
      if( FD_UNLIKELY( aligned_now <= wheel->base ) ) return NULL;
      wheel->drain_target = aligned_now;
      if( aligned_now > wheel->insert_base ) wheel->insert_base = aligned_now;
      wheel->drain_lvl    = 0U;
      wheel->drain_step   = 0U;
      wheel->drain_next   = FD_WHEEL_IDX_NULL;
      wheel->drain_in_bkt = 0U;
    } else if( aligned_now > wheel->insert_base ) {
      wheel->insert_base = aligned_now;
    }

    long target = wheel->drain_target;
    long base   = wheel->base;

    while( wheel->drain_lvl < FD_WHEEL_LEVEL_CNT ) {
      uint  lvl    = wheel->drain_lvl;
      ulong bucket = (ulong)FD_WHEEL_BUCKET( lvl );
      ulong u_cur  = (ulong)base & ~(bucket - 1UL);
      ulong rel    = (ulong)target - u_cur;
      if( rel < bucket ) {
        wheel->drain_lvl++;
        wheel->drain_step   = 0U;
        wheel->drain_in_bkt = 0U;
        continue;
      }

      ulong steps = rel >> FD_WHEEL_SHIFT( lvl );
      uint  cnt   = steps >= (ulong)FD_WHEEL_BUCKET_CNT ? FD_WHEEL_BUCKET_CNT : (uint)steps;
      uint  start = (uint)((u_cur >> FD_WHEEL_SHIFT( lvl )) & (FD_WHEEL_BUCKET_CNT - 1U));

      while( wheel->drain_step < cnt ) {
        uint slot = (start + wheel->drain_step) & (FD_WHEEL_BUCKET_CNT - 1U);

        if( !wheel->drain_in_bkt ) {
          uint  w    = slot >> 6;
          uint  b    = slot & 63U;
          uint  rem  = cnt - wheel->drain_step;
          uint  span = 64U - b;
          if( rem < span ) span = rem;
          ulong mask = (~0UL >> (64U - span)) << b;
          ulong bits = wheel->non_empty[ lvl ][ w ] & mask;
          if( !bits ) {
            wheel->drain_step += span;
            continue;
          }
          uint hit_bit       = (uint)fd_ulong_find_lsb( bits );
          wheel->drain_step += hit_bit - b;
          slot               = (w << 6) | hit_bit;
          wheel->drain_next  = wheel->map[ lvl ][ slot ];
          wheel->drain_in_bkt = 1U;
        }

        while( wheel->drain_next != FD_WHEEL_IDX_NULL ) {
          uint               idx   = wheel->drain_next;
          fd_wheel_timer_t * timer = &wheel->pool[ idx ];
          wheel->drain_next        = timer->next;

          if( FD_UNLIKELY( timer->deadline >= target ) ) continue;

          uint prev = timer->prev;
          uint next = timer->next;
          if( prev != FD_WHEEL_IDX_NULL ) {
            wheel->pool[ prev ].next = next;
          } else {
            wheel->map[ lvl ][ slot ] = next;
            if( next == FD_WHEEL_IDX_NULL ) {
              wheel->non_empty[ lvl ][ slot >> 6 ] &= ~(1UL << (slot & 63U));
            }
          }
          if( next != FD_WHEEL_IDX_NULL ) {
            wheel->pool[ next ].prev = prev & FD_WHEEL_IDX_NULL;
          }
          timer->prev = FD_WHEEL_IDX_NULL;
          timer->next = FD_WHEEL_IDX_NULL;
          wheel->timer_cnt--;
          if( wheel->timer_cnt == 0UL ) {
            if( aligned_now > wheel->base ) wheel->base = aligned_now;
            wheel->drain_target = LONG_MIN;
            wheel->drain_lvl    = 0U;
            wheel->drain_step   = 0U;
            wheel->drain_next   = FD_WHEEL_IDX_NULL;
            wheel->drain_in_bkt = 0U;
          }
          return timer;
        }

        wheel->drain_in_bkt = 0U;
        wheel->drain_step++;
      }

      wheel->drain_lvl++;
      wheel->drain_step   = 0U;
      wheel->drain_in_bkt = 0U;
    }

    wheel->base         = target;
    wheel->drain_target = LONG_MIN;
    wheel->drain_lvl    = 0U;
    wheel->drain_step   = 0U;
    wheel->drain_next   = FD_WHEEL_IDX_NULL;
    wheel->drain_in_bkt = 0U;
    if( aligned_now <= wheel->base ) return NULL;
  }
}
