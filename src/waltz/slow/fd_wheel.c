#include "fd_wheel.h"
#include "../../util/log/fd_log.h"

/* sweep_reset rewinds the drain cursor for a sweep up to target, or
   idles it if target is LONG_MIN. */

static inline void
sweep_reset( fd_wheel_t * wheel,
             long         target ) {
  wheel->drain_target = target;
  wheel->drain_lvl    = 0U;
  wheel->drain_step   = 0U;
  wheel->drain_next   = FD_WHEEL_IDX_NULL;
}

void
fd_wheel_init( fd_wheel_t *       wheel,
               fd_wheel_timer_t * pool,
               long               now ) {
  for( ulong i=0UL; i<FD_WHEEL_LEVEL_CNT; i++ ) {
    for( ulong j=0UL; j<FD_WHEEL_BUCKET_CNT; j++ ) wheel->map[ i ][ j ] = FD_WHEEL_IDX_NULL;
  }
  fd_memset( wheel->non_empty, 0, sizeof(wheel->non_empty) );
  long aligned       = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );
  wheel->pool        = pool;
  wheel->base        = aligned;
  wheel->insert_base = aligned;
  wheel->timer_cnt   = 0UL;
  sweep_reset( wheel, LONG_MIN );
}

void
fd_wheel_fini( fd_wheel_t * wheel ) {
  wheel->pool = NULL;
}

/* wheel_level picks the finest level whose bucket ring spans deadline
   from base without wrapping.  If a level spans deadline, all coarser
   levels do too, so this is the number of levels that don't. */

static inline uint
wheel_level( long base,
             long deadline ) {
  uint level = 0U;
  for( uint i=0U; i<FD_WHEEL_LEVEL_CNT-1U; i++ ) {
    ulong dist = ((ulong)deadline >> FD_WHEEL_SHIFT( i )) - ((ulong)base >> FD_WHEEL_SHIFT( i ));
    level += (uint)( dist >= (ulong)FD_WHEEL_BUCKET_CNT );
  }
  return level;
}

void
fd_wheel_insert( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer ) {
  fd_wheel_timer_t * pool   = wheel->pool;
  ulong              idx_ul = (ulong)( timer - pool );
  FD_CHECK_CRIT( idx_ul < (ulong)FD_WHEEL_IDX_NULL, "timer index out of range" );
  uint               idx    = (uint)idx_ul;

  long  base    = wheel->insert_base;
  uint  top     = FD_WHEEL_LEVEL_CNT - 1U;
  ulong top_end = (((ulong)base >> FD_WHEEL_SHIFT( top )) + FD_WHEEL_BUCKET_CNT) << FD_WHEEL_SHIFT( top );
  long  max     = (long)fd_ulong_min( top_end - 1UL, (ulong)LONG_MAX );
  timer->deadline = fd_long_min( fd_long_max( timer->deadline, base ), max );

  uint level = wheel_level( base, timer->deadline );
  uint slot  = FD_WHEEL_SLOT( level, timer->deadline );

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
  FD_CHECK_CRIT( wheel->timer_cnt > 0UL, "corruption detected" );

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

  if( FD_UNLIKELY( idx == wheel->drain_next ) ) wheel->drain_next = next;

  timer->prev = FD_WHEEL_IDX_NULL;
  timer->next = FD_WHEEL_IDX_NULL;
  wheel->timer_cnt--;
  return timer;
}

/* find_bucket scans the bucket ring of lvl for a non-empty bucket at
   offsets [off,cnt) from bucket start.  Returns the first such offset,
   or a value >=cnt if there is none. */

static inline uint
find_bucket( fd_wheel_t const * wheel,
             uint               lvl,
             ulong              start,
             uint               off,
             uint               cnt ) {
  while( off < cnt ) {
    uint  slot = (uint)( start + off ) & (FD_WHEEL_BUCKET_CNT - 1U);
    ulong bits = wheel->non_empty[ lvl ][ slot >> 6 ] >> (slot & 63U);
    if( bits ) return off + (uint)fd_ulong_find_lsb( bits );
    off += 64U - (slot & 63U);
  }
  return off;
}

long
fd_wheel_next_deadline( fd_wheel_t const * wheel ) {
  if( FD_UNLIKELY( !wheel->timer_cnt ) ) return LONG_MAX;

  ulong best = (ulong)LONG_MAX;
  for( uint lvl=0U; lvl<FD_WHEEL_LEVEL_CNT; lvl++ ) {
    ulong start = (ulong)wheel->base >> FD_WHEEL_SHIFT( lvl );
    uint  off   = find_bucket( wheel, lvl, start, 0U, FD_WHEEL_BUCKET_CNT );
    if( off < FD_WHEEL_BUCKET_CNT ) best = fd_ulong_min( best, (start + off + 1UL) << FD_WHEEL_SHIFT( lvl ) );
  }

  /* An unfinished sweep may still have expired timers to return */
  if( FD_UNLIKELY( wheel->base < wheel->insert_base ) ) best = fd_ulong_min( best, (ulong)wheel->insert_base );
  return (long)best;
}

/* sweep_next_bucket points drain_next at the first timer of the next
   non-empty bucket that ends by drain_target.  Returns 0 if all such
   buckets were swept, 1 otherwise. */

static int
sweep_next_bucket( fd_wheel_t * wheel ) {
  for( ; wheel->drain_lvl<FD_WHEEL_LEVEL_CNT; wheel->drain_lvl++, wheel->drain_step=0U ) {
    uint  lvl   = wheel->drain_lvl;
    ulong start = (ulong)wheel->base         >> FD_WHEEL_SHIFT( lvl );
    ulong end   = (ulong)wheel->drain_target >> FD_WHEEL_SHIFT( lvl );
    uint  cnt   = (uint)fd_ulong_min( end - start, FD_WHEEL_BUCKET_CNT );
    uint  off   = find_bucket( wheel, lvl, start, wheel->drain_step, cnt );
    if( off < cnt ) {
      wheel->drain_next = wheel->map[ lvl ][ (start + off) & (FD_WHEEL_BUCKET_CNT - 1U) ];
      wheel->drain_step = off + 1U;
      return 1;
    }
  }
  return 0;
}

fd_wheel_timer_t *
fd_wheel_pop_expired( fd_wheel_t * wheel,
                      long         now ) {
  now = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );

  while( wheel->timer_cnt ) {
    if( wheel->drain_target == LONG_MIN || FD_UNLIKELY( now < wheel->drain_target ) ) {
      if( now <= wheel->base ) return NULL;
      sweep_reset( wheel, now );
    }
    wheel->insert_base = fd_long_max( wheel->insert_base, now );

    while( wheel->drain_next != FD_WHEEL_IDX_NULL || sweep_next_bucket( wheel ) ) {
      fd_wheel_timer_t * timer = &wheel->pool[ wheel->drain_next ];
      /* Timers inserted during the sweep can share a bucket with expired ones */
      if( FD_UNLIKELY( timer->deadline >= wheel->drain_target ) ) {
        wheel->drain_next = timer->next;
        continue;
      }
      fd_wheel_remove( wheel, timer ); /* also advances drain_next */
      if( !wheel->timer_cnt ) {
        wheel->base = fd_long_max( wheel->base, now );
        sweep_reset( wheel, LONG_MIN );
      }
      return timer;
    }

    wheel->base = wheel->drain_target;
    sweep_reset( wheel, LONG_MIN );
  }

  wheel->base        = fd_long_max( wheel->base,        now );
  wheel->insert_base = fd_long_max( wheel->insert_base, now );
  sweep_reset( wheel, LONG_MIN );
  return NULL;
}
