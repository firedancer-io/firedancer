#ifndef HEADER_fd_src_waltz_slow_fd_wheel_h
#define HEADER_fd_src_waltz_slow_fd_wheel_h

/* fd_wheel.h -- Hierarchical timer wheel for QUIC connections

   Uses a four-level separately chained timer wheel indexed by monotonic
   nanosecond timestamps.  Timers expire in place without cascading,
   never early and at most one tick of their installed level late. */

#include "../../util/bits/fd_bits.h"

/* The following are hardcoded wheel timing parameters.
   The levels were hand-tuned to perform well for a QUIC client in
   Europe connecting to all staked Solana mainnet nodes (Jun 2026).

   | Lvl | Window                 | Tick    |
   |-----|------------------------|---------|
   | L0  | [    0 ms,    1.05 ms) |    2 us |
   | L1  | [ 1.05 ms,   16.8  ms) |   33 us |
   | L2  | [16.8  ms,  268    ms) |  524 us |
   | L3  | [268   ms, 4300    ms) | 8389 us | */

#define FD_WHEEL_LG_BUCKET_CNT  9
#define FD_WHEEL_LEVEL_CNT      4
#define FD_WHEEL_LG_GRANULE    11
#define FD_WHEEL_LG_STEP        4

#define FD_WHEEL_BUCKET_CNT   (1U << FD_WHEEL_LG_BUCKET_CNT)
#define FD_WHEEL_SHIFT(lvl)   (FD_WHEEL_LG_GRANULE + (lvl) * FD_WHEEL_LG_STEP)
#define FD_WHEEL_BUCKET(lvl)  (1L << FD_WHEEL_SHIFT( lvl ))
#define FD_WHEEL_RANGE(lvl)   (((long)FD_WHEEL_BUCKET_CNT) << FD_WHEEL_SHIFT( lvl ))
#define FD_WHEEL_SLOT(lvl,ts) ((uint)(((ulong)(ts) >> FD_WHEEL_SHIFT( lvl )) & (FD_WHEEL_BUCKET_CNT - 1U)))

#define FD_WHEEL_BITMAP_WORDS (FD_WHEEL_BUCKET_CNT / 64U)

/* Sentinel pool index for empty buckets and doubly-linked list ends.
   30-bit width matches fd_wheel_timer_t.prev (up to ~1B timers). */
#define FD_WHEEL_IDX_NULL     ((1U << 30) - 1U)

/* fd_wheel_timer_t is a 16-byte intrusive timer object.  Timer objects
   are owned by a caller pool and moved in/out of the wheel using the
   below APIs.  Callers derive per-timer identity (e.g. conn_idx and
   timer kind) from (uint)(timer - pool).

   While a timer object is owned by a wheel object, prev/next/level are
   managed by the wheel.  Callers MUST NOT mutate timer->deadline or
   timer->level while the timer is in the wheel. */

struct __attribute__((aligned(16))) fd_wheel_timer {
  uint prev  : 30; /* previous timer index in bucket, or FD_WHEEL_IDX_NULL */
  uint level :  2; /* wheel level [0, FD_WHEEL_LEVEL_CNT) */
  uint next;       /* next timer index in bucket, or FD_WHEEL_IDX_NULL */
  long deadline;   /* nanosecond expiration deadline (clamped on insert) */
};

typedef struct fd_wheel_timer fd_wheel_timer_t;

FD_STATIC_ASSERT( alignof(fd_wheel_timer_t) == 16, layout );
FD_STATIC_ASSERT( sizeof (fd_wheel_timer_t) == 16, layout );
FD_STATIC_ASSERT( FD_WHEEL_LEVEL_CNT        <= 4U, layout );

/* fd_wheel_t tracks timers across FD_WHEEL_LEVEL_CNT*FD_WHEEL_BUCKET_CNT
   time buckets with a non_empty occupancy bitmask per level. */

struct fd_wheel {
  uint  map      [ FD_WHEEL_LEVEL_CNT ][ FD_WHEEL_BUCKET_CNT   ];
  ulong non_empty[ FD_WHEEL_LEVEL_CNT ][ FD_WHEEL_BITMAP_WORDS ];

  fd_wheel_timer_t * pool;
  long               base;         /* drain watermark (<= insert_base) */
  long               insert_base;  /* logical current time used for insert clamping/leveling */
  long               drain_target; /* active sweep target (LONG_MIN when idle) */
  ulong              timer_cnt;
  uint               drain_lvl;    /* active sweep level [0, FD_WHEEL_LEVEL_CNT) */
  uint               drain_step;   /* active sweep bucket offset */
  uint               drain_next;   /* next timer idx in active bucket (or FD_WHEEL_IDX_NULL) */
  uint               drain_in_bkt : 1; /* 1 iff drain_next tracks active bucket chain */
};

typedef struct fd_wheel fd_wheel_t;

FD_PROTOTYPES_BEGIN

/* fd_wheel_new creates a new wheel object at *wheel.  For the lifetime
   of the wheel it is bound to one object pool.  pool points to timer
   index 0 of the object pool, with up to FD_WHEEL_IDX_NULL addressable
   timer elements.  now is a hint for the initial wheel time base (0L is
   fine, a monotonic nanosecond clock is ideal). */

fd_wheel_t *
fd_wheel_new( fd_wheel_t *       wheel,
              fd_wheel_timer_t * pool,
              long               now );

/* fd_wheel_delete destroys the wheel object and returns the underlying
   memory region back to the caller.  Releases ownership of all timer
   objects that were in the pool (but without updating prev/next links). */

void *
fd_wheel_delete( fd_wheel_t * wheel );

/* fd_wheel_range returns the nanosecond range covered by the timer
   wheel across all levels. */

FD_FN_CONST static inline long
fd_wheel_range( void ) {
  return FD_WHEEL_RANGE( FD_WHEEL_LEVEL_CNT - 1 );
}

/* fd_wheel_cnt returns the number of timers currently installed in
   wheel. */

FD_FN_PURE static inline ulong
fd_wheel_cnt( fd_wheel_t const * wheel ) {
  return wheel->timer_cnt;
}

/* fd_wheel_is_empty returns 1 iff no timers are installed in wheel. */

FD_FN_PURE static inline int
fd_wheel_is_empty( fd_wheel_t const * wheel ) {
  return wheel->timer_cnt == 0UL;
}

/* fd_wheel_insert_is_safe returns 1 if deadline falls inside the
   unclamped wheel range starting at insert_base, or 0 if
   fd_wheel_insert would clamp it. */

FD_FN_PURE static inline int
fd_wheel_insert_is_safe( fd_wheel_t const * wheel,
                         long               deadline ) {
  long base = wheel->insert_base;
  if( deadline < base ) return 0;
  ulong max_lvl = FD_WHEEL_LEVEL_CNT - 1U;
  ulong base_b  = (ulong)base     >> FD_WHEEL_SHIFT( max_lvl );
  ulong dead_b  = (ulong)deadline >> FD_WHEEL_SHIFT( max_lvl );
  return (dead_b - base_b) < (ulong)FD_WHEEL_BUCKET_CNT;
}

/* fd_wheel_insert inserts timer into wheel, clamping deadlines outside
   the unclamped range starting at insert_base.  U.B. if timer is
   already installed in wheel. */

void
fd_wheel_insert( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer );

/* fd_wheel_remove unlinks timer from wheel and returns timer.  Safe to
   call on sibling timers between fd_wheel_pop_expired iterations; U.B.
   if timer is not installed or its deadline was mutated after insert. */

fd_wheel_timer_t *
fd_wheel_remove( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer );

/* fd_wheel_next_deadline returns the earliest timestamp at which
   fd_wheel_pop_expired will expire a timer, or LONG_MAX if empty. */

FD_FN_PURE long
fd_wheel_next_deadline( fd_wheel_t const * wheel );

/* fd_wheel_pop_expired unlinks and returns the next expired timer at
   now, or NULL once all expired buckets up to now are drained.  Ignores
   backward jumps, handles large forward jumps, is safe against sibling
   remove/insert between calls, and resumes cleanly if stopped early. */

fd_wheel_timer_t *
fd_wheel_pop_expired( fd_wheel_t * wheel,
                      long         now );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_wheel_h */
