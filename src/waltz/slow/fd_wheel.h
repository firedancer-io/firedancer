#ifndef HEADER_fd_src_waltz_slow_fd_wheel_h
#define HEADER_fd_src_waltz_slow_fd_wheel_h

/* fd_wheel.h -- Hierarchical timer wheel for QUIC connections

   Organizes timers into a four-level wheel indexed by monotonic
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

/* Sentinel index for empty buckets and list ends. */
#define FD_WHEEL_IDX_NULL     ((1U << 30) - 1U)

/* fd_wheel_timer_t is an intrusive timer stored in a caller-owned pool.
   While installed in a wheel, links and level are managed by the wheel
   and callers must not modify deadline or level. */

struct __attribute__((aligned(16))) fd_wheel_timer {
  uint prev  : 30; /* previous timer index in bucket, or FD_WHEEL_IDX_NULL */
  uint level :  2; /* installed wheel level */
  uint next;       /* next timer index in bucket, or FD_WHEEL_IDX_NULL */
  long deadline;   /* nanosecond expiration deadline, clamped on insert */
};

typedef struct fd_wheel_timer fd_wheel_timer_t;

FD_STATIC_ASSERT( alignof(fd_wheel_timer_t) == 16, layout );
FD_STATIC_ASSERT( sizeof (fd_wheel_timer_t) == 16, layout );
FD_STATIC_ASSERT( FD_WHEEL_LEVEL_CNT        <= 4U, layout );

/* fd_wheel_t holds the bucket heads, occupancy bitmaps, and drain
   cursor state for a four-level timer wheel. */

struct fd_wheel {
  uint  map      [ FD_WHEEL_LEVEL_CNT ][ FD_WHEEL_BUCKET_CNT   ];
  ulong non_empty[ FD_WHEEL_LEVEL_CNT ][ FD_WHEEL_BITMAP_WORDS ];

  fd_wheel_timer_t * pool;
  long               base;             /* drain watermark */
  long               insert_base;      /* logical clock for insert placement and clamping */
  long               drain_target;     /* active sweep target, or LONG_MIN when idle */
  ulong              timer_cnt;
  uint               drain_lvl;        /* active sweep level */
  uint               drain_step;       /* active sweep bucket offset */
  uint               drain_next;       /* next timer index in active bucket */
  uint               drain_in_bkt : 1; /* set while walking an active bucket chain */
};

typedef struct fd_wheel fd_wheel_t;

FD_PROTOTYPES_BEGIN

/* fd_wheel_new initializes wheel bound to pool with initial time now
   and returns wheel. */

fd_wheel_t *
fd_wheel_new( fd_wheel_t *       wheel,
              fd_wheel_timer_t * pool,
              long               now );

/* fd_wheel_delete detaches wheel from its pool without relinking
   timers and returns wheel. */

void *
fd_wheel_delete( fd_wheel_t * wheel );

/* fd_wheel_range returns the nanosecond span covered across all wheel
   levels. */

FD_FN_CONST static inline long
fd_wheel_range( void ) {
  return FD_WHEEL_RANGE( FD_WHEEL_LEVEL_CNT - 1 );
}

/* fd_wheel_cnt returns the number of timers currently in wheel. */

FD_FN_PURE static inline ulong
fd_wheel_cnt( fd_wheel_t const * wheel ) {
  return wheel->timer_cnt;
}

/* fd_wheel_is_empty returns 1 if wheel holds no timers, 0 otherwise. */

FD_FN_PURE static inline int
fd_wheel_is_empty( fd_wheel_t const * wheel ) {
  return wheel->timer_cnt == 0UL;
}

/* fd_wheel_insert_is_safe returns 1 if deadline fits inside the wheel
   range without clamping, 0 otherwise. */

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

/* fd_wheel_insert installs an unlinked timer into wheel, clamping its
   deadline to the wheel range if needed. */

void
fd_wheel_insert( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer );

/* fd_wheel_remove unlinks an installed timer from wheel and returns
   it.  Safe to call on sibling timers during an expiration sweep. */

fd_wheel_timer_t *
fd_wheel_remove( fd_wheel_t *       wheel,
                 fd_wheel_timer_t * timer );

/* fd_wheel_next_deadline returns the earliest timestamp at which a
   timer can expire, or LONG_MAX when empty. */

FD_FN_PURE long
fd_wheel_next_deadline( fd_wheel_t const * wheel );

/* fd_wheel_pop_expired unlinks and returns the next timer expired at
   now, or NULL once all due buckets are drained. */

fd_wheel_timer_t *
fd_wheel_pop_expired( fd_wheel_t * wheel,
                      long         now );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_wheel_h */
