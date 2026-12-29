#ifndef HEADER_fd_src_waltz_slow_fd_slow_timer_h
#define HEADER_fd_src_waltz_slow_fd_slow_timer_h

/* fd_slow_timer.h -- Per-connection timers on a timer wheel

   The timer pool of the wheel holds FD_SLOW_TIMER_PER_CONN timers for
   each connection, ordered by conn_idx, then by timer kind. */

#include "fd_slow_conn.h"
#include "fd_wheel.h"

FD_PROTOTYPES_BEGIN

/* fd_slow_timer_arm moves a timer of conn to deadline.  LONG_MAX
   disarms it.  A timer may fire before its deadline, as an EXPIRE timer
   that is due earlier stays in place, and fd_wheel_insert clamps
   deadlines to the range of the wheel.  Users must recheck the deadline
   when it fires.  An overdue timer keeps its place, so that another
   timer of conn that fires on every tick cannot postpone it forever. */

static inline void
fd_slow_timer_arm( fd_wheel_t *     wheel,
                   fd_slow_conn_t * conn,
                   uint             kind,
                   long             deadline ) {
  fd_wheel_timer_t * t   = &wheel->pool[ (ulong)conn->conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
  uint               bit = 1U<<kind;
  if( conn->timer_armed & bit ) {
    long due  = fd_long_max( deadline, wheel->insert_base );
    int  keep = t->deadline==due || ( t->deadline<due && ( kind==FD_SLOW_TIMER_EXPIRE || due==wheel->insert_base ) );
    if( keep && deadline!=LONG_MAX ) return;
    fd_wheel_remove( wheel, t );
    conn->timer_armed &= FD_SLOW_TIMER_MASK & ~bit;
  }
  if( deadline==LONG_MAX ) return;
  t->deadline = deadline;
  fd_wheel_insert( wheel, t );
  conn->timer_armed |= FD_SLOW_TIMER_MASK & bit;
}

/* fd_slow_timer_conn_idx returns the conn_idx that timer t belongs to. */

FD_FN_PURE static inline uint
fd_slow_timer_conn_idx( fd_wheel_t const *       wheel,
                        fd_wheel_timer_t const * t ) {
  return (uint)( t - wheel->pool ) / FD_SLOW_TIMER_PER_CONN;
}

/* fd_slow_timer_fired marks a timer of conn that fd_wheel_pop_expired
   returned as disarmed.  Returns its FD_SLOW_TIMER kind. */

static inline uint
fd_slow_timer_fired( fd_wheel_t const *       wheel,
                     fd_slow_conn_t *         conn,
                     fd_wheel_timer_t const * t ) {
  uint kind = (uint)( t - wheel->pool ) % FD_SLOW_TIMER_PER_CONN;
  conn->timer_armed &= FD_SLOW_TIMER_MASK & ~(1U<<kind);
  return kind;
}

/* fd_slow_timer_disarm_all removes all timers of conn from wheel. */

static inline void
fd_slow_timer_disarm_all( fd_wheel_t *     wheel,
                          fd_slow_conn_t * conn ) {
  for( uint kind=0U; kind<FD_SLOW_TIMER_PER_CONN; kind++ ) fd_slow_timer_arm( wheel, conn, kind, LONG_MAX );
}

/* fd_slow_timer_sync rearms the timers of conn after its state changed.
   hs is the handshake state of conn, or NULL if it has none. */

static inline void
fd_slow_timer_sync( fd_wheel_t *                    wheel,
                    fd_slow_conn_t *                conn,
                    fd_slow_hs_t const *            hs,
                    fd_slow_inflight_page_t const * inflight_pool ) {
  long ack = conn->state==FD_SLOW_CONN_STATE_ACTIVE ? conn->ack_rx.ack_deadline : LONG_MAX;
  fd_slow_timer_arm( wheel, conn, FD_SLOW_TIMER_EXPIRE,   fd_long_min( conn->expire_deadline, conn->keepalive_deadline ) );
  fd_slow_timer_arm( wheel, conn, FD_SLOW_TIMER_ACK,      ack );
  fd_slow_timer_arm( wheel, conn, FD_SLOW_TIMER_PTO_LOSS, fd_slow_conn_next_pto_deadline( conn, hs, inflight_pool ) );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_timer_h */
