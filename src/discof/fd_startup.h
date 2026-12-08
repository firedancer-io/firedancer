#ifndef HEADER_fd_src_discof_fd_startup_h
#define HEADER_fd_src_discof_fd_startup_h

#include "../disco/topo/fd_topo.h"

/* fd_startup_gate defers a stem tile's work until the replay tile's
   status metric indicates that it loaded a snapshot.

   The tile enters its run loop immediately, so producers see credits
   returned and in links drain, and calls fd_startup_gate_idle once
   per iteration from a credit callback: while replay has not started
   it sleeps 1ms per call while the stem is caught up, keeping cores
   shared with snapshot loading tiles quiet.

   Requires read access to the metric_in workspace.
   Dispatches syscall clock_nanosleep( CLOCK_REALTIME, 0, ???, NULL ). */

struct fd_startup_gate {
  ulong volatile const * status; /* replay:0 RUNTIME_STATUS gauge */
  int                    started;
};

typedef struct fd_startup_gate fd_startup_gate_t;

void
fd_startup_gate_init( fd_startup_gate_t * gate,
                      fd_topo_t const *   topo );

/* Returns 1 if replay started, else 0 (and possibly slept). */

int
fd_startup_gate_idle( fd_startup_gate_t * gate,
                      int                 caught_up );

#endif /* HEADER_fd_src_discof_fd_startup_h */
