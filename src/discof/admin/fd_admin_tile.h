#ifndef HEADER_fd_src_discof_admin_fd_admin_tile_h
#define HEADER_fd_src_discof_admin_fd_admin_tile_h

/* Messages the admin tile publishes on its out links. */

#include "../../util/fd_util_base.h"

/* admin_gui: the admin tile tells the GUI about every identity change
   it ran. */

#define FD_ADMIN_GUI_EVENT_SET_IDENTITY     (1U) /* set-identity */
#define FD_ADMIN_GUI_EVENT_FAILOVER_CMD     (2U) /* a failover command run here, see cmd and flags */
#define FD_ADMIN_GUI_EVENT_FAILOVER_PROMOTE (3U) /* the peer's failover command switched this machine to the failover identity */
#define FD_ADMIN_GUI_EVENT_FAILOVER_DEMOTE  (4U) /* the peer's failover command switched this machine away from it */

#define FD_ADMIN_GUI_REASON_UNREADABLE (1U) /* the command payload could not be read, to is unknown */
#define FD_ADMIN_GUI_REASON_STALE      (2U) /* the switch was refused, set-identity ran since it was requested */

struct fd_admin_gui_event {
  long  ts_ns;      /* UNIX wallclock when the command finished */
  ulong result;     /* FD_ADMINCTL_RESULT_*, FD_SET_IDENTITY_RESULT_* or FD_FAILOVER_CONTROL_RESULT_* */
  ulong cmd;        /* FAILOVER_CMD: FD_ADMINCTL_FAILOVER_CMD_* */
  ulong flags;      /* FAILOVER_CMD: FD_ADMINCTL_FAILOVER_FLAG_* */
  ulong bypassed;   /* FAILOVER_CMD: FD_FAILOVER_BYPASS_* checks --force skipped */
  uint  kind;       /* FD_ADMIN_GUI_EVENT_* */
  uint  reason;     /* FD_ADMIN_GUI_REASON_*, or 0 */
  int   retargeted; /* FAILOVER_CMD: the failover target changed while it ran */
  uchar from[ 32 ]; /* identity before */
  uchar to  [ 32 ]; /* identity switched or tried to switch to, zero if unknown */
};
typedef struct fd_admin_gui_event fd_admin_gui_event_t;

#endif /* HEADER_fd_src_discof_admin_fd_admin_tile_h */
