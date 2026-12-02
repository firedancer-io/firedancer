#ifndef HEADER_fd_src_waltz_mib_fd_netdev_netlink_h
#define HEADER_fd_src_waltz_mib_fd_netdev_netlink_h

/* fd_netdev_netlink.h provides APIs for importing network interfaces from
   Linux netlink. */

#if defined(__linux__)

#include "fd_netdev_tbl.h"
#include "../ip/fd_netlink1.h"

FD_PROTOTYPES_BEGIN

/* fd_netdev_netlink_update applies one RTM_NEWLINK or RTM_DELLINK to
   the shared interface table. It sets *truncated if an eligible interface
   was omitted and leaves it set until the next dump. If *truncated is set
   and a slot opens, reload the table to find the next lowest index.
   Returns zero on success or an errno value. */
int
fd_netdev_netlink_update( fd_netdev_tbl_join_t *  tbl,
                          struct nlmsghdr const * nlh,
                          int *                   truncated );

/* fd_netdev_netlink_load_table reads a full interface dump into private
   storage, keeping the dev_max eligible interfaces with the lowest indices.
   On success, *truncated indicates whether any eligible interface was
   omitted. Publish the result only when this function returns zero. */
int
fd_netdev_netlink_load_table( fd_netdev_tbl_join_t * tbl,
                              fd_netlink_t *         netlink,
                              int *                  truncated );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_waltz_mib_fd_netdev_netlink_h */
