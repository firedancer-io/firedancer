#ifndef HEADER_fd_src_waltz_mib_fd_netdev_netlink_h
#define HEADER_fd_src_waltz_mib_fd_netdev_netlink_h

/* fd_netdev_netlink.h provides APIs for importing network interfaces from
   Linux netlink. */

#if defined(__linux__)

#include "fd_netdev_tbl.h"
#include "../ip/fd_netlink1.h"

FD_PROTOTYPES_BEGIN

int
fd_netdev_netlink_load_table( fd_netdev_tbl_join_t * tbl,
                              fd_netlink_t *         netlink );

/* fd_netdev_netlink_bond_update inspects RTM_NEWLINK and RTM_DELLINK.
   Returns 1 with the active member's ifindex (zero if none), 0 for an
   unrelated link, or -1 if the caller should query the bond master. */
int
fd_netdev_netlink_bond_update( struct nlmsghdr const * nlh,
                               uint                    bond_ifindex,
                               uint                    active_ifindex,
                               uint *                  selected );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_waltz_mib_fd_netdev_netlink_h */
