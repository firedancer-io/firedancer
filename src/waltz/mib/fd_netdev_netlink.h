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

struct fd_netdev_bond_link {
  uint   active_ifindex; /* Active-backup bond's IFLA_BOND_ACTIVE_SLAVE */
  ushort aggregator_id;  /* Active aggregator on the bond, assigned aggregator on a member */
  uchar  has_aggregator; /* Set on the bond and its TX-eligible members */
};
typedef struct fd_netdev_bond_link fd_netdev_bond_link_t;

/* fd_netdev_netlink_bond_link reads an RTM_GETLINK reply. For active-backup,
   it records the active member's ifindex (0 if none). For LACP, it records
   the bond's active aggregator or a TX-eligible member's aggregator.
   Returns 0 on success or -1 on error. */
int
fd_netdev_netlink_bond_link( struct nlmsghdr const * nlh,
                             uint                    ifindex,
                             uint                    bond_ifindex,
                             int                     lacp,
                             fd_netdev_bond_link_t * link );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_waltz_mib_fd_netdev_netlink_h */
