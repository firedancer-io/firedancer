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
  uint   active_ifindex; /* IFLA_BOND_ACTIVE_SLAVE */
  ushort aggregator_id;  /* IFLA_BOND_AD_INFO_AGGREGATOR or IFLA_BOND_SLAVE_AD_AGGREGATOR_ID */
  uchar  has_aggregator;
  uchar  mode;           /* IFLA_BOND_MODE */
  uchar  bond_up;        /* Bond has IFF_UP */
  uchar  member_up;      /* Member has IFF_UP, carrier and MII status UP */
  uchar  active;         /* IFLA_BOND_SLAVE_STATE is BOND_STATE_ACTIVE */
};
typedef struct fd_netdev_bond_link fd_netdev_bond_link_t;

/* fd_netdev_netlink_bond_link reads the bond or member attributes used
   to determine TX eligibility from an RTM_NEWLINK message.
   Returns 0 on success or -1 on error. */
int
fd_netdev_netlink_bond_link( struct nlmsghdr const * nlh,
                             uint                    ifindex,
                             uint                    bond_ifindex,
                             fd_netdev_bond_link_t * link );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_waltz_mib_fd_netdev_netlink_h */
