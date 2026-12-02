#include "fd_netdev_netlink.h"
#include "../../util/fd_util.h"
#include "../../util/net/fd_ip4.h"
#include "fd_netdev_tbl.h"
#include <linux/if_link.h>

#if !defined(__linux__)
#error "fd_netdev_netlink.c requires a Linux system with kernel headers"
#endif

#include <errno.h>
#include <linux/if.h> /* IFNAMSIZ */
#include <linux/if_arp.h> /* ARPHRD_NETROM */
#include <linux/rtnetlink.h> /* RTM_{...}, NLM_{...} */
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/if_tunnel.h>

static fd_netdev_t *
fd_netdev_init( fd_netdev_t * netdev ) {
  *netdev = (fd_netdev_t) {
    .mtu           = 1500,
    .if_idx        = 0,
    .slave_tbl_idx = -1,
    .master_idx    = -1,
    .oper_status   = FD_OPER_STATUS_INVALID,
    .dev_type      = ARPHRD_NONE,
    .gre_dst_ip    = 0,
    .gre_src_ip    = 0
  };
  return netdev;
}

FD_FN_CONST static uchar
ifoper_to_oper_status( uint if_oper ) {
  /* Linux uses different enum values than RFC 2863 */
  switch( if_oper ) {
	case IF_OPER_UNKNOWN:
    return FD_OPER_STATUS_UNKNOWN;
	case IF_OPER_NOTPRESENT:
    return FD_OPER_STATUS_NOT_PRESENT;
	case IF_OPER_DOWN:
    return FD_OPER_STATUS_DOWN;
	case IF_OPER_LOWERLAYERDOWN:
    return FD_OPER_STATUS_LOWER_LAYER_DOWN;
	case IF_OPER_TESTING:
    return FD_OPER_STATUS_TESTING;
	case IF_OPER_DORMANT:
    return FD_OPER_STATUS_DORMANT;
	case IF_OPER_UP:
    return FD_OPER_STATUS_UP;
  default:
    return FD_OPER_STATUS_INVALID;
  }
}

/* parse_link decodes one full Linux interface record.  A zero if_idx
   skips a notification.  ARPHRD_NONE removes a previously tracked device. */
static int
parse_link( struct nlmsghdr const * nlh,
            fd_netdev_t *           dev ) {
  fd_netdev_init( dev );
  if( nlh->nlmsg_len<NLMSG_LENGTH( sizeof(struct ifinfomsg) ) ) return EPROTO;
  struct ifinfomsg const * ifi = NLMSG_DATA( nlh );
  if( ifi->ifi_family!=AF_UNSPEC ) return 0;
  if( ifi->ifi_index<=0 ) return EPROTO;

  dev->if_idx = (uint)ifi->ifi_index;
  if( nlh->nlmsg_type==RTM_DELLINK ) return 0;
  if( ifi->ifi_type!=ARPHRD_ETHER && ifi->ifi_type!=ARPHRD_LOOPBACK && ifi->ifi_type!=ARPHRD_IPGRE ) return 0;
  if( ifi->ifi_type==ARPHRD_IPGRE && !(ifi->ifi_flags & IFF_UP) ) return 0;

  long sz = (long)IFLA_PAYLOAD( nlh );
  for( struct rtattr const * a=IFLA_RTA( ifi ); RTA_OK( a, sz ); a=RTA_NEXT( a, sz ) ) {
    ulong len = RTA_PAYLOAD( a );
    void const * data = RTA_DATA( a );
    switch( a->rta_type & NLA_TYPE_MASK ) {
    case IFLA_WIRELESS:
      /* Wireless Extensions sends partial RTM_NEWLINK messages. */
      dev->if_idx = 0U;
      return 0;
    case IFLA_IFNAME:
      if( !len || len>sizeof(dev->name) ) return EPROTO;
      memcpy( dev->name, data, len );
      dev->name[len-1UL] = '\0';
      break;
    case IFLA_ADDRESS:
      if( len==6UL ) memcpy( dev->mac_addr, data, 6UL );
      break;
    case IFLA_OPERSTATE:
      if( len!=sizeof(uchar) ) return EPROTO;
      dev->oper_status = ifoper_to_oper_status( FD_LOAD( uchar, data ) );
      break;
    case IFLA_MTU:
      if( len!=sizeof(uint) ) return EPROTO;
      dev->mtu = (ushort)fd_uint_min( FD_LOAD( uint, data ), USHORT_MAX );
      break;
    case IFLA_MASTER:
      if( len!=sizeof(int) ) return EPROTO;
      dev->master_idx = FD_LOAD( int, data );
      if( dev->master_idx<0 ) return EPROTO;
      break;
    case IFLA_LINKINFO: {
      if( ifi->ifi_type!=ARPHRD_IPGRE ) break;
      long info_sz = (long)len;
      for( struct rtattr const * info=data; RTA_OK( info, info_sz ); info=RTA_NEXT( info, info_sz ) ) {
        if( (info->rta_type & NLA_TYPE_MASK)!=IFLA_INFO_DATA ) continue;
        long gre_sz = (long)RTA_PAYLOAD( info );
        for( struct rtattr const * gre=RTA_DATA( info ); RTA_OK( gre, gre_sz ); gre=RTA_NEXT( gre, gre_sz ) ) {
          switch( gre->rta_type ) {
          case IFLA_GRE_REMOTE:
            if( RTA_PAYLOAD( gre )!=sizeof(uint) ) return EPROTO;
            dev->gre_dst_ip = FD_LOAD( uint, RTA_DATA( gre ) );
            break;
          case IFLA_GRE_LOCAL:
            if( RTA_PAYLOAD( gre )!=sizeof(uint) ) return EPROTO;
            dev->gre_src_ip = FD_LOAD( uint, RTA_DATA( gre ) );
            break;
          }
        }
        if( gre_sz ) return EPROTO;
      }
      if( info_sz ) return EPROTO;
      break;
    }
    }
  }
  if( sz || !dev->name[0] || !dev->oper_status ) return EPROTO;
  if( ifi->ifi_type==ARPHRD_LOOPBACK ) dev->oper_status = FD_OPER_STATUS_UP;
  dev->dev_type = ifi->ifi_type;
  return 0;
}

static void
index_bonds( fd_netdev_tbl_join_t * tbl ) {
  tbl->hdr->bond_cnt = 0;
  for( ulong i=0UL; i<tbl->hdr->dev_cnt; i++ ) tbl->dev_tbl[i].slave_tbl_idx = -1;
  for( ulong j=0UL; j<(tbl->hdr->dev_cnt); j++ ) {
    /* Only consider UP slaves */
    if( tbl->dev_tbl[ j ].oper_status!=FD_OPER_STATUS_UP ) continue;

    /* Find master */
    int master_idx = tbl->dev_tbl[ j ].master_idx;
    if( master_idx<0 ) continue;
    fd_netdev_t * master = fd_netdev_tbl_query( tbl, (uint)master_idx );
    if( FD_UNLIKELY( !master ) ) {
      continue;
    }

    /* Allocate a new bond slave table if needed */
    if( master->slave_tbl_idx<0 ) {
      if( FD_UNLIKELY( tbl->hdr->bond_cnt>=tbl->hdr->bond_max ) ) {
        FD_LOG_WARNING(( "Error reading interface table: Found %u bond devices but max is %u", tbl->hdr->bond_cnt, tbl->hdr->bond_max ));
        continue;
      }

      master->slave_tbl_idx = (short)tbl->hdr->bond_cnt;
      tbl->hdr->bond_cnt = (ushort)( tbl->hdr->bond_cnt+1U );
      tbl->bond_tbl[ master->slave_tbl_idx ].slave_cnt = 0;
    }

    fd_netdev_bond_t * bond = &tbl->bond_tbl[ master->slave_tbl_idx ];
    if( FD_UNLIKELY( bond->slave_cnt>=FD_NETDEV_BOND_SLAVE_MAX ) ) {
      FD_LOG_WARNING(( "Error reading interface table: Bond device %d has %u slaves but max is %d", master_idx, bond->slave_cnt, FD_NETDEV_BOND_SLAVE_MAX ));
      continue;
    }
    bond->slave_idx[ bond->slave_cnt ] = (ushort)j;
    bond->slave_cnt = (uchar)( bond->slave_cnt+1U );
  }

}

/* apply_link keeps the lowest dev_max interface indices. Netlink is the
   sole writer. A dump indexes bonds once all replies have arrived. */
static int
apply_link( fd_netdev_tbl_join_t *  tbl,
            struct nlmsghdr const * nlh,
            int *                   truncated,
            int                     publish ) {
  fd_netdev_t dev[1];
  int err = parse_link( nlh, dev );
  if( err || !dev->if_idx ) return err;

  ulong cnt = tbl->hdr->dev_cnt;
  ulong pos = 0UL;
  while( pos<cnt && tbl->dev_tbl[pos].if_idx<dev->if_idx ) pos++;
  int found = pos<cnt && tbl->dev_tbl[pos].if_idx==dev->if_idx;
  if( dev->dev_type==ARPHRD_NONE && !found ) return 0;
  if( !found && cnt==tbl->hdr->dev_max ) {
    *truncated = 1;
    if( pos==cnt ) return 0;
    cnt--; /* Discard the highest index when shifting the entries below. */
  }

  if( publish ) fd_seqlock_write_lock( &tbl->hdr->seqlock );
  if( dev->dev_type==ARPHRD_NONE ) {
    memmove( tbl->dev_tbl+pos, tbl->dev_tbl+pos+1UL, (cnt-pos-1UL)*sizeof(fd_netdev_t) );
    tbl->hdr->dev_cnt--;
  } else {
    if( !found ) {
      memmove( tbl->dev_tbl+pos+1UL, tbl->dev_tbl+pos, (cnt-pos)*sizeof(fd_netdev_t) );
      tbl->hdr->dev_cnt = (ushort)(cnt+1UL);
    }
    tbl->dev_tbl[pos] = *dev;
  }
  if( publish ) {
    index_bonds( tbl );
    fd_seqlock_write_unlock( &tbl->hdr->seqlock );
  }
  return 0;
}

int
fd_netdev_netlink_update( fd_netdev_tbl_join_t *  tbl,
                          struct nlmsghdr const * nlh,
                          int *                   truncated ) {
  return apply_link( tbl, nlh, truncated, 1 );
}

int
fd_netdev_netlink_load_table( fd_netdev_tbl_join_t * tbl,
                              fd_netlink_t *         netlink,
                              int *                  truncated ) {
  fd_netdev_tbl_reset( tbl );
  *truncated = 0;

  uint seq = netlink->seq++;

  struct {
    struct nlmsghdr  nlh;
    struct ifinfomsg ifi;
  } request;
  request.nlh = (struct nlmsghdr) {
    .nlmsg_type  = RTM_GETLINK,
    .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
    .nlmsg_len   = sizeof(request),
    .nlmsg_seq   = seq
  };
  request.ifi = (struct ifinfomsg) {
    .ifi_family = AF_PACKET,
    .ifi_type   = ARPHRD_NETROM,
  };

  long send_res = sendto( netlink->fd, &request, sizeof(request), 0, NULL, 0 );
  if( FD_UNLIKELY( send_res<0 ) ) {
    FD_LOG_WARNING(( "netlink send(%d,RTM_GETLINK,NLM_F_REQUEST|NLM_F_DUMP) failed (%i-%s)", netlink->fd, errno, fd_io_strerror( errno ) ));
    return errno;
  }
  if( FD_UNLIKELY( send_res!=sizeof(request) ) ) {
    FD_LOG_WARNING(( "netlink send(%d,RTM_GETLINK,NLM_F_REQUEST|NLM_F_DUMP) failed (short write)", netlink->fd ));
    return EPIPE;
  }

  /* Consume the entire reply even when an entry is invalid.  Other dump
     requests use this socket too. */
  int err = 0;
  uchar buf[ 32768 ] __attribute__((aligned(4)));
  for(;;) {
    long sz = recvfrom( netlink->fd, buf, sizeof(buf), 0, NULL, NULL );
    if( sz<0L ) {
      if( errno==EINTR ) continue;
      if( errno==ENOBUFS ) {
        fd_netlink_enobufs_cnt++;
        err = ENOBUFS;
        continue;
      }
      return errno;
    }
    for( struct nlmsghdr const * nlh=fd_type_pun_const( buf ); NLMSG_OK( nlh, sz ); nlh=NLMSG_NEXT( nlh, sz ) ) {
      if( nlh->nlmsg_seq!=seq ) continue;
      if( nlh->nlmsg_flags & NLM_F_DUMP_INTR ) err = EINTR;
      if( nlh->nlmsg_type==NLMSG_DONE ) {
        if( nlh->nlmsg_len!=NLMSG_HDRLEN ) {
          if( nlh->nlmsg_len<NLMSG_LENGTH( sizeof(int) ) ) return EPROTO;
          int status = FD_LOAD( int, NLMSG_DATA( nlh ) );
          if( status ) return status<0 ? -status : EPROTO;
        }
        if( !err ) index_bonds( tbl );
        return err;
      }
      if( nlh->nlmsg_type==NLMSG_ERROR ) {
        if( nlh->nlmsg_len<NLMSG_LENGTH( sizeof(struct nlmsgerr) ) ) return EPROTO;
        int status = ((struct nlmsgerr const *)NLMSG_DATA( nlh ))->error;
        if( status ) return status<0 ? -status : EPROTO;
        continue;
      }
      if( err ) continue;
      if( nlh->nlmsg_type!=RTM_NEWLINK ) {
        err = EPROTO;
        continue;
      }
      err = apply_link( tbl, nlh, truncated, 0 );
    }
    if( sz ) err = EPROTO;
  }
}
