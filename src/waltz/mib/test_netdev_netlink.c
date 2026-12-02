#include <stdio.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include "fd_netdev_netlink.h"
#include "../../util/fd_util.h"

static void
test_link_updates( void ) {
  uchar mem[ 1024 ] __attribute__((aligned(FD_NETDEV_TBL_ALIGN)));
  fd_netdev_tbl_join_t tbl[1];
  int truncated = 0;
  FD_TEST( fd_netdev_tbl_footprint( 4UL, 1UL )<=sizeof(mem) );
  FD_TEST( fd_netdev_tbl_join( tbl, fd_netdev_tbl_new( mem, 4UL, 1UL ) ) );

  struct {
    struct nlmsghdr  hdr;
    struct ifinfomsg ifi;
    struct rtattr    ifname;
    char             name[4];
    struct rtattr    operstate;
    uchar            state;
    uchar            pad[3];
    struct rtattr    master;
    uint             master_idx;
  } link = {
    .hdr       = { .nlmsg_type=RTM_NEWLINK },
    .ifi       = { .ifi_index=8, .ifi_type=ARPHRD_ETHER, .ifi_flags=IFF_UP },
    .ifname    = { .rta_type=IFLA_IFNAME, .rta_len=RTA_LENGTH(4) },
    .name      = "eth",
    .operstate = { .rta_type=IFLA_OPERSTATE, .rta_len=RTA_LENGTH(1) },
    .state     = IF_OPER_UP,
    .master    = { .rta_type=IFLA_MASTER, .rta_len=RTA_LENGTH(4) },
    .master_idx = 8U,
  };
  link.hdr.nlmsg_len = (uint)((uchar *)&link.master-(uchar *)&link);
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  link.ifi.ifi_index = 9;
  link.hdr.nlmsg_len = sizeof(link);
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( tbl->hdr->bond_cnt==1 && tbl->bond_tbl[0].slave_cnt==1 && tbl->bond_tbl[0].slave_idx[0]==1 );

  /* Inserting a lower interface index moves the bond member's array position. */
  link.ifi.ifi_index = 4;
  link.ifi.ifi_type = ARPHRD_IPGRE;
  link.hdr.nlmsg_len -= RTA_SPACE(4);
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( tbl->hdr->dev_cnt==3 && tbl->dev_tbl[0].if_idx==4U && tbl->bond_tbl[0].slave_idx[0]==2 );
  link.ifi.ifi_flags = 0;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( !fd_netdev_tbl_query( tbl, 4 ) && tbl->bond_tbl[0].slave_idx[0]==1 );

  link.ifi.ifi_index = 9;
  link.hdr.nlmsg_type = RTM_DELLINK;
  link.ifi.ifi_family = AF_BRIDGE;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) && tbl->hdr->dev_cnt==2 );
  link.ifi.ifi_family = AF_UNSPEC;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( tbl->hdr->dev_cnt==1 && tbl->hdr->bond_cnt==0 && tbl->dev_tbl[0].slave_tbl_idx==-1 );
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) && tbl->hdr->dev_cnt==1 );
  FD_TEST( !truncated );

  /* Fill the table with bond members. Removing one at exactly dev_max
     leaves an empty slot without requiring a refill. */
  link.ifi.ifi_type   = ARPHRD_ETHER;
  link.hdr.nlmsg_len  = sizeof(link);
  link.hdr.nlmsg_type = RTM_NEWLINK;
  for( int i=9; i<=11; i++ ) {
    link.ifi.ifi_index = i;
    FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  }
  link.hdr.nlmsg_type = RTM_DELLINK;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( !truncated && tbl->hdr->dev_cnt==3 );
  link.hdr.nlmsg_type = RTM_NEWLINK;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );

  ulong seq = atomic_load( &tbl->hdr->seqlock );
  link.ifi.ifi_index = 12;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( truncated && atomic_load( &tbl->hdr->seqlock )==seq );
  FD_TEST( !fd_netdev_tbl_query( tbl, 12U ) );
  link.hdr.nlmsg_type = RTM_DELLINK;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( tbl->hdr->dev_cnt==4 && atomic_load( &tbl->hdr->seqlock )==seq );

  /* Update the highest tracked member, then evict it with a lower index. */
  link.hdr.nlmsg_type = RTM_NEWLINK;
  link.ifi.ifi_index = 11;
  link.state = IF_OPER_DOWN;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( tbl->dev_tbl[3].oper_status==FD_OPER_STATUS_DOWN && tbl->bond_tbl[0].slave_cnt==2 );
  link.ifi.ifi_index = 4;
  link.ifi.ifi_type = ARPHRD_IPGRE;
  link.ifi.ifi_flags = IFF_UP;
  link.state = IF_OPER_UP;
  link.hdr.nlmsg_len -= RTA_SPACE(4);
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( tbl->hdr->dev_cnt==4 && tbl->dev_tbl[0].if_idx==4U && tbl->dev_tbl[3].if_idx==10U );
  FD_TEST( tbl->bond_tbl[0].slave_idx[0]==2 && tbl->bond_tbl[0].slave_idx[1]==3 );
  link.ifi.ifi_flags = 0;
  FD_TEST( !fd_netdev_netlink_update( tbl, &link.hdr, &truncated ) );
  FD_TEST( truncated && tbl->hdr->dev_cnt==3 && tbl->dev_tbl[0].if_idx==8U );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_link_updates();

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  char const * _page_sz   = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL,                     "normal" );
  ulong        page_cnt   = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL,                       4096UL );
  ulong        numa_idx   = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( cpu_idx ) );
  ulong        dev_cnt    = fd_env_strip_cmdline_ulong( &argc, &argv, "--dev-cnt",  NULL,                        256UL );
  ulong        bond_cnt   = fd_env_strip_cmdline_ulong( &argc, &argv, "--bond-cnt", NULL,                          4UL );

  ulong page_sz = fd_cstr_to_shmem_page_sz( _page_sz );
  if( FD_UNLIKELY( !page_sz ) ) FD_LOG_ERR(( "unsupported --page-sz" ));

  if( FD_UNLIKELY( !dev_cnt  ) ) FD_LOG_ERR(( "unsupported --dev-cnt"  ));
  if( FD_UNLIKELY( !bond_cnt ) ) FD_LOG_ERR(( "unsupported --bond-cnt" ));

  FD_LOG_NOTICE(( "Creating workspace (--page-cnt %lu, --page-sz %s, --numa-idx %lu)", page_cnt, _page_sz, numa_idx ));
  fd_wksp_t * wksp = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  ulong tbl_fp = fd_netdev_tbl_footprint( dev_cnt, bond_cnt );
  if( FD_UNLIKELY( !tbl_fp ) ) {
    FD_LOG_ERR(( "Invalid --dev-cnt or --page-cnt" ));
  }
  void * tbl_mem = fd_wksp_alloc_laddr( wksp, fd_netdev_tbl_align(), tbl_fp, 1UL );
  FD_TEST( tbl_mem );

  FD_TEST( fd_netdev_tbl_new( tbl_mem, dev_cnt, bond_cnt )==tbl_mem );
  fd_netdev_tbl_join_t tbl[1];
  FD_TEST( fd_netdev_tbl_join( tbl, tbl_mem )==tbl );

  fd_netlink_t _netlink[1];
  fd_netlink_t * netlink = fd_netlink_init( _netlink, 42U );
  FD_TEST( netlink );

  int truncated;
  FD_TEST( !fd_netdev_netlink_load_table( tbl, netlink, &truncated ) );
  if( truncated ) FD_TEST( tbl->hdr->dev_cnt==dev_cnt );
  FD_LOG_NOTICE(( "Dumping interface table" ));
  fd_log_flush();
  fd_netdev_tbl_fprintf( tbl, stderr );
  fflush( stderr );

  fd_netlink_fini( netlink );
  fd_netdev_tbl_leave( tbl );
  fd_wksp_free_laddr( fd_netdev_tbl_delete( tbl_mem ) );
  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
