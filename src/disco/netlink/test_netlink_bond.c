#include "fd_netlink_tile.c"
#include <linux/if_bonding.h>
#include <unistd.h>

struct bond_link {
  struct nlmsghdr  nlh;
  struct ifinfomsg ifi;
  struct rtattr    info;
  struct rtattr    kind;
  char             name[8];
  struct rtattr    data;
  struct rtattr    mode;
  uchar            mode_val;
  uchar            pad[3];
  struct rtattr    active;
  uint             ifindex;
};

static void
send_bond( int fd, uint portid, uint seq, uint ifindex ) {
  struct bond_link msg = {
    .nlh      = { .nlmsg_type=RTM_NEWLINK, .nlmsg_seq=seq, .nlmsg_pid=portid },
    .ifi      = { .ifi_index=4, .ifi_flags=IFF_UP },
    .kind     = { .rta_type=IFLA_INFO_KIND, .rta_len=RTA_LENGTH(5U) },
    .name     = "bond",
    .mode     = { .rta_type=IFLA_BOND_MODE, .rta_len=RTA_LENGTH(1U) },
    .mode_val = BOND_MODE_ACTIVEBACKUP,
    .active   = { .rta_type=IFLA_BOND_ACTIVE_SLAVE, .rta_len=RTA_LENGTH(sizeof(uint)) },
    .ifindex  = ifindex
  };
  uint sz = ifindex ? sizeof(msg) : offsetof(struct bond_link, active);
  msg.nlh.nlmsg_len = sz;
  msg.info = (struct rtattr){ .rta_type=IFLA_LINKINFO, .rta_len=(ushort)(sz-offsetof(struct bond_link, info)) };
  msg.data = (struct rtattr){ .rta_type=IFLA_INFO_DATA, .rta_len=(ushort)(sz-offsetof(struct bond_link, data)) };
  FD_TEST( send( fd, &msg, sz, 0 )==(long)sz );
}

static uint
recv_query( int fd ) {
  struct { struct nlmsghdr nlh; struct ifinfomsg ifi; } req;
  FD_TEST( recv( fd, &req, sizeof(req), MSG_DONTWAIT )==(long)sizeof(req) );
  FD_TEST( req.nlh.nlmsg_type==RTM_GETLINK && req.nlh.nlmsg_flags==NLM_F_REQUEST && req.ifi.ifi_index==4 );
  return req.nlh.nlmsg_seq;
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  int pair[2];
  FD_TEST( !socketpair( AF_UNIX, SOCK_DGRAM, 0, pair ) );
  fd_netlink_tile_ctx_t ctx = { .neigh4_ifidx=4U, .bond_portid=31U, .bond_published_ifindex=UINT_MAX, .bond_resync=1 };
  ctx.nl_bond->fd = pair[0];
  ulong ready = 1UL;
  ctx.waker_fseq = &ready;

  static fd_frag_meta_t lines[128] __attribute__((aligned(FD_MCACHE_ALIGN)));
  fd_frag_meta_t * mcache = lines;
  ulong depth = 128UL, seq = 0UL, credits = 128UL, min_credits = 128UL;
  int reliable = 1;
  fd_stem_context_t stem = { .mcaches=&mcache, .seqs=&seq, .depths=&depth, .cr_avail=&credits,
                             .min_cr_avail=&min_credits, .cr_decrement_amount=1UL, .out_reliable=&reliable };

  bond_request( &ctx );
  uint request_seq = recv_query( pair[1] );
  send_bond( pair[1], 0U, 0U, 18U );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  send_bond( pair[1], ctx.bond_portid, request_seq, 17U );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && ctx.bond_published_ifindex==17U );

  /* Leave a real kernel route dump in progress across the switch. */
  FD_TEST( fd_netlink_init( ctx.nl_req, 1U ) );
  ctx.dump_table_id = RT_TABLE_MAIN;
  FD_TEST( !iproute_dump_begin( &ctx, ctx.dump_table_id ) );
  send_bond( pair[1], 0U, 0U, 18U );
  int poll_in = 1, busy = 0;
  after_credit( &ctx, &stem, &poll_in, &busy );
  FD_TEST( !poll_in && busy && ctx.dump_active && !ctx.dump_advance );
  FD_TEST( seq==2UL && lines[fd_mcache_line_idx( 1UL, depth )].sig==(FD_NETLINK_BOND_ACTIVE_SIG|18UL) );
  fd_netlink_fini( ctx.nl_req );

  /* A detached active member need not identify its old master. */
  struct { struct nlmsghdr nlh; struct ifinfomsg ifi; } member = {
    .nlh={ .nlmsg_len=sizeof(member), .nlmsg_type=RTM_NEWLINK }, .ifi={ .ifi_index=18 }
  };
  FD_TEST( send( pair[1], &member, sizeof(member), 0 )==(long)sizeof(member) );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  request_seq = recv_query( pair[1] );
  send_bond( pair[1], ctx.bond_portid, request_seq, 0U );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && !ctx.bond_published_ifindex );

  struct nlmsghdr loss = { .nlmsg_len=sizeof(loss), .nlmsg_type=NLMSG_OVERRUN };
  FD_TEST( send( pair[1], &loss, sizeof(loss), 0 )==(long)sizeof(loss) );
  for( uint i=0U; i<15U; i++ ) send_bond( pair[1], 0U, 0U, 17U );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) && ctx.bond_need_query );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  request_seq = recv_query( pair[1] );
  send_bond( pair[1], ctx.bond_portid, request_seq-1U, 17U );
  send_bond( pair[1], 0U, request_seq, 17U );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  send_bond( pair[1], ctx.bond_portid, request_seq, 0U );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && !ctx.bond_published_ifindex );
  send_bond( pair[1], 0U, 0U, 17U );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && ctx.bond_published_ifindex==17U );
  FD_TEST( !close( pair[0] ) && !close( pair[1] ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
