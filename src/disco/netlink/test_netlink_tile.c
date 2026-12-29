#include "fd_netlink_tile.c"
#include <linux/if_bonding.h>
#include <linux/if.h>
#include <unistd.h>

struct test_link {
  struct nlmsghdr  nlh;
  struct ifinfomsg ifi;
  uchar            attrs[256];
};

static struct rtattr *
attr( struct test_link * msg, ushort type, void const * data, uint sz ) {
  ulong off = NLMSG_ALIGN( msg->nlh.nlmsg_len );
  FD_TEST( off+RTA_SPACE(sz)<=sizeof(*msg) );
  struct rtattr * a = (struct rtattr *)((uchar *)msg+off);
  *a = (struct rtattr){ .rta_type=type, .rta_len=(ushort)RTA_LENGTH(sz) };
  if( sz ) fd_memcpy( RTA_DATA(a), data, sz );
  msg->nlh.nlmsg_len = (uint)(off+RTA_SPACE(sz));
  return a;
}

static void
end_nest( struct test_link * msg, struct rtattr * nest ) {
  nest->rta_len = (ushort)((uchar *)msg+msg->nlh.nlmsg_len-(uchar *)nest);
}

static void
send_link_with_status( int fd, uint portid, uint seq, uint ifindex, uchar mode,
                       uint active, ushort agg, uchar state, uchar mii, uint if_flags ) {
  struct test_link msg = {
    .nlh={ .nlmsg_type=RTM_NEWLINK, .nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg)), .nlmsg_seq=seq, .nlmsg_pid=portid },
    .ifi={ .ifi_index=(int)ifindex, .ifi_flags=if_flags }
  };
  uint master = 4U;
  if( ifindex!=master ) attr( &msg, IFLA_MASTER, &master, sizeof(master) );
  struct rtattr * info = attr( &msg, IFLA_LINKINFO, NULL, 0U );
  if( ifindex==master ) {
    attr( &msg, IFLA_INFO_KIND, "bond", 5U );
    struct rtattr * data = attr( &msg, IFLA_INFO_DATA, NULL, 0U );
    attr( &msg, IFLA_BOND_MODE, &mode, sizeof(mode) );
    if( mode==BOND_MODE_ACTIVEBACKUP && active ) attr( &msg, IFLA_BOND_ACTIVE_SLAVE, &active, sizeof(active) );
    if( mode==BOND_MODE_8023AD && agg ) {
      struct rtattr * ad = attr( &msg, IFLA_BOND_AD_INFO, NULL, 0U );
      attr( &msg, IFLA_BOND_AD_INFO_AGGREGATOR, &agg, sizeof(agg) );
      end_nest( &msg, ad );
    }
    end_nest( &msg, data );
  } else {
    struct rtattr * data = attr( &msg, IFLA_INFO_SLAVE_DATA, NULL, 0U );
    if( mode==BOND_MODE_8023AD ) attr( &msg, IFLA_BOND_SLAVE_AD_AGGREGATOR_ID, &agg, sizeof(agg) );
    attr( &msg, IFLA_BOND_SLAVE_STATE, &state, sizeof(state) );
    attr( &msg, IFLA_BOND_SLAVE_MII_STATUS, &mii, sizeof(mii) );
    end_nest( &msg, data );
  }
  end_nest( &msg, info );
  FD_TEST( send( fd, &msg, msg.nlh.nlmsg_len, 0 )==(long)msg.nlh.nlmsg_len );
}

static void
send_link( int fd, uint portid, uint seq, uint ifindex, uchar mode,
           uint active, ushort agg, uchar state ) {
  send_link_with_status( fd, portid, seq, ifindex, mode, active, agg, state, BOND_LINK_UP, IFF_UP|IFF_LOWER_UP );
}

static void
delete_link( int fd, uint ifindex ) {
  struct test_link msg = {
    .nlh={ .nlmsg_type=RTM_DELLINK, .nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg)) },
    .ifi={ .ifi_index=(int)ifindex }
  };
  FD_TEST( send( fd, &msg, msg.nlh.nlmsg_len, 0 )==(long)msg.nlh.nlmsg_len );
}

static uint
recv_query( int fd, fd_netlink_tile_ctx_t const * ctx ) {
  struct { struct nlmsghdr nlh; struct ifinfomsg ifi; } req[ 1UL+FD_TOPO_BOND_MEMBER_MAX ];
  uint cnt = 1U+ctx->bond.member_cnt;
  FD_TEST( recv( fd, req, sizeof(req), MSG_DONTWAIT )==(long)(cnt*sizeof(req[0])) );
  for( uint i=0U; i<cnt; i++ ) {
    FD_TEST( req[i].nlh.nlmsg_type==RTM_GETLINK && req[i].nlh.nlmsg_flags==NLM_F_REQUEST );
    FD_TEST( (uint)req[i].ifi.ifi_index==ctx->bond.links[i].ifindex && req[i].nlh.nlmsg_seq==req[0].nlh.nlmsg_seq+i );
  }
  return req[0].nlh.nlmsg_seq;
}

static void
send_active_backup_reply( int fd, uint request, uint active ) {
  send_link( fd, 31U, request, 4U, BOND_MODE_ACTIVEBACKUP, active, 0U, 0U );
  for( uint i=0U; i<2U; i++ ) {
    uchar state = active==17U+i ? BOND_STATE_ACTIVE : BOND_STATE_BACKUP;
    send_link( fd, 31U, request+1U+i, 17U+i, BOND_MODE_ACTIVEBACKUP, 0U, 0U, state );
  }
}

static void
test_netdev_dump( void ) {
  fd_netdev_t devs[] = {
    { .if_idx=4U,  .dev_type=ARPHRD_ETHER, .master_idx=-1, .mtu=1500U, .mac_addr={2,0,0,0,0,1} },
    { .if_idx=17U, .dev_type=ARPHRD_ETHER, .master_idx=4 },
    { .if_idx=18U, .dev_type=ARPHRD_ETHER, .master_idx=-1 }
  };
  fd_netdev_tbl_hdr_t hdr = { .dev_cnt=3U };
  fd_netlink_tile_ctx_t ctx = {
    .netdev_tbl={{ .hdr=&hdr, .dev_tbl=devs }},
    .bond={ .member_cnt=2U, .links={ { .ifindex=4U }, { .ifindex=17U }, { .ifindex=18U } } }
  };
  struct test_link msg = {
    .nlh={ .nlmsg_type=RTM_NEWLINK, .nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg)) },
    .ifi={ .ifi_index=17, .ifi_type=ARPHRD_ETHER }
  };
  uchar down = IF_OPER_DOWN;
  attr( &msg, IFLA_OPERSTATE, &down, sizeof(down) );
  uint detached_len = msg.nlh.nlmsg_len;
  attr( &msg, IFLA_MASTER, &devs[0].if_idx, sizeof(uint) );
  FD_TEST( !netdev_dump_needed( &ctx, &msg.nlh ) ); /* member down */
  msg.ifi.ifi_index = 18;
  FD_TEST( !netdev_dump_needed( &ctx, &msg.nlh ) ); /* member added */
  msg.nlh.nlmsg_len = detached_len;
  FD_TEST( netdev_dump_needed( &ctx, &msg.nlh ) ); /* standalone interface */
  msg.ifi.ifi_index = 17;
  FD_TEST( !netdev_dump_needed( &ctx, &msg.nlh ) ); /* member removed */
  msg.nlh.nlmsg_type = RTM_DELLINK;
  FD_TEST( netdev_dump_needed( &ctx, &msg.nlh ) );

  msg.nlh.nlmsg_type = RTM_NEWLINK;
  msg.ifi.ifi_index = 4;
  uint mtu = 1500U;
  attr( &msg, IFLA_MTU, &mtu, sizeof(mtu) );
  attr( &msg, IFLA_ADDRESS, devs[0].mac_addr, 6U );
  FD_TEST( !netdev_dump_needed( &ctx, &msg.nlh ) );
  devs[0].mtu = 9000U;
  FD_TEST( netdev_dump_needed( &ctx, &msg.nlh ) );
  devs[0].mtu = 1500U;
  devs[0].mac_addr[5]++;
  FD_TEST( netdev_dump_needed( &ctx, &msg.nlh ) );
}

static int
read_until_publish( fd_netlink_tile_ctx_t * ctx,
                    fd_stem_context_t *     stem ) {
  int res;
  do { res = netlink_monitor_read( ctx, stem ); } while( res==1 );
  return res==2;
}

static void
test_bond_monitor( void ) {
  int pair[2];
  FD_TEST( !socketpair( AF_UNIX, SOCK_DGRAM, 0, pair ) );
  fd_netlink_tile_ctx_t ctx = { .bond = {
    .nl_port_id           = 31U,
    .member_cnt           = 2U,
    .links                = { { .ifindex=4U }, { .ifindex=17U }, { .ifindex=18U } },
    .query_timeout_ticks  = (long)(100e6*fd_tempo_tick_per_ns( NULL ))
  } };
  ctx.nl_monitor->fd = pair[0];
  ctx.link_update_ts = LONG_MAX;
  ulong ready = 0UL;
  ctx.waker_fseq = &ready;

  static fd_frag_meta_t lines[128] __attribute__((aligned(FD_MCACHE_ALIGN)));
  fd_frag_meta_t * mcache = lines;
  ulong depth = 128UL, seq = 0UL, credits = 128UL, min_credits = 128UL;
  int reliable = 1;
  fd_stem_context_t stem = { .mcaches=&mcache, .seqs=&seq, .depths=&depth, .cr_avail=&credits,
                             .min_cr_avail=&min_credits, .cr_decrement_amount=1UL, .out_reliable=&reliable };

  bond_request( &ctx );
  uint request = recv_query( pair[1], &ctx );
  send_active_backup_reply( pair[1], request, 17U );
  send_link( pair[1], 0U, 0U, 18U, BOND_MODE_ACTIVEBACKUP, 0U, 0U, BOND_STATE_ACTIVE );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );
  FD_TEST( !ctx.action && !ctx.metrics.update_cnt[ FD_METRICS_ENUM_NETLINK_MESSAGE_TYPE_V_LINK_IDX ] );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );
  FD_TEST( ctx.metrics.update_cnt[ FD_METRICS_ENUM_NETLINK_MESSAGE_TYPE_V_LINK_IDX ]==1UL );

  /* A late notification for the old member must not clear the new one. */
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_ACTIVEBACKUP, 0U, 0U, BOND_STATE_BACKUP );
  send_link( pair[1], 0U, 0U,  4U, BOND_MODE_ACTIVEBACKUP, 18U, 0U, 0U );
  ulong prev_seq = seq;
  FD_TEST( !read_until_publish( &ctx, &stem ) && seq==prev_seq );
  send_link( pair[1], 0U, 0U, 18U, BOND_MODE_ACTIVEBACKUP, 0U, 0U, BOND_STATE_BACKUP );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
  send_link( pair[1], 0U, 0U, 4U, BOND_MODE_ACTIVEBACKUP, 17U, 0U, 0U );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );
  /* The first deletion publishes a mask.  The second is already in
     monitor_buf, so the socket will not wake the tile again. */
  struct { struct nlmsghdr nlh; struct ifinfomsg ifi; } del[2] = {
    { .nlh={ .nlmsg_type=RTM_DELLINK, .nlmsg_len=sizeof(del[0]) }, .ifi={ .ifi_index=17 } },
    { .nlh={ .nlmsg_type=RTM_DELLINK, .nlmsg_len=sizeof(del[0]) }, .ifi={ .ifi_index=4  } }
  };
  FD_TEST( send( pair[1], del, sizeof(del), 0 )==(long)sizeof(del) );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
  FD_TEST( ctx.bond.links[0].state.bond_up );
  int poll_in = 1, busy = 0;
  after_credit( &ctx, &stem, &poll_in, &busy );
  FD_TEST( busy && !ctx.bond.links[0].state.bond_up );
  FD_TEST( ctx.nl_monitor->seq==request && !ctx.bond.pending_reply_mask && !ctx.bond.query_needed );

  /* A change before the reply invalidates the outstanding query. */
  bond_request( &ctx );
  request = recv_query( pair[1], &ctx );
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_ACTIVEBACKUP, 0U, 0U, BOND_STATE_ACTIVE );
  send_active_backup_reply( pair[1], request, 18U );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  request = recv_query( pair[1], &ctx );
  send_active_backup_reply( pair[1], request, 17U );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );

  /* No selected member, and a selected PF outside the topology. */
  for( uint active=0U; active<=1U; active++ ) {
    bond_request( &ctx );
    request = recv_query( pair[1], &ctx );
    send_active_backup_reply( pair[1], request, active );
    FD_TEST( read_until_publish( &ctx, &stem )==!active && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
  }

  uchar const modes[] = { BOND_MODE_ROUNDROBIN, BOND_MODE_XOR, BOND_MODE_BROADCAST, BOND_MODE_TLB, BOND_MODE_ALB };
  for( ulong i=0UL; i<sizeof(modes); i++ ) {
    uchar mode = modes[i];
    bond_request( &ctx );
    request = recv_query( pair[1], &ctx );
    send_link( pair[1], 31U, request+1U, 17U, mode, 0U, 0U, BOND_STATE_ACTIVE );
    send_link( pair[1], 31U, request+2U, 18U, mode, 0U, 0U, BOND_STATE_BACKUP );
    send_link( pair[1], 31U, request,     4U, mode, 0U, 0U, 0U );
    FD_TEST( read_until_publish( &ctx, &stem ) );
    FD_TEST( ctx.bond.last_published_sig==fd_netlink_bond_sig( mode==BOND_MODE_BROADCAST ? 3U : 1U ) );
    send_link( pair[1], 0U, 0U, 18U, mode, 0U, 0U, BOND_STATE_ACTIVE );
    FD_TEST( read_until_publish( &ctx, &stem )==(mode!=BOND_MODE_BROADCAST) );
    FD_TEST( ctx.bond.last_published_sig==fd_netlink_bond_sig( 3U ) );
    send_link_with_status( pair[1], 0U, 0U, 17U, mode, 0U, 0U, BOND_STATE_ACTIVE, BOND_LINK_DOWN, IFF_UP|IFF_LOWER_UP );
    FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );
    send_link_with_status( pair[1], 0U, 0U, 18U, mode, 0U, 0U, BOND_STATE_ACTIVE, BOND_LINK_UP, IFF_UP );
    FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
    send_link( pair[1], 0U, 0U, 17U, mode, 0U, 0U, BOND_STATE_ACTIVE );
    FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );
    FD_TEST( !ctx.bond.links[1].lacp_recheck_tick );
    send_link_with_status( pair[1], 0U, 0U, 4U, mode, 0U, 0U, 0U, 0U, 0U );
    FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
  }

  bond_request( &ctx );
  request = recv_query( pair[1], &ctx );
  /* An ACTIVE member in the selected aggregator can transmit without a LACP partner. */
  send_link( pair[1], 31U, request,    4U, BOND_MODE_8023AD, 0U, 7U, 0U );
  send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_ACTIVE );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  send_link( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_BACKUP );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );

  /* Member notifications alone can move TX to another aggregator. */
  send_link( pair[1], 0U, 0U, 18U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_BACKUP );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 3U ) );
  delete_link( pair[1], 18U );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );
  delete_link( pair[1], 4U );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
  send_link( pair[1], 0U, 0U, 18U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  ctx.bond.query_deadline_tick = 0L;
  during_housekeeping( &ctx );
  FD_TEST( !read_until_publish( &ctx, &stem ) && ctx.nl_monitor->seq==request );
  FD_TEST( !ctx.bond.pending_reply_mask && !ctx.bond.query_needed );

  /* Lose an update mid-query. Neither old replies nor a partial snapshot
     may restore eligibility before the fresh query completes. */
  struct nlmsghdr malformed = { .nlmsg_len=sizeof(malformed), .nlmsg_type=RTM_NEWLINK };
  FD_TEST( send( pair[1], &malformed, sizeof(malformed), 0 )==(long)sizeof(malformed) );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  uint old = recv_query( pair[1], &ctx );
  struct nlmsghdr loss = { .nlmsg_len=sizeof(loss), .nlmsg_type=NLMSG_OVERRUN };
  FD_TEST( send( pair[1], &loss, sizeof(loss), 0 )==(long)sizeof(loss) );
  for( uint i=0U; i<20U; i++ ) send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_ACTIVE );
  FD_TEST( !read_until_publish( &ctx, &stem ) && ctx.bond.pending_reply_mask==7U );
  FD_TEST( ctx.action & FD_NET_TILE_ACTION_ROUTE4_UPDATE );
  ctx.action &= ~FD_NET_TILE_ACTION_ROUTE4_UPDATE;
  request = recv_query( pair[1], &ctx );
  send_link( pair[1], 31U, old+1,     17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  send_link( pair[1], 31U, request,    4U, BOND_MODE_8023AD, 0U, 8U, 0U );
  send_link( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_ACTIVE );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );

  /* A member in the active aggregator also needs carrier and bond link status UP. */
  struct { uint flags; uchar mii; ushort mask; } const cases[] = {
    { 0U,                  BOND_LINK_UP,   1U },
    { IFF_UP,              BOND_LINK_UP,   1U },
    { IFF_UP|IFF_LOWER_UP, BOND_LINK_DOWN, 1U },
    { IFF_UP|IFF_LOWER_UP, BOND_LINK_UP,   3U }
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    bond_request( &ctx );
    request = recv_query( pair[1], &ctx );
    send_link( pair[1], 31U, request, 4U, BOND_MODE_8023AD, 0U, 8U, 0U );
    send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
    send_link_with_status( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE, cases[i].mii, cases[i].flags );
    read_until_publish( &ctx, &stem );
    FD_TEST( ctx.bond.last_published_sig==fd_netlink_bond_sig( cases[i].mask ) );
  }

  /* The bond reports a new aggregator ID after member 17 leaves.
     Linux sends no RTM_NEWLINK for member 18. */
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_BACKUP );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );
  send_link( pair[1], 0U, 0U, 4U, BOND_MODE_8023AD, 0U, 8U, 0U );
  FD_TEST( !read_until_publish( &ctx, &stem ) && ctx.nl_monitor->seq==request );
  send_link( pair[1], 0U, 0U, 4U, BOND_MODE_8023AD, 0U, 9U, 0U );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  request = recv_query( pair[1], &ctx );
  send_link( pair[1], 31U, request,    4U, BOND_MODE_8023AD, 0U, 9U, 0U );
  send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_BACKUP );
  send_link( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 9U, BOND_STATE_ACTIVE );
  FD_TEST( !read_until_publish( &ctx, &stem ) && !ctx.bond.pending_reply_mask );
  FD_TEST( ctx.bond.links[2].state.aggregator_id==9U && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );

  /* Member 17 becomes ACTIVE in aggregator 8, then joins 9 without another notification. */
  send_link_with_status( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 9U, BOND_STATE_BACKUP, BOND_LINK_DOWN, IFF_UP );
  FD_TEST( !read_until_publish( &ctx, &stem ) && !ctx.bond.links[1].lacp_recheck_tick );
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 9U, BOND_STATE_BACKUP );
  long start = fd_tickcount();
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  long deadline = ctx.bond.links[1].lacp_recheck_tick;
  long delay = (long)(2e9*fd_tempo_tick_per_ns( NULL ));
  FD_TEST( deadline>=start+delay && deadline<=fd_tickcount()+delay );
  send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );
  during_housekeeping( &ctx );
  FD_TEST( !ctx.bond.query_needed && ctx.bond.links[1].lacp_recheck_tick==deadline );
  ctx.bond.links[1].lacp_recheck_tick = fd_tickcount()-1L;
  during_housekeeping( &ctx );
  FD_TEST( ctx.bond.query_needed && !ctx.bond.links[1].lacp_recheck_tick );
  FD_TEST( !read_until_publish( &ctx, &stem ) );
  request = recv_query( pair[1], &ctx );
  send_link( pair[1], 31U, request,    4U, BOND_MODE_8023AD, 0U, 9U, 0U );
  send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 9U, BOND_STATE_ACTIVE );
  send_link( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 9U, BOND_STATE_ACTIVE );
  FD_TEST( read_until_publish( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 3U ) );
  during_housekeeping( &ctx );
  FD_TEST( !ctx.bond.query_needed );

  /* A missing reply cannot leave a query pending indefinitely. */
  bond_request( &ctx );
  old = recv_query( pair[1], &ctx );
  ctx.bond.query_deadline_tick = 0L;
  during_housekeeping( &ctx );
  after_credit( &ctx, &stem, &poll_in, &busy );
  FD_TEST( recv_query( pair[1], &ctx )!=old );

  FD_TEST( !close( pair[0] ) && !close( pair[1] ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_netdev_dump();
  test_bond_monitor();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
