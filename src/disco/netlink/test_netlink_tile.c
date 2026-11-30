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
    attr( &msg, IFLA_BOND_SLAVE_AD_AGGREGATOR_ID, &agg, sizeof(agg) );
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

static uint
recv_query( int fd, fd_netlink_tile_ctx_t const * ctx ) {
  struct { struct nlmsghdr nlh; struct ifinfomsg ifi; } req[ 1UL+FD_TOPO_BOND_MEMBER_MAX ];
  uint cnt = ctx->bond.is_lacp ? 1U+ctx->bond.member_cnt : 1U;
  FD_TEST( recv( fd, req, sizeof(req), MSG_DONTWAIT )==(long)(cnt*sizeof(req[0])) );
  for( uint i=0U; i<cnt; i++ ) {
    FD_TEST( req[i].nlh.nlmsg_type==RTM_GETLINK && req[i].nlh.nlmsg_flags==NLM_F_REQUEST );
    FD_TEST( (uint)req[i].ifi.ifi_index==ctx->bond.links[i].ifindex && req[i].nlh.nlmsg_seq==req[0].nlh.nlmsg_seq+i );
  }
  return req[0].nlh.nlmsg_seq;
}

static void
test_bond_monitor( void ) {
  int pair[2];
  FD_TEST( !socketpair( AF_UNIX, SOCK_DGRAM, 0, pair ) );
  fd_netlink_tile_ctx_t ctx = { .bond = {
    .nl_port_id           = 31U,
    .member_cnt           = 2U,
    .links                = { { .ifindex=4U }, { .ifindex=17U }, { .ifindex=18U } },
    .query_interval_ticks = (long)(100e6*fd_tempo_tick_per_ns( NULL ))
  } };
  ctx.bond.nl->fd = pair[0];
  ulong ready = 1UL;
  ctx.waker_fseq = &ready;

  static fd_frag_meta_t lines[128] __attribute__((aligned(FD_MCACHE_ALIGN)));
  fd_frag_meta_t * mcache = lines;
  ulong depth = 128UL, seq = 0UL, credits = 128UL, min_credits = 128UL;
  int reliable = 1;
  fd_stem_context_t stem = { .mcaches=&mcache, .seqs=&seq, .depths=&depth, .cr_avail=&credits,
                             .min_cr_avail=&min_credits, .cr_decrement_amount=1UL, .out_reliable=&reliable };

  bond_request( &ctx );
  uint request = recv_query( pair[1], &ctx );
  send_link( pair[1], 31U, request, 4U, BOND_MODE_ACTIVEBACKUP, 17U, 0U, 0U );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );

  /* The member change must reach IAVF even during a route dump. */
  FD_TEST( fd_netlink_init( ctx.nl_req, 1U ) );
  ctx.dump_table_id = RT_TABLE_MAIN;
  FD_TEST( !iproute_dump_begin( &ctx, ctx.dump_table_id ) );
  send_link( pair[1], 0U, 0U, 18U, BOND_MODE_ACTIVEBACKUP, 0U, 0U, 0U );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  request = recv_query( pair[1], &ctx );
  send_link( pair[1], 31U, request, 4U, BOND_MODE_ACTIVEBACKUP, 18U, 0U, 0U );
  int poll_in = 1, busy = 0;
  after_credit( &ctx, &stem, &poll_in, &busy );
  FD_TEST( !poll_in && busy && ctx.dump_active && !ctx.dump_advance );
  FD_TEST( seq==2UL && lines[fd_mcache_line_idx( 1UL, depth )].sig==fd_netlink_bond_sig( 2U ) );
  fd_netlink_fini( ctx.nl_req );

  /* No selected member, and a selected PF outside the topology. */
  for( uint active=0U; active<=1U; active++ ) {
    bond_request( &ctx );
    request = recv_query( pair[1], &ctx );
    send_link( pair[1], 31U, request, 4U, BOND_MODE_ACTIVEBACKUP, active, 0U, 0U );
    FD_TEST( bond_monitor_read( &ctx, &stem )==!active && ctx.bond.last_published_sig==fd_netlink_bond_sig( 0U ) );
  }

  ctx.bond.is_lacp = 1;
  bond_request( &ctx );
  request = recv_query( pair[1], &ctx );
  /* An ACTIVE member in the selected aggregator can transmit without a LACP partner. */
  send_link( pair[1], 31U, request,    4U, BOND_MODE_8023AD, 0U, 7U, 0U );
  send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_ACTIVE );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  send_link( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_BACKUP );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 1U ) );

  /* Lose an update mid-query. Neither old replies nor a partial snapshot
     may restore eligibility before the fresh query completes. */
  bond_request( &ctx );
  uint old = recv_query( pair[1], &ctx );
  struct nlmsghdr loss = { .nlmsg_len=sizeof(loss), .nlmsg_type=NLMSG_OVERRUN };
  FD_TEST( send( pair[1], &loss, sizeof(loss), 0 )==(long)sizeof(loss) );
  for( uint i=0U; i<15U; i++ ) send_link( pair[1], 0U, 0U, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_ACTIVE );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) && ctx.bond.query_needed );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  request = recv_query( pair[1], &ctx );
  send_link( pair[1], 31U, old+1,     17U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  send_link( pair[1], 31U, request,    4U, BOND_MODE_8023AD, 0U, 8U, 0U );
  send_link( pair[1], 31U, request+2, 18U, BOND_MODE_8023AD, 0U, 8U, BOND_STATE_ACTIVE );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) );
  send_link( pair[1], 31U, request+1, 17U, BOND_MODE_8023AD, 0U, 7U, BOND_STATE_ACTIVE );
  FD_TEST( bond_monitor_read( &ctx, &stem ) && ctx.bond.last_published_sig==fd_netlink_bond_sig( 2U ) );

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
    bond_monitor_read( &ctx, &stem );
    FD_TEST( ctx.bond.last_published_sig==fd_netlink_bond_sig( cases[i].mask ) );
  }

  /* A missing reply cannot leave a query pending indefinitely. */
  bond_request( &ctx );
  old = recv_query( pair[1], &ctx );
  ctx.bond.query_deadline_tick = 0L;
  during_housekeeping( &ctx );
  FD_TEST( !bond_monitor_read( &ctx, &stem ) && recv_query( pair[1], &ctx )!=old );

  FD_TEST( !close( pair[0] ) && !close( pair[1] ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_bond_monitor();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
