#define _GNU_SOURCE
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <string.h>
#include "fd_adns.h"
#include "fd_lookup.h"
#include "../../util/fd_util.h"
#include "../../util/net/fd_ip4.h"

/* No live nameserver.  resolv.conf and /etc/hosts come from memfds.
   Loopback sockets supply DNS replies and the caller controls time. */

#define BLACKHOLE_RESOLVCONF "nameserver 127.255.255.254\n"
#define HOSTS                "10.0.0.1 twohost\n10.0.0.2 twohost\n"

static int
memfd_with( char const * data ) {
  int fd = memfd_create( "test_adns", 0 );
  FD_TEST( fd>=0 );
  FD_TEST( (long)strlen( data )==write( fd, data, strlen( data ) ) );
  return fd;
}

static uchar adns_mem[ 65536 ] __attribute__((aligned(64)));

static fd_adns_t *
new_adns( ulong max_reqs ) {
  FD_TEST( fd_adns_footprint( max_reqs )<=sizeof(adns_mem) );
  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );
  fd_adns_t * adns = fd_adns_join( fd_adns_new( adns_mem, max_reqs, epoll_fd ) );
  FD_TEST( adns );
  return adns;
}

static void
test_local_completion( void ) {
  fd_adns_t * adns = new_adns( 4UL );
  fd_adns_result_t res[ 1 ];

  /* IPv4 literal completes on next advance, no I/O */
  FD_TEST( 0==fd_adns_resolve( adns, "192.168.1.7", 7UL ) );
  FD_TEST( 1==fd_adns_advance( adns, 0L, res ) );
  FD_TEST( res->req_id==7UL && !res->err && res->addr_cnt==1UL );
  FD_TEST( res->addrs[ 0 ]==FD_IP4_ADDR( 192, 168, 1, 7 ) );

  /* /etc/hosts name with two entries: multi-address completion */
  FD_TEST( 0==fd_adns_resolve( adns, "twohost", 8UL ) );
  FD_TEST( 1==fd_adns_advance( adns, 0L, res ) );
  FD_TEST( res->req_id==8UL && !res->err && res->addr_cnt==2UL );
  FD_TEST( res->addrs[ 0 ]==FD_IP4_ADDR( 10, 0, 0, 1 ) );
  FD_TEST( res->addrs[ 1 ]==FD_IP4_ADDR( 10, 0, 0, 2 ) );

  /* Unresolvable name shape fails immediately */
  FD_TEST( 0==fd_adns_resolve( adns, "", 9UL ) );
  FD_TEST( 1==fd_adns_advance( adns, 0L, res ) );
  FD_TEST( res->req_id==9UL && res->err==FD_EAI_NONAME && !res->addr_cnt );

  FD_TEST( 0==fd_adns_advance( adns, 0L, res ) );
  fd_adns_delete( fd_adns_leave( adns ) );
}

static void
test_expiry_and_requeue( void ) {
  fd_adns_t * adns = new_adns( 4UL );
  fd_adns_result_t res[ 1 ];

  /* Nameserver is a blackhole: request expires after both attempts.
     attempts=2, retry=2.5s: sends at t0 and t0+2.5s, expires at
     t0+5s. */
  long t0 = 1000L*1000L*1000L;
  FD_TEST( 0==fd_adns_resolve( adns, "peer.example.com", 1UL ) );
  FD_TEST( 0==fd_adns_advance( adns, t0, res ) );                      /* first send */
  FD_TEST( 0==fd_adns_advance( adns, t0+2600L*1000L*1000L, res ) );    /* second send */
  FD_TEST( 1==fd_adns_advance( adns, t0+5100L*1000L*1000L, res ) );    /* attempts exhausted */
  FD_TEST( res->req_id==1UL && res->err==FD_EAI_AGAIN && !res->addr_cnt );

  /* AGAIN means the caller may re-queue: slot must be free again */
  FD_TEST( 0==fd_adns_resolve( adns, "peer.example.com", 2UL ) );
  FD_TEST( 0==fd_adns_advance( adns, t0, res ) );

  fd_adns_delete( fd_adns_leave( adns ) );
}

static void
test_backpressure( void ) {
  fd_adns_t * adns = new_adns( 2UL );
  fd_adns_result_t res[ 1 ];

  FD_TEST(  0==fd_adns_resolve( adns, "a.example.com", 1UL ) );
  FD_TEST(  0==fd_adns_resolve( adns, "b.example.com", 2UL ) );
  FD_TEST( -1==fd_adns_resolve( adns, "c.example.com", 3UL ) );

  /* Draining completions frees slots */
  long t = 0L;
  ulong popped = 0UL;
  for( ulong i=0UL; i<8UL && popped<2UL; i++, t += 3L*1000L*1000L*1000L ) popped += (ulong)!!fd_adns_advance( adns, t, res );
  FD_TEST( popped==2UL );
  FD_TEST( 0==fd_adns_resolve( adns, "c.example.com", 3UL ) );

  fd_adns_delete( fd_adns_leave( adns ) );
}

/* Wire-format answer acceptance, via the same parser the adns drain
   uses.  Build a response to an A query for a 1-label name. */

static ulong
craft_answer( uchar * out,
              ushort  flags,
              ushort  ancount,
              uint    addr0,
              uint    addr1 ) {
  ulong i = 0UL;
  out[ i++ ] = 0x12; out[ i++ ] = 0x34;                       /* id */
  out[ i++ ] = (uchar)(flags>>8); out[ i++ ] = (uchar)flags;  /* flags */
  out[ i++ ] = 0; out[ i++ ] = 1;                             /* qdcount */
  out[ i++ ] = (uchar)(ancount>>8); out[ i++ ] = (uchar)ancount;
  out[ i++ ] = 0; out[ i++ ] = 0;                             /* nscount */
  out[ i++ ] = 0; out[ i++ ] = 0;                             /* arcount */
  out[ i++ ] = 4; memcpy( out+i, "peer", 4UL ); i += 4UL;     /* question */
  out[ i++ ] = 0;
  out[ i++ ] = 0; out[ i++ ] = 1;                             /* type A */
  out[ i++ ] = 0; out[ i++ ] = 1;                             /* class IN */
  uint addrs[ 2 ] = { addr0, addr1 };
  for( ushort a=0; a<ancount; a++ ) {
    out[ i++ ] = 0xc0; out[ i++ ] = 0x0c;                     /* name ptr */
    out[ i++ ] = 0; out[ i++ ] = 1;                           /* type A */
    out[ i++ ] = 0; out[ i++ ] = 1;                           /* class IN */
    out[ i++ ] = 0; out[ i++ ] = 0; out[ i++ ] = 0; out[ i++ ] = 60; /* ttl */
    out[ i++ ] = 0; out[ i++ ] = 4;                           /* rdlength */
    memcpy( out+i, &addrs[ a ], 4UL ); i += 4UL;
  }
  return i;
}

static void
test_answer_parse( void ) {
  uchar pkt[ 512 ];
  uint  addrs[ FD_ADNS_ADDR_MAX ];

  /* NOERROR with two A records */
  ulong sz = craft_answer( pkt, 0x8180, 2, FD_IP4_ADDR( 1, 2, 3, 4 ), FD_IP4_ADDR( 5, 6, 7, 8 ) );
  FD_TEST( 2==fd_dns_ip4_answer( pkt, sz, addrs, FD_ADNS_ADDR_MAX ) );
  FD_TEST( addrs[ 0 ]==FD_IP4_ADDR( 1, 2, 3, 4 ) && addrs[ 1 ]==FD_IP4_ADDR( 5, 6, 7, 8 ) );

  /* NXDOMAIN / SERVFAIL / NOERROR-no-data */
  sz = craft_answer( pkt, 0x8183, 0, 0U, 0U );
  FD_TEST( FD_EAI_NONAME==fd_dns_ip4_answer( pkt, sz, addrs, FD_ADNS_ADDR_MAX ) );
  sz = craft_answer( pkt, 0x8182, 0, 0U, 0U );
  FD_TEST( FD_EAI_AGAIN==fd_dns_ip4_answer( pkt, sz, addrs, FD_ADNS_ADDR_MAX ) );
  /* NOERROR/0 answers may validly end right after the question */
  sz = craft_answer( pkt, 0x8180, 0, 0U, 0U );
  FD_TEST( FD_EAI_NODATA==fd_dns_ip4_answer( pkt, sz, addrs, FD_ADNS_ADDR_MAX ) );
  /* ...but a packet truncated mid-question is malformed: retryable */
  FD_TEST( FD_EAI_AGAIN ==fd_dns_ip4_answer( pkt, sz-1UL, addrs, FD_ADNS_ADDR_MAX ) );
}

struct mock_query {
  struct sockaddr_in cli;
  uchar              pkt[ 512 ];
  ulong              sz;
};

/* Both servers should receive the same "peer" question (22 bytes),
   with an extra 11 byte OPT record on the first attempt. */
static void
recv_query( int                 ns_fd,
            int                 refused_fd,
            struct mock_query * query,
            int                 edns ) {
  socklen_t len = sizeof(query->cli);
  long sz = recvfrom( ns_fd, query->pkt, sizeof(query->pkt), 0, fd_type_pun( &query->cli ), &len );
  FD_TEST( sz==(edns ? 33L : 22L) );
  FD_TEST( query->pkt[ 11 ]==edns ); /* arcount */
  if( edns ) FD_TEST( query->pkt[ 24 ]==41 ); /* OPT type */
  query->sz = (ulong)sz;

  struct sockaddr_in cli;
  uchar pkt[ 512 ];
  FD_TEST( sz==recvfrom( refused_fd, pkt, sizeof(pkt), 0, fd_type_pun( &cli ), &len ) );
  FD_TEST( cli.sin_addr.s_addr==query->cli.sin_addr.s_addr && cli.sin_port==query->cli.sin_port );
  FD_TEST( !memcmp( pkt, query->pkt, query->sz ) );
}

static void
send_error( int                       fd,
            struct mock_query const * query,
            uchar                     rcode ) {
  uchar reply[ 512 ];
  memcpy( reply, query->pkt, query->sz );
  reply[ 2 ] = 0x81;
  reply[ 3 ] = (uchar)(0x80|rcode);
  FD_TEST( query->sz==(ulong)sendto( fd, reply, query->sz, 0, fd_type_pun_const( &query->cli ), sizeof(query->cli) ) );
}

/* End-to-end network completion against two loopback nameservers. */
static void
test_network_completion( void ) {
  int ns_fd = socket( AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0 );
  FD_TEST( ns_fd>=0 );
  struct sockaddr_in ns_sa = { .sin_family = AF_INET, .sin_addr = { .s_addr = FD_IP4_ADDR( 127, 0, 0, 1 ) } };
  FD_TEST( !bind( ns_fd, fd_type_pun( &ns_sa ), sizeof(ns_sa) ) );
  socklen_t ns_sa_len = sizeof(ns_sa);
  FD_TEST( !getsockname( ns_fd, fd_type_pun( &ns_sa ), &ns_sa_len ) );
  fd_adns_ns_port = fd_ushort_bswap( ns_sa.sin_port );

  int refused_fd = socket( AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0 );
  FD_TEST( refused_fd>=0 );
  ns_sa.sin_addr.s_addr = FD_IP4_ADDR( 127, 0, 0, 2 );
  FD_TEST( !bind( refused_fd, fd_type_pun( &ns_sa ), sizeof(ns_sa) ) );

  /* IPv6 entries must not consume any of the three server slots.
     The broadcast send fails, 127.0.0.2 refuses, and 127.0.0.1 answers.
     attempts:1 exercises EDNS0 fallback on the last attempt. */
  FD_TEST( 0==close( fd_etc_resolv_conf_fd ) );
  fd_etc_resolv_conf_fd = memfd_with( "nameserver fe80::1%lo\n"
                                      "nameserver ::1\n"
                                      "nameserver 127.255.255.255\n"
                                      "nameserver 127.0.0.2\n"
                                      "nameserver 127.0.0.1\n"
                                      "options attempts:1\n" );

  fd_adns_t * adns = new_adns( 4UL );
  fd_adns_result_t res[ 1 ];

  FD_TEST( 0==fd_adns_resolve( adns, "peer", 42UL ) );
  FD_TEST( 0==fd_adns_advance( adns, 0L, res ) ); /* sends the query */

  struct mock_query edns, plain;
  recv_query( ns_fd, refused_fd, &edns, 1 );

  /* Reply with a wrong id first: must NOT complete the request */
  uchar reply[ 512 ];
  ulong rsz = craft_answer( reply, 0x8180, 1, FD_IP4_ADDR( 9, 9, 9, 9 ), 0U );
  memcpy( reply, edns.pkt, 2UL ); /* query id */
  FD_TEST( !memcmp( reply+12, edns.pkt+12, 10UL ) ); /* question */
  reply[ 0 ] ^= 0xFF;
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &edns.cli ), sizeof(edns.cli) ) );
  FD_TEST( 0==fd_adns_advance( adns, 1L, res ) );
  reply[ 0 ] ^= 0xFF;

  /* Correct id but mangled question: must NOT complete */
  reply[ 13 ] ^= 0x20;
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &edns.cli ), sizeof(edns.cli) ) );
  FD_TEST( 0==fd_adns_advance( adns, 2L, res ) );
  reply[ 13 ] ^= 0x20;

  /* FORMERR must trigger an immediate retry without the OPT record. */
  send_error( ns_fd, &edns, 1 );
  FD_TEST( 0==fd_adns_advance( adns, 3L, res ) );
  recv_query( ns_fd, refused_fd, &plain, 0 );

  /* A late NOTIMP from the other server must neither end the lookup
     nor restart the plain retry. */
  long deadline = fd_adns_next_deadline( adns );
  send_error( refused_fd, &edns, 4 );
  FD_TEST( 0==fd_adns_advance( adns, 4L, res ) );
  FD_TEST( fd_adns_next_deadline( adns )==deadline );

  /* REFUSED from one server must not preempt the other's answer. */
  send_error( refused_fd, &plain, 5 );
  FD_TEST( 0==fd_adns_advance( adns, 5L, res ) );

  /* A queued answer still wins at the final deadline. */
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &plain.cli ), sizeof(plain.cli) ) );
  FD_TEST( 1==fd_adns_advance( adns, deadline, res ) );
  FD_TEST( res->req_id==42UL && !res->err && res->addr_cnt==1UL );
  FD_TEST( res->addrs[ 0 ]==FD_IP4_ADDR( 9, 9, 9, 9 ) );

  fd_adns_delete( fd_adns_leave( adns ) );

  /* If both servers refuse, the request expires at its original deadline. */
  FD_TEST( 0==close( fd_etc_resolv_conf_fd ) );
  fd_etc_resolv_conf_fd = memfd_with( "nameserver 127.0.0.1\n"
                                      "nameserver 127.0.0.2\n"
                                      "options attempts:1\n" );
  adns = new_adns( 1UL );
  FD_TEST( 0==fd_adns_resolve( adns, "peer", 43UL ) );
  FD_TEST( 0==fd_adns_advance( adns, 0L, res ) );
  long expiry = fd_adns_next_deadline( adns );
  recv_query( ns_fd, refused_fd, &edns, 1 );
  send_error( ns_fd,      &edns, 5 );
  send_error( refused_fd, &edns, 5 );
  FD_TEST( 0==fd_adns_advance( adns, 1L, res ) );
  FD_TEST( fd_adns_next_deadline( adns )==expiry );
  FD_TEST( 1==fd_adns_advance( adns, expiry, res ) );
  FD_TEST( res->req_id==43UL && res->err==FD_EAI_AGAIN && !res->addr_cnt );

  /* Without a valid answer, a late EDNS rejection must not grant
     another send after the one plain retry. */
  FD_TEST( 0==fd_adns_resolve( adns, "peer", 44UL ) );
  FD_TEST( 0==fd_adns_advance( adns, expiry, res ) );
  recv_query( ns_fd, refused_fd, &edns, 1 );
  send_error( ns_fd, &edns, 1 ); /* FORMERR */
  FD_TEST( 0==fd_adns_advance( adns, expiry+1L, res ) );
  recv_query( ns_fd, refused_fd, &plain, 0 );
  deadline = fd_adns_next_deadline( adns );
  send_error( refused_fd, &edns, 4 ); /* NOTIMP */
  FD_TEST( 0==fd_adns_advance( adns, expiry+2L, res ) );
  FD_TEST( 1==fd_adns_advance( adns, deadline, res ) );
  FD_TEST( res->req_id==44UL && res->err==FD_EAI_AGAIN && !res->addr_cnt );

  fd_adns_delete( fd_adns_leave( adns ) );
  FD_TEST( 0==close( refused_fd ) );
  FD_TEST( 0==close( ns_fd ) );
  fd_adns_ns_port = 53;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_etc_resolv_conf_fd = memfd_with( BLACKHOLE_RESOLVCONF );
  fd_etc_hosts_fd       = memfd_with( HOSTS );

  test_local_completion();
  test_expiry_and_requeue();
  test_backpressure();
  test_answer_parse();

  /* If every send fails, the lookup should still expire normally. */
  FD_TEST( 0==close( fd_etc_resolv_conf_fd ) );
  fd_etc_resolv_conf_fd = memfd_with( "nameserver 127.255.255.255\n" );
  test_expiry_and_requeue();
  test_network_completion();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
