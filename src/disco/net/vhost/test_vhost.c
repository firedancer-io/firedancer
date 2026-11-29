#define _GNU_SOURCE
#define FD_TILE_TEST 1
#include "fd_vhost_tile.c"
#include "../../../util/fd_util.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

struct __attribute__((packed)) mock_hdr {
  uint request;
  uint flags;
  uint size;
};

struct __attribute__((packed)) mock_mem_region {
  ulong guest_phys_addr;
  ulong memory_size;
  ulong userspace_addr;
  ulong mmap_offset;
};

struct __attribute__((packed)) mock_mem_table {
  uint                   nregions;
  uint                   padding;
  struct mock_mem_region regions[ 1UL + FD_VHOST_EXT_MEM_MAX ];
};

struct __attribute__((packed)) mock_vring_state {
  uint index;
  uint num;
};

struct __attribute__((packed)) mock_vring_addr {
  uint  index;
  uint  flags;
  ulong desc_user_addr;
  ulong used_user_addr;
  ulong avail_user_addr;
  ulong log_guest_addr;
};

struct mock_mapped_region {
  uchar * base;
  ulong   sz;
  ulong   gpa;
};

struct mock_server_ctx {
  int                       listen_fd;
  int                       conn_fd;
  uint                      nregions;
  struct mock_mapped_region regions[ 1UL + FD_VHOST_EXT_MEM_MAX ];
  uchar *                   shm;
  ulong                     shm_sz;
  ulong                     client_shm_base;
  fd_vring_desc_t *         rx_desc;
  fd_vring_avail_t *        rx_avail;
  fd_vring_used_t *         rx_used;
  fd_vring_desc_t *         tx_desc;
  fd_vring_avail_t *        tx_avail;
  fd_vring_used_t *         tx_used;
  uint                      rx_depth;
  uint                      tx_depth;
  int                       enable_indirect;
  volatile int              ready;
  volatile int              stop;
};

static uchar *
mock_gpa_to_va( struct mock_server_ctx const * s,
                ulong                          gpa,
                ulong                          len ) {
  for( uint i=0U; i<s->nregions; i++ ) {
    ulong const r_gpa = s->regions[ i ].gpa;
    ulong const r_sz  = s->regions[ i ].sz;
    if( gpa>=r_gpa && len<=r_sz && gpa-r_gpa<=r_sz-len ) {
      return s->regions[ i ].base + (gpa - r_gpa);
    }
  }
  return NULL;
}

static int
recv_msg_with_fds( int               fd,
                   struct mock_hdr * hdr,
                   void *            payload,
                   ulong             payload_cap,
                   int *             out_fds,
                   ulong             max_fds,
                   ulong *           out_fd_cnt ) {
  *out_fd_cnt = 0UL;
  for( ulong i=0UL; i<max_fds; i++ ) out_fds[ i ] = -1;
  struct iovec iov = { .iov_base = hdr, .iov_len = sizeof(*hdr) };
  union {
    char           buf[ CMSG_SPACE( sizeof(int)*8UL ) ];
    struct cmsghdr align;
  } cmsg_buf;
  struct msghdr msg;
  memset( &msg, 0, sizeof(msg) );
  msg.msg_iov        = &iov;
  msg.msg_iovlen     = 1;
  msg.msg_control    = cmsg_buf.buf;
  msg.msg_controllen = sizeof(cmsg_buf.buf);

  long n = recvmsg( fd, &msg, 0 );
  if( n!=(long)sizeof(*hdr) ) return -1;

  for( struct cmsghdr * c = CMSG_FIRSTHDR( &msg ); c; c = CMSG_NXTHDR( &msg, c ) ) {
    if( c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS ) {
      ulong cnt = (c->cmsg_len - CMSG_LEN( 0 )) / sizeof(int);
      FD_TEST( cnt<=max_fds );
      memcpy( out_fds, CMSG_DATA( c ), cnt*sizeof(int) );
      *out_fd_cnt = cnt;
      break;
    }
  }
  if( hdr->size>0U ) {
    FD_TEST( hdr->size<=payload_cap );
    ulong rem = hdr->size;
    uchar * p = (uchar *)payload;
    while( rem>0UL ) {
      long r = recv( fd, p, rem, 0 );
      if( r<=0L ) return -1;
      p   += (ulong)r;
      rem -= (ulong)r;
    }
  }
  return 0;
}

static void
send_u64_reply( int   fd,
                uint  req,
                ulong val ) {
  struct mock_hdr hdr = { .request = req, .flags = FD_VHOST_USER_VERSION | 0x4U, .size = sizeof(ulong) };
  FD_TEST( send( fd, &hdr, sizeof(hdr), 0 )==(long)sizeof(hdr) );
  FD_TEST( send( fd, &val, sizeof(val), 0 )==(long)sizeof(val) );
}

static void *
mock_server_thread( void * arg ) {
  struct mock_server_ctx * s = (struct mock_server_ctx *)arg;
  s->conn_fd = accept( s->listen_fd, NULL, NULL );
  FD_TEST( s->conn_fd>=0 );

  uchar payload[ 1024 ];
  int vring_enabled = 0;
  while( !s->stop ) {
    struct mock_hdr hdr;
    int   rfds[ 4 ];
    ulong rfd_cnt = 0UL;
    if( 0!=recv_msg_with_fds( s->conn_fd, &hdr, payload, sizeof(payload), rfds, 4UL, &rfd_cnt ) ) break;

    switch( hdr.request ) {
    case FD_VHOST_USER_GET_FEATURES: {
      ulong feat = FD_VIRTIO_F_VERSION_1 | FD_VHOST_USER_F_PROTOCOL_FEAT;
      if( s->enable_indirect ) feat |= FD_VIRTIO_RING_F_INDIRECT_DESC;
      send_u64_reply( s->conn_fd, hdr.request, feat );
      break;
    }
    case FD_VHOST_USER_GET_PROTOCOL_FEATURES:
      send_u64_reply( s->conn_fd, hdr.request, 0UL );
      break;
    case FD_VHOST_USER_SET_OWNER:
    case FD_VHOST_USER_SET_FEATURES:
    case FD_VHOST_USER_SET_PROTOCOL_FEATURES:
    case FD_VHOST_USER_SET_VRING_BASE:
      break;
    case FD_VHOST_USER_SET_MEM_TABLE: {
      struct mock_mem_table const * tbl = (struct mock_mem_table const *)payload;
      FD_TEST( tbl->nregions>=1U && tbl->nregions<=1U+FD_VHOST_EXT_MEM_MAX );
      FD_TEST( rfd_cnt==(ulong)tbl->nregions );
      s->nregions = tbl->nregions;
      for( uint i=0U; i<tbl->nregions; i++ ) {
        FD_TEST( rfds[ i ]>=0 );
        /* Match VPP's exact mmap flags (PROT_READ|PROT_WRITE, MAP_SHARED) */
        uchar * mapped = mmap( NULL, tbl->regions[ i ].memory_size, PROT_READ|PROT_WRITE,
                               MAP_SHARED, rfds[ i ], (off_t)tbl->regions[ i ].mmap_offset );
        FD_TEST( mapped!=MAP_FAILED );
        close( rfds[ i ] );
        s->regions[ i ] = (struct mock_mapped_region) {
          .base = mapped,
          .sz   = tbl->regions[ i ].memory_size,
          .gpa  = tbl->regions[ i ].guest_phys_addr,
        };
      }
      s->shm_sz          = s->regions[ 0 ].sz;
      s->client_shm_base = tbl->regions[ 0 ].userspace_addr;
      s->shm             = s->regions[ 0 ].base;
      break;
    }
    case FD_VHOST_USER_SET_VRING_NUM: {
      struct mock_vring_state const * st = (struct mock_vring_state const *)payload;
      if( st->index==0U ) s->rx_depth = st->num;
      else                s->tx_depth = st->num;
      break;
    }
    case FD_VHOST_USER_SET_VRING_ADDR: {
      struct mock_vring_addr const * a = (struct mock_vring_addr const *)payload;
      ulong d_off = a->desc_user_addr  - s->client_shm_base;
      ulong u_off = a->used_user_addr  - s->client_shm_base;
      ulong a_off = a->avail_user_addr - s->client_shm_base;
      if( a->index==0U ) {
        s->rx_desc  = (fd_vring_desc_t  *)(s->shm + d_off);
        s->rx_used  = (fd_vring_used_t  *)(s->shm + u_off);
        s->rx_avail = (fd_vring_avail_t *)(s->shm + a_off);
        s->rx_used->flags = FD_VHOST_VRING_USED_F_NO_NOTIF;
      } else {
        s->tx_desc  = (fd_vring_desc_t  *)(s->shm + d_off);
        s->tx_used  = (fd_vring_used_t  *)(s->shm + u_off);
        s->tx_avail = (fd_vring_avail_t *)(s->shm + a_off);
        s->tx_used->flags = FD_VHOST_VRING_USED_F_NO_NOTIF;
      }
      break;
    }
    case FD_VHOST_USER_SET_VRING_KICK:
    case FD_VHOST_USER_SET_VRING_CALL:
      for( ulong i=0UL; i<rfd_cnt; i++ ) if( rfds[ i ]>=0 ) close( rfds[ i ] );
      break;
    case FD_VHOST_USER_SET_VRING_ENABLE:
      vring_enabled++;
      if( vring_enabled==2 ) {
        __atomic_store_n( &s->ready, 1, __ATOMIC_RELEASE );
        goto done_handshake;
      }
      break;
    default:
      FD_LOG_ERR(( "unexpected vhost-user req %u", hdr.request ));
    }
  }

done_handshake:
  /* Echo loop: gather chained TX descriptors across all mapped regions
     and forward the reassembled frame back to RX */
  {
    ushort tx_last = 0U;
    ushort rx_last = 0U;
    while( !__atomic_load_n( &s->stop, __ATOMIC_ACQUIRE ) ) {
      ushort tx_avail = __atomic_load_n( &s->tx_avail->idx, __ATOMIC_ACQUIRE );
      if( tx_last==tx_avail ) {
        usleep( 1000 );
        continue;
      }
      ushort const head_id = s->tx_avail->ring[ tx_last & (s->tx_depth - 1U) ];

      ushort rx_avail = __atomic_load_n( &s->rx_avail->idx, __ATOMIC_ACQUIRE );
      FD_TEST( rx_last!=rx_avail );
      ushort const rx_id  = s->rx_avail->ring[ rx_last & (s->rx_depth - 1U) ];
      uchar *      rx_dst = mock_gpa_to_va( s, s->rx_desc[ rx_id ].addr, s->rx_desc[ rx_id ].len );
      FD_TEST( NULL!=rx_dst );

      uint            total_len = 0U;
      fd_vring_desc_t root_d    = s->tx_desc[ head_id & (s->tx_depth - 1U) ];
      if( root_d.flags & FD_VHOST_VRING_DESC_F_INDIRECT ) {
        FD_TEST( s->enable_indirect );
        FD_TEST( root_d.flags==FD_VHOST_VRING_DESC_F_INDIRECT );
        FD_TEST( root_d.len>=sizeof(fd_vring_desc_t) && 0U==(root_d.len % sizeof(fd_vring_desc_t)) );
        uint const ind_cnt = root_d.len / (uint)sizeof(fd_vring_desc_t);
        fd_vring_desc_t const * ind_tbl = (fd_vring_desc_t const *)mock_gpa_to_va( s, root_d.addr, root_d.len );
        FD_TEST( NULL!=ind_tbl );
        ushort cur_id    = 0U;
        uint   chain_cnt = 0U;
        for(;;) {
          FD_TEST( chain_cnt++ < ind_cnt && cur_id < ind_cnt );
          fd_vring_desc_t const d = ind_tbl[ cur_id ];
          FD_TEST( !(d.flags & (FD_VHOST_VRING_DESC_F_WRITE | FD_VHOST_VRING_DESC_F_INDIRECT)) );
          uchar const * seg_va = mock_gpa_to_va( s, d.addr, d.len );
          FD_TEST( NULL!=seg_va );
          FD_TEST( total_len + d.len <= s->rx_desc[ rx_id ].len );
          memcpy( rx_dst + total_len, seg_va, d.len );
          total_len += d.len;
          if( !(d.flags & FD_VHOST_VRING_DESC_F_NEXT) ) break;
          cur_id = d.next;
        }
      } else {
        ushort cur_id    = head_id;
        uint   chain_cnt = 0U;
        for(;;) {
          FD_TEST( chain_cnt++ < 8U );
          fd_vring_desc_t const d = s->tx_desc[ cur_id & (s->tx_depth - 1U) ];
          FD_TEST( !(d.flags & FD_VHOST_VRING_DESC_F_WRITE) );
          uchar const * seg_va = mock_gpa_to_va( s, d.addr, d.len );
          FD_TEST( NULL!=seg_va );
          FD_TEST( total_len + d.len <= s->rx_desc[ rx_id ].len );
          memcpy( rx_dst + total_len, seg_va, d.len );
          total_len += d.len;
          if( !(d.flags & FD_VHOST_VRING_DESC_F_NEXT) ) break;
          cur_id = d.next;
        }
      }

      s->rx_used->ring[ rx_last & (s->rx_depth - 1U) ].id  = rx_id;
      s->rx_used->ring[ rx_last & (s->rx_depth - 1U) ].len = total_len;
      rx_last++;
      __atomic_store_n( &s->rx_used->idx, rx_last, __ATOMIC_RELEASE );

      s->tx_used->ring[ tx_last & (s->tx_depth - 1U) ].id  = head_id;
      s->tx_used->ring[ tx_last & (s->tx_depth - 1U) ].len = 0U;
      tx_last++;
      __atomic_store_n( &s->tx_used->idx, tx_last, __ATOMIC_RELEASE );
    }
  }

  close( s->conn_fd );
  s->conn_fd = -1;
  for( uint i=0U; i<s->nregions; i++ ) {
    if( s->regions[ i ].base ) munmap( s->regions[ i ].base, s->regions[ i ].sz );
  }
  return NULL;
}

static void
test_vhost_split_tx( int enable_indirect ) {
  char sock_path[ 128 ];
  snprintf( sock_path, sizeof(sock_path), "/tmp/test_fd_vhost_split_%d_%d.sock", (int)getpid(), enable_indirect );
  unlink( sock_path );

  int lfd = socket( AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  FD_TEST( lfd>=0 );
  struct sockaddr_un sun;
  memset( &sun, 0, sizeof(sun) );
  sun.sun_family = AF_UNIX;
  strncpy( sun.sun_path, sock_path, sizeof(sun.sun_path)-1UL );
  FD_TEST( 0==bind( lfd, (struct sockaddr *)&sun, sizeof(sun) ) );
  FD_TEST( 0==listen( lfd, 1 ) );

  struct mock_server_ctx srv;
  memset( &srv, 0, sizeof(srv) );
  srv.listen_fd       = lfd;
  srv.conn_fd         = -1;
  srv.enable_indirect = enable_indirect;

  pthread_t thr;
  FD_TEST( 0==pthread_create( &thr, NULL, mock_server_thread, &srv ) );

  /* Create shared payload region simulating shred_pay workspace */
  ulong const pay_sz = 65536UL;
  int pay_fd = memfd_create( "test_shred_pay", MFD_CLOEXEC );
  FD_TEST( pay_fd>=0 );
  FD_TEST( 0==ftruncate( pay_fd, (off_t)pay_sz ) );
  uchar * pay_base = mmap( NULL, pay_sz, PROT_READ|PROT_WRITE, MAP_SHARED, pay_fd, 0 );
  FD_TEST( pay_base!=MAP_FAILED );

  static fd_vhost_tile_t ctx;
  memset( &ctx, 0, sizeof(ctx) );

  fd_vhost_ext_mem_t ext = {
    .guest_phys_addr = (ulong)pay_base,
    .memory_size     = pay_sz,
    .userspace_addr  = (ulong)pay_base,
    .mmap_offset     = 0UL,
    .fd              = pay_fd,
  };
  uint const depth = 128U;
  FD_TEST( 0==fd_vhost_connect_ext( &ctx.vhost, sock_path, depth, depth, &ext, 1UL ) );
  close( pay_fd );
  while( !__atomic_load_n( &srv.ready, __ATOMIC_ACQUIRE ) ) usleep( 1000 );
  FD_TEST( srv.nregions==2U );

  for( uint i=0U; i<depth; i++ ) ctx.tx_free_ring[ i ] = (ushort)i;
  ctx.tx_free_head = depth;
  ctx.tx_free_tail = 0U;

  /* Set up mock routing & neighbor tables (direct + GRE) */
  static uchar fib_local[ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static uchar fib_main [ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static fd_neigh4_entry_t neigh[ 256 ] __attribute__((aligned(128)));
  static fd_netdev_tbl_hdr_t netdev_hdr = { .dev_cnt = 4U };
  static fd_netdev_t netdevs[ 4 ];
  memset( netdevs, 0, sizeof(netdevs) );
  netdevs[ 1 ] = (fd_netdev_t) {
    .if_idx=1U, .dev_type=ARPHRD_ETHER, .oper_status=FD_OPER_STATUS_UP, .mtu=1500U,
    .mac_addr={ 0x02,0x11,0x22,0x33,0x44,0x55 }
  };
  netdevs[ 2 ] = (fd_netdev_t) {
    .if_idx=2U, .dev_type=ARPHRD_IPGRE, .oper_status=FD_OPER_STATUS_UP, .mtu=1476U,
    .gre_src_ip=FD_IP4_ADDR( 10,0,0,1 ), .gre_dst_ip=FD_IP4_ADDR( 10,0,0,2 )
  };

  ctx.net.tile_cnt          = 1UL;
  ctx.net.router.if_virt    = 1U;
  ctx.net.router.netdev_tbl = (fd_netdev_tbl_join_t) { .hdr=&netdev_hdr, .dev_tbl=netdevs };
  FD_TEST( fd_fib4_join( ctx.net.router.fib_local, fd_fib4_new( fib_local, 16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_fib4_join( ctx.net.router.fib_main,  fd_fib4_new( fib_main,  16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_neigh4_hmap_new( neigh, 16UL, 1 ) );
  FD_TEST( fd_neigh4_hmap_join( ctx.net.router.neigh4, neigh, 16UL, 8UL, 1UL ) );

  uint const direct_dst = FD_IP4_ADDR( 10,0,0,9 );
  uint const gre_outer  = FD_IP4_ADDR( 10,0,0,2 );
  uint const gre_inner  = FD_IP4_ADDR( 172,16,0,9 );

  fd_neigh4_entry_t * e1 = fd_neigh4_hmap_upsert( ctx.net.router.neigh4, &direct_dst );
  fd_neigh4_entry_t n1 = { .ip4_addr=direct_dst, .state=FD_NEIGH4_STATE_ACTIVE, .mac_addr={ 0xaa,0xbb,0xcc,0xdd,0xee,0x01 } };
  fd_neigh4_entry_atomic_st( e1, &n1 );
  fd_neigh4_entry_t * e2 = fd_neigh4_hmap_upsert( ctx.net.router.neigh4, &gre_outer );
  fd_neigh4_entry_t n2 = { .ip4_addr=gre_outer, .state=FD_NEIGH4_STATE_ACTIVE, .mac_addr={ 0xaa,0xbb,0xcc,0xdd,0xee,0x02 } };
  fd_neigh4_entry_atomic_st( e2, &n2 );

  fd_fib4_hop_t hop_direct = { .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=1U, .ip4_src=FD_IP4_ADDR( 10,0,0,1 ) };
  FD_TEST( fd_fib4_insert( ctx.net.router.fib_main, FD_IP4_ADDR( 10,0,0,0 ), 24, 0U, &hop_direct ) );
  fd_fib4_hop_t hop_gre = { .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=2U, .ip4_src=FD_IP4_ADDR( 172,16,0,1 ) };
  FD_TEST( fd_fib4_insert( ctx.net.router.fib_main, gre_inner, 32, 0U, &hop_gre ) );

  /* Input descriptor ring buffer */
  static uchar in_buf[ 4096 ] __attribute__((aligned(64UL)));
  ctx.net.in_kind[ 0 ] = FD_NET_IN_KIND_TX;
  ctx.net.in_dcache_ctx[ 0 ] = (fd_net_in_dcache_ctx_t) {
    .wksp_base    = in_buf,
    .chunk0       = 1UL,
    .wmark        = 32UL,
    .pay_base     = pay_base,
    .pay_sz       = pay_sz,
    .pay_base_off = 0UL,
  };

  /* Populate shared shred payload once at offset 1280 */
  ulong const pay_off = 1280UL;
  ulong const pay_len = 1203UL;
  for( ulong i=0UL; i<pay_len; i++ ) pay_base[ pay_off + i ] = (uchar)(0x5aU ^ (i * 7UL));

  /* 1. Direct split TX (42B header + 1203B shared payload) */
  fd_net_tx_split_desc_t * desc = (fd_net_tx_split_desc_t *)fd_chunk_to_laddr( in_buf, 1UL );
  memset( desc, 0, sizeof(*desc) );
  fd_ip4_udp_hdrs_t * hdr = (fd_ip4_udp_hdrs_t *)desc->hdr;
  fd_ip4_udp_hdr_init( hdr, pay_len, 0U, 8001U );
  hdr->ip4->daddr = direct_dst;
  hdr->ip4->check = fd_ip4_hdr_check_fast( hdr->ip4 );
  desc->payload_off = pay_off;
  desc->payload_sz  = (ushort)pay_len;
  desc->hdr_sz      = (ushort)sizeof(fd_ip4_udp_hdrs_t);

  ulong const frame_sz = sizeof(fd_ip4_udp_hdrs_t) + pay_len;
  ulong const sig1     = fd_disco_netmux_sig( direct_dst, 8001U, direct_dst, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) );
  FD_TEST( 0==before_frag( &ctx, 0UL, 0UL, sig1 ) );
  during_frag( &ctx, 0UL, 0UL, sig1, 1UL, frame_sz, FD_NET_TX_CTL_SPLIT );
  after_frag ( &ctx, 0UL, 0UL, sig1, frame_sz, 0UL, 0UL, NULL );
  if( enable_indirect ) {
    FD_TEST( !!(ctx.vhost.features & FD_VIRTIO_RING_F_INDIRECT_DESC) );
    FD_TEST( tx_free_cnt( &ctx )==depth-1U );
    FD_TEST( ctx.vhost.tx.desc[ 0 ].flags==FD_VHOST_VRING_DESC_F_INDIRECT );
    FD_TEST( ctx.vhost.tx.desc[ 0 ].len==2U*sizeof(fd_vring_desc_t) );
  } else {
    FD_TEST( !(ctx.vhost.features & FD_VIRTIO_RING_F_INDIRECT_DESC) );
    FD_TEST( tx_free_cnt( &ctx )==depth-2U );
    FD_TEST( ctx.vhost.tx.desc[ 0 ].flags==FD_VHOST_VRING_DESC_F_NEXT );
    FD_TEST( ctx.vhost.tx.desc[ 0 ].next==1U );
    FD_TEST( ctx.vhost.tx.desc[ 0 ].len==ctx.vhost.virtio_hdr_sz + 42UL );
    FD_TEST( ctx.vhost.tx.desc[ 1 ].addr==(ulong)(pay_base + pay_off) );
    FD_TEST( ctx.vhost.tx.desc[ 1 ].len==pay_len );
  }
  fd_vhost_tile_tx_flush( &ctx );

  while( __atomic_load_n( &ctx.vhost.rx.used->idx, __ATOMIC_ACQUIRE )<1U ) usleep( 1000 );
  while( !fd_vhost_tile_poll_tx( &ctx ) ) usleep( 1000 );
  FD_TEST( tx_free_cnt( &ctx )==depth );
  FD_TEST( ctx.net.metrics.tx_pkt_cnt==1UL );
  FD_TEST( ctx.net.metrics.tx_bytes_total==frame_sz );

  uint const rx0_id  = ctx.vhost.rx.used->ring[ 0 ].id;
  uint const rx0_len = ctx.vhost.rx.used->ring[ 0 ].len;
  FD_TEST( rx0_len==ctx.vhost.virtio_hdr_sz + frame_sz );
  uchar const * rx0 = fd_vhost_buf_ptr( &ctx.vhost.rx, rx0_id ) + ctx.vhost.virtio_hdr_sz;
  FD_TEST( 0==memcmp( rx0, n1.mac_addr, 6UL ) );
  FD_TEST( 0==memcmp( rx0 + 42UL, pay_base + pay_off, pay_len ) );

  /* 2. GRE split TX (66B outer+GRE+inner header + 1203B shared payload) */
  hdr->ip4->saddr = 0U;
  hdr->ip4->daddr = gre_inner;
  hdr->ip4->check = 0U;
  hdr->ip4->check = fd_ip4_hdr_check_fast( hdr->ip4 );
  ulong const sig2 = fd_disco_netmux_sig( gre_inner, 8001U, gre_inner, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) );
  FD_TEST( 0==before_frag( &ctx, 0UL, 1UL, sig2 ) );
  FD_TEST( ctx.net.tx_route.use_gre );
  during_frag( &ctx, 0UL, 1UL, sig2, 1UL, frame_sz, FD_NET_TX_CTL_SPLIT );
  after_frag ( &ctx, 0UL, 1UL, sig2, frame_sz, 0UL, 0UL, NULL );
  fd_vhost_tile_tx_flush( &ctx );

  while( __atomic_load_n( &ctx.vhost.rx.used->idx, __ATOMIC_ACQUIRE )<2U ) usleep( 1000 );
  while( !fd_vhost_tile_poll_tx( &ctx ) ) usleep( 1000 );
  FD_TEST( tx_free_cnt( &ctx )==depth );
  FD_TEST( ctx.net.metrics.tx_pkt_cnt==2UL );
  FD_TEST( ctx.net.metrics.tx_gre_cnt==1UL );

  uint const rx1_id  = ctx.vhost.rx.used->ring[ 1 ].id;
  uint const rx1_len = ctx.vhost.rx.used->ring[ 1 ].len;
  FD_TEST( rx1_len==ctx.vhost.virtio_hdr_sz + frame_sz + 24UL );
  uchar const * rx1 = fd_vhost_buf_ptr( &ctx.vhost.rx, rx1_id ) + ctx.vhost.virtio_hdr_sz;
  fd_ip4_hdr_t const * outer_ip = (fd_ip4_hdr_t const *)(rx1 + 14UL);
  fd_ip4_hdr_t const * inner_ip = (fd_ip4_hdr_t const *)(rx1 + 38UL);
  FD_TEST( outer_ip->protocol==FD_IP4_HDR_PROTOCOL_GRE && 0==fd_ip4_hdr_check( outer_ip ) );
  FD_TEST( inner_ip->daddr==gre_inner && 0==fd_ip4_hdr_check( inner_ip ) );
  FD_TEST( 0==memcmp( rx1 + 66UL, pay_base + pay_off, pay_len ) );

  /* 3. Drain remaining free descriptors so a previously chained or
     indirect descriptor (whose desc.addr pointed at pay_base or ind[])
     is reused as a single-segment head descriptor, verifying desc.addr
     restoration and non-destructive ring-full backpressure (-1). */
  ctx.tx_free_tail = ctx.tx_free_head - (enable_indirect ? 1U : 2U);
  uchar * contig = fd_chunk_to_laddr( in_buf, 4UL );
  memcpy( contig, desc->hdr, 42UL );
  memcpy( contig + 42UL, "ok!", 4UL );
  ((fd_ip4_hdr_t *)(contig + 14UL))->daddr = direct_dst;
  ((fd_ip4_hdr_t *)(contig + 14UL))->net_tot_len = fd_ushort_bswap( 32U );
  ((fd_ip4_hdr_t *)(contig + 14UL))->check = 0U;
  ((fd_ip4_hdr_t *)(contig + 14UL))->check = fd_ip4_hdr_check_fast( (fd_ip4_hdr_t *)(contig + 14UL) );
  FD_TEST( 0==before_frag( &ctx, 0UL, 2UL, sig1 ) );
  during_frag( &ctx, 0UL, 2UL, sig1, 4UL, 46UL, 0UL );
  after_frag ( &ctx, 0UL, 2UL, sig1, 46UL, 0UL, 0UL, NULL );
  /* Note: after_frag auto-flushed because tx_free_cnt<=2U; simulate an
     in-flight ring where backend hasn't completed yet to test -1 defer. */
  uint const saved_head = ctx.tx_free_head;
  uint const saved_tail = ctx.tx_free_tail;
  ushort const saved_used = ctx.vhost.tx.last_used_idx;
  ctx.vhost.tx.last_used_idx = __atomic_load_n( &ctx.vhost.tx.used->idx, __ATOMIC_ACQUIRE );
  ctx.tx_free_tail = ctx.tx_free_head - (enable_indirect ? 0U : 1U);
  FD_TEST( -1==before_frag( &ctx, 0UL, 3UL, sig1 ) );
  ctx.tx_free_head = saved_head;
  ctx.tx_free_tail = saved_tail;
  ctx.vhost.tx.last_used_idx = saved_used;
  fd_vhost_tile_tx_flush( &ctx );
  while( __atomic_load_n( &ctx.vhost.rx.used->idx, __ATOMIC_ACQUIRE )<3U ) usleep( 1000 );
  uint const rx2_id = ctx.vhost.rx.used->ring[ 2 ].id;
  uchar const * rx2 = fd_vhost_buf_ptr( &ctx.vhost.rx, rx2_id ) + ctx.vhost.virtio_hdr_sz;
  FD_TEST( 0==memcmp( rx2 + 42UL, "ok!", 4UL ) );

  __atomic_store_n( &srv.stop, 1, __ATOMIC_RELEASE );
  pthread_join( thr, NULL );
  fd_vhost_close( &ctx.vhost );
  munmap( pay_base, pay_sz );
  close( lfd );
  unlink( sock_path );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  char sock_path[ 128 ];
  snprintf( sock_path, sizeof(sock_path), "/tmp/test_fd_vhost_%d.sock", (int)getpid() );
  unlink( sock_path );

  int lfd = socket( AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  FD_TEST( lfd>=0 );
  struct sockaddr_un sun;
  memset( &sun, 0, sizeof(sun) );
  sun.sun_family = AF_UNIX;
  strncpy( sun.sun_path, sock_path, sizeof(sun.sun_path)-1UL );
  FD_TEST( 0==bind( lfd, (struct sockaddr *)&sun, sizeof(sun) ) );
  FD_TEST( 0==listen( lfd, 1 ) );

  struct mock_server_ctx srv;
  memset( &srv, 0, sizeof(srv) );
  srv.listen_fd = lfd;
  srv.conn_fd   = -1;

  pthread_t thr;
  FD_TEST( 0==pthread_create( &thr, NULL, mock_server_thread, &srv ) );

  fd_vhost_t vhost;
  FD_TEST( 0==fd_vhost_connect( &vhost, sock_path, 256U, 256U ) );
  FD_TEST( vhost.virtio_hdr_sz==12UL );
  FD_TEST( 1==fd_vhost_is_connected( &vhost ) );

  while( !__atomic_load_n( &srv.ready, __ATOMIC_ACQUIRE ) ) usleep( 1000 );

  /* Transmit a test packet over TX virtqueue and receive echoed packet on RX */
  char const msg[] = "hello vhost-user!";
  uchar * tx_buf = fd_vhost_buf_ptr( &vhost.tx, 0U );
  memset( tx_buf, 0, vhost.virtio_hdr_sz );
  memcpy( tx_buf + vhost.virtio_hdr_sz, msg, sizeof(msg) );
  vhost.tx.desc[ 0 ].len = (uint)(vhost.virtio_hdr_sz + sizeof(msg));
  vhost.tx.avail->ring[ 0 ] = 0U;
  vhost.tx.avail_idx = 1U;
  __atomic_store_n( &vhost.tx.avail->idx, 1U, __ATOMIC_RELEASE );

  /* Wait for RX echo */
  while( __atomic_load_n( &vhost.rx.used->idx, __ATOMIC_ACQUIRE )==0U ) usleep( 1000 );
  FD_TEST( __atomic_load_n( &vhost.tx.used->idx, __ATOMIC_ACQUIRE )==1U );
  uint rx_id  = vhost.rx.used->ring[ 0 ].id;
  uint rx_len = vhost.rx.used->ring[ 0 ].len;
  FD_TEST( rx_len==vhost.virtio_hdr_sz + sizeof(msg) );
  uchar const * rx_buf = fd_vhost_buf_ptr( &vhost.rx, rx_id ) + vhost.virtio_hdr_sz;
  FD_TEST( 0==memcmp( rx_buf, msg, sizeof(msg) ) );

  /* Test disconnect detection (simulating VPP restart) */
  __atomic_store_n( &srv.stop, 1, __ATOMIC_RELEASE );
  pthread_join( thr, NULL );
  FD_TEST( 0==fd_vhost_is_connected( &vhost ) );

  fd_vhost_close( &vhost );
  close( lfd );
  unlink( sock_path );

  test_vhost_split_tx( 0 );
  test_vhost_split_tx( 1 );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
