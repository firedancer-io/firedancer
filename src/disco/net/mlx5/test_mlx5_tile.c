#define _DEFAULT_SOURCE

/* test_mlx5_tile.c runs parts of the mlx5 tile against mock direct
   mlx5 queues. */

#define FD_TILE_TEST 1
#include "fd_mlx5_tile.c"
#include "../fd_net_tile.h"
#include "../../../disco/topo/fd_topob.h"
#include "../../../util/net/fd_net_headers.h"

#include <errno.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define WKSP_TAG  1UL
#define WKSP_SZ   (16UL<<20)
#define MR_LKEY   42UL

#define FD_EXPECT_LOG_ERR( call ) do {                  \
    pid_t pid = fork();                                 \
    FD_TEST( pid>=0 );                                  \
    if( !pid ) {                                        \
      fd_log_level_logfile_set( 6 );                    \
      fd_log_level_stderr_set( 6 );                     \
      (call);                                           \
      _exit( 0 );                                       \
    }                                                   \
    int status = 0;                                     \
    FD_TEST( waitpid( pid, &status, 0 )==pid );          \
    FD_TEST( WIFEXITED( status ) );                      \
    FD_TEST( WEXITSTATUS( status )==1 );                 \
  } while(0)

#define FD_EXPECT_LOG_CRIT( call ) do {                 \
    pid_t pid = fork();                                 \
    FD_TEST( pid>=0 );                                  \
    if( !pid ) {                                        \
      fd_log_level_logfile_set( 6 );                    \
      fd_log_level_stderr_set( 6 );                     \
      (call);                                           \
      _exit( 0 );                                       \
    }                                                   \
    int status = 0;                                     \
    FD_TEST( waitpid( pid, &status, 0 )==pid );          \
    FD_TEST( WIFSIGNALED( status ) );                    \
    FD_TEST( WTERMSIG( status )==SIGABRT );              \
  } while(0)

static void
test_queue_footprint( void ) {
  ulong footprint_1 = fd_mlx5_queue_footprint( 1U, 1U );
  ulong footprint_4 = fd_mlx5_queue_footprint( 4U, 4U );
  FD_TEST( footprint_1 && !(footprint_1 & (FD_MLX5_PAGE_SZ-1UL)) );
  FD_TEST( footprint_4>=footprint_1 && !(footprint_4 & (FD_MLX5_PAGE_SZ-1UL)) );

  void * queue_memory = mmap( NULL, footprint_4, PROT_READ|PROT_WRITE,
                              MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( queue_memory!=MAP_FAILED );
  fd_mlx5_tile_if_t tile[1];
  fd_memset( tile, 0, sizeof(tile) );
  FD_TEST( fd_mlx5_hw_init_queues( tile, queue_memory, 4U, 4U ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)tile->rwq.rx_cq.entries, FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)tile->tx_qp.tx_cq.entries, FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)tile->rwq.rq,        FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)tile->tx_qp.sq,      FD_MLX5_PAGE_SZ ) );
  FD_TEST( tile->rwq.depth==4U && tile->tx_qp.depth==4U );
  fd_mlx5_hw_cqe64_t const * rx_cq_entries = (fd_mlx5_hw_cqe64_t const *)tile->rwq.rx_cq.entries;
  fd_mlx5_hw_cqe64_t const * tx_cq_entries = (fd_mlx5_hw_cqe64_t const *)tile->tx_qp.tx_cq.entries;
  FD_TEST( rx_cq_entries[0].op_own==(uchar)(FD_MLX5_CQE_OP_INVALID<<4) );
  FD_TEST( rx_cq_entries[3].op_own==(uchar)(FD_MLX5_CQE_OP_INVALID<<4) );
  FD_TEST( tx_cq_entries[0].op_own==(uchar)(FD_MLX5_CQE_OP_INVALID<<4) );
  FD_TEST( tx_cq_entries[3].op_own==(uchar)(FD_MLX5_CQE_OP_INVALID<<4) );
  FD_TEST( !munmap( queue_memory, footprint_4 ) );
}

static void
test_hardware( char const * rdma_name,
               uint         port_num,
               uint         rx_depth,
               uint         tx_depth,
               ulong        tile_cnt ) {
  FD_TEST( tile_cnt && tile_cnt<=FD_MLX5_TILE_MAX );
  ulong queue_footprint = fd_mlx5_queue_footprint( rx_depth, tx_depth );
  FD_TEST( queue_footprint );
  fd_mlx5_tile_if_t     tile  [ FD_MLX5_TILE_MAX ];
  fd_mlx5_uverbs_tile_t queues[ FD_MLX5_TILE_MAX ];
  fd_memset( tile, 0, sizeof(tile) );
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    void * queue_memory = mmap( NULL, queue_footprint, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    void * packet_memory = mmap( NULL, 4096UL, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    if( FD_UNLIKELY( queue_memory==MAP_FAILED || packet_memory==MAP_FAILED ) ) {
      FD_LOG_ERR(( "mmap failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    FD_TEST( fd_mlx5_hw_init_queues( tile+i, queue_memory, rx_depth, tx_depth ) );
    tile[ i ].rx_comp_channel_fd = -1;
    queues[ i ] = (fd_mlx5_uverbs_tile_t) {
      .rwq                = &tile[ i ].rwq,
      .tx_qp              = &tile[ i ].tx_qp,
      .lkey               = &tile[ i ].lkey,
      /* Only tile 0 takes the efficient mode path. */
      .rx_comp_channel_fd = i ? NULL : &tile[ i ].rx_comp_channel_fd,
      .packet_memory      = packet_memory,
      .packet_memory_sz   = 4096UL,
      .packet_iova        = 0x100000000UL+i*4096UL,
    };
  }

  fd_mlx5_rss_qp_t outer_rss_qp;
  fd_mlx5_rss_qp_t gre_rss_qp;
  if( FD_UNLIKELY( !fd_uverbs_init( &tile[ 0 ].uverbs, queues, tile_cnt,
                                    &outer_rss_qp, &gre_rss_qp,
                                    rdma_name, port_num ) ) ) {
    FD_LOG_ERR(( "fd_uverbs_init failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  FD_TEST( tile[ 0 ].uverbs.cmd_fd>=0 && tile[ 0 ].uverbs.async_fd>=0 );
  FD_TEST( outer_rss_qp.handle!=gre_rss_qp.handle );
  FD_TEST( tile[ 0 ].rx_comp_channel_fd>=0 );
  if( tile_cnt>1UL ) FD_TEST( tile[ 1 ].rx_comp_channel_fd==-1 );
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    fd_mlx5_rwq_t *   rwq   = &tile[ i ].rwq;
    fd_mlx5_tx_qp_t * tx_qp = &tile[ i ].tx_qp;
    volatile uchar *  uar   = fd_uverbs_map_uar( &tile[ 0 ].uverbs, tx_qp->uar_mmap_offset );
    FD_TEST( uar );
    tx_qp->sq_doorbell                       = uar+FD_MLX5_UAR_SQ_DB_OFFSET;
    rwq->rx_cq.request_notification_doorbell = uar+FD_MLX5_UAR_CQ_DB_OFFSET;
    FD_TEST( rwq->rx_cq.entries && rwq->rx_cq.control && rwq->rx_cq.depth==rx_depth );
    FD_TEST( tx_qp->tx_cq.entries && tx_qp->tx_cq.control && tx_qp->tx_cq.depth==tx_depth );
    FD_TEST( rwq->rq && rwq->control );
    FD_TEST( tx_qp->sq && tx_qp->control );
    FD_TEST( rwq->wqn<=0xffffffU && tx_qp->qpn<=0xffffffU );
    FD_TEST( rwq->depth==rx_depth && tx_qp->depth==tx_depth );
    fd_mlx5_hw_cqe64_t const * rx_cq_entries = (fd_mlx5_hw_cqe64_t const *)rwq->rx_cq.entries;
    fd_mlx5_hw_cqe64_t const * tx_cq_entries = (fd_mlx5_hw_cqe64_t const *)tx_qp->tx_cq.entries;
    FD_TEST( rx_cq_entries[ 0U ].op_own==(uchar)(FD_MLX5_CQE_OP_INVALID<<4) );
    FD_TEST( tx_cq_entries[ 0U ].op_own==(uchar)(FD_MLX5_CQE_OP_INVALID<<4) );
  }
  if( tile_cnt>1UL ) FD_TEST( tile[ 0 ].tx_qp.sq_doorbell!=tile[ 1 ].tx_qp.sq_doorbell );
  fd_mlx5_hw_request_rx_notification( &tile[ 0 ].rwq.rx_cq );
  FD_TEST( tile[ 0 ].rwq.rx_cq.comp_channel_armed );

  FD_TEST( !fd_uverbs_create_udp_flow( &tile[ 0 ].uverbs, &outer_rss_qp, 0U, 65535U ) );
  FD_TEST( !fd_uverbs_create_gre_udp_flow( &tile[ 0 ].uverbs, &gre_rss_qp,
                                           FD_IP4_ADDR( 192,0,2,1 ), 65535U ) );

  FD_LOG_NOTICE(( "initialized `%s` port %u with tile count %lu, RX depth %u and TX depth %u",
                  rdma_name, port_num, tile_cnt, rx_depth, tx_depth ));
}

static void
test_rx_routes( void ) {
  static fd_topo_t topo[1];
  FD_TEST( fd_topob_new( topo, "test_mlx5_rx_routes" ) );
  fd_topob_wksp( topo, "net_umem" );

  fd_topo_tile_t * topo_tile = fd_topob_tile( topo, "mlx5", "net_umem", "net_umem", 0UL, 0, 0, 0 );
  fd_topo_obj_t * umem_obj = fd_topob_obj( topo, "dcache", "net_umem" );
  fd_pod_insert_cstr( topo->props, "net.provider", "mlx5" );
  fd_pod_insertf_ulong( topo->props, umem_obj->id, "net.%lu.umem", 0UL );
  topo_tile->mlx5.batch_size = 8U;
  topo_tile->mlx5.member_cnt = 1UL;
  topo_tile->mlx5.net.shred_listen_port         = 8000U;
  topo_tile->mlx5.net.gossip_listen_port        = 8001U;
  topo_tile->mlx5.net.repair_client_listen_port = 8002U;
  topo_tile->mlx5.net.repair_serve_listen_port  = 8003U;

  fd_topo_tile_t * topo_tile1 = fd_topob_tile( topo, "mlx5", "net_umem", "net_umem", 1UL, 0, 0, 0 );
  fd_topo_obj_t *  umem_obj1  = fd_topob_obj( topo, "dcache", "net_umem" );
  fd_pod_insertf_ulong( topo->props, umem_obj1->id, "net.%lu.umem", 1UL );
  topo_tile1->mlx5.batch_size = 8U;
  topo_tile1->mlx5.member_cnt = 2UL;
  topo_tile1->mlx5.net.legacy_transaction_listen_port = 9000U;
  topo_tile1->mlx5.net.repair_client_listen_port      = 9001U;

  fd_topob_tile( topo, "shred", "net_umem", "net_umem", 0UL, 0, 0, 0 );

  fd_topos_net_rx_link      ( topo, "net_quic",   0UL, 128UL );
  fd_topos_net_shred_rx_link( topo, 0UL, 0UL, "net_umem", 128UL );
  fd_topos_net_rx_link      ( topo, "net_gossvf", 0UL, 128UL );
  fd_topos_net_rx_link      ( topo, "net_rserve", 0UL, 128UL );
  fd_topos_net_rx_link      ( topo, "net_quic",   1UL, 128UL );
  fd_topos_net_shred_rx_link( topo, 1UL, 0UL, "net_umem", 128UL );
  for( ulong i=0UL; i<topo_tile->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ topo_tile->out_link_id[ i ] ];
    FD_TEST( link->dcache_obj_id==umem_obj->id );
    FD_TEST( link->burst==8UL );
  }
  for( ulong i=0UL; i<topo_tile1->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ topo_tile1->out_link_id[ i ] ];
    FD_TEST( link->dcache_obj_id==umem_obj1->id );
    FD_TEST( link->burst==16UL );
  }

  fd_mlx5_tile_t tile[1];
  fd_memset( tile, 0, sizeof(tile) );
  fd_net_rx_protos_init( &tile->net, topo, topo_tile );

  ulong out_idx;
  ulong proto_id;
  FD_TEST( fd_net_rx_proto_lookup( &tile->net, 8001U, &out_idx, &proto_id ) );
  FD_TEST( out_idx==fd_topo_find_tile_out_link( topo, topo_tile, "net_gossvf", 0UL ) );
  FD_TEST( proto_id==DST_PROTO_GOSSIP );

  FD_TEST( fd_net_rx_proto_lookup( &tile->net, 8002U, &out_idx, &proto_id ) );
  FD_TEST( out_idx==fd_topo_find_tile_out_link( topo, topo_tile, "net_shred", 0UL ) );
  FD_TEST( proto_id==DST_PROTO_REPAIR );

  FD_TEST( fd_net_rx_proto_lookup( &tile->net, 8003U, &out_idx, &proto_id ) );
  FD_TEST( out_idx==fd_topo_find_tile_out_link( topo, topo_tile, "net_rserve", 0UL ) );
  FD_TEST( proto_id==DST_PROTO_RSERVE );

  fd_mlx5_tile_t tile1[1];
  fd_memset( tile1, 0, sizeof(tile1) );
  fd_net_rx_protos_init( &tile1->net, topo, topo_tile1 );

  FD_TEST( fd_net_rx_proto_lookup( &tile1->net, 9000U, &out_idx, &proto_id ) );
  FD_TEST( out_idx==fd_topo_find_tile_out_link( topo, topo_tile1, "net_quic", 1UL ) );
  FD_TEST( proto_id==DST_PROTO_TPU_UDP );

  FD_TEST( fd_net_rx_proto_lookup( &tile1->net, 9001U, &out_idx, &proto_id ) );
  FD_TEST( out_idx==fd_topo_find_tile_out_link( topo, topo_tile1, "net_shred", 1UL ) );
  FD_TEST( proto_id==DST_PROTO_REPAIR );
}

#define SHRED_PORT ((ushort)4242)

#define IF_IDX_LO   1U
#define IF_IDX_ETH0 7U
#define IF_IDX_ETH1 8U

/* Mock net.sock ops.  mock_sock records the most recent sendto call.
   If short_write is set, sendto reports one byte fewer than requested
   to simulate a failed send. */

#define MOCK_SOCK_FD (3)

static struct {
  ulong              sendto_cnt;
  void const *       buf;
  ulong              len;
  int                flags;
  struct sockaddr_in addr;
  int                short_write;
} mock_sock;

static int
mock_socket( int domain,
             int type,
             int protocol ) {
  (void)domain; (void)type; (void)protocol;
  return MOCK_SOCK_FD;
}

static long
mock_sendto( int                     sock,
             void const *            buf,
             ulong                   len,
             int                     flags,
             struct sockaddr const * addr,
             socklen_t               addr_len ) {
  FD_TEST( sock==MOCK_SOCK_FD );
  FD_TEST( addr_len==sizeof(struct sockaddr_in) );
  mock_sock.sendto_cnt++;
  mock_sock.buf   = buf;
  mock_sock.len   = len;
  mock_sock.flags = flags;
  memcpy( &mock_sock.addr, addr, sizeof(struct sockaddr_in) );
  return mock_sock.short_write ? (long)len-1L : (long)len;
}

static fd_net_sock_ops_t const mock_sock_ops = {
  .socket = mock_socket,
  .sendto = mock_sendto
};

struct fd_mlx5_tile_mock {
  uint rq_nic_cons;
  uint sq_nic_cons;
  uint rx_cq_prod;
  uint tx_cq_prod;
  ulong sq_doorbell;
};
typedef struct fd_mlx5_tile_mock fd_mlx5_tile_mock_t;

static inline uint
test_rq_cnt( fd_mlx5_tile_mock_t const * mock,
             fd_mlx5_tile_t const * tile ) {
  return tile->mlx5_ifs[ 0 ].rwq.rq_prod-mock->rq_nic_cons;
}

static inline uint
test_sq_cnt( fd_mlx5_tile_mock_t const * mock,
             fd_mlx5_tile_t const * tile ) {
  return tile->mlx5_ifs[ 0 ].tx_qp.sq_posted-mock->sq_nic_cons;
}

static inline uint
test_rx_cq_cnt( fd_mlx5_tile_mock_t const * mock,
                fd_mlx5_tile_t const * tile ) {
  return mock->rx_cq_prod-tile->mlx5_ifs[ 0 ].rwq.rx_cq.cons_idx;
}

static inline uint
test_tx_cq_cnt( fd_mlx5_tile_mock_t const * mock,
                fd_mlx5_tile_t const * tile ) {
  return mock->tx_cq_prod-tile->mlx5_ifs[ 0 ].tx_qp.tx_cq.cons_idx;
}

static void
test_cqe_push( fd_mlx5_cq_t * cq,
               uint           prod,
               uint           opcode,
               uint           wqe_counter,
               uint           byte_cnt ) {
  FD_TEST( prod-cq->cons_idx<cq->depth );
  fd_mlx5_cqe_t * cqe = cq->entries+(prod & (cq->depth-1U));
  fd_memset( cqe, 0, sizeof(*cqe) );
  FD_STORE( uint,   cqe->bytes+44, fd_uint_bswap( byte_cnt ) );
  FD_STORE( ushort, cqe->bytes+60, fd_ushort_bswap( (ushort)wqe_counter ) );
  if( opcode==FD_MLX5_CQE_OP_RX_ERR ) {
    ((fd_mlx5_hw_cqe64_t *)cqe)->syndrome = FD_MLX5_CQE_SYNDROME_LOCAL_LENGTH_ERR;
  }
  ((fd_mlx5_hw_cqe64_t *)cqe)->op_own = (uchar)((opcode<<4) | !!(prod & cq->depth));
}

static void
test_if_polling( void ) {
  static fd_mlx5_tile_t tile[1];
  static uchar packet_memory[ 11UL*FD_NET_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_memset( tile, 0, sizeof(tile) );
  uint const frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  tile->if_cnt                 = 2UL;
  tile->batch_size             = 2U;
  tile->net.pkt_buf_wksp_base  = packet_memory;
  tile->net.pkt_buf_chunk0     = frame_chunks;
  tile->net.pkt_buf_wmark      = 10U*frame_chunks;
  tile->net.rx_proto_cnt       = 1UL;
  tile->net.rx_out_cnt         = 1UL;
  tile->net.shred_out_cnt      = 1UL; /* shred_out_idx[0]==0 */
  tile->net.rx_listen_ports[0] = SHRED_PORT;
  tile->net.rx_proto_ids[0]    = DST_PROTO_SHRED;

  fd_ip4_udp_hdrs_t packet = {0};
  fd_ip4_udp_hdr_init( &packet, 0UL, FD_IP4_ADDR( 198,51,100,1 ), 4321U );
  packet.udp->net_dport = fd_ushort_bswap( SHRED_PORT );

  ulong const queue_sz = fd_mlx5_queue_footprint( 8U, 8U );
  uchar * queue_memory = mmap( NULL, 2UL*queue_sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( queue_memory!=MAP_FAILED );
  ulong sq_doorbell[2] = {0};
  for( uint if_idx=0U; if_idx<2U; if_idx++ ) {
    fd_mlx5_tile_if_t * mlx5_if = &tile->mlx5_ifs[ if_idx ];
    FD_TEST( fd_mlx5_hw_init_queues( mlx5_if, queue_memory+if_idx*queue_sz, 8U, 8U ) );
    mlx5_if->lkey        = (uint)MR_LKEY+if_idx;
    mlx5_if->rwq.rq_prod = 3U;
    for( uint i=0U; i<3U; i++ ) {
      uint const chunk = (1U+3U*if_idx+i)*frame_chunks;
      mlx5_if->rwq.rq_wqe_buf_chunk[i] = chunk;
      fd_memcpy( fd_chunk_to_laddr( packet_memory, chunk ), &packet, sizeof(packet) );
      test_cqe_push( &mlx5_if->rwq.rx_cq, i, FD_MLX5_CQE_OP_RX_OK, i, sizeof(packet) );
    }
    fd_mlx5_tx_qp_t * tx_qp = &mlx5_if->tx_qp;
    tx_qp->sq_doorbell             = (volatile uchar *)&sq_doorbell[ if_idx ];
    tx_qp->sq_prod                 = 3U;
    tx_qp->sq_posted               = 2U;
    tx_qp->sq_flush_deadline_ticks = if_idx ? LONG_MAX : LONG_MIN;
    for( uint i=0U; i<2U; i++ ) {
      tx_qp->sq_wqe_frame_sz[i] = 64U+32U*if_idx;
      test_cqe_push( &tx_qp->tx_cq, i, FD_MLX5_CQE_OP_TX_OK, i, 0U );
    }
  }

  int busy = 0;
  before_credit( tile, NULL, &busy );
  FD_TEST( busy && tile->mlx5_ifs[0].tx_qp.sq_cons==2U && tile->mlx5_ifs[1].tx_qp.sq_cons==2U );
  FD_TEST( tile->net.metrics.tx_pkt_cnt==4UL && tile->net.metrics.tx_bytes_total==320UL );
  FD_TEST( tile->mlx5_ifs[0].tx_qp.sq_posted==3U && tile->mlx5_ifs[1].tx_qp.sq_posted==2U );

  busy = 0;
  before_credit( tile, NULL, &busy );
  FD_TEST( !busy );
  FD_TEST( !prevent_park( tile ) );
  FD_TEST( tile->mlx5_ifs[1].tx_qp.sq_posted==3U );

  fd_frag_meta_t mcache[4] __attribute__((aligned(FD_MCACHE_ALIGN))) = {0};
  fd_frag_meta_t * mcaches[] = { mcache };
  ulong seq = 0UL, depth = 4UL;
  int reliable = 0;
  fd_stem_context_t stem = { .mcaches=mcaches, .seqs=&seq, .depths=&depth, .out_reliable=&reliable };
  for( uint i=0U; i<4U; i++ ) mcache[i].chunk = (7U+i)*frame_chunks;
  int poll_in = 1;
  after_credit( tile, &stem, &poll_in, &busy );
  FD_TEST( busy && seq==4UL );
  uint const first_frames[] = { 1U, 2U, 4U, 5U };
  for( uint i=0U; i<4U; i++ ) FD_TEST( mcache[i].chunk==first_frames[i]*frame_chunks );

  busy = 0;
  after_credit( tile, &stem, &poll_in, &busy );
  FD_TEST( busy && seq==6UL );
  for( ulong i=0UL; i<tile->if_cnt; i++ ) {
    fd_mlx5_tile_if_t * mlx5_if = &tile->mlx5_ifs[i];
    uint const chunk = mlx5_if->rwq.rq_wqe_buf_chunk[3];
    FD_TEST( chunk==(7UL+2UL*i)*frame_chunks );
    fd_memcpy( fd_chunk_to_laddr( packet_memory, chunk ), &packet, sizeof(packet) );
    test_cqe_push( &mlx5_if->rwq.rx_cq, 3U, FD_MLX5_CQE_OP_RX_OK, 3U, sizeof(packet) );
  }
  busy = 0;
  after_credit( tile, &stem, &poll_in, &busy );
  FD_TEST( busy && seq==8UL && tile->net.metrics.rx_pkt_cnt==8UL );
  uint const next_frames[] = { 3U, 6U, 7U, 9U };
  for( uint i=0U; i<4U; i++ ) FD_TEST( mcache[i].chunk==next_frames[i]*frame_chunks );

  /* After the mcache wraps, each interface reposts the other's buffers with its own lkey. */
  for( ulong i=0UL; i<tile->if_cnt; i++ ) {
    fd_mlx5_tile_if_t * mlx5_if = &tile->mlx5_ifs[i];
    uint const rq_idx = i ? 5U : 6U;
    uint const chunk  = (i ? 2U : 4U)*frame_chunks;
    FD_TEST( mlx5_if->rwq.rq_wqe_buf_chunk[ rq_idx ]==chunk );
    FD_TEST( fd_ulong_bswap( FD_LOAD( ulong, mlx5_if->rwq.rq[ rq_idx ].bytes+8 ) )==((ulong)chunk<<FD_CHUNK_LG_SZ) );
    FD_TEST( fd_uint_bswap( FD_LOAD( uint, mlx5_if->rwq.rq[ rq_idx ].bytes+4 ) )==mlx5_if->lkey );
  }
  FD_TEST( !munmap( queue_memory, 2UL*queue_sz ) );
}

static void
test_rx_cqe_normal( void ) {
  uint const depth = 4U;
  fd_mlx5_cqe_t entries[ depth ];
  fd_memset( entries, 0, sizeof(entries) );
  fd_mlx5_hw_cqe64_t * hw_entries = (fd_mlx5_hw_cqe64_t *)entries;
  for( uint i=0U; i<depth; i++ ) hw_entries[ i ].op_own = (uchar)(FD_MLX5_CQE_OP_INVALID<<4);
  fd_mlx5_cq_control_t control[1] = {{0}};

  uint rq_wqe_buf_chunk[ depth ];
  for( uint i=0U; i<depth; i++ ) rq_wqe_buf_chunk[ i ] = 1000U+i;
  fd_mlx5_rwq_t rwq[1] = {{
    .rx_cq={ .entries=entries, .control=control, .depth=depth, .cons_idx=3U },
    .rq_wqe_buf_chunk=rq_wqe_buf_chunk, .depth=depth,
    .rq_prod=5U, .rq_cons=3U
  }};
  fd_mlx5_cq_t * cq = &rwq->rx_cq;

  test_cqe_push( cq, 3U, FD_MLX5_CQE_OP_RX_OK,  3U, 64U );
  test_cqe_push( cq, 4U, FD_MLX5_CQE_OP_RX_ERR, 4U,  0U );
  fd_mlx5_hw_cqe64_t const * ok_cqe  = (fd_mlx5_hw_cqe64_t const *)(entries+3U);
  fd_mlx5_hw_cqe64_t const * err_cqe = (fd_mlx5_hw_cqe64_t const *)(entries+0U);
  FD_TEST( fd_uint_bswap( ok_cqe->byte_cnt )==64U );
  FD_TEST( fd_ushort_bswap( ok_cqe->wqe_counter )==3U );
  FD_TEST( ok_cqe->op_own==(uchar)(FD_MLX5_CQE_OP_RX_OK<<4) );
  FD_TEST( fd_uint_bswap( err_cqe->byte_cnt )==0U );
  FD_TEST( fd_ushort_bswap( err_cqe->wqe_counter )==4U );
  FD_TEST( err_cqe->syndrome==FD_MLX5_CQE_SYNDROME_LOCAL_LENGTH_ERR );
  FD_TEST( err_cqe->op_own==(uchar)((FD_MLX5_CQE_OP_RX_ERR<<4) | 1U) );

  fd_mlx5_tile_rx_comp_t comp[2];
  FD_TEST( fd_mlx5_hw_poll_rx_cq( rwq, comp, 2U )==2 );
  FD_TEST( comp[0].chunk==rq_wqe_buf_chunk[3] && comp[0].byte_len==64U && comp[0].opcode==FD_MLX5_CQE_OP_RX_OK  );
  FD_TEST( comp[1].chunk==rq_wqe_buf_chunk[0] && comp[1].byte_len== 0U && comp[1].opcode==FD_MLX5_CQE_OP_RX_ERR );
  FD_TEST( cq->cons_idx==5U && rwq->rq_cons==5U );
  FD_TEST( fd_uint_bswap( control->consumer_idx )==5U );

  rwq->rq_prod += 2U;
  test_cqe_push( cq, 5U, FD_MLX5_CQE_OP_RX_ERR, rwq->rq_cons, 0U );
  ((fd_mlx5_hw_cqe64_t *)(entries+1U))->syndrome = 0U;
  FD_EXPECT_LOG_ERR( fd_mlx5_hw_poll_rx_cq( rwq, comp, 1U ) );

  test_cqe_push( cq, 5U, FD_MLX5_CQE_OP_RX_OK, rwq->rq_cons+1U, 64U );
  FD_TEST( fd_mlx5_hw_poll_rx_cq( rwq, comp, 1U )==-1 );
  FD_TEST( errno==EPROTO );
  FD_TEST( cq->cons_idx==5U && rwq->rq_cons==5U );
}

static void
test_rx_cq_arm( void ) {
  fd_mlx5_tile_t tile[1];
  fd_memset( tile, 0, sizeof(tile) );
  fd_mlx5_cq_t * rx_cq0 = &tile->mlx5_ifs[ 0 ].rwq.rx_cq;
  tile->if_cnt         = 1UL;
  tile->has_out_credit = 1U;
  fd_mlx5_cqe_t entries[2][4];
  fd_mlx5_cq_control_t control[2] = {0};
  uchar uar[2][64] __attribute__((aligned(8))) = {0};
  for( uint i=0U; i<2U; i++ ) {
    fd_mlx5_hw_invalidate_cqes( entries[i], 4U );
    tile->mlx5_ifs[i].rwq.rx_cq = (fd_mlx5_cq_t) {
      .entries                       = entries[i],
      .control                       = &control[i],
      .request_notification_doorbell = uar[i]+FD_MLX5_UAR_CQ_DB_OFFSET,
      .depth                         = 4U,
      .cons_idx                      = 0x1000002U,
      .cqn                           = 0x123456U+i,
      .comp_channel_event_seq        = 5U
    };
  }

  FD_TEST( FD_MLX5_UAR_CQ_DB_OFFSET==0x20UL );
  FD_TEST( !prevent_park( tile ) );
  FD_TEST( rx_cq0->comp_channel_armed );
  FD_TEST( fd_uint_bswap( control[0].request_notification )==0x10000002U );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, uar[0]+0x20UL ) )==0x10000002U );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, uar[0]+0x24UL ) )==0x123456U );

  FD_STORE( uint, uar[0]+FD_MLX5_UAR_CQ_DB_OFFSET, 0U );
  FD_TEST( !prevent_park( tile ) );
  FD_TEST( !FD_LOAD( uint, uar[0]+FD_MLX5_UAR_CQ_DB_OFFSET ) );

  /* Interface 1 still needs to arm when interface 0 already has work. */
  tile->if_cnt = 2UL;
  test_cqe_push( rx_cq0, rx_cq0->cons_idx, FD_MLX5_CQE_OP_RX_OK, 0U, 64U );
  FD_TEST( prevent_park( tile ) );
  FD_TEST( tile->mlx5_ifs[1].rwq.rx_cq.comp_channel_armed );

  fd_mlx5_hw_invalidate_cqes( entries[0], 4U );
  rx_cq0->comp_channel_event_seq++;
  rx_cq0->comp_channel_armed = 0U;
  FD_TEST( !prevent_park( tile ) );
  FD_TEST( rx_cq0->comp_channel_armed );
  FD_TEST( fd_uint_bswap( control[0].request_notification )==0x20000002U );

  rx_cq0->comp_channel_armed = 0U;
  tile->has_out_credit        = 0U;
  FD_TEST( !prevent_park( tile ) );
  FD_TEST( !rx_cq0->comp_channel_armed );
}

/* test_park_flushes_tx checks that a park attempt submits pending TX. */
static void
test_park_flushes_tx( void ) {
  static fd_mlx5_tile_t tile[1];
  fd_memset( tile, 0, sizeof(tile) );
  tile->if_cnt = 1UL;
  fd_mlx5_sq_wqe_t     sq[4];
  fd_mlx5_qp_control_t control = {0};
  ulong                sq_doorbell = 0UL;
  fd_memset( sq, 0, sizeof(sq) );
  tile->mlx5_ifs[ 0 ].tx_qp.sq          = sq;
  tile->mlx5_ifs[ 0 ].tx_qp.depth       = 4U;
  tile->mlx5_ifs[ 0 ].tx_qp.control     = &control;
  tile->mlx5_ifs[ 0 ].tx_qp.sq_doorbell = (volatile uchar *)&sq_doorbell;
  tile->mlx5_ifs[ 0 ].tx_qp.sq_prod     = 2U;
  tile->mlx5_ifs[ 0 ].tx_qp.sq_posted   = 1U;
  tile->lo_tx_sock                      = -1;

  fd_mlx5_cqe_t entries[4];
  fd_mlx5_hw_invalidate_cqes( entries, 4U );
  fd_mlx5_cq_control_t cq_control[1] = {{0}};
  ulong cq_doorbell = 0UL;
  tile->mlx5_ifs[ 0 ].rwq.rx_cq = (fd_mlx5_cq_t) {
    .entries                       = entries,
    .control                       = cq_control,
    .request_notification_doorbell = (volatile uchar *)&cq_doorbell,
    .depth                         = 4U
  };

  for( uint credit=0U; credit<2U; credit++ ) {
    tile->has_out_credit = credit;
    tile->mlx5_ifs[ 0 ].tx_qp.sq_prod++;
    FD_TEST( !prevent_park( tile ) );
    FD_TEST( tile->mlx5_ifs[ 0 ].tx_qp.sq_posted==tile->mlx5_ifs[ 0 ].tx_qp.sq_prod );
    FD_TEST( fd_uint_bswap( control.sq_prod )==tile->mlx5_ifs[ 0 ].tx_qp.sq_prod );
  }
}

static void
test_sq_wqe( void ) {
  uchar frame[ 64 ] __attribute__((aligned(8)));
  for( ulong i=0UL; i<sizeof(frame); i++ ) frame[ i ] = (uchar)i;

  uint const sq_idx = 0x12345U;
  uint const qpn    = 0x123456U;
  uint const lkey   = 42U;
  ulong const frame_iova = 0x1234000UL;
  ulong const inline_hdr_sz = 18UL;
  fd_mlx5_sq_wqe_t wqe[1];

  FD_TEST( fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, qpn, frame, frame_iova, sizeof(frame), lkey, 0UL ) );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, wqe->bytes    ) )==((sq_idx & 0xffffU)<<8 | FD_MLX5_SQ_SEND_PKT) );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, wqe->bytes+ 4 ) )==(qpn<<8 | 3U) );
  FD_TEST( !wqe->bytes[ 11 ] );
  FD_TEST( !FD_LOAD( ushort, wqe->bytes+28 ) );
  FD_TEST( fd_uint_bswap(  FD_LOAD( uint,  wqe->bytes+32 ) )==sizeof(frame) );
  FD_TEST( fd_uint_bswap(  FD_LOAD( uint,  wqe->bytes+36 ) )==lkey );
  FD_TEST( fd_ulong_bswap( FD_LOAD( ulong, wqe->bytes+40 ) )==frame_iova );

  FD_TEST( fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, qpn, frame, frame_iova, sizeof(frame), lkey, inline_hdr_sz ) );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, wqe->bytes+4 ) )==(qpn<<8 | 4U) );
  FD_TEST( !wqe->bytes[ 11 ] );
  FD_TEST( fd_ushort_bswap( FD_LOAD( ushort, wqe->bytes+28 ) )==inline_hdr_sz );
  FD_TEST( !memcmp( wqe->bytes+30, frame, inline_hdr_sz ) );
  FD_TEST( fd_uint_bswap(  FD_LOAD( uint,  wqe->bytes+48 ) )==sizeof(frame)-inline_hdr_sz );
  FD_TEST( fd_uint_bswap(  FD_LOAD( uint,  wqe->bytes+52 ) )==lkey );
  FD_TEST( fd_ulong_bswap( FD_LOAD( ulong, wqe->bytes+56 ) )==frame_iova+inline_hdr_sz );

  FD_TEST( !fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, qpn, frame, frame_iova, 0UL, lkey, 0UL ) );
  FD_TEST( !fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, 0x1000000U, frame, frame_iova, sizeof(frame), lkey, 0UL ) );
  FD_TEST( !fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, qpn, frame, frame_iova, sizeof(frame), lkey, sizeof(frame)+1UL ) );
  FD_TEST( !fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, qpn, frame, frame_iova, (ulong)UINT_MAX+1UL, lkey, 0UL ) );
  FD_TEST( !fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, qpn, frame, ULONG_MAX, sizeof(frame), lkey, 1UL ) );

  ulong sq_doorbell = 0UL;
  fd_mlx5_qp_control_t control = {0};
  fd_mlx5_tx_qp_t tx_qp = { .control=&control, .sq_doorbell=(volatile uchar *)&sq_doorbell };
  tx_qp.sq_prod = 1U;
  fd_mlx5_hw_ring_sq( &tx_qp, wqe );
  FD_TEST( tx_qp.sq_posted==1U && wqe->bytes[ 11 ]==FD_MLX5_SQ_REQUEST_CQE );
  FD_TEST( fd_uint_bswap( control.sq_prod )==1U );
  FD_TEST( sq_doorbell==FD_LOAD( ulong, wqe->bytes ) );
  ulong const first_doorbell = sq_doorbell;
  FD_TEST( fd_mlx5_hw_init_sq_wqe( wqe, sq_idx+1U, qpn, frame, frame_iova, sizeof(frame), lkey, inline_hdr_sz ) );
  tx_qp.sq_prod = 2U;
  fd_mlx5_hw_ring_sq( &tx_qp, wqe );
  FD_TEST( tx_qp.sq_posted==2U && wqe->bytes[ 11 ]==FD_MLX5_SQ_REQUEST_CQE );
  FD_TEST( fd_uint_bswap( control.sq_prod )==2U );
  FD_TEST( sq_doorbell==FD_LOAD( ulong, wqe->bytes ) && sq_doorbell!=first_doorbell );
}

static void
test_tx_cqe_normal( void ) {
  uint const depth = 4U;
  fd_mlx5_cqe_t entries[ depth ];
  fd_memset( entries, 0, sizeof(entries) );
  fd_mlx5_hw_cqe64_t * hw_entries = (fd_mlx5_hw_cqe64_t *)entries;
  for( uint i=0U; i<depth; i++ ) hw_entries[ i ].op_own = (uchar)(FD_MLX5_CQE_OP_INVALID<<4);
  fd_mlx5_cq_control_t control[1] = {{0}};
  uint sq_wqe_frame_sz[ depth ];
  sq_wqe_frame_sz[3] = 10U;
  sq_wqe_frame_sz[0] = 20U;
  sq_wqe_frame_sz[1] = 30U;
  sq_wqe_frame_sz[2] = 40U;
  fd_mlx5_tx_qp_t tx_qp[1] = {{
    .tx_cq={ .entries=entries, .control=control, .depth=depth, .cons_idx=3U },
    .sq_wqe_frame_sz=sq_wqe_frame_sz, .depth=depth,
    .sq_prod=65538U, .sq_posted=65538U, .sq_cons=65535U
  }};
  fd_mlx5_cq_t * cq = &tx_qp->tx_cq;

  test_cqe_push( cq, 3U, FD_MLX5_CQE_OP_TX_OK, 65538U, 0U );
  ulong comp_bytes;
  FD_TEST( fd_mlx5_hw_poll_tx_cq( tx_qp, &comp_bytes )==-1 );
  FD_TEST( errno==EPROTO && cq->cons_idx==3U && tx_qp->sq_cons==65535U );

  test_cqe_push( cq, 3U, FD_MLX5_CQE_OP_TX_ERR, 65536U, 0U );
  FD_EXPECT_LOG_ERR( fd_mlx5_hw_poll_tx_cq( tx_qp, &comp_bytes ) );

  test_cqe_push( cq, 3U, FD_MLX5_CQE_OP_TX_OK, 65536U, 0U );
  FD_TEST( fd_mlx5_hw_poll_tx_cq( tx_qp, &comp_bytes )==2 );
  FD_TEST( comp_bytes==30UL );
  FD_TEST( cq->cons_idx==4U && tx_qp->sq_cons==65537U );
  FD_TEST( fd_uint_bswap( control->consumer_idx )==4U );

  test_cqe_push( cq, 4U, FD_MLX5_CQE_OP_TX_OK, 65537U, 0U );
  FD_TEST( fd_mlx5_hw_poll_tx_cq( tx_qp, &comp_bytes )==1 );
  FD_TEST( comp_bytes==30UL );
  FD_TEST( cq->cons_idx==5U && tx_qp->sq_cons==65538U );
}

static void
test_rx_comp_channel_wake( void ) {
  static fd_mlx5_tile_t tile[1];
  fd_memset( tile, 0, sizeof(tile) );
  tile->if_cnt   = 2UL;
  tile->epoll_fd = epoll_create1( 0 );
  FD_TEST( tile->epoll_fd>=0 );
  int event_fd = eventfd( 0U, EFD_NONBLOCK );
  FD_TEST( event_fd>=0 );
  struct epoll_event ev = { .events = EPOLLIN|EPOLLET, .data.u64 = FD_SLEEP_EPOLL_DOORBELL };
  FD_TEST( !epoll_ctl( tile->epoll_fd, EPOLL_CTL_ADD, event_fd, &ev ) );
  int comp_pipe[2][2];
  for( ulong i=0UL; i<tile->if_cnt; i++ ) {
    FD_TEST( !pipe2( comp_pipe[i], O_NONBLOCK ) );
    tile->mlx5_ifs[i].rx_comp_channel_fd           = comp_pipe[i][0];
    tile->mlx5_ifs[i].rwq.rx_cq.comp_channel_armed = 1U;
    ev = (struct epoll_event){ .events=EPOLLIN, .data.u64=(ulong)comp_pipe[i][0] };
    FD_TEST( !epoll_ctl( tile->epoll_fd, EPOLL_CTL_ADD, comp_pipe[i][0], &ev ) );
  }

  fd_mlx5_cq_t * rx_cq0 = &tile->mlx5_ifs[0].rwq.rx_cq;
  double const tick_per_ns = fd_tempo_tick_per_ns( NULL );
  ulong word = 0UL;
  struct ib_uverbs_comp_event_desc comp_event = {0};
  FD_TEST( write( comp_pipe[0][1], &comp_event, sizeof(comp_event) )==(long)sizeof(comp_event) );
  FD_TEST( write( comp_pipe[0][1], &comp_event, sizeof(comp_event) )==(long)sizeof(comp_event) );
  FD_TEST( park_wait( tile, &word, fd_tickcount()+(long)(1e9*tick_per_ns), tick_per_ns )==FD_SLEEP_UNPARK_RING );
  FD_TEST( rx_cq0->comp_channel_event_seq==2U );
  FD_TEST( !rx_cq0->comp_channel_armed );

  rx_cq0->comp_channel_armed = 1U;
  fd_sleep_wake_eventfd( &word, event_fd, FD_SLEEP_UNPARK_RING );
  FD_TEST( park_wait( tile, &word, fd_tickcount()+(long)(1e9*tick_per_ns), tick_per_ns )==FD_SLEEP_UNPARK_RING );
  FD_TEST( rx_cq0->comp_channel_event_seq==2U );
  FD_TEST( rx_cq0->comp_channel_armed );

  for( ulong i=0UL; i<tile->if_cnt; i++ ) {
    fd_mlx5_cq_t *       cq    = &tile->mlx5_ifs[i].rwq.rx_cq;
    fd_mlx5_cq_t const * other = &tile->mlx5_ifs[1UL-i].rwq.rx_cq;
    uint const other_seq = other->comp_channel_event_seq;
    word = 0UL;
    FD_TEST( write( comp_pipe[i][1], &comp_event, sizeof(comp_event) )==(long)sizeof(comp_event) );
    FD_TEST( park_wait( tile, &word, fd_tickcount()+(long)(1e9*tick_per_ns), tick_per_ns )==FD_SLEEP_UNPARK_RING );
    FD_TEST( cq->comp_channel_event_seq==(i ? 1U : 3U) && !cq->comp_channel_armed );
    FD_TEST( other->comp_channel_event_seq==other_seq && other->comp_channel_armed );
    cq->comp_channel_armed = 1U;
  }

  /* An async event wakes the park and is drained, so a fatal event is
     seen while parked, not at the next housekeeping. */
  int async_fd[2];
  FD_TEST( !pipe2( async_fd, O_NONBLOCK ) );
  tile->mlx5_ifs[ 0 ].uverbs.async_fd = -1; /* Draining this member would fail. */
  tile->mlx5_ifs[ 1 ].uverbs.async_fd = async_fd[0];
  ev = (struct epoll_event){ .events = EPOLLIN, .data.u64 = (ulong)async_fd[0] };
  FD_TEST( !epoll_ctl( tile->epoll_fd, EPOLL_CTL_ADD, async_fd[0], &ev ) );
  struct ib_uverbs_async_event_desc async_event = { .event_type = 18U /* IB_EVENT_GID_CHANGE, not fatal */ };
  FD_TEST( write( async_fd[1], &async_event, sizeof(async_event) )==(long)sizeof(async_event) );
  word = 0UL;
  FD_TEST( park_wait( tile, &word, fd_tickcount()+(long)(1e9*tick_per_ns), tick_per_ns )==FD_SLEEP_UNPARK_RING );
  FD_TEST( read( async_fd[0], &async_event, sizeof(async_event) )<0 && errno==EAGAIN );
  async_event.event_type = FD_MLX5_ASYNC_EVENT_DEVICE_FATAL;
  FD_TEST( write( async_fd[1], &async_event, sizeof(async_event) )==(long)sizeof(async_event) );
  FD_EXPECT_LOG_ERR( park_wait( tile, &word, fd_tickcount()+(long)(1e9*tick_per_ns), tick_per_ns ) );

  FD_TEST( !close( async_fd[0] ) && !close( async_fd[1] ) );
  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( !close( comp_pipe[i][0] ) && !close( comp_pipe[i][1] ) );
  FD_TEST( !close( event_fd ) && !close( tile->epoll_fd ) );
}

/* rx_comp_one moves one RX work request to a completion. */
static ulong
rx_comp_one( fd_mlx5_tile_mock_t * mock,
             fd_mlx5_tile_t *      tile,
             uint                  opcode,
             ulong                 sz ) {
  uint wqe_counter = mock->rq_nic_cons++;
  FD_TEST( wqe_counter<tile->mlx5_ifs[ 0 ].rwq.rq_prod );
  uint chunk = tile->mlx5_ifs[ 0 ].rwq.rq_wqe_buf_chunk[ wqe_counter & (tile->mlx5_ifs[ 0 ].rwq.depth-1U) ];
  test_cqe_push( &tile->mlx5_ifs[ 0 ].rwq.rx_cq, mock->rx_cq_prod++, opcode, wqe_counter, (uint)sz );
  return chunk;
}

/* tx_comp_batch moves all posted TX work requests to one completion. */
static void
tx_comp_batch( fd_mlx5_tile_mock_t * mock,
               fd_mlx5_tile_t *      tile,
               uint                  opcode ) {
  FD_TEST( mock->sq_nic_cons<tile->mlx5_ifs[ 0 ].tx_qp.sq_posted );
  uint const wqe_counter = tile->mlx5_ifs[ 0 ].tx_qp.sq_posted-1U;
  mock->sq_nic_cons = tile->mlx5_ifs[ 0 ].tx_qp.sq_posted;
  test_cqe_push( &tile->mlx5_ifs[ 0 ].tx_qp.tx_cq, mock->tx_cq_prod++, opcode, wqe_counter, 0U );
}

static void
add_neighbor( fd_neigh4_hmap_t * join,
              uint               ip4_addr,
              uchar mac0, uchar mac1, uchar mac2,
              uchar mac3, uchar mac4, uchar mac5 ) {
  fd_neigh4_entry_t * ele = fd_neigh4_hmap_upsert( join, &ip4_addr );
  FD_TEST( ele );
  ulong suppress_until = ele->probe_suppress_until;
  fd_neigh4_entry_t to_insert = (fd_neigh4_entry_t) {
    .ip4_addr             = ip4_addr,
    .state                = FD_NEIGH4_STATE_ACTIVE,
    .mac_addr             = { mac0, mac1, mac2, mac3, mac4, mac5 },
    .probe_suppress_until = suppress_until&FD_NEIGH4_PROBE_SUPPRESS_MASK
  };
  fd_neigh4_entry_atomic_st( ele, &to_insert );
}

static void
add_netdev( fd_netdev_tbl_join_t * tbl,
            fd_netdev_t            netdev ) {
  ushort idx = tbl->hdr->dev_cnt;
  FD_TEST( idx<tbl->hdr->dev_max );
  tbl->dev_tbl[ idx ] = netdev;
  tbl->hdr->dev_cnt = (ushort)(idx+1U);
}

/* send_fallback_pkt sends one UDP packet to dst_ip through before_frag,
   during_frag and after_frag, using the TX input link position *tx_seq
   / *tx_chunk (both advanced on return).  dst_ip must fail userland
   routing.  If send_fail is non-zero, the mock sendto reports a short
   write.  Asserts the behavior common to a successful and a failed
   send: one sendto from the IPv4 header in the SQ buffer to dst_ip
   with source address exp_src_ip, no WQE submitted to the SQ, and the
   buffer left in the SQ slot.  Returns the size of the packet sent. */

static ulong
send_fallback_pkt( fd_mlx5_tile_t *            tile,
                   fd_mlx5_tile_mock_t const * mock,
                   fd_stem_context_t *         stem,
                   ulong *                     tx_seq,
                   ulong *                     tx_chunk,
                   uint                        dst_ip,
                   uint                        exp_src_ip,
                   int                         send_fail ) {
  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } pkt = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 ),
      .daddr       = dst_ip
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xAA, 0xBB, (uchar)send_fail}
  };
  ulong const pkt_sz = sizeof(pkt);

  uint const sq_prod_before = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod;
  uint const wq_cnt_before  = test_sq_cnt( mock, tile );
  uint const chunk_before   = fd_mlx5_tile_tx_chunk( tile, sq_prod_before );

  memset( &mock_sock, 0, sizeof(mock_sock) );
  mock_sock.short_write = send_fail;

  ulong sig = fd_disco_netmux_sig( 0, SHRED_PORT, dst_ip, DST_PROTO_OUTGOING, pkt_sz );
  FD_TEST( before_frag( tile, 0UL, *tx_seq, sig )==0 );
  FD_TEST( tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.tx_route.src_ip==exp_src_ip );
  uchar * frame = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, chunk_before );

  fd_memcpy( fd_chunk_to_laddr( tile->net.in_dcache_ctx[ 0 ].wksp_base, *tx_chunk ), &pkt, pkt_sz );
  during_frag( tile, 0UL, *tx_seq, sig, *tx_chunk, pkt_sz, 0UL );
  after_frag ( tile, 0UL, *tx_seq, sig, pkt_sz, 0UL, 0UL, stem );

  /* Sent once, from the IPv4 header in the SQ buffer */
  FD_TEST( mock_sock.sendto_cnt==1UL );
  FD_TEST( mock_sock.buf==frame+sizeof(fd_eth_hdr_t) );
  FD_TEST( mock_sock.len==pkt_sz-sizeof(fd_eth_hdr_t) );
  FD_TEST( mock_sock.flags==MSG_DONTWAIT );
  FD_TEST( mock_sock.addr.sin_family==AF_INET );
  FD_TEST( mock_sock.addr.sin_addr.s_addr==dst_ip );

  /* fd_net_tx_pkt_prep filled the source address and checksum */
  fd_ip4_hdr_t const * sent_ip4 = (fd_ip4_hdr_t const *)mock_sock.buf;
  FD_TEST( sent_ip4->saddr==exp_src_ip );
  FD_TEST( fd_ip4_hdr_check( sent_ip4 )==0 );

  /* Nothing was submitted to the SQ */
  FD_TEST( tile->mlx5_ifs[ 0 ].tx_qp.sq_prod==sq_prod_before );
  FD_TEST( test_sq_cnt( mock, tile )==wq_cnt_before );

  /* The buffer stays in the SQ slot */
  FD_TEST( fd_mlx5_tile_tx_chunk( tile, tile->mlx5_ifs[ 0 ].tx_qp.sq_prod )==chunk_before );

  mock_sock.short_write = 0;
  (*tx_seq)++;
  *tx_chunk = fd_dcache_compact_next( *tx_chunk, pkt_sz,
                                      tile->net.in_dcache_ctx[ 0 ].chunk0,
                                      tile->net.in_dcache_ctx[ 0 ].wmark );
  return pkt_sz;
}

/* Multi-shred RX steering test.  An mlx5 tile with three shred tiles
   whose net_shred out links are created out of kind_id order, behind a
   non-shred out link, so that no shred tile's out index equals its
   kind_id.  Every output has a tiny mcache so that the per-output seqs
   diverge and wrap quickly. */

#define REPAIR_PORT ((ushort)4243)
#define GOSSIP_PORT ((ushort)4244)

#define STEER_SHRED_CNT (3UL)
#define STEER_OUT_CNT   (4UL)  /* net_gossvf + 3 net_shred */
#define STEER_DEPTH     (4UL)  /* per-output mcache depth */
#define STEER_RING      (8U)   /* RQ, RX CQ, SQ and TX CQ depth */
#define STEER_FRAME_CNT (STEER_OUT_CNT*STEER_DEPTH+STEER_RING)

/* STEER_DGRAM_MIN is the smallest shred datagram steered by its FEC
   set rather than to shred:0 */
#define STEER_DGRAM_MIN (offsetof( fd_shred_t, fec_set_idx )+sizeof(uint))

/* steer_out_of_owner[k] is the out index of the net_shred link
   consumed by shred:k */
static ulong const steer_out_of_owner[ STEER_SHRED_CNT ] = { 2UL, 3UL, 1UL };

static uchar steer_umem[ (STEER_FRAME_CNT+1UL)*FD_NET_MTU ] __attribute__((aligned(FD_NET_MTU)));
static uchar steer_mcache_mem[ STEER_OUT_CNT ][ FD_MCACHE_FOOTPRINT( STEER_DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));

static struct {
  fd_mlx5_tile_t    tile;
  fd_frag_meta_t *  mcache    [ STEER_OUT_CNT ];
  ulong             seqs      [ STEER_OUT_CNT ];
  ulong             depths    [ STEER_OUT_CNT ];
  ulong             cr_avail  [ STEER_OUT_CNT ];
  int               reliable  [ STEER_OUT_CNT ];
  ulong             line_chunk[ STEER_OUT_CNT ][ STEER_DEPTH ]; /* expected mcache line chunks */
  fd_stem_context_t stem;
  uint              rq_nic_cons;
  uint              rx_cq_prod;
  ulong             pkt_cnt;
} steer;

/* steer_write_pkt writes an Eth/IPv4/UDP frame to dport carrying a
   dgram_sz byte datagram.  If the datagram is large enough, it carries
   a shred header with slot, shred_idx and fec_set_idx.  Returns the
   frame size. */

static ulong
steer_write_pkt( uchar * frame,
                 ushort  dport,
                 ulong   slot,
                 uint    fec_set_idx,
                 uint    shred_idx,
                 ulong   dgram_sz ) {
  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
  } const hdr = {
    .eth = { .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( (ushort)(sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)+dgram_sz) ),
      .saddr       = FD_IP4_ADDR( 198,51,100,1 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( (ushort)(sizeof(fd_udp_hdr_t)+dgram_sz) ),
      .net_sport = fd_ushort_bswap( 8001 ),
      .net_dport = fd_ushort_bswap( dport )
    }
  };
  fd_memcpy( frame, &hdr, sizeof(hdr) );
  uchar * dgram = frame+sizeof(hdr);
  for( ulong i=0UL; i<dgram_sz; i++ ) dgram[ i ] = (uchar)(shred_idx+i);
  if( dgram_sz>=STEER_DGRAM_MIN ) {
    FD_STORE( ulong, dgram+offsetof( fd_shred_t, slot        ), slot        );
    FD_STORE( uint,  dgram+offsetof( fd_shred_t, idx         ), shred_idx   );
    FD_STORE( uint,  dgram+offsetof( fd_shred_t, fec_set_idx ), fec_set_idx );
  }
  return sizeof(hdr)+dgram_sz;
}

/* steer_find_fec returns the next FEC set index at or after *cursor in
   slot that is owned by shred:owner, and advances *cursor past it. */

static uint
steer_find_fec( ulong  slot,
                uint * cursor,
                ulong  owner ) {
  uchar dgram[ STEER_DGRAM_MIN ] = {0};
  FD_STORE( ulong, dgram+offsetof( fd_shred_t, slot ), slot );
  for( ulong i=0UL; i<1024UL; i++ ) {
    uint const fec = *cursor;
    *cursor += 32U;
    FD_STORE( uint, dgram+offsetof( fd_shred_t, fec_set_idx ), fec );
    if( fd_net_shred_steer( dgram, sizeof(dgram), STEER_SHRED_CNT )==owner ) return fec;
  }
  FD_LOG_ERR(( "no FEC set in slot %lu owned by shred:%lu", slot, owner ));
}

/* steer_rx receives one packet (see steer_write_pkt) through an RX
   completion and fd_mlx5_tile_poll_rx.  Asserts it was published only
   to out link exp_out, and that the buffer reposted to the RQ is the
   one the publish displaced from exp_out's mcache line. */

static void
steer_rx( ushort dport,
          ulong  slot,
          uint   fec_set_idx,
          uint   shred_idx,
          ulong  dgram_sz,
          ulong  exp_out ) {
  fd_mlx5_tile_t *    tile      = &steer.tile;
  fd_mlx5_tile_if_t * mlx5_if   = &tile->mlx5_ifs[ 0 ];
  fd_mlx5_rwq_t *     rwq       = &mlx5_if->rwq;
  ulong const         exp_proto = dport==SHRED_PORT ? DST_PROTO_SHRED : dport==REPAIR_PORT ? DST_PROTO_REPAIR : DST_PROTO_GOSSIP;

  /* NIC fills the next posted RQ buffer and completes it */
  uint const wqe_counter = steer.rq_nic_cons++;
  FD_TEST( wqe_counter!=rwq->rq_prod );
  ulong const pkt_chunk = rwq->rq_wqe_buf_chunk[ wqe_counter & (STEER_RING-1U) ];
  ulong const pkt_sz    = steer_write_pkt( fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, pkt_chunk ),
                                           dport, slot, fec_set_idx, shred_idx, dgram_sz );
  test_cqe_push( &rwq->rx_cq, steer.rx_cq_prod++, FD_MLX5_CQE_OP_RX_OK, wqe_counter, (uint)pkt_sz );

  ulong seqs_before[ STEER_OUT_CNT ];
  fd_memcpy( seqs_before, steer.seqs, sizeof(seqs_before) );
  ulong const seq      = steer.seqs[ exp_out ];
  ulong const line     = fd_mcache_line_idx( seq, STEER_DEPTH );
  ulong const exp_free = steer.line_chunk[ exp_out ][ line ];
  uint  const rq_prod  = rwq->rq_prod;

  FD_TEST( fd_mlx5_tile_poll_rx( tile, mlx5_if, &steer.stem )==1 );
  FD_TEST( rwq->rq_cons==wqe_counter+1U );

  /* Published to exp_out only */
  for( ulong o=0UL; o<STEER_OUT_CNT; o++ ) {
    FD_TEST( steer.seqs[ o ]==fd_seq_inc( seqs_before[ o ], (ulong)(o==exp_out) ) );
  }
  fd_frag_meta_t const * mline = steer.mcache[ exp_out ]+line;
  FD_TEST( fd_frag_meta_seq_query( mline )==seq );
  FD_TEST( mline->chunk==pkt_chunk );
  FD_TEST( mline->ctl==0UL );
  FD_TEST( mline->sz==pkt_sz );
  FD_TEST( fd_disco_netmux_sig_proto( mline->sig )==exp_proto );
  FD_TEST( fd_disco_netmux_sig_hdr_sz( mline->sig )==sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) );

  /* The buffer displaced from exp_out's mcache line was reposted */
  uint const rq_idx = rq_prod & (STEER_RING-1U);
  FD_TEST( rwq->rq_prod==rq_prod+1U );
  FD_TEST( rwq->rq_wqe_buf_chunk[ rq_idx ]==exp_free );
  FD_TEST( fd_ulong_bswap( FD_LOAD( ulong, rwq->rq[ rq_idx ].bytes+8 ) )==(exp_free<<FD_CHUNK_LG_SZ) );
  steer.line_chunk[ exp_out ][ line ] = pkt_chunk;
  steer.pkt_cnt++;
}

static void
test_rx_shred_steer( void ) {
  memset( &steer, 0, sizeof(steer) );
  fd_mlx5_tile_t * tile         = &steer.tile;
  ulong const      frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  ulong const      chunk0       = frame_chunks; /* frame 0 is unused so no chunk is 0 */

  /* Topology */
  static fd_topo_t topo[1];
  FD_TEST( fd_topob_new( topo, "test_shred_steer" ) );
  fd_topob_wksp( topo, "wksp" );
  fd_topo_tile_t * topo_tile = fd_topob_tile( topo, "mlx5", "wksp", "wksp", 0UL, 0, 0, 0 );
  topo_tile->mlx5.net.shred_listen_port         = SHRED_PORT;
  topo_tile->mlx5.net.repair_client_listen_port = REPAIR_PORT;
  topo_tile->mlx5.net.gossip_listen_port        = GOSSIP_PORT;
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) fd_topob_tile( topo, "shred", "wksp", "wksp", 0UL, 0, 0, 0 );
  fd_topob_link( topo, "net_gossvf", "wksp", STEER_DEPTH, 0UL, 1UL );
  fd_topob_tile_out( topo, "mlx5", 0UL, "net_gossvf", 0UL );
  ulong const link_consumer[ STEER_SHRED_CNT ] = { 2UL, 0UL, 1UL };
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) {
    fd_topob_link( topo, "net_shred", "wksp", STEER_DEPTH, 0UL, 1UL );
    fd_topob_tile_out( topo, "mlx5", 0UL, "net_shred", k );
    fd_topob_tile_in( topo, "shred", link_consumer[ k ], "wksp", "net_shred", k, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  }

  fd_net_rx_protos_init( &tile->net, topo, topo_tile );
  FD_TEST( tile->net.shred_out_cnt==STEER_SHRED_CNT );
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) FD_TEST( tile->net.shred_out_idx[ k ]==steer_out_of_owner[ k ] );
  ulong out_idx, proto_id;
  FD_TEST( fd_net_rx_proto_lookup( &tile->net, SHRED_PORT,  &out_idx, &proto_id ) && proto_id==DST_PROTO_SHRED  );
  FD_TEST( fd_net_rx_proto_lookup( &tile->net, REPAIR_PORT, &out_idx, &proto_id ) && proto_id==DST_PROTO_REPAIR );
  FD_TEST( fd_net_rx_proto_lookup( &tile->net, GOSSIP_PORT, &out_idx, &proto_id ) && proto_id==DST_PROTO_GOSSIP && out_idx==0UL );

  /* Packet buffers: frames [0,STEER_OUT_CNT*STEER_DEPTH) back the
     mcache lines, the rest start posted to the RQ */
  tile->if_cnt                = 1UL;
  tile->batch_size            = 1U; /* repost each recycled buffer at once */
  tile->net.pkt_buf_wksp_base = steer_umem;
  tile->net.pkt_buf_chunk0    = chunk0;
  tile->net.pkt_buf_wmark     = chunk0+(STEER_FRAME_CNT-1UL)*frame_chunks;
  ulong frame = 0UL;
  for( ulong o=0UL; o<STEER_OUT_CNT; o++ ) {
    steer.mcache[ o ] = fd_mcache_join( fd_mcache_new( steer_mcache_mem[ o ], STEER_DEPTH, 0UL, 0UL ) );
    FD_TEST( steer.mcache[ o ] );
    steer.depths  [ o ] = STEER_DEPTH;
    steer.cr_avail[ o ] = ULONG_MAX;
    for( ulong j=0UL; j<STEER_DEPTH; j++ ) {
      steer.line_chunk[ o ][ j ] = chunk0+(frame++)*frame_chunks;
      steer.mcache[ o ][ j ].chunk = (uint)steer.line_chunk[ o ][ j ];
    }
  }
  steer.stem = (fd_stem_context_t) {
    .mcaches      = steer.mcache,
    .seqs         = steer.seqs,
    .depths       = steer.depths,
    .cr_avail     = steer.cr_avail,
    .out_reliable = steer.reliable
  };

  ulong const queue_sz = fd_mlx5_queue_footprint( STEER_RING, STEER_RING );
  void * queue_memory = mmap( NULL, queue_sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( queue_memory!=MAP_FAILED );
  fd_mlx5_tile_if_t * mlx5_if = &tile->mlx5_ifs[ 0 ];
  FD_TEST( fd_mlx5_hw_init_queues( mlx5_if, queue_memory, STEER_RING, STEER_RING ) );
  mlx5_if->lkey = (uint)MR_LKEY;
  for( uint i=0U; i<STEER_RING; i++ ) fd_mlx5_tile_rx_recycle( tile, mlx5_if, chunk0+(frame++)*frame_chunks );
  FD_TEST( mlx5_if->rwq.rq_prod==STEER_RING );
  FD_TEST( frame==STEER_FRAME_CNT );

  ulong const slot = 1000UL;
  ulong const sz   = 128UL;
  uint cursor = 0U;
  uint fec[ STEER_SHRED_CNT ];
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) fec[ k ] = steer_find_fec( slot, &cursor, k );

  /* Turbine and repair shreds reach every owner, including the
     nonzero ones, via the owner's out link.  The FEC sets share a slot
     but have different owners. */
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) {
    steer_rx( SHRED_PORT,  slot, fec[ k ], fec[ k ],    sz, steer_out_of_owner[ k ] );
    steer_rx( REPAIR_PORT, slot, fec[ k ], fec[ k ]+1U, sz, steer_out_of_owner[ k ] );
  }

  /* Every shred of a FEC set reaches the same owner, whether it
     arrives over turbine or repair. */
  for( uint i=0U; i<6U; i++ ) {
    steer_rx( (i&1U) ? REPAIR_PORT : SHRED_PORT, slot, fec[ 1 ], fec[ 1 ]+i, sz+i, steer_out_of_owner[ 1 ] );
  }

  /* Datagrams too short for a FEC set index go to shred:0, and one
     that just fits it is steered by FEC set. */
  steer_rx( SHRED_PORT,  slot, fec[ 2 ], 0U, 0UL,                 steer_out_of_owner[ 0 ] );
  steer_rx( SHRED_PORT,  slot, fec[ 2 ], 0U, STEER_DGRAM_MIN-1UL, steer_out_of_owner[ 0 ] );
  steer_rx( REPAIR_PORT, slot, fec[ 1 ], 0U, STEER_DGRAM_MIN-1UL, steer_out_of_owner[ 0 ] );
  steer_rx( SHRED_PORT,  slot, fec[ 2 ], 0U, STEER_DGRAM_MIN,     steer_out_of_owner[ 2 ] );
  steer_rx( REPAIR_PORT, slot, fec[ 1 ], 0U, STEER_DGRAM_MIN,     steer_out_of_owner[ 1 ] );

  /* Other protocols are not steered */
  steer_rx( GOSSIP_PORT, slot, fec[ 2 ], 0U, sz, 0UL );

  /* Uneven traffic makes the per-output seqs diverge while every
     mcache wraps at least twice, so recycling from the wrong output's
     mcache or seq is detected. */
  static uchar const pattern[] = { 0,1,1,2,1,0,1,1,2,1 };
  ulong pub_cnt[ STEER_SHRED_CNT ] = {0};
  for( ulong i=0UL; pub_cnt[0]<=2UL*STEER_DEPTH || pub_cnt[1]<=2UL*STEER_DEPTH || pub_cnt[2]<=2UL*STEER_DEPTH; i++ ) {
    FD_TEST( i<1000UL );
    ulong const owner = pattern[ i%sizeof(pattern) ];
    ulong const s     = slot+1UL+i/7UL;
    steer_rx( (i&1UL) ? REPAIR_PORT : SHRED_PORT, s, steer_find_fec( s, &cursor, owner ), (uint)i, sz, steer_out_of_owner[ owner ] );
    pub_cnt[ owner ]++;
  }
  FD_TEST( steer.seqs[ steer_out_of_owner[ 0 ] ]!=steer.seqs[ steer_out_of_owner[ 1 ] ] );

  /* Every buffer is in exactly one place: an mcache line or the RQ. */
  uchar seen[ STEER_FRAME_CNT ] = {0};
  for( ulong o=0UL; o<STEER_OUT_CNT; o++ ) {
    for( ulong j=0UL; j<STEER_DEPTH; j++ ) {
      FD_TEST( steer.mcache[ o ][ j ].chunk==steer.line_chunk[ o ][ j ] );
      ulong const f = (steer.line_chunk[ o ][ j ]-chunk0)/frame_chunks;
      FD_TEST( f<STEER_FRAME_CNT && !seen[ f ] );
      seen[ f ] = 1;
    }
  }
  fd_mlx5_rwq_t const * rwq = &mlx5_if->rwq;
  FD_TEST( rwq->rq_prod-rwq->rq_cons==STEER_RING && !rwq->rq_pending_cnt );
  for( uint i=rwq->rq_cons; i!=rwq->rq_prod; i++ ) {
    ulong const chunk = rwq->rq_wqe_buf_chunk[ i & (STEER_RING-1U) ];
    FD_TEST( chunk>=chunk0 && fd_ulong_is_aligned( chunk-chunk0, frame_chunks ) );
    ulong const f = (chunk-chunk0)/frame_chunks;
    FD_TEST( f<STEER_FRAME_CNT && !seen[ f ] );
    seen[ f ] = 1;
  }
  FD_TEST( tile->net.metrics.rx_pkt_cnt==steer.pkt_cnt );

  FD_TEST( !munmap( queue_memory, queue_sz ) );
  FD_LOG_NOTICE(( "test_rx_shred_steer: pass" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_queue_footprint();
  test_rx_routes();
  test_rx_shred_steer();
  test_if_polling();
  test_rx_cqe_normal();
  test_rx_cq_arm();
  test_park_flushes_tx();
  test_sq_wqe();
  test_tx_cqe_normal();
  test_rx_comp_channel_wake();

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  (void)fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, NULL );
  (void)fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 0UL  );
  ulong const  numa_idx   = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx",    NULL, fd_shmem_numa_idx( cpu_idx ) );
  ulong const  batch_sz   = fd_env_strip_cmdline_ulong( &argc, &argv, "--batch-size",  NULL, 8UL                          );
  if( FD_UNLIKELY( argc>6 ) ) FD_LOG_ERR(( "too many arguments" ));
  if( argc>1 ) {
    ulong hw_port_num = argc>2 ? fd_cstr_to_ulong( argv[2] ) :     1UL;
    ulong hw_rx_depth = argc>3 ? fd_cstr_to_ulong( argv[3] ) : 16384UL;
    ulong hw_tx_depth = argc>4 ? fd_cstr_to_ulong( argv[4] ) : 16384UL;
    ulong hw_tile_cnt = argc>5 ? fd_cstr_to_ulong( argv[5] ) :     2UL;
    FD_TEST( hw_port_num<=UINT_MAX && hw_rx_depth<=UINT_MAX && hw_tx_depth<=UINT_MAX );
    test_hardware( argv[1], (uint)hw_port_num, (uint)hw_rx_depth, (uint)hw_tx_depth, hw_tile_cnt );
  }
  ulong const  rxq_depth  = 2048UL;
  ulong const  txq_depth  = 1024UL;
  FD_TEST( batch_sz && batch_sz<=FD_MLX5_BATCH_SIZE );
  uint  const  batch_size = (uint)batch_sz;
  ulong        link_depth =  128UL;
  ulong const  route_max      = 8UL;
  ulong const  route_peer_max = 8UL;
  ulong const  route_seed     = 1UL;

  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, WKSP_SZ/FD_SHMEM_NORMAL_PAGE_SZ,
                                             fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  fd_mlx5_tile_mock_t mock[1] = {{0}};

  /* Mock a topology */
  static fd_topo_t topo[1];
  FD_TEST( fd_topob_new( topo, "test_mlx5_tile" ) );
  fd_topo_wksp_t * topo_wksp = fd_topob_wksp( topo, "wksp" );
  topo_wksp->wksp = wksp;
  fd_topo_tile_t * topo_tile = fd_topob_tile( topo, "mlx5", "wksp", "wksp", cpu_idx, 0, 0, 0 );
  topo_tile->mlx5.members[0].if_idx = IF_IDX_ETH0;
  topo_tile->mlx5.member_cnt    = 1UL;
  topo_tile->mlx5.rx_queue_size = (uint)rxq_depth;
  topo_tile->mlx5.tx_queue_size = (uint)txq_depth;
  topo_tile->mlx5.batch_size    = batch_size;
  topo_tile->mlx5.route_max      = route_max;
  topo_tile->mlx5.route_peer_max = route_peer_max;
  topo_tile->mlx5.route_peer_seed = route_seed;
  topo_tile->mlx5.net.shred_listen_port = SHRED_PORT;

  /* Mock an RX output link */
  fd_topo_link_t * rx_link = fd_topob_link( topo, "net_shred", "wksp", link_depth, 0UL, batch_size );
  void * rx_mcache_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( 128UL, 0UL ), WKSP_TAG );
  rx_link->mcache = fd_mcache_join( fd_mcache_new( rx_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( rx_link->mcache );
  topo->objs[ rx_link->mcache_obj_id ].offset = (ulong)rx_mcache_mem - (ulong)wksp;

  /* Allocate tile memory */
  fd_mlx5_tile_t * tile = fd_wksp_alloc_laddr( wksp, scratch_align(), scratch_footprint( topo_tile ), WKSP_TAG );
  FD_TEST( tile );
  memset( tile, 0, sizeof(fd_mlx5_tile_t) );
  tile->if_cnt     = 1UL;
  tile->epoll_fd   = -1;
  tile->batch_size = batch_size;
  topo->objs[ topo_tile->tile_obj_id ].offset = (ulong)tile - (ulong)wksp;
  FD_TEST( fd_topo_obj_laddr( topo, topo_tile->tile_obj_id )==tile );
  FD_TEST( rx_link->mcache );

  /* UMEM */
  ulong const dcache_depth   = rxq_depth+txq_depth+2UL*link_depth;
  ulong const dcache_data_sz = fd_dcache_req_data_sz( FD_NET_MTU, dcache_depth, 1UL, 1 );
  FD_TEST( dcache_data_sz );
  void *  rx_dcache_mem = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( dcache_data_sz, 0UL ), WKSP_TAG );
  uchar * rx_dcache     = fd_dcache_join( fd_dcache_new( rx_dcache_mem, dcache_data_sz, 0UL ) );
  fd_topo_obj_t * dcache_obj = fd_topob_obj( topo, "dcache", "wksp" );
  topo->objs[ dcache_obj->id ].offset = (ulong)rx_dcache_mem - (ulong)wksp;
  topo_tile->net.umem_dcache_obj_id = dcache_obj->id;
  tile->net.pkt_buf_wksp_base = (uchar *)wksp;
  tile->net.pkt_buf_chunk0    = fd_laddr_to_chunk( wksp, rx_dcache );
  tile->net.pkt_buf_wmark     = fd_dcache_compact_wmark( wksp, rx_dcache, FD_NET_MTU );

  /* Mock a TX input link */
  fd_topo_link_t * tx_link = fd_topob_link( topo, "shred_net", "wksp", link_depth, FD_NET_MTU, 1UL );
  void * tx_mcache_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( 128UL, 0UL ), WKSP_TAG );
  tx_link->mcache = fd_mcache_join( fd_mcache_new( tx_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( tx_link->mcache );
  void * tx_dcache_mem = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( dcache_data_sz, 0UL ), WKSP_TAG );
  tx_link->dcache = fd_dcache_join( fd_dcache_new( tx_dcache_mem, dcache_data_sz, 0UL ) );
  FD_TEST( tx_link->dcache );

  /* Mock the neighbor solicitation link */
  fd_topo_link_t * neigh_link = fd_topob_link( topo, "net_netlnk", "wksp", link_depth, 0UL, 0UL );
  void * neigh_mcache_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( link_depth, 0UL ), WKSP_TAG );
  neigh_link->mcache = fd_mcache_join( fd_mcache_new( neigh_mcache_mem, link_depth, 0UL, 0UL ) );
  FD_TEST( neigh_link->mcache );
  topo->objs[ neigh_link->mcache_obj_id ].offset = (ulong)neigh_mcache_mem - (ulong)wksp;

  FD_SCRATCH_ALLOC_INIT( scratch, tile );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  ulong queue_footprint = fd_mlx5_queue_footprint( (uint)rxq_depth, (uint)txq_depth );
  void * queue_mem = FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_footprint );
  FD_TEST( fd_mlx5_hw_init_queues( &tile->mlx5_ifs[ 0 ], queue_mem, (uint)rxq_depth, (uint)txq_depth ) );
  tile->mlx5_ifs[ 0 ].tx_qp.sq_doorbell = (volatile uchar *)&mock->sq_doorbell;
  tile->mlx5_ifs[ 0 ].tx_qp.qpn         = 1U;
  tile->mlx5_ifs[ 0 ].lkey              = MR_LKEY;

  /* Netbase objects */
  ulong const neigh4_ele_max   = 16UL;
  ulong const neigh4_probe_max =  8UL;
  ulong const neigh4_seed      =  1UL;
  void * neigh4_hmap_mem = fd_wksp_alloc_laddr( wksp, fd_neigh4_hmap_align(), fd_neigh4_hmap_footprint( neigh4_ele_max ), WKSP_TAG );
  FD_TEST( fd_neigh4_hmap_new( neigh4_hmap_mem, neigh4_ele_max, (int)neigh4_seed ) );
  fd_topo_obj_t * topo_neigh4_hmap = fd_topob_obj( topo, "neigh4_hmap", "wksp" );
  topo_neigh4_hmap->offset = (ulong)neigh4_hmap_mem - (ulong)wksp;
  topo_tile->mlx5.neigh4_obj_id = topo_neigh4_hmap->id;
  fd_pod_insertf_ulong( topo->props, neigh4_ele_max,   "obj.%lu.ele_max",   topo_neigh4_hmap->id );
  fd_pod_insertf_ulong( topo->props, neigh4_probe_max, "obj.%lu.probe_max", topo_neigh4_hmap->id );
  fd_pod_insertf_ulong( topo->props, neigh4_seed,      "obj.%lu.seed",      topo_neigh4_hmap->id );
  fd_neigh4_hmap_t neigh4_hmap_[1];
  fd_neigh4_hmap_t * neigh4_hmap = fd_neigh4_hmap_join( neigh4_hmap_, neigh4_hmap_mem, neigh4_ele_max, neigh4_probe_max, neigh4_seed );
  FD_TEST( neigh4_hmap );

  void * netdev_tbl_mem = fd_wksp_alloc_laddr( wksp, fd_netdev_tbl_align(), fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX ), WKSP_TAG );
  FD_TEST( fd_netdev_tbl_new( netdev_tbl_mem, NETDEV_MAX, BOND_MASTER_MAX ) );
  fd_topo_obj_t * topo_netdev_tbl = fd_topob_obj( topo, "netdev_tbl", "wksp" );
  topo_netdev_tbl->offset = (ulong)netdev_tbl_mem - (ulong)wksp;
  topo_tile->mlx5.netdev_tbl_obj_id = topo_netdev_tbl->id;
  fd_netdev_tbl_join_t netdev_tbl[1];
  FD_TEST( fd_netdev_tbl_join( netdev_tbl, netdev_tbl_mem ) );
  add_netdev( netdev_tbl, (fd_netdev_t) { .if_idx=IF_IDX_LO,   .dev_type=ARPHRD_LOOPBACK } );
  add_netdev( netdev_tbl, (fd_netdev_t) { .if_idx=IF_IDX_ETH0, .dev_type=ARPHRD_ETHER, .oper_status=FD_OPER_STATUS_UP } );
  add_netdev( netdev_tbl, (fd_netdev_t) { .if_idx=IF_IDX_ETH1, .dev_type=ARPHRD_ETHER    } );

  /* Network configuration */
  uint const public_ip4_addr     = FD_IP4_ADDR( 203,0,113,88 ); /* our default source address */
  uint const site_ip4_addr       = FD_IP4_ADDR( 203,0,113,89 ); /* our site address */
  uint const banned_ip4_addr     = FD_IP4_ADDR( 7,0,0,1 );      /* blackholed at the route table */
  uint const path2_ip4_addr      = FD_IP4_ADDR( 7,20,0,1 );     /* routed via a different interface */
  uint const no_route_ip4_addr   = FD_IP4_ADDR( 7,30,0,1 );     /* explicitly has no matching route */
  uint const missing_if_ip4_addr = FD_IP4_ADDR( 7,40,0,1 );     /* route names an absent interface */
  uint const neigh1_ip4_addr     = FD_IP4_ADDR( 192,168,1,11 ); /* missing a neighbor table entry */
  uint const neigh2_ip4_addr     = FD_IP4_ADDR( 192,168,1,12 ); /* can send packets via this guy */
  uint const gw_ip4_addr         = FD_IP4_ADDR( 192,168,1,1 );  /* gateway */
  uint const gre_inner_src_ip    = FD_IP4_ADDR( 10,0,0,1 );
  uint const gre_outer_src_ip    = FD_IP4_ADDR( 203,0,113,88 );
  uint const gre_outer_dst_ip    = FD_IP4_ADDR( 198,51,100,9 );

  /* Neighbor table */
  add_neighbor( neigh4_hmap, neigh2_ip4_addr, 0x01,0x23,0x45,0x67,0x89,0xab );
  add_neighbor( neigh4_hmap, gw_ip4_addr,     0xff,0x23,0x45,0x67,0x89,0xab );

  /* Stem publish context: out 0 is net_shred (RX), out 1 net_netlnk */
  fd_frag_meta_t * stem_mcaches[2] = { rx_link->mcache, neigh_link->mcache };
  ulong stem_seq[2] = {0};
  ulong stem_depths[2] = { link_depth, link_depth };
  ulong cr_avail[2] = { ULONG_MAX, ULONG_MAX };
  int out_reliable[2] = {0};
  fd_stem_context_t stem[1] = {{
    .mcaches      = stem_mcaches,
    .seqs         = stem_seq,
    .depths       = stem_depths,
    .cr_avail     = cr_avail,
    .out_reliable = out_reliable,
    .cr_decrement_amount = 0UL
  }};

  /* Dummy shred tile consuming net_shred (fd_topo_net_shred_outs
     requires every net_shred link to have a shred consumer) */
  fd_topob_tile( topo, "shred", "wksp", "wksp", cpu_idx, 0, 0, 0 );

  /* Attach links to tile */
  fd_topob_tile_out( topo, "mlx5", 0UL, "net_shred", 0UL );
  fd_topob_tile_in( topo, "shred", 0UL, "wksp", "net_shred", 0UL, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_out( topo, "mlx5", 0UL, "net_netlnk", 0UL );
  fd_topob_tile_in( topo, "mlx5", 0UL, "wksp", "shred_net", 0UL, 0, 1 );

  /* Initialize tile state (assigns frames) */
  fd_net_rx_protos_init( &tile->net, topo, topo_tile );
  unprivileged_init( topo, topo_tile );
  FD_TEST( fd_net_sock_init_ops( &tile->net.sock, &mock_sock_ops )==&tile->net.sock );
  ulong const rx_fill_cnt = rxq_depth-batch_size;

  /* Housekeeping copies the netdev table only after a published
     change (fd_netdev_tbl_refresh). */
  int hk_async_fd[2];
  FD_TEST( !pipe2( hk_async_fd, O_NONBLOCK ) );
  tile->mlx5_ifs[ 0 ].uverbs.async_fd = hk_async_fd[0]; /* nothing to drain */
  fd_netdev_t * eth0_local = fd_netdev_tbl_query( &tile->net.router.netdev_tbl, IF_IDX_ETH0 );
  fd_netdev_t * eth0_share = fd_netdev_tbl_query( netdev_tbl,                   IF_IDX_ETH0 );
  FD_TEST( eth0_local && eth0_share && eth0_local->mtu==0U );
  FD_TEST( tile->netdev_seq==atomic_load( &netdev_tbl->hdr->seqlock ) );
  eth0_local->mtu = 1U;                                     /* unchanged: no copy */
  during_housekeeping( tile );
  FD_TEST( eth0_local->mtu==1U );
  fd_seqlock_write_lock( &netdev_tbl->hdr->seqlock );
  eth0_share->mtu = 1500U;
  eth0_share->oper_status = FD_OPER_STATUS_DOWN;
  fd_seqlock_write_unlock( &netdev_tbl->hdr->seqlock );
  during_housekeeping( tile );
  FD_TEST( eth0_local->mtu==1500U && !tile->tx_up_cnt );
  fd_seqlock_write_lock( &netdev_tbl->hdr->seqlock );
  eth0_share->oper_status = FD_OPER_STATUS_UP;
  fd_seqlock_write_unlock( &netdev_tbl->hdr->seqlock );
  during_housekeeping( tile );
  FD_TEST( tile->tx_up_cnt==1UL && tile->tx_up_ifs[0]==0UL );
  eth0_share->mtu = 0U; eth0_local->mtu = 0U;
  FD_TEST( !close( hk_async_fd[0] ) && !close( hk_async_fd[1] ) );
  tile->net.router.if_virt         = IF_IDX_ETH0;
  tile->net.router.default_address = public_ip4_addr;
  fd_fib4_hop_t hop = { .if_idx=IF_IDX_LO, .ip4_src=FD_IP4_ADDR( 127,0,0,1 ), .rtype=FD_FIB4_RTYPE_LOCAL };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_local, FD_IP4_ADDR( 127,0,0,1 ), 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=IF_IDX_ETH0, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_gw=gw_ip4_addr };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_main, FD_IP4_ADDR( 0,0,0,0 ), 0, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=IF_IDX_ETH0, .rtype=FD_FIB4_RTYPE_BLACKHOLE };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_main, banned_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=IF_IDX_ETH1, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_src=gre_inner_src_ip };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_main, path2_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .rtype=FD_FIB4_RTYPE_THROW };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_main, no_route_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=999U, .rtype=FD_FIB4_RTYPE_UNICAST };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_main, missing_if_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=IF_IDX_ETH0, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_src=site_ip4_addr };
  FD_TEST( fd_fib4_insert( tile->net.router.fib_main, FD_IP4_ADDR( 192,168,1,0 ), 24, 0U, &hop ) );

  /* Verify initial assignment */
  FD_TEST( test_rq_cnt( mock, tile )==rx_fill_cnt );
  FD_TEST( !test_sq_cnt( mock, tile ) );
  FD_TEST( !test_rx_cq_cnt( mock, tile ) );
  FD_TEST( !test_tx_cq_cnt( mock, tile ) );
  FD_TEST( stem_seq[0]==0UL );

  void * metrics_mem = fd_wksp_alloc_laddr( wksp, FD_METRICS_ALIGN, FD_METRICS_FOOTPRINT( 0UL ), WKSP_TAG );
  FD_TEST( fd_metrics_register( fd_metrics_new( metrics_mem, 0UL ) ) );
  metrics_write( tile );
  FD_TEST( FD_MGAUGE_GET( MLX5, RX_BUFFER_FREE )==rx_fill_cnt );
  FD_TEST( FD_MGAUGE_GET( MLX5, RX_BUFFER_USED )==batch_size );
  FD_TEST( FD_MGAUGE_GET( MLX5, TX_BUFFER_FREE )==txq_depth );
  FD_TEST( FD_MGAUGE_GET( MLX5, TX_BUFFER_USED )==0UL );

  /* A partial RX batch remains pending until the configured batch is full. */
  for( ulong i=1UL; i<batch_size; i++ ) {
    rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_ERR, 0UL );
  }
  FD_TEST( test_rq_cnt( mock, tile )==rx_fill_cnt-batch_size+1UL );
  FD_TEST( test_rx_cq_cnt( mock, tile )==batch_size-1U );
  int poll_in     = 1;
  int charge_busy = 0;
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy==!!(batch_size-1U) );
  FD_TEST( test_rq_cnt( mock, tile )==rx_fill_cnt-batch_size+1UL );

  rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_ERR, 0UL );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( test_rq_cnt( mock, tile )==rx_fill_cnt );
  FD_TEST( !tile->net.metrics.rx_pkt_cnt );
  FD_TEST( !tile->net.metrics.rx_bytes_total );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==(ulong)batch_size );
  FD_TEST( !tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_IP_MISMATCH_IDX ] && !tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ] );

  /* No op */
  charge_busy = 0;
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy==0 );

  /* RX packet undersz */
  ulong const rx_malformed_before = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ];
  ulong rx_seq = 0UL;
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, 0UL );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+1UL );

  /* RX packet valid */
  struct {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
  } const rx_pkt_templ = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 28 ),
      .saddr       = FD_IP4_ADDR( 198,51,100,1 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 8 ),
      .net_sport = fd_ushort_bswap( 4321 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    }
  };
  ulong   rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  uchar * rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_eq( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  ulong const rx_sig = rx_link->mcache[ fd_mcache_line_idx( rx_seq, link_depth ) ].sig;
  ulong const expected_rx_sig = fd_disco_netmux_sig( rx_pkt_templ.ip4.saddr, 4321U,
                                                      rx_pkt_templ.ip4.saddr, DST_PROTO_SHRED,
                                                      sizeof(rx_pkt_templ) );
  FD_TEST( rx_sig==expected_rx_sig );
  rx_seq++;

  /* RX bind address accepts only its configured IPv4 destination. */
  ulong const rx_bind_route_fail_before = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_IP_MISMATCH_IDX ];
  tile->net.bind_address = public_ip4_addr;
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( uint, rx_packet+offsetof( __typeof__(rx_pkt_templ), ip4.daddr ), site_ip4_addr );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_IP_MISMATCH_IDX ]==rx_bind_route_fail_before+1UL );

  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( uint, rx_packet+offsetof( __typeof__(rx_pkt_templ), ip4.daddr ), public_ip4_addr );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_eq( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_IP_MISMATCH_IDX ]==rx_bind_route_fail_before+1UL );
  tile->net.bind_address = 0U;
  rx_seq++;

  /* A second port rule can share an output without changing its protocol */
  tile->net.rx_listen_ports[ 1 ] = 9999U;
  tile->net.rx_proto_ids   [ 1 ] = DST_PROTO_GOSSIP;
  tile->net.rx_out_link_idx[ 1 ] = 0UL;
  tile->net.rx_proto_cnt = 2UL;
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( ushort, rx_packet+offsetof( __typeof__(rx_pkt_templ), udp.net_dport ),
            fd_ushort_bswap( 9999 ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_eq( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( fd_disco_netmux_sig_proto( rx_link->mcache[ fd_mcache_line_idx( rx_seq, link_depth ) ].sig )==DST_PROTO_GOSSIP );
  rx_seq++;

  /* GRE RX keeps the receive buffer and moves only the Ethernet header. */
  struct {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t outer_ip4;
    fd_gre_hdr_t gre;
    fd_ip4_hdr_t inner_ip4;
    fd_udp_hdr_t udp;
  } const rx_gre_pkt_templ = {
    .eth = { .net_type=fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .outer_ip4 = {
      .verihl=FD_IP4_VERIHL( 4,5 ), .net_tot_len=fd_ushort_bswap( 52U ),
      .protocol=FD_IP4_HDR_PROTOCOL_GRE, .saddr=gre_outer_dst_ip, .daddr=gre_outer_src_ip
    },
    .gre = {
      .flags_version=FD_GRE_HDR_FLG_VER_BASIC,
      .protocol=fd_ushort_bswap( FD_ETH_HDR_TYPE_IP )
    },
    .inner_ip4 = {
      .verihl=FD_IP4_VERIHL( 4,5 ), .net_tot_len=fd_ushort_bswap( 28U ),
      .protocol=FD_IP4_HDR_PROTOCOL_UDP, .saddr=FD_IP4_ADDR( 198,51,100,2 ),
      .daddr=gre_inner_src_ip
    },
    .udp = {
      .net_len=fd_ushort_bswap( 8U ), .net_sport=fd_ushort_bswap( 4322U ),
      .net_dport=fd_ushort_bswap( SHRED_PORT )
    }
  };
  tile->net.gre_tunnel_ip[0] = gre_outer_dst_ip;
  tile->net.bind_address    = gre_inner_src_ip;
  FD_TEST( rx_gre_pkt_templ.outer_ip4.daddr!=tile->net.bind_address );
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_gre_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_gre_pkt_templ, sizeof(rx_gre_pkt_templ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  fd_frag_meta_t const * gre_mline = rx_link->mcache+fd_mcache_line_idx( rx_seq, link_depth );
  FD_TEST( fd_seq_eq( gre_mline->seq, rx_seq ) );
  FD_TEST( gre_mline->chunk==rx_chunk );
  FD_TEST( gre_mline->ctl==sizeof(fd_ip4_hdr_t)+sizeof(fd_gre_hdr_t) );
  FD_TEST( gre_mline->sz==sizeof(rx_pkt_templ) );
  ulong const expected_gre_sig = fd_disco_netmux_sig( rx_gre_pkt_templ.inner_ip4.saddr, 4322U,
                                                       rx_gre_pkt_templ.inner_ip4.saddr, DST_PROTO_SHRED,
                                                       sizeof(rx_pkt_templ) );
  FD_TEST( gre_mline->sig==expected_gre_sig );
  uchar const * gre_frame = (uchar const *)fd_chunk_to_laddr_const( tile->net.pkt_buf_wksp_base, gre_mline->chunk )+gre_mline->ctl;
  FD_TEST( !memcmp( gre_frame, &rx_gre_pkt_templ.eth, sizeof(fd_eth_hdr_t) ) );
  FD_TEST( !memcmp( gre_frame+sizeof(fd_eth_hdr_t), &rx_gre_pkt_templ.inner_ip4,
                    sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) ) );
  FD_TEST( tile->net.metrics.rx_gre_cnt==1UL );
  rx_seq++;

  /* GRE RX bind address rejects a different inner IPv4 destination. */
  ulong const rx_gre_route_fail_before = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_IP_MISMATCH_IDX ];
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_gre_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_gre_pkt_templ, sizeof(rx_gre_pkt_templ) );
  FD_STORE( uint, rx_packet+offsetof( __typeof__(rx_gre_pkt_templ), inner_ip4.daddr ), site_ip4_addr );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_IP_MISMATCH_IDX ]==rx_gre_route_fail_before+1UL );
  tile->net.bind_address = 0U;

  /* GRE RX rejects an unknown tunnel peer. */
  ulong const rx_gre_invalid_before = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ];
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_gre_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_gre_pkt_templ, sizeof(rx_gre_pkt_templ) );
  ((fd_ip4_hdr_t *)(rx_packet+sizeof(fd_eth_hdr_t)))->saddr = FD_IP4_ADDR( 198,51,100,10 );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ]==rx_gre_invalid_before+1UL );

  /* GRE RX rejects a non-IPv4 GRE payload. */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_gre_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_gre_pkt_templ, sizeof(rx_gre_pkt_templ) );
  ((fd_gre_hdr_t *)(rx_packet+sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)))->protocol =
      fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ]==rx_gre_invalid_before+2UL );

  /* GRE RX ignores GRE when no tunnel is configured. */
  tile->net.gre_tunnel_ip[0] = 0U;
  ulong const rx_gre_ignored_before = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_UNCONFIGURED_IDX ];
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_gre_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_gre_pkt_templ, sizeof(rx_gre_pkt_templ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_UNCONFIGURED_IDX ]==rx_gre_ignored_before+1UL );

  /* RX packet with unknown dst port */
  ulong const rx_route_fail_before = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ];
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( ushort, rx_packet+offsetof( __typeof__(rx_pkt_templ), udp.net_dport ),
            fd_ushort_bswap( 9998 ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ]==rx_route_fail_before+1UL );

  /* RX packet with a port rule that cannot be routed to an output */
  ulong const shred_out_idx = tile->net.rx_out_link_idx[ 0 ];
  tile->net.rx_out_link_idx[ 0 ] = ULONG_MAX;
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  tile->net.rx_out_link_idx[ 0 ] = shred_out_idx;
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ]==rx_route_fail_before+2UL );

  /* RX packet with unsupported IP version */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( uchar, rx_packet+offsetof( __typeof__(rx_pkt_templ), ip4.verihl ),
            FD_IP4_VERIHL( 6,5 ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+2UL );

  /* RX packet with a UDP length smaller than the UDP header */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( ushort, rx_packet+offsetof( __typeof__(rx_pkt_templ), udp.net_len ), fd_ushort_bswap( 7U ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+3UL );

  /* RX packet with a UDP length extending beyond the frame */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( ushort, rx_packet+offsetof( __typeof__(rx_pkt_templ), udp.net_len ), fd_ushort_bswap( 9U ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+4UL );

  /* RX packet whose IPv4 total length is shorter than its UDP datagram */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( ushort, rx_packet+offsetof( __typeof__(rx_pkt_templ), ip4.net_tot_len ), fd_ushort_bswap( 27U ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+5UL );

  /* RX packet whose IPv4 total length extends beyond the frame */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( ushort, rx_packet+offsetof( __typeof__(rx_pkt_templ), ip4.net_tot_len ), fd_ushort_bswap( 29U ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+6UL );

  /* RX packet with a multicast source address */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_pkt_templ, sizeof(rx_pkt_templ) );
  FD_STORE( uint, rx_packet+offsetof( __typeof__(rx_pkt_templ), ip4.saddr ), FD_IP4_ADDR( 224,0,0,1 ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+7UL );

  /* An otherwise valid packet with IPv4 options must be rejected.  Keep
     the UDP header after the options and both lengths consistent so the
     pre-options-policy parser would accept this packet. */
  struct {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    uchar        options[4];
    fd_udp_hdr_t udp;
  } rx_options_pkt = {
    .eth     = rx_pkt_templ.eth,
    .ip4     = rx_pkt_templ.ip4,
    .options = { 1U, 1U, 1U, 1U }, /* NOP options */
    .udp     = rx_pkt_templ.udp
  };
  rx_options_pkt.ip4.verihl      = FD_IP4_VERIHL( 4,6 );
  rx_options_pkt.ip4.net_tot_len = fd_ushort_bswap( sizeof(rx_options_pkt)-sizeof(fd_eth_hdr_t) );
  rx_options_pkt.ip4.check       = fd_ip4_hdr_check( &rx_options_pkt.ip4 );
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_options_pkt) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_options_pkt, sizeof(rx_options_pkt) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+8UL );

  /* RX packet with invalid Ethertype */
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, 64UL ) );
  fd_memset( rx_packet, 0, FD_NET_MTU );
  fd_eth_hdr_t eth_hdr = { .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP ) };
  FD_STORE( fd_eth_hdr_t, rx_packet, eth_hdr );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+9UL );

  /* VLAN RX strips the tag in place in software.  The NIC does not
     strip VLAN tags, so every tagged frame takes this path. */
  struct __attribute__((packed)) {
    fd_eth_hdr_t  eth;
    fd_vlan_tag_t vlan;
    fd_ip4_hdr_t  ip4;
    fd_udp_hdr_t  udp;
  } const rx_vlan_pkt_templ = {
    .eth  = { .net_type=fd_ushort_bswap( FD_ETH_HDR_TYPE_VLAN ) },
    .vlan = { .net_vid=fd_ushort_bswap( 100 ), .net_type=fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .ip4  = rx_pkt_templ.ip4,
    .udp  = rx_pkt_templ.udp
  };
  ulong const rx_vlan_before = tile->net.metrics.rx_vlan_cnt;
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_vlan_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_vlan_pkt_templ, sizeof(rx_vlan_pkt_templ) );
  after_credit( tile, stem, &poll_in, &charge_busy );
  fd_frag_meta_t const * vlan_mline = rx_link->mcache+fd_mcache_line_idx( rx_seq, link_depth );
  FD_TEST( fd_seq_eq( vlan_mline->seq, rx_seq ) );
  FD_TEST( vlan_mline->chunk==rx_chunk );
  FD_TEST( vlan_mline->ctl==sizeof(fd_vlan_tag_t) );
  FD_TEST( vlan_mline->sz==sizeof(rx_pkt_templ) );
  uchar const * vlan_frame = (uchar const *)fd_chunk_to_laddr_const( tile->net.pkt_buf_wksp_base, vlan_mline->chunk )+vlan_mline->ctl;
  FD_TEST( !memcmp( vlan_frame, &rx_pkt_templ, sizeof(rx_pkt_templ) ) );
  FD_TEST( tile->net.metrics.rx_vlan_cnt==rx_vlan_before+1UL );
  rx_seq++;

  /* VLAN RX drops a tag carrying a non-IPv4 Ethertype. */
  rx_chunk  = rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_OK, sizeof(rx_vlan_pkt_templ) );
  rx_packet = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, rx_chunk );
  fd_memcpy( rx_packet, &rx_vlan_pkt_templ, sizeof(rx_vlan_pkt_templ) );
  ((fd_vlan_tag_t *)(rx_packet+sizeof(fd_eth_hdr_t)))->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( rx_link->mcache+rx_seq ), rx_seq ) );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==rx_malformed_before+10UL );
  FD_TEST( tile->net.metrics.rx_vlan_cnt==rx_vlan_before+1UL );

  metrics_write( tile );
  FD_TEST( FD_MCNT_GET( MLX5, VLAN_PKT_RX )==tile->net.metrics.rx_vlan_cnt );

  /* Leave the first completion after the poll budget queued for the next poll. */
  for( ulong i=0UL; i<(ulong)batch_size+1UL; i++ )
    rx_comp_one( mock, tile, FD_MLX5_CQE_OP_RX_ERR, 0UL );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( test_rx_cq_cnt( mock, tile )==1U );
  after_credit( tile, stem, &poll_in, &charge_busy );
  FD_TEST( !test_rx_cq_cnt( mock, tile ) );

  ulong const tx_chunk0 = fd_dcache_compact_chunk0( wksp, tx_link->dcache );
  ulong const tx_wmark  = fd_dcache_compact_wmark( wksp, tx_link->dcache, FD_NET_MTU );
  ulong       tx_seq    = 0UL;
  ulong       tx_chunk  = tx_chunk0;
  ulong tx_drop_before[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_CNT ];
  fd_memcpy( tx_drop_before, tile->net.metrics.tx_drop_cnt, sizeof(tx_drop_before) );
  ulong tx_route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_CNT ];
  fd_memcpy( tx_route_fail_before, tile->net.metrics.tx_slow_path_reason_cnt, sizeof(tx_route_fail_before) );
  ulong const tx_neigh_fail_before = tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ];

  /* TX packet with invalid sig */
  FD_TEST( 1==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, 0U, DST_PROTO_SHRED, 0UL ) ) );

  /* Packets that fail userland routing are accepted for the kernel
     socket fallback, with the routing failure still counted. */

  /* TX packet with non-routable IP */
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, banned_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.tx_route.src_ip==public_ip4_addr );

  /* TX packet with no matching route */
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.tx_route.src_ip==public_ip4_addr );

  /* TX packet whose route names a missing interface */
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, missing_if_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.tx_route.src_ip==public_ip4_addr );

  /* TX packet targeting unsupported interface */
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.tx_route.src_ip==gre_inner_src_ip );

  /* A GRE route without a remote tunnel endpoint is rejected. */
  fd_netdev_t * eth1 = fd_netdev_tbl_query( &tile->net.router.netdev_tbl, IF_IDX_ETH1 );
  FD_TEST( eth1 );
  eth1->dev_type  = ARPHRD_IPGRE;
  eth1->gre_src_ip = gre_outer_src_ip;
  ulong const tx_gre_route_fail_before = tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ];
  FD_TEST( 1==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ]==tx_gre_route_fail_before+1UL );
  eth1->dev_type = ARPHRD_ETHER;

  /* TX packet targeting unknown neighbor */
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, neigh1_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.tx_route.src_ip==site_ip4_addr );
  FD_TEST( tile->net.router.solicit_ip==neigh1_ip4_addr );
  FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ]==
           tx_route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ]+1UL );
  FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_ROUTE_IDX ]==
           tx_route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_ROUTE_IDX ]+1UL );
  FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_INTERFACE_MISSING_IDX ]==
           tx_route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_INTERFACE_MISSING_IDX ]+1UL );
  FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]==
           tx_route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]+1UL );
  FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ]==tx_neigh_fail_before+1UL );

  /* An unroutable outer endpoint is counted once, as NoRoute, and the
     packet is accepted for the socket fallback. */
  eth1->dev_type   = ARPHRD_IPGRE;
  eth1->gre_dst_ip = no_route_ip4_addr;
  ulong const tx_no_route_before = tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ];
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq,
           fd_disco_netmux_sig( 0U, 0, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.use_gre && tile->net.tx_route.routing_failure );
  FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ]==tx_no_route_before+1UL );
  FD_TEST( tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ]==tx_gre_route_fail_before+1UL );
  eth1->gre_dst_ip = 0U;
  eth1->dev_type   = ARPHRD_ETHER;

  /* TX packet targeting resolved neighbor */
  memset( &tile->net.tx_route, 0, sizeof(tile->net.tx_route) );
  ulong tx_sig = fd_disco_netmux_sig( 0U, 0, neigh2_ip4_addr, DST_PROTO_OUTGOING, 0UL );
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq, tx_sig ) );

  /* Exactly one net tile accepts each outgoing packet. */
  ulong const target_tile_id = fd_disco_netmux_sig_hash( tx_sig ) % 2UL;
  tile->net.tile_cnt = 2UL;
  for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
    memset( &tile->net.tx_route, 0, sizeof(tile->net.tx_route) );
    tile->net.kind_id = kind_id;
    FD_TEST( (int)(kind_id!=target_tile_id)==before_frag( tile, 0UL, tx_seq, tx_sig ) );
  }
  tile->net.kind_id  = 0UL;
  tile->net.tile_cnt = 1UL;

  /* TX packet targeting default gateway */
  memset( &tile->net.tx_route, 0, sizeof(tile->net.tx_route) );
  tx_sig = fd_disco_netmux_sig( 0U, 0, FD_IP4_ADDR( 1,1,1,1 ), DST_PROTO_OUTGOING, 0UL );
  ulong * result_cnt  = tile->net.metrics.tx_route_result_cnt;
  ulong   fast_before = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
  ulong   slow_before = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];
  FD_TEST( 0==before_frag( tile, 0UL, tx_seq, tx_sig ) );
  FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before+1UL );
  FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before     );

  /* TX packet with no free buffer is dropped, not routed */
  ulong const tx_no_buffer_before = tile->metrics.tx_no_buffer_cnt;
  uint const full_sq_prod = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod;
  tile->mlx5_ifs[ 0 ].tx_qp.sq_prod = tile->mlx5_ifs[ 0 ].tx_qp.sq_cons+tile->mlx5_ifs[ 0 ].tx_qp.depth;
  FD_TEST( 1==before_frag( tile, 0UL, tx_seq, tx_sig ) );
  tile->mlx5_ifs[ 0 ].tx_qp.sq_prod = full_sq_prod;
  FD_TEST( tile->metrics.tx_no_buffer_cnt==tx_no_buffer_before+1UL );
  FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before+1UL );
  uchar * tx_packet = fd_chunk_to_laddr( wksp, tx_chunk );
  struct {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[2];
  } const tx_pkt_templ = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 30 ),
      .daddr       = FD_IP4_ADDR( 1,1,1,1 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 10 ),
      .net_sport = fd_ushort_bswap( 1 ),
      .net_dport = fd_ushort_bswap( 2 )
    },
    .data = { 0x11, 0x22 }
  };

  tile->if_cnt = 2UL;
  tile->mlx5_ifs[1].if_idx = IF_IDX_ETH1;
  fd_mlx5_sq_wqe_t      wqe1;
  fd_mlx5_qp_control_t  control1 = {0};
  ulong doorbell1 = 0UL;
  uint  frame_sz1 = 0U;
  uint  chunk1    = (uint)tile->net.pkt_buf_wmark;
  tile->mlx5_ifs[1].lkey = MR_LKEY+1U;
  tile->mlx5_ifs[1].tx_qp = (fd_mlx5_tx_qp_t) {
    .depth=1U, .sq=&wqe1, .control=&control1, .sq_doorbell=(volatile uchar *)&doorbell1,
    .sq_wqe_buf_chunk=&chunk1, .sq_wqe_frame_sz=&frame_sz1
  };
  eth1->oper_status = FD_OPER_STATUS_UP;
  fd_mlx5_tile_refresh_tx_ifs( tile );
  uint selected = 0U;
  for( ushort port=1; port<=32; port++ ) {
    ulong sig = fd_disco_netmux_sig( 0U, port, neigh2_ip4_addr, DST_PROTO_OUTGOING, 0UL );
    FD_TEST( !before_frag( tile, 0UL, tx_seq, sig ) && tile->tx_if_idx<2UL );
    selected |= 1U<<tile->tx_if_idx;
  }
  FD_TEST( selected==3U );
  eth0_local->oper_status = FD_OPER_STATUS_DOWN;
  fd_mlx5_tile_refresh_tx_ifs( tile );
  FD_TEST( !before_frag( tile, 0UL, tx_seq, tx_sig ) && tile->tx_if_idx==1UL );
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  FD_TEST( !memcmp( fd_chunk_to_laddr( wksp, chunk1 ), tx_packet, sizeof(tx_pkt_templ) ) );
  after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );
  FD_TEST( tile->mlx5_ifs[1].tx_qp.sq_posted==1U && tile->mlx5_ifs[0].tx_qp.sq_prod==full_sq_prod );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, wqe1.bytes+36 ) )==tile->mlx5_ifs[1].lkey );
  FD_TEST( fd_ulong_bswap( FD_LOAD( ulong, wqe1.bytes+40 ) )==((ulong)chunk1<<FD_CHUNK_LG_SZ) );
  eth1->oper_status = FD_OPER_STATUS_DOWN;
  fd_mlx5_tile_refresh_tx_ifs( tile );
  ulong no_link_before = tile->metrics.tx_no_link_cnt;
  FD_TEST( before_frag( tile, 0UL, tx_seq, tx_sig ) && tile->metrics.tx_no_link_cnt==no_link_before+1UL );
  FD_TEST( !before_frag( tile, 0UL, tx_seq, fd_disco_netmux_sig( 0U, 0, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.routing_failure && tile->tx_if_idx==0UL );
  FD_TEST( !before_frag( tile, 0UL, tx_seq, fd_disco_netmux_sig( 0U, 0, FD_IP4_ADDR( 127,0,0,1 ), DST_PROTO_OUTGOING, 0UL ) ) );
  FD_TEST( tile->net.tx_route.use_loopback && tile->tx_if_idx==0UL );
  tile->if_cnt = 1UL;
  eth0_local->oper_status = FD_OPER_STATUS_UP;
  fd_mlx5_tile_refresh_tx_ifs( tile );
  FD_TEST( !before_frag( tile, 0UL, tx_seq, tx_sig ) );

  ulong const tx_invalid_before = tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ];

  /* TX packet with a non-IPv4 EtherType */
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  ((fd_eth_hdr_t *)tx_packet)->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  FD_EXPECT_LOG_CRIT( after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem ) );

  /* TX packet smaller than the Ethernet and IPv4 headers */
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  FD_EXPECT_LOG_ERR( during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk,
                                  sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)-1UL, 1UL ) );

  /* TX packet with a non-IPv4 version */
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  ((fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t)))->verihl = FD_IP4_VERIHL( 6,5 );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );

  /* TX packet with an IPv4 header shorter than the base header */
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  ((fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t)))->verihl = FD_IP4_VERIHL( 4,4 );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );

  /* TX packet with an IPv4 header extending beyond the frame */
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  ((fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t)))->verihl = FD_IP4_VERIHL( 4,15 );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );

  /* TX packet larger than the XDP frame limit */
  fd_memset( tx_packet, 0, FD_ETH_PAYLOAD_MAX+1UL );
  FD_EXPECT_LOG_ERR( during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, FD_ETH_PAYLOAD_MAX+1UL, 1UL ) );

  FD_TEST( tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ]==tx_invalid_before+3UL );
  FD_TEST( !test_sq_cnt( mock, tile ) );

  /* TX packet with no usable source address */
  uint const tx_src_ip = tile->net.tx_route.src_ip;
  tile->net.tx_route.src_ip = 0U;
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );
  tile->net.tx_route.src_ip = tx_src_ip;
  FD_TEST( tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOURCE_IP_MISSING_IDX ]==
           tx_drop_before[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOURCE_IP_MISSING_IDX ]+1UL );
  FD_TEST( !test_sq_cnt( mock, tile ) );

  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, sizeof(tx_pkt_templ), 1UL );
  after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );
  charge_busy = 0;
  if( batch_size>1U ) {
    FD_TEST( !test_sq_cnt( mock, tile ) );
    tile->mlx5_ifs[ 0 ].tx_qp.sq_flush_deadline_ticks = LONG_MAX;
    before_credit( tile, stem, &charge_busy );
    FD_TEST( !test_sq_cnt( mock, tile ) );
    tile->mlx5_ifs[ 0 ].tx_qp.sq_flush_deadline_ticks = fd_tickcount()-1L;
    before_credit( tile, stem, &charge_busy );
    FD_TEST( charge_busy );
  }
  FD_TEST( test_sq_cnt( mock, tile )==1U );
  uint const sq_wqe_idx = mock->sq_nic_cons & (tile->mlx5_ifs[ 0 ].tx_qp.depth-1U);
  fd_mlx5_sq_wqe_t const * sq_wqe = tile->mlx5_ifs[ 0 ].tx_qp.sq+sq_wqe_idx;
  uint const tx_wr_chunk = fd_mlx5_tile_tx_chunk( tile, mock->sq_nic_cons );
  uchar * tx_frame = fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, tx_wr_chunk );
  FD_TEST( 0==memcmp( tx_frame+0, "\xff\x23\x45\x67\x89\xab", 6 ) ); // eth.dst
  FD_TEST( 0==memcmp( tx_frame+6, "\x00\x00\x00\x00\x00\x00", 6 ) ); // eth.src
  FD_TEST( fd_ushort_bswap( FD_LOAD( ushort, tx_frame+12 ) )==FD_ETH_HDR_TYPE_IP ); // eth.net_type
  FD_TEST( FD_LOAD( uchar, tx_frame+14 )==FD_IP4_VERIHL( 4, 5 )   ); // ip4.verihl
  FD_TEST( FD_LOAD( uchar, tx_frame+23 )==FD_IP4_HDR_PROTOCOL_UDP ); // ip4.protocol
  FD_TEST( FD_LOAD( uint,  tx_frame+26 )==public_ip4_addr         ); // ip4.saddr
  FD_TEST( FD_LOAD( uint,  tx_frame+30 )==FD_IP4_ADDR( 1,1,1,1 )  ); // ip4.daddr
  FD_TEST( fd_ip4_hdr_check( tx_frame+14 )==0 );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, sq_wqe->bytes+32 ) )==sizeof(tx_pkt_templ) );
  FD_TEST( fd_uint_bswap( FD_LOAD( uint, sq_wqe->bytes+36 ) )==tile->mlx5_ifs[ 0 ].lkey );
  FD_TEST( fd_ulong_bswap( FD_LOAD( ulong, sq_wqe->bytes+40 ) )==((ulong)tx_wr_chunk<<FD_CHUNK_LG_SZ) );
  tx_chunk = fd_dcache_compact_next( tx_chunk, sizeof(tx_pkt_templ), tx_chunk0, tx_wmark );
  tx_packet = fd_chunk_to_laddr( wksp, tx_chunk );
  ulong const tx_pkt_before   = tile->net.metrics.tx_pkt_cnt;
  ulong const tx_bytes_before = tile->net.metrics.tx_bytes_total;
  tx_comp_batch( mock, tile, FD_MLX5_CQE_OP_TX_OK );
  charge_busy = 0;
  before_credit( tile, stem, &charge_busy );
  FD_TEST( tile->net.metrics.tx_pkt_cnt==tx_pkt_before+1UL );
  FD_TEST( tile->net.metrics.tx_bytes_total==tx_bytes_before+sizeof(tx_pkt_templ) );

  /* Full TX batches ring immediately, and only the last WQE requests a CQE. */
  ulong expected_tx_bytes = 0UL;
  for( ulong i=0UL; i<(ulong)batch_size; i++ ) {
    fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
    fd_memset( tx_packet+sizeof(tx_pkt_templ), 0, i );
    ulong const tx_sz = sizeof(tx_pkt_templ)+i;
    during_frag( tile, 0UL, tx_seq, tx_sig, tx_chunk, tx_sz, 1UL );
    after_frag( tile, 0UL, tx_seq, tx_sig, tx_sz, 0UL, 0UL, stem );
    expected_tx_bytes += tx_sz;
  }
  FD_TEST( test_sq_cnt( mock, tile )==batch_size );
  uint const batch_first = mock->sq_nic_cons;
  for( uint i=0U; i<batch_size; i++ ) {
    fd_mlx5_sq_wqe_t const * batch_wqe = tile->mlx5_ifs[ 0 ].tx_qp.sq+((batch_first+i) & (tile->mlx5_ifs[ 0 ].tx_qp.depth-1U));
    FD_TEST( batch_wqe->bytes[ 11 ]==(i==batch_size-1U ? FD_MLX5_SQ_REQUEST_CQE : 0U) );
  }

  tx_comp_batch( mock, tile, FD_MLX5_CQE_OP_TX_OK );
  charge_busy = 0;
  before_credit( tile, stem, &charge_busy );
  FD_TEST( charge_busy );
  FD_TEST( !test_tx_cq_cnt( mock, tile ) );
  FD_TEST( tile->net.metrics.tx_pkt_cnt==tx_pkt_before+(ulong)batch_size+1UL );
  FD_TEST( tile->net.metrics.tx_bytes_total==tx_bytes_before+sizeof(tx_pkt_templ)+expected_tx_bytes );

  /* GRE TX preserves the inner packet and prepends the outer IPv4 and GRE headers. */
  eth1->dev_type   = ARPHRD_IPGRE;
  eth1->gre_src_ip = gre_outer_src_ip;
  eth1->gre_dst_ip = gre_outer_dst_ip;
  ulong const gre_tx_sig = fd_disco_netmux_sig( 0U, 0U, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL );
  FD_TEST( before_frag( tile, 0UL, tx_seq, gre_tx_sig )==0 );
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  ((fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t)))->daddr = path2_ip4_addr;
  ulong const tx_gre_before = tile->net.metrics.tx_gre_cnt;

  /* Reject an inner IPv4 length that does not match the frame. */
  ulong const gre_invalid_before = tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ];
  uint const gre_sq_prod_before = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod;
  ((fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t)))->net_tot_len = fd_ushort_bswap( 31U );
  during_frag( tile, 0UL, tx_seq, gre_tx_sig, tx_chunk, sizeof(tx_pkt_templ), 0UL );
  after_frag( tile, 0UL, tx_seq, gre_tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );
  FD_TEST( tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ]==gre_invalid_before+1UL );
  FD_TEST( tile->mlx5_ifs[ 0 ].tx_qp.sq_prod==gre_sq_prod_before );
  ((fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t)))->net_tot_len = tx_pkt_templ.ip4.net_tot_len;

  during_frag( tile, 0UL, tx_seq, gre_tx_sig, tx_chunk, sizeof(tx_pkt_templ), 0UL );
  after_frag( tile, 0UL, tx_seq, gre_tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );
  FD_TEST( tile->net.metrics.tx_gre_cnt==tx_gre_before+1UL );
  fd_mlx5_tile_sq_flush( &tile->mlx5_ifs[ tile->tx_if_idx ] );
  FD_TEST( test_sq_cnt( mock, tile )==1U );

  uint const gre_wqe_counter = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod-1U;
  uint const gre_tx_chunk = fd_mlx5_tile_tx_chunk( tile, gre_wqe_counter );
  uchar const * gre_tx_frame = fd_chunk_to_laddr_const( tile->net.pkt_buf_wksp_base, gre_tx_chunk );
  fd_eth_hdr_t const * gre_tx_eth = (fd_eth_hdr_t const *)gre_tx_frame;
  fd_ip4_hdr_t const * gre_tx_outer = (fd_ip4_hdr_t const *)(gre_tx_eth+1);
  fd_gre_hdr_t const * gre_tx_hdr = (fd_gre_hdr_t const *)(gre_tx_outer+1);
  fd_ip4_hdr_t const * gre_tx_inner = (fd_ip4_hdr_t const *)(gre_tx_hdr+1);
  FD_TEST( !memcmp( gre_tx_eth->dst, "\xff\x23\x45\x67\x89\xab", 6UL ) );
  FD_TEST( gre_tx_outer->protocol==FD_IP4_HDR_PROTOCOL_GRE );
  FD_TEST( gre_tx_outer->saddr==gre_outer_src_ip && gre_tx_outer->daddr==gre_outer_dst_ip );
  FD_TEST( gre_tx_hdr->flags_version==FD_GRE_HDR_FLG_VER_BASIC );
  FD_TEST( gre_tx_hdr->protocol==fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
  FD_TEST( gre_tx_inner->saddr==gre_inner_src_ip && gre_tx_inner->daddr==path2_ip4_addr );
  tx_comp_batch( mock, tile, FD_MLX5_CQE_OP_TX_OK );
  charge_busy = 0;
  before_credit( tile, stem, &charge_busy );
  FD_TEST( charge_busy );

  eth1->dev_type = ARPHRD_ETHER;
  FD_TEST( before_frag( tile, 0UL, tx_seq, tx_sig )==0 );

  /* A failed TX submission is fatal. */
  uint const sq_prod = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod;
  tile->mlx5_ifs[ 0 ].tx_qp.sq_prod = tile->mlx5_ifs[ 0 ].tx_qp.sq_cons+tile->mlx5_ifs[ 0 ].tx_qp.depth;
  uint const full_sq_chunk = fd_mlx5_tile_tx_chunk( tile, tile->mlx5_ifs[ 0 ].tx_qp.sq_prod );
  fd_memcpy( fd_chunk_to_laddr( tile->net.pkt_buf_wksp_base, full_sq_chunk ), &tx_pkt_templ, sizeof(tx_pkt_templ) );
  FD_EXPECT_LOG_ERR( after_frag( tile, 0UL, tx_seq, tx_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem ) );
  tile->mlx5_ifs[ 0 ].tx_qp.sq_prod = sq_prod;

  /* Another local bind address uses the kernel without submitting a WQE. */
  ulong loopback_sig = 0UL;
  for( ushort port=1U; ; port++ ) {
    loopback_sig = fd_disco_netmux_sig( 0U, port, FD_IP4_ADDR( 127,0,0,1 ), DST_PROTO_OUTGOING, 0UL );
    if( fd_disco_netmux_sig_hash( loopback_sig )%2UL==1UL ) break;
  }
  tile->net.bind_address = public_ip4_addr;

  /* Loopback still targets tile 0 when the hash selects tile 1. */
  tile->net.tile_cnt = 2UL;
  tile->net.kind_id  = 1UL;
  FD_TEST( before_frag( tile, 0UL, tx_seq, loopback_sig )==1 );
  tile->net.kind_id = 0UL;
  FD_TEST( before_frag( tile, 0UL, tx_seq, loopback_sig )==0 );
  tile->net.tile_cnt = 1UL;
  FD_TEST( tile->net.tx_route.use_loopback );
  fd_memcpy( tx_packet, &tx_pkt_templ, sizeof(tx_pkt_templ) );
  fd_ip4_hdr_t * loopback_ip4 = (fd_ip4_hdr_t *)(tx_packet+sizeof(fd_eth_hdr_t));
  fd_udp_hdr_t * loopback_udp = (fd_udp_hdr_t *)(loopback_ip4+1);
  loopback_ip4->daddr = FD_IP4_ADDR( 127,0,0,1 );
  loopback_udp->net_sport = fd_ushort_bswap( 4321U );
  loopback_udp->net_dport = fd_ushort_bswap( SHRED_PORT );

  uint const loopback_sq_idx = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod & (tile->mlx5_ifs[ 0 ].tx_qp.depth-1U);
  uint const loopback_tx_chunk = tile->mlx5_ifs[ 0 ].tx_qp.sq_wqe_buf_chunk[ loopback_sq_idx ];
  fd_frag_meta_t * loopback_mline = rx_link->mcache+fd_mcache_line_idx( rx_seq, link_depth );
  uint const loopback_wq_cnt = test_sq_cnt( mock, tile );
  ulong const loopback_route_fail_cnt = tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ];
  ulong const loopback_rx_pkt_cnt = tile->net.metrics.rx_pkt_cnt;
  ulong const loopback_tx_pkt_cnt = tile->net.metrics.tx_pkt_cnt;
  during_frag( tile, 0UL, tx_seq, loopback_sig, tx_chunk, sizeof(tx_pkt_templ), 0UL );
  after_frag( tile, 0UL, tx_seq, loopback_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );

  FD_TEST( tile->net.metrics.rx_pkt_cnt==loopback_rx_pkt_cnt );
  FD_TEST( tile->net.metrics.tx_pkt_cnt==loopback_tx_pkt_cnt );
  FD_TEST( tile->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ]==loopback_route_fail_cnt );
  FD_TEST( fd_seq_ne( fd_frag_meta_seq_query( loopback_mline ), rx_seq ) );
  FD_TEST( tile->mlx5_ifs[ 0 ].tx_qp.sq_wqe_buf_chunk[ loopback_sq_idx ]==loopback_tx_chunk );

  tile->net.bind_address = FD_IP4_ADDR( 127,0,0,1 );
  FD_TEST( before_frag( tile, 0UL, tx_seq, loopback_sig )==0 );
  uint const loopback_freed_chunk = loopback_mline->chunk;
  during_frag( tile, 0UL, tx_seq, loopback_sig, tx_chunk, sizeof(tx_pkt_templ), 0UL );
  after_frag( tile, 0UL, tx_seq, loopback_sig, sizeof(tx_pkt_templ), 0UL, 0UL, stem );

  FD_TEST( test_sq_cnt( mock, tile )==loopback_wq_cnt );
  FD_TEST( tile->net.metrics.rx_pkt_cnt==loopback_rx_pkt_cnt+1UL );
  FD_TEST( tile->net.metrics.tx_pkt_cnt==loopback_tx_pkt_cnt+1UL );
  FD_TEST( loopback_mline->chunk==loopback_tx_chunk );
  FD_TEST( tile->mlx5_ifs[ 0 ].tx_qp.sq_wqe_buf_chunk[ loopback_sq_idx ]==loopback_freed_chunk );
  FD_TEST( fd_disco_netmux_sig_ip( loopback_mline->sig )==FD_IP4_ADDR( 127,0,0,1 ) );
  FD_TEST( fd_disco_netmux_sig_proto( loopback_mline->sig )==DST_PROTO_SHRED );
  uchar const * loopback_frame = fd_chunk_to_laddr_const( tile->net.pkt_buf_wksp_base, loopback_mline->chunk );
  FD_TEST( !memcmp( loopback_frame, "\0\0\0\0\0\0\0\0\0\0\0\0", 12UL ) );
  FD_TEST( ((fd_ip4_hdr_t const *)(loopback_frame+sizeof(fd_eth_hdr_t)))->saddr==FD_IP4_ADDR( 127,0,0,1 ) );
  tile->net.bind_address = 0U;
  rx_seq++;

  /* Packets that fail userland routing are sent on net.sock and counted
     as transmitted.  Each case exercises a different failure path. */
  {
    struct { uint dst_ip; uint src_ip; } const cases[] = {
      { no_route_ip4_addr,   public_ip4_addr  }, /* no route         */
      { banned_ip4_addr,     public_ip4_addr  }, /* unsupported type */
      { missing_if_ip4_addr, public_ip4_addr  }, /* missing iface    */
      { path2_ip4_addr,      gre_inner_src_ip }, /* iface!=if_virt   */
      { neigh1_ip4_addr,     site_ip4_addr    }, /* neighbor miss    */
    };
    for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
      ulong * drop_cnt         = tile->net.metrics.tx_drop_cnt;
      ulong * result_cnt       = tile->net.metrics.tx_route_result_cnt;
      ulong   pkt_before       = tile->net.metrics.tx_pkt_cnt;
      ulong   bytes_before     = tile->net.metrics.tx_bytes_total;
      ulong   sock_before      = tile->net.metrics.tx_slow_path_submit_cnt;
      ulong   sock_fail_before = drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ];
      ulong   fast_before      = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
      ulong   slow_before      = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];

      ulong pkt_sz = send_fallback_pkt( tile, mock, stem, &tx_seq, &tx_chunk,
                                        cases[ i ].dst_ip, cases[ i ].src_ip, /*send_fail=*/0 );

      FD_TEST( tile->net.metrics.tx_pkt_cnt             ==pkt_before+1UL      );
      FD_TEST( tile->net.metrics.tx_bytes_total         ==bytes_before+pkt_sz );
      FD_TEST( tile->net.metrics.tx_slow_path_submit_cnt==sock_before+1UL     );
      FD_TEST( drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ]==sock_fail_before );
      FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before     );
      FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before+1UL );
    }
    /* The neighbor miss still requests a solicitation */
    FD_TEST( tile->net.router.solicit_ip==neigh1_ip4_addr );
  }

  /* A failed socket send is counted as a SocketSendFailure drop, and no
     success metrics are counted. */
  {
    ulong * drop_cnt         = tile->net.metrics.tx_drop_cnt;
    ulong   pkt_before       = tile->net.metrics.tx_pkt_cnt;
    ulong   bytes_before     = tile->net.metrics.tx_bytes_total;
    ulong   sock_before      = tile->net.metrics.tx_slow_path_submit_cnt;
    ulong   sock_fail_before = drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ];
    ulong   slow_before      = tile->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];

    send_fallback_pkt( tile, mock, stem, &tx_seq, &tx_chunk,
                       no_route_ip4_addr, public_ip4_addr, /*send_fail=*/1 );

    FD_TEST( tile->net.metrics.tx_pkt_cnt             ==pkt_before   );
    FD_TEST( tile->net.metrics.tx_bytes_total         ==bytes_before );
    FD_TEST( tile->net.metrics.tx_slow_path_submit_cnt==sock_before  );
    FD_TEST( drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ]==sock_fail_before+1UL );
    /* Routed to the slow path even though the send then failed */
    FD_TEST( tile->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before+1UL );
  }

  /* Fallback packets share the SQ buffer accounting, so they are
     dropped when no SQ WQE is available. */
  {
    ulong const fb_no_buffer_before = tile->metrics.tx_no_buffer_cnt;
    uint  const fb_sq_prod          = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod;
    tile->mlx5_ifs[ 0 ].tx_qp.sq_prod = tile->mlx5_ifs[ 0 ].tx_qp.sq_cons+tile->mlx5_ifs[ 0 ].tx_qp.depth;
    FD_TEST( 1==before_frag( tile, 0UL, tx_seq,
             fd_disco_netmux_sig( 0U, SHRED_PORT, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
    tile->mlx5_ifs[ 0 ].tx_qp.sq_prod = fb_sq_prod;
    FD_TEST( tile->metrics.tx_no_buffer_cnt==fb_no_buffer_before+1UL );
  }

  /* Only the hash-target tile accepts a fallback packet. */
  {
    ulong const fb_sig    = fd_disco_netmux_sig( 0U, SHRED_PORT, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL );
    ulong const fb_target = fd_disco_netmux_sig_hash( fb_sig ) % 2UL;
    tile->net.tile_cnt = 2UL;
    for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
      tile->net.kind_id = kind_id;
      FD_TEST( (int)(kind_id!=fb_target)==before_frag( tile, 0UL, tx_seq, fb_sig ) );
    }
    tile->net.kind_id  = 0UL;
    tile->net.tile_cnt = 1UL;
  }

  /* A fallback packet owned by a nonzero tile counts its routing
     failure once: tile 0 probes for loopback without counting. */
  {
    ulong fb_sig = fd_disco_netmux_sig( 0U, SHRED_PORT, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL );
    for( ushort port=SHRED_PORT; 0UL==fd_disco_netmux_sig_hash( fb_sig )%2UL; port++ ) {
      FD_TEST( port<SHRED_PORT+1000U );
      fb_sig = fd_disco_netmux_sig( 0U, port, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL );
    }

    ulong route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_CNT ];
    fd_memcpy( route_fail_before, tile->net.metrics.tx_slow_path_reason_cnt, sizeof(route_fail_before) );
    ulong const neigh_fail_before = tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ];

    tile->net.tile_cnt = 2UL;
    tile->net.kind_id  = 0UL;
    FD_TEST( 1==before_frag( tile, 0UL, tx_seq, fb_sig ) );
    FD_TEST( 0==memcmp( route_fail_before, tile->net.metrics.tx_slow_path_reason_cnt, sizeof(route_fail_before) ) );
    FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ]==neigh_fail_before );

    tile->net.kind_id  = 1UL;
    FD_TEST( 0==before_frag( tile, 0UL, tx_seq, fb_sig ) );
    route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ]++;
    FD_TEST( 0==memcmp( route_fail_before, tile->net.metrics.tx_slow_path_reason_cnt, sizeof(route_fail_before) ) );
    FD_TEST( tile->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ]==neigh_fail_before );

    tile->net.kind_id  = 0UL;
    tile->net.tile_cnt = 1UL;
  }

  /* A GRE route whose outer endpoint fails routing is encapsulated in
     userland and sent on net.sock to the outer endpoint.  The outer
     source is the GRE device's source, else the fallback source of the
     failed outer route (here the default address). */
  {
    fd_netdev_t * gre_dev = fd_netdev_tbl_query( &tile->net.router.netdev_tbl, IF_IDX_ETH1 );
    gre_dev->dev_type   = ARPHRD_IPGRE;
    gre_dev->gre_dst_ip = no_route_ip4_addr;

    struct { uint gre_src_ip; uint exp_outer_src_ip; } const cases[] = {
      { FD_IP4_ADDR( 203,0,113,90 ), FD_IP4_ADDR( 203,0,113,90 ) }, /* device source  */
      { 0U,                          public_ip4_addr             }, /* default source */
    };
    for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
      gre_dev->gre_src_ip = cases[ i ].gre_src_ip;

      struct __attribute__((packed)) {
        fd_eth_hdr_t eth;
        fd_ip4_hdr_t ip4;
        fd_udp_hdr_t udp;
        uchar        data[2];
      } const inner_pkt = {
        .eth = { .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
        .ip4 = {
          .verihl      = FD_IP4_VERIHL( 4, 5 ),
          .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
          .net_tot_len = fd_ushort_bswap( 30 ),
          .daddr       = path2_ip4_addr
        },
        .udp  = { .net_len = fd_ushort_bswap( 10 ), .net_dport = fd_ushort_bswap( SHRED_PORT ) },
        .data = { 0x11, 0x22 }
      };
      ulong const inner_sz    = sizeof(inner_pkt);
      ulong const inner_ip_sz = inner_sz-sizeof(fd_eth_hdr_t);

      ulong const gre_before  = tile->net.metrics.tx_gre_cnt;
      ulong const sock_before = tile->net.metrics.tx_slow_path_submit_cnt;
      ulong const pkt_before  = tile->net.metrics.tx_pkt_cnt;
      uint  const sq_before   = tile->mlx5_ifs[ 0 ].tx_qp.sq_prod;
      uint  const wq_before   = test_sq_cnt( mock, tile );
      uchar const * frame     = fd_chunk_to_laddr_const( tile->net.pkt_buf_wksp_base,
                                                         fd_mlx5_tile_tx_chunk( tile, sq_before ) );
      memset( &mock_sock, 0, sizeof(mock_sock) );

      ulong const sig = fd_disco_netmux_sig( 0U, SHRED_PORT, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL );
      FD_TEST( 0==before_frag( tile, 0UL, tx_seq, sig ) );
      FD_TEST( tile->net.tx_route.use_gre && tile->net.tx_route.routing_failure );
      fd_memcpy( fd_chunk_to_laddr( wksp, tx_chunk ), &inner_pkt, inner_sz );
      during_frag( tile, 0UL, tx_seq, sig, tx_chunk, inner_sz, 0UL );
      after_frag ( tile, 0UL, tx_seq, sig, inner_sz, 0UL, 0UL, stem );

      /* Sent once: outer IPv4 + GRE + inner, to the tunnel endpoint */
      ulong const outer_ip_sz = sizeof(fd_ip4_hdr_t)+sizeof(fd_gre_hdr_t)+inner_ip_sz;
      FD_TEST( mock_sock.sendto_cnt==1UL );
      FD_TEST( mock_sock.buf==frame+sizeof(fd_eth_hdr_t) );
      FD_TEST( mock_sock.len==outer_ip_sz );
      FD_TEST( mock_sock.flags==MSG_DONTWAIT );
      FD_TEST( mock_sock.addr.sin_addr.s_addr==no_route_ip4_addr );

      fd_ip4_hdr_t const * outer = (fd_ip4_hdr_t const *)mock_sock.buf;
      fd_gre_hdr_t const * gre   = (fd_gre_hdr_t const *)(outer+1);
      fd_ip4_hdr_t const * inner = (fd_ip4_hdr_t const *)(gre+1);
      FD_TEST( outer->protocol==FD_IP4_HDR_PROTOCOL_GRE );
      FD_TEST( outer->saddr==cases[ i ].exp_outer_src_ip );
      FD_TEST( outer->daddr==no_route_ip4_addr );
      FD_TEST( fd_ushort_bswap( outer->net_tot_len )==outer_ip_sz );
      FD_TEST( fd_ip4_hdr_check( outer )==0 );
      FD_TEST( gre->flags_version==FD_GRE_HDR_FLG_VER_BASIC );
      FD_TEST( gre->protocol==fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
      FD_TEST( inner->saddr==gre_inner_src_ip && inner->daddr==path2_ip4_addr );
      FD_TEST( fd_ip4_hdr_check( inner )==0 );

      /* Nothing was submitted to the SQ */
      FD_TEST( tile->mlx5_ifs[ 0 ].tx_qp.sq_prod==sq_before );
      FD_TEST( test_sq_cnt( mock, tile )==wq_before );

      FD_TEST( tile->net.metrics.tx_gre_cnt             ==gre_before+1UL  );
      FD_TEST( tile->net.metrics.tx_slow_path_submit_cnt==sock_before+1UL );
      FD_TEST( tile->net.metrics.tx_pkt_cnt             ==pkt_before+1UL  );

      tx_seq++;
      tx_chunk = fd_dcache_compact_next( tx_chunk, inner_sz, tx_chunk0, tx_wmark );
    }

    /* A nested tunnel (outer route is itself GRE) is still dropped. */
    ulong const nested_before = tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ];
    gre_dev->gre_src_ip = gre_outer_src_ip;
    gre_dev->gre_dst_ip = path2_ip4_addr;
    FD_TEST( 1==before_frag( tile, 0UL, tx_seq,
             fd_disco_netmux_sig( 0U, SHRED_PORT, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
    FD_TEST( tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ]==nested_before+1UL );

    gre_dev->gre_src_ip = 0U;
    gre_dev->gre_dst_ip = 0U;
    gre_dev->dev_type   = ARPHRD_ETHER;
  }

  metrics_write( tile );
  FD_TEST( FD_MCNT_GET( MLX5, PKT_TX_SLOW_PATH_SUBMITTED )==tile->net.metrics.tx_slow_path_submit_cnt );
  FD_TEST( FD_MCNT_GET( MLX5, GRE_PKT_TX_SUBMITTED       )==tile->net.metrics.tx_gre_cnt              );
  FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_MLX5_PKT_TX_ROUTED_SLOW_PATH_OFF ]==
           tile->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ] );
  FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_MLX5_PKT_TX_ROUTED_FAST_PATH_OFF ]==
           tile->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ] );
  FD_TEST( tile->net.metrics.tx_slow_path_submit_cnt==7UL );
  FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_MLX5_PKT_TX_DROPPED_SOCKET_SEND_FAILURE_OFF ]==
           tile->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ] );

  /* Clean up */
  fd_wksp_free_laddr( metrics_mem );
  fd_wksp_free_laddr( tile );
  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
