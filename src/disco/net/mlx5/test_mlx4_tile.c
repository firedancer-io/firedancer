#define _DEFAULT_SOURCE

/* test_mlx4_tile.c tests the ConnectX-3 / ConnectX-3 Pro (mlx4) backend
   inside the unified mlx5 tile: queue layout, RX/TX CQE & WQE rings,
   CQ arming, private-buffer DONT_TRAP GRE pre-filtering and refill,
   full-SQ loopback decoupling, uverbs validation, and optional live
   hardware probe. */

#define FD_TILE_TEST 1
#include "fd_mlx5_tile.c"
#include "fd_mlx_uverbs.h"
#include "../fd_net_tile.h"
#include "../../topo/fd_topob.h"
#include "../../../waltz/mib/fd_netdev_tbl.h"
#include "../../../waltz/neigh/fd_neigh4_map.h"
#include "../../../waltz/ip/fd_fib4.h"

#include <errno.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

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
    FD_TEST( waitpid( pid, &status, 0 )==pid );         \
    FD_TEST( WIFEXITED( status ) );                     \
    FD_TEST( WEXITSTATUS( status )==1 );                \
  } while(0)

#define WKSP_TAG 1UL
#define WKSP_SZ  (32UL<<20)
#define MR_LKEY  0x12345678U

static void
mock_push_cqe( fd_mlx5_cq_t * cq,
               uint           prod_idx,
               uint           qpn,
               uint           wqe_idx,
               uint           byte_cnt,
               int            is_send,
               int            is_err,
               uchar          syndrome,
               uchar          badfcs_enc,
               uint           qpn_hi_bits ) {
  uint const  mask      = cq->depth - 1U;
  uchar const owner_bit = (prod_idx & cq->depth) ? FD_MLX4_CQE_OWNER_MASK : 0U;
  fd_mlx4_hw_cqe64_t * cqe = (fd_mlx4_hw_cqe64_t *)(cq->entries + (prod_idx & mask));
  fd_memset( cqe, 0, sizeof(*cqe) );

  if( !is_err ) {
    cqe->vlan_my_qpn     = fd_uint_bswap( (qpn & FD_MLX4_CQE_QPN_MASK) | (qpn_hi_bits & ~FD_MLX4_CQE_QPN_MASK) );
    cqe->badfcs_enc      = badfcs_enc;
    cqe->byte_cnt        = fd_uint_bswap( byte_cnt );
    cqe->wqe_index       = fd_ushort_bswap( (ushort)wqe_idx );
    cqe->owner_sr_opcode = (uchar)(owner_bit | (is_send ? FD_MLX4_CQE_IS_SEND_MASK : 0U) | (is_send ? FD_MLX4_OPCODE_SEND : 0x02U));
  } else {
    cqe->vlan_my_qpn     = fd_uint_bswap( qpn & FD_MLX4_CQE_QPN_MASK );
    cqe->wqe_index       = fd_ushort_bswap( (ushort)wqe_idx );
    cqe->syndrome        = syndrome;
    cqe->owner_sr_opcode = (uchar)(owner_bit | (is_send ? FD_MLX4_CQE_IS_SEND_MASK : 0U) | FD_MLX4_CQE_OPCODE_ERROR);
  }
}

static void
test_queue_footprint( void ) {
  ulong fp_nogre = fd_mlx4_queue_footprint( 64U, 128U, 0 );
  ulong fp_gre   = fd_mlx4_queue_footprint( 64U, 128U, 1 );
  FD_TEST( fp_nogre && !(fp_nogre & (FD_MLX5_PAGE_SZ-1UL)) );
  FD_TEST( fp_gre>fp_nogre && !(fp_gre & (FD_MLX5_PAGE_SZ-1UL)) );

  void * mem = mmap( NULL, fp_gre, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );

  fd_mlx5_tile_if_t mlx5_if[1];
  fd_mlx4_gre_t *   gre = NULL;
  fd_memset( mlx5_if, 0, sizeof(mlx5_if) );
  FD_TEST( fd_mlx4_hw_init_queues( mlx5_if, &gre, mem, 64U, 128U, 1 ) );
  FD_TEST( gre );

  FD_TEST( mlx5_if->rwq.rx_cq.depth==128U && mlx5_if->tx_qp.tx_cq.depth==128U );
  FD_TEST( mlx5_if->rwq.depth==64U && gre->rwq.depth==64U && mlx5_if->tx_qp.depth==128U );
  FD_TEST( gre->pkt_iova==(ulong)gre->pkt_buf );

  /* Child-process join updates CPU VA pointers without overwriting parent pkt_iova */
  ulong const parent_iova = 0x7f1234567000UL;
  gre->pkt_iova = parent_iova;
  gre->pkt_buf  = NULL;
  fd_mlx4_gre_t * joined_gre = NULL;
  FD_TEST( fd_mlx4_hw_join_queues( mlx5_if, &joined_gre, mem, 64U, 128U, 1 ) );
  FD_TEST( joined_gre==gre && gre->pkt_buf && gre->pkt_iova==parent_iova );

  uchar * rq_base     = (uchar *)mlx5_if->rwq.rq - FD_MLX4_RQ_DUMMY_SQ_SZ;
  uchar * gre_rq_base = (uchar *)gre->rwq.rq     - FD_MLX4_RQ_DUMMY_SQ_SZ;
  FD_TEST( fd_ulong_is_aligned( (ulong)mlx5_if->rwq.rx_cq.entries, FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)mlx5_if->tx_qp.tx_cq.entries, FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)rq_base,                    FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)gre_rq_base,                FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)mlx5_if->tx_qp.sq,          FD_MLX5_PAGE_SZ ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)gre->pkt_buf,               FD_MLX5_PAGE_SZ ) );

  /* Mandatory 64-byte dummy SQ at offset 0 of RQ WQ buffers */
  fd_mlx4_hw_wqe_ctrl_seg_t const * dummy_sq = (fd_mlx4_hw_wqe_ctrl_seg_t const *)rq_base;
  FD_TEST( dummy_sq->owner_opcode==fd_uint_bswap( FD_MLX4_WQE_CTRL_OWN ) && dummy_sq->fence_size==4U );

  /* Initial CQEs invalidated (owner=1) and SQ WQEs HW-owned (owner=1) */
  FD_TEST( ((fd_mlx4_hw_cqe64_t const *)&mlx5_if->rwq.rx_cq.entries[   0U ])->owner_sr_opcode==FD_MLX4_CQE_OWNER_MASK );
  FD_TEST( ((fd_mlx4_hw_cqe64_t const *)&mlx5_if->rwq.rx_cq.entries[ 127U ])->owner_sr_opcode==FD_MLX4_CQE_OWNER_MASK );
  FD_TEST( ((fd_mlx4_hw_cqe64_t const *)&mlx5_if->tx_qp.tx_cq.entries[ 0U ])->owner_sr_opcode==FD_MLX4_CQE_OWNER_MASK );
  FD_TEST( ((fd_mlx4_hw_wqe_ctrl_seg_t const *)&mlx5_if->tx_qp.sq[ 0 ])->owner_opcode==fd_uint_bswap( FD_MLX4_WQE_CTRL_OWN ) );

  FD_TEST( !munmap( mem, fp_gre ) );
}

static void
test_rx_cqe_and_gre_demux( void ) {
  uint const rx_depth = 64U;
  uint const tx_depth = 128U;
  ulong fp = fd_mlx4_queue_footprint( rx_depth, tx_depth, 1 );
  void * mem = mmap( NULL, fp, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );

  fd_mlx5_tile_if_t mlx5_if[1];
  fd_mlx4_gre_t *   gre = NULL;
  ulong const       pkt_iova_base = 0x7f0000100000UL;
  fd_memset( mlx5_if, 0, sizeof(mlx5_if) );
  mlx5_if->lkey = MR_LKEY;
  FD_TEST( fd_mlx4_hw_init_queues( mlx5_if, &gre, mem, rx_depth, tx_depth, 1 ) );
  gre->lkey        = MR_LKEY + 1U;
  mlx5_if->rwq.wqn = 0x001000U;
  gre->rwq.wqn     = 0x002000U;

  /* Verify GRE RQ WQE descriptor encoding, batch-limit EINVAL, and full ENOSPC. */
  FD_TEST( fd_mlx5_hw_rq_enqueue( &gre->rwq, gre->pkt_iova, FD_NET_MTU, gre->lkey, FD_MLX5_BATCH_SIZE+1U )==-1 && errno==EINVAL );
  for( uint s=0U; s<rx_depth; s++ ) gre->rwq.rq_pending_chunk[ s ] = s;
  FD_TEST( !fd_mlx5_hw_rq_enqueue( &gre->rwq, gre->pkt_iova, FD_NET_MTU, gre->lkey, rx_depth ) );
  fd_mlx5_hw_wqe_data_seg_t const * gre_dseg = (fd_mlx5_hw_wqe_data_seg_t const *)&gre->rwq.rq[ 5U ];
  FD_TEST( gre_dseg->byte_cnt==fd_uint_bswap( (uint)FD_NET_MTU ) );
  FD_TEST( gre_dseg->lkey    ==fd_uint_bswap( gre->lkey ) );
  FD_TEST( gre_dseg->addr    ==fd_ulong_bswap( gre->pkt_iova + 5UL*FD_NET_MTU ) );
  gre->rwq.rq_pending_chunk[ 0 ] = 0U;
  FD_TEST( fd_mlx5_hw_rq_enqueue( &gre->rwq, gre->pkt_iova, FD_NET_MTU, gre->lkey, 1U )==-1 && errno==ENOSPC );
  gre->rwq.rq_prod = gre->rwq.rq_cons = 0U;

  /* Verify direct RQ WQE uses pkt_iova_base + (chunk << FD_CHUNK_LG_SZ) */
  mlx5_if->rwq.rq_pending_chunk[ 0 ] = 42U;
  FD_TEST( !fd_mlx5_hw_rq_enqueue( &mlx5_if->rwq, pkt_iova_base, FD_CHUNK_SZ, mlx5_if->lkey, 1U ) );
  fd_mlx5_hw_wqe_data_seg_t const * dir_dseg = (fd_mlx5_hw_wqe_data_seg_t const *)&mlx5_if->rwq.rq[ 0 ];
  FD_TEST( dir_dseg->addr==fd_ulong_bswap( pkt_iova_base + (42UL<<FD_CHUNK_LG_SZ) ) );
  mlx5_if->rwq.rq_prod = mlx5_if->rwq.rq_cons = 0U;

  /* Wrap through 3 RX CQ generations (3*128 = 384 completions) using
     multi-CQE batches straddling CQ wraparound and non-zero upper QPN
     flag bits (0xab000000U). */
  uint cq_prod = 0U;
  for( uint batch=0U; batch<48U; batch++ ) {
    for( uint k=0U; k<8U; k++ ) {
      uint const iter   = batch*8U + k;
      int  const is_gre = (iter & 1U)!=0U;
      uint const chunk  = is_gre ? (iter & (rx_depth-1U)) : (100U + iter);
      if( !is_gre ) {
        mlx5_if->rwq.rq_pending_chunk[ 0 ] = chunk;
        FD_TEST( !fd_mlx5_hw_rq_enqueue( &mlx5_if->rwq, pkt_iova_base, FD_CHUNK_SZ, mlx5_if->lkey, 1U ) );
        mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod++, mlx5_if->rwq.wqn, 0xbeefU, 96U+(iter&31U), 0, 0, 0U, 0U, 0xab000000U );
      } else {
        gre->rwq.rq_pending_chunk[ 0 ] = chunk;
        FD_TEST( !fd_mlx5_hw_rq_enqueue( &gre->rwq, gre->pkt_iova, FD_NET_MTU, gre->lkey, 1U ) );
        mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod++, gre->rwq.wqn, 0x1234U, 128U+(iter&31U), 0, 0, 0U, 0U, 0xcd000000U );
      }
    }
    /* First poll clamps at comp_capacity=5, second drains remaining 3. */
    fd_mlx5_tile_rx_comp_t comp[ 8 ];
    FD_TEST( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp, 5U )==5 );
    FD_TEST( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp+5, 8U )==3 );
    for( uint k=0U; k<8U; k++ ) {
      uint const iter   = batch*8U + k;
      int  const is_gre = (iter & 1U)!=0U;
      uint const chunk  = is_gre ? (iter & (rx_depth-1U)) : (100U + iter);
      FD_TEST( comp[ k ].chunk==chunk && comp[ k ].opcode==FD_MLX5_CQE_OP_RX_OK );
      FD_TEST( comp[ k ].is_gre_wq==(uchar)is_gre );
      FD_TEST( comp[ k ].byte_len==(is_gre ? 128U+(iter&31U) : 96U+(iter&31U)) );
    }
    FD_TEST( mlx5_if->rwq.rx_cq.control->consumer_idx==fd_uint_bswap( mlx5_if->rwq.rx_cq.cons_idx & FD_MLX5_CQ_CONS_IDX_MASK ) );
  }

  /* badfcs_enc (direct + GRE) and LOCAL_LENGTH_ERR map to RX_ERR without failing poll */
  mlx5_if->rwq.rq_pending_chunk[ 0 ] = 997U;
  mlx5_if->rwq.rq_pending_chunk[ 1 ] = 998U;
  FD_TEST( !fd_mlx5_hw_rq_enqueue( &mlx5_if->rwq, pkt_iova_base, FD_CHUNK_SZ, mlx5_if->lkey, 2U ) );
  gre->rwq.rq_pending_chunk[ 0 ] = 7U;
  FD_TEST( !fd_mlx5_hw_rq_enqueue( &gre->rwq, gre->pkt_iova, FD_NET_MTU, gre->lkey, 1U ) );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod++, mlx5_if->rwq.wqn, 0U,      100U, 0, 0, 0U, FD_MLX4_CQE_BAD_FCS_MASK, 0U );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod++, mlx5_if->rwq.wqn, 0x7777U,   0U, 0, 1, FD_MLX4_CQE_SYNDROME_LOCAL_LENGTH_ERR, 0U, 0U );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod++, gre->rwq.wqn,     0U,      100U, 0, 0, 0U, FD_MLX4_CQE_BAD_FCS_MASK, 0U );
  fd_mlx5_tile_rx_comp_t comp[ 4 ];
  FD_TEST( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp, 4U )==3 );
  FD_TEST( comp[ 0 ].chunk==997U && comp[ 0 ].opcode==FD_MLX5_CQE_OP_RX_ERR && !comp[ 0 ].is_gre_wq && comp[ 0 ].byte_len==0U );
  FD_TEST( comp[ 1 ].chunk==998U && comp[ 1 ].opcode==FD_MLX5_CQE_OP_RX_ERR && !comp[ 1 ].is_gre_wq && comp[ 1 ].byte_len==0U );
  FD_TEST( comp[ 2 ].chunk==7U   && comp[ 2 ].opcode==FD_MLX5_CQE_OP_RX_ERR &&  comp[ 2 ].is_gre_wq && comp[ 2 ].byte_len==0U );

  /* Non-length error CQE aborts via FD_LOG_ERR */
  mlx5_if->rwq.rq_pending_chunk[ 0 ] = 999U;
  FD_TEST( !fd_mlx5_hw_rq_enqueue( &mlx5_if->rwq, pkt_iova_base, FD_CHUNK_SZ, mlx5_if->lkey, 1U ) );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod, mlx5_if->rwq.wqn, 0U, 0U, 0, 1, 0x05U, 0U, 0U );
  FD_EXPECT_LOG_ERR( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp, 2U ) );
  mlx5_if->rwq.rq_cons++;

  /* Protocol errors: partial batch followed by IS_SEND (EINVAL), unknown QPN (EPROTO), empty RQ (EPROTO) */
  mlx5_if->rwq.rq_pending_chunk[ 0 ] = 1001U;
  FD_TEST( !fd_mlx5_hw_rq_enqueue( &mlx5_if->rwq, pkt_iova_base, FD_CHUNK_SZ, mlx5_if->lkey, 1U ) );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod,   mlx5_if->rwq.wqn, 0U, 64U, 0, 0, 0U, 0U, 0U );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod+1, mlx5_if->rwq.wqn, 0U, 64U, 1, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp, 4U )==-1 && errno==EINVAL );
  FD_TEST( mlx5_if->rwq.rx_cq.cons_idx==cq_prod+1U ); /* first valid CQE consumed before error */

  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod+1, 0x009999U, 0U, 64U, 0, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp, 2U )==-1 && errno==EPROTO );

  mock_push_cqe( &mlx5_if->rwq.rx_cq, cq_prod+1, mlx5_if->rwq.wqn, 0U, 64U, 0, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, &gre->rwq, comp, 2U )==-1 && errno==EPROTO );

  FD_TEST( !munmap( mem, fp ) );
}

static void
test_rx_cq_arm_and_prevent_park( void ) {
  fd_mlx5_cqe_t        cqes[ 4 ];
  fd_mlx5_cq_control_t ctrl[ 1 ];
  fd_mlx5_sq_wqe_t     sq  [ 64 ];
  volatile ulong       fake_cq_db = 0UL;
  volatile uint        fake_sq_db = 0U;
  fd_memset( cqes, 0, sizeof(cqes) );
  fd_memset( ctrl, 0, sizeof(ctrl) );
  fd_mlx4_hw_invalidate_cqes( cqes, 4U );
  fd_mlx4_hw_init_sq_ownership( sq, 64U );

  fd_mlx5_tile_t ctx[1];
  fd_memset( ctx, 0, sizeof(ctx) );
  ctx->if_cnt  = 1UL;
  ctx->is_mlx4 = 1U;
  fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ 0 ];
  fd_mlx5_cq_t * rx_cq = &mlx5_if->rwq.rx_cq;
  rx_cq->entries                       = cqes;
  rx_cq->control                       = ctrl;
  rx_cq->depth                         = 4U;
  rx_cq->cqn                           = 0x000321U;
  rx_cq->comp_channel_event_seq        = 1U;
  rx_cq->cons_idx                      = 0x1000002U; /* exercises 24-bit mask */
  rx_cq->request_notification_doorbell = (volatile uchar *)&fake_cq_db;

  uint expected_sns[ 5 ] = { 1U, 2U, 3U, 0U, 1U };
  for( ulong i=0UL; i<5UL; i++ ) {
    fd_mlx4_hw_request_rx_notification( rx_cq );
    uint const ci = rx_cq->cons_idx & FD_MLX5_CQ_CONS_IDX_MASK;
    uint const expect_words[ 2 ] = {
      fd_uint_bswap( (expected_sns[ i ]<<FD_MLX4_CQ_ARM_SN_SHIFT) | FD_MLX4_CQ_DB_REQ_NOT | rx_cq->cqn ),
      fd_uint_bswap( ci )
    };
    FD_TEST( fake_cq_db==FD_LOAD( ulong, expect_words ) );
    FD_TEST( ctrl->request_notification==fd_uint_bswap( (expected_sns[ i ]<<FD_MLX4_CQ_ARM_SN_SHIFT) | FD_MLX4_CQ_DB_REQ_NOT | ci ) );
    FD_TEST( rx_cq->comp_channel_armed==1U );
    rx_cq->comp_channel_event_seq++;
    rx_cq->cons_idx++;
  }

  /* prevent_park: flushes pending TX SQ, skips arming without out credit,
     arms once with out credit, and wakes immediately on owned CQE. */
  mlx5_if->tx_qp.sq          = sq;
  mlx5_if->tx_qp.depth       = 64U;
  mlx5_if->tx_qp.qpn         = 0x000555U;
  mlx5_if->tx_qp.sq_doorbell = (volatile uchar *)&fake_sq_db;
  mlx5_if->tx_qp.sq_prod     = 1U;
  mlx5_if->tx_qp.sq_posted   = 0U;

  rx_cq->cons_idx               = 0U;
  rx_cq->comp_channel_event_seq = 1U;
  rx_cq->comp_channel_armed     = 0U;
  fake_cq_db                    = 0UL;
  ctx->has_out_credit           = 0U;
  FD_TEST( prevent_park( ctx )==0 );
  FD_TEST( mlx5_if->tx_qp.sq_posted==1U && fake_sq_db==fd_uint_bswap( 0x000555U<<8 ) );
  FD_TEST( rx_cq->comp_channel_armed==0U && fake_cq_db==0UL );

  ctx->has_out_credit = 1U;
  FD_TEST( prevent_park( ctx )==0 );
  FD_TEST( rx_cq->comp_channel_armed==1U && fake_cq_db!=0UL );
  ulong const first_db = fake_cq_db;
  rx_cq->comp_channel_event_seq = 2U;
  FD_TEST( prevent_park( ctx )==0 );
  FD_TEST( fake_cq_db==first_db ); /* already armed: must not re-arm */

  mock_push_cqe( rx_cq, 0U, 0x001000U, 0U, 64U, 0, 0, 0U, 0U, 0U );
  FD_TEST( prevent_park( ctx )==1 );
}

static void
tx_run_batches( fd_mlx5_tile_t *    ctx,
                fd_mlx5_tile_if_t * mlx5_if,
                volatile uint *     fake_db,
                uint *              tx_cq_prod,
                uint                batch_cnt ) {
  fd_mlx5_tx_qp_t * tx_qp = &mlx5_if->tx_qp;
  uint const        mask  = tx_qp->depth - 1U;
  for( uint b=0U; b<batch_cnt; b++ ) {
    uint const start = tx_qp->sq_prod;
    for( uint k=0U; k<32U; k++ ) FD_TEST( !fd_mlx5_hw_sq_enqueue( ctx, mlx5_if, 64U + k ) );
    fd_mlx4_hw_ring_sq( tx_qp );
    FD_TEST( *fake_db==fd_uint_bswap( tx_qp->qpn<<8 ) );
    FD_TEST( tx_qp->sq_posted==start+32U );

    /* Verify ownership bit on every WQE (including wrap-straddling batches) */
    for( uint k=0U; k<32U; k++ ) {
      uint const idx = start + k;
      fd_mlx4_hw_wqe_ctrl_seg_t const * c = (fd_mlx4_hw_wqe_ctrl_seg_t const *)&tx_qp->sq[ idx & mask ];
      uint const expect_own = (idx & tx_qp->depth) ? fd_uint_bswap( FD_MLX4_WQE_CTRL_OWN ) : 0U;
      FD_TEST( c->owner_opcode==(fd_uint_bswap( FD_MLX4_OPCODE_SEND ) | expect_own) );
    }

    mock_push_cqe( &tx_qp->tx_cq, (*tx_cq_prod)++, tx_qp->qpn, (start+31U) & 0xffffU, 0U, 1, 0, 0U, 0U, 0U );
    ulong bytes = 0UL;
    FD_TEST( fd_mlx4_hw_poll_tx_cq( tx_qp, &bytes )==32 );
    FD_TEST( bytes==32UL*64UL + (31UL*32UL)/2UL );
    FD_TEST( tx_qp->sq_cons==start+32U );
  }
}

static void
test_tx_wqe_ring_and_wraparound( void ) {
  uint const rx_depth = 64U;
  uint const tx_depth = 128U;
  ulong fp = fd_mlx4_queue_footprint( rx_depth, tx_depth, 0 );
  void * mem = mmap( NULL, fp, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );

  ulong const pkt_mem_sz = tx_depth * FD_NET_MTU;
  void * pkt_mem = mmap( NULL, pkt_mem_sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( pkt_mem!=MAP_FAILED );

  fd_mlx5_tile_t ctx[1];
  fd_memset( ctx, 0, sizeof(ctx) );
  ctx->net.pkt_buf_wksp_base = pkt_mem;
  ctx->if_cnt                = 1UL;
  ctx->is_mlx4               = 1U;
  ctx->pkt_iova_base         = (ulong)pkt_mem;
  fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ 0 ];
  mlx5_if->lkey = MR_LKEY;
  FD_TEST( fd_mlx4_hw_init_queues( mlx5_if, NULL, mem, rx_depth, tx_depth, 0 ) );

  uint tx_chunks[ 128 ];
  for( uint i=0U; i<tx_depth; i++ ) {
    tx_chunks[ i ] = i * (uint)(FD_NET_MTU >> FD_CHUNK_LG_SZ);
    uchar * frame = (uchar *)fd_chunk_to_laddr( pkt_mem, tx_chunks[ i ] );
    frame[0]=0xaa; frame[1]=0xbb; frame[2]=0xcc; frame[3]=0xdd; frame[4]=0xee; frame[5]=(uchar)i;
  }
  fd_mlx5_tx_qp_t * tx_qp = &mlx5_if->tx_qp;
  tx_qp->sq_wqe_buf_chunk = tx_chunks;
  tx_qp->qpn              = 0x000777U;
  volatile uint fake_db   = 0U;
  tx_qp->sq_doorbell      = (volatile uchar *)&fake_db;

  /* Standalone fd_mlx4_hw_init_sq_wqe bounds (reject <14 and bit-31 INLINE collision) */
  uchar dummy_frame[ 64 ] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
  FD_TEST( !fd_mlx4_hw_init_sq_wqe( &tx_qp->sq[ 0 ], dummy_frame, 0x1000UL, 0UL,       MR_LKEY ) );
  FD_TEST( !fd_mlx4_hw_init_sq_wqe( &tx_qp->sq[ 0 ], dummy_frame, 0x1000UL, 13UL,      MR_LKEY ) );
  FD_TEST( !fd_mlx4_hw_init_sq_wqe( &tx_qp->sq[ 0 ], dummy_frame, 0x1000UL, (1UL<<31), MR_LKEY ) );
  FD_TEST( !fd_mlx4_hw_init_sq_wqe( &tx_qp->sq[ 0 ], dummy_frame, 0x1000UL, UINT_MAX,  MR_LKEY ) );
  fd_mlx4_hw_init_sq_ownership( tx_qp->sq, tx_depth );

  /* Fill to exact ConnectX-3 capacity (128 - 33 = 95) and verify ENOSPC at 96 */
  uint const max_inflight = tx_depth - FD_MLX4_SQ_SPARE_WQES;
  for( uint i=0U; i<max_inflight; i++ ) FD_TEST( !fd_mlx5_hw_sq_enqueue( ctx, mlx5_if, 64U + i ) );
  FD_TEST( fd_mlx5_hw_sq_enqueue( ctx, mlx5_if, 64U )==-1 && errno==ENOSPC );

  /* Verify ctrl segment (dst MAC, SOLICIT, CQ_UPDATE) and non-zero big-endian data segment addrs */
  fd_mlx4_hw_ring_sq( tx_qp );
  FD_TEST( fake_db==fd_uint_bswap( tx_qp->qpn << 8 ) );
  fd_mlx4_hw_wqe_ctrl_seg_t const * c0 = (fd_mlx4_hw_wqe_ctrl_seg_t const *)&tx_qp->sq[ 0 ];
  fd_mlx5_hw_wqe_data_seg_t const * d0 = (fd_mlx5_hw_wqe_data_seg_t const *)(tx_qp->sq[ 0 ].bytes + sizeof(*c0));
  fd_mlx5_hw_wqe_data_seg_t const * d1 = (fd_mlx5_hw_wqe_data_seg_t const *)(tx_qp->sq[ 1 ].bytes + sizeof(*c0));
  fd_mlx4_hw_wqe_ctrl_seg_t const * cl = (fd_mlx4_hw_wqe_ctrl_seg_t const *)&tx_qp->sq[ max_inflight-1U ];
  uchar mac0[ 6 ];
  fd_memcpy( mac0,     &c0->srcrb_flags16[ 0 ], 2UL );
  fd_memcpy( mac0+2UL, &c0->imm,                4UL );
  FD_TEST( mac0[0]==0xaa && mac0[1]==0xbb && mac0[2]==0xcc && mac0[3]==0xdd && mac0[4]==0xee && mac0[5]==0x00 );
  FD_TEST( c0->fence_size==2U && c0->owner_opcode==fd_uint_bswap( FD_MLX4_OPCODE_SEND ) );
  FD_TEST( (fd_uint_bswap( c0->srcrb_flags ) & FD_MLX4_WQE_CTRL_SOLICIT)!=0U );
  FD_TEST( (fd_uint_bswap( c0->srcrb_flags ) & FD_MLX4_WQE_CTRL_CQ_UPDATE)==0U );
  FD_TEST( (fd_uint_bswap( cl->srcrb_flags ) & FD_MLX4_WQE_CTRL_CQ_UPDATE)==FD_MLX4_WQE_CTRL_CQ_UPDATE );
  FD_TEST( d0->byte_cnt==fd_uint_bswap( 64U ) && d0->lkey==fd_uint_bswap( MR_LKEY ) );
  FD_TEST( d0->addr==fd_ulong_bswap( (ulong)pkt_mem ) );
  FD_TEST( d1->addr==fd_ulong_bswap( (ulong)pkt_mem + FD_NET_MTU ) );

  /* Complete initial batch, then test wrap-straddling batches across CQ wraparound */
  uint tx_cq_prod = 0U;
  ulong comp_bytes = 0UL;
  mock_push_cqe( &tx_qp->tx_cq, tx_cq_prod++, tx_qp->qpn, max_inflight-1U, 0U, 1, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_tx_cq( tx_qp, &comp_bytes )==(int)max_inflight );
  FD_TEST( tx_qp->sq_cons==max_inflight );

  /* Batch starts at sq_prod=95 -> straddles SQ 127/128 flip and wraps the 128-entry TX CQ */
  tx_run_batches( ctx, mlx5_if, &fake_db, &tx_cq_prod, tx_depth + 4U );

  /* 16-bit wqe_index rollover */
  tx_qp->sq_prod = tx_qp->sq_posted = tx_qp->sq_cons = 65520U;
  tx_run_batches( ctx, mlx5_if, &fake_db, &tx_cq_prod, 2U );

  /* TX CQE error handling: non-send (EINVAL), unexpected opcode (EINVAL),
     error CQE (FD_LOG_ERR), and empty SQ (EPROTO). */
  FD_TEST( !fd_mlx5_hw_sq_enqueue( ctx, mlx5_if, 64U ) );
  fd_mlx4_hw_ring_sq( tx_qp );

  mock_push_cqe( &tx_qp->tx_cq, tx_cq_prod, tx_qp->qpn, tx_qp->sq_cons & 0xffffU, 0U, 0, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_tx_cq( tx_qp, &comp_bytes )==-1 && errno==EINVAL );

  mock_push_cqe( &tx_qp->tx_cq, tx_cq_prod, tx_qp->qpn, tx_qp->sq_cons & 0xffffU, 0U, 1, 0, 0U, 0U, 0U );
  ((fd_mlx4_hw_cqe64_t *)&tx_qp->tx_cq.entries[ tx_cq_prod & (tx_depth-1U) ])->owner_sr_opcode =
    (uchar)(((tx_cq_prod & tx_depth) ? FD_MLX4_CQE_OWNER_MASK : 0U) | FD_MLX4_CQE_IS_SEND_MASK | 0x16U);
  FD_TEST( fd_mlx4_hw_poll_tx_cq( tx_qp, &comp_bytes )==-1 && errno==EINVAL );

  mock_push_cqe( &tx_qp->tx_cq, tx_cq_prod, tx_qp->qpn, tx_qp->sq_cons & 0xffffU, 0U, 1, 1, 0x04U, 0U, 0U );
  FD_EXPECT_LOG_ERR( fd_mlx4_hw_poll_tx_cq( tx_qp, &comp_bytes ) );

  mock_push_cqe( &tx_qp->tx_cq, tx_cq_prod++, tx_qp->qpn, tx_qp->sq_cons & 0xffffU, 0U, 1, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_tx_cq( tx_qp, &comp_bytes )==1 );
  mock_push_cqe( &tx_qp->tx_cq, tx_cq_prod, tx_qp->qpn, 0U, 0U, 1, 0, 0U, 0U, 0U );
  FD_TEST( fd_mlx4_hw_poll_tx_cq( tx_qp, &comp_bytes )==-1 && errno==EPROTO );

  FD_TEST( !munmap( pkt_mem, pkt_mem_sz ) );
  FD_TEST( !munmap( mem, fp ) );
}

/* Compact packet builders for end-to-end RX / GRE / TX tile tests. */

static ulong
build_udp_frame( uchar *       buf,
                 uint          src_ip,
                 uint          dst_ip,
                 ushort        src_port,
                 ushort        dst_port,
                 uchar const * payload,
                 ulong         payload_sz ) {
  fd_eth_hdr_t * eth = (fd_eth_hdr_t *)buf;
  fd_memset( eth, 0, sizeof(*eth) );
  eth->dst[0]=0x02; eth->dst[5]=0x01;
  eth->src[0]=0x02; eth->src[5]=0x02;
  eth->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );

  fd_ip4_hdr_t * ip = (fd_ip4_hdr_t *)(eth+1);
  fd_memset( ip, 0, sizeof(*ip) );
  ip->verihl      = FD_IP4_VERIHL( 4, 5 );
  ip->net_tot_len = fd_ushort_bswap( (ushort)(sizeof(*ip) + sizeof(fd_udp_hdr_t) + payload_sz) );
  ip->ttl         = 64U;
  ip->protocol    = FD_IP4_HDR_PROTOCOL_UDP;
  ip->saddr       = src_ip;
  ip->daddr       = dst_ip;
  ip->check       = fd_ip4_hdr_check_fast( ip );

  fd_udp_hdr_t * udp = (fd_udp_hdr_t *)(ip+1);
  udp->net_sport = fd_ushort_bswap( src_port );
  udp->net_dport = fd_ushort_bswap( dst_port );
  udp->net_len   = fd_ushort_bswap( (ushort)(sizeof(*udp) + payload_sz) );
  udp->check     = 0U;
  if( payload_sz ) fd_memcpy( udp+1, payload, payload_sz );
  return sizeof(*eth) + sizeof(*ip) + sizeof(*udp) + payload_sz;
}

static ulong
build_gre_frame( uchar *       buf,
                 int           add_vlan,
                 uint          outer_src,
                 uint          outer_dst,
                 uint          inner_src,
                 uint          inner_dst,
                 ushort        inner_sport,
                 ushort        inner_dport,
                 uchar const * payload,
                 ulong         payload_sz,
                 ulong         outer_pad ) {
  uchar * p = buf;
  fd_eth_hdr_t * eth = (fd_eth_hdr_t *)p;
  fd_memset( eth, 0, sizeof(*eth) );
  eth->dst[0]=0x02; eth->dst[5]=0x01;
  eth->src[0]=0x02; eth->src[5]=0x02;
  eth->net_type = fd_ushort_bswap( add_vlan ? FD_ETH_HDR_TYPE_VLAN : FD_ETH_HDR_TYPE_IP );
  p += sizeof(*eth);
  if( add_vlan ) {
    fd_vlan_tag_t * vt = (fd_vlan_tag_t *)p;
    vt->net_vid  = fd_ushort_bswap( 100U );
    vt->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
    p += sizeof(*vt);
  }

  ulong const inner_sz = sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t) + payload_sz;
  ulong const outer_sz = sizeof(fd_ip4_hdr_t) + sizeof(fd_gre_hdr_t) + inner_sz + outer_pad;

  fd_ip4_hdr_t * oip = (fd_ip4_hdr_t *)p;
  fd_memset( oip, 0, sizeof(*oip) );
  oip->verihl      = FD_IP4_VERIHL( 4, 5 );
  oip->net_tot_len = fd_ushort_bswap( (ushort)outer_sz );
  oip->ttl         = 64U;
  oip->protocol    = FD_IP4_HDR_PROTOCOL_GRE;
  oip->saddr       = outer_src;
  oip->daddr       = outer_dst;
  oip->check       = fd_ip4_hdr_check_fast( oip );
  p += sizeof(*oip);

  fd_gre_hdr_t * gre = (fd_gre_hdr_t *)p;
  gre->flags_version = FD_GRE_HDR_FLG_VER_BASIC;
  gre->protocol      = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
  p += sizeof(*gre);

  fd_ip4_hdr_t * iip = (fd_ip4_hdr_t *)p;
  fd_memset( iip, 0, sizeof(*iip) );
  iip->verihl      = FD_IP4_VERIHL( 4, 5 );
  iip->net_tot_len = fd_ushort_bswap( (ushort)inner_sz );
  iip->ttl         = 64U;
  iip->protocol    = FD_IP4_HDR_PROTOCOL_UDP;
  iip->saddr       = inner_src;
  iip->daddr       = inner_dst;
  iip->check       = fd_ip4_hdr_check_fast( iip );
  p += sizeof(*iip);

  fd_udp_hdr_t * udp = (fd_udp_hdr_t *)p;
  udp->net_sport = fd_ushort_bswap( inner_sport );
  udp->net_dport = fd_ushort_bswap( inner_dport );
  udp->net_len   = fd_ushort_bswap( (ushort)(sizeof(*udp) + payload_sz) );
  udp->check     = 0U;
  p += sizeof(*udp);
  if( payload_sz ) { fd_memcpy( p, payload, payload_sz ); p += payload_sz; }
  if( outer_pad  ) { fd_memset( p, 0xee, outer_pad );     p += outer_pad;  }
  return (ulong)(p - buf);
}

static inline uchar *
next_gre_slot_buf( fd_mlx4_gre_t * gre ) {
  uint const slot = gre->rwq.rq_wqe_buf_chunk[ gre->rwq.rq_cons & (gre->rwq.depth - 1U) ];
  return gre->pkt_buf + (ulong)slot*FD_NET_MTU;
}

static void
push_gre_rx_and_poll( fd_mlx5_tile_t *    ctx,
                      fd_mlx5_tile_if_t * mlx5_if,
                      fd_stem_context_t * stem,
                      uint *              rx_cq_prod,
                      ulong               frame_len,
                      uchar               badfcs ) {
  int poll_in = 0, busy = 0;
  mock_push_cqe( &mlx5_if->rwq.rx_cq, (*rx_cq_prod)++, ctx->gre->rwq.wqn, 0U, (uint)frame_len, 0, 0, 0U, badfcs, 0U );
  after_credit( ctx, stem, &poll_in, &busy );
  FD_TEST( busy==1 );
}

static void
expect_gre_reject( fd_mlx5_tile_t *    ctx,
                   fd_mlx5_tile_if_t * mlx5_if,
                   fd_stem_context_t * stem,
                   uint *              rx_cq_prod,
                   ulong               frame_len,
                   uchar               badfcs,
                   ulong               d_malf,
                   ulong               d_gre_inv,
                   ulong               d_unbound,
                   ulong               d_skip ) {
  ulong const seq0   = stem->seqs[ 0 ];
  ulong const malf0  = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ];
  ulong const gre0   = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ];
  ulong const unb0   = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ];
  ulong const skip0  = ctx->metrics.gre_mirror_skipped_cnt;
  push_gre_rx_and_poll( ctx, mlx5_if, stem, rx_cq_prod, frame_len, badfcs );
  FD_TEST( stem->seqs[ 0 ]==seq0 );
  FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX        ]==malf0 + d_malf    );
  FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX      ]==gre0  + d_gre_inv );
  FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ]==unb0  + d_unbound );
  FD_TEST( ctx->metrics.gre_mirror_skipped_cnt                                                      ==skip0 + d_skip    );
}

static void
test_tile_end_to_end_rx_gre_tx( void ) {
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, WKSP_SZ/FD_SHMEM_NORMAL_PAGE_SZ, 0UL, "mlx4_test", 0UL );
  FD_TEST( wksp );

  static fd_topo_t topo[1];
  fd_topob_new( topo, "mlx4_test" );
  fd_topob_wksp( topo, "mlx5" );
  topo->workspaces[ 0 ].wksp = wksp;

  uint const  rx_depth     = 128U;
  uint const  tx_depth     = 128U;
  ulong const mcache_depth = 128UL;

  fd_topo_tile_t * tile = fd_topob_tile( topo, "mlx5", "mlx5", "mlx5", 0UL, 0, 0, 0 );
  tile->mlx5.is_mlx4                = 1U;
  tile->mlx5.listen_gre             = 1U;
  tile->mlx5.rx_queue_size          = rx_depth;
  tile->mlx5.tx_queue_size          = tx_depth;
  tile->mlx5.batch_size             = FD_MLX5_BATCH_SIZE;
  tile->mlx5.route_max              = 64UL;
  tile->mlx5.route_peer_max         = 64UL;
  tile->mlx5.route_peer_seed        = 1UL;
  tile->mlx5.net.bind_address       = FD_IP4_ADDR( 10, 0, 0, 2 );
  tile->mlx5.net.gossip_listen_port = 8001U;

  ulong tile_fp = scratch_footprint( tile );
  FD_TEST( tile_fp>0UL );
  void * tile_mem = fd_wksp_alloc_laddr( wksp, scratch_align(), tile_fp, WKSP_TAG );
  FD_TEST( tile_mem );
  topo->objs[ tile->tile_obj_id ].offset = (ulong)tile_mem - (ulong)wksp;

  ulong umem_data_sz = (rx_depth + tx_depth + 4UL*mcache_depth + 16UL) * FD_NET_MTU;
  void * umem_mem    = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( umem_data_sz, 0UL ), WKSP_TAG );
  FD_TEST( umem_mem && fd_dcache_join( fd_dcache_new( umem_mem, umem_data_sz, 0UL ) ) );
  fd_topo_obj_t * umem_obj = fd_topob_obj( topo, "dcache", "mlx5" );
  umem_obj->offset = (ulong)umem_mem - (ulong)wksp;
  tile->net.umem_dcache_obj_id = umem_obj->id;

  void * netdev_mem = fd_wksp_alloc_laddr( wksp, fd_netdev_tbl_align(), fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX ), WKSP_TAG );
  FD_TEST( netdev_mem );
  fd_netdev_tbl_join_t netdev_shared[1];
  FD_TEST( fd_netdev_tbl_join( netdev_shared, fd_netdev_tbl_new( netdev_mem, NETDEV_MAX, BOND_MASTER_MAX ) ) );
  fd_topo_obj_t * netdev_obj = fd_topob_obj( topo, "netdev_tbl", "mlx5" );
  netdev_obj->offset = (ulong)netdev_mem - (ulong)wksp;
  tile->mlx5.netdev_tbl_obj_id = netdev_obj->id;

  uint const gre_remote_ip = FD_IP4_ADDR( 198, 51, 100, 1 );
  uint const gre_local_ip  = FD_IP4_ADDR( 203,  0, 113, 2 );
  uint const peer_ip       = FD_IP4_ADDR( 192,  0,   2, 9 );
  uint const bind_ip       = tile->mlx5.net.bind_address;
  uint const local_eth_ip  = FD_IP4_ADDR( 203,  0, 113, 9 );

  netdev_shared->hdr->dev_cnt = 3U;
  fd_memset( &netdev_shared->dev_tbl[ 0 ], 0, 3UL*sizeof(fd_netdev_t) );
  for( ulong i=0UL; i<3UL; i++ ) {
    netdev_shared->dev_tbl[ i ].master_idx    = -1;
    netdev_shared->dev_tbl[ i ].slave_tbl_idx = -1;
    netdev_shared->dev_tbl[ i ].oper_status   = FD_OPER_STATUS_UP;
  }
  netdev_shared->dev_tbl[ 0 ].if_idx      = 1U;
  netdev_shared->dev_tbl[ 0 ].dev_type    = ARPHRD_LOOPBACK;
  netdev_shared->dev_tbl[ 0 ].mtu         = 65535U;
  netdev_shared->dev_tbl[ 1 ].if_idx      = 2U;
  netdev_shared->dev_tbl[ 1 ].dev_type    = ARPHRD_ETHER;
  netdev_shared->dev_tbl[ 1 ].mtu         = 1500U;
  netdev_shared->dev_tbl[ 1 ].mac_addr[0] = 0x02; netdev_shared->dev_tbl[ 1 ].mac_addr[5] = 0x01;
  netdev_shared->dev_tbl[ 2 ].if_idx      = 10U;
  netdev_shared->dev_tbl[ 2 ].dev_type    = ARPHRD_IPGRE;
  netdev_shared->dev_tbl[ 2 ].mtu         = 1476U;
  netdev_shared->dev_tbl[ 2 ].gre_dst_ip  = gre_remote_ip;
  netdev_shared->dev_tbl[ 2 ].gre_src_ip  = gre_local_ip;

  ulong neigh_ele_max = 64UL, neigh_probe_max = 16UL;
  void * neigh_mem = fd_wksp_alloc_laddr( wksp, fd_neigh4_hmap_align(), fd_neigh4_hmap_footprint( neigh_ele_max ), WKSP_TAG );
  FD_TEST( neigh_mem && fd_neigh4_hmap_new( neigh_mem, neigh_ele_max, 1UL ) );
  fd_topo_obj_t * neigh_obj = fd_topob_obj( topo, "neigh4_hmap", "mlx5" );
  neigh_obj->offset = (ulong)neigh_mem - (ulong)wksp;
  tile->mlx5.neigh4_obj_id = neigh_obj->id;
  FD_TEST( fd_pod_insertf_ulong( topo->props, neigh_ele_max,   "obj.%lu.ele_max",   neigh_obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, neigh_probe_max, "obj.%lu.probe_max", neigh_obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, 1UL,             "obj.%lu.seed",      neigh_obj->id ) );

  fd_topo_link_t * out_gossip = fd_topob_link( topo, "net_gossvf", "mlx5", mcache_depth, 0UL, 0UL );
  fd_topo_link_t * out_netlnk = fd_topob_link( topo, "net_netlnk", "mlx5", mcache_depth, 0UL, 0UL );
  fd_topo_link_t * in_tx      = fd_topob_link( topo, "gossip_net", "mlx5", mcache_depth, FD_NET_MTU, 1UL );
  fd_topo_link_t * links[ 3 ] = { out_gossip, out_netlnk, in_tx };
  for( ulong i=0UL; i<3UL; i++ ) {
    void * mc = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( mcache_depth, 0UL ), WKSP_TAG );
    FD_TEST( mc );
    links[ i ]->mcache = fd_mcache_join( fd_mcache_new( mc, mcache_depth, 0UL, 0UL ) );
    FD_TEST( links[ i ]->mcache );
    topo->objs[ links[ i ]->mcache_obj_id ].offset = (ulong)mc - (ulong)wksp;
  }
  void * tx_dc = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( fd_dcache_req_data_sz( FD_NET_MTU, mcache_depth, 1UL, 1 ), 0UL ), WKSP_TAG );
  FD_TEST( tx_dc );
  in_tx->dcache = fd_dcache_join( fd_dcache_new( tx_dc, fd_dcache_req_data_sz( FD_NET_MTU, mcache_depth, 1UL, 1 ), 0UL ) );
  FD_TEST( in_tx->dcache );
  topo->objs[ in_tx->dcache_obj_id ].offset = (ulong)tx_dc - (ulong)wksp;

  fd_topob_tile_out( topo, "mlx5", 0UL, "net_gossvf", 0UL );
  fd_topob_tile_out( topo, "mlx5", 0UL, "net_netlnk", 0UL );
  fd_topob_tile_in ( topo, "mlx5", 0UL, "mlx5", "gossip_net", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );

  /* Wire tile state mirroring fd_topo_install_mlx5 + privileged_init */
  FD_SCRATCH_ALLOC_INIT( s, tile_mem );
  fd_mlx5_tile_t * ctx          = FD_SCRATCH_ALLOC_APPEND( s, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  void *           queue_memory = FD_SCRATCH_ALLOC_APPEND( s, FD_MLX5_PAGE_SZ,         fd_mlx5_tile_queue_footprint( tile ) );
  fd_memset( ctx, 0, sizeof(*ctx) );
  ctx->if_cnt                     = 1UL;
  ctx->is_mlx4                    = 1U;
  ctx->epoll_fd                   = -1;
  ctx->lo_tx_sock                 = -1;
  ctx->net.sock.sock              = -1;
  ctx->net.router.if_virt         = 2U;
  ctx->net.router.default_address = bind_ip;

  int async_pipe[ 2 ];
  FD_TEST( !pipe2( async_pipe, O_NONBLOCK | O_CLOEXEC ) );
  fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ 0 ];
  FD_TEST( fd_mlx4_hw_init_queues( mlx5_if, &ctx->gre, queue_memory, rx_depth, tx_depth, 1 ) );
  fd_mlx4_gre_t * gre      = ctx->gre;
  ctx->pkt_iova_base       = (ulong)wksp;
  mlx5_if->lkey            = MR_LKEY;
  gre->lkey                = MR_LKEY + 1U;
  mlx5_if->rwq.wqn         = 0x001000U;
  gre->rwq.wqn             = 0x002000U;
  mlx5_if->tx_qp.qpn       = 0x003000U;
  mlx5_if->uverbs.async_fd = async_pipe[ 0 ];
  mlx5_if->uverbs.cmd_fd   = -1;
  volatile uint fake_sq_db = 0U;
  mlx5_if->tx_qp.sq_doorbell = (volatile uchar *)&fake_sq_db;
  fd_mlx5_tile_packet_memory( topo, tile, ctx, NULL, NULL, NULL );
  fd_net_rx_protos_init( &ctx->net, topo, tile );
  /* Register port 8009 with unmapped out_link_idx to exercise DST_PORT_UNBOUND */
  ctx->net.rx_proto_ids   [ ctx->net.rx_proto_cnt ] = DST_PROTO_TPU_QUIC;
  ctx->net.rx_listen_ports[ ctx->net.rx_proto_cnt ] = 8009U;
  ctx->net.rx_out_link_idx[ ctx->net.rx_proto_cnt ] = ULONG_MAX;
  ctx->net.rx_proto_cnt++;
  unprivileged_init( topo, tile );

  /* Populate FIB routes and verify fd_mlx5_tile_fib4_join reads both tables */
  fd_fib4_hop_t hop_local = { .rtype = FD_FIB4_RTYPE_LOCAL };
  fd_fib4_insert( ctx->net.router.fib_local, bind_ip,      32, 0U, &hop_local );
  fd_fib4_insert( ctx->net.router.fib_local, local_eth_ip, 32, 0U, &hop_local );
  fd_fib4_hop_t hop_peer  = { .if_idx = 2U, .rtype = FD_FIB4_RTYPE_UNICAST };
  fd_fib4_insert( ctx->net.router.fib_main,  peer_ip,      32, 0U, &hop_peer );
  fd_fib4_t fib_check[1];
  FD_TEST( fd_mlx5_tile_fib4_join( fib_check, topo, tile, 0 ) );
  FD_TEST( fd_fib4_lookup( fib_check, bind_ip, 0UL ).rtype==FD_FIB4_RTYPE_LOCAL );
  FD_TEST( fd_mlx5_tile_fib4_join( fib_check, topo, tile, 1 ) );
  FD_TEST( fd_fib4_lookup( fib_check, peer_ip, 0UL ).if_idx==2U );

  fd_neigh4_entry_t * ne = fd_neigh4_hmap_insert( ctx->net.router.neigh4, &peer_ip );
  FD_TEST( ne );
  ne->state = FD_NEIGH4_STATE_ACTIVE;
  ne->mac_addr[0]=0x02; ne->mac_addr[5]=0x99;

  fd_frag_meta_t * out_mcaches [ 2 ] = { out_gossip->mcache, out_netlnk->mcache };
  ulong            out_depths  [ 2 ] = { mcache_depth, mcache_depth };
  ulong            out_seqs    [ 2 ] = { 0UL, 0UL };
  ulong            cr_avail    [ 2 ] = { mcache_depth, mcache_depth };
  int              out_reliable[ 2 ] = { 0, 0 };
  ulong            min_cr = mcache_depth;
  fd_stem_context_t stem[1];
  fd_memset( stem, 0, sizeof(stem) );
  stem->mcaches             = out_mcaches;
  stem->depths              = out_depths;
  stem->seqs                = out_seqs;
  stem->cr_avail            = cr_avail;
  stem->out_reliable        = out_reliable;
  stem->min_cr_avail        = &min_cr;
  stem->cr_decrement_amount = 1UL;

  uint rx_cq_prod = 0U;
  int poll_in = 0, busy = 0;

  /* 1. Direct UDP RX (outer WQ) */
  uchar const direct_pay[ 8 ] = { 'D','I','R','E','C','T','0','1' };
  uint  const outer_chunk0    = mlx5_if->rwq.rq_wqe_buf_chunk[ 0 ];
  ulong const direct_len      = build_udp_frame( fd_chunk_to_laddr( wksp, outer_chunk0 ), peer_ip, bind_ip, 5000U, 8001U, direct_pay, sizeof(direct_pay) );
  mock_push_cqe( &mlx5_if->rwq.rx_cq, rx_cq_prod++, mlx5_if->rwq.wqn, 0U, (uint)direct_len, 0, 0, 0U, 0U, 0U );
  after_credit( ctx, stem, &poll_in, &busy );
  FD_TEST( busy==1 && out_seqs[ 0 ]==1UL && ctx->net.metrics.rx_pkt_cnt==1UL && ctx->net.metrics.rx_gre_cnt==0UL );

  /* 2. Accepted GRE RX variants: plain GRE, VLAN+GRE, Arista 66B outer-padded short GRE,
        and RFC 768 trailing-padded inner UDP (udp_sz < inner_sz - 20). */
  uchar const gre_pay[ 8 ] = { 'G','R','E','_','O','K','0','1' };
  ulong const expected_gre_sz = sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)+sizeof(gre_pay);
  ulong const prev_copy_chunk = gre->copy_chunk;
  ulong const expected_freed  = out_gossip->mcache[ fd_mcache_line_idx( 1UL, mcache_depth ) ].chunk;
  uchar * slot_buf = next_gre_slot_buf( gre );
  ulong len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  push_gre_rx_and_poll( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U );
  FD_TEST( out_seqs[ 0 ]==2UL && ctx->net.metrics.rx_gre_cnt==1UL && ctx->net.metrics.rx_vlan_cnt==0UL );
  FD_TEST( gre->copy_chunk==expected_freed );
  fd_frag_meta_t m = out_gossip->mcache[ fd_mcache_line_idx( 1UL, mcache_depth ) ];
  FD_TEST( m.chunk==prev_copy_chunk && m.ctl==0U && m.sz==expected_gre_sz );
  FD_TEST( !memcmp( (uchar *)fd_chunk_to_laddr( wksp, m.chunk ) + 42UL, gre_pay, sizeof(gre_pay) ) );

  /* VLAN + GRE: verify outer tag stripped and Ethernet net_type rewritten to IPv4 */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 1, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5002U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  push_gre_rx_and_poll( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U );
  FD_TEST( out_seqs[ 0 ]==3UL && ctx->net.metrics.rx_gre_cnt==2UL && ctx->net.metrics.rx_vlan_cnt==1UL );
  m = out_gossip->mcache[ fd_mcache_line_idx( 2UL, mcache_depth ) ];
  uchar const * vlan_out = (uchar const *)fd_chunk_to_laddr_const( wksp, m.chunk );
  FD_TEST( m.ctl==0U && m.sz==expected_gre_sz );
  FD_TEST( ((fd_eth_hdr_t const *)vlan_out)->net_type==fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
  FD_TEST( !memcmp( vlan_out + 42UL, gre_pay, sizeof(gre_pay) ) );

  /* Arista 66B outer-padded short GRE (1B inner payload + 13B outer pad) */
  uchar const one_byte = 0x5aU;
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5003U, 8001U, &one_byte, 1UL, 13UL );
  push_gre_rx_and_poll( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U );
  FD_TEST( out_seqs[ 0 ]==4UL && ctx->net.metrics.rx_gre_cnt==3UL );
  m = out_gossip->mcache[ fd_mcache_line_idx( 3UL, mcache_depth ) ];
  FD_TEST( m.ctl==0U && m.sz==sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)+1UL );
  FD_TEST( ((uchar *)fd_chunk_to_laddr( wksp, m.chunk ))[ 42UL ]==0x5aU );

  /* RFC 768 trailing-padded inner UDP (inner_sz = 20 + 8 + 8 = 36, udp_len = 12 < 16) */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5004U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_udp_hdr_t *)(slot_buf + 14UL + 20UL + 4UL + 20UL))->net_len = fd_ushort_bswap( 12U );
  push_gre_rx_and_poll( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U );
  FD_TEST( out_seqs[ 0 ]==5UL && ctx->net.metrics.rx_gre_cnt==4UL );
  m = out_gossip->mcache[ fd_mcache_line_idx( 4UL, mcache_depth ) ];
  FD_TEST( m.ctl==0U && m.sz==expected_gre_sz );

  /* 3. Per-case GRE pre-filter drop / skip classification verification */

  /* GRE CQE bad FCS -> MALFORMED */
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, 60UL, FD_MLX4_CQE_BAD_FCS_MASK, 1UL, 0UL, 0UL, 0UL );

  /* Too short (<14) -> MALFORMED */
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, 10UL, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Truncated VLAN (<18) -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  ((fd_eth_hdr_t *)slot_buf)->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_VLAN );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, 16UL, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Non-IPv4 EtherType (ARP) -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  ((fd_eth_hdr_t *)slot_buf)->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, 60UL, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Outer non-GRE (plain UDP) -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_udp_frame( slot_buf, peer_ip, bind_ip, 5000U, 8001U, gre_pay, sizeof(gre_pay) );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Unrelated GRE tunnel (even if fragmented) -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, FD_IP4_ADDR( 198, 51, 100, 99 ), gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_ip4_hdr_t *)(slot_buf + 14UL))->net_frag_off = fd_ushort_bswap( 0x2000U );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Wrong GRE local IP -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, local_eth_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Configured tunnel outer bad checksum -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_ip4_hdr_t *)(slot_buf + 14UL))->check ^= 0xffffU;
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Configured tunnel outer IPv4 options -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_ip4_hdr_t *)(slot_buf + 14UL))->verihl = FD_IP4_VERIHL( 4, 6 );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Configured tunnel outer fragmented IPv4 -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  fd_ip4_hdr_t * oip_frag = (fd_ip4_hdr_t *)(slot_buf + 14UL);
  oip_frag->net_frag_off = fd_ushort_bswap( 0x2000U );
  oip_frag->check        = 0U;
  oip_frag->check        = fd_ip4_hdr_check_fast( oip_frag );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Configured tunnel bad GRE flags/version -> GRE_INVALID */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_gre_hdr_t *)(slot_buf + 34UL))->flags_version = fd_ushort_bswap( 0x2000U );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 1UL, 0UL, 0UL );

  /* Configured tunnel non-IPv4 GRE protocol -> GRE_INVALID */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_gre_hdr_t *)(slot_buf + 34UL))->protocol = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 1UL, 0UL, 0UL );

  /* Inner TCP (non-UDP, even if fragmented) -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  fd_ip4_hdr_t * iip = (fd_ip4_hdr_t *)(slot_buf + 38UL);
  iip->protocol     = FD_IP4_HDR_PROTOCOL_TCP;
  iip->net_frag_off = fd_ushort_bswap( 0x2000U );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Inner wrong dst IP -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, FD_IP4_ADDR( 10, 0, 0, 99 ), 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Inner bad IPv4 checksum -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_ip4_hdr_t *)(slot_buf + 38UL))->check ^= 0xffffU;
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Inner fragmented UDP -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  fd_ip4_hdr_t * iip_frag = (fd_ip4_hdr_t *)(slot_buf + 38UL);
  iip_frag->net_frag_off = fd_ushort_bswap( 0x2000U );
  iip_frag->check        = 0U;
  iip_frag->check        = fd_ip4_hdr_check_fast( iip_frag );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Inner unregistered UDP port -> SKIPPED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 9999U, gre_pay, sizeof(gre_pay), 0UL );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* Inner configured but unmapped UDP port (8009) -> DST_PORT_UNBOUND */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8009U, gre_pay, sizeof(gre_pay), 0UL );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 1UL, 0UL );

  /* Inner udp_len > inner_sz - 20 -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, peer_ip, bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  ((fd_udp_hdr_t *)(slot_buf + 58UL))->net_len = fd_ushort_bswap( 100U );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* Inner multicast source IP -> MALFORMED */
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, gre_local_ip, FD_IP4_ADDR( 224, 0, 0, 1 ), bind_ip, 5001U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 1UL, 0UL, 0UL, 0UL );

  /* 4. Live during_housekeeping() GRE tunnel refresh (seqlock bump):
        wildcard local_ip==0 accepts FIB-local IP and rejects nonlocal/loopback/mcast/bcast;
        removing GRE netdev sets tunnel_cnt==0 and counts subsequent GRE as SKIPPED. */
  netdev_shared->dev_tbl[ 2 ].gre_src_ip = 0U;
  netdev_shared->hdr->seqlock += 2UL;
  during_housekeeping( ctx );
  FD_TEST( gre->tunnel_cnt==1UL && gre->remote_ip[ 0 ]==gre_remote_ip && gre->local_ip[ 0 ]==0U );

  ulong seq_before = out_seqs[ 0 ];
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, local_eth_ip, peer_ip, bind_ip, 5005U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  push_gre_rx_and_poll( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U );
  FD_TEST( out_seqs[ 0 ]==seq_before+1UL );

  uint const bad_locals[ 4 ] = {
    FD_IP4_ADDR( 198, 51, 100, 77 ), /* non-local */
    FD_IP4_ADDR( 127,  0,   0,  1 ), /* loopback */
    FD_IP4_ADDR( 224,  0,   0,  1 ), /* multicast */
    FD_IP4_ADDR( 255,255, 255,255 ), /* broadcast */
  };
  for( ulong i=0UL; i<4UL; i++ ) {
    slot_buf = next_gre_slot_buf( gre );
    len = build_gre_frame( slot_buf, 0, gre_remote_ip, bad_locals[ i ], peer_ip, bind_ip, 5005U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
    expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );
  }

  /* 5. Exercise full GRE RQ batch refill (>= 64 completions so gre->rwq
        flushes and wraps), then deliver a real accepted GRE packet on a
        recycled slot to verify slot tracking across wraparound. */
  uint const gre_prod_before = gre->rwq.rq_prod;
  for( uint i=0U; i<FD_MLX5_BATCH_SIZE; i++ ) {
    slot_buf = next_gre_slot_buf( gre );
    ((fd_eth_hdr_t *)slot_buf)->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
    expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, 60UL, 0U, 0UL, 0UL, 0UL, 1UL );
  }
  FD_TEST( gre->rwq.rq_prod==gre_prod_before + FD_MLX5_BATCH_SIZE );

  seq_before = out_seqs[ 0 ];
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, local_eth_ip, peer_ip, bind_ip, 5006U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  push_gre_rx_and_poll( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U );
  FD_TEST( out_seqs[ 0 ]==seq_before+1UL );

  /* Remove GRE interface and verify housekeeping drops tunnel */
  netdev_shared->hdr->dev_cnt = 2U;
  netdev_shared->hdr->seqlock += 2UL;
  during_housekeeping( ctx );
  FD_TEST( gre->tunnel_cnt==0UL );
  slot_buf = next_gre_slot_buf( gre );
  len = build_gre_frame( slot_buf, 0, gre_remote_ip, local_eth_ip, peer_ip, bind_ip, 5005U, 8001U, gre_pay, sizeof(gre_pay), 0UL );
  expect_gre_reject( ctx, mlx5_if, stem, &rx_cq_prod, len, 0U, 0UL, 0UL, 0UL, 1UL );

  /* 6. Full-SQ (95/128) auto-flush, 96th regular TX drop, and owned-port
        loopback succeeding while SQ is full. */
  uint const max_inflight = tx_depth - FD_MLX4_SQ_SPARE_WQES;
  ulong const tx_chunk = ctx->net.in_dcache_ctx[ 0 ].chunk0;
  uchar * tx_in_buf = fd_chunk_to_laddr( wksp, tx_chunk );
  ulong const tx_len = build_udp_frame( tx_in_buf, bind_ip, peer_ip, 8001U, 5000U, direct_pay, sizeof(direct_pay) );
  ulong const tx_sig = fd_disco_netmux_sig( peer_ip, 5000U, peer_ip, DST_PROTO_OUTGOING, 42UL );
  for( uint i=0U; i<max_inflight; i++ ) {
    FD_TEST( !before_frag( ctx, 0UL, (ulong)i, tx_sig ) );
    during_frag( ctx, 0UL, (ulong)i, tx_sig, tx_chunk, tx_len, 0UL );
    after_frag ( ctx, 0UL, (ulong)i, tx_sig, tx_len, 0UL, 0UL, stem );
  }
  FD_TEST( mlx5_if->tx_qp.sq_prod==max_inflight );
  FD_TEST( mlx5_if->tx_qp.sq_posted==max_inflight ); /* immediate flush at capacity */
  FD_TEST( before_frag( ctx, 0UL, 999UL, tx_sig )==1 );
  FD_TEST( ctx->metrics.tx_no_buffer_cnt==1UL );

  /* Owned-port loopback must still succeed at 95/128 SQ capacity */
  ulong const lo_len = build_udp_frame( tx_in_buf, bind_ip, bind_ip, 5555U, 8001U, direct_pay, sizeof(direct_pay) );
  ulong const lo_sig = fd_disco_netmux_sig( bind_ip, 8001U, bind_ip, DST_PROTO_OUTGOING, 42UL );
  ulong const seq_pre_lo = out_seqs[ 0 ];
  FD_TEST( !before_frag( ctx, 0UL, 1000UL, lo_sig ) );
  during_frag( ctx, 0UL, 1000UL, lo_sig, tx_chunk, lo_len, 0UL );
  after_frag ( ctx, 0UL, 1000UL, lo_sig, lo_len, 0UL, 0UL, stem );
  FD_TEST( out_seqs[ 0 ]==seq_pre_lo+1UL );
  FD_TEST( mlx5_if->tx_qp.sq_prod==max_inflight );

  /* 7. Verify metrics_write via fd_metrics_register */
  ulong metrics_buf[ FD_METRICS_FOOTPRINT( 0UL ) / sizeof(ulong) ];
  FD_TEST( fd_metrics_register( fd_metrics_new( metrics_buf, 0UL ) ) );
  metrics_write( ctx );
  FD_TEST( FD_MCNT_GET  ( MLX5, GRE_PKT_RX      )==ctx->net.metrics.rx_gre_cnt );
  FD_TEST( FD_MCNT_GET  ( MLX5, GRE_MIRROR_PKT_SKIPPED )==ctx->metrics.gre_mirror_skipped_cnt );
  FD_TEST( FD_MGAUGE_GET( MLX5, TX_BUFFER_USED  )==max_inflight );
  FD_TEST( FD_MGAUGE_GET( MLX5, TX_BUFFER_FREE  )==0UL );
  FD_TEST( FD_MGAUGE_GET( MLX5, RX_BUFFER_FREE  )==(ulong)(mlx5_if->rwq.rq_prod-mlx5_if->rwq.rq_cons) +
                                                   (ulong)(gre->rwq.rq_prod-gre->rwq.rq_cons) );

  FD_TEST( !close( async_pipe[ 0 ] ) );
  FD_TEST( !close( async_pipe[ 1 ] ) );
  fd_wksp_delete_anonymous( wksp );
}

static void
test_uverbs_invalid_args( void ) {
  fd_uverbs_ctx_t       uverbs = { .cmd_fd = -1, .async_fd = -1, .port_num = 1U };
  fd_uverbs_pd_t        pd     = { .ctx = &uverbs, .handle = 1U };
  fd_mlx5_uverbs_tile_t tiles[ 1 ];
  fd_mlx5_rss_qp_t      rss_qp = {0};
  uchar const           mac[ 6 ] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
  fd_memset( tiles, 0, sizeof(tiles) );

  /* Shared uverbs helpers */
  fd_uverbs_ctx_t fake_ctx = { .cmd_fd = 999, .async_fd = -1, .port_num = 1U };
  fd_uverbs_pd_t  fake_pd  = { .ctx = &fake_ctx, .handle = 1U };
  uint lkey = 0U;
  FD_TEST( !fd_uverbs_alloc_pd( &pd, &fake_ctx, 6UL  ) && errno==EINVAL ); /* non-4B aligned */
  FD_TEST( !fd_uverbs_alloc_pd( &pd, &fake_ctx, 20UL ) && errno==EINVAL ); /* >16B */
  FD_TEST( !fd_uverbs_register_mr( &lkey, &fake_pd, (void *)0x1000UL, 4096UL, 0x1004UL, 1UL<<30 ) && errno==EINVAL ); /* page offset mismatch */
  FD_TEST( !fd_uverbs_map_uar( NULL, 0UL ) && errno==EINVAL );
  FD_TEST( !fd_uverbs_map_uar( &uverbs, 0UL ) && errno==EINVAL );
  FD_TEST( !fd_uverbs_map_uar( &fake_ctx, 1UL ) && errno==EINVAL );

  /* fd_mlx4_tile_if_mac validation (must leave mac untouched on every error) */
  uchar out_mac[ 6 ] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
  FD_TEST( fd_mlx4_tile_if_mac( NULL,    "eth0"             )==-1 && errno==EINVAL );
  FD_TEST( fd_mlx4_tile_if_mac( out_mac, NULL               )==-1 && errno==EINVAL );
  FD_TEST( fd_mlx4_tile_if_mac( out_mac, ""                 )==-1 && errno==EINVAL );
  FD_TEST( fd_mlx4_tile_if_mac( out_mac, "1234567890123456" )==-1 && errno==EINVAL ); /* >= IF_NAMESIZE */
  FD_TEST( fd_mlx4_tile_if_mac( out_mac, "no_such_if0"      )==-1 && errno==ENODEV );
  FD_TEST( fd_mlx4_tile_if_mac( out_mac, "lo"               )==-1 && errno==EPROTONOSUPPORT );
  FD_TEST( out_mac[0]==0xaa && out_mac[5]==0xff );

  /* fd_mlx4_uverbs_init validation (tile count, 1:1 IOVA, queue depths, and pointers) */
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 0UL,                  &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 3UL,                  &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, FD_MLX5_TILE_MAX+1UL, &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL,                  NULL,    NULL, "mlx4_0", 1U ) && errno==EINVAL );

  fd_mlx5_rwq_t   rwq   = {
    .rq      = (fd_mlx5_rq_wqe_t *)0x1040UL,
    .control = (fd_mlx5_rwq_control_t *)0x2000UL,
    .depth   = 64U,
    .rx_cq   = { .entries = (fd_mlx5_cqe_t *)0x3000UL, .control = (fd_mlx5_cq_control_t *)0x4000UL, .depth = 64U },
  };
  fd_mlx5_rwq_t   grwq  = {
    .rq      = (fd_mlx5_rq_wqe_t *)0x5040UL,
    .control = (fd_mlx5_rwq_control_t *)0x6000UL,
    .depth   = 32U,
  };
  fd_mlx5_tx_qp_t tx_qp = {
    .sq      = (fd_mlx5_sq_wqe_t *)0x7000UL,
    .control = (fd_mlx5_qp_control_t *)0x8000UL,
    .depth   = 128U,
    .tx_cq   = { .entries = (fd_mlx5_cqe_t *)0x9000UL, .control = (fd_mlx5_cq_control_t *)0xa000UL, .depth = 128U },
  };
  tiles[ 0 ] = (fd_mlx5_uverbs_tile_t) {
    .rwq = &rwq, .gre_rwq = &grwq, .tx_qp = &tx_qp, .lkey = &lkey, .gre_lkey = &lkey,
    .packet_memory = (void *)0x10000UL, .packet_memory_sz = 4096UL, .packet_iova = 0x10000UL,
    .gre_packet_memory = (void *)0x20000UL, .gre_packet_memory_sz = 4096UL, .gre_packet_iova = 0x20000UL,
  };

  /* Reject non-1:1 IOVA (Linux mlx4_ib_reg_user_mr MTT misalignment guard) */
  tiles[ 0 ].packet_iova = 0x30000UL;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );
  tiles[ 0 ].packet_iova = 0x10000UL;
  grwq.depth = 64U; rwq.rx_cq.depth = 128U;
  tiles[ 0 ].gre_packet_iova = 0x30000UL;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, &rss_qp, "mlx4_0", 1U ) && errno==EINVAL );
  tiles[ 0 ].gre_packet_iova = 0x20000UL;

  /* Reject mismatched queue depths and invalid rq base (< FD_MLX4_RQ_DUMMY_SQ_SZ) */
  grwq.depth = 32U;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, &rss_qp, "mlx4_0", 1U ) && errno==EINVAL );
  grwq.depth = 64U; rwq.rx_cq.depth = 64U;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, &rss_qp, "mlx4_0", 1U ) && errno==EINVAL );
  tx_qp.tx_cq.depth = 64U;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );
  tx_qp.tx_cq.depth = 128U; rwq.depth = 1U; rwq.rx_cq.depth = 1U;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );
  rwq.depth = 64U; rwq.rx_cq.depth = 64U; rwq.rq = (fd_mlx5_rq_wqe_t *)32UL;
  FD_TEST( !fd_mlx4_uverbs_init( &uverbs, tiles, 1UL, &rss_qp, NULL, "mlx4_0", 1U ) && errno==EINVAL );

  /* Flow creation arg checks (use valid fake_ctx so dst_port==0 is exercised directly) */
  FD_TEST( fd_mlx4_uverbs_create_udp_flow( &uverbs,   &rss_qp, mac, 0U, 8001U )==-1 && errno==EINVAL );
  FD_TEST( fd_mlx4_uverbs_create_udp_flow( &fake_ctx, &rss_qp, mac, 0U, 0U    )==-1 && errno==EINVAL );
  FD_TEST( fd_mlx4_uverbs_create_gre_sniffer_flow( &uverbs, &rss_qp )==-1 && errno==EINVAL );
}

static void
test_hardware_setup_probe( char const * rdma_name,
                           uint         port_num,
                           uint         rx_depth,
                           uint         tx_depth,
                           ulong        tile_cnt,
                           int          listen_gre ) {
  FD_TEST( tile_cnt && fd_ulong_is_pow2( tile_cnt ) && tile_cnt<=FD_MLX5_TILE_MAX );
  ulong q_fp = fd_mlx4_queue_footprint( rx_depth, tx_depth, listen_gre );
  fd_mlx5_tile_if_t     ifs   [ FD_MLX5_TILE_MAX ];
  fd_mlx4_gre_t *       gres  [ FD_MLX5_TILE_MAX ];
  fd_mlx5_uverbs_tile_t queues[ FD_MLX5_TILE_MAX ];
  void *                q_mems[ FD_MLX5_TILE_MAX ];
  void *                p_mems[ FD_MLX5_TILE_MAX ];
  fd_memset( ifs,  0, sizeof(ifs)  );
  fd_memset( gres, 0, sizeof(gres) );

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    void * q_mem = mmap( NULL, q_fp, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
    void * p_mem = mmap( NULL, 4096UL, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
    FD_TEST( q_mem!=MAP_FAILED && p_mem!=MAP_FAILED );
    q_mems[ i ] = q_mem;
    p_mems[ i ] = p_mem;
    FD_TEST( fd_mlx4_hw_init_queues( &ifs[ i ], &gres[ i ], q_mem, rx_depth, tx_depth, listen_gre ) );
    fd_mlx4_gre_t * g = gres[ i ];
    ifs[ i ].rx_comp_channel_fd = -1;
    queues[ i ] = (fd_mlx5_uverbs_tile_t) {
      .rwq                  = &ifs[ i ].rwq,
      .gre_rwq              = g ? &g->rwq : NULL,
      .tx_qp                = &ifs[ i ].tx_qp,
      .lkey                 = &ifs[ i ].lkey,
      .gre_lkey             = g ? &g->lkey : NULL,
      .rx_comp_channel_fd   = &ifs[ i ].rx_comp_channel_fd,
      .packet_memory        = p_mem,
      .packet_memory_sz     = 4096UL,
      .packet_iova          = (ulong)p_mem,
      .gre_packet_memory    = g ? g->pkt_buf : NULL,
      .gre_packet_memory_sz = g ? (ulong)rx_depth*FD_NET_MTU : 0UL,
      .gre_packet_iova      = g ? g->pkt_iova : 0UL,
    };
  }

  fd_mlx5_rss_qp_t outer_rss_qp = {0};
  fd_mlx5_rss_qp_t gre_rss_qp   = {0};
  FD_TEST( fd_mlx4_uverbs_init( &ifs[ 0 ].uverbs, queues, tile_cnt,
                                &outer_rss_qp,
                                listen_gre ? &gre_rss_qp : NULL,
                                rdma_name, port_num ) );

  FD_TEST( (ifs[ 0 ].rwq.wqn & (uint)(tile_cnt-1UL))==0U );
  if( listen_gre ) FD_TEST( (gres[ 0 ]->rwq.wqn & (uint)(tile_cnt-1UL))==0U );
  for( ulong i=1UL; i<tile_cnt; i++ ) {
    FD_TEST( ifs[ i ].rwq.wqn==ifs[ 0 ].rwq.wqn+(uint)i );
    if( listen_gre ) FD_TEST( gres[ i ]->rwq.wqn==gres[ 0 ]->rwq.wqn+(uint)i );
  }

  volatile uchar * uar = fd_uverbs_map_uar( &ifs[ 0 ].uverbs, 0UL );
  FD_TEST( uar!=NULL );

  uchar mac[ 6 ] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
  FD_TEST( !fd_mlx4_uverbs_create_udp_flow( &ifs[ 0 ].uverbs, &outer_rss_qp, mac, 0U, 19877U ) );
  if( listen_gre ) {
    FD_TEST( !fd_mlx4_uverbs_create_gre_sniffer_flow( &ifs[ 0 ].uverbs, &gre_rss_qp ) );
  }

  FD_LOG_NOTICE(( "mlx4 hardware setup probe passed (dev=%s port=%u tiles=%lu gre=%d wqn0=0x%x gre_wqn0=0x%x tx_qpn0=0x%x)",
                  rdma_name, port_num, tile_cnt, listen_gre,
                  ifs[ 0 ].rwq.wqn, listen_gre ? gres[ 0 ]->rwq.wqn : 0U, ifs[ 0 ].tx_qp.qpn ));

  FD_TEST( !munmap( (void *)(ulong)uar, FD_MLX5_PAGE_SZ ) );
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    if( ifs[ i ].rx_comp_channel_fd>=0 ) close( ifs[ i ].rx_comp_channel_fd );
  }
  fd_uverbs_close_ctx( &ifs[ 0 ].uverbs );
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    FD_TEST( !munmap( q_mems[ i ], q_fp   ) );
    FD_TEST( !munmap( p_mems[ i ], 4096UL ) );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_queue_footprint();
  test_rx_cqe_and_gre_demux();
  test_rx_cq_arm_and_prevent_park();
  test_tx_wqe_ring_and_wraparound();
  test_uverbs_invalid_args();
  test_tile_end_to_end_rx_gre_tx();

  (void)fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, NULL );
  (void)fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 0UL  );
  (void)fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, 0UL  );
  if( FD_UNLIKELY( argc>7 ) ) FD_LOG_ERR(( "too many arguments" ));
  if( argc>1 ) {
    ulong port       = argc>2 ? fd_cstr_to_ulong( argv[ 2 ] ) : 1UL;
    ulong rx_depth   = argc>3 ? fd_cstr_to_ulong( argv[ 3 ] ) : 256UL;
    ulong tx_depth   = argc>4 ? fd_cstr_to_ulong( argv[ 4 ] ) : 256UL;
    ulong tile_cnt   = argc>5 ? fd_cstr_to_ulong( argv[ 5 ] ) : 1UL;
    ulong listen_gre = argc>6 ? fd_cstr_to_ulong( argv[ 6 ] ) : 1UL;
    FD_TEST( port<=UINT_MAX && rx_depth<=UINT_MAX && tx_depth<=UINT_MAX );
    test_hardware_setup_probe( argv[ 1 ], (uint)port, (uint)rx_depth, (uint)tx_depth, tile_cnt, !!listen_gre );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
