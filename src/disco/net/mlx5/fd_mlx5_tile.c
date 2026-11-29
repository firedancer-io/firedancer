#define _GNU_SOURCE /* sendmmsg */
/* The mlx5 tile translates Ethernet frames between mlx5 work/completion
   queues and fd_tango traffic.

   An mlx5 queue pair (QP) contains a send queue (SQ) and a receive queue
   (RQ).  Work queue entries (WQEs) encode posted work.  Completion
   queue entries (CQEs) report completed work through completion queues
   (CQs).  The mlx5 tile uses separate CQs for TX and RX, one each. */

#include "../fd_net_tile.h"
#include "../fd_net_tile_private.h"
#include "fd_mlx5_private.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stddef.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "../../metrics/fd_metrics.h"
#include "../../topo/fd_topo.h"
#include "../../sleep/fd_sleep.h"

#include "../../../waltz/ip/fd_iproute.h"
#include "../../../util/net/fd_eth.h"
#include "../../../util/net/fd_gre.h"
#include "../../../util/net/fd_ip4.h"
#include "../../../util/net/fd_udp.h"
#include "../../../util/pod/fd_pod_format.h"

#include <unistd.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <linux/rtnetlink.h>
#include <rdma/ib_user_verbs.h>

#define FD_SOCKADDR_IN_SZ sizeof(struct sockaddr_in)
#include "generated/fd_mlx5_tile_seccomp.h"


#define FD_MLX5_TX_FLUSH_TIMEOUT_NS (20000L)  /* 20us */
#define FD_MLX5_LO_TX_TIMEOUT_NS    (500000L) /* 500us */

/* Linux names these UAR offsets MLX5_CQ_DOORBELL and MLX5_BF_OFFSET. */
#define FD_MLX5_UAR_CQ_DB_OFFSET (0x20UL)
#define FD_MLX5_UAR_SQ_DB_OFFSET (0x800UL)

/* epoll data of the async fd in the park set (the completion channel
   is tagged with its fd, the doorbell with FD_SLEEP_EPOLL_DOORBELL). */
#define FD_MLX5_EPOLL_ASYNC (ULONG_MAX-1UL)

/* mlx5 CQ arm doorbells use the event sequence in bits 28 and 29. */
#define FD_MLX5_CQ_ARM_SN_MASK  ( 3U)
#define FD_MLX5_CQ_ARM_SN_SHIFT (28U)

/* FD_MLX5_SQ_* are options in a SQ WQE to request certain NIC behaviour.
   SEND requests packet transmission.  CQ_UPDATE requests a CQE. */
#define FD_MLX5_SQ_SEND_PKT    (0x0aU) /* SEND */
#define FD_MLX5_SQ_REQUEST_CQE (0x08U) /* CQ_UPDATE */

/* FD_MLX5_CQE_OP_* are mlx5 CQE opcodes used to classify TX and RX completions */
#define FD_MLX5_CQE_OP_TX_OK   ( 0U) /* MLX5_CQE_REQ */
#define FD_MLX5_CQE_OP_RX_OK   ( 2U) /* MLX5_CQE_RESP_SEND */
#define FD_MLX5_CQE_OP_TX_ERR  (13U) /* MLX5_CQE_REQ_ERR */
#define FD_MLX5_CQE_OP_RX_ERR  (14U) /* MLX5_CQE_RESP_ERR */
#define FD_MLX5_CQE_OP_INVALID (15U)
#define FD_MLX5_CQE_OWNER_MASK ( 1U) /* MLX5_CQE_OWNER_MASK */

#define FD_MLX5_CQE_SYNDROME_LOCAL_LENGTH_ERR (0x01U) /* received packet's length exceeded FD_NET_MTU */

/* FD_MLX5_ASYNC_EVENT_* are Linux enum ib_event_type values delivered
   in ib_uverbs_async_event_desc.event_type. */
#define FD_MLX5_ASYNC_EVENT_CQ_ERR        ( 0U)
#define FD_MLX5_ASYNC_EVENT_QP_FATAL      ( 1U)
#define FD_MLX5_ASYNC_EVENT_QP_REQ_ERR    ( 2U)
#define FD_MLX5_ASYNC_EVENT_QP_ACCESS_ERR ( 3U)
#define FD_MLX5_ASYNC_EVENT_DEVICE_FATAL  ( 8U)
#define FD_MLX5_ASYNC_EVENT_WQ_FATAL      (19U)

/* The fd_mlx5_hw_* structs below define WQE and CQE formats in the
   mlx5 hardware interface.  The links show the corresponding definitions
   in the Linux mlx5 driver. */

/* https://elixir.bootlin.com/linux/v7.1.8/source/include/linux/mlx5/qp.h#L205 */
struct __attribute__((packed)) fd_mlx5_hw_wqe_ctrl_seg {
  /* mlx5 packs opmod, WQE index, opcode, QP number, and WQE segment
     count into two big-endian 32-bit words. */
  uint  opmod_idx_opcode;
  uint  qpn_ds;

  uchar signature;
  uchar reserved[2];
  uchar flags;
  uint  imm;
};
typedef struct fd_mlx5_hw_wqe_ctrl_seg fd_mlx5_hw_wqe_ctrl_seg_t;

/* https://elixir.bootlin.com/linux/v7.1.8/source/include/linux/mlx5/qp.h#L265 */
struct __attribute__((packed)) fd_mlx5_hw_wqe_eth_seg {
  uchar  reserved[12];
  ushort inline_hdr_sz;
  uchar  inline_hdr[2];
};
typedef struct fd_mlx5_hw_wqe_eth_seg fd_mlx5_hw_wqe_eth_seg_t;

/* https://elixir.bootlin.com/linux/v7.1.8/source/include/linux/mlx5/qp.h#L364 */
struct __attribute__((packed)) fd_mlx5_hw_wqe_data_seg {
  uint  byte_cnt;
  uint  lkey;
  ulong addr;
};
typedef struct fd_mlx5_hw_wqe_data_seg fd_mlx5_hw_wqe_data_seg_t;

/* https://elixir.bootlin.com/linux/v7.1.8/source/include/linux/mlx5/device.h#L824 */
struct __attribute__((packed,may_alias)) fd_mlx5_hw_cqe64 {
  uchar  reserved0[44];
  uint   byte_cnt;
  uchar  reserved1[6];
  uchar  vendor_err;
  uchar  syndrome;
  uint   sop_drop_qpn;
  ushort wqe_counter;
  uchar  signature;
  uchar  op_own;
};
typedef struct fd_mlx5_hw_cqe64 fd_mlx5_hw_cqe64_t;

struct fd_mlx5_tile_rx_comp {
  ulong chunk;
  uint  byte_len;
  uint  opcode;
};
typedef struct fd_mlx5_tile_rx_comp fd_mlx5_tile_rx_comp_t;

/* fd_mlx5_tile_t is private tile state */
struct __attribute__((aligned(64UL))) fd_mlx5_tile {
  fd_net_tile_t   net;
  uint            batch_size; /* used for both SQ/RQ and TX/RX CQ batching */
  ulong           netdev_seq; /* netdev_shared seqlock value of the net.router.netdev_tbl copy */
  uint            prepared;
  uint            lkey;
  uint            pay_lkey;
  ulong           pay_wksp_iova;
  fd_uverbs_ctx_t uverbs;

  /* RX */
  fd_mlx5_rwq_t rwq;
  fd_mlx5_cq_t  rx_cq;
  uint          rq_pending_cnt;
  uint          rq_pending_chunk[ FD_MLX5_BATCH_SIZE ];

  /* TX */
  fd_mlx5_tx_qp_t tx_qp;
  fd_mlx5_cq_t    tx_cq;
  uint *          sq_wqe_buf_chunk; /* maps SQ WQEs to packet buffers */
  long            sq_flush_deadline_ticks;
  long            sq_flush_timeout_ticks;

  /* Efficient mode only */
  uint has_out_credit;
  int  epoll_fd;
  int  rx_comp_channel_fd; /* completion channel of rx_cq, -1 if not efficient mode */

  /* Loopback socket TX, used only by mlx5:0 */
  uint               lo_tx_cnt;
  int                lo_tx_sock;
  long               lo_tx_deadline_ticks;
  long               lo_tx_timeout_ticks;
  struct mmsghdr     lo_tx_msg [ FD_MLX5_BATCH_SIZE ];
  struct iovec       lo_tx_iov [ FD_MLX5_BATCH_SIZE ];
  struct sockaddr_in lo_tx_addr[ FD_MLX5_BATCH_SIZE ];
  uchar              lo_tx_buf [ FD_MLX5_BATCH_SIZE ][ FD_NET_MTU ];

  /* Metric tracking */
  struct {
    ulong tx_no_buffer_cnt;
  } metrics;
};
typedef struct fd_mlx5_tile fd_mlx5_tile_t;

static ulong
fd_mlx5_queue_footprint( uint rx_depth,
                         uint tx_depth ) {
  ulong layout = FD_LAYOUT_INIT;
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, rx_depth*sizeof(fd_mlx5_cqe_t)    );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, tx_depth*sizeof(fd_mlx5_cqe_t)    );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, rx_depth*sizeof(fd_mlx5_rq_wqe_t) );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, tx_depth*sizeof(fd_mlx5_sq_wqe_t) );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, rx_depth*sizeof(uint)             );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, tx_depth*sizeof(uint)             );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, tx_depth*sizeof(uchar)            );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, FD_MLX5_PAGE_SZ                   );
  return FD_LAYOUT_FINI( layout, FD_MLX5_PAGE_SZ );
}

static void
fd_mlx5_hw_invalidate_cqes( fd_mlx5_cqe_t * cqes,
                            uint            depth ) {
  for( uint i=0U; i<depth; i++ ) {
    fd_mlx5_hw_cqe64_t * hw_cqe = (fd_mlx5_hw_cqe64_t *)(cqes+i);
    hw_cqe->op_own = (uchar)(FD_MLX5_CQE_OP_INVALID<<4);
  }
}

static fd_mlx5_tile_t *
fd_mlx5_hw_join_queues( fd_mlx5_tile_t * ctx,
                        void *           queue_memory,
                        uint             rx_depth,
                        uint             tx_depth ) {
  ulong const queue_footprint = fd_mlx5_queue_footprint( rx_depth, tx_depth );
  FD_SCRATCH_ALLOC_INIT( queue, queue_memory );
  fd_mlx5_cqe_t *    rx_cqes          = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_depth*sizeof(fd_mlx5_cqe_t)    );
  fd_mlx5_cqe_t *    tx_cqes          = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(fd_mlx5_cqe_t)    );
  fd_mlx5_rq_wqe_t * rq               = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_depth*sizeof(fd_mlx5_rq_wqe_t) );
  fd_mlx5_sq_wqe_t * sq               = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(fd_mlx5_sq_wqe_t) );
  uint *             rq_wqe_buf_chunk = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_depth*sizeof(uint)             );
  uint *             sq_wqe_frame_sz  = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(uint)             );
  uchar *            sq_wqe_extra_bb  = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(uchar)            );
  uchar *            control          = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, FD_MLX5_PAGE_SZ                   );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( queue, FD_MLX5_PAGE_SZ )==(ulong)queue_memory+queue_footprint );

  ctx->rx_cq.entries = rx_cqes;
  ctx->rx_cq.control = (fd_mlx5_cq_control_t *)control;
  ctx->rx_cq.depth   = rx_depth;

  ctx->tx_cq.entries = tx_cqes;
  ctx->tx_cq.control = (fd_mlx5_cq_control_t *)(control+sizeof(fd_mlx5_cq_control_t));
  ctx->tx_cq.depth   = tx_depth;

  ctx->rwq.rq                 = rq;
  ctx->rwq.rx_cq              = &ctx->rx_cq;
  ctx->rwq.depth              = rx_depth;
  ctx->rwq.rq_wqe_buf_chunk   = rq_wqe_buf_chunk;
  ctx->rwq.control            = (fd_mlx5_rwq_control_t *)(control+2UL*sizeof(fd_mlx5_cq_control_t));

  ctx->tx_qp.sq              = sq;
  ctx->tx_qp.tx_cq           = &ctx->tx_cq;
  ctx->tx_qp.depth           = tx_depth;
  ctx->tx_qp.sq_wqe_frame_sz = sq_wqe_frame_sz;
  ctx->tx_qp.sq_wqe_extra_bb = sq_wqe_extra_bb;
  ctx->tx_qp.control         = (fd_mlx5_qp_control_t *)(control+2UL*sizeof(fd_mlx5_cq_control_t)+sizeof(fd_mlx5_rwq_control_t));
  return ctx;
}

static fd_mlx5_tile_t *
fd_mlx5_hw_init_queues( fd_mlx5_tile_t * ctx,
                        void *           queue_memory,
                        uint             rx_depth,
                        uint             tx_depth ) {
  fd_memset( queue_memory, 0, fd_mlx5_queue_footprint( rx_depth, tx_depth ) );
  FD_TEST( fd_mlx5_hw_join_queues( ctx, queue_memory, rx_depth, tx_depth ) );
  fd_mlx5_hw_invalidate_cqes( ctx->rx_cq.entries, rx_depth );
  fd_mlx5_hw_invalidate_cqes( ctx->tx_cq.entries, tx_depth );
  return ctx;
}

/* fd_mlx5_tile_tx_chunk returns the buffer paired with SQ WQE sq_idx.
   The buffer is reusable once sq_cons advances past that WQE. */
static inline uint
fd_mlx5_tile_tx_chunk( fd_mlx5_tile_t const * ctx,
                       uint                   sq_idx ) {
  return ctx->sq_wqe_buf_chunk[ sq_idx & (ctx->tx_qp.depth-1U) ];
}

static inline void
fd_mlx5_hw_dma_to_device( void ) {
#if FD_HAS_X86
  FD_COMPILER_MFENCE();
#elif FD_HAS_ARM
  __asm__ __volatile__( "dmb oshst" ::: "memory" );
#elif FD_HAS_RISCV
  __asm__ __volatile__( "fence ow,ow" ::: "memory" );
#else
  FD_HW_MFENCE_ST();
#endif
}

static inline void
fd_mlx5_hw_dma_from_device( void ) {
#if FD_HAS_X86
  __asm__ __volatile__( "lfence" ::: "memory" );
#elif FD_HAS_ARM
  __asm__ __volatile__( "dmb oshld" ::: "memory" );
#elif FD_HAS_RISCV
  __asm__ __volatile__( "fence ir,ir" ::: "memory" );
#else
  FD_HW_MFENCE();
#endif
}

static inline int
fd_mlx5_hw_init_sq_wqe( fd_mlx5_sq_wqe_t * wqe,
                        uint               sq_idx,
                        uint               qpn,
                        void const *       frame,
                        ulong              frame_iova,
                        ulong              frame_sz,
                        uint               lkey,
                        ulong              inline_hdr_sz ) {
  if( FD_UNLIKELY( !frame_sz || frame_sz>UINT_MAX || qpn>0xffffffU ||
                   inline_hdr_sz>frame_sz || frame_iova>ULONG_MAX-inline_hdr_sz ) ) return 0;
  fd_memset( wqe, 0, sizeof(*wqe) );
  uint const  wqe_seg_cnt      = inline_hdr_sz ? 4U : 3U;
  ulong const wqe_data_seg_off = inline_hdr_sz ? 48UL : 32UL;

  fd_mlx5_hw_wqe_ctrl_seg_t * wqe_ctrl_seg = (fd_mlx5_hw_wqe_ctrl_seg_t *)wqe;
  fd_mlx5_hw_wqe_eth_seg_t *  wqe_eth_seg  = (fd_mlx5_hw_wqe_eth_seg_t *)(wqe->bytes+sizeof(*wqe_ctrl_seg));
  fd_mlx5_hw_wqe_data_seg_t * wqe_data_seg = (fd_mlx5_hw_wqe_data_seg_t *)(wqe->bytes+wqe_data_seg_off);

  wqe_ctrl_seg->opmod_idx_opcode = fd_uint_bswap( ((sq_idx & 0xffffU)<<8) | FD_MLX5_SQ_SEND_PKT );
  wqe_ctrl_seg->qpn_ds           = fd_uint_bswap( (qpn<<8) | wqe_seg_cnt );

  wqe_eth_seg->inline_hdr_sz = fd_ushort_bswap( (ushort)inline_hdr_sz );
  if( inline_hdr_sz ) fd_memcpy( wqe_eth_seg->inline_hdr, frame, inline_hdr_sz );

  wqe_data_seg->byte_cnt = fd_uint_bswap( (uint)(frame_sz-inline_hdr_sz) );
  wqe_data_seg->lkey     = fd_uint_bswap( lkey );
  wqe_data_seg->addr     = fd_ulong_bswap( frame_iova+inline_hdr_sz );
  return 1;
}

static inline int
fd_mlx5_hw_init_sq_wqe_split( fd_mlx5_sq_wqe_t * wqe0,
                              fd_mlx5_sq_wqe_t * wqe1,
                              uint               sq_idx,
                              uint               qpn,
                              void const *       hdr_frame,
                              ulong              hdr_iova,
                              ulong              hdr_sz,
                              uint               hdr_lkey,
                              ulong              pay_iova,
                              ulong              pay_sz,
                              uint               pay_lkey,
                              ulong              inline_hdr_sz ) {
  if( FD_UNLIKELY( !hdr_sz || !pay_sz || hdr_sz>UINT_MAX || pay_sz>UINT_MAX ||
                   qpn>0xffffffU || inline_hdr_sz>=hdr_sz || inline_hdr_sz>18UL ||
                   hdr_iova>ULONG_MAX-inline_hdr_sz || (inline_hdr_sz && !wqe1) ) ) return 0;
  fd_memset( wqe0, 0, sizeof(*wqe0) );
  if( inline_hdr_sz ) fd_memset( wqe1, 0, sizeof(*wqe1) );

  uint const  wqe_seg_cnt       = inline_hdr_sz ? 5U : 4U;
  ulong const wqe_data_seg0_off = inline_hdr_sz ? 48UL : 32UL;

  fd_mlx5_hw_wqe_ctrl_seg_t * wqe_ctrl_seg  = (fd_mlx5_hw_wqe_ctrl_seg_t *)wqe0;
  fd_mlx5_hw_wqe_eth_seg_t *  wqe_eth_seg   = (fd_mlx5_hw_wqe_eth_seg_t *)(wqe0->bytes+sizeof(*wqe_ctrl_seg));
  fd_mlx5_hw_wqe_data_seg_t * wqe_data_seg0 = (fd_mlx5_hw_wqe_data_seg_t *)(wqe0->bytes+wqe_data_seg0_off);
  fd_mlx5_hw_wqe_data_seg_t * wqe_data_seg1 = inline_hdr_sz
                                              ? (fd_mlx5_hw_wqe_data_seg_t *)wqe1->bytes
                                              : (fd_mlx5_hw_wqe_data_seg_t *)(wqe0->bytes+48UL);

  wqe_ctrl_seg->opmod_idx_opcode = fd_uint_bswap( ((sq_idx & 0xffffU)<<8) | FD_MLX5_SQ_SEND_PKT );
  wqe_ctrl_seg->qpn_ds           = fd_uint_bswap( (qpn<<8) | wqe_seg_cnt );

  wqe_eth_seg->inline_hdr_sz = fd_ushort_bswap( (ushort)inline_hdr_sz );
  if( inline_hdr_sz ) fd_memcpy( wqe_eth_seg->inline_hdr, hdr_frame, inline_hdr_sz );

  wqe_data_seg0->byte_cnt = fd_uint_bswap( (uint)(hdr_sz-inline_hdr_sz) );
  wqe_data_seg0->lkey     = fd_uint_bswap( hdr_lkey );
  wqe_data_seg0->addr     = fd_ulong_bswap( hdr_iova+inline_hdr_sz );

  wqe_data_seg1->byte_cnt = fd_uint_bswap( (uint)pay_sz );
  wqe_data_seg1->lkey     = fd_uint_bswap( pay_lkey );
  wqe_data_seg1->addr     = fd_ulong_bswap( pay_iova );
  return 1;
}

static inline void
fd_mlx5_hw_init_rq_wqe( fd_mlx5_rq_wqe_t * wqe,
                        ulong              frame_iova,
                        ulong              frame_sz,
                        uint               lkey ) {
  fd_mlx5_hw_wqe_data_seg_t * wqe_data_seg = (fd_mlx5_hw_wqe_data_seg_t *)wqe;

  wqe_data_seg->byte_cnt = fd_uint_bswap( (uint)frame_sz );
  wqe_data_seg->lkey     = fd_uint_bswap( lkey );
  wqe_data_seg->addr     = fd_ulong_bswap( frame_iova );
}

static inline void
fd_mlx5_hw_ring_sq( fd_mlx5_tx_qp_t *  tx_qp,
                    fd_mlx5_sq_wqe_t * wqe ) {
  fd_mlx5_hw_wqe_ctrl_seg_t * wqe_ctrl_seg = (fd_mlx5_hw_wqe_ctrl_seg_t *)wqe;
  wqe_ctrl_seg->flags                      = FD_MLX5_SQ_REQUEST_CQE;

  fd_mlx5_hw_dma_to_device();
  FD_VOLATILE( tx_qp->control->sq_prod ) = fd_uint_bswap( tx_qp->sq_prod & 0xffffU );
  fd_mlx5_hw_dma_to_device();

  /* Ring the SQ through the non-cached UAR.  The NIC fetches the complete
     WQE from write-back SQ memory. */
  volatile ulong * doorbell_reg = (volatile ulong *)tx_qp->sq_doorbell;
  doorbell_reg[0]               = FD_LOAD( ulong, wqe->bytes );
  FD_COMPILER_MFENCE();
  tx_qp->sq_posted = tx_qp->sq_prod;
}

static inline int
fd_mlx5_hw_sq_enqueue( fd_mlx5_tile_t * ctx,
                       uint             frame_sz ) {
  fd_mlx5_tx_qp_t * tx_qp = &ctx->tx_qp;
  uint const outstanding  = tx_qp->sq_prod-tx_qp->sq_cons;
  if( FD_UNLIKELY( outstanding>=tx_qp->depth ) ) {
    errno = ENOSPC;
    return -1;
  }

  uint const  sq_idx     = tx_qp->sq_prod;
  uint const  chunk      = fd_mlx5_tile_tx_chunk( ctx, sq_idx );
  ulong const frame_iova = (ulong)chunk<<FD_CHUNK_LG_SZ;
  fd_mlx5_sq_wqe_t * wqe = tx_qp->sq+(sq_idx & (tx_qp->depth-1U));
  if( FD_UNLIKELY( !fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, tx_qp->qpn,
                                            fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, chunk ), frame_iova, frame_sz,
                                            ctx->lkey, tx_qp->tx_inline_hdr_sz ) ) ) {
    errno = EINVAL;
    return -1;
  }
  tx_qp->sq_wqe_frame_sz[ sq_idx & (tx_qp->depth-1U) ] = frame_sz;
  if( tx_qp->sq_wqe_extra_bb ) tx_qp->sq_wqe_extra_bb[ sq_idx & (tx_qp->depth-1U) ] = 0U;
  tx_qp->sq_last_wqe_extra_bb = 0U;
  tx_qp->sq_prod++;
  return 0;
}

static inline int
fd_mlx5_hw_sq_enqueue_split( fd_mlx5_tile_t * ctx,
                             uint             hdr_sz,
                             ulong            pay_iova,
                             uint             pay_sz,
                             uint             frame_sz ) {
  fd_mlx5_tx_qp_t * tx_qp      = &ctx->tx_qp;
  uint const        extra_bb   = tx_qp->tx_inline_hdr_sz ? 1U : 0U;
  uint const        wqebb_cnt  = 1U + extra_bb;
  uint const        outstanding = tx_qp->sq_prod-tx_qp->sq_cons;
  if( FD_UNLIKELY( outstanding+wqebb_cnt>tx_qp->depth ) ) {
    errno = ENOSPC;
    return -1;
  }

  uint const  sq_idx     = tx_qp->sq_prod;
  uint const  mask       = tx_qp->depth-1U;
  uint const  chunk      = fd_mlx5_tile_tx_chunk( ctx, sq_idx );
  ulong const frame_iova = (ulong)chunk<<FD_CHUNK_LG_SZ;
  fd_mlx5_sq_wqe_t * wqe0 = tx_qp->sq+(sq_idx & mask);
  fd_mlx5_sq_wqe_t * wqe1 = extra_bb ? (tx_qp->sq+((sq_idx+1U) & mask)) : NULL;
  if( FD_UNLIKELY( !fd_mlx5_hw_init_sq_wqe_split( wqe0, wqe1, sq_idx, tx_qp->qpn,
                                                  fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, chunk ),
                                                  frame_iova, hdr_sz, ctx->lkey,
                                                  pay_iova, pay_sz, ctx->pay_lkey,
                                                  tx_qp->tx_inline_hdr_sz ) ) ) {
    errno = EINVAL;
    return -1;
  }
  tx_qp->sq_wqe_frame_sz[ sq_idx & mask ] = frame_sz;
  if( tx_qp->sq_wqe_extra_bb ) tx_qp->sq_wqe_extra_bb[ sq_idx & mask ] = (uchar)extra_bb;
  tx_qp->sq_last_wqe_extra_bb = (uchar)extra_bb;
  tx_qp->sq_prod += wqebb_cnt;
  return 0;
}

static inline int
fd_mlx5_hw_rq_enqueue( fd_mlx5_tile_t * ctx,
                       uint             recv_cnt ) {
  fd_mlx5_rwq_t *   rwq   = &ctx->rwq;
  uint const outstanding  = rwq->rq_prod-rwq->rq_cons;
  if( FD_UNLIKELY( outstanding>rwq->depth || recv_cnt>rwq->depth-outstanding ) ) {
    errno = ENOSPC;
    return -1;
  }

  uint const rq_prod = rwq->rq_prod;
  for( uint i=0U; i<recv_cnt; i++ ) {
    uint const chunk  = ctx->rq_pending_chunk[ i ];
    uint const rq_idx = rq_prod+i;
    fd_mlx5_hw_init_rq_wqe( rwq->rq+(rq_idx & (rwq->depth-1U)),
                            (ulong)chunk<<FD_CHUNK_LG_SZ, FD_NET_MTU, ctx->lkey );
    rwq->rq_wqe_buf_chunk[ rq_idx & (rwq->depth-1U) ] = chunk;
  }
  rwq->rq_prod += recv_cnt;
  fd_mlx5_hw_dma_to_device();
  FD_VOLATILE( rwq->control->rq_prod ) = fd_uint_bswap( rwq->rq_prod & 0xffffU );
  return 0;
}

static inline int
fd_mlx5_hw_rx_cqe_is_owned( fd_mlx5_cq_t const * rx_cq,
                            uint                 cq_cons_idx,
                            uchar                op_own ) {
  return (op_own>>4)!=FD_MLX5_CQE_OP_INVALID &&
         (op_own & FD_MLX5_CQE_OWNER_MASK)==!!(cq_cons_idx & rx_cq->depth);
}

static inline int
fd_mlx5_hw_poll_rx_cq( fd_mlx5_rwq_t *          rwq,
                       fd_mlx5_tile_rx_comp_t * comp,
                       uint                     comp_capacity ) {
  fd_mlx5_cq_t * rx_cq       = rwq->rx_cq;
  uint const     comp_limit  = fd_uint_min( comp_capacity, rx_cq->depth );
  uint           cq_cons_idx = rx_cq->cons_idx;
  uint           rq_cons_idx = rwq->rq_cons;
  uint const     rq_prod_idx = rwq->rq_prod;
  FD_TEST( rq_prod_idx-rq_cons_idx<=rwq->depth );

  uint comp_cnt    = 0U;
  int  poll_failed = 0;
  while( comp_cnt<comp_limit ) {
    fd_mlx5_hw_cqe64_t const * rx_cqe = (fd_mlx5_hw_cqe64_t const *)(rx_cq->entries+(cq_cons_idx & (rx_cq->depth-1U)));
    uchar const op_own = FD_VOLATILE_CONST( rx_cqe->op_own );
    if( FD_UNLIKELY( !fd_mlx5_hw_rx_cqe_is_owned( rx_cq, cq_cons_idx, op_own ) ) ) break;
    fd_mlx5_hw_dma_from_device();
    uint const opcode = (uint)(op_own>>4);

    if( FD_UNLIKELY( opcode!=FD_MLX5_CQE_OP_RX_OK && opcode!=FD_MLX5_CQE_OP_RX_ERR ) ) {
      errno       = EINVAL;
      poll_failed = 1;
      break;
    }
    if( FD_UNLIKELY( opcode==FD_MLX5_CQE_OP_RX_ERR &&
                     rx_cqe->syndrome!=FD_MLX5_CQE_SYNDROME_LOCAL_LENGTH_ERR ) ) {
      FD_LOG_ERR(( "mlx5 RX CQE error (syndrome 0x%02x, vendor syndrome 0x%02x, "
                  "WQE opcode/QPN 0x%08x, WQE counter %u)",
                  (uint)rx_cqe->syndrome, (uint)rx_cqe->vendor_err, fd_uint_bswap( rx_cqe->sop_drop_qpn ),
                  (uint)fd_ushort_bswap( rx_cqe->wqe_counter ) ));
    }

    ushort const wqe_counter = fd_ushort_bswap( rx_cqe->wqe_counter );
    if( FD_UNLIKELY( rq_cons_idx==rq_prod_idx || wqe_counter!=(ushort)rq_cons_idx ) ) {
      errno       = EPROTO;
      poll_failed = 1;
      break;
    }

    comp[ comp_cnt++ ] = (fd_mlx5_tile_rx_comp_t) {
      .chunk    = rwq->rq_wqe_buf_chunk[ wqe_counter & (rwq->depth-1U) ],
      .byte_len = fd_uint_bswap( rx_cqe->byte_cnt ),
      .opcode   = opcode
    };
    rq_cons_idx++;
    cq_cons_idx++;
  }

  if( comp_cnt ) {
    rwq->rq_cons    = rq_cons_idx;
    rx_cq->cons_idx = cq_cons_idx;
    FD_COMPILER_MFENCE();
    FD_VOLATILE( rx_cq->control->consumer_idx ) = fd_uint_bswap( cq_cons_idx & FD_MLX5_CQ_CONS_IDX_MASK );
  }
  return poll_failed ? -1 : (int)comp_cnt;
}

static inline void
fd_mlx5_hw_request_rx_notification( fd_mlx5_cq_t * rx_cq ) {
  uint const notification_request = ((rx_cq->comp_channel_event_seq & FD_MLX5_CQ_ARM_SN_MASK)<<FD_MLX5_CQ_ARM_SN_SHIFT) |
                                     (rx_cq->cons_idx & FD_MLX5_CQ_CONS_IDX_MASK);
  FD_VOLATILE( rx_cq->control->request_notification ) = fd_uint_bswap( notification_request );
  fd_mlx5_hw_dma_to_device();

  uint const doorbell[2] = { fd_uint_bswap( notification_request ), fd_uint_bswap( rx_cq->cqn ) };
  volatile ulong * doorbell_reg = (volatile ulong *)rx_cq->request_notification_doorbell;
  doorbell_reg[0] = FD_LOAD( ulong, doorbell );
  rx_cq->comp_channel_armed = 1U;
}

static inline int
fd_mlx5_hw_poll_tx_cq( fd_mlx5_tx_qp_t * tx_qp,
                       ulong *           comp_bytes ) {
  fd_mlx5_cq_t * tx_cq    = tx_qp->tx_cq;
  uint const cq_cons_idx  = tx_cq->cons_idx;
  uint const cq_entry_idx = cq_cons_idx & (tx_cq->depth-1U);

  fd_mlx5_hw_cqe64_t const * tx_cqe = (fd_mlx5_hw_cqe64_t const *)(tx_cq->entries+cq_entry_idx);

  uchar const op_own = FD_VOLATILE_CONST( tx_cqe->op_own );
  uint const opcode  = (uint)(op_own>>4);

  if( FD_LIKELY( opcode==FD_MLX5_CQE_OP_INVALID ||
                 (op_own & FD_MLX5_CQE_OWNER_MASK)!=!!(cq_cons_idx & tx_cq->depth) ) ) {
    return 0;
  }
  fd_mlx5_hw_dma_from_device();

  if( FD_UNLIKELY( opcode!=FD_MLX5_CQE_OP_TX_OK && opcode!=FD_MLX5_CQE_OP_TX_ERR ) ) {
    errno = EINVAL;
    return -1;
  }

  if( FD_UNLIKELY( opcode==FD_MLX5_CQE_OP_TX_ERR ) ) {
    FD_LOG_ERR(( "mlx5 TX CQE error (syndrome 0x%02x, vendor syndrome 0x%02x, "
                "WQE opcode/QPN 0x%08x, WQE counter %u)",
                (uint)tx_cqe->syndrome, (uint)tx_cqe->vendor_err, fd_uint_bswap( tx_cqe->sop_drop_qpn ),
                (uint)fd_ushort_bswap( tx_cqe->wqe_counter ) ));
  }

  uint const sq_cons_idx = tx_qp->sq_cons;
  uint const wqe_counter = (uint)fd_ushort_bswap( tx_cqe->wqe_counter );
  uint const outstanding = tx_qp->sq_posted-sq_cons_idx;

  if( FD_UNLIKELY( !outstanding || outstanding>tx_qp->depth ) ) {
    errno = EPROTO;
    return -1;
  }

  uint const mask        = tx_qp->depth-1U;
  uint       cur         = sq_cons_idx;
  uint       bb_consumed = 0U;
  uint       pkt_cnt     = 0U;
  ulong      bytes       = 0UL;
  for(;;) {
    uint const extra  = tx_qp->sq_wqe_extra_bb ? (uint)tx_qp->sq_wqe_extra_bb[ cur & mask ] : 0U;
    uint const wqebbs = 1U + extra;
    if( FD_UNLIKELY( bb_consumed+wqebbs>outstanding ) ) {
      errno = EPROTO;
      return -1;
    }
    bytes       += tx_qp->sq_wqe_frame_sz[ cur & mask ];
    pkt_cnt     += 1U;
    bb_consumed += wqebbs;
    if( ((cur & 0xffffU)==wqe_counter) || (((cur+extra) & 0xffffU)==wqe_counter) ) break;
    cur += wqebbs;
  }

  *comp_bytes     = bytes;
  tx_qp->sq_cons  = sq_cons_idx+bb_consumed;
  tx_cq->cons_idx = cq_cons_idx+1U;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( tx_cq->control->consumer_idx ) = fd_uint_bswap( (cq_cons_idx+1U) & FD_MLX5_CQ_CONS_IDX_MASK );
  return (int)pkt_cnt;
}

static inline void
fd_mlx5_tile_sq_flush( fd_mlx5_tile_t * ctx ) {
  fd_mlx5_tx_qp_t * tx_qp = &ctx->tx_qp;
  if( FD_UNLIKELY( tx_qp->sq_posted==tx_qp->sq_prod ) ) return;

  uint const         last_sq_idx = tx_qp->sq_prod - 1U - (uint)tx_qp->sq_last_wqe_extra_bb;
  fd_mlx5_sq_wqe_t * last_wqe    = tx_qp->sq+(last_sq_idx & (tx_qp->depth-1U));
  fd_mlx5_hw_ring_sq( tx_qp, last_wqe );
}

static inline void
fd_mlx5_tile_rx_recycle( fd_mlx5_tile_t * ctx,
                         ulong            chunk ) {
  ctx->rq_pending_chunk[ ctx->rq_pending_cnt++ ] = (uint)chunk;

  /* Hold partial recycle batches: at most batch_size-1 RQ buffers stay
     unposted, avoiding a device-ordering barrier and doorbell-record write
     per packet. */
  if( ctx->rq_pending_cnt==ctx->batch_size ) {
    FD_TEST( !fd_mlx5_hw_rq_enqueue( ctx, ctx->rq_pending_cnt ) );
    ctx->rq_pending_cnt = 0U;
  }
}

static inline int
fd_mlx5_tile_poll_rx( fd_mlx5_tile_t *    ctx,
                      fd_stem_context_t * stem ) {
  fd_mlx5_tile_rx_comp_t comp[ FD_MLX5_BATCH_SIZE ];
  int comp_cnt = fd_mlx5_hw_poll_rx_cq( &ctx->rwq, comp, ctx->batch_size );

  if( FD_UNLIKELY( comp_cnt<0 ) ) {
    FD_LOG_ERR(( "direct mlx5 RX CQ poll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( !comp_cnt ) ) return 0;

  ulong const tspub = (ulong)fd_frag_meta_ts_comp( fd_tickcount() );

  for( uint i=0U; i<(uint)comp_cnt; i++ ) {
    ulong const chunk = comp[ i ].chunk;
    if( FD_UNLIKELY( chunk<ctx->net.pkt_buf_chunk0 || chunk>ctx->net.pkt_buf_wmark ) ) {
      FD_LOG_CRIT(( "RX completion chunk %lu out of bounds [%lu,%lu]", chunk, ctx->net.pkt_buf_chunk0, ctx->net.pkt_buf_wmark ));
    }
    __builtin_prefetch( fd_chunk_to_laddr_const( ctx->net.pkt_buf_wksp_base, chunk ), 0, 3 );
  }

  for( uint i=0U; i<(uint)comp_cnt; i++ ) {
    ulong freed_chunk;
    if( FD_UNLIKELY( comp[ i ].opcode==FD_MLX5_CQE_OP_RX_ERR ) ) {
      ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
      freed_chunk = comp[ i ].chunk;
    } else {
      fd_net_rx_pkt( &ctx->net, stem, comp[ i ].chunk, 0UL, comp[ i ].byte_len, tspub, &freed_chunk, NULL );
    }
    if( FD_UNLIKELY( !freed_chunk ) ) FD_LOG_CRIT(( "invalid chunk in mcache" ));
    fd_mlx5_tile_rx_recycle( ctx, freed_chunk );
  }
  return 1;
}

static inline int
fd_mlx5_tile_poll_tx( fd_mlx5_tile_t * ctx ) {
  ulong tx_pkt_cnt     = 0UL;
  ulong tx_bytes_total = 0UL;

  int busy = 0;
  for( uint poll_cnt=0U; poll_cnt<ctx->batch_size; poll_cnt++ ) {
    ulong tx_bytes;

    int comp_cnt = fd_mlx5_hw_poll_tx_cq( &ctx->tx_qp, &tx_bytes );
    if( FD_UNLIKELY( comp_cnt<0 ) ) {
      FD_LOG_ERR(( "direct mlx5 TX CQ poll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( !comp_cnt ) ) break;

    busy = 1;
    tx_pkt_cnt     += (uint)comp_cnt;
    tx_bytes_total += tx_bytes;
  }
  ctx->net.metrics.tx_pkt_cnt     += tx_pkt_cnt;
  ctx->net.metrics.tx_bytes_total += tx_bytes_total;

  return busy;
}

/* fd_mlx5_tile_lo_tx_flush makes one nonblocking send attempt per batch,
   unsent packets are dropped. */
static void
fd_mlx5_tile_lo_tx_flush( fd_mlx5_tile_t * ctx ) {
  if( FD_UNLIKELY( !ctx->lo_tx_cnt ) ) return;
  int const send_cnt = sendmmsg( ctx->lo_tx_sock, ctx->lo_tx_msg, ctx->lo_tx_cnt, MSG_DONTWAIT );
  uint const sent_cnt = send_cnt<0 ? 0U : (uint)send_cnt;
  for( uint i=0U; i<sent_cnt; i++ ) ctx->net.metrics.tx_bytes_total += sizeof(fd_eth_hdr_t)+ctx->lo_tx_iov[ i ].iov_len;
  ctx->net.metrics.tx_pkt_cnt += sent_cnt;
  ctx->lo_tx_cnt = 0U;
}

static void
fd_mlx5_tile_lo_tx_enqueue( fd_mlx5_tile_t *      ctx,
                            fd_ip4_hdr_t const * ip4,
                            ulong                ip_sz ) {
  uint const batch_idx = ctx->lo_tx_cnt;
  struct mmsghdr *     msg = ctx->lo_tx_msg  + batch_idx;
  struct sockaddr_in * sa  = ctx->lo_tx_addr + batch_idx;
  struct iovec *       iov = ctx->lo_tx_iov  + batch_idx;
  uchar *              buf = ctx->lo_tx_buf[ batch_idx ];

  *iov = (struct iovec) {
    .iov_base = buf,
    .iov_len  = ip_sz,
  };
  sa->sin_family      = AF_INET;
  sa->sin_addr.s_addr = ip4->daddr;
  sa->sin_port        = 0; /* ignored */

  *msg = (struct mmsghdr) {
    .msg_hdr = {
      .msg_name    = sa,
      .msg_namelen = sizeof(struct sockaddr_in),
      .msg_iov     = iov,
      .msg_iovlen  = 1UL
    }
  };

  fd_memcpy( buf, ip4, ip_sz );
  ctx->lo_tx_cnt++;
  if( ctx->lo_tx_cnt==FD_MLX5_BATCH_SIZE ) fd_mlx5_tile_lo_tx_flush( ctx );
  else if( ctx->lo_tx_cnt==1U ) ctx->lo_tx_deadline_ticks = fd_tickcount()+ctx->lo_tx_timeout_ticks;
}

/* fd_mlx5_tile_drain_rx_comp_channel reads every pending rx_cq completion event.
   Each event consumes the CQ's arm, so comp_channel_event_seq advances. */
static void
fd_mlx5_tile_drain_rx_comp_channel( fd_mlx5_tile_t * ctx ) {
  for(;;) {
    struct ib_uverbs_comp_event_desc comp_event;
    ssize_t comp_event_read_sz = read( ctx->rx_comp_channel_fd, &comp_event, sizeof(comp_event) );
    if( FD_UNLIKELY( comp_event_read_sz<0 && errno==EINTR ) ) continue;

    if( FD_LIKELY( comp_event_read_sz<0 && (errno==EAGAIN || errno==EWOULDBLOCK) ) ) break;
    if( FD_UNLIKELY( comp_event_read_sz!=(ssize_t)sizeof(comp_event) ) ) {
      FD_LOG_ERR(( "mlx5 RX completion event read failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    ctx->rx_cq.comp_channel_event_seq++;
    ctx->rx_cq.comp_channel_armed = 0U;
  }
}

static inline void
before_credit( fd_mlx5_tile_t *    ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  ctx->has_out_credit = 0U;
  fd_net_router_solicit( &ctx->net.router, stem );

  if( FD_UNLIKELY( ctx->lo_tx_cnt && fd_tickcount()>=ctx->lo_tx_deadline_ticks ) ) {
    fd_mlx5_tile_lo_tx_flush( ctx );
    *charge_busy = 1;
  }
  fd_mlx5_tx_qp_t * tx_qp          = &ctx->tx_qp;
  uint const        sq_pending_cnt = tx_qp->sq_prod-tx_qp->sq_posted;

  if( FD_UNLIKELY( sq_pending_cnt && fd_tickcount()>=ctx->sq_flush_deadline_ticks ) ) {
    fd_mlx5_tile_sq_flush( ctx );
    *charge_busy = 1;
  }
  if( tx_qp->sq_cons!=tx_qp->sq_posted ) {
    *charge_busy |= fd_mlx5_tile_poll_tx( ctx );
  }
}

/* after_credit is called every run loop iteration, provided there is
   sufficient downstream credit for forwarding on all output links. */
static inline void
after_credit( fd_mlx5_tile_t *    ctx,
              fd_stem_context_t * stem,
              int *               poll_in,
              int *               charge_busy ) {
  (void)poll_in;
  ctx->has_out_credit = 1U;
  *charge_busy |= fd_mlx5_tile_poll_rx( ctx, stem );
}

static void
fd_mlx5_tile_async_drain( fd_mlx5_tile_t * ctx ) {
  int const async_event_fd = ctx->uverbs.async_fd;
  for(;;) {
    struct ib_uverbs_async_event_desc async_event;
    ssize_t async_event_read_sz = read( async_event_fd, &async_event, sizeof(async_event) );
    if( FD_UNLIKELY( async_event_read_sz<0 && errno==EINTR ) ) continue;

    if( FD_LIKELY( async_event_read_sz<0 && (errno==EAGAIN || errno==EWOULDBLOCK) ) ) break;
    if( FD_UNLIKELY( async_event_read_sz!=(ssize_t)sizeof(async_event) ) ) {
      FD_LOG_ERR(( "mlx5 async event read failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }

    uint const async_event_type = async_event.event_type;
    ulong const async_event_element = (ulong)async_event.element;
    if( FD_UNLIKELY( async_event_type==FD_MLX5_ASYNC_EVENT_CQ_ERR        ||
                     async_event_type==FD_MLX5_ASYNC_EVENT_QP_FATAL      ||
                     async_event_type==FD_MLX5_ASYNC_EVENT_QP_REQ_ERR    ||
                     async_event_type==FD_MLX5_ASYNC_EVENT_QP_ACCESS_ERR ||
                     async_event_type==FD_MLX5_ASYNC_EVENT_DEVICE_FATAL  ||
                     async_event_type==FD_MLX5_ASYNC_EVENT_WQ_FATAL ) ) {
      FD_LOG_ERR(( "fatal mlx5 async event %u on element %lu", async_event_type, async_event_element ));
    }
    FD_LOG_INFO(( "mlx5 async event %u on element %lu", async_event_type, async_event_element ));
  }
}

static inline int
prevent_park( fd_mlx5_tile_t * ctx ) {
  if( FD_UNLIKELY( ctx->tx_qp.sq_prod!=ctx->tx_qp.sq_posted ) ) fd_mlx5_tile_sq_flush( ctx );
  if( FD_UNLIKELY( ctx->lo_tx_cnt ) ) fd_mlx5_tile_lo_tx_flush( ctx );
  if( FD_UNLIKELY( !ctx->has_out_credit ) ) return 0;
  fd_mlx5_cq_t * rx_cq = &ctx->rx_cq;
  if( FD_UNLIKELY( !rx_cq->comp_channel_armed ) ) {
    fd_mlx5_hw_request_rx_notification( rx_cq );
  }
  uint const cq_cons_idx = rx_cq->cons_idx;
  fd_mlx5_hw_cqe64_t const * rx_cqe = (fd_mlx5_hw_cqe64_t const *)(rx_cq->entries+(cq_cons_idx & (rx_cq->depth-1U)));
  uchar const op_own = FD_VOLATILE_CONST( rx_cqe->op_own );
  return fd_mlx5_hw_rx_cqe_is_owned( rx_cq, cq_cons_idx, op_own );
}

static inline int
park_wait( fd_mlx5_tile_t * ctx,
           ulong *          word,
           long             deadline,
           double           tick_per_ns ) {
  struct epoll_event evs[ 3 ];
  int ev_cnt;
  int cause = fd_sleep_park_wait_epoll( ctx->epoll_fd, word, evs, 3, &ev_cnt, deadline, tick_per_ns );
  for( int i=0; i<ev_cnt; i++ ) {
    if(      evs[ i ].data.u64==(ulong)ctx->rx_comp_channel_fd ) fd_mlx5_tile_drain_rx_comp_channel( ctx );
    else if( evs[ i ].data.u64==FD_MLX5_EPOLL_ASYNC            ) fd_mlx5_tile_async_drain( ctx );
  }
  return cause;
}

/* before_frag resolves the TX route and checks SQ capacity */
static inline int
before_frag( fd_mlx5_tile_t * ctx,
             ulong            in_idx,
             ulong            seq,
             ulong            sig ) {
  (void)seq;
  /* Short circuit TX logic for route updates */
  if( FD_UNLIKELY( ctx->net.in_kind[ in_idx ]==FD_NET_IN_KIND_IPROUTE ) ) return 0;

  if( !fd_net_tx_select( &ctx->net, sig ) ) return 1;

  /* Drop the packet if insufficient SQ WQEBBs are available. */
  fd_mlx5_tx_qp_t const * tx_qp       = &ctx->tx_qp;
  uint const              outstanding = tx_qp->sq_prod-tx_qp->sq_cons;
  uint const              needed      = (ctx->net.in_dcache_ctx[ in_idx ].pay_base && tx_qp->tx_inline_hdr_sz) ? 2U : 1U;
  if( FD_UNLIKELY( outstanding+needed>tx_qp->depth ) ) {
    ctx->metrics.tx_no_buffer_cnt++;
    return 1;
  }

  fd_net_tx_route_result_increment( &ctx->net );
  return 0; /* continue */
}

/* during_frag validates and stages the input packet or route update */
static inline void
during_frag( fd_mlx5_tile_t * ctx,
             ulong            in_idx,
             ulong            seq,
             ulong            sig,
             ulong            chunk,
             ulong            frame_sz,
             ulong            ctl ) {
  (void)seq; (void)sig;
  fd_net_in_frag_validate_ctl( &ctx->net, in_idx, chunk, frame_sz, ctl );

  if( FD_UNLIKELY( fd_net_iproute_msg_stage( &ctx->net, in_idx, chunk, frame_sz ) ) ) return;

  ulong   dst_chunk = fd_mlx5_tile_tx_chunk( ctx, ctx->tx_qp.sq_prod );
  uchar * dst       = fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, dst_chunk );
  /* Speculatively stage frame or split header from in link into buffer */
  fd_net_tx_pkt_stage( &ctx->net, dst, chunk, frame_sz, ctl, in_idx );
}

/* after_frag applies a route update or completes and submits the staged packet */
static void
after_frag( fd_mlx5_tile_t *    ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               frame_sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)seq; (void)sig; (void)tsorig; (void)tspub;

  if( FD_UNLIKELY( ctx->net.in_kind[ in_idx ]==FD_NET_IN_KIND_IPROUTE ) ) {
    fd_iproute_msg_t const * msg = &ctx->net.iproute_msg;
    if( msg->op==FD_IPROUTE_OP_FLUSH ) {
      fd_fib4_clear( ctx->net.router.fib_local );
      fd_fib4_clear( ctx->net.router.fib_main );
      return;
    }

    fd_fib4_t * fib;
    if( msg->table_id==RT_TABLE_LOCAL )     fib = ctx->net.router.fib_local;
    else if( msg->table_id==RT_TABLE_MAIN ) fib = ctx->net.router.fib_main;
    else return;

    if( msg->op==FD_IPROUTE_OP_UPSERT && FD_UNLIKELY( !fd_fib4_insert( fib, msg->dst_addr, msg->prefix, msg->prio, &msg->hop ) ) ) {
      FD_LOG_WARNING(( "route update dropped: route table full (increase [tiles.netlink].max_routes or [tiles.netlink].max_peer_routes)" ));
      fd_stem_publish( stem, ctx->net.router.netlnk_out_idx, FD_NETLINK_ROUTE4_SYNC_SIG, 0UL, 0UL, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
    } else if( msg->op==FD_IPROUTE_OP_DELETE ) {
      fd_fib4_remove( fib, msg->dst_addr, msg->prefix, msg->prio );
    }
    return;
  }

  ulong   chunk = fd_mlx5_tile_tx_chunk( ctx, ctx->tx_qp.sq_prod );
  uchar * frame = fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, chunk );

  if( FD_UNLIKELY( ctx->net.tx_split.is_split<0 ) ) {
    FD_LOG_ERR(( "corrupt split tx descriptor on in_idx=%lu", in_idx ));
  }
  if( FD_UNLIKELY( !fd_net_tx_pkt_prep( &ctx->net, frame, &frame_sz, in_idx ) ) ) return;

  /* Packets that failed userland routing are sent on net.sock starting
     at the IPv4 header, and the kernel builds the L2 header.  The send
     is synchronous, so no WQE is posted and the chunk is reused. */
  if( FD_UNLIKELY( ctx->net.tx_route.routing_failure ) ) {
    fd_net_tx_split_linearize( &ctx->net, frame );
    if( FD_LIKELY( fd_net_tx_sock_send( &ctx->net, frame, frame_sz ) ) ) {
      ctx->net.metrics.tx_pkt_cnt++;
      ctx->net.metrics.tx_bytes_total += frame_sz;
      ctx->net.metrics.tx_gre_cnt     += (ulong)ctx->net.tx_route.use_gre;
    }
    return;
  }

  if( FD_UNLIKELY( ctx->net.tx_route.use_loopback ) ) {
    fd_net_tx_split_linearize( &ctx->net, frame );
    fd_eth_hdr_t const * eth_hdr = (fd_eth_hdr_t const *)frame;
    fd_ip4_hdr_t const * ip4 = (fd_ip4_hdr_t const *)(eth_hdr+1);
    ulong const ip_hdr_sz = FD_IP4_GET_LEN( *ip4 );
    ulong const ip_sz     = fd_ushort_bswap( ip4->net_tot_len );
    if( FD_UNLIKELY( ip4->protocol!=FD_IP4_HDR_PROTOCOL_UDP ||
                     ip4->daddr!=fd_disco_netmux_sig_ip( sig ) ||
                     (fd_ushort_bswap( ip4->net_frag_off ) & ~FD_IP4_HDR_FRAG_OFF_DF) ||
                     ip_sz<ip_hdr_sz+sizeof(fd_udp_hdr_t) ||
                     ip_sz>frame_sz-sizeof(fd_eth_hdr_t) ) ) {
      ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ]++;
      return;
    }
    fd_udp_hdr_t const * udp = (fd_udp_hdr_t const *)((uchar const *)ip4+ip_hdr_sz);
    ulong const udp_sz = fd_ushort_bswap( udp->net_len );
    if( FD_UNLIKELY( udp_sz<sizeof(fd_udp_hdr_t) || udp_sz>ip_sz-ip_hdr_sz ) ) {
      ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ]++;
      return;
    }

    int owned = 0;
    if( !ctx->net.bind_address || ctx->net.bind_address==ip4->daddr ) {
      ushort const dst_port = fd_ushort_bswap( udp->net_dport );
      for( ulong i=0UL; i<ctx->net.rx_proto_cnt; i++ ) owned |= ctx->net.rx_listen_ports[ i ]==dst_port;
    }
    if( !owned ) {
      fd_mlx5_tile_lo_tx_enqueue( ctx, ip4, ip_sz );
      return;
    }

    ulong freed_chunk;
    if( fd_net_rx_pkt( &ctx->net, stem, chunk, 0UL, frame_sz, (ulong)fd_frag_meta_ts_comp( fd_tickcount() ), &freed_chunk, NULL ) ) {
      ctx->sq_wqe_buf_chunk[ ctx->tx_qp.sq_prod & (ctx->tx_qp.depth-1U) ] = (uint)freed_chunk;
    }
    ctx->net.metrics.tx_pkt_cnt++;
    ctx->net.metrics.tx_bytes_total += frame_sz;
    return;
  }

  if( ctx->net.tx_split.is_split ) {
    FD_TEST( !fd_mlx5_hw_sq_enqueue_split( ctx,
                                           ctx->net.tx_split.hdr_sz,
                                           ctx->pay_wksp_iova + ctx->net.tx_split.payload_off,
                                           ctx->net.tx_split.payload_sz,
                                           (uint)frame_sz ) );
  } else {
    FD_TEST( !fd_mlx5_hw_sq_enqueue( ctx, (uint)frame_sz ) );
  }

  ctx->net.metrics.tx_gre_cnt += (ulong)ctx->net.tx_route.use_gre;

  fd_mlx5_tx_qp_t * tx_qp          = &ctx->tx_qp;
  uint const        sq_pending_cnt = tx_qp->sq_prod-tx_qp->sq_posted;

  if( sq_pending_cnt>=ctx->batch_size || tx_qp->sq_prod-tx_qp->sq_cons+2U>tx_qp->depth ) {
    fd_mlx5_tile_sq_flush( ctx );
  } else if( tx_qp->sq_posted==tx_qp->sq_prod - (1U + (uint)tx_qp->sq_last_wqe_extra_bb) ) {
    ctx->sq_flush_deadline_ticks = fd_tickcount()+ctx->sq_flush_timeout_ticks;
  }
}

static inline void
metrics_write( fd_mlx5_tile_t * ctx ) {
  fd_mlx5_rwq_t const *   rwq    = &ctx->rwq;
  fd_mlx5_tx_qp_t const * tx_qp  = &ctx->tx_qp;
  ulong const rx_buffer_idle_cnt = fd_ulong_min( (ulong)(rwq->rq_prod-rwq->rq_cons), rwq->depth );
  ulong const rx_buffer_busy_cnt = rwq->depth-rx_buffer_idle_cnt;
  ulong const tx_buffer_busy_cnt = fd_ulong_min( (ulong)(tx_qp->sq_prod-tx_qp->sq_cons), tx_qp->depth );
  ulong const tx_buffer_idle_cnt = tx_qp->depth-tx_buffer_busy_cnt;

  FD_MCNT_SET(   MLX5, PKT_RX,             ctx->net.metrics.rx_pkt_cnt           );
  FD_MCNT_SET(   MLX5, PKT_RX_BYTES,       ctx->net.metrics.rx_bytes_total       );
  FD_MCNT_ENUM_COPY( MLX5, PKT_RX_DROPPED, ctx->net.metrics.rx_drop_cnt        );
  FD_MCNT_SET(   MLX5, GRE_PKT_RX,         ctx->net.metrics.rx_gre_cnt           );
  FD_MCNT_SET(   MLX5, VLAN_PKT_RX,        ctx->net.metrics.rx_vlan_cnt          );
  FD_MGAUGE_SET( MLX5, RX_BUFFER_USED,     rx_buffer_busy_cnt                    );
  FD_MGAUGE_SET( MLX5, RX_BUFFER_FREE,     rx_buffer_idle_cnt                    );

  FD_MCNT_SET(   MLX5, PKT_TX_COMPLETED,       ctx->net.metrics.tx_pkt_cnt            );
  FD_MCNT_SET(   MLX5, PKT_TX_COMPLETED_BYTES, ctx->net.metrics.tx_bytes_total        );
  ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_RING_FULL_IDX ] = ctx->metrics.tx_no_buffer_cnt;
  FD_MCNT_ENUM_COPY( MLX5, PKT_TX_DROPPED,          ctx->net.metrics.tx_drop_cnt             );
  FD_MCNT_ENUM_COPY( MLX5, PKT_TX_ROUTED,           ctx->net.metrics.tx_route_result_cnt     );
  FD_MCNT_ENUM_COPY( MLX5, PKT_TX_SLOW_PATH_ROUTED, ctx->net.metrics.tx_slow_path_reason_cnt );
  FD_MCNT_SET(   MLX5, GRE_PKT_TX_SUBMITTED,       ctx->net.metrics.tx_gre_cnt              );
  FD_MCNT_SET(   MLX5, PKT_TX_SLOW_PATH_SUBMITTED, ctx->net.metrics.tx_slow_path_submit_cnt );
  FD_MGAUGE_SET( MLX5, TX_BUFFER_USED,         tx_buffer_busy_cnt                     );
  FD_MGAUGE_SET( MLX5, TX_BUFFER_FREE,         tx_buffer_idle_cnt                     );
}

static inline void
during_housekeeping( fd_mlx5_tile_t * ctx ) {
  fd_mlx5_tile_async_drain( ctx );

  if( FD_UNLIKELY( fd_netdev_tbl_refresh( &ctx->net.router.netdev_tbl, &ctx->net.router.netdev_shared, &ctx->netdev_seq ) ) ) {
    fd_net_gre_tunnels_refresh( &ctx->net, &ctx->net.router.netdev_tbl );
  }
}

static uint
fd_mlx5_tile_if_ip4_addr( char const * if_name ) {
  int sock_fd = socket( AF_INET, SOCK_DGRAM, 0 );
  if( FD_UNLIKELY( sock_fd<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_DGRAM) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  struct ifreq ifr = { .ifr_addr.sa_family = AF_INET };
  fd_cstr_ncpy( ifr.ifr_name, if_name, sizeof(ifr.ifr_name) );

  if( FD_UNLIKELY( ioctl( sock_fd, SIOCGIFADDR, &ifr ) ) ) {
    FD_LOG_ERR(( "could not get IP address of interface `%s` (%i-%s)",
                 if_name, errno, fd_io_strerror( errno ) ));
  }
  uint ip4_addr = ((struct sockaddr_in *)fd_type_pun( &ifr.ifr_addr ))->sin_addr.s_addr;
  if( FD_UNLIKELY( close( sock_fd ) ) ) {
    FD_LOG_ERR(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  return ip4_addr;
}

/* fd_mlx5_tile_lo_tx_socket uses IPPROTO_RAW for send only IP_HDRINCL
   transmission, preserving the source address and UDP source port. */
static int
fd_mlx5_tile_lo_tx_socket( void ) {
  int sock = socket( AF_INET, SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_RAW );
  if( FD_UNLIKELY( sock<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_RAW,IPPROTO_RAW) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( 0!=setsockopt( sock, SOL_SOCKET, SO_BINDTODEVICE, "lo", sizeof("lo") ) ) ) {
    FD_LOG_ERR(( "setsockopt(SO_BINDTODEVICE,lo) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  return sock;
}

static ulong
scratch_align( void ) {
  ulong a = alignof( fd_mlx5_tile_t );
  a = fd_ulong_max( a, FD_MLX5_PAGE_SZ );
  a = fd_ulong_max( a, fd_netdev_tbl_align() );
  a = fd_ulong_max( a, fd_fib4_align() );
  return a;
}

static ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong layout = FD_LAYOUT_INIT;
  ulong const queue_footprint = fd_mlx5_queue_footprint( tile->mlx5.rx_queue_size,
                                                         tile->mlx5.tx_queue_size );
  if( FD_UNLIKELY( !queue_footprint ) ) return 0UL;

  layout = FD_LAYOUT_APPEND( layout, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t)                                               );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ,         queue_footprint                                                      );
  layout = FD_LAYOUT_APPEND( layout, alignof(uint),           tile->mlx5.tx_queue_size*sizeof(uint)                                );
  layout = FD_LAYOUT_APPEND( layout, fd_netdev_tbl_align(),   fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX )               );
  layout = FD_LAYOUT_APPEND( layout, fd_fib4_align(),         fd_fib4_footprint( tile->mlx5.route_max, tile->mlx5.route_peer_max ) );
  layout = FD_LAYOUT_APPEND( layout, fd_fib4_align(),         fd_fib4_footprint( tile->mlx5.route_max, tile->mlx5.route_peer_max ) );

  return FD_LAYOUT_FINI( layout, scratch_align() );
}

fd_fib4_t *
fd_mlx5_tile_fib4_join( fd_fib4_t *            out,
                        fd_topo_t const *      topo,
                        fd_topo_tile_t const * tile,
                        int                    main_table ) {
  FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ,         fd_mlx5_queue_footprint( tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size ) );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, alignof(uint),           tile->mlx5.tx_queue_size*sizeof(uint) );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, fd_netdev_tbl_align(),   fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX ) );
  void * local_mem = FD_SCRATCH_ALLOC_APPEND( scratch, fd_fib4_align(), fd_fib4_footprint( tile->mlx5.route_max, tile->mlx5.route_peer_max ) );
  void * main_mem  = FD_SCRATCH_ALLOC_APPEND( scratch, fd_fib4_align(), fd_fib4_footprint( tile->mlx5.route_max, tile->mlx5.route_peer_max ) );
  return fd_fib4_join( out, main_table ? main_mem : local_mem );
}

static void
fd_mlx5_tile_packet_memory( fd_topo_t const *      topo,
                            fd_topo_tile_t const * tile,
                            fd_mlx5_tile_t *       ctx,
                            void **                packet_memory,
                            ulong *                packet_memory_sz,
                            ulong *                packet_iova ) {
  void * const packet_dcache_memory = fd_topo_obj_laddr( topo, tile->net.umem_dcache_obj_id );
  void * const packet_dcache        = fd_dcache_join( packet_dcache_memory );
  if( FD_UNLIKELY( !packet_dcache ) ) FD_LOG_ERR(( "Failed to join packet dcache" ));
  ulong const packet_dcache_data_sz = fd_dcache_data_sz( packet_dcache );
  ulong const frame_sz              = FD_NET_MTU;
  ulong const frame_region_sz       = fd_ulong_align_dn( packet_dcache_data_sz, frame_sz );

  void * const workspace_base = fd_wksp_containing( packet_dcache_memory );
  if( FD_UNLIKELY( !workspace_base ) ) FD_LOG_ERR(( "Packet dcache is not in a workspace" ));
  ulong const pkt_buf_chunk0  = ((ulong)packet_dcache-(ulong)workspace_base)>>FD_CHUNK_LG_SZ;
  ulong const pkt_buf_wmark   = pkt_buf_chunk0 + ((frame_region_sz-frame_sz)>>FD_CHUNK_LG_SZ);
  if( FD_UNLIKELY( pkt_buf_chunk0>UINT_MAX || pkt_buf_wmark>UINT_MAX || pkt_buf_chunk0>pkt_buf_wmark ) ) {
    FD_LOG_ERR(( "Calculated invalid packet buffer bounds [%lu,%lu]", pkt_buf_chunk0, pkt_buf_wmark ));
  }

  ctx->net.pkt_buf_wksp_base = workspace_base;
  ctx->net.pkt_buf_chunk0    = pkt_buf_chunk0;
  ctx->net.pkt_buf_wmark     = pkt_buf_wmark;
  if( packet_memory    ) *packet_memory    = packet_dcache;
  if( packet_memory_sz ) *packet_memory_sz = frame_region_sz;
  if( packet_iova      ) *packet_iova      = (ulong)packet_dcache-(ulong)workspace_base;
}

FD_FN_UNUSED static void
fd_mlx5_tile_join_obj_workspace( fd_topo_t * topo,
                                 ulong       obj_id ) {
  fd_topo_wksp_t * wksp = &topo->workspaces[ topo->objs[ obj_id ].wksp_id ];
  if( FD_LIKELY( !wksp->wksp ) ) {
    fd_topo_join_workspace( topo, wksp, FD_SHMEM_JOIN_MODE_READ_WRITE, 0 );
  }
}

#ifndef FD_TILE_TEST
void
fd_topo_install_mlx5( fd_topo_t *     topo,
                      fd_mlx5_fds_t * fds ) {
  ulong const tile_cnt = fd_topo_tile_name_cnt( topo, "mlx5" );
  if( FD_UNLIKELY( 0==tile_cnt || tile_cnt>FD_MLX5_TILE_MAX ) ) {
    FD_LOG_ERR(( "mlx5 tile count %lu must be in [1,%lu]", tile_cnt, FD_MLX5_TILE_MAX ));
  }

  fd_mlx5_tile_t *       ctxs  [ FD_MLX5_TILE_MAX ];
  fd_mlx5_uverbs_tile_t  queues[ FD_MLX5_TILE_MAX ];
  fd_topo_tile_t const * first_tile = NULL;
  char                   rdma_device_name[ FD_MLX5_RDMA_NAME_MAX ];
  uint                   rdma_port_num = 0U;

  void * pay_memory    = NULL;
  ulong  pay_memory_sz = 0UL;
  ulong  pay_iova      = 0UL;
  ulong const shred_pay_obj_id = fd_pod_query_ulong( topo->props, "shred_pay", ULONG_MAX );
  if( shred_pay_obj_id!=ULONG_MAX ) {
    fd_topo_wksp_t * pay_wksp = &topo->workspaces[ topo->objs[ shred_pay_obj_id ].wksp_id ];
    if( !pay_wksp->wksp ) fd_topo_join_workspace( topo, pay_wksp, FD_SHMEM_JOIN_MODE_READ_ONLY, 0 );
    pay_memory    = pay_wksp->wksp;
    pay_memory_sz = pay_wksp->page_cnt * pay_wksp->page_sz;
    pay_iova      = (ulong)pay_wksp->wksp;
  }

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    ulong const tile_id = fd_topo_find_tile( topo, "mlx5", i );
    FD_TEST( tile_id!=ULONG_MAX );
    fd_topo_tile_t const * tile = topo->tiles+tile_id;
    fd_mlx5_tile_join_obj_workspace( topo, tile->tile_obj_id            );
    fd_mlx5_tile_join_obj_workspace( topo, tile->net.umem_dcache_obj_id );

    FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
    fd_mlx5_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
    ulong const queue_memory_sz = fd_mlx5_queue_footprint( tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size );
    void * queue_memory = FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_memory_sz );
    ctxs[ i ] = ctx;
    fd_memset( ctx, 0, sizeof(*ctx) );
    ctx->rx_comp_channel_fd = -1;
    ctx->epoll_fd           = -1;
    ctx->pay_wksp_iova      = pay_iova;
    FD_TEST( fd_mlx5_hw_init_queues( ctx, queue_memory,
                                     tile->mlx5.rx_queue_size,
                                     tile->mlx5.tx_queue_size ) );

    void * packet_memory;
    ulong  packet_memory_sz;
    ulong  packet_iova;
    fd_mlx5_tile_packet_memory( topo, tile, ctx, &packet_memory, &packet_memory_sz, &packet_iova );
    queues[ i ] = (fd_mlx5_uverbs_tile_t) {
      .rx_cq              = &ctx->rx_cq,
      .tx_cq              = &ctx->tx_cq,
      .rwq                = &ctx->rwq,
      .tx_qp              = &ctx->tx_qp,
      .lkey               = &ctx->lkey,
      .pay_lkey           = pay_memory ? &ctx->pay_lkey : NULL,
      .rx_comp_channel_fd = tile->sleep_eventfd ? &ctx->rx_comp_channel_fd : NULL,
      .packet_memory      = packet_memory,
      .packet_memory_sz   = packet_memory_sz,
      .packet_iova        = packet_iova,
      .pay_memory         = pay_memory,
      .pay_memory_sz      = pay_memory_sz,
      .pay_iova           = pay_iova,
    };
    fd_net_rx_protos_init( &ctx->net, topo, tile );

    if( !i ) {
      first_tile = tile;
      if( FD_UNLIKELY( !fd_mlx5_rdma_dev_find( rdma_device_name, &rdma_port_num, tile->mlx5.if_name ) ) ) {
        if( errno==EEXIST ) FD_LOG_ERR(( "multiple RDMA ports match interface `%s`", tile->mlx5.if_name ));
        if( errno==ENOENT ) FD_LOG_ERR(( "RDMA device port for interface `%s` not found", tile->mlx5.if_name ));
        FD_LOG_ERR(( "finding RDMA device port for interface `%s` failed (%i-%s)",
                     tile->mlx5.if_name, errno, fd_io_strerror( errno ) ));
      }
    }
  }

  fd_mlx5_tile_t * first = ctxs[ 0 ];
  if( FD_UNLIKELY( !fd_mlx5_uverbs_avail() ) ) {
    FD_LOG_ERR(( "failed to run mlx5 tile: uverbs interface unavailable. "
                 "Run `sudo modprobe ib_uverbs` and retry. "
                 "If it still fails, please set [net.provider] to `xdp`" ));
  }
  FD_LOG_INFO(( "Opening direct mlx5 device `%s` port %u for %lu tiles",
                rdma_device_name, rdma_port_num, tile_cnt ));
  fd_mlx5_rss_qp_t outer_rss_qp;
  fd_mlx5_rss_qp_t gre_rss_qp;
  if( FD_UNLIKELY( !fd_uverbs_init( &first->uverbs, queues, tile_cnt,
                                    &outer_rss_qp, &gre_rss_qp,
                                    rdma_device_name, rdma_port_num ) ) ) {
    FD_LOG_ERR(( "direct mlx5 setup failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  int const async_event_fd    = first->uverbs.async_fd;
  int const async_event_flags = fcntl( async_event_fd, F_GETFL );
  if( FD_UNLIKELY( async_event_flags<0 ||
                   fcntl( async_event_fd, F_SETFL, async_event_flags|O_NONBLOCK )<0 ) ) {
    FD_LOG_ERR(( "making mlx5 async fd non-blocking failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    ctxs[ i ]->uverbs   = first->uverbs;
    ctxs[ i ]->prepared = 1U;

    int const rx_comp_channel_fd = ctxs[ i ]->rx_comp_channel_fd;
    if( rx_comp_channel_fd<0 ) continue;
    int const rx_comp_channel_fd_flags = fcntl( rx_comp_channel_fd, F_GETFL );
    if( FD_UNLIKELY( rx_comp_channel_fd_flags<0 ||
                     fcntl( rx_comp_channel_fd, F_SETFL, rx_comp_channel_fd_flags|O_NONBLOCK )<0 ) ) {
      FD_LOG_ERR(( "making mlx5 RX completion channel non-blocking failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }

  for( ulong flow_idx=0UL; flow_idx<first->net.rx_proto_cnt; flow_idx++ ) {
    if( FD_UNLIKELY( fd_uverbs_create_udp_flow( &first->uverbs, &outer_rss_qp,
                                                first_tile->mlx5.net.bind_address,
                                                first->net.rx_listen_ports[ flow_idx ] ) ) ) {
      FD_LOG_ERR(( "fd_uverbs_create_udp_flow failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( fd_uverbs_create_gre_udp_flow( &first->uverbs, &gre_rss_qp,
                                                    first_tile->mlx5.net.bind_address,
                                                    first->net.rx_listen_ports[ flow_idx ] ) ) ) {
      FD_LOG_ERR(( "fd_uverbs_create_gre_udp_flow failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }
  FD_LOG_INFO(( "Installed %lu direct mlx5 flow rules", 2UL*first->net.rx_proto_cnt ));

  if( fds ) {
    fds->cmd_fd                 = first->uverbs.cmd_fd;
    fds->async_fd               = first->uverbs.async_fd;
    fds->rx_comp_channel_fd_cnt = first->rx_comp_channel_fd>=0 ? tile_cnt : 0UL;
    for( ulong i=0UL; i<fds->rx_comp_channel_fd_cnt; i++ )
      fds->rx_comp_channel_fd[ i ] = ctxs[ i ]->rx_comp_channel_fd;
  }
}
#endif

FD_FN_UNUSED static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_mlx5_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  ulong const queue_memory_sz = fd_mlx5_queue_footprint( tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size );
  void * queue_memory = FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_memory_sz );
  if( FD_UNLIKELY( !ctx->prepared ) ) {
    if( FD_UNLIKELY( fd_topo_tile_name_cnt( topo, "mlx5" )!=1UL ) ) {
      FD_LOG_ERR(( "multi-tile mlx5 setup must run before tile launch" ));
    }
    fd_topo_install_mlx5( (fd_topo_t *)topo, NULL );
  }
  FD_TEST( fd_mlx5_hw_join_queues( ctx, queue_memory,
                                   tile->mlx5.rx_queue_size,
                                   tile->mlx5.tx_queue_size ) );
  volatile uchar * uar = fd_uverbs_map_uar( &ctx->uverbs, ctx->tx_qp.uar_mmap_offset );
  if( FD_UNLIKELY( !uar ) ) {
    FD_LOG_ERR(( "mapping mlx5 UAR failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  ctx->tx_qp.sq_doorbell                   = uar+FD_MLX5_UAR_SQ_DB_OFFSET;
  ctx->rx_cq.request_notification_doorbell = uar+FD_MLX5_UAR_CQ_DB_OFFSET;

  ctx->batch_size       = tile->mlx5.batch_size;
  ctx->sq_wqe_buf_chunk = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(uint),
                                                   tile->mlx5.tx_queue_size*sizeof(uint) );

  fd_mlx5_tile_packet_memory( topo, tile, ctx, NULL, NULL, NULL );

  /* Resolve the netdev. */
  uint const interface_idx = if_nametoindex( tile->mlx5.if_name );
  if( FD_UNLIKELY( !interface_idx ) ) {
    FD_LOG_ERR(( "if_nametoindex(%s) failed (%i-%s)",
                 tile->mlx5.if_name, errno, fd_io_strerror( errno ) ));
  }
  ctx->net.router.if_virt         = interface_idx;
  ctx->net.router.default_address = fd_mlx5_tile_if_ip4_addr( tile->mlx5.if_name );
  ctx->lo_tx_sock = tile->kind_id==0UL ? fd_mlx5_tile_lo_tx_socket() : -1;
  if( FD_UNLIKELY( !fd_net_sock_init( &ctx->net.sock ) ) ) {
    FD_LOG_ERR(( "fd_net_sock_init failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( tile->sleep_eventfd ) ) {
    if( FD_UNLIKELY( ctx->rx_comp_channel_fd<0 ) ) {
      FD_LOG_ERR(( "mlx5:%lu has no RX completion channel", tile->kind_id ));
    }
    ctx->epoll_fd = epoll_create1( EPOLL_CLOEXEC );
    if( FD_UNLIKELY( ctx->epoll_fd<0 ) ) {
      FD_LOG_ERR(( "epoll_create1() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    struct epoll_event doorbell_ev = { .events = EPOLLIN|EPOLLET, .data.u64 = FD_SLEEP_EPOLL_DOORBELL };
    if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, FD_SLEEP_EVENTFD( tile->id ), &doorbell_ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD,sleep_eventfd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    struct epoll_event comp_ev = { .events = EPOLLIN, .data.u64 = (ulong)ctx->rx_comp_channel_fd };
    if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, ctx->rx_comp_channel_fd, &comp_ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD,rx_comp_channel_fd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    struct epoll_event async_ev = { .events = EPOLLIN, .data.u64 = FD_MLX5_EPOLL_ASYNC };
    if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, ctx->uverbs.async_fd, &async_ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD,async_fd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }
}

FD_FN_UNUSED static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_mlx5_tile_t * ctx  = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  ulong queue_footprint = fd_mlx5_queue_footprint( tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_footprint );

  ctx->sq_wqe_buf_chunk       = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(uint), tile->mlx5.tx_queue_size*sizeof(uint) );
  ctx->batch_size             = tile->mlx5.batch_size;
  ctx->sq_flush_timeout_ticks = (long)( FD_MLX5_TX_FLUSH_TIMEOUT_NS*fd_tempo_tick_per_ns( NULL ) );
  ctx->lo_tx_timeout_ticks    = (long)( FD_MLX5_LO_TX_TIMEOUT_NS*fd_tempo_tick_per_ns( NULL ) );

  ctx->lo_tx_cnt              = 0U;
  ctx->net.kind_id            = tile->kind_id;
  ctx->net.tile_cnt           = fd_topo_tile_name_cnt( topo, tile->name );

  void * netdev_tbl_local = FD_SCRATCH_ALLOC_APPEND( scratch, fd_netdev_tbl_align(), fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX ) );
  void * fib_local_mem    = FD_SCRATCH_ALLOC_APPEND( scratch, fd_fib4_align(), fd_fib4_footprint( tile->mlx5.route_max, tile->mlx5.route_peer_max ) );
  void * fib_main_mem     = FD_SCRATCH_ALLOC_APPEND( scratch, fd_fib4_align(), fd_fib4_footprint( tile->mlx5.route_max, tile->mlx5.route_peer_max ) );

  /* chunk 0 is used as a sentinel value, so ensure actual chunk indices
     do not use that value. */
  FD_TEST( ctx->net.pkt_buf_chunk0>0UL );

  ctx->rq_pending_cnt = 0U;

  /* Post RQ WQEs */
  ulong frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  ulong next_chunk   = ctx->net.pkt_buf_chunk0;

  FD_TEST( tile->mlx5.rx_queue_size>ctx->batch_size );

  ulong const rx_fill_cnt = tile->mlx5.rx_queue_size-ctx->batch_size;
  for( ulong i=0UL; i<rx_fill_cnt; i++ ) {
    fd_mlx5_tile_rx_recycle( ctx, next_chunk );
    next_chunk += frame_chunks;
  }

  /* Assign chunks to RX mcaches */
  for( ulong i=0UL; i<(tile->out_cnt); i++ ) {
    fd_frag_meta_t * mcache = topo->links[ tile->out_link_id[ i ] ].mcache;
    ulong const      depth  = fd_mcache_depth( mcache );
    for( ulong j=0UL; j<depth; j++ ) {
      mcache[ j ].chunk = (uint)next_chunk;
      mcache[ j ].seq   = fd_seq_dec( j, 1UL ); /* mark seq as invalid */
      next_chunk += frame_chunks;
    }
  }
  /* Assign one TX buffer to each SQ WQE */
  for( ulong i=0UL; i<tile->mlx5.tx_queue_size; i++ ) {
    ctx->sq_wqe_buf_chunk[ i ] = (uint)next_chunk;
    next_chunk += frame_chunks;
  }
  /* Init TX */
  if( FD_UNLIKELY( tile->in_cnt>FD_NET_IN_MAX ) ) {
    FD_LOG_ERR(( "mlx5 tile in link count %lu exceeds max of %lu", tile->in_cnt, FD_NET_IN_MAX ));
  }
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    if( !strcmp( link->name, "iproute_out" ) ) {
      ctx->net.in_kind[ i ] = FD_NET_IN_KIND_IPROUTE;
    } else {
      ctx->net.in_kind[ i ] = FD_NET_IN_KIND_TX;
      if( FD_UNLIKELY( !fd_net_in_link_mtu_ok( link ) ) ) FD_LOG_ERR(( "mlx5 tile in link %s does not have a valid MTU (%lu)", link->name, link->mtu ));
    }

    ctx->net.in_dcache_ctx[ i ].wksp_base = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ctx->net.in_dcache_ctx[ i ].chunk0    = fd_dcache_compact_chunk0( ctx->net.in_dcache_ctx[ i ].wksp_base, link->dcache );
    ctx->net.in_dcache_ctx[ i ].wmark     = fd_dcache_compact_wmark(  ctx->net.in_dcache_ctx[ i ].wksp_base, link->dcache, link->mtu );
    fd_net_in_shred_pay_init( &ctx->net.in_dcache_ctx[ i ], topo, link );
  }

  /* Join netbase objects */
  FD_TEST( fd_fib4_join( ctx->net.router.fib_local, fd_fib4_new( fib_local_mem, tile->mlx5.route_max, tile->mlx5.route_peer_max, tile->mlx5.route_peer_seed ) ) );
  FD_TEST( fd_fib4_join( ctx->net.router.fib_main,  fd_fib4_new( fib_main_mem,  tile->mlx5.route_max, tile->mlx5.route_peer_max, tile->mlx5.route_peer_seed ) ) );
  FD_TEST( fd_netdev_tbl_join( &ctx->net.router.netdev_shared, fd_topo_obj_laddr( topo, tile->mlx5.netdev_tbl_obj_id ) )                                    );
  FD_TEST( fd_netdev_tbl_new( netdev_tbl_local, NETDEV_MAX, BOND_MASTER_MAX )                                                                               );
  FD_TEST( fd_netdev_tbl_join( &ctx->net.router.netdev_tbl, netdev_tbl_local )                                                                              );

  ctx->netdev_seq = fd_netdev_tbl_copy( &ctx->net.router.netdev_tbl, &ctx->net.router.netdev_shared );
  fd_net_gre_tunnels_refresh( &ctx->net, &ctx->net.router.netdev_tbl );
  ctx->net.bind_address = tile->mlx5.net.bind_address;

  ulong neigh4_obj_id = tile->mlx5.neigh4_obj_id;
  ulong ele_max   = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.ele_max",   neigh4_obj_id );
  ulong probe_max = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.probe_max", neigh4_obj_id );
  ulong seed      = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.seed",      neigh4_obj_id );
  if( FD_UNLIKELY( (ele_max==ULONG_MAX) | (probe_max==ULONG_MAX) | (seed==ULONG_MAX) ) ) {
    FD_LOG_ERR(( "neigh4 hmap properties not set" ));
  }
  if( FD_UNLIKELY( !fd_neigh4_hmap_join( ctx->net.router.neigh4, fd_topo_obj_laddr( topo, neigh4_obj_id ), ele_max, probe_max, seed ) ) ) {
    FD_LOG_ERR(( "fd_neigh4_hmap_join failed" ));
  }

  ctx->net.router.netlnk_out_idx = fd_topo_find_tile_out_link( topo, tile, "net_netlnk", tile->kind_id );
  if( FD_UNLIKELY( ctx->net.router.netlnk_out_idx==ULONG_MAX ) ) FD_LOG_ERR(( "netlink request link not found" ));
  ctx->net.router.solicit_ip = 0U;

  /* Check if all chunks are in bound */
  if( FD_UNLIKELY( next_chunk>ctx->net.pkt_buf_wmark ) ) {
    FD_LOG_ERR(( "dcache is too small (topology bug)" ));
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( scratch, scratch_align() );
  if( FD_UNLIKELY( scratch_top>(ulong)ctx+scratch_footprint( tile ) ) ) {
    FD_LOG_ERR(( "scratch overflow" ));
  }
}

FD_FN_UNUSED static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_mlx5_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_fd_mlx5_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(),
                                            (uint)ctx->uverbs.async_fd, (uint)ctx->lo_tx_sock,
                                            (uint)ctx->net.sock.sock, (uint)ctx->rx_comp_channel_fd,
                                            (uint)ctx->epoll_fd );
  return sock_filter_policy_fd_mlx5_tile_instr_cnt;
}

FD_FN_UNUSED static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_mlx5_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  if( FD_UNLIKELY( out_fds_cnt<9UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2;
  if( FD_LIKELY( fd_log_private_logfile_fd()!=-1 ) ) out_fds[ out_cnt++ ] = fd_log_private_logfile_fd();
  out_fds[ out_cnt++ ] = ctx->uverbs.cmd_fd;
  out_fds[ out_cnt++ ] = ctx->uverbs.async_fd;
  out_fds[ out_cnt++ ] = ctx->net.sock.sock; /* routing fallback socket */
  if( ctx->lo_tx_sock>=0 ) out_fds[ out_cnt++ ] = ctx->lo_tx_sock;
  if( FD_UNLIKELY( tile->sleep_eventfd ) ) {
    out_fds[ out_cnt++ ] = ctx->rx_comp_channel_fd;
    out_fds[ out_cnt++ ] = ctx->epoll_fd;
    out_fds[ out_cnt++ ] = FD_SLEEP_EVENTFD( tile->id );
  }
  return out_cnt;
}

#define STEM_CALLBACK_CONTEXT_TYPE        fd_mlx5_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN       alignof(fd_mlx5_tile_t)
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_PREVENT_PARK        prevent_park
#define STEM_CALLBACK_PARK_WAIT           park_wait
#define STEM_BURST                        (FD_MLX5_BATCH_SIZE+1) /* +1 accounts for possible LB TX packet */
#define STEM_LAZY                         270000UL /* 270us */
#include "../../stem/fd_stem.c"

#ifndef FD_TILE_TEST
fd_topo_run_tile_t fd_tile_mlx5 = {
  .name                     = "mlx5",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
#endif
