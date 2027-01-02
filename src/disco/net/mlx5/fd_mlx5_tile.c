#define _GNU_SOURCE /* sendmmsg */
/* The mlx5 tile translates Ethernet frames between Mellanox ConnectX
   (mlx5 and ConnectX-3 mlx4) work/completion queues and fd_tango traffic.

   Each tile owns a transmit raw-packet QP, a TX CQ, a receive WQ, and an
   RX CQ.  When configured with the mlx4 provider and GRE ingress enabled,
   each tile additionally owns a private DONT_TRAP mirror RX WQ sharing
   the RX CQ, filtering mirrored frames in private tile memory before
   copying accepted GRE packets into net_umem. */

#include "../fd_net_tile.h"
#include "../fd_net_tile_private.h"
#include "fd_mlx5_private.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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

#include <unistd.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <rdma/ib_user_verbs.h>

#define FD_SOCKADDR_IN_SZ sizeof(struct sockaddr_in)
#include "generated/fd_mlx5_tile_seccomp.h"


#define FD_MLX5_TILE_IF_MAX (16UL)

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

/* ConnectX-3 (mlx4) doorbell, WQE, and CQE constants
   (Linux include/linux/mlx4/{doorbell,qp,cq,device}.h). */
#define FD_MLX4_UAR_SQ_DB_OFFSET              (0x14UL)
#define FD_MLX4_CQ_ARM_SN_MASK                (3U)
#define FD_MLX4_CQ_ARM_SN_SHIFT               (28U)
#define FD_MLX4_CQ_DB_REQ_NOT                 (2U<<24)
#define FD_MLX4_OPCODE_SEND                   (0x0aU)
#define FD_MLX4_WQE_CTRL_OWN                  (1U<<31)
#define FD_MLX4_WQE_CTRL_SOLICIT              (1U<<1) /* disables ICRC on Raw Eth */
#define FD_MLX4_WQE_CTRL_CQ_UPDATE            (3U<<2)
#define FD_MLX4_CQE_OWNER_MASK                (0x80U)
#define FD_MLX4_CQE_IS_SEND_MASK              (0x40U)
#define FD_MLX4_CQE_OPCODE_MASK               (0x1fU)
#define FD_MLX4_CQE_OPCODE_ERROR              (0x1eU)
#define FD_MLX4_CQE_QPN_MASK                  (0xffffffU)
#define FD_MLX4_CQE_BAD_FCS_MASK              (0x10U)
#define FD_MLX4_CQE_SYNDROME_LOCAL_LENGTH_ERR (0x01U)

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

/* ConnectX-3 (mlx4) WQE control segment and 64-byte-stride CQE
   (hardware writes the 32-byte CQE in bytes 32..63; error CQEs reuse
   bytes 58..59 as vendor_err and syndrome). */
struct __attribute__((packed)) fd_mlx4_hw_wqe_ctrl_seg {
  uint   owner_opcode;
  ushort vlan_tag;
  uchar  ins_vlan;
  uchar  fence_size;
  union {
    uint   srcrb_flags;
    ushort srcrb_flags16[ 2 ];
  };
  uint   imm;
};
typedef struct fd_mlx4_hw_wqe_ctrl_seg fd_mlx4_hw_wqe_ctrl_seg_t;

struct __attribute__((packed,may_alias)) fd_mlx4_hw_cqe64 {
  uchar  reserved0[32];
  uint   vlan_my_qpn;
  uint   immed_rss_invalid;
  uint   g_mlpath_rqpn;
  ushort sl_vid;
  ushort rlid;
  ushort status;
  uchar  ipv6_ext_mask;
  uchar  badfcs_enc;
  uint   byte_cnt;
  ushort wqe_index;
  uchar  vendor_err;
  uchar  syndrome;
  uchar  reserved1[3];
  uchar  owner_sr_opcode;
};
typedef struct fd_mlx4_hw_cqe64 fd_mlx4_hw_cqe64_t;

FD_STATIC_ASSERT( sizeof(fd_mlx4_hw_wqe_ctrl_seg_t)==16UL, mlx4_hw_ctrl_seg_sz );
FD_STATIC_ASSERT( sizeof(fd_mlx4_hw_cqe64_t       )==64UL, mlx4_hw_cqe64_sz    );

/* fd_mlx5_tile_rx_comp holds one completed RX buffer from poll_rx_cq. */
struct fd_mlx5_tile_rx_comp {
  ulong chunk;
  uint  byte_len;
  uchar opcode;
  uchar is_gre_wq;
};
typedef struct fd_mlx5_tile_rx_comp fd_mlx5_tile_rx_comp_t;
FD_STATIC_ASSERT( sizeof(fd_mlx5_tile_rx_comp_t)==16UL, mlx5_tile_rx_comp_sz );

/* fd_mlx4_gre holds optional private mirror WQ state for ConnectX-3 GRE
   ingress.  Mirrored frames DMA into private pkt_buf (outside consumer-
   mapped net_umem) and only validated GRE frames are decapsulated into
   copy_chunk and published directly. */
struct fd_mlx4_gre {
  fd_mlx5_rwq_t rwq;
  uchar *       pkt_buf;
  ulong         pkt_iova;
  ulong         copy_chunk;
  uint          lkey;
  ulong         tunnel_cnt;
  uint          remote_ip[ FD_NET_GRE_MAX ];
  uint          local_ip [ FD_NET_GRE_MAX ];
};
typedef struct fd_mlx4_gre fd_mlx4_gre_t;
FD_STATIC_ASSERT( alignof(fd_mlx4_gre_t)<=FD_MLX5_PAGE_SZ, mlx4_gre_align );

/* fd_mlx5_tile_if holds one tile's state for an RDMA device and port */
struct fd_mlx5_tile_if {
  fd_mlx5_rwq_t   rwq;
  int             rx_comp_channel_fd; /* completion channel of rx_cq, -1 if not efficient mode */
  fd_mlx5_tx_qp_t tx_qp;

  uint            lkey;
  fd_uverbs_ctx_t uverbs;
};
typedef struct fd_mlx5_tile_if fd_mlx5_tile_if_t;

/* fd_mlx5_tile_t is private tile state */
struct __attribute__((aligned(64UL))) fd_mlx5_tile {
  fd_net_tile_t net;
  uint          batch_size; /* used for both SQ/RQ and TX/RX CQ batching */
  uint          is_mlx4;
  ulong         netdev_seq; /* netdev_shared seqlock value of the net.router.netdev_tbl copy */
  uint          prepared;
  long          sq_flush_timeout_ticks;

  fd_mlx5_tile_if_t mlx5_ifs[ FD_MLX5_TILE_IF_MAX ];
  ulong             if_cnt;
  ulong             tx_if_idx;

  /* Efficient mode only */
  uint has_out_credit;
  int  epoll_fd;

  /* Loopback socket TX, used only by mlx5:0 */
  uint               lo_tx_cnt;
  int                lo_tx_sock;
  long               lo_tx_deadline_ticks;
  long               lo_tx_timeout_ticks;
  struct mmsghdr     lo_tx_msg [ FD_MLX5_BATCH_SIZE ];
  struct iovec       lo_tx_iov [ FD_MLX5_BATCH_SIZE ];
  struct sockaddr_in lo_tx_addr[ FD_MLX5_BATCH_SIZE ];
  uchar              lo_tx_buf [ FD_MLX5_BATCH_SIZE ][ FD_NET_MTU ];

  /* ConnectX-3 (mlx4) only */
  fd_mlx4_gre_t *    gre;
  ulong              pkt_iova_base; /* mlx4 1:1 MR IOVA base (0 on mlx5) */

  /* Metric tracking */
  struct {
    ulong tx_no_buffer_cnt;
    ulong gre_mirror_skipped_cnt;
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
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, FD_MLX5_PAGE_SZ                   );
  return FD_LAYOUT_FINI( layout, FD_MLX5_PAGE_SZ );
}

static ulong
fd_mlx4_queue_footprint( uint rx_depth,
                         uint tx_depth,
                         int  gre_enabled ) {
  ulong const rx_cq_depth = gre_enabled ? 2UL*(ulong)rx_depth : (ulong)rx_depth;
  ulong const rq_buf_sz   = FD_MLX4_RQ_DUMMY_SQ_SZ + (ulong)rx_depth*sizeof(fd_mlx5_rq_wqe_t);
  /* ConnectX-3 Raw Packet TX QP requires 1 dummy RQ WQE slot after the SQ. */
  ulong const sq_buf_sz   = (ulong)tx_depth*sizeof(fd_mlx5_sq_wqe_t) + sizeof(fd_mlx5_rq_wqe_t);

  ulong layout = FD_LAYOUT_INIT;
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, rx_cq_depth*sizeof(fd_mlx5_cqe_t)    );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, (ulong)tx_depth*sizeof(fd_mlx5_cqe_t) );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, rq_buf_sz                             );
  if( gre_enabled ) {
    layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, rq_buf_sz                           );
  }
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, sq_buf_sz                             );
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, (ulong)rx_depth*sizeof(uint)          );
  if( gre_enabled ) {
    layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, (ulong)rx_depth*sizeof(uint)        );
  }
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, (ulong)tx_depth*sizeof(uint)          );
  if( gre_enabled ) {
    layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, (ulong)rx_depth*FD_NET_MTU          );
  }
  layout = FD_LAYOUT_APPEND( layout, FD_MLX5_PAGE_SZ, FD_MLX5_PAGE_SZ                       );
  if( gre_enabled ) {
    layout = FD_LAYOUT_APPEND( layout, alignof(fd_mlx4_gre_t), sizeof(fd_mlx4_gre_t)        );
  }
  return FD_LAYOUT_FINI( layout, FD_MLX5_PAGE_SZ );
}

static inline ulong
fd_mlx5_tile_queue_footprint( fd_topo_tile_t const * tile ) {
  return tile->mlx5.is_mlx4
       ? fd_mlx4_queue_footprint( tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size, (int)!!tile->mlx5.listen_gre )
       : fd_mlx5_queue_footprint( tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size );
}

static void
fd_mlx5_hw_invalidate_cqes( fd_mlx5_cqe_t * cqes,
                            uint            depth ) {
  for( uint i=0U; i<depth; i++ ) {
    fd_mlx5_hw_cqe64_t * hw_cqe = (fd_mlx5_hw_cqe64_t *)(cqes+i);
    hw_cqe->op_own = (uchar)(FD_MLX5_CQE_OP_INVALID<<4);
  }
}

static void
fd_mlx4_hw_invalidate_cqes( fd_mlx5_cqe_t * cqes,
                            uint            depth ) {
  for( uint i=0U; i<depth; i++ ) {
    ((fd_mlx4_hw_cqe64_t *)(cqes+i))->owner_sr_opcode = FD_MLX4_CQE_OWNER_MASK;
  }
}

static void
fd_mlx4_hw_init_sq_ownership( fd_mlx5_sq_wqe_t * sq,
                              uint               depth ) {
  for( uint i=0U; i<depth; i++ ) {
    fd_mlx4_hw_wqe_ctrl_seg_t * ctrl = (fd_mlx4_hw_wqe_ctrl_seg_t *)(sq+i);
    ctrl->owner_opcode = fd_uint_bswap( FD_MLX4_WQE_CTRL_OWN );
    ctrl->fence_size   = (uchar)(FD_MLX5_SQ_WQE_SZ / 16UL);
  }
}

static fd_mlx5_tile_if_t *
fd_mlx5_hw_join_queues( fd_mlx5_tile_if_t * mlx5_if,
                        void *              queue_memory,
                        uint                rx_depth,
                        uint                tx_depth ) {
  ulong const queue_footprint = fd_mlx5_queue_footprint( rx_depth, tx_depth );
  FD_SCRATCH_ALLOC_INIT( queue, queue_memory );
  fd_mlx5_cqe_t *    rx_cqes          = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_depth*sizeof(fd_mlx5_cqe_t)    );
  fd_mlx5_cqe_t *    tx_cqes          = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(fd_mlx5_cqe_t)    );
  fd_mlx5_rq_wqe_t * rq               = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_depth*sizeof(fd_mlx5_rq_wqe_t) );
  fd_mlx5_sq_wqe_t * sq               = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(fd_mlx5_sq_wqe_t) );
  uint *             rq_wqe_buf_chunk = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_depth*sizeof(uint)             );
  uint *             sq_wqe_frame_sz  = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, tx_depth*sizeof(uint)             );
  uchar *            control          = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, FD_MLX5_PAGE_SZ                   );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( queue, FD_MLX5_PAGE_SZ )==(ulong)queue_memory+queue_footprint );

  fd_mlx5_rwq_t * rwq   = &mlx5_if->rwq;
  rwq->rx_cq.entries    = rx_cqes;
  rwq->rx_cq.control    = (fd_mlx5_cq_control_t *)control;
  rwq->rx_cq.depth      = rx_depth;
  rwq->rq               = rq;
  rwq->depth            = rx_depth;
  rwq->rq_wqe_buf_chunk = rq_wqe_buf_chunk;
  rwq->control          = (fd_mlx5_rwq_control_t *)(control+2UL*sizeof(fd_mlx5_cq_control_t));

  fd_mlx5_tx_qp_t * tx_qp = &mlx5_if->tx_qp;
  tx_qp->tx_cq.entries    = tx_cqes;
  tx_qp->tx_cq.control    = (fd_mlx5_cq_control_t *)(control+sizeof(fd_mlx5_cq_control_t));
  tx_qp->tx_cq.depth      = tx_depth;
  tx_qp->sq               = sq;
  tx_qp->depth            = tx_depth;
  tx_qp->sq_wqe_frame_sz  = sq_wqe_frame_sz;
  tx_qp->control          = (fd_mlx5_qp_control_t *)(control+2UL*sizeof(fd_mlx5_cq_control_t)+sizeof(fd_mlx5_rwq_control_t));
  return mlx5_if;
}

FD_FN_UNUSED static fd_mlx5_tile_if_t *
fd_mlx5_hw_init_queues( fd_mlx5_tile_if_t * mlx5_if,
                        void *              queue_memory,
                        uint                rx_depth,
                        uint                tx_depth ) {
  fd_memset( queue_memory, 0, fd_mlx5_queue_footprint( rx_depth, tx_depth ) );
  FD_TEST( fd_mlx5_hw_join_queues( mlx5_if, queue_memory, rx_depth, tx_depth ) );
  fd_mlx5_hw_invalidate_cqes( mlx5_if->rwq.rx_cq.entries, rx_depth );
  fd_mlx5_hw_invalidate_cqes( mlx5_if->tx_qp.tx_cq.entries, tx_depth );
  return mlx5_if;
}

static fd_mlx5_tile_if_t *
fd_mlx4_hw_join_queues( fd_mlx5_tile_if_t * mlx5_if,
                        fd_mlx4_gre_t **    out_gre,
                        void *              queue_memory,
                        uint                rx_depth,
                        uint                tx_depth,
                        int                 gre_enabled ) {
  ulong const rx_cq_depth = gre_enabled ? 2UL*(ulong)rx_depth : (ulong)rx_depth;
  ulong const rq_buf_sz   = FD_MLX4_RQ_DUMMY_SQ_SZ + (ulong)rx_depth*sizeof(fd_mlx5_rq_wqe_t);
  ulong const sq_buf_sz   = (ulong)tx_depth*sizeof(fd_mlx5_sq_wqe_t) + sizeof(fd_mlx5_rq_wqe_t);
  ulong const footprint   = fd_mlx4_queue_footprint( rx_depth, tx_depth, gre_enabled );

  FD_SCRATCH_ALLOC_INIT( queue, queue_memory );
  fd_mlx5_cqe_t *    rx_cqes           = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rx_cq_depth*sizeof(fd_mlx5_cqe_t)    );
  fd_mlx5_cqe_t *    tx_cqes           = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, (ulong)tx_depth*sizeof(fd_mlx5_cqe_t) );
  uchar *            rq_buf            = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rq_buf_sz                             );
  uchar *            gre_rq_buf        = gre_enabled ? FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, rq_buf_sz ) : NULL;
  fd_mlx5_sq_wqe_t * sq                = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, sq_buf_sz                             );
  uint *             rq_wqe_buf_chunk  = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, (ulong)rx_depth*sizeof(uint)          );
  uint *             gre_wqe_buf_chunk = gre_enabled ? FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, (ulong)rx_depth*sizeof(uint) ) : NULL;
  uint *             sq_wqe_frame_sz   = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, (ulong)tx_depth*sizeof(uint)          );
  uchar *            gre_rx_pkt_buf    = gre_enabled ? FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, (ulong)rx_depth*FD_NET_MTU ) : NULL;
  uchar *            control           = FD_SCRATCH_ALLOC_APPEND( queue, FD_MLX5_PAGE_SZ, FD_MLX5_PAGE_SZ                       );
  fd_mlx4_gre_t *    gre               = gre_enabled ? FD_SCRATCH_ALLOC_APPEND( queue, alignof(fd_mlx4_gre_t), sizeof(fd_mlx4_gre_t) ) : NULL;
  FD_TEST( FD_SCRATCH_ALLOC_FINI( queue, FD_MLX5_PAGE_SZ )==(ulong)queue_memory+footprint );

  fd_mlx5_rwq_t * rwq   = &mlx5_if->rwq;
  rwq->rx_cq.entries    = rx_cqes;
  rwq->rx_cq.control    = (fd_mlx5_cq_control_t *)control;
  rwq->rx_cq.depth      = (uint)rx_cq_depth;
  rwq->rq               = (fd_mlx5_rq_wqe_t *)(rq_buf + FD_MLX4_RQ_DUMMY_SQ_SZ);
  rwq->depth            = rx_depth;
  rwq->rq_wqe_buf_chunk = rq_wqe_buf_chunk;
  rwq->control          = (fd_mlx5_rwq_control_t *)(control + 2UL*sizeof(fd_mlx5_cq_control_t));

  if( out_gre ) *out_gre = gre;
  if( gre ) {
    gre->rwq.rq               = (fd_mlx5_rq_wqe_t *)(gre_rq_buf + FD_MLX4_RQ_DUMMY_SQ_SZ);
    gre->rwq.depth            = rx_depth;
    gre->rwq.rq_wqe_buf_chunk = gre_wqe_buf_chunk;
    gre->rwq.control          = (fd_mlx5_rwq_control_t *)(control + 2UL*sizeof(fd_mlx5_cq_control_t) + sizeof(fd_mlx5_rwq_control_t));
    /* Update child-process VA without clobbering parent-registered pkt_iova. */
    gre->pkt_buf              = gre_rx_pkt_buf;
  }

  fd_mlx5_tx_qp_t * tx_qp = &mlx5_if->tx_qp;
  tx_qp->tx_cq.entries    = tx_cqes;
  tx_qp->tx_cq.control    = (fd_mlx5_cq_control_t *)(control + sizeof(fd_mlx5_cq_control_t));
  tx_qp->tx_cq.depth      = tx_depth;
  tx_qp->sq               = sq;
  tx_qp->depth            = tx_depth;
  tx_qp->sq_wqe_frame_sz  = sq_wqe_frame_sz;
  tx_qp->control          = (fd_mlx5_qp_control_t *)(control + 2UL*sizeof(fd_mlx5_cq_control_t) + 2UL*sizeof(fd_mlx5_rwq_control_t));
  return mlx5_if;
}

FD_FN_UNUSED static fd_mlx5_tile_if_t *
fd_mlx4_hw_init_queues( fd_mlx5_tile_if_t * mlx5_if,
                        fd_mlx4_gre_t **    out_gre,
                        void *              queue_memory,
                        uint                rx_depth,
                        uint                tx_depth,
                        int                 gre_enabled ) {
  fd_mlx4_gre_t * gre = NULL;
  fd_memset( queue_memory, 0, fd_mlx4_queue_footprint( rx_depth, tx_depth, gre_enabled ) );
  FD_TEST( fd_mlx4_hw_join_queues( mlx5_if, &gre, queue_memory, rx_depth, tx_depth, gre_enabled ) );
  if( out_gre ) *out_gre = gre;
  fd_mlx4_hw_invalidate_cqes( mlx5_if->rwq.rx_cq.entries, mlx5_if->rwq.rx_cq.depth );
  fd_mlx4_hw_invalidate_cqes( mlx5_if->tx_qp.tx_cq.entries, mlx5_if->tx_qp.tx_cq.depth );
  fd_mlx4_hw_init_sq_ownership( (fd_mlx5_sq_wqe_t *)((uchar *)mlx5_if->rwq.rq - FD_MLX4_RQ_DUMMY_SQ_SZ), 1U );
  if( gre ) {
    /* Linux mlx4_ib_reg_user_mr requires 1:1 IOVA == userspace VA. */
    gre->pkt_iova = (ulong)gre->pkt_buf;
    fd_mlx4_hw_init_sq_ownership( (fd_mlx5_sq_wqe_t *)((uchar *)gre->rwq.rq - FD_MLX4_RQ_DUMMY_SQ_SZ), 1U );
  }
  fd_mlx4_hw_init_sq_ownership( mlx5_if->tx_qp.sq, tx_depth );
  return mlx5_if;
}

/* fd_mlx5_tile_tx_chunk returns the buffer paired with SQ WQE sq_idx.
   The buffer is reusable once sq_cons advances past that WQE. */
static inline uint
fd_mlx5_tile_tx_chunk( fd_mlx5_tile_t const * ctx,
                       uint                   sq_idx ) {
  fd_mlx5_tx_qp_t const * tx_qp = &ctx->mlx5_ifs[ ctx->tx_if_idx ].tx_qp;
  return tx_qp->sq_wqe_buf_chunk[ sq_idx & (tx_qp->depth-1U) ];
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

/* Orders CQE payload loads before updating the CQ consumer doorbell so
   the NIC cannot reuse a CQE slot before the CPU finishes reading it. */
static inline void
fd_mlx5_hw_dma_release( void ) {
#if FD_HAS_X86
  FD_COMPILER_MFENCE();
#elif FD_HAS_ARM
  __asm__ __volatile__( "dmb oshld" ::: "memory" );
#elif FD_HAS_RISCV
  __asm__ __volatile__( "fence ir,ow" ::: "memory" );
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

static __attribute__((noinline)) int
fd_mlx4_hw_init_sq_wqe( fd_mlx5_sq_wqe_t * wqe,
                        void const *       frame,
                        ulong              frame_iova,
                        ulong              frame_sz,
                        uint               lkey ) {
  /* Reject sizes >= 2^31 because bit 31 in byte_cnt is MLX4_INLINE_SEG. */
  if( FD_UNLIKELY( frame_sz<sizeof(fd_eth_hdr_t) || frame_sz>(ulong)INT_MAX ) ) return 0;

  fd_mlx4_hw_wqe_ctrl_seg_t * ctrl = (fd_mlx4_hw_wqe_ctrl_seg_t *)wqe;
  fd_mlx5_hw_wqe_data_seg_t * dseg = (fd_mlx5_hw_wqe_data_seg_t *)(wqe->bytes + sizeof(*ctrl));

  /* Preserve ctrl->owner_opcode until fd_mlx4_hw_ring_sq flips ownership. */
  ctrl->vlan_tag    = 0U;
  ctrl->ins_vlan    = 0U;
  ctrl->fence_size  = 2U; /* 32B (ctrl + data) / 16 */
  ctrl->srcrb_flags = fd_uint_bswap( FD_MLX4_WQE_CTRL_SOLICIT );
  /* Copy dst MAC into ctrl segment (required for ConnectX-3 internal loopback). */
  uchar const * f   = (uchar const *)frame;
  fd_memcpy( &ctrl->srcrb_flags16[ 0 ], f,     2UL );
  fd_memcpy( &ctrl->imm,                f+2UL, 4UL );

  dseg->byte_cnt = fd_uint_bswap( (uint)frame_sz );
  dseg->lkey     = fd_uint_bswap( lkey );
  dseg->addr     = fd_ulong_bswap( frame_iova );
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

static __attribute__((noinline)) void
fd_mlx4_hw_ring_sq( fd_mlx5_tx_qp_t * tx_qp ) {
  uint const sq_posted = tx_qp->sq_posted;
  uint const sq_prod   = tx_qp->sq_prod;
  if( FD_UNLIKELY( sq_posted==sq_prod ) ) return;

  uint const mask = tx_qp->depth - 1U;

  /* Request one TX completion CQE on the final WQE of this batch. */
  fd_mlx4_hw_wqe_ctrl_seg_t * last_ctrl = (fd_mlx4_hw_wqe_ctrl_seg_t *)(tx_qp->sq + ((sq_prod-1U) & mask));
  last_ctrl->srcrb_flags |= fd_uint_bswap( FD_MLX4_WQE_CTRL_CQ_UPDATE );

  /* Order WQE bodies and CQ_UPDATE before ownership flips, and ownership
     flips before ringing the UAR doorbell. */
  fd_mlx5_hw_dma_to_device();
  for( uint idx=sq_prod; idx!=sq_posted; ) {
    idx--;
    fd_mlx4_hw_wqe_ctrl_seg_t * ctrl = (fd_mlx4_hw_wqe_ctrl_seg_t *)(tx_qp->sq + (idx & mask));
    uint const owner_bit = (idx & tx_qp->depth) ? fd_uint_bswap( FD_MLX4_WQE_CTRL_OWN ) : 0U;
    FD_VOLATILE( ctrl->owner_opcode ) = fd_uint_bswap( FD_MLX4_OPCODE_SEND ) | owner_bit;
  }
  fd_mlx5_hw_dma_to_device();

  volatile uint * doorbell_reg = (volatile uint *)tx_qp->sq_doorbell;
  *doorbell_reg                = fd_uint_bswap( tx_qp->qpn << 8 );
  FD_COMPILER_MFENCE();
  tx_qp->sq_posted = sq_prod;
}

static inline int
fd_mlx5_hw_sq_enqueue( fd_mlx5_tile_t *    ctx,
                       fd_mlx5_tile_if_t * mlx5_if,
                       uint                frame_sz ) {
  fd_mlx5_tx_qp_t * tx_qp       = &mlx5_if->tx_qp;
  uint const        outstanding = tx_qp->sq_prod-tx_qp->sq_cons;
  uint const        sq_cap      = tx_qp->depth - (FD_UNLIKELY( ctx->is_mlx4 ) ? FD_MLX4_SQ_SPARE_WQES : 0U);
  if( FD_UNLIKELY( outstanding>=sq_cap ) ) {
    errno = ENOSPC;
    return -1;
  }

  uint const  sq_idx     = tx_qp->sq_prod;
  uint const  chunk      = tx_qp->sq_wqe_buf_chunk[ sq_idx & (tx_qp->depth-1U) ];
  ulong const frame_iova = ctx->pkt_iova_base + ((ulong)chunk<<FD_CHUNK_LG_SZ);
  void const * frame     = fd_chunk_to_laddr_const( ctx->net.pkt_buf_wksp_base, chunk );
  fd_mlx5_sq_wqe_t * wqe = tx_qp->sq+(sq_idx & (tx_qp->depth-1U));
  int ok = FD_UNLIKELY( ctx->is_mlx4 )
         ? fd_mlx4_hw_init_sq_wqe( wqe, frame, frame_iova, frame_sz, mlx5_if->lkey )
         : fd_mlx5_hw_init_sq_wqe( wqe, sq_idx, tx_qp->qpn, frame, frame_iova, frame_sz,
                                   mlx5_if->lkey, tx_qp->tx_inline_hdr_sz );
  if( FD_UNLIKELY( !ok ) ) {
    errno = EINVAL;
    return -1;
  }
  tx_qp->sq_wqe_frame_sz[ sq_idx & (tx_qp->depth-1U) ] = frame_sz;
  tx_qp->sq_prod++;
  return 0;
}

static inline int
fd_mlx5_hw_rq_enqueue( fd_mlx5_rwq_t * rwq,
                       ulong           base_iova,
                       ulong           stride,
                       uint            lkey,
                       uint            recv_cnt ) {
  if( FD_UNLIKELY( recv_cnt>FD_MLX5_BATCH_SIZE ) ) {
    errno = EINVAL;
    return -1;
  }
  uint const outstanding = rwq->rq_prod-rwq->rq_cons;
  if( FD_UNLIKELY( outstanding>rwq->depth || recv_cnt>rwq->depth-outstanding ) ) {
    errno = ENOSPC;
    return -1;
  }

  uint const rq_prod = rwq->rq_prod;
  uint const mask    = rwq->depth-1U;
  for( uint i=0U; i<recv_cnt; i++ ) {
    uint const chunk  = rwq->rq_pending_chunk[ i ];
    uint const rq_idx = rq_prod+i;
    fd_mlx5_hw_init_rq_wqe( rwq->rq+(rq_idx & mask),
                            base_iova + (ulong)chunk*stride, FD_NET_MTU, lkey );
    rwq->rq_wqe_buf_chunk[ rq_idx & mask ] = chunk;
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
fd_mlx4_hw_cqe_is_owned( fd_mlx5_cq_t const * cq,
                         uint                 cq_cons_idx,
                         uchar                op_own ) {
  return !!(op_own & FD_MLX4_CQE_OWNER_MASK)==!!(cq_cons_idx & cq->depth);
}

static inline int
fd_mlx5_hw_poll_rx_cq( fd_mlx5_rwq_t *          rwq,
                       fd_mlx5_tile_rx_comp_t * comp,
                       uint                     comp_capacity ) {
  fd_mlx5_cq_t * rx_cq       = &rwq->rx_cq;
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
      .chunk     = rwq->rq_wqe_buf_chunk[ wqe_counter & (rwq->depth-1U) ],
      .byte_len  = fd_uint_bswap( rx_cqe->byte_cnt ),
      .opcode    = (uchar)opcode,
      .is_gre_wq = 0U
    };
    rq_cons_idx++;
    cq_cons_idx++;
  }

  if( comp_cnt ) {
    rwq->rq_cons    = rq_cons_idx;
    rx_cq->cons_idx = cq_cons_idx;
    fd_mlx5_hw_dma_release();
    FD_VOLATILE( rx_cq->control->consumer_idx ) = fd_uint_bswap( cq_cons_idx & FD_MLX5_CQ_CONS_IDX_MASK );
  }
  return poll_failed ? -1 : (int)comp_cnt;
}

static int
fd_mlx4_hw_poll_rx_cq( fd_mlx5_rwq_t *          rwq,
                       fd_mlx5_rwq_t *          gre_rwq,
                       fd_mlx5_tile_rx_comp_t * comp,
                       uint                     comp_capacity ) {
  fd_mlx5_cq_t * rx_cq       = &rwq->rx_cq;
  uint const     comp_limit  = fd_uint_min( comp_capacity, rx_cq->depth );
  uint           cq_cons_idx = rx_cq->cons_idx;
  uint const     cq_mask     = rx_cq->depth-1U;

  uint comp_cnt    = 0U;
  int  poll_failed = 0;
  while( comp_cnt<comp_limit ) {
    fd_mlx4_hw_cqe64_t const * cqe    = (fd_mlx4_hw_cqe64_t const *)(rx_cq->entries + (cq_cons_idx & cq_mask));
    uchar const                op_own = FD_VOLATILE_CONST( cqe->owner_sr_opcode );
    if( FD_UNLIKELY( !fd_mlx4_hw_cqe_is_owned( rx_cq, cq_cons_idx, op_own ) ) ) break;
    fd_mlx5_hw_dma_from_device();

    if( FD_UNLIKELY( op_own & FD_MLX4_CQE_IS_SEND_MASK ) ) {
      errno       = EINVAL;
      poll_failed = 1;
      break;
    }

    uint const opcode = (uint)(op_own & FD_MLX4_CQE_OPCODE_MASK);
    uint const is_err = (opcode==FD_MLX4_CQE_OPCODE_ERROR);
    uint const qpn    = fd_uint_bswap( cqe->vlan_my_qpn ) & FD_MLX4_CQE_QPN_MASK;

    fd_mlx5_rwq_t * wq;
    uchar           is_gre_wq;
    if( qpn==rwq->wqn ) {
      wq        = rwq;
      is_gre_wq = 0U;
    } else if( gre_rwq && qpn==gre_rwq->wqn ) {
      wq        = gre_rwq;
      is_gre_wq = 1U;
    } else {
      errno       = EPROTO;
      poll_failed = 1;
      break;
    }

    if( FD_UNLIKELY( is_err && cqe->syndrome!=FD_MLX4_CQE_SYNDROME_LOCAL_LENGTH_ERR ) ) {
      FD_LOG_ERR(( "mlx4 RX CQE error (syndrome 0x%02x, vendor syndrome 0x%02x, QPN 0x%06x, WQE index %u)",
                   (uint)cqe->syndrome, (uint)cqe->vendor_err, qpn,
                   (uint)fd_ushort_bswap( cqe->wqe_index ) ));
    }

    /* Non-SRQ standalone receive WQs complete strictly FIFO (matching Linux
       mlx4_ib and rdma-core); consume via wq->rq_cons rather than cqe->wqe_index
       because ConnectX-3 does not guarantee sequential wqe_index on non-SRQ
       receive completions (including error CQEs). */
    if( FD_UNLIKELY( wq->rq_cons==wq->rq_prod ) ) {
      errno       = EPROTO;
      poll_failed = 1;
      break;
    }

    uint const bad_fcs = !is_err && !!(cqe->badfcs_enc & FD_MLX4_CQE_BAD_FCS_MASK);
    uint const drop    = is_err | bad_fcs;
    comp[ comp_cnt++ ] = (fd_mlx5_tile_rx_comp_t) {
      .chunk     = wq->rq_wqe_buf_chunk[ wq->rq_cons & (wq->depth-1U) ],
      .byte_len  = drop ? 0U : fd_uint_bswap( cqe->byte_cnt ),
      .opcode    = (uchar)(drop ? FD_MLX5_CQE_OP_RX_ERR : FD_MLX5_CQE_OP_RX_OK),
      .is_gre_wq = is_gre_wq,
    };
    wq->rq_cons++;
    cq_cons_idx++;
  }

  if( comp_cnt ) {
    rx_cq->cons_idx = cq_cons_idx;
    fd_mlx5_hw_dma_release();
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

static __attribute__((noinline)) void
fd_mlx4_hw_request_rx_notification( fd_mlx5_cq_t * rx_cq ) {
  uint const sn     = rx_cq->comp_channel_event_seq & FD_MLX4_CQ_ARM_SN_MASK;
  uint const ci     = rx_cq->cons_idx & FD_MLX5_CQ_CONS_IDX_MASK;
  uint const db_rec = (sn<<FD_MLX4_CQ_ARM_SN_SHIFT) | FD_MLX4_CQ_DB_REQ_NOT | ci;
  FD_VOLATILE( rx_cq->control->request_notification ) = fd_uint_bswap( db_rec );
  fd_mlx5_hw_dma_to_device();

  uint const doorbell[ 2 ] = {
    fd_uint_bswap( (sn<<FD_MLX4_CQ_ARM_SN_SHIFT) | FD_MLX4_CQ_DB_REQ_NOT | rx_cq->cqn ),
    fd_uint_bswap( ci )
  };
  volatile ulong * doorbell_reg = (volatile ulong *)rx_cq->request_notification_doorbell;
  doorbell_reg[ 0 ] = FD_LOAD( ulong, doorbell );
  rx_cq->comp_channel_armed = 1U;
}

static inline int
fd_mlx5_hw_complete_tx_cqe( fd_mlx5_tx_qp_t * tx_qp,
                            uint              wqe_counter,
                            uint              max_outstanding,
                            ulong *           comp_bytes ) {
  fd_mlx5_cq_t * tx_cq       = &tx_qp->tx_cq;
  uint const     cq_cons_idx = tx_cq->cons_idx;
  uint const     sq_cons_idx = tx_qp->sq_cons;
  uint const     outstanding = tx_qp->sq_posted-sq_cons_idx;
  uint const     comp_cnt    = (uint)(ushort)(wqe_counter-sq_cons_idx)+1U;

  if( FD_UNLIKELY( !outstanding || outstanding>max_outstanding || comp_cnt>outstanding ) ) {
    errno = EPROTO;
    return -1;
  }

  *comp_bytes = 0UL;
  for( uint i=0U; i<comp_cnt; i++ ) {
    *comp_bytes += tx_qp->sq_wqe_frame_sz[ (sq_cons_idx+i) & (tx_qp->depth-1U) ];
  }
  tx_qp->sq_cons  = sq_cons_idx+comp_cnt;
  tx_cq->cons_idx = cq_cons_idx+1U;
  fd_mlx5_hw_dma_release();
  FD_VOLATILE( tx_cq->control->consumer_idx ) = fd_uint_bswap( (cq_cons_idx+1U) & FD_MLX5_CQ_CONS_IDX_MASK );
  return (int)comp_cnt;
}

static inline int
fd_mlx5_hw_poll_tx_cq( fd_mlx5_tx_qp_t * tx_qp,
                       ulong *           comp_bytes ) {
  fd_mlx5_cq_t * tx_cq     = &tx_qp->tx_cq;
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

  return fd_mlx5_hw_complete_tx_cqe( tx_qp, (uint)fd_ushort_bswap( tx_cqe->wqe_counter ), tx_qp->depth, comp_bytes );
}

static int
fd_mlx4_hw_poll_tx_cq( fd_mlx5_tx_qp_t * tx_qp,
                       ulong *           comp_bytes ) {
  fd_mlx5_cq_t * tx_cq       = &tx_qp->tx_cq;
  uint const     cq_cons_idx = tx_cq->cons_idx;
  fd_mlx4_hw_cqe64_t const * tx_cqe = (fd_mlx4_hw_cqe64_t const *)(tx_cq->entries + (cq_cons_idx & (tx_cq->depth-1U)));

  uchar const op_own = FD_VOLATILE_CONST( tx_cqe->owner_sr_opcode );
  if( FD_LIKELY( !fd_mlx4_hw_cqe_is_owned( tx_cq, cq_cons_idx, op_own ) ) ) return 0;
  fd_mlx5_hw_dma_from_device();

  if( FD_UNLIKELY( !(op_own & FD_MLX4_CQE_IS_SEND_MASK) ) ) {
    errno = EINVAL;
    return -1;
  }

  uint const opcode = (uint)(op_own & FD_MLX4_CQE_OPCODE_MASK);
  if( FD_UNLIKELY( opcode==FD_MLX4_CQE_OPCODE_ERROR ) ) {
    FD_LOG_ERR(( "mlx4 TX CQE error (syndrome 0x%02x, vendor syndrome 0x%02x, QPN 0x%06x, WQE index %u)",
                 (uint)tx_cqe->syndrome, (uint)tx_cqe->vendor_err,
                 fd_uint_bswap( tx_cqe->vlan_my_qpn ) & FD_MLX4_CQE_QPN_MASK,
                 (uint)fd_ushort_bswap( tx_cqe->wqe_index ) ));
  }
  if( FD_UNLIKELY( opcode!=FD_MLX4_OPCODE_SEND ) ) {
    errno = EINVAL;
    return -1;
  }

  return fd_mlx5_hw_complete_tx_cqe( tx_qp, (uint)fd_ushort_bswap( tx_cqe->wqe_index ),
                                     tx_qp->depth - FD_MLX4_SQ_SPARE_WQES, comp_bytes );
}

static inline void
fd_mlx5_tile_sq_flush( fd_mlx5_tile_if_t * mlx5_if ) {
  fd_mlx5_tx_qp_t * tx_qp = &mlx5_if->tx_qp;
  if( FD_UNLIKELY( tx_qp->sq_posted==tx_qp->sq_prod ) ) return;

  uint const         last_sq_idx = tx_qp->sq_prod-1U;
  fd_mlx5_sq_wqe_t * last_wqe    = tx_qp->sq+(last_sq_idx & (tx_qp->depth-1U));
  fd_mlx5_hw_ring_sq( tx_qp, last_wqe );
}

static inline void
fd_mlx5_tile_if_sq_flush( fd_mlx5_tile_t const * ctx,
                          fd_mlx5_tile_if_t *    mlx5_if ) {
  if( FD_UNLIKELY( ctx->is_mlx4 ) ) {
    fd_mlx4_hw_ring_sq( &mlx5_if->tx_qp );
    return;
  }
  fd_mlx5_tile_sq_flush( mlx5_if );
}

static inline void
fd_mlx5_tile_rx_recycle( fd_mlx5_tile_t *    ctx,
                         fd_mlx5_tile_if_t * mlx5_if,
                         ulong               chunk ) {
  fd_mlx5_rwq_t * rwq = &mlx5_if->rwq;
  rwq->rq_pending_chunk[ rwq->rq_pending_cnt++ ] = (uint)chunk;

  /* Hold partial recycle batches: at most batch_size-1 RQ buffers stay
     unposted, avoiding a device-ordering barrier and doorbell-record write
     per packet. */
  if( rwq->rq_pending_cnt==ctx->batch_size ) {
    FD_TEST( !fd_mlx5_hw_rq_enqueue( rwq, ctx->pkt_iova_base, FD_CHUNK_SZ, mlx5_if->lkey, rwq->rq_pending_cnt ) );
    rwq->rq_pending_cnt = 0U;
  }
}

static inline void
fd_mlx4_tile_gre_recycle( fd_mlx5_tile_t * ctx,
                          fd_mlx4_gre_t *  gre,
                          ulong            slot ) {
  fd_mlx5_rwq_t * rwq = &gre->rwq;
  rwq->rq_pending_chunk[ rwq->rq_pending_cnt++ ] = (uint)slot;
  if( rwq->rq_pending_cnt==ctx->batch_size ) {
    FD_TEST( !fd_mlx5_hw_rq_enqueue( rwq, gre->pkt_iova, FD_NET_MTU, gre->lkey, rwq->rq_pending_cnt ) );
    rwq->rq_pending_cnt = 0U;
  }
}

static inline void
fd_mlx5_tile_rx_prefetch_outer( fd_mlx5_tile_t const * ctx,
                                ulong                  chunk ) {
  if( FD_UNLIKELY( chunk<ctx->net.pkt_buf_chunk0 || chunk>ctx->net.pkt_buf_wmark ) ) {
    FD_LOG_CRIT(( "RX completion chunk %lu out of bounds [%lu,%lu]", chunk, ctx->net.pkt_buf_chunk0, ctx->net.pkt_buf_wmark ));
  }
  __builtin_prefetch( fd_chunk_to_laddr_const( ctx->net.pkt_buf_wksp_base, chunk ), 0, 3 );
}

static inline void
fd_mlx5_tile_rx_deliver_outer( fd_mlx5_tile_t *               ctx,
                               fd_mlx5_tile_if_t *            mlx5_if,
                               fd_stem_context_t *            stem,
                               fd_mlx5_tile_rx_comp_t const * comp,
                               ulong                          tspub ) {
  ulong freed_chunk;
  if( FD_UNLIKELY( comp->opcode==FD_MLX5_CQE_OP_RX_ERR ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    freed_chunk = comp->chunk;
  } else {
    fd_net_rx_pkt( &ctx->net, stem, comp->chunk, 0UL, comp->byte_len, tspub, &freed_chunk, NULL );
  }
  if( FD_UNLIKELY( !freed_chunk ) ) FD_LOG_CRIT(( "invalid chunk in mcache" ));
  fd_mlx5_tile_rx_recycle( ctx, mlx5_if, freed_chunk );
}

/* fd_mlx4_gre_tunnels_refresh snapshots configured IPv4/GRE tunnel
   endpoints (remote_ip, local_ip) from netdev_tbl for mlx4 GRE RX. */
static inline void
fd_mlx4_gre_tunnels_refresh( fd_netdev_tbl_join_t const * netdev_tbl,
                             fd_mlx4_gre_t *              gre ) {
  fd_netdev_t const * dev_tbl = netdev_tbl->dev_tbl;
  ushort const        dev_cnt = netdev_tbl->hdr->dev_cnt;

  ulong cnt = 0UL;
  for( ushort if_idx=0U; if_idx<dev_cnt && cnt<FD_NET_GRE_MAX; if_idx++ ) {
    fd_netdev_t const * netdev = dev_tbl+if_idx;
    if( netdev->dev_type==ARPHRD_IPGRE && netdev->gre_dst_ip ) {
      gre->remote_ip[ cnt ] = netdev->gre_dst_ip;
      gre->local_ip [ cnt ] = netdev->gre_src_ip;
      cnt++;
    }
  }
  gre->tunnel_cnt = cnt;
}

/* fd_mlx4_tile_gre_rx validates one mirrored frame in private tile
   memory, decapsulates accepted IPv4/GRE/IPv4/UDP frames directly into
   gre->copy_chunk (trimming outer L2/GRE padding without copying outer
   headers or unrelated host traffic into net_umem), and publishes via
   fd_net_rx_pkt. */
static void
fd_mlx4_tile_gre_rx( fd_mlx5_tile_t *               ctx,
                     fd_mlx4_gre_t *                gre,
                     fd_stem_context_t *            stem,
                     fd_mlx5_tile_rx_comp_t const * comp,
                     ulong                          tspub ) {
  if( FD_UNLIKELY( comp->opcode==FD_MLX5_CQE_OP_RX_ERR ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }

  ulong const   byte_len   = comp->byte_len;
  uchar const * priv_frame = gre->pkt_buf + (ulong)(uint)comp->chunk*FD_NET_MTU;
  if( FD_UNLIKELY( byte_len<sizeof(fd_eth_hdr_t) || byte_len>FD_NET_MTU ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }

  fd_eth_hdr_t const * eth_hdr  = (fd_eth_hdr_t const *)priv_frame;
  ushort               eth_type = fd_ushort_bswap( eth_hdr->net_type );
  ulong                l3_off   = sizeof(fd_eth_hdr_t);
  int const            is_vlan  = eth_type==FD_ETH_HDR_TYPE_VLAN;
  if( FD_UNLIKELY( is_vlan ) ) {
    if( FD_UNLIKELY( byte_len<sizeof(fd_eth_hdr_t)+sizeof(fd_vlan_tag_t) ) ) {
      ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
      return;
    }
    fd_vlan_tag_t const * vlan_tag = (fd_vlan_tag_t const *)(eth_hdr+1);
    eth_type = fd_ushort_bswap( vlan_tag->net_type );
    l3_off  += sizeof(fd_vlan_tag_t);
  }
  if( FD_UNLIKELY( eth_type!=FD_ETH_HDR_TYPE_IP ) ) {
    ctx->metrics.gre_mirror_skipped_cnt++;
    return;
  }

  ulong const l3_len = byte_len - l3_off;
  if( FD_UNLIKELY( l3_len<sizeof(fd_ip4_hdr_t) ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }

  fd_ip4_hdr_t const * outer_ip = (fd_ip4_hdr_t const *)(priv_frame + l3_off);
  if( FD_UNLIKELY( FD_IP4_GET_VERSION( *outer_ip )!=4U ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }
  if( outer_ip->protocol!=FD_IP4_HDR_PROTOCOL_GRE ) {
    ctx->metrics.gre_mirror_skipped_cnt++;
    return;
  }

  int tunnel_found = 0;
  for( ulong i=0UL; i<gre->tunnel_cnt; i++ ) {
    if( outer_ip->saddr!=gre->remote_ip[ i ] ) continue;
    uint const local_ip = gre->local_ip[ i ];
    if( local_ip ) {
      if( outer_ip->daddr==local_ip ) { tunnel_found = 1; break; }
    } else if( outer_ip->daddr                             &&
               !fd_ip4_addr_is_mcast( outer_ip->daddr )    &&
               !fd_ip4_addr_is_bcast( outer_ip->daddr )    &&
               !fd_ip4_addr_is_loopback( outer_ip->daddr ) &&
               fd_fib4_lookup( ctx->net.router.fib_local, outer_ip->daddr, 0UL ).rtype==FD_FIB4_RTYPE_LOCAL ) {
      tunnel_found = 1;
      break;
    }
  }
  if( FD_UNLIKELY( !tunnel_found ) ) {
    ctx->metrics.gre_mirror_skipped_cnt++;
    return;
  }

  ulong const outer_sz = fd_ushort_bswap( outer_ip->net_tot_len );
  if( FD_UNLIKELY( outer_ip->verihl!=FD_IP4_VERIHL( 4, 5 )                           ||
                   !fd_ip4_hdr_net_frag_off_is_unfragmented( outer_ip->net_frag_off ) ||
                   outer_sz<sizeof(fd_ip4_hdr_t)                                     ||
                   outer_sz>l3_len                                                   ||
                   fd_ip4_hdr_check_fast( outer_ip )!=0U ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }

  ulong const outer_hdr_sz = sizeof(fd_ip4_hdr_t)+sizeof(fd_gre_hdr_t);
  if( FD_UNLIKELY( outer_hdr_sz+sizeof(fd_ip4_hdr_t)>outer_sz ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ]++;
    return;
  }

  fd_gre_hdr_t const * gre_hdr = (fd_gre_hdr_t const *)(outer_ip+1);
  if( FD_UNLIKELY( gre_hdr->flags_version!=FD_GRE_HDR_FLG_VER_BASIC ||
                   gre_hdr->protocol!=fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ]++;
    return;
  }

  fd_ip4_hdr_t const * inner_ip  = (fd_ip4_hdr_t const *)(gre_hdr+1);
  ulong const          inner_max = outer_sz - outer_hdr_sz;
  if( FD_UNLIKELY( FD_IP4_GET_VERSION( *inner_ip )!=4U ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }
  if( FD_UNLIKELY( inner_ip->protocol!=FD_IP4_HDR_PROTOCOL_UDP ) ) {
    ctx->metrics.gre_mirror_skipped_cnt++;
    return;
  }
  if( FD_UNLIKELY( ctx->net.bind_address && inner_ip->daddr!=ctx->net.bind_address ) ) {
    ctx->metrics.gre_mirror_skipped_cnt++;
    return;
  }

  ulong const inner_sz = fd_ushort_bswap( inner_ip->net_tot_len );
  if( FD_UNLIKELY( inner_ip->verihl!=FD_IP4_VERIHL( 4, 5 )                           ||
                   !fd_ip4_hdr_net_frag_off_is_unfragmented( inner_ip->net_frag_off ) ||
                   inner_sz<sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)                ||
                   inner_sz>inner_max                                                ||
                   fd_ip4_hdr_check_fast( inner_ip )!=0U ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }

  fd_udp_hdr_t const * udp_hdr  = (fd_udp_hdr_t const *)(inner_ip+1);
  ushort const         dst_port = fd_ushort_bswap( udp_hdr->net_dport );
  ulong proto_idx = 0UL;
  for( ; proto_idx<ctx->net.rx_proto_cnt; proto_idx++ ) {
    if( ctx->net.rx_listen_ports[ proto_idx ]==dst_port ) break;
  }
  if( FD_UNLIKELY( proto_idx==ctx->net.rx_proto_cnt ) ) {
    ctx->metrics.gre_mirror_skipped_cnt++;
    return;
  }
  if( FD_UNLIKELY( ctx->net.rx_out_link_idx[ proto_idx ]>=ctx->net.rx_out_cnt ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX ]++;
    return;
  }

  ulong const udp_sz = fd_ushort_bswap( udp_hdr->net_len );
  if( FD_UNLIKELY( udp_sz<sizeof(fd_udp_hdr_t)          ||
                   udp_sz>inner_sz-sizeof(fd_ip4_hdr_t) ||
                   fd_ip4_addr_is_mcast( inner_ip->saddr ) ) ) {
    ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]++;
    return;
  }

  ulong const  frame_sz = sizeof(fd_eth_hdr_t) + inner_sz;
  uchar *      dst      = fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, gre->copy_chunk );
  fd_eth_hdr_t out_eth  = *eth_hdr;
  out_eth.net_type      = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
  FD_STORE( fd_eth_hdr_t, dst, out_eth );
  fd_memcpy( dst + sizeof(fd_eth_hdr_t), inner_ip, inner_sz );

  ulong freed_chunk;
  if( FD_LIKELY( fd_net_rx_pkt( &ctx->net, stem, gre->copy_chunk, 0UL, frame_sz, tspub, &freed_chunk, NULL ) ) ) {
    if( FD_UNLIKELY( freed_chunk<ctx->net.pkt_buf_chunk0 || freed_chunk>ctx->net.pkt_buf_wmark ) ) {
      FD_LOG_CRIT(( "GRE RX freed chunk %lu out of bounds [%lu,%lu]", freed_chunk, ctx->net.pkt_buf_chunk0, ctx->net.pkt_buf_wmark ));
    }
    gre->copy_chunk = freed_chunk;
    ctx->net.metrics.rx_gre_cnt++;
    ctx->net.metrics.rx_vlan_cnt += (ulong)is_vlan;
  }
}

static __attribute__((noinline)) int
fd_mlx4_tile_poll_rx( fd_mlx5_tile_t *    ctx,
                      fd_mlx5_tile_if_t * mlx5_if,
                      fd_stem_context_t * stem ) {
  fd_mlx4_gre_t *        gre = ctx->gre;
  fd_mlx5_tile_rx_comp_t comp[ FD_MLX5_BATCH_SIZE ];
  int comp_cnt = fd_mlx4_hw_poll_rx_cq( &mlx5_if->rwq, gre ? &gre->rwq : NULL, comp, ctx->batch_size );
  if( FD_UNLIKELY( comp_cnt<0 ) ) {
    FD_LOG_ERR(( "direct mlx4 RX CQ poll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( 0==comp_cnt ) ) return 0;

  ulong const tspub = (ulong)fd_frag_meta_ts_comp( fd_tickcount() );
  if( !gre ) {
    for( ulong i=0UL; i<(ulong)comp_cnt; i++ ) fd_mlx5_tile_rx_prefetch_outer( ctx, comp[ i ].chunk );
    for( ulong i=0UL; i<(ulong)comp_cnt; i++ ) fd_mlx5_tile_rx_deliver_outer( ctx, mlx5_if, stem, &comp[ i ], tspub );
    return 1;
  }

  for( ulong i=0UL; i<(ulong)comp_cnt; i++ ) {
    if( comp[ i ].is_gre_wq ) {
      uint const slot = (uint)comp[ i ].chunk;
      if( FD_UNLIKELY( slot>=gre->rwq.depth ) ) {
        FD_LOG_CRIT(( "GRE RX completion slot %u out of bounds [0,%u)", slot, gre->rwq.depth ));
      }
      __builtin_prefetch( gre->pkt_buf + (ulong)slot*FD_NET_MTU, 0, 3 );
    } else {
      fd_mlx5_tile_rx_prefetch_outer( ctx, comp[ i ].chunk );
    }
  }
  for( ulong i=0UL; i<(ulong)comp_cnt; i++ ) {
    if( comp[ i ].is_gre_wq ) {
      fd_mlx4_tile_gre_rx( ctx, gre, stem, &comp[ i ], tspub );
      fd_mlx4_tile_gre_recycle( ctx, gre, (uint)comp[ i ].chunk );
    } else {
      fd_mlx5_tile_rx_deliver_outer( ctx, mlx5_if, stem, &comp[ i ], tspub );
    }
  }
  return 1;
}

static inline int
fd_mlx5_tile_poll_rx( fd_mlx5_tile_t *    ctx,
                      fd_mlx5_tile_if_t * mlx5_if,
                      fd_stem_context_t * stem ) {
  if( FD_UNLIKELY( ctx->is_mlx4 ) ) return fd_mlx4_tile_poll_rx( ctx, mlx5_if, stem );

  fd_mlx5_tile_rx_comp_t comp[ FD_MLX5_BATCH_SIZE ];
  int comp_cnt = fd_mlx5_hw_poll_rx_cq( &mlx5_if->rwq, comp, ctx->batch_size );
  if( FD_UNLIKELY( comp_cnt<0 ) ) {
    FD_LOG_ERR(( "direct mlx5 RX CQ poll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( 0==comp_cnt ) ) return 0;

  ulong const tspub = (ulong)fd_frag_meta_ts_comp( fd_tickcount() );
  for( ulong i=0UL; i<(ulong)comp_cnt; i++ ) fd_mlx5_tile_rx_prefetch_outer( ctx, comp[ i ].chunk );
  for( ulong i=0UL; i<(ulong)comp_cnt; i++ ) fd_mlx5_tile_rx_deliver_outer( ctx, mlx5_if, stem, &comp[ i ], tspub );
  return 1;
}

static __attribute__((noinline)) int
fd_mlx4_tile_poll_tx( fd_mlx5_tile_t *    ctx,
                      fd_mlx5_tile_if_t * mlx5_if ) {
  ulong tx_pkt_cnt     = 0UL;
  ulong tx_bytes_total = 0UL;
  int   busy           = 0;

  for( uint poll_cnt=0U; poll_cnt<ctx->batch_size; poll_cnt++ ) {
    ulong tx_bytes;
    int comp_cnt = fd_mlx4_hw_poll_tx_cq( &mlx5_if->tx_qp, &tx_bytes );
    if( FD_UNLIKELY( comp_cnt<0 ) ) {
      FD_LOG_ERR(( "direct mlx4 TX CQ poll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( !comp_cnt ) ) break;

    busy            = 1;
    tx_pkt_cnt     += (uint)comp_cnt;
    tx_bytes_total += tx_bytes;
  }
  ctx->net.metrics.tx_pkt_cnt     += tx_pkt_cnt;
  ctx->net.metrics.tx_bytes_total += tx_bytes_total;
  return busy;
}

static inline int
fd_mlx5_tile_poll_tx( fd_mlx5_tile_t *    ctx,
                      fd_mlx5_tile_if_t * mlx5_if ) {
  if( FD_UNLIKELY( ctx->is_mlx4 ) ) return fd_mlx4_tile_poll_tx( ctx, mlx5_if );

  ulong tx_pkt_cnt     = 0UL;
  ulong tx_bytes_total = 0UL;

  int busy = 0;
  for( uint poll_cnt=0U; poll_cnt<ctx->batch_size; poll_cnt++ ) {
    ulong tx_bytes;
    int comp_cnt = fd_mlx5_hw_poll_tx_cq( &mlx5_if->tx_qp, &tx_bytes );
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
fd_mlx5_tile_lo_tx_enqueue( fd_mlx5_tile_t *     ctx,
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
fd_mlx5_tile_drain_rx_comp_channel( fd_mlx5_tile_if_t * mlx5_if ) {
  for(;;) {
    struct ib_uverbs_comp_event_desc comp_event;
    ssize_t comp_event_read_sz = read( mlx5_if->rx_comp_channel_fd, &comp_event, sizeof(comp_event) );
    if( FD_UNLIKELY( comp_event_read_sz<0 && errno==EINTR ) ) continue;

    if( FD_LIKELY( comp_event_read_sz<0 && (errno==EAGAIN || errno==EWOULDBLOCK) ) ) break;
    if( FD_UNLIKELY( comp_event_read_sz!=(ssize_t)sizeof(comp_event) ) ) {
      FD_LOG_ERR(( "mlx5 RX completion event read failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    mlx5_if->rwq.rx_cq.comp_channel_event_seq++;
    mlx5_if->rwq.rx_cq.comp_channel_armed = 0U;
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
  for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) {
    fd_mlx5_tile_if_t * mlx5_if        = &ctx->mlx5_ifs[ if_idx ];
    fd_mlx5_tx_qp_t *   tx_qp          = &mlx5_if->tx_qp;
    uint const          sq_pending_cnt = tx_qp->sq_prod-tx_qp->sq_posted;

    if( FD_UNLIKELY( sq_pending_cnt && fd_tickcount()>=tx_qp->sq_flush_deadline_ticks ) ) {
      fd_mlx5_tile_if_sq_flush( ctx, mlx5_if );
      *charge_busy = 1;
    }
    if( tx_qp->sq_cons!=tx_qp->sq_posted ) {
      *charge_busy |= fd_mlx5_tile_poll_tx( ctx, mlx5_if );
    }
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

  for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) {
    *charge_busy |= fd_mlx5_tile_poll_rx( ctx, &ctx->mlx5_ifs[ if_idx ], stem );
  }
}

static void
fd_mlx5_tile_async_drain( fd_mlx5_tile_if_t * mlx5_if ) {
  int const async_event_fd = mlx5_if->uverbs.async_fd;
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
  for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) {
    fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ if_idx ];
    if( FD_UNLIKELY( mlx5_if->tx_qp.sq_prod!=mlx5_if->tx_qp.sq_posted ) ) fd_mlx5_tile_if_sq_flush( ctx, mlx5_if );
  }
  if( FD_UNLIKELY( ctx->lo_tx_cnt ) ) fd_mlx5_tile_lo_tx_flush( ctx );
  if( FD_UNLIKELY( !ctx->has_out_credit ) ) return 0;
  int busy = 0;
  for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) {
    fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ if_idx ];
    fd_mlx5_cq_t *      rx_cq   = &mlx5_if->rwq.rx_cq;
    if( FD_UNLIKELY( ctx->is_mlx4 ) ) {
      if( FD_LIKELY( !rx_cq->comp_channel_armed ) ) fd_mlx4_hw_request_rx_notification( rx_cq );
      fd_mlx4_hw_cqe64_t const * rx_cqe = (fd_mlx4_hw_cqe64_t const *)(rx_cq->entries+(rx_cq->cons_idx & (rx_cq->depth-1U)));
      uchar const op_own = FD_VOLATILE_CONST( rx_cqe->owner_sr_opcode );
      busy |= fd_mlx4_hw_cqe_is_owned( rx_cq, rx_cq->cons_idx, op_own );
    } else {
      if( FD_LIKELY( !rx_cq->comp_channel_armed ) ) fd_mlx5_hw_request_rx_notification( rx_cq );
      fd_mlx5_hw_cqe64_t const * rx_cqe = (fd_mlx5_hw_cqe64_t const *)(rx_cq->entries+(rx_cq->cons_idx & (rx_cq->depth-1U)));
      uchar const op_own = FD_VOLATILE_CONST( rx_cqe->op_own );
      busy |= fd_mlx5_hw_rx_cqe_is_owned( rx_cq, rx_cq->cons_idx, op_own );
    }
  }
  return busy;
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
    for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) {
      fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ if_idx ];
      if(      evs[ i ].data.u64==(ulong)mlx5_if->rx_comp_channel_fd ) fd_mlx5_tile_drain_rx_comp_channel( mlx5_if );
      else if( evs[ i ].data.u64==FD_MLX5_EPOLL_ASYNC               ) fd_mlx5_tile_async_drain( mlx5_if );
    }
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

  ctx->tx_if_idx = 0UL;

  /* Drop if no staging chunk is available (outstanding >= depth), or if a
     NIC transmit has no usable SQ WQE (outstanding >= sq_cap).  Loopback
     and socket fallback packets do not post a WQE, so they can still use
     the spare staging slots on mlx4 while the SQ is full. */
  fd_mlx5_tx_qp_t const * tx_qp       = &ctx->mlx5_ifs[ ctx->tx_if_idx ].tx_qp;
  uint const              outstanding = tx_qp->sq_prod-tx_qp->sq_cons;
  uint const              sq_cap      = tx_qp->depth - (FD_UNLIKELY( ctx->is_mlx4 ) ? FD_MLX4_SQ_SPARE_WQES : 0U);
  if( FD_UNLIKELY( outstanding>=sq_cap ) ) {
    if( outstanding>=tx_qp->depth || (!ctx->net.tx_route.use_loopback && !ctx->net.tx_route.routing_failure) ) {
      ctx->metrics.tx_no_buffer_cnt++;
      return 1;
    }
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
  (void)seq; (void)sig; (void)ctl;
  fd_net_in_frag_validate( &ctx->net, in_idx, chunk, frame_sz );

  if( FD_UNLIKELY( fd_net_iproute_msg_stage( &ctx->net, in_idx, chunk, frame_sz ) ) ) return;

  ulong   dst_chunk = fd_mlx5_tile_tx_chunk( ctx, ctx->mlx5_ifs[ ctx->tx_if_idx ].tx_qp.sq_prod );
  uchar * dst       = fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, dst_chunk );
  /* Speculatively copy frame from in link into buffer */
  fd_net_tx_pkt_cpy( &ctx->net, dst, chunk, frame_sz, in_idx );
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

  if( FD_UNLIKELY( fd_net_iproute_msg_apply( &ctx->net, in_idx, stem ) ) ) return;

  fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ ctx->tx_if_idx ];
  fd_mlx5_tx_qp_t *   tx_qp   = &mlx5_if->tx_qp;
  ulong               chunk   = fd_mlx5_tile_tx_chunk( ctx, tx_qp->sq_prod );
  uchar *             frame   = fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, chunk );

  if( FD_UNLIKELY( !fd_net_tx_pkt_prep( &ctx->net, frame, &frame_sz, in_idx ) ) ) return;

  /* Packets that failed userland routing are sent on net.sock starting
     at the IPv4 header, and the kernel builds the L2 header.  The send
     is synchronous, so no WQE is posted and the chunk is reused. */
  if( FD_UNLIKELY( ctx->net.tx_route.routing_failure ) ) {
    if( FD_LIKELY( fd_net_tx_sock_send( &ctx->net, frame, frame_sz ) ) ) {
      ctx->net.metrics.tx_pkt_cnt++;
      ctx->net.metrics.tx_bytes_total += frame_sz;
      ctx->net.metrics.tx_gre_cnt     += (ulong)ctx->net.tx_route.use_gre;
    }
    return;
  }

  if( FD_UNLIKELY( ctx->net.tx_route.use_loopback ) ) {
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
      tx_qp->sq_wqe_buf_chunk[ tx_qp->sq_prod & (tx_qp->depth-1U) ] = (uint)freed_chunk;
    }
    ctx->net.metrics.tx_pkt_cnt++;
    ctx->net.metrics.tx_bytes_total += frame_sz;
    return;
  }

  FD_TEST( !fd_mlx5_hw_sq_enqueue( ctx, mlx5_if, (uint)frame_sz ) );

  ctx->net.metrics.tx_gre_cnt += (ulong)ctx->net.tx_route.use_gre;

  uint const sq_pending_cnt = tx_qp->sq_prod-tx_qp->sq_posted;
  uint const sq_cap         = tx_qp->depth - (FD_UNLIKELY( ctx->is_mlx4 ) ? FD_MLX4_SQ_SPARE_WQES : 0U);

  if( sq_pending_cnt>=ctx->batch_size || tx_qp->sq_prod-tx_qp->sq_cons>=sq_cap ) {
    fd_mlx5_tile_if_sq_flush( ctx, mlx5_if );
  } else if( sq_pending_cnt==1U ) {
    tx_qp->sq_flush_deadline_ticks = fd_tickcount()+ctx->sq_flush_timeout_ticks;
  }
}

static inline void
metrics_write( fd_mlx5_tile_t * ctx ) {
  ulong rx_buffer_idle_cnt = 0UL;
  ulong rx_buffer_busy_cnt = 0UL;
  ulong tx_buffer_idle_cnt = 0UL;
  ulong tx_buffer_busy_cnt = 0UL;
  for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) {
    fd_mlx5_tile_if_t const * mlx5_if = &ctx->mlx5_ifs[ if_idx ];
    fd_mlx5_rwq_t const *     rwq     = &mlx5_if->rwq;
    fd_mlx5_tx_qp_t const *   tx_qp   = &mlx5_if->tx_qp;
    ulong const               rx_idle = fd_ulong_min( (ulong)(rwq->rq_prod-rwq->rq_cons), rwq->depth );
    ulong const               tx_cap  = tx_qp->depth - (ctx->is_mlx4 ? FD_MLX4_SQ_SPARE_WQES : 0UL);
    ulong const               tx_busy = fd_ulong_min( (ulong)(tx_qp->sq_prod-tx_qp->sq_cons), tx_cap );
    rx_buffer_idle_cnt += rx_idle;
    rx_buffer_busy_cnt += rwq->depth-rx_idle;
    tx_buffer_busy_cnt += tx_busy;
    tx_buffer_idle_cnt += tx_cap-tx_busy;
  }
  if( ctx->gre ) {
    fd_mlx5_rwq_t const * gre_rwq  = &ctx->gre->rwq;
    ulong const           gre_idle = fd_ulong_min( (ulong)(gre_rwq->rq_prod-gre_rwq->rq_cons), gre_rwq->depth );
    rx_buffer_idle_cnt += gre_idle;
    rx_buffer_busy_cnt += gre_rwq->depth-gre_idle;
  }

  FD_MCNT_SET(   MLX5, PKT_RX,             ctx->net.metrics.rx_pkt_cnt           );
  FD_MCNT_SET(   MLX5, PKT_RX_BYTES,       ctx->net.metrics.rx_bytes_total       );
  FD_MCNT_ENUM_COPY( MLX5, PKT_RX_DROPPED, ctx->net.metrics.rx_drop_cnt          );
  FD_MCNT_SET(   MLX5, GRE_PKT_RX,         ctx->net.metrics.rx_gre_cnt           );
  FD_MCNT_SET(   MLX5, VLAN_PKT_RX,        ctx->net.metrics.rx_vlan_cnt          );
  FD_MCNT_SET(   MLX5, GRE_MIRROR_PKT_SKIPPED, ctx->metrics.gre_mirror_skipped_cnt   );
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
  for( ulong if_idx=0UL; if_idx<ctx->if_cnt; if_idx++ ) fd_mlx5_tile_async_drain( &ctx->mlx5_ifs[ if_idx ] );

  if( FD_UNLIKELY( fd_netdev_tbl_refresh( &ctx->net.router.netdev_tbl, &ctx->net.router.netdev_shared, &ctx->netdev_seq ) ) ) {
    fd_net_gre_tunnels_refresh( &ctx->net, &ctx->net.router.netdev_tbl );
    if( ctx->gre ) fd_mlx4_gre_tunnels_refresh( &ctx->net.router.netdev_tbl, ctx->gre );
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

FD_FN_UNUSED static int
fd_mlx4_tile_if_mac( uchar        mac[ 6 ],
                     char const * if_name ) {
  if( FD_UNLIKELY( !mac || !if_name || !if_name[ 0 ] || strnlen( if_name, IF_NAMESIZE )>=IF_NAMESIZE ) ) {
    errno = EINVAL;
    return -1;
  }

  int const sock_fd = socket( AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0 );
  if( FD_UNLIKELY( sock_fd<0 ) ) return -1;

  struct ifreq ifr;
  fd_memset( &ifr, 0, sizeof(ifr) );
  fd_cstr_ncpy( ifr.ifr_name, if_name, sizeof(ifr.ifr_name) );

  int err = ioctl( sock_fd, SIOCGIFHWADDR, &ifr );
  int const saved_errno = err ? errno : 0;
  close( sock_fd );
  if( FD_UNLIKELY( err ) ) {
    errno = saved_errno;
    return -1;
  }
  if( FD_UNLIKELY( ifr.ifr_hwaddr.sa_family!=ARPHRD_ETHER ) ) {
    errno = EPROTONOSUPPORT;
    return -1;
  }

  uchar const * hw = (uchar const *)ifr.ifr_hwaddr.sa_data;
  if( FD_UNLIKELY( (hw[ 0 ] & 1U) || (!hw[ 0 ] && !hw[ 1 ] && !hw[ 2 ] && !hw[ 3 ] && !hw[ 4 ] && !hw[ 5 ]) ) ) {
    errno = EPROTO;
    return -1;
  }
  fd_memcpy( mac, hw, 6UL );
  return 0;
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
  ulong const queue_footprint = fd_mlx5_tile_queue_footprint( tile );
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
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ,         fd_mlx5_tile_queue_footprint( tile ) );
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
  uint                   is_mlx4       = 0U;
  int                    gre_enabled   = 0;

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    ulong const tile_id = fd_topo_find_tile( topo, "mlx5", i );
    FD_TEST( tile_id!=ULONG_MAX );
    fd_topo_tile_t const * tile = topo->tiles+tile_id;
    if( !i ) {
      first_tile  = tile;
      is_mlx4     = (uint)!!tile->mlx5.is_mlx4;
      gre_enabled = (int)!!(is_mlx4 && tile->mlx5.listen_gre);
      if( FD_UNLIKELY( is_mlx4 && !fd_ulong_is_pow2( tile_cnt ) ) ) {
        FD_LOG_ERR(( "mlx4 tile count %lu must be a power of two in [1,%lu]", tile_cnt, FD_MLX5_TILE_MAX ));
      }
    } else if( FD_UNLIKELY( (uint)!!tile->mlx5.is_mlx4!=is_mlx4 || (is_mlx4 && (int)!!tile->mlx5.listen_gre!=gre_enabled) ) ) {
      FD_LOG_ERR(( "inconsistent mlx4/mlx5 tile configuration across tile %lu", i ));
    }

    fd_mlx5_tile_join_obj_workspace( topo, tile->tile_obj_id            );
    fd_mlx5_tile_join_obj_workspace( topo, tile->net.umem_dcache_obj_id );

    FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
    fd_mlx5_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
    ulong const queue_memory_sz = fd_mlx5_tile_queue_footprint( tile );
    void * queue_memory = FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_memory_sz );
    ctxs[ i ] = ctx;
    fd_memset( ctx, 0, sizeof(*ctx) );
    ctx->if_cnt   = 1UL;
    ctx->is_mlx4  = is_mlx4;
    ctx->epoll_fd = -1;
    fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ 0 ];
    mlx5_if->rx_comp_channel_fd = -1;

    if( is_mlx4 ) {
      FD_TEST( fd_mlx4_hw_init_queues( mlx5_if, &ctx->gre, queue_memory,
                                       tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size, gre_enabled ) );
    } else {
      FD_TEST( fd_mlx5_hw_init_queues( mlx5_if, queue_memory,
                                       tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size ) );
    }

    void * packet_memory;
    ulong  packet_memory_sz;
    ulong  packet_iova;
    fd_mlx5_tile_packet_memory( topo, tile, ctx, &packet_memory, &packet_memory_sz, &packet_iova );
    if( is_mlx4 ) {
      /* Linux mlx4_ib_reg_user_mr requires 1:1 IOVA == userspace VA. */
      ctx->pkt_iova_base = (ulong)ctx->net.pkt_buf_wksp_base;
      packet_iova        = (ulong)packet_memory;
    }

    fd_mlx4_gre_t * gre = ctx->gre;
    queues[ i ] = (fd_mlx5_uverbs_tile_t) {
      .rwq                  = &mlx5_if->rwq,
      .gre_rwq              = gre ? &gre->rwq : NULL,
      .tx_qp                = &mlx5_if->tx_qp,
      .lkey                 = &mlx5_if->lkey,
      .gre_lkey             = gre ? &gre->lkey : NULL,
      .rx_comp_channel_fd   = tile->sleep_eventfd ? &mlx5_if->rx_comp_channel_fd : NULL,
      .packet_memory        = packet_memory,
      .packet_memory_sz     = packet_memory_sz,
      .packet_iova          = packet_iova,
      .gre_packet_memory    = gre ? gre->pkt_buf : NULL,
      .gre_packet_memory_sz = gre ? (ulong)tile->mlx5.rx_queue_size*FD_NET_MTU : 0UL,
      .gre_packet_iova      = gre ? gre->pkt_iova : 0UL,
    };
    fd_net_rx_protos_init( &ctx->net, topo, tile );

    if( !i ) {
      if( FD_UNLIKELY( !fd_uverbs_rdma_dev_find( rdma_device_name, &rdma_port_num,
                                                 tile->mlx5.if_name, is_mlx4 ? "mlx4_core" : NULL ) ) ) {
        if( errno==EEXIST ) FD_LOG_ERR(( "multiple RDMA ports match interface `%s`", tile->mlx5.if_name ));
        if( errno==ENOENT ) FD_LOG_ERR(( "RDMA device port for interface `%s` not found", tile->mlx5.if_name ));
        FD_LOG_ERR(( "finding RDMA device port for interface `%s` failed (%i-%s)",
                     tile->mlx5.if_name, errno, fd_io_strerror( errno ) ));
      }
    }
  }

  fd_mlx5_tile_t *    first    = ctxs[ 0 ];
  fd_mlx5_tile_if_t * first_if = &first->mlx5_ifs[ 0 ];
  if( FD_UNLIKELY( !fd_mlx5_uverbs_avail() ) ) {
    FD_LOG_ERR(( "failed to run %s tile: uverbs interface unavailable. "
                 "Run `sudo modprobe ib_uverbs` and retry. "
                 "If it still fails, please set [net.provider] to `xdp`",
                 is_mlx4 ? "mlx4" : "mlx5" ));
  }

  fd_mlx5_rss_qp_t outer_rss_qp = {0};
  fd_mlx5_rss_qp_t gre_rss_qp   = {0};
  uchar            nic_mac[ 6 ] = {0};
  if( is_mlx4 ) {
    if( FD_UNLIKELY( fd_mlx4_tile_if_mac( nic_mac, first_tile->mlx5.if_name ) ) ) {
      FD_LOG_ERR(( "reading MAC address for interface `%s` failed (%i-%s)",
                   first_tile->mlx5.if_name, errno, fd_io_strerror( errno ) ));
    }
    FD_LOG_INFO(( "Opening direct mlx4 device `%s` port %u for %lu tiles (gre=%d)",
                  rdma_device_name, rdma_port_num, tile_cnt, gre_enabled ));
    if( FD_UNLIKELY( !fd_mlx4_uverbs_init( &first_if->uverbs, queues, tile_cnt,
                                           &outer_rss_qp, gre_enabled ? &gre_rss_qp : NULL,
                                           rdma_device_name, rdma_port_num ) ) ) {
      FD_LOG_ERR(( "direct mlx4 setup failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  } else {
    FD_LOG_INFO(( "Opening direct mlx5 device `%s` port %u for %lu tiles",
                  rdma_device_name, rdma_port_num, tile_cnt ));
    if( FD_UNLIKELY( !fd_uverbs_init( &first_if->uverbs, queues, tile_cnt,
                                      &outer_rss_qp, &gre_rss_qp,
                                      rdma_device_name, rdma_port_num ) ) ) {
      FD_LOG_ERR(( "direct mlx5 setup failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }

  int const async_event_fd    = first_if->uverbs.async_fd;
  int const async_event_flags = fcntl( async_event_fd, F_GETFL );
  if( FD_UNLIKELY( async_event_flags<0 ||
                   fcntl( async_event_fd, F_SETFL, async_event_flags|O_NONBLOCK )<0 ) ) {
    FD_LOG_ERR(( "making mlx5 async fd non-blocking failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    ctxs[ i ]->mlx5_ifs[ 0 ].uverbs = first_if->uverbs;
    ctxs[ i ]->prepared             = 1U;

    int const rx_comp_channel_fd = ctxs[ i ]->mlx5_ifs[ 0 ].rx_comp_channel_fd;
    if( rx_comp_channel_fd<0 ) continue;
    int const rx_comp_channel_fd_flags = fcntl( rx_comp_channel_fd, F_GETFL );
    if( FD_UNLIKELY( rx_comp_channel_fd_flags<0 ||
                     fcntl( rx_comp_channel_fd, F_SETFL, rx_comp_channel_fd_flags|O_NONBLOCK )<0 ) ) {
      FD_LOG_ERR(( "making mlx5 RX completion channel non-blocking failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }

  if( is_mlx4 ) {
    for( ulong flow_idx=0UL; flow_idx<first->net.rx_proto_cnt; flow_idx++ ) {
      if( FD_UNLIKELY( fd_mlx4_uverbs_create_udp_flow( &first_if->uverbs, &outer_rss_qp,
                                                       nic_mac,
                                                       first_tile->mlx5.net.bind_address,
                                                       first->net.rx_listen_ports[ flow_idx ] ) ) ) {
        FD_LOG_ERR(( "fd_mlx4_uverbs_create_udp_flow(port=%u) failed (%i-%s)",
                     (uint)first->net.rx_listen_ports[ flow_idx ], errno, fd_io_strerror( errno ) ));
      }
    }
    if( gre_enabled ) {
      if( FD_UNLIKELY( fd_mlx4_uverbs_create_gre_sniffer_flow( &first_if->uverbs, &gre_rss_qp ) ) ) {
        FD_LOG_ERR(( "fd_mlx4_uverbs_create_gre_sniffer_flow failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      }
    }
    FD_LOG_INFO(( "Installed %lu direct mlx4 UDP flow rules%s",
                  first->net.rx_proto_cnt, gre_enabled ? " + 1 GRE DONT_TRAP sniffer flow" : "" ));
  } else {
    for( ulong flow_idx=0UL; flow_idx<first->net.rx_proto_cnt; flow_idx++ ) {
      if( FD_UNLIKELY( fd_uverbs_create_udp_flow( &first_if->uverbs, &outer_rss_qp,
                                                  first_tile->mlx5.net.bind_address,
                                                  first->net.rx_listen_ports[ flow_idx ] ) ) ) {
        FD_LOG_ERR(( "fd_uverbs_create_udp_flow failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      }
      if( FD_UNLIKELY( fd_uverbs_create_gre_udp_flow( &first_if->uverbs, &gre_rss_qp,
                                                      first_tile->mlx5.net.bind_address,
                                                      first->net.rx_listen_ports[ flow_idx ] ) ) ) {
        FD_LOG_ERR(( "fd_uverbs_create_gre_udp_flow failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      }
    }
    FD_LOG_INFO(( "Installed %lu direct mlx5 flow rules", 2UL*first->net.rx_proto_cnt ));
  }

  if( fds ) {
    fds->cmd_fd                 = first_if->uverbs.cmd_fd;
    fds->async_fd               = first_if->uverbs.async_fd;
    fds->rx_comp_channel_fd_cnt = first_if->rx_comp_channel_fd>=0 ? tile_cnt : 0UL;
    for( ulong i=0UL; i<fds->rx_comp_channel_fd_cnt; i++ )
      fds->rx_comp_channel_fd[ i ] = ctxs[ i ]->mlx5_ifs[ 0 ].rx_comp_channel_fd;
  }
}
#endif

FD_FN_UNUSED static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_mlx5_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  ulong const queue_memory_sz = fd_mlx5_tile_queue_footprint( tile );
  void * queue_memory = FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_memory_sz );
  if( FD_UNLIKELY( !ctx->prepared ) ) {
    if( FD_UNLIKELY( fd_topo_tile_name_cnt( topo, "mlx5" )!=1UL ) ) {
      FD_LOG_ERR(( "multi-tile mlx5 setup must run before tile launch" ));
    }
    fd_topo_install_mlx5( (fd_topo_t *)topo, NULL );
  }
  FD_TEST( ctx->if_cnt==1UL );
  ctx->is_mlx4 = (uint)!!tile->mlx5.is_mlx4;
  fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ 0 ];
  if( ctx->is_mlx4 ) {
    FD_TEST( fd_mlx4_hw_join_queues( mlx5_if, &ctx->gre, queue_memory,
                                     tile->mlx5.rx_queue_size, tile->mlx5.tx_queue_size,
                                     (int)!!tile->mlx5.listen_gre ) );
  } else {
    FD_TEST( fd_mlx5_hw_join_queues( mlx5_if, queue_memory,
                                     tile->mlx5.rx_queue_size,
                                     tile->mlx5.tx_queue_size ) );
  }
  volatile uchar * uar = fd_uverbs_map_uar( &mlx5_if->uverbs, mlx5_if->tx_qp.uar_mmap_offset );
  if( FD_UNLIKELY( !uar ) ) {
    FD_LOG_ERR(( "mapping %s UAR failed (%i-%s)",
                 ctx->is_mlx4 ? "mlx4" : "mlx5", errno, fd_io_strerror( errno ) ));
  }
  mlx5_if->tx_qp.sq_doorbell                       = uar + (ctx->is_mlx4 ? FD_MLX4_UAR_SQ_DB_OFFSET : FD_MLX5_UAR_SQ_DB_OFFSET);
  mlx5_if->rwq.rx_cq.request_notification_doorbell = uar + FD_MLX5_UAR_CQ_DB_OFFSET;

  ctx->batch_size                 = tile->mlx5.batch_size;
  mlx5_if->tx_qp.sq_wqe_buf_chunk = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(uint), tile->mlx5.tx_queue_size*sizeof(uint) );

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
    if( FD_UNLIKELY( mlx5_if->rx_comp_channel_fd<0 ) ) {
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
    struct epoll_event comp_ev = { .events = EPOLLIN, .data.u64 = (ulong)mlx5_if->rx_comp_channel_fd };
    if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, mlx5_if->rx_comp_channel_fd, &comp_ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD,rx_comp_channel_fd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    struct epoll_event async_ev = { .events = EPOLLIN, .data.u64 = FD_MLX5_EPOLL_ASYNC };
    if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, mlx5_if->uverbs.async_fd, &async_ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD,async_fd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }
}

FD_FN_UNUSED static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( scratch, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_mlx5_tile_t * ctx  = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(fd_mlx5_tile_t), sizeof(fd_mlx5_tile_t) );
  ulong queue_footprint = fd_mlx5_tile_queue_footprint( tile );
  (void)FD_SCRATCH_ALLOC_APPEND( scratch, FD_MLX5_PAGE_SZ, queue_footprint );

  FD_TEST( ctx->if_cnt==1UL );
  fd_mlx5_tile_if_t * mlx5_if = &ctx->mlx5_ifs[ 0 ];
  ctx->tx_if_idx = 0UL;

  mlx5_if->tx_qp.sq_wqe_buf_chunk = FD_SCRATCH_ALLOC_APPEND( scratch, alignof(uint), tile->mlx5.tx_queue_size*sizeof(uint) );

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

  mlx5_if->rwq.rq_pending_cnt = 0U;

  /* Post RQ WQEs */
  ulong frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  ulong next_chunk   = ctx->net.pkt_buf_chunk0;

  FD_TEST( tile->mlx5.rx_queue_size>ctx->batch_size );

  ulong const rx_fill_cnt = tile->mlx5.rx_queue_size-ctx->batch_size;
  for( ulong i=0UL; i<rx_fill_cnt; i++ ) {
    fd_mlx5_tile_rx_recycle( ctx, mlx5_if, next_chunk );
    next_chunk += frame_chunks;
  }
  if( ctx->gre ) {
    ctx->gre->copy_chunk         = next_chunk;
    next_chunk                  += frame_chunks;
    ctx->gre->rwq.rq_pending_cnt = 0U;
    for( ulong i=0UL; i<rx_fill_cnt; i++ ) {
      fd_mlx4_tile_gre_recycle( ctx, ctx->gre, i );
    }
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
    mlx5_if->tx_qp.sq_wqe_buf_chunk[ i ] = (uint)next_chunk;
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
      if( FD_UNLIKELY( link->mtu!=FD_NET_MTU ) ) FD_LOG_ERR(( "mlx5 tile in link does not have a normal MTU" ));
    }

    ctx->net.in_dcache_ctx[ i ].wksp_base = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ctx->net.in_dcache_ctx[ i ].chunk0    = fd_dcache_compact_chunk0( ctx->net.in_dcache_ctx[ i ].wksp_base, link->dcache );
    ctx->net.in_dcache_ctx[ i ].wmark     = fd_dcache_compact_wmark(  ctx->net.in_dcache_ctx[ i ].wksp_base, link->dcache, link->mtu );
  }

  /* Join netbase objects */
  fd_net_router_init_fib4( &ctx->net.router, fib_local_mem, fib_main_mem, tile->mlx5.route_max, tile->mlx5.route_peer_max, tile->mlx5.route_peer_seed );
  ctx->netdev_seq = fd_net_tile_init_netdev( &ctx->net, fd_topo_obj_laddr( topo, tile->mlx5.netdev_tbl_obj_id ), netdev_tbl_local );
  if( ctx->gre ) fd_mlx4_gre_tunnels_refresh( &ctx->net.router.netdev_tbl, ctx->gre );
  ctx->net.bind_address = tile->mlx5.net.bind_address;

  fd_net_router_join_neigh4( &ctx->net.router, topo, tile->mlx5.neigh4_obj_id );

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
                                            (uint)ctx->mlx5_ifs[ 0 ].uverbs.async_fd, (uint)ctx->lo_tx_sock,
                                            (uint)ctx->net.sock.sock, (uint)ctx->mlx5_ifs[ 0 ].rx_comp_channel_fd,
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
  out_fds[ out_cnt++ ] = ctx->mlx5_ifs[ 0 ].uverbs.cmd_fd;
  out_fds[ out_cnt++ ] = ctx->mlx5_ifs[ 0 ].uverbs.async_fd;
  out_fds[ out_cnt++ ] = ctx->net.sock.sock; /* routing fallback socket */
  if( ctx->lo_tx_sock>=0 ) out_fds[ out_cnt++ ] = ctx->lo_tx_sock;
  if( FD_UNLIKELY( tile->sleep_eventfd ) ) {
    out_fds[ out_cnt++ ] = ctx->mlx5_ifs[ 0 ].rx_comp_channel_fd;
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
