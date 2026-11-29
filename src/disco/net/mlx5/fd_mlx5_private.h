#ifndef HEADER_fd_src_disco_net_mlx5_fd_mlx5_private_h
#define HEADER_fd_src_disco_net_mlx5_fd_mlx5_private_h

#if defined(__linux__)

#include "fd_mlx5.h"

/* fd_mlx5 sets up raw mlx5 resources through Linux uverbs.  It does not
   depend on libibverbs or libmlx5.

   fd_uverbs_init opens one uverbs context, validates the selected device
   and port, registers packet memory, and creates a shared protection domain
   and receive indirection table over caller-owned queue memory.  Each tile
   gets a UAR, RX CQ, TX CQ, receive WQ, and send-only raw-packet QP.  Linux
   creates and tracks these resources, while the packet path uses the mapped
   queues and doorbells directly.

   mlx5 queue fields are big-endian.  This implementation reserves 64
   bytes for each SQ WQE and 16 bytes for each RQ WQE. */

#define FD_MLX5_SQ_WQE_SZ     (64UL)
#define FD_MLX5_RQ_WQE_SZ     (16UL)
#define FD_MLX5_CQE_SZ        (64UL)
#define FD_MLX5_PAGE_SZ       (4096UL)

/* mlx5 CQ consumer indices are 24 bits. */
#define FD_MLX5_CQ_CONS_IDX_MASK (0xffffffU)

struct __attribute__((aligned(FD_MLX5_SQ_WQE_SZ))) fd_mlx5_sq_wqe {
  uchar bytes[ FD_MLX5_SQ_WQE_SZ ];
};
typedef struct fd_mlx5_sq_wqe fd_mlx5_sq_wqe_t;

struct __attribute__((aligned(FD_MLX5_RQ_WQE_SZ))) fd_mlx5_rq_wqe {
  uchar bytes[ FD_MLX5_RQ_WQE_SZ ];
};
typedef struct fd_mlx5_rq_wqe fd_mlx5_rq_wqe_t;

struct __attribute__((aligned(FD_MLX5_CQE_SZ))) fd_mlx5_cqe {
  uchar bytes[ FD_MLX5_CQE_SZ ];
};
typedef struct fd_mlx5_cqe fd_mlx5_cqe_t;

FD_STATIC_ASSERT( sizeof(fd_mlx5_sq_wqe_t)==FD_MLX5_SQ_WQE_SZ, mlx5_sq_wqe_sz );
FD_STATIC_ASSERT( sizeof(fd_mlx5_rq_wqe_t)==FD_MLX5_RQ_WQE_SZ, mlx5_rq_wqe_sz );
FD_STATIC_ASSERT( sizeof(fd_mlx5_cqe_t   )==FD_MLX5_CQE_SZ,    mlx5_cqe_sz    );

/* fd_uverbs_ctx owns a uverbs command descriptor and the async
   event descriptor returned with it. */
struct fd_uverbs_ctx {
  int  cmd_fd;
  int  async_fd;
  uint port_num;
};
typedef struct fd_uverbs_ctx fd_uverbs_ctx_t;

/* fd_mlx5_cq_control is the mlx5 CQ doorbell record.  Linux names the
   words set_ci_db and arm_db.  Only the RX CQ requests notifications,
   when the tile prepares to park in efficient mode. */
struct __attribute__((aligned(8UL))) fd_mlx5_cq_control {
  uint consumer_idx;
  uint request_notification;
};
typedef struct fd_mlx5_cq_control fd_mlx5_cq_control_t;

/* fd_mlx5_qp_control is the mlx5 QP doorbell record in host memory,
   separate from UAR MMIO.  Linux names these words MLX5_RCV_DBR and
   MLX5_SND_DBR. */
struct __attribute__((aligned(8UL))) fd_mlx5_qp_control {
  uint reserved;
  uint sq_prod;
};
typedef struct fd_mlx5_qp_control fd_mlx5_qp_control_t;

/* fd_mlx5_rwq_control is the mlx5 receive WQ doorbell record. */
struct __attribute__((aligned(8UL))) fd_mlx5_rwq_control {
  uint rq_prod;
  uint reserved;
};
typedef struct fd_mlx5_rwq_control fd_mlx5_rwq_control_t;

FD_STATIC_ASSERT( sizeof(fd_mlx5_cq_control_t)==8UL, mlx5_cq_control_sz );
FD_STATIC_ASSERT( sizeof(fd_mlx5_qp_control_t)==8UL, mlx5_qp_control_sz );
FD_STATIC_ASSERT( sizeof(fd_mlx5_rwq_control_t)==8UL, mlx5_rwq_control_sz );

struct fd_mlx5_cq {
  fd_mlx5_cqe_t *        entries;
  fd_mlx5_cq_control_t * control;
  /* mlx5 CQ arm doorbell. */
  volatile uchar *       request_notification_doorbell;
  uint                   depth;
  uint                   cons_idx;
  uint                   cqn;
  uint                   comp_channel_event_seq;
  uint                   comp_channel_armed; /* cleared when its event is read */
};
typedef struct fd_mlx5_cq fd_mlx5_cq_t;

/* fd_mlx5_rwq owns one standalone Linux receive WQ. */
struct fd_mlx5_rwq {
  fd_mlx5_rq_wqe_t * rq;
  fd_mlx5_cq_t *     rx_cq;
  uint               depth;
  uint               rq_prod;
  uint               rq_cons;
  uint *             rq_wqe_buf_chunk;

  fd_mlx5_rwq_control_t *   control;
  uint                      handle;
  uint                      wqn;
};
typedef struct fd_mlx5_rwq fd_mlx5_rwq_t;

/* fd_mlx5_tx_qp owns one send-only raw-packet QP. */
struct fd_mlx5_tx_qp {
  fd_mlx5_sq_wqe_t *     sq;
  fd_mlx5_cq_t *         tx_cq;
  uint                   depth;
  uint                   sq_prod;
  uint                   sq_posted;
  uint                   sq_cons;
  uint *                 sq_wqe_frame_sz;
  uchar *                sq_wqe_extra_bb; /* 0 = 1 WQEBB, 1 = 2 WQEBBs */

  fd_mlx5_qp_control_t * control;
  volatile uchar *       sq_doorbell;      /* points to the SQ doorbell register in a non-cached UAR mapping. */
  ulong                  uar_mmap_offset;  /* maps this QP's non-cached mlx5 UAR page. */
  uint                   handle;           /* identifies this QP in later Linux uverbs commands. */
  uint                   qpn;              /* identifies this QP to the NIC. */
  uchar                  tx_inline_hdr_sz; /* number of Ethernet header bytes copied into each SQ WQE. */
  uchar                  sq_last_wqe_extra_bb;

};
typedef struct fd_mlx5_tx_qp fd_mlx5_tx_qp_t;

/* fd_mlx5_rss_qp identifies the receive-only QP used as a flow target. */
struct fd_mlx5_rss_qp {
  uint handle;
};
typedef struct fd_mlx5_rss_qp fd_mlx5_rss_qp_t;

/* fd_mlx5_uverbs_tile identifies one tile's queues and packet-memory region
   during shared uverbs initialization. */
struct fd_mlx5_uverbs_tile {
  fd_mlx5_cq_t *    rx_cq;
  fd_mlx5_cq_t *    tx_cq;
  fd_mlx5_rwq_t *   rwq;
  fd_mlx5_tx_qp_t * tx_qp;
  uint *            lkey;
  uint *            pay_lkey;
  int *             rx_comp_channel_fd; /* NULL in performance mode */
  void *            packet_memory;
  ulong             packet_memory_sz;
  ulong             packet_iova;
  void *            pay_memory;
  ulong             pay_memory_sz;
  ulong             pay_iova;
};
typedef struct fd_mlx5_uverbs_tile fd_mlx5_uverbs_tile_t;

FD_PROTOTYPES_BEGIN

/* fd_uverbs_init creates one shared context, PD, receive indirection table,
   and two RSS QPs, one hashing outer headers and one hashing inner tunnel
   headers.  It creates an MR, UAR, RX CQ, TX CQ, receive WQ, and send-only QP
   for each entry in tiles.  For entries with a non-NULL rx_comp_channel_fd, it also
   attaches a uverbs completion channel to the RX CQ. */
fd_mlx5_rss_qp_t *
fd_uverbs_init( fd_uverbs_ctx_t *       uverbs,
                fd_mlx5_uverbs_tile_t * tiles,
                ulong                   tile_cnt,
                fd_mlx5_rss_qp_t *      outer_rss_qp,
                fd_mlx5_rss_qp_t *      gre_rss_qp,
                char const *            rdma_name,
                uint                    port_num );

/* fd_uverbs_map_uar maps a previously allocated non-cached mlx5 UAR page. */
volatile uchar *
fd_uverbs_map_uar( fd_uverbs_ctx_t * uverbs,
                   ulong             mmap_offset );

/* fd_uverbs_create_udp_flow and fd_uverbs_create_gre_udp_flow steer matching
   IPv4 traffic to an RSS QP.  The GRE destination IP and port select the inner
   packet.  A zero destination IP matches every IPv4 address. */
int
fd_uverbs_create_udp_flow( fd_uverbs_ctx_t *        uverbs,
                           fd_mlx5_rss_qp_t const * rss_qp,
                           uint                     dst_ip,
                           ushort                   dst_port );

int
fd_uverbs_create_gre_udp_flow( fd_uverbs_ctx_t *        uverbs,
                               fd_mlx5_rss_qp_t const * rss_qp,
                               uint                     inner_dst_ip,
                               ushort                   inner_dst_port );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_disco_net_mlx5_fd_mlx5_private_h */
