#ifndef HEADER_fd_src_disco_net_mlx5_fd_mlx5_private_h
#define HEADER_fd_src_disco_net_mlx5_fd_mlx5_private_h

#if defined(__linux__)

#include "fd_mlx5.h"
#include "../fd_net_tile.h"

/* fd_mlx5 and fd_mlx4 set up raw Mellanox ConnectX resources through
   Linux uverbs without depending on libibverbs, libmlx5, or libmlx4.

   Both generations use big-endian descriptors with 64-byte SQ WQEs,
   16-byte RQ WQEs, and 64-byte CQE strides. */

#define FD_MLX5_SQ_WQE_SZ        (64UL)
#define FD_MLX5_RQ_WQE_SZ        (16UL)
#define FD_MLX5_CQE_SZ           (64UL)
#define FD_MLX5_PAGE_SZ          (4096UL)

/* ConnectX-3 (mlx4) requires 2 KiB + 1 WQE of SQ prefetch headroom
   (MLX4_IB_SQ_MAX_SPARE = 33) and a 64-byte dummy SQ at offset 0 of
   each standalone RX WQ buffer. */
#define FD_MLX4_SQ_SPARE_WQES    ((2048U/(uint)FD_MLX5_SQ_WQE_SZ)+1U)
#define FD_MLX4_RQ_DUMMY_SQ_SZ   (64UL)

/* mlx5 and mlx4 CQ consumer indices are 24 bits. */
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

/* fd_mlx5_cq_control is the CQ doorbell record (set_ci_db and arm_db).
   Only the RX CQ requests notifications, when the tile prepares to park
   in efficient mode. */
struct __attribute__((aligned(8UL))) fd_mlx5_cq_control {
  uint consumer_idx;
  uint request_notification;
};
typedef struct fd_mlx5_cq_control fd_mlx5_cq_control_t;

/* fd_mlx5_qp_control is the QP doorbell record in host memory,
   separate from UAR MMIO.  Linux names these words MLX5_RCV_DBR and
   MLX5_SND_DBR. */
struct __attribute__((aligned(8UL))) fd_mlx5_qp_control {
  uint reserved;
  uint sq_prod;
};
typedef struct fd_mlx5_qp_control fd_mlx5_qp_control_t;

/* fd_mlx5_rwq_control is the receive WQ doorbell record. */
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
  fd_mlx5_cq_t       rx_cq;
  uint               depth;
  uint               rq_prod;
  uint               rq_cons;
  uint *             rq_wqe_buf_chunk;
  uint               rq_pending_cnt;
  uint               rq_pending_chunk[ FD_MLX5_BATCH_SIZE ];

  fd_mlx5_rwq_control_t * control;
  uint                    handle;
  uint                    wqn;
};
typedef struct fd_mlx5_rwq fd_mlx5_rwq_t;

/* fd_mlx5_tx_qp owns one send-only raw-packet QP. */
struct fd_mlx5_tx_qp {
  fd_mlx5_sq_wqe_t *     sq;
  fd_mlx5_cq_t           tx_cq;
  uint                   depth;
  uint                   sq_prod;
  uint                   sq_posted;
  uint                   sq_cons;
  uint *                 sq_wqe_frame_sz;
  uint *                 sq_wqe_buf_chunk; /* maps SQ WQEs to packet buffers */
  long                   sq_flush_deadline_ticks;

  fd_mlx5_qp_control_t * control;
  volatile uchar *       sq_doorbell;      /* points to the SQ doorbell register in a non-cached UAR mapping. */
  ulong                  uar_mmap_offset;  /* maps this QP's non-cached mlx5 UAR page (0 on mlx4). */
  uint                   handle;           /* identifies this QP in later Linux uverbs commands. */
  uint                   qpn;              /* identifies this QP to the NIC. */
  uchar                  tx_inline_hdr_sz; /* number of Ethernet header bytes copied into each SQ WQE. */
};
typedef struct fd_mlx5_tx_qp fd_mlx5_tx_qp_t;

/* fd_mlx5_rss_qp identifies the receive-only QP used as a flow target. */
struct fd_mlx5_rss_qp {
  uint handle;
};
typedef struct fd_mlx5_rss_qp fd_mlx5_rss_qp_t;

/* fd_mlx5_uverbs_tile identifies one tile's queues and packet-memory
   regions during shared mlx5 / mlx4 uverbs initialization.  The gre_*
   fields are used only by mlx4 when GRE ingress mirroring is enabled. */
struct fd_mlx5_uverbs_tile {
  fd_mlx5_rwq_t *   rwq;
  fd_mlx5_rwq_t *   gre_rwq;            /* NULL when GRE mirror disabled */
  fd_mlx5_tx_qp_t * tx_qp;
  uint *            lkey;
  uint *            gre_lkey;           /* NULL when GRE mirror disabled */
  int *             rx_comp_channel_fd; /* NULL in performance mode */
  void *            packet_memory;
  ulong             packet_memory_sz;
  ulong             packet_iova;
  void *            gre_packet_memory;
  ulong             gre_packet_memory_sz;
  ulong             gre_packet_iova;
};
typedef struct fd_mlx5_uverbs_tile fd_mlx5_uverbs_tile_t;

FD_PROTOTYPES_BEGIN

/* fd_uverbs_rdma_dev_find discovers the single RDMA device and port
   associated with interface_name (optionally filtered by PCI driver). */
int
fd_uverbs_rdma_dev_find( char         rdma_name[ FD_MLX5_RDMA_NAME_MAX ],
                         uint *       rdma_port,
                         char const * interface_name,
                         char const * driver_filter );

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

/* fd_uverbs_map_uar maps a non-cached UAR page (mlx5 dynamic UAR at
   mmap_offset, or mlx4 UAR page at offset 0). */
volatile uchar *
fd_uverbs_map_uar( fd_uverbs_ctx_t const * uverbs,
                   ulong                   mmap_offset );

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

/* fd_mlx4_uverbs_init creates ConnectX-3 uverbs resources (context, PD,
   per-tile CQs, MRs, TX QPs, WQN-aligned outer RX WQs + RSS QP, and
   optional GRE mirror RX WQs + RSS QP when gre_rss_qp is non-NULL). */
fd_mlx5_rss_qp_t *
fd_mlx4_uverbs_init( fd_uverbs_ctx_t *       uverbs,
                     fd_mlx5_uverbs_tile_t * tiles,
                     ulong                   tile_cnt,
                     fd_mlx5_rss_qp_t *      outer_rss_qp,
                     fd_mlx5_rss_qp_t *      gre_rss_qp,
                     char const *            rdma_name,
                     uint                    port_num );

/* fd_mlx4_uverbs_create_udp_flow steers IPv4/UDP traffic for dst_mac to
   rss_qp via ConnectX-3 DMFS.  A zero dst_ip matches any IPv4 address. */
int
fd_mlx4_uverbs_create_udp_flow( fd_uverbs_ctx_t *        uverbs,
                                fd_mlx5_rss_qp_t const * rss_qp,
                                uchar const              dst_mac[ 6 ],
                                uint                     dst_ip,
                                ushort                   dst_port );

/* fd_mlx4_uverbs_create_gre_sniffer_flow attaches a DONT_TRAP sniffer
   rule to rss_qp for ConnectX-3 GRE ingress mirroring. */
int
fd_mlx4_uverbs_create_gre_sniffer_flow( fd_uverbs_ctx_t *        uverbs,
                                        fd_mlx5_rss_qp_t const * rss_qp );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_disco_net_mlx5_fd_mlx5_private_h */
