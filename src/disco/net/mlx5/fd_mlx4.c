#define _GNU_SOURCE
#include "../fd_net_tile.h"
#include "fd_mlx_uverbs.h"
#include "../../../util/log/fd_log.h"
#include "../../../util/rng/fd_rng.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <unistd.h>

#include <rdma/mlx4-abi.h>

#define FD_MLX4_DEV_CAP_MANAGED_FLOW_STEERING (1UL<<29) /* IB_UVERBS_DEVICE_MANAGED_FLOW_STEERING */
#define FD_MLX4_RAW_PACKET_CAP_SCATTER_FCS    (1U<<1)   /* IB_UVERBS_RAW_PACKET_CAP_SCATTER_FCS */

#define FD_MLX4_FLOW_ATTR_NORMAL    (0U)
#define FD_MLX4_FLOW_ATTR_DONT_TRAP (1U<<1)

#define FD_MLX4_RX_HASH_IPV4     ( MLX4_IB_RX_HASH_SRC_IPV4     | MLX4_IB_RX_HASH_DST_IPV4 )
#define FD_MLX4_RX_HASH_IPV4_UDP ( FD_MLX4_RX_HASH_IPV4         | \
                                   MLX4_IB_RX_HASH_SRC_PORT_UDP | MLX4_IB_RX_HASH_DST_PORT_UDP )

struct fd_mlx4_caps {
  ulong max_mr_size;
  uint  max_qp_wr;
  uint  max_cqe;
  uint  max_rwq_ind_tbl_sz;
  int   has_dmfs;
  int   has_inner_rss;
};
typedef struct fd_mlx4_caps fd_mlx4_caps_t;

struct fd_mlx4_get_context_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
};
typedef struct fd_mlx4_get_context_req fd_mlx4_get_context_req_t;
FD_STATIC_ASSERT( sizeof(fd_mlx4_get_context_req_t)==sizeof(struct ib_uverbs_cmd_hdr)+sizeof(struct ib_uverbs_get_context), mlx4_get_context_req_sz );

struct fd_mlx4_get_context_resp {
  uint                               async_fd;
  uint                               num_comp_vectors;
  struct mlx4_ib_alloc_ucontext_resp mlx4;
};
typedef struct fd_mlx4_get_context_resp fd_mlx4_get_context_resp_t;
FD_STATIC_ASSERT( sizeof(fd_mlx4_get_context_resp_t)==sizeof(struct ib_uverbs_get_context_resp)+sizeof(struct mlx4_ib_alloc_ucontext_resp), mlx4_get_context_resp_sz );

struct fd_mlx4_query_device_req {
  fd_uverbs_ex_hdr_t               hdr;
  struct ib_uverbs_ex_query_device core;
};
typedef struct fd_mlx4_query_device_req fd_mlx4_query_device_req_t;
FD_STATIC_ASSERT( (sizeof(fd_mlx4_query_device_req_t) & 7UL)==0UL, mlx4_query_device_req_align );

struct fd_mlx4_query_device_resp {
  struct ib_uverbs_ex_query_device_resp   core;
  struct mlx4_uverbs_ex_query_device_resp mlx4;
};
typedef struct fd_mlx4_query_device_resp fd_mlx4_query_device_resp_t;
FD_STATIC_ASSERT( offsetof(fd_mlx4_query_device_resp_t, mlx4)==sizeof(struct ib_uverbs_ex_query_device_resp), mlx4_query_device_resp_off );
FD_STATIC_ASSERT( (offsetof(fd_mlx4_query_device_resp_t, mlx4) & 7UL)==0UL, mlx4_query_device_resp_core_align );
FD_STATIC_ASSERT( (sizeof(fd_mlx4_query_device_resp_t)         & 7UL)==0UL, mlx4_query_device_resp_align      );

struct fd_mlx4_create_cq_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
  ulong                    user_handle;
  uint                     cqe;
  uint                     comp_vector;
  int                      comp_channel;
  uint                     reserved;
  struct mlx4_ib_create_cq mlx4;
};
typedef struct fd_mlx4_create_cq_req fd_mlx4_create_cq_req_t;
FD_STATIC_ASSERT( sizeof(fd_mlx4_create_cq_req_t)==sizeof(struct ib_uverbs_cmd_hdr)+sizeof(struct ib_uverbs_create_cq)+sizeof(struct mlx4_ib_create_cq), mlx4_create_cq_req_sz );

struct fd_mlx4_create_cq_resp {
  uint                          cq_handle;
  uint                          cqe;
  struct mlx4_ib_create_cq_resp mlx4;
};
typedef struct fd_mlx4_create_cq_resp fd_mlx4_create_cq_resp_t;
FD_STATIC_ASSERT( sizeof(fd_mlx4_create_cq_resp_t)==sizeof(struct ib_uverbs_create_cq_resp)+sizeof(struct mlx4_ib_create_cq_resp), mlx4_create_cq_resp_sz );

struct fd_mlx4_create_tx_qp_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
  ulong                    user_handle;
  uint                     pd_handle;
  uint                     send_cq_handle;
  uint                     recv_cq_handle;
  uint                     srq_handle;
  uint                     max_send_wr;
  uint                     max_recv_wr;
  uint                     max_send_sge;
  uint                     max_recv_sge;
  uint                     max_inline_data;
  uchar                    sq_sig_all;
  uchar                    qp_type;
  uchar                    is_srq;
  uchar                    reserved;
  struct mlx4_ib_create_qp mlx4;
};
typedef struct fd_mlx4_create_tx_qp_req fd_mlx4_create_tx_qp_req_t;
FD_STATIC_ASSERT( sizeof(fd_mlx4_create_tx_qp_req_t)==sizeof(struct ib_uverbs_cmd_hdr)+sizeof(struct ib_uverbs_create_qp)+sizeof(struct mlx4_ib_create_qp), mlx4_create_tx_qp_req_sz );

struct fd_mlx4_create_rx_wq_req {
  fd_uverbs_ex_hdr_t            hdr;
  struct ib_uverbs_ex_create_wq core;
  struct mlx4_ib_create_wq      mlx4;
};
typedef struct fd_mlx4_create_rx_wq_req fd_mlx4_create_rx_wq_req_t;
FD_STATIC_ASSERT( (offsetof(fd_mlx4_create_rx_wq_req_t, mlx4) & 7UL)==0UL, mlx4_create_rx_wq_core_align );
FD_STATIC_ASSERT( (sizeof(fd_mlx4_create_rx_wq_req_t)         & 7UL)==0UL, mlx4_create_rx_wq_req_align  );

struct fd_mlx4_modify_rx_wq_req {
  fd_uverbs_ex_hdr_t            hdr;
  struct ib_uverbs_ex_modify_wq core;
  struct mlx4_ib_modify_wq      mlx4;
};
typedef struct fd_mlx4_modify_rx_wq_req fd_mlx4_modify_rx_wq_req_t;
FD_STATIC_ASSERT( (offsetof(fd_mlx4_modify_rx_wq_req_t, mlx4) & 7UL)==0UL, mlx4_modify_rx_wq_core_align );
FD_STATIC_ASSERT( (sizeof(fd_mlx4_modify_rx_wq_req_t)         & 7UL)==0UL, mlx4_modify_rx_wq_req_align  );

FD_STATIC_ASSERT( (FD_MLX5_TILE_MAX & 1UL)==0UL, mlx4_tile_max_even );

struct fd_mlx4_create_ind_tbl_req {
  fd_uverbs_ex_hdr_t hdr;
  uint               comp_mask;
  uint               log_ind_tbl_size;
  uint               wq_handles[ FD_MLX5_TILE_MAX ];
};
typedef struct fd_mlx4_create_ind_tbl_req fd_mlx4_create_ind_tbl_req_t;
FD_STATIC_ASSERT( offsetof(fd_mlx4_create_ind_tbl_req_t, wq_handles)==sizeof(fd_uverbs_ex_hdr_t)+sizeof(struct ib_uverbs_ex_create_rwq_ind_table), mlx4_create_ind_tbl_off );
FD_STATIC_ASSERT( (offsetof(fd_mlx4_create_ind_tbl_req_t, wq_handles) & 7UL)==0UL, mlx4_create_ind_tbl_align );

struct fd_mlx4_create_ind_tbl_resp {
  struct ib_uverbs_ex_create_rwq_ind_table_resp core;
  struct mlx4_ib_create_rwq_ind_tbl_resp        mlx4;
};
typedef struct fd_mlx4_create_ind_tbl_resp fd_mlx4_create_ind_tbl_resp_t;
FD_STATIC_ASSERT( offsetof(fd_mlx4_create_ind_tbl_resp_t, mlx4)==sizeof(struct ib_uverbs_ex_create_rwq_ind_table_resp), mlx4_create_ind_tbl_resp_off );
FD_STATIC_ASSERT( (offsetof(fd_mlx4_create_ind_tbl_resp_t, mlx4) & 7UL)==0UL, mlx4_create_ind_tbl_resp_core_align );
FD_STATIC_ASSERT( (sizeof(fd_mlx4_create_ind_tbl_resp_t)         & 7UL)==0UL, mlx4_create_ind_tbl_resp_align      );

struct fd_mlx4_create_rss_qp_req {
  fd_uverbs_ex_hdr_t            hdr;
  struct ib_uverbs_ex_create_qp core;
  struct mlx4_ib_create_qp_rss  mlx4;
};
typedef struct fd_mlx4_create_rss_qp_req fd_mlx4_create_rss_qp_req_t;
FD_STATIC_ASSERT( (offsetof(fd_mlx4_create_rss_qp_req_t, mlx4) & 7UL)==0UL, mlx4_create_rss_qp_core_align );
FD_STATIC_ASSERT( (sizeof(fd_mlx4_create_rss_qp_req_t)         & 7UL)==0UL, mlx4_create_rss_qp_req_align  );

struct fd_mlx4_create_flow_hdr {
  uint   comp_mask;
  uint   qp_handle;
  uint   type;
  ushort size;
  ushort priority;
  uchar  num_of_specs;
  uchar  reserved[ 2 ];
  uchar  port;
  uint   flags;
};
typedef struct fd_mlx4_create_flow_hdr fd_mlx4_create_flow_hdr_t;
FD_STATIC_ASSERT( sizeof(fd_mlx4_create_flow_hdr_t)==sizeof(struct ib_uverbs_create_flow), mlx4_create_flow_hdr_sz );

struct fd_mlx4_create_udp_flow_req {
  fd_uverbs_ex_hdr_t                 hdr;
  fd_mlx4_create_flow_hdr_t          core;
  struct ib_uverbs_flow_spec_eth     eth;
  struct ib_uverbs_flow_spec_ipv4    ipv4;
  struct ib_uverbs_flow_spec_tcp_udp udp;
};
typedef struct fd_mlx4_create_udp_flow_req fd_mlx4_create_udp_flow_req_t;
FD_STATIC_ASSERT( (sizeof(fd_mlx4_create_udp_flow_req_t) & 7UL)==0UL, mlx4_create_udp_flow_req_align );

struct fd_mlx4_create_sniffer_flow_req {
  fd_uverbs_ex_hdr_t        hdr;
  fd_mlx4_create_flow_hdr_t core;
};
typedef struct fd_mlx4_create_sniffer_flow_req fd_mlx4_create_sniffer_flow_req_t;
FD_STATIC_ASSERT( (sizeof(fd_mlx4_create_sniffer_flow_req_t) & 7UL)==0UL, mlx4_create_sniffer_flow_req_align );

static int
fd_mlx4_get_context( fd_uverbs_ctx_t * ctx ) {
  long const page_sz = sysconf( _SC_PAGESIZE );
  if( FD_UNLIKELY( page_sz!=(long)FD_MLX5_PAGE_SZ ) ) {
    FD_LOG_WARNING(( "mlx4 requires %lu-byte host page size (host has %ld)",
                     FD_MLX5_PAGE_SZ, page_sz ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  fd_mlx4_get_context_req_t  req [1];
  fd_mlx4_get_context_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response = (ulong)resp;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_GET_CONTEXT,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;
  if( FD_UNLIKELY( resp->async_fd>(uint)INT_MAX ) ) {
    errno = EPROTO;
    return -1;
  }

  ctx->async_fd = (int)resp->async_fd;
  int fd_flags = fcntl( ctx->async_fd, F_GETFD );
  if( FD_UNLIKELY( fd_flags<0 || fcntl( ctx->async_fd, F_SETFD, fd_flags | FD_CLOEXEC ) ) ) return -1;

  if( FD_UNLIKELY( !(resp->mlx4.dev_caps & MLX4_USER_DEV_CAP_LARGE_CQE) ||
                   resp->mlx4.cqe_size!=FD_MLX5_CQE_SZ                  ||
                   !resp->mlx4.qp_tab_size ) ) {
    FD_LOG_WARNING(( "unsupported mlx4 context capabilities (dev_caps %#x, cqe_size %u, qp_tab_size %u)",
                     resp->mlx4.dev_caps, resp->mlx4.cqe_size, resp->mlx4.qp_tab_size ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  return 0;
}

static int
fd_mlx4_query_device( fd_uverbs_ctx_t * ctx,
                      fd_mlx4_caps_t *  caps ) {
  fd_mlx4_query_device_req_t  req [1];
  fd_mlx4_query_device_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  ulong const core_resp_sz = offsetof( fd_mlx4_query_device_resp_t, mlx4 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_QUERY_DEVICE,
                                   sizeof(req), sizeof(req), resp,
                                   core_resp_sz, sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;

  ulong const core_caps_sz = offsetof( struct ib_uverbs_ex_query_device_resp, raw_packet_caps ) +
                             sizeof(resp->core.raw_packet_caps);
  if( FD_UNLIKELY( resp->core.response_length<core_caps_sz ) ) {
    FD_LOG_WARNING(( "mlx4 device query response too short (response_length %u, required %lu)",
                     resp->core.response_length, core_caps_sz ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  struct ib_uverbs_query_device_resp const * core = &resp->core.base;
  caps->max_mr_size        = core->max_mr_size;
  caps->max_qp_wr          = core->max_qp_wr;
  caps->max_cqe            = core->max_cqe;
  caps->max_rwq_ind_tbl_sz = resp->core.rss_caps.max_rwq_indirection_table_size;

  ulong const dev_caps = ((ulong)resp->core.device_cap_flags_ex) | (ulong)core->device_cap_flags;
  if( FD_UNLIKELY( !caps->max_mr_size                ||
                   !caps->max_qp_wr                  ||
                   !core->max_sge                    ||
                   !caps->max_cqe                    ||
                   core->phys_port_cnt<ctx->port_num ) ) {
    FD_LOG_WARNING(( "unsupported mlx4 device capabilities (max_mr_size %lu, max_qp_wr %u, max_sge %u, "
                     "max_cqe %u, physical ports %u, requested port %u)",
                     caps->max_mr_size, caps->max_qp_wr, core->max_sge, caps->max_cqe,
                     (uint)core->phys_port_cnt, ctx->port_num ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  if( FD_UNLIKELY( !(resp->core.raw_packet_caps & FD_MLX4_RAW_PACKET_CAP_SCATTER_FCS) ) ) {
    FD_LOG_WARNING(( "mlx4 device lacks raw-packet FCS keep capability required for RX WQ creation (raw_packet_caps %#x)",
                     resp->core.raw_packet_caps ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  caps->has_dmfs = !!(dev_caps & FD_MLX4_DEV_CAP_MANAGED_FLOW_STEERING);

  ulong const rss_caps_sz = offsetof( struct mlx4_uverbs_ex_query_device_resp, rss_caps )+
                            sizeof(resp->mlx4.rss_caps);
  if( FD_UNLIKELY( resp->mlx4.response_length<rss_caps_sz                                                  ||
                   !(resp->mlx4.rss_caps.rx_hash_function & MLX4_IB_RX_HASH_FUNC_TOEPLITZ)                 ||
                   (resp->mlx4.rss_caps.rx_hash_fields_mask & FD_MLX4_RX_HASH_IPV4)!=FD_MLX4_RX_HASH_IPV4 ) ) {
    FD_LOG_WARNING(( "unsupported mlx4 RSS capabilities (response_length %u, hash_fn %#x, hash_fields %#lx)",
                     resp->mlx4.response_length, (uint)resp->mlx4.rss_caps.rx_hash_function,
                     (ulong)resp->mlx4.rss_caps.rx_hash_fields_mask ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  caps->has_inner_rss = !!(resp->mlx4.rss_caps.rx_hash_fields_mask & MLX4_IB_RX_HASH_INNER);
  return 0;
}

static fd_uverbs_ctx_t *
fd_mlx4_open_context( fd_uverbs_ctx_t * ctx,
                      fd_mlx4_caps_t *  caps,
                      char const *      rdma_name,
                      uint              port_num ) {
  fd_memset( caps, 0, sizeof(*caps) );
  if( FD_UNLIKELY( fd_uverbs_open_fd( ctx, rdma_name, port_num,
                                      MLX4_IB_UVERBS_ABI_VERSION, "mlx4" ) ) ) return NULL;

  if( FD_UNLIKELY( fd_mlx4_get_context( ctx )        ||
                   fd_mlx4_query_device( ctx, caps ) ||
                   fd_uverbs_query_port( ctx, "mlx4" ) ) ) {
    int const saved_errno = errno;
    fd_uverbs_close_ctx( ctx );
    errno = saved_errno;
    return NULL;
  }
  return ctx;
}

static uint *
fd_mlx4_create_cq( uint *            cq_handle,
                   fd_uverbs_ctx_t * uverbs,
                   fd_mlx5_cq_t *    cq,
                   int               comp_channel_fd ) {
  *cq_handle = 0U;

  fd_mlx4_create_cq_req_t  req [1];
  fd_mlx4_create_cq_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response      = (ulong)resp;
  req->user_handle   = (ulong)cq;
  req->cqe           = cq->depth-1U;
  req->comp_vector   = 0U;
  req->comp_channel  = comp_channel_fd;
  req->mlx4.buf_addr = (ulong)cq->entries;
  req->mlx4.db_addr  = (ulong)cq->control;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_CREATE_CQ,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  if( FD_UNLIKELY( resp->cqe!=cq->depth-1U || resp->mlx4.cqn>0xffffffU ) ) {
    FD_LOG_WARNING(( "invalid mlx4 CQ response (cqe %u, requested %u, cqn %u)",
                     resp->cqe, cq->depth-1U, resp->mlx4.cqn ));
    errno = EPROTO;
    return NULL;
  }

  *cq_handle                 = resp->cq_handle;
  cq->cqn                    = resp->mlx4.cqn;
  cq->cons_idx               = 0U;
  cq->comp_channel_event_seq = 1U; /* mlx4 CQ arm_sn starts at 1 */
  cq->comp_channel_armed     = 0U;
  return cq_handle;
}

static fd_mlx5_tx_qp_t *
fd_mlx4_create_tx_qp( fd_uverbs_ctx_t * uverbs,
                      fd_mlx5_tx_qp_t * tx_qp,
                      fd_uverbs_pd_t *  pd,
                      uint              tx_cq_handle ) {
  uint const max_send_wr = tx_qp->depth - FD_MLX4_SQ_SPARE_WQES;
  fd_mlx4_create_tx_qp_req_t      req [1];
  struct ib_uverbs_create_qp_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response             = (ulong)resp;
  req->user_handle          = (ulong)tx_qp;
  req->pd_handle            = pd->handle;
  req->send_cq_handle       = tx_cq_handle;
  req->recv_cq_handle       = tx_cq_handle;
  req->max_send_wr          = max_send_wr;
  req->max_recv_wr          = 1U; /* mlx4_ib set_rq_size requires >= 1 dummy RQ slot */
  req->max_send_sge         = 1U;
  req->max_recv_sge         = 1U;
  req->qp_type              = IB_UVERBS_QPT_RAW_PACKET;
  req->mlx4.buf_addr        = (ulong)tx_qp->sq;
  req->mlx4.db_addr         = (ulong)tx_qp->control;
  req->mlx4.log_sq_bb_count = (uchar)fd_uint_find_lsb( tx_qp->depth );
  req->mlx4.log_sq_stride   = (uchar)fd_ulong_find_lsb( FD_MLX5_SQ_WQE_SZ );
  req->mlx4.sq_no_prefetch  = 0U;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_CREATE_QP,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  if( FD_UNLIKELY( resp->max_send_wr<max_send_wr || resp->max_send_sge<1U ||
                   resp->max_recv_wr!=1U         || resp->max_recv_sge!=1U ||
                   resp->qpn>0xffffffU ) ) {
    FD_LOG_WARNING(( "invalid mlx4 TX QP response (max_send_wr %u, max_recv_wr %u, max_send_sge %u, max_recv_sge %u, qpn %u)",
                     resp->max_send_wr, resp->max_recv_wr, resp->max_send_sge, resp->max_recv_sge, resp->qpn ));
    errno = EPROTO;
    return NULL;
  }

  tx_qp->handle = resp->qp_handle;
  tx_qp->qpn    = resp->qpn;

  if( FD_UNLIKELY( fd_uverbs_modify_qp( uverbs, tx_qp->handle, FD_MLX_QPS_INIT ) ||
                   fd_uverbs_modify_qp( uverbs, tx_qp->handle, FD_MLX_QPS_RTR  ) ||
                   fd_uverbs_modify_qp( uverbs, tx_qp->handle, FD_MLX_QPS_RTS  ) ) ) return NULL;
  return tx_qp;
}

static fd_mlx5_rwq_t *
fd_mlx4_create_rx_wq( fd_uverbs_ctx_t * uverbs,
                      fd_mlx5_rwq_t *   rwq,
                      fd_uverbs_pd_t *  pd,
                      uint              rx_cq_handle,
                      uchar             log_range_size ) {
  fd_mlx4_create_rx_wq_req_t         req [1];
  struct ib_uverbs_ex_create_wq_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->core.wq_type        = IB_UVERBS_WQT_RQ;
  req->core.user_handle    = (ulong)rwq;
  req->core.pd_handle      = pd->handle;
  req->core.cq_handle      = rx_cq_handle;
  req->core.max_wr         = rwq->depth;
  req->core.max_sge        = 1U;
  req->mlx4.buf_addr       = (ulong)((uchar *)rwq->rq - FD_MLX4_RQ_DUMMY_SQ_SZ);
  req->mlx4.db_addr        = (ulong)rwq->control;
  req->mlx4.log_range_size = log_range_size;

  ulong const core_req_sz = offsetof( fd_mlx4_create_rx_wq_req_t, mlx4 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_WQ,
                                   core_req_sz, sizeof(req), resp,
                                   sizeof(resp), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;
  if( FD_UNLIKELY( resp->max_wr!=rwq->depth || resp->max_sge!=1U || resp->wqn>0xffffffU ) ) {
    FD_LOG_WARNING(( "invalid mlx4 RX WQ response (max_wr %u, requested %u, max_sge %u, wqn %u)",
                     resp->max_wr, rwq->depth, resp->max_sge, resp->wqn ));
    errno = EPROTO;
    return NULL;
  }

  rwq->handle = resp->wq_handle;
  rwq->wqn    = resp->wqn;

  fd_mlx4_modify_rx_wq_req_t mreq[1];
  fd_memset( mreq, 0, sizeof(mreq) );
  mreq->core.attr_mask     = FD_MLX_WQ_ATTR_STATE | FD_MLX_WQ_ATTR_CUR_STATE;
  mreq->core.wq_handle     = rwq->handle;
  mreq->core.wq_state      = FD_MLX_WQS_RDY;
  mreq->core.curr_wq_state = FD_MLX_WQS_RESET;
  ulong const mcore_sz = offsetof( fd_mlx4_modify_rx_wq_req_t, mlx4 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &mreq->hdr, IB_USER_VERBS_EX_CMD_MODIFY_WQ,
                                   mcore_sz, sizeof(mreq), NULL, 0UL, 0UL ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, mreq, sizeof(mreq) ) ) ) return NULL;
  return rwq;
}

static uint *
fd_mlx4_create_ind_tbl( uint *            ind_tbl_handle,
                        fd_uverbs_ctx_t * uverbs,
                        uint const *      wq_handles,
                        ulong             tile_cnt ) {
  fd_mlx4_create_ind_tbl_req_t  req [1];
  fd_mlx4_create_ind_tbl_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->log_ind_tbl_size = (uint)fd_ulong_find_lsb( tile_cnt );
  for( ulong i=0UL; i<tile_cnt; i++ ) req->wq_handles[ i ] = wq_handles[ i ];

  ulong const padded_handles = fd_ulong_align_up( tile_cnt, 2UL );
  ulong const req_sz         = offsetof( fd_mlx4_create_ind_tbl_req_t, wq_handles ) +
                               padded_handles*sizeof(uint);
  ulong const core_resp_sz   = offsetof( fd_mlx4_create_ind_tbl_resp_t, mlx4 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_RWQ_IND_TBL,
                                   req_sz, req_sz, resp,
                                   core_resp_sz, sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, req_sz ) ) ) return NULL;
  *ind_tbl_handle = resp->core.ind_tbl_handle;
  return ind_tbl_handle;
}

static fd_mlx5_rss_qp_t *
fd_mlx4_create_rss_qp( fd_uverbs_ctx_t *  uverbs,
                       fd_mlx5_rss_qp_t * rss_qp,
                       fd_uverbs_pd_t *   pd,
                       uint               ind_tbl_handle,
                       ulong              rx_hash_fields_mask ) {
  fd_mlx4_create_rss_qp_req_t        req [1];
  struct ib_uverbs_ex_create_qp_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->core.user_handle         = (ulong)rss_qp;
  req->core.pd_handle           = pd->handle;
  req->core.qp_type             = IB_UVERBS_QPT_RAW_PACKET;
  req->core.comp_mask           = IB_UVERBS_CREATE_QP_MASK_IND_TABLE;
  req->core.rwq_ind_tbl_handle  = ind_tbl_handle;
  req->mlx4.rx_hash_fields_mask = rx_hash_fields_mask;
  req->mlx4.rx_hash_function    = MLX4_IB_RX_HASH_FUNC_TOEPLITZ;
  if( FD_UNLIKELY( !fd_rng_secure( req->mlx4.rx_hash_key, sizeof(req->mlx4.rx_hash_key) ) ) ) {
    errno = EIO;
    return NULL;
  }

  ulong const core_req_sz = offsetof( fd_mlx4_create_rss_qp_req_t, mlx4 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_QP,
                                   core_req_sz, sizeof(req), resp,
                                   sizeof(resp), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  rss_qp->handle = resp->base.qp_handle;
  if( FD_UNLIKELY( fd_uverbs_modify_qp( uverbs, rss_qp->handle, FD_MLX_QPS_INIT ) ||
                   fd_uverbs_modify_qp( uverbs, rss_qp->handle, FD_MLX_QPS_RTR  ) ) ) return NULL;
  return rss_qp;
}

/* Allocate a consecutive WQN-aligned RX WQ range, bind an indirection
   table, and create the target RSS QP.  Falls back to IPv4-only RSS if
   older ConnectX-3 firmware lacks UDP port hashing. */
static fd_mlx5_rss_qp_t *
fd_mlx4_create_rss_group( fd_uverbs_ctx_t *  uverbs,
                          fd_uverbs_pd_t *   pd,
                          fd_mlx5_rwq_t **   rwqs,
                          uint const *       rx_cq_handles,
                          ulong              tile_cnt,
                          fd_mlx5_rss_qp_t * rss_qp,
                          ulong              extra_hash_mask,
                          char const *       label ) {
  uint        wq_handles[ FD_MLX5_TILE_MAX ];
  uchar const log_range_sz = (uchar)fd_ulong_find_lsb( tile_cnt );
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    if( FD_UNLIKELY( !fd_mlx4_create_rx_wq( uverbs, rwqs[ i ], pd, rx_cq_handles[ i ],
                                            i==0UL ? log_range_sz : 0U ) ) ) return NULL;
    if( FD_UNLIKELY( (rwqs[ 0 ]->wqn & (uint)(tile_cnt-1UL)) ||
                     rwqs[ i ]->wqn!=rwqs[ 0 ]->wqn+(uint)i ) ) {
      FD_LOG_WARNING(( "mlx4 %s RX WQN range misaligned (base %#x, tile %lu got %#x, count %lu)",
                       label, rwqs[ 0 ]->wqn, i, rwqs[ i ]->wqn, tile_cnt ));
      errno = EPROTO;
      return NULL;
    }
    wq_handles[ i ] = rwqs[ i ]->handle;
  }

  uint ind_tbl_handle = 0U;
  if( FD_UNLIKELY( !fd_mlx4_create_ind_tbl( &ind_tbl_handle, uverbs, wq_handles, tile_cnt ) ) ) return NULL;

  if( FD_LIKELY( fd_mlx4_create_rss_qp( uverbs, rss_qp, pd, ind_tbl_handle,
                                        FD_MLX4_RX_HASH_IPV4_UDP | extra_hash_mask ) ) ) {
    return rss_qp;
  }
  if( errno!=EOPNOTSUPP ) return NULL;
  if( tile_cnt>1UL ) {
    FD_LOG_WARNING(( "mlx4 %s RSS UDP-port hashing unsupported; falling back to IPv4-only hashing", label ));
  }
  return fd_mlx4_create_rss_qp( uverbs, rss_qp, pd, ind_tbl_handle,
                                FD_MLX4_RX_HASH_IPV4 | extra_hash_mask );
}

int
fd_mlx4_uverbs_create_udp_flow( fd_uverbs_ctx_t *        uverbs,
                                fd_mlx5_rss_qp_t const * rss_qp,
                                uchar const              dst_mac[ 6 ],
                                uint                     dst_ip,
                                ushort                   dst_port ) {
  if( FD_UNLIKELY( !uverbs || uverbs->cmd_fd<0 || !rss_qp || !dst_mac || !dst_port ||
                   !uverbs->port_num || uverbs->port_num>UCHAR_MAX ) ) {
    errno = EINVAL;
    return -1;
  }

  fd_mlx4_create_udp_flow_req_t     req [1];
  struct ib_uverbs_create_flow_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_FLOW,
                                   sizeof(req), sizeof(req), resp,
                                   sizeof(resp), sizeof(resp) ) );
  req->core.qp_handle    = rss_qp->handle;
  req->core.type         = FD_MLX4_FLOW_ATTR_NORMAL;
  req->core.size         = sizeof(req->eth)+sizeof(req->ipv4)+sizeof(req->udp);
  req->core.num_of_specs = 3U;
  req->core.port         = (uchar)uverbs->port_num;

  /* ConnectX-3 DMFS requires an exact dst_mac match and does not support ether_type masks. */
  req->eth.type = FD_MLX_FLOW_SPEC_ETH;
  req->eth.size = sizeof(req->eth);
  fd_memcpy( req->eth.val.dst_mac,  dst_mac, 6UL );
  fd_memset( req->eth.mask.dst_mac, 0xff,    6UL );

  req->ipv4.type        = FD_MLX_FLOW_SPEC_IPV4;
  req->ipv4.size        = sizeof(req->ipv4);
  req->ipv4.val.dst_ip  = dst_ip;
  req->ipv4.mask.dst_ip = dst_ip ? UINT_MAX : 0U;

  req->udp.type          = FD_MLX_FLOW_SPEC_UDP;
  req->udp.size          = sizeof(req->udp);
  req->udp.val.dst_port  = fd_ushort_bswap( dst_port );
  req->udp.mask.dst_port = USHORT_MAX;

  return fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) );
}

int
fd_mlx4_uverbs_create_gre_sniffer_flow( fd_uverbs_ctx_t *        uverbs,
                                        fd_mlx5_rss_qp_t const * rss_qp ) {
  if( FD_UNLIKELY( !uverbs || uverbs->cmd_fd<0 || !rss_qp ||
                   !uverbs->port_num || uverbs->port_num>UCHAR_MAX ) ) {
    errno = EINVAL;
    return -1;
  }

  fd_mlx4_create_sniffer_flow_req_t req [1];
  struct ib_uverbs_create_flow_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_FLOW,
                                   sizeof(req), sizeof(req), resp,
                                   sizeof(resp), sizeof(resp) ) );
  req->core.qp_handle    = rss_qp->handle;
  req->core.type         = FD_MLX4_FLOW_ATTR_NORMAL;
  req->core.flags        = FD_MLX4_FLOW_ATTR_DONT_TRAP;
  req->core.size         = 0U;
  req->core.num_of_specs = 0U;
  req->core.port         = (uchar)uverbs->port_num;

  int err = fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) );
  if( FD_UNLIKELY( err && errno==EOPNOTSUPP ) ) {
    FD_LOG_WARNING(( "mlx4 DONT_TRAP sniffer flow unsupported (requires mlx4_core.log_num_mgm_entry_size=-1 "
                     "and firmware unicast/multicast sniffer support)" ));
  }
  return err;
}

fd_mlx5_rss_qp_t *
fd_mlx4_uverbs_init( fd_uverbs_ctx_t *       uverbs,
                     fd_mlx5_uverbs_tile_t * tiles,
                     ulong                   tile_cnt,
                     fd_mlx5_rss_qp_t *      outer_rss_qp,
                     fd_mlx5_rss_qp_t *      gre_rss_qp,
                     char const *            rdma_name,
                     uint                    port_num ) {
  int const gre_enabled = !!gre_rss_qp;
  if( FD_UNLIKELY( !uverbs || !tiles || !tile_cnt || tile_cnt>FD_MLX5_TILE_MAX ||
                   !fd_ulong_is_pow2( tile_cnt ) || !outer_rss_qp ) ) {
    errno = EINVAL;
    return NULL;
  }

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    fd_mlx5_uverbs_tile_t const * t = tiles+i;
    /* Linux mlx4_ib_reg_user_mr computes the MTT page shift from `start`
       but installs `hca_va` in the MPT, so mlx4 MRs require 1:1 IOVA. */
    if( FD_UNLIKELY( !t->rwq || !t->tx_qp || !t->lkey ||
                     !t->packet_memory || !t->packet_memory_sz ||
                     t->packet_iova!=(ulong)t->packet_memory ||
                     !t->rwq->rq || (ulong)t->rwq->rq<FD_MLX4_RQ_DUMMY_SQ_SZ || !t->rwq->control ||
                     !t->rwq->rx_cq.entries || !t->rwq->rx_cq.control ||
                     !t->tx_qp->sq || !t->tx_qp->control ||
                     !t->tx_qp->tx_cq.entries || !t->tx_qp->tx_cq.control ||
                     !fd_uint_is_pow2( t->rwq->depth ) || t->rwq->depth<2U ||
                     t->rwq->depth>(UINT_MAX>>1) ||
                     !fd_uint_is_pow2( t->tx_qp->depth ) ||
                     t->tx_qp->depth<=FD_MLX4_SQ_SPARE_WQES ||
                     (gre_enabled && (!t->gre_rwq || !t->gre_rwq->rq ||
                                      (ulong)t->gre_rwq->rq<FD_MLX4_RQ_DUMMY_SQ_SZ ||
                                      !t->gre_rwq->control || t->gre_rwq->depth!=t->rwq->depth ||
                                      !t->gre_lkey || !t->gre_packet_memory || !t->gre_packet_memory_sz ||
                                      t->gre_packet_iova!=(ulong)t->gre_packet_memory)) ) ) {
      errno = EINVAL;
      return NULL;
    }
    ulong const expected_rx_cq_depth = gre_enabled ? 2UL*(ulong)t->rwq->depth : (ulong)t->rwq->depth;
    if( FD_UNLIKELY( (ulong)t->rwq->rx_cq.depth!=expected_rx_cq_depth ||
                     t->tx_qp->depth!=t->tx_qp->tx_cq.depth ) ) {
      errno = EINVAL;
      return NULL;
    }
  }

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    if( tiles[ i ].rx_comp_channel_fd ) *tiles[ i ].rx_comp_channel_fd = -1;
  }

  fd_mlx4_caps_t caps[1];
  fd_uverbs_pd_t pd  [1];
  if( FD_UNLIKELY( !fd_mlx4_open_context( uverbs, caps, rdma_name, port_num ) ) ) return NULL;
  if( FD_UNLIKELY( !caps->has_dmfs ) ) {
    FD_LOG_WARNING(( "mlx4 device `%s` lacks managed flow steering (set mlx4_core.log_num_mgm_entry_size=-1)",
                     rdma_name ));
    errno = EPROTONOSUPPORT;
    goto err;
  }
  if( FD_UNLIKELY( tile_cnt>caps->max_rwq_ind_tbl_sz ) ) {
    FD_LOG_WARNING(( "mlx4 RSS indirection table requires %lu entries, device supports %u",
                     tile_cnt, caps->max_rwq_ind_tbl_sz ));
    errno = EPROTONOSUPPORT;
    goto err;
  }
  if( FD_UNLIKELY( !fd_uverbs_alloc_pd( pd, uverbs,
                                        sizeof(struct ib_uverbs_alloc_pd_resp)+sizeof(struct mlx4_ib_alloc_pd_resp) ) ) ) {
    goto err;
  }

  uint            rx_cq_handles[ FD_MLX5_TILE_MAX ];
  uint            tx_cq_handles[ FD_MLX5_TILE_MAX ];
  fd_mlx5_rwq_t * outer_rwqs   [ FD_MLX5_TILE_MAX ];
  fd_mlx5_rwq_t * gre_rwqs     [ FD_MLX5_TILE_MAX ];

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    fd_mlx5_uverbs_tile_t * t = tiles+i;
    if( FD_UNLIKELY( t->rwq->depth>caps->max_qp_wr                         ||
                     t->tx_qp->depth-FD_MLX4_SQ_SPARE_WQES>caps->max_qp_wr ||
                     t->rwq->rx_cq.depth-1U>caps->max_cqe                  ||
                     t->tx_qp->tx_cq.depth-1U>caps->max_cqe ) ) {
      FD_LOG_WARNING(( "mlx4 device `%s` queue limits too small (max_qp_wr %u, max_cqe %u)",
                       rdma_name, caps->max_qp_wr, caps->max_cqe ));
      errno = EPROTONOSUPPORT;
      goto err;
    }

    int rx_cc_fd = -1;
    if( t->rx_comp_channel_fd ) {
      rx_cc_fd = fd_uverbs_create_comp_channel( uverbs );
      if( FD_UNLIKELY( rx_cc_fd<0 ) ) goto err;
      *t->rx_comp_channel_fd = rx_cc_fd;
    }

    if( FD_UNLIKELY( !fd_mlx4_create_cq( &rx_cq_handles[ i ], uverbs, &t->rwq->rx_cq, rx_cc_fd ) ||
                     !fd_mlx4_create_cq( &tx_cq_handles[ i ], uverbs, &t->tx_qp->tx_cq, -1 )     ||
                     !fd_uverbs_register_mr( t->lkey, pd, t->packet_memory, t->packet_memory_sz, t->packet_iova, caps->max_mr_size ) ||
                     (gre_enabled && !fd_uverbs_register_mr( t->gre_lkey, pd, t->gre_packet_memory,
                                                             t->gre_packet_memory_sz, t->gre_packet_iova, caps->max_mr_size )) ||
                     !fd_mlx4_create_tx_qp( uverbs, t->tx_qp, pd, tx_cq_handles[ i ] ) ) ) {
      goto err;
    }
    outer_rwqs[ i ] = t->rwq;
    gre_rwqs  [ i ] = t->gre_rwq;
  }

  if( FD_UNLIKELY( !fd_mlx4_create_rss_group( uverbs, pd, outer_rwqs, rx_cq_handles,
                                              tile_cnt, outer_rss_qp, 0UL, "outer" ) ) ) {
    goto err;
  }
  if( gre_enabled && tile_cnt>1UL && !caps->has_inner_rss ) {
    FD_LOG_WARNING(( "mlx4 device `%s` lacks inner-header RSS; single-tunnel GRE ingress will land on one tile",
                     rdma_name ));
  }
  if( gre_enabled && FD_UNLIKELY( !fd_mlx4_create_rss_group( uverbs, pd, gre_rwqs, rx_cq_handles,
                                                             tile_cnt, gre_rss_qp,
                                                             caps->has_inner_rss ? MLX4_IB_RX_HASH_INNER : 0UL,
                                                             "GRE" ) ) ) {
    goto err;
  }

  return outer_rss_qp;

err:
  fd_uverbs_cleanup_tiles( uverbs, tiles, tile_cnt );
  return NULL;
}
