#ifndef HEADER_fd_src_disco_net_mlx5_fd_mlx_uverbs_h
#define HEADER_fd_src_disco_net_mlx5_fd_mlx_uverbs_h

#if defined(__linux__)

#include "fd_mlx5_private.h"

#include <errno.h>
#include <limits.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/ib_user_ioctl_verbs.h>

/* Provide uverbs UAPI definitions missing from older Linux headers. */
#ifndef IB_UVERBS_ACCESS_LOCAL_WRITE
#define IB_UVERBS_ACCESS_LOCAL_WRITE (1U)
#endif
#ifndef IB_UVERBS_QPT_RAW_PACKET
#define IB_UVERBS_QPT_RAW_PACKET (8U)
#endif
#ifndef IB_UVERBS_CREATE_QP_MASK_IND_TABLE
#define IB_UVERBS_CREATE_QP_MASK_IND_TABLE (1U)
#endif
#ifndef IB_UVERBS_WQT_RQ
#define IB_UVERBS_WQT_RQ (0U)
#endif

#define FD_MLX_QPS_INIT          (1U)    /* IB_QPS_INIT */
#define FD_MLX_QPS_RTR           (2U)    /* IB_QPS_RTR */
#define FD_MLX_QPS_RTS           (3U)    /* IB_QPS_RTS */

#define FD_MLX_WQS_RESET         (0U)    /* IB_WQS_RESET */
#define FD_MLX_WQS_RDY           (1U)    /* IB_WQS_RDY */

#define FD_MLX_WQ_ATTR_STATE     (1U)    /* IB_WQ_STATE */
#define FD_MLX_WQ_ATTR_CUR_STATE (1U<<1) /* IB_WQ_CUR_STATE */

#define FD_MLX_FLOW_SPEC_ETH     (0x20U) /* IB_FLOW_SPEC_ETH */
#define FD_MLX_FLOW_SPEC_IPV4    (0x30U) /* IB_FLOW_SPEC_IPV4 */
#define FD_MLX_FLOW_SPEC_UDP     (0x41U) /* IB_FLOW_SPEC_UDP */

struct fd_uverbs_pd {
  fd_uverbs_ctx_t * ctx;
  uint              handle;
};
typedef struct fd_uverbs_pd fd_uverbs_pd_t;

struct fd_uverbs_ex_hdr {
  struct ib_uverbs_cmd_hdr    cmd;
  struct ib_uverbs_ex_cmd_hdr ex;
};
typedef struct fd_uverbs_ex_hdr fd_uverbs_ex_hdr_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_ex_hdr_t)==24UL, uverbs_ex_hdr_sz );

FD_PROTOTYPES_BEGIN

static inline int
fd_uverbs_init_cmd_hdr( struct ib_uverbs_cmd_hdr * hdr,
                        uint                       command,
                        ulong                      request_sz,
                        ulong                      response_sz ) {
  if( FD_UNLIKELY( !hdr || command>IB_USER_VERBS_CMD_COMMAND_MASK || request_sz<sizeof(*hdr) ||
                   (request_sz & 3UL) || (response_sz & 3UL) ||
                   (request_sz/4UL)>USHORT_MAX || (response_sz/4UL)>USHORT_MAX ) ) {
    errno = EINVAL;
    return -1;
  }
  hdr->command   = command;
  hdr->in_words  = (ushort)(request_sz  / 4UL);
  hdr->out_words = (ushort)(response_sz / 4UL);
  return 0;
}

static inline int
fd_uverbs_init_ex_hdr( fd_uverbs_ex_hdr_t * hdr,
                       uint                 command,
                       ulong                core_request_sz,
                       ulong                request_sz,
                       void *               response,
                       ulong                core_response_sz,
                       ulong                response_sz ) {
  ulong const hdr_sz = sizeof(*hdr);
  if( FD_UNLIKELY( !hdr || command>IB_USER_VERBS_CMD_COMMAND_MASK ||
                   core_request_sz<hdr_sz || request_sz<core_request_sz ||
                   response_sz<core_response_sz || (response_sz && !response) ||
                   (!response_sz && response) ) ) {
    errno = EINVAL;
    return -1;
  }
  ulong const core_in  = core_request_sz - hdr_sz;
  ulong const prov_in  = request_sz      - core_request_sz;
  ulong const prov_out = response_sz     - core_response_sz;
  if( FD_UNLIKELY( (core_in & 7UL) || (prov_in & 7UL) || (core_response_sz & 7UL) || (prov_out & 7UL) ||
                   (core_in/8UL)>USHORT_MAX || (prov_in/8UL)>USHORT_MAX ||
                   (core_response_sz/8UL)>USHORT_MAX || (prov_out/8UL)>USHORT_MAX ) ) {
    errno = EINVAL;
    return -1;
  }
  hdr->cmd.command           = IB_USER_VERBS_CMD_FLAG_EXTENDED | command;
  hdr->cmd.in_words          = (ushort)(core_in          / 8UL);
  hdr->cmd.out_words         = (ushort)(core_response_sz / 8UL);
  hdr->ex.provider_in_words  = (ushort)(prov_in          / 8UL);
  hdr->ex.provider_out_words = (ushort)(prov_out         / 8UL);
  hdr->ex.response           = (ulong)response;
  hdr->ex.cmd_hdr_reserved   = 0U;
  return 0;
}

int
fd_uverbs_open_fd( fd_uverbs_ctx_t * ctx,
                   char const *      rdma_name,
                   uint              port_num,
                   uint              expected_provider_abi,
                   char const *      provider_name );

void
fd_uverbs_close_ctx( fd_uverbs_ctx_t * ctx );

void
fd_uverbs_cleanup_tiles( fd_uverbs_ctx_t *       uverbs,
                         fd_mlx5_uverbs_tile_t * tiles,
                         ulong                   tile_cnt );

int
fd_uverbs_write_cmd( int          cmd_fd,
                     void const * req,
                     ulong        req_sz );

int
fd_uverbs_query_port( fd_uverbs_ctx_t * ctx,
                      char const *      provider_name );

fd_uverbs_pd_t *
fd_uverbs_alloc_pd( fd_uverbs_pd_t *  pd,
                    fd_uverbs_ctx_t * ctx,
                    ulong             resp_sz );

uint *
fd_uverbs_register_mr( uint *           lkey,
                       fd_uverbs_pd_t * pd,
                       void *           memory,
                       ulong            memory_sz,
                       ulong            iova,
                       ulong            max_mr_size );

int
fd_uverbs_create_comp_channel( fd_uverbs_ctx_t * ctx );

int
fd_uverbs_modify_qp( fd_uverbs_ctx_t * ctx,
                     uint              qp_handle,
                     uint              state );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_disco_net_mlx5_fd_mlx_uverbs_h */
