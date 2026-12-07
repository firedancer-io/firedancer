#ifndef HEADER_fd_src_disco_net_mlx5_fd_mlx5_h
#define HEADER_fd_src_disco_net_mlx5_fd_mlx5_h

#include "../../../util/bits/fd_bits.h"

#define FD_MLX5_MEMBER_MAX    (16UL)
#define FD_MLX5_RDMA_NAME_MAX (64UL)

struct fd_mlx5_member {
  char rdma_name[ FD_MLX5_RDMA_NAME_MAX ];
  uint rdma_port;
  uint if_idx; /* Linux interface whose operational state controls TX */
};
typedef struct fd_mlx5_member fd_mlx5_member_t;

#if defined(__linux__)

FD_PROTOTYPES_BEGIN

/* fd_mlx5_members_find maps an interface to its RDMA device ports.
   A hardware-offloaded bond uses one port and the bond's interface index.
   Returns zero on success or -1 with errno set and *member_cnt zero. */
int
fd_mlx5_members_find( char const *     if_name,
                      fd_mlx5_member_t members[ FD_MLX5_MEMBER_MAX ],
                      ulong *          member_cnt );

int
fd_mlx5_uverbs_avail( void );

FD_PROTOTYPES_END

#endif /* defined(__linux__) */

#endif /* HEADER_fd_src_disco_net_mlx5_fd_mlx5_h */
