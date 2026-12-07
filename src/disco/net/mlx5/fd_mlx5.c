#define _GNU_SOURCE
#include "../fd_net_tile.h"
#include "fd_mlx5_private.h"
#include "../../../util/log/fd_log.h"
#include "../../../util/net/fd_eth.h"
#include "../../../util/net/fd_ip4.h"
#include "../../../util/rng/fd_rng.h"
#include "../fd_linux_bond.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <rdma/ib_user_ioctl_cmds.h>
#include <rdma/ib_user_ioctl_verbs.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/mlx5-abi.h>
#include <rdma/mlx5_user_ioctl_cmds.h>
#include <rdma/mlx5_user_ioctl_verbs.h>
#include <rdma/rdma_user_ioctl_cmds.h>

/* Provide uverbs and mlx5 UAPI definitions missing from older Linux headers. */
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
#ifndef MLX5_LIB_CAP_DYN_UAR
#define MLX5_LIB_CAP_DYN_UAR (2UL)
#endif
#ifndef MLX5_IB_OBJECT_UAR
#define MLX5_IB_OBJECT_UAR (4104U)
#endif
#ifndef MLX5_IB_METHOD_UAR_OBJ_ALLOC
#define MLX5_IB_METHOD_UAR_OBJ_ALLOC (4096U)
#endif
#ifndef MLX5_IB_METHOD_UAR_OBJ_DESTROY
#define MLX5_IB_METHOD_UAR_OBJ_DESTROY (4097U)
#endif
#ifndef MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE
#define MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE (4096U)
#endif
#ifndef MLX5_IB_ATTR_UAR_OBJ_ALLOC_TYPE
#define MLX5_IB_ATTR_UAR_OBJ_ALLOC_TYPE (4097U)
#endif
#ifndef MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET
#define MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET (4098U)
#endif
#ifndef MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH
#define MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH (4099U)
#endif
#ifndef MLX5_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID
#define MLX5_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID (4100U)
#endif
#ifndef MLX5_IB_ATTR_UAR_OBJ_DESTROY_HANDLE
#define MLX5_IB_ATTR_UAR_OBJ_DESTROY_HANDLE (4096U)
#endif
#ifndef MLX5_IB_UAPI_UAR_ALLOC_TYPE_NC
#define MLX5_IB_UAPI_UAR_ALLOC_TYPE_NC (1U)
#endif
#ifndef MLX5_IB_CREATE_CQ_FLAGS_UAR_PAGE_INDEX
#define MLX5_IB_CREATE_CQ_FLAGS_UAR_PAGE_INDEX (2U)
#endif
#ifndef MLX5_QP_FLAG_UAR_PAGE_INDEX
#define MLX5_QP_FLAG_UAR_PAGE_INDEX (1024U)
#endif

#define FD_MLX5_ETH_INLINE_HDR_SZ   (18UL)    /* MLX5_ETH_L2_INLINE_HEADER_SIZE */
#define FD_MLX5_LINK_LAYER_ETHERNET (2U)      /* IB_LINK_LAYER_ETHERNET */
#define FD_UVERBS_NAME_MAX          (32UL)

#define FD_MLX5_QPS_INIT (1U) /* IB_QPS_INIT */
#define FD_MLX5_QPS_RTR  (2U) /* IB_QPS_RTR */
#define FD_MLX5_QPS_RTS  (3U) /* IB_QPS_RTS */

#define FD_MLX5_QP_ATTR_STATE (1U)    /* IB_QP_STATE */
#define FD_MLX5_QP_ATTR_PORT  (1U<<5) /* IB_QP_PORT */

#define FD_MLX5_WQS_RESET (0U) /* IB_WQS_RESET */
#define FD_MLX5_WQS_RDY   (1U) /* IB_WQS_RDY */

#define FD_MLX5_WQ_ATTR_STATE     (1U)    /* IB_WQ_STATE */
#define FD_MLX5_WQ_ATTR_CUR_STATE (1U<<1) /* IB_WQ_CUR_STATE */
#define FD_MLX5_WQ_ATTR_FLAGS     (1U<<2) /* IB_WQ_FLAGS */

#define FD_MLX5_WQ_FLAGS_CVLAN_STRIPPING (1U) /* IB_WQ_FLAGS_CVLAN_STRIPPING */

#define FD_MLX5_RX_HASH_FUNC_TOEPLITZ (1U)  /* MLX5_RX_HASH_FUNC_TOEPLITZ */
#define FD_MLX5_RX_HASH_KEY_SZ        (40U) /* MLX5_FLD_SZ_BYTES(tirc, rx_hash_toeplitz_key) */
#define FD_MLX5_RX_HASH_SRC_IPV4      (1UL<<0)  /* MLX5_RX_HASH_SRC_IPV4 */
#define FD_MLX5_RX_HASH_DST_IPV4      (1UL<<1)  /* MLX5_RX_HASH_DST_IPV4 */
#define FD_MLX5_RX_HASH_SRC_PORT_UDP  (1UL<<6)  /* MLX5_RX_HASH_SRC_PORT_UDP */
#define FD_MLX5_RX_HASH_DST_PORT_UDP  (1UL<<7)  /* MLX5_RX_HASH_DST_PORT_UDP */
#define FD_MLX5_RX_HASH_INNER         (1UL<<31) /* MLX5_RX_HASH_INNER */
#define FD_MLX5_RX_HASH_IPV4_UDP      ( FD_MLX5_RX_HASH_SRC_IPV4     | FD_MLX5_RX_HASH_DST_IPV4     | \
                                        FD_MLX5_RX_HASH_SRC_PORT_UDP | FD_MLX5_RX_HASH_DST_PORT_UDP )
#define FD_MLX5_QP_TUNNEL_OFFLOADS    (1U<<2)   /* MLX5_QP_FLAG_TUNNEL_OFFLOADS */
#define FD_MLX5_TUNNEL_OFFLOADS_GRE   (1U<<1)   /* MLX5_IB_TUNNELED_OFFLOADS_GRE */
#define FD_MLX5_INDIRECTION_COUNT     (1UL<<8)  /* Spreads RSS more equally across non power of 2 tile counts */

static int
fd_mlx5_rdma_port_contains_if( char const * rdma_name,
                               uint         port,
                               char const * interface_name ) {
  char netdev_dir_path[ PATH_MAX ];
  int path_sz = snprintf( netdev_dir_path, sizeof(netdev_dir_path),
                          "/sys/class/infiniband/%s/ports/%u/gid_attrs/ndevs", rdma_name, port );
  if( FD_UNLIKELY( path_sz<=0 || (ulong)path_sz>=sizeof(netdev_dir_path) ) ) {
    errno = ENAMETOOLONG;
    return -1;
  }

  DIR * netdev_dir = opendir( netdev_dir_path );
  if( FD_UNLIKELY( !netdev_dir ) ) return errno==ENOENT ? 0 : -1;

  int result = 0;
  for(;;) {
    errno = 0;
    struct dirent * netdev_entry = readdir( netdev_dir );
    if( FD_UNLIKELY( !netdev_entry ) ) {
      if( errno ) result = -1;
      break;
    }
    if( netdev_entry->d_name[0]=='.' ) continue;

    char netdev_name_path[ PATH_MAX ];
    int netdev_name_path_sz = snprintf( netdev_name_path, sizeof(netdev_name_path),
                                        "%s/%s", netdev_dir_path, netdev_entry->d_name );
    if( FD_UNLIKELY( netdev_name_path_sz<=0 || (ulong)netdev_name_path_sz>=sizeof(netdev_name_path) ) ) {
      errno  = ENAMETOOLONG;
      result = -1;
      break;
    }

    int netdev_fd = open( netdev_name_path, O_RDONLY );
    if( FD_UNLIKELY( netdev_fd<0 ) ) {
      if( errno==ENOENT ) continue;
      result = -1;
      break;
    }

    char netdev_name[ IF_NAMESIZE+1 ];
    ssize_t read_sz = read( netdev_fd, netdev_name, IF_NAMESIZE );
    int const read_err  = read_sz<0          ? errno : 0;
    int const close_err = close( netdev_fd ) ? errno : 0;
    if( FD_UNLIKELY( (read_err && read_err!=EINVAL) || close_err ) ) {
      errno  = read_err && read_err!=EINVAL ? read_err : close_err;
      result = -1;
      break;
    }
    /* Empty Linux RDMA GID attribute entries return EINVAL. */
    if( FD_UNLIKELY( read_err==EINVAL ) ) continue;

    if( FD_UNLIKELY( !read_sz ) ) continue;
    while( read_sz>0 && (netdev_name[read_sz-1]=='\n' || netdev_name[read_sz-1]=='\r') ) read_sz--;
    netdev_name[read_sz] = '\0';
    if( !strcmp( netdev_name, interface_name ) ) {
      result = 1;
      break;
    }
  }

  int err = result<0 ? errno : 0;
  if( FD_UNLIKELY( closedir( netdev_dir ) && !err ) ) err = errno;
  if( FD_UNLIKELY( err ) ) {
    errno = err;
    return -1;
  }
  return result;
}

/* fd_mlx5_port_find searches the RDMA class or one PCI function's RDMA devices. */
static int
fd_mlx5_port_find( char const *       devices_path,
                   char const *       gid_if_name,
                   fd_mlx5_member_t * member ) {
  DIR * infiniband_dir = opendir( devices_path );
  if( FD_UNLIKELY( !infiniband_dir ) ) return -1;

  ulong match_cnt = 0UL;
  int err = 0;
  for(;;) {
    errno = 0;
    struct dirent * device_entry = readdir( infiniband_dir );
    if( FD_UNLIKELY( !device_entry ) ) {
      err = errno;
      break;
    }
    if( device_entry->d_name[0]=='.' ) continue;

    char device_ports_path[ PATH_MAX ];
    int const device_ports_path_sz = snprintf( device_ports_path, sizeof(device_ports_path),
                                               "%s/%s/ports", devices_path, device_entry->d_name );
    if( FD_UNLIKELY( device_ports_path_sz<=0 || (ulong)device_ports_path_sz>=sizeof(device_ports_path) ) ) {
      err = ENAMETOOLONG;
      break;
    }

    DIR * ports_dir = opendir( device_ports_path );
    if( FD_UNLIKELY( !ports_dir ) ) {
      if( errno==ENOENT ) continue;
      err = errno;
      break;
    }

    for(;;) {
      errno = 0;
      struct dirent * port_entry = readdir( ports_dir );
      if( FD_UNLIKELY( !port_entry ) ) {
        err = errno;
        break;
      }
      char * port_end;
      ulong const port_num = strtoul( port_entry->d_name, &port_end, 10 );
      if( !port_num || *port_end || port_num>(ulong)UCHAR_MAX ) continue;
      int const match = gid_if_name ? fd_mlx5_rdma_port_contains_if( device_entry->d_name, (uint)port_num, gid_if_name ) : 1;
      if( FD_UNLIKELY( match<0 ) ) {
        err = errno;
        break;
      }
      if( !match ) continue;

      match_cnt++;
      if( match_cnt==1UL ) {
        if( FD_UNLIKELY( strlen( device_entry->d_name )>=sizeof(member->rdma_name) ) ) {
          err = ENAMETOOLONG;
          break;
        }
        fd_cstr_ncpy( member->rdma_name, device_entry->d_name, sizeof(member->rdma_name) );
        member->rdma_port = (uint)port_num;
      }
    }
    if( FD_UNLIKELY( closedir( ports_dir ) && !err ) ) err = errno;
    if( FD_UNLIKELY( err ) ) break;
  }

  if( FD_UNLIKELY( closedir( infiniband_dir ) && !err ) ) err = errno;
  if( !err && match_cnt!=1UL ) err = match_cnt ? EEXIST : ENOENT;
  if( FD_UNLIKELY( err ) ) {
    errno = err;
    return -1;
  }
  return 0;
}

static int
fd_mlx5_member_find( char const *       if_name,
                     fd_mlx5_member_t * member ) {
  member->if_idx = if_nametoindex( if_name );
  if( FD_UNLIKELY( !member->if_idx ) ) return -1;
  if( !fd_mlx5_port_find( "/sys/class/infiniband", if_name, member ) ) return 0;
  if( errno!=ENOENT ) return -1;

  /* A bond member may have no GID under its own interface name.  A
     single RDMA port on its PCI function still identifies it uniquely. */
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/class/net/%s/device/infiniband", if_name ) );
  return fd_mlx5_port_find( path, NULL, member );
}

static int
fd_mlx5_same_port( fd_mlx5_member_t const * a,
                   fd_mlx5_member_t const * b ) {
  return a->rdma_port==b->rdma_port && !strcmp( a->rdma_name, b->rdma_name );
}

/* fd_mlx5_card_id identifies the adapter behind a bond member.  mlx5
   exposes its system image GUID through phys_switch_id on e-switch
   managers.  Other PFs on the same PCI device share its slot address. */
static int
fd_mlx5_card_id( char const * if_name,
                 char         id[ 66 ] ) {
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/class/net/%s/phys_switch_id", if_name ) );
  FILE * file = fopen( path, "r" );
  int err = errno;
  if( file ) {
    err = 0;
    if( !fgets( id, 66, file ) ) err = ferror( file ) ? errno : ENODATA;
    else if( id[0]=='\n' )      err = ENODATA;
    else if( !strchr( id, '\n' ) ) err = EOVERFLOW;
    if( fclose( file ) && !err ) err = errno;
    if( !err ) return 0;
  }
  if( err!=EOPNOTSUPP && err!=ENOENT && err!=ENODATA ) { errno = err; return -1; }

  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/class/net/%s/device", if_name ) );
  char device[ PATH_MAX ];
  if( !realpath( path, device ) ) return -1;
  char const * pci = strrchr( device, '/' );
  uint domain, bus, slot, function;
  int len = 0;
  if( !pci || sscanf( pci+1, "%x:%x:%x.%x%n", &domain, &bus, &slot, &function, &len )!=4 || pci[1+len] ) {
    errno = ENODEV;
    return -1;
  }
  FD_TEST( fd_cstr_printf_check( id, 66, NULL, "%x:%x:%x", domain, bus, slot ) );
  return 0;
}

int
fd_mlx5_members_find( char const *     if_name,
                      fd_mlx5_member_t members[ FD_MLX5_MEMBER_MAX ],
                      ulong *          member_cnt ) {
  *member_cnt = 0UL;
  if( !fd_bonding_is_master( if_name ) ) {
    members[0].if_idx = if_nametoindex( if_name );
    if( !members[0].if_idx || fd_mlx5_port_find( "/sys/class/infiniband", if_name, members ) ) return -1;
    *member_cnt = 1UL;
    return 0;
  }

  fd_bonding_slave_iter_t iter[1];
  char const * names[ FD_MLX5_MEMBER_MAX ];
  ulong slave_cnt = 0UL;
  ulong port_cnt  = 0UL;
  int missing = 0;
  int shared  = 0;
  for( fd_bonding_slave_iter_init( iter, if_name ); !fd_bonding_slave_iter_done( iter ); fd_bonding_slave_iter_next( iter ) ) {
    if( FD_UNLIKELY( slave_cnt==FD_MLX5_MEMBER_MAX ) ) { errno = E2BIG; return -1; }
    char const * slave = fd_bonding_slave_iter_ele( iter );
    names[slave_cnt++] = slave;
    fd_mlx5_member_t member;
    if( fd_mlx5_member_find( slave, &member ) ) {
      if( errno!=ENOENT ) return -1;
      missing = 1;
      continue;
    }
    ulong m = 0UL;
    while( m<port_cnt && !fd_mlx5_same_port( members+m, &member ) ) m++;
    if( m==port_cnt ) members[port_cnt++] = member;
    else              shared = 1;
  }
  if( FD_UNLIKELY( !slave_cnt ) ) { errno = ENODEV; return -1; }

  if( missing ) {
    /* mlx5 RoCE LAG can expose just one RDMA port for the whole bond.
       Verify that a member without its own port belongs to the same
       adapter before using the bond's GID for it. */
    if( port_cnt>1UL ) { errno = ENOENT; return -1; }
    fd_mlx5_member_t bond = {0};
    if( fd_mlx5_port_find( "/sys/class/infiniband", if_name, &bond ) ) return -1;
    if( port_cnt && !fd_mlx5_same_port( members, &bond ) ) { errno = EEXIST; return -1; }
    char first_id[66];
    if( fd_mlx5_card_id( names[0], first_id ) ) return -1;
    for( ulong i=1UL; i<slave_cnt; i++ ) {
      char id[66];
      if( fd_mlx5_card_id( names[i], id ) ) return -1;
      if( strcmp( first_id, id ) ) { errno = ENODEV; return -1; }
    }
    members[0] = bond;
    port_cnt   = 1UL;
  }

  if( port_cnt==1UL && (missing || shared) ) {
    members[0].if_idx = if_nametoindex( if_name );
    if( FD_UNLIKELY( !members[0].if_idx ) ) return -1;
  } else if( shared || (port_cnt>1UL && !fd_bonding_is_lacp( if_name )) ) {
    errno = EOPNOTSUPP;
    return -1;
  }
  *member_cnt = port_cnt;
  return 0;
}

int
fd_mlx5_uverbs_avail( void ) {
  struct stat class_stat;
  return !stat( "/sys/class/infiniband_verbs", &class_stat ) && S_ISDIR( class_stat.st_mode );
}

struct fd_mlx5_pd {
  fd_uverbs_ctx_t * ctx;    /* uverbs context */
  uint              handle; /* protection domain handle */
};
typedef struct fd_mlx5_pd fd_mlx5_pd_t;

struct fd_mlx5_caps {
  ulong max_mr_size;
  uint  max_send_wqe; /* max_send_wqebb, SQ WQE capacity */
  uint  max_recv_wr;
  uint  max_cqe;
  uchar eth_min_inline_hdr_sz;
};
typedef struct fd_mlx5_caps fd_mlx5_caps_t;

/* fd_uverbs_* types define Linux uverbs requests and responses */
struct fd_uverbs_ex_hdr {
  struct ib_uverbs_cmd_hdr    cmd;
  struct ib_uverbs_ex_cmd_hdr ex;
};
typedef struct fd_uverbs_ex_hdr fd_uverbs_ex_hdr_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_ex_hdr_t)==24UL, uverbs_ex_hdr_sz );

struct fd_uverbs_get_context_req {
  struct ib_uverbs_cmd_hdr             hdr;
  ulong                                response;
  struct mlx5_ib_alloc_ucontext_req_v2 mlx5;
};
typedef struct fd_uverbs_get_context_req fd_uverbs_get_context_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_get_context_req_t)==48UL, uverbs_get_context_req_sz );

struct fd_uverbs_get_context_resp {
  uint                               async_fd;
  uint                               num_comp_vectors;
  struct mlx5_ib_alloc_ucontext_resp mlx5;
};
typedef struct fd_uverbs_get_context_resp fd_uverbs_get_context_resp_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_get_context_resp_t)==80UL, uverbs_get_context_resp_sz );

struct fd_uverbs_query_device_req {
  fd_uverbs_ex_hdr_t                 hdr;
  struct ib_uverbs_ex_query_device   core;
};
typedef struct fd_uverbs_query_device_req fd_uverbs_query_device_req_t;

struct fd_uverbs_query_device_resp {
  struct ib_uverbs_ex_query_device_resp core;
  struct mlx5_ib_query_device_resp      mlx5;
};
typedef struct fd_uverbs_query_device_resp fd_uverbs_query_device_resp_t;

struct fd_uverbs_query_port_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
  uchar                    port_num;
  uchar                    reserved[ 7 ];
};
typedef struct fd_uverbs_query_port_req fd_uverbs_query_port_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_query_port_req_t)==24UL, uverbs_query_port_req_sz );

struct fd_uverbs_alloc_pd_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
};
typedef struct fd_uverbs_alloc_pd_req fd_uverbs_alloc_pd_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_alloc_pd_req_t)==16UL, uverbs_alloc_pd_req_sz );

struct fd_uverbs_alloc_pd_resp {
  uint                         pd_handle;
  struct mlx5_ib_alloc_pd_resp mlx5;
};
typedef struct fd_uverbs_alloc_pd_resp fd_uverbs_alloc_pd_resp_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_alloc_pd_resp_t)==8UL, uverbs_alloc_pd_resp_sz );

struct fd_uverbs_reg_mr_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
  ulong                    start;
  ulong                    length;
  ulong                    hca_va;
  uint                     pd_handle;
  uint                     access_flags;
};
typedef struct fd_uverbs_reg_mr_req fd_uverbs_reg_mr_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_reg_mr_req_t)==48UL, uverbs_reg_mr_req_sz );

struct fd_uverbs_reg_mr_resp {
  uint mr_handle;
  uint lkey;
  uint rkey;
};
typedef struct fd_uverbs_reg_mr_resp fd_uverbs_reg_mr_resp_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_reg_mr_resp_t)==12UL, uverbs_reg_mr_resp_sz );

struct fd_uverbs_ioctl_hdr {
  ushort length;
  ushort object_id;
  ushort method_id;
  ushort num_attrs;
  ulong  reserved1;
  uint   driver_id;
  uint   reserved2;
};
typedef struct fd_uverbs_ioctl_hdr fd_uverbs_ioctl_hdr_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_ioctl_hdr_t)==24UL, uverbs_ioctl_hdr_sz );

struct fd_uverbs_alloc_uar_req {
  fd_uverbs_ioctl_hdr_t hdr;
  struct ib_uverbs_attr attrs[ 5 ];
};
typedef struct fd_uverbs_alloc_uar_req fd_uverbs_alloc_uar_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_alloc_uar_req_t)==104UL, uverbs_alloc_uar_req_sz );

struct fd_uverbs_destroy_uar_req {
  fd_uverbs_ioctl_hdr_t hdr;
  struct ib_uverbs_attr attrs[ 1 ];
};
typedef struct fd_uverbs_destroy_uar_req fd_uverbs_destroy_uar_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_destroy_uar_req_t)==40UL, uverbs_destroy_uar_req_sz );

struct fd_uverbs_create_comp_channel_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
};
typedef struct fd_uverbs_create_comp_channel_req fd_uverbs_create_comp_channel_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_create_comp_channel_req_t)==16UL, uverbs_create_comp_channel_req_sz );

struct fd_uverbs_create_cq_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
  ulong                    user_handle;
  uint                     cqe;
  uint                     comp_vector;
  int                      comp_channel;
  uint                     reserved;
  /* mlx5_ib_create_cq gained uar_page_index in Linux 5.7 */
  union {
    struct mlx5_ib_create_cq fields;
    struct {
      uchar  prefix[ 24 ];
      ushort uar_page_index;
    } uar;
  } mlx5;
};
typedef struct fd_uverbs_create_cq_req fd_uverbs_create_cq_req_t;

struct fd_uverbs_create_cq_resp {
  uint                          cq_handle;
  uint                          cqe;
  struct mlx5_ib_create_cq_resp mlx5;
};
typedef struct fd_uverbs_create_cq_resp fd_uverbs_create_cq_resp_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_create_cq_resp_t)==16UL, uverbs_create_cq_resp_sz );

struct fd_uverbs_destroy_cq_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
  uint                     cq_handle;
  uint                     reserved;
};
typedef struct fd_uverbs_destroy_cq_req fd_uverbs_destroy_cq_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_destroy_cq_req_t)==24UL, uverbs_destroy_cq_req_sz );

struct fd_uverbs_create_tx_qp_req {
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
  struct mlx5_ib_create_qp mlx5;
};
typedef struct fd_uverbs_create_tx_qp_req fd_uverbs_create_tx_qp_req_t;

struct fd_uverbs_create_tx_qp_resp {
  struct ib_uverbs_create_qp_resp core;
  struct mlx5_ib_create_qp_resp   mlx5;
};
typedef struct fd_uverbs_create_tx_qp_resp fd_uverbs_create_tx_qp_resp_t;

struct fd_uverbs_modify_qp_req {
  struct ib_uverbs_cmd_hdr   hdr;
  struct ib_uverbs_modify_qp core;
};
typedef struct fd_uverbs_modify_qp_req fd_uverbs_modify_qp_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_modify_qp_req_t)==120UL, uverbs_modify_qp_req_sz );

struct fd_uverbs_create_rwq_req {
  fd_uverbs_ex_hdr_t            hdr;
  struct ib_uverbs_ex_create_wq core;
  struct mlx5_ib_create_wq      mlx5;
};
typedef struct fd_uverbs_create_rwq_req fd_uverbs_create_rwq_req_t;

struct fd_uverbs_create_rwq_resp {
  struct ib_uverbs_ex_create_wq_resp core;
  struct mlx5_ib_create_wq_resp      mlx5;
};
typedef struct fd_uverbs_create_rwq_resp fd_uverbs_create_rwq_resp_t;

struct fd_uverbs_modify_rwq_req {
  fd_uverbs_ex_hdr_t            hdr;
  struct ib_uverbs_ex_modify_wq core;
  struct mlx5_ib_modify_wq      mlx5;
};
typedef struct fd_uverbs_modify_rwq_req fd_uverbs_modify_rwq_req_t;

struct fd_uverbs_create_rwq_ind_table_req {
  fd_uverbs_ex_hdr_t hdr;
  uint               comp_mask;
  uint               log_ind_tbl_size;
  uint               wq_handles[];
};
typedef struct fd_uverbs_create_rwq_ind_table_req fd_uverbs_create_rwq_ind_table_req_t;

struct fd_uverbs_create_rss_qp_req {
  fd_uverbs_ex_hdr_t                 hdr;
  struct ib_uverbs_ex_create_qp      core;
  struct mlx5_ib_create_qp_rss       mlx5;
};
typedef struct fd_uverbs_create_rss_qp_req fd_uverbs_create_rss_qp_req_t;

struct fd_uverbs_create_rss_qp_resp {
  struct ib_uverbs_ex_create_qp_resp core;
  struct mlx5_ib_create_qp_resp      mlx5;
};
typedef struct fd_uverbs_create_rss_qp_resp fd_uverbs_create_rss_qp_resp_t;

struct fd_uverbs_create_udp_flow_req {
  fd_uverbs_ex_hdr_t                 hdr;
  uint                               comp_mask;
  uint                               qp_handle;
  uint                               type;
  ushort                             size;
  ushort                             priority;
  uchar                              num_of_specs;
  uchar                              reserved[2];
  uchar                              port;
  uint                               flags;
  struct ib_uverbs_flow_spec_eth     eth;
  struct ib_uverbs_flow_spec_ipv4    ipv4;
  struct ib_uverbs_flow_spec_tcp_udp udp;
  uint                               mlx5_ncounters_data;
  uint                               mlx5_reserved;
};
typedef struct fd_uverbs_create_udp_flow_req fd_uverbs_create_udp_flow_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_create_udp_flow_req_t)==144UL, uverbs_create_udp_flow_req_sz );

struct fd_uverbs_create_gre_flow_req {
  fd_uverbs_ex_hdr_t                 hdr;
  uint                               comp_mask;
  uint                               qp_handle;
  uint                               type;
  ushort                             size;
  ushort                             priority;
  uchar                              num_of_specs;
  uchar                              reserved[2];
  uchar                              port;
  uint                               flags;
  struct ib_uverbs_flow_spec_eth     eth;
  struct ib_uverbs_flow_spec_ipv4    outer_ipv4;
  struct ib_uverbs_flow_spec_gre     gre;
  struct ib_uverbs_flow_spec_ipv4    inner_ipv4;
  struct ib_uverbs_flow_spec_tcp_udp inner_udp;
  uint                               mlx5_ncounters_data;
  uint                               mlx5_reserved;
};
typedef struct fd_uverbs_create_gre_flow_req fd_uverbs_create_gre_flow_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_create_gre_flow_req_t)==200UL, uverbs_create_gre_flow_req_sz );

#define FD_RDMA_PATH_MAX (256UL)

#define FD_MLX5_FLOW_SPEC_ETH   (0x20U)  /* IB_FLOW_SPEC_ETH */
#define FD_MLX5_FLOW_SPEC_IPV4  (0x30U)  /* IB_FLOW_SPEC_IPV4 */
#define FD_MLX5_FLOW_SPEC_UDP   (0x41U)  /* IB_FLOW_SPEC_UDP */
#define FD_MLX5_FLOW_SPEC_GRE   (0x51U)  /* IB_FLOW_SPEC_GRE */
#define FD_MLX5_FLOW_SPEC_INNER (0x100U) /* IB_FLOW_SPEC_INNER */

/* fd_rdma_* helpers discover and inspect the selected Linux RDMA device */
static int
fd_rdma_read_text( char const * path,
                   char *       buf,
                   ulong        buf_sz ) {
  FD_TEST( buf_sz>1UL );

  int text_fd = open( path, O_RDONLY | O_CLOEXEC );
  if( FD_UNLIKELY( text_fd<0 ) ) return -1;

  long read_sz = read( text_fd, buf, buf_sz );
  int  err     = 0;
  if( FD_UNLIKELY( read_sz<0L ) )                  err = errno;
  else if( FD_UNLIKELY( (ulong)read_sz==buf_sz ) ) err = EOVERFLOW;
  if( FD_UNLIKELY( close( text_fd ) && !err ) )    err = errno;
  if( FD_UNLIKELY( err ) ) {
    errno = err;
    return -1;
  }

  ulong text_sz = (ulong)read_sz;
  while( text_sz && fd_isspace( (int)(uchar)buf[ text_sz-1UL ] ) ) text_sz--;
  if( FD_UNLIKELY( !text_sz ) ) {
    errno = EPROTO;
    return -1;
  }
  buf[ text_sz ] = '\0';
  return 0;
}

static int
fd_rdma_read_uint( char const * path,
                   uint *       value ) {
  char buf[ 32 ];
  if( FD_UNLIKELY( fd_rdma_read_text( path, buf, sizeof(buf) ) ) ) return -1;

  char * end;
  ulong parsed_value = strtoul( buf, &end, 10 );
  if( FD_UNLIKELY( *end || parsed_value>UINT_MAX ) ) {
    errno = EPROTO;
    return -1;
  }
  *value = (uint)parsed_value;
  return 0;
}

static int
fd_rdma_name_valid( char const * name,
                    ulong        name_max ) {
  if( FD_UNLIKELY( !name || !name[0] ) ) return 0;
  if( FD_UNLIKELY( name[0]=='.' && (!name[1] || (name[1]=='.' && !name[2])) ) ) return 0;
  for( ulong i=0UL; i<name_max; i++ ) {
    uchar c = (uchar)name[ i ];
    if( !c ) return 1;
    if( !((c>=(uchar)'a' && c<=(uchar)'z') ||
          (c>=(uchar)'A' && c<=(uchar)'Z') ||
          (c>=(uchar)'0' && c<=(uchar)'9') ||
          c==(uchar)'_' || c==(uchar)'-' || c==(uchar)'.') ) return 0;
  }
  return 0;
}

/* fd_uverbs_* helpers build and submit Linux uverbs commands */
static int
fd_uverbs_name_valid( char const * name ) {
  ulong name_sz = strnlen( name, FD_UVERBS_NAME_MAX );
  if( name_sz==FD_UVERBS_NAME_MAX || name_sz==6UL || strncmp( name, "uverbs", 6UL ) ) return 0;
  for( char const * digit_cur=name+6; *digit_cur; digit_cur++ )
    if( *digit_cur<'0' || *digit_cur>'9' ) return 0;
  return 1;
}

static int
fd_uverbs_resolve( char         uverbs_name[ FD_UVERBS_NAME_MAX ],
                   char const * rdma_name ) {
  if( FD_UNLIKELY( !fd_rdma_name_valid( rdma_name, FD_MLX5_RDMA_NAME_MAX ) ) ) {
    errno = EINVAL;
    return -1;
  }

  DIR * uverbs_dir = opendir( "/sys/class/infiniband_verbs" );
  if( FD_UNLIKELY( !uverbs_dir ) ) return -1;

  char matched_uverbs_name[ FD_UVERBS_NAME_MAX ];
  int  err;
  for(;;) {
    errno = 0;
    struct dirent * uverbs_entry = readdir( uverbs_dir );
    if( !uverbs_entry ) {
      err = errno ? errno : ENODEV;
      break;
    }
    if( !fd_uverbs_name_valid( uverbs_entry->d_name ) ) continue;

    char path[ FD_RDMA_PATH_MAX ];
    char entry_rdma_name[ FD_MLX5_RDMA_NAME_MAX ];
    FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL,
                                   "/sys/class/infiniband_verbs/%s/ibdev", uverbs_entry->d_name ) );
    if( FD_UNLIKELY( fd_rdma_read_text( path, entry_rdma_name, sizeof(entry_rdma_name) ) ) ) {
      err = errno;
      break;
    }
    if( strcmp( entry_rdma_name, rdma_name ) ) continue;

    ulong name_sz = strlen( uverbs_entry->d_name );
    fd_memcpy( matched_uverbs_name, uverbs_entry->d_name, name_sz+1UL );
    err = 0;
    break;
  }
  closedir( uverbs_dir );
  if( FD_UNLIKELY( err ) ) {
    errno = err;
    return -1;
  }

  char path[ FD_RDMA_PATH_MAX ];
  uint core_abi;
  uint provider_abi;
  if( FD_UNLIKELY( fd_rdma_read_uint( "/sys/class/infiniband_verbs/abi_version", &core_abi ) ) ) return -1;
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL,
                                 "/sys/class/infiniband_verbs/%s/abi_version", matched_uverbs_name ) );
  if( FD_UNLIKELY( fd_rdma_read_uint( path, &provider_abi ) ) ) return -1;
  if( FD_UNLIKELY( core_abi!=IB_USER_VERBS_ABI_VERSION ||
                   provider_abi!=MLX5_IB_UVERBS_ABI_VERSION ) ) {
    FD_LOG_WARNING(( "mlx5 uverbs ABI mismatch (core %u, expected %u, provider %u, expected %u)",
                     core_abi, (uint)IB_USER_VERBS_ABI_VERSION,
                     provider_abi, (uint)MLX5_IB_UVERBS_ABI_VERSION ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  fd_memcpy( uverbs_name, matched_uverbs_name, strlen(matched_uverbs_name)+1UL );
  return 0;
}

static int
fd_uverbs_init_cmd_hdr( struct ib_uverbs_cmd_hdr * hdr,
                        uint                       command,
                        ulong                      request_sz,
                        ulong                      response_sz ) {
  if( FD_UNLIKELY( !hdr || command>IB_USER_VERBS_CMD_COMMAND_MASK || request_sz<sizeof(*hdr) ) ) return -1;

  hdr->command   = command;
  hdr->in_words  = (ushort)(request_sz / 4UL);
  hdr->out_words = (ushort)(response_sz / 4UL);
  return 0;
}

static int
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
                   response_sz<core_response_sz || (response_sz && !response) ) ) return -1;

  hdr->cmd.command           = IB_USER_VERBS_CMD_FLAG_EXTENDED | command;
  hdr->cmd.in_words          = (ushort)((core_request_sz-hdr_sz) / 8UL);
  hdr->cmd.out_words         = (ushort)(core_response_sz / 8UL);
  hdr->ex.provider_in_words  = (ushort)((request_sz-core_request_sz) / 8UL);
  hdr->ex.provider_out_words = (ushort)((response_sz-core_response_sz) / 8UL);
  hdr->ex.response           = (ulong)response;
  hdr->ex.cmd_hdr_reserved   = 0U;
  return 0;
}

static int
fd_uverbs_write_cmd( int          cmd_fd,
                     void const * req,
                     ulong        req_sz ) {
  ssize_t write_sz = write( cmd_fd, req, req_sz );
  if( FD_UNLIKELY( write_sz<0 ) ) return -1;
  if( FD_UNLIKELY( (ulong)write_sz!=req_sz ) ) {
    errno = EPROTO;
    return -1;
  }
  return 0;
}

static int
fd_uverbs_get_context( fd_uverbs_ctx_t * ctx,
                       fd_mlx5_caps_t *  caps ) {
  fd_uverbs_get_context_req_t req [1];
  fd_uverbs_get_context_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response                    = (ulong)resp;
  req->mlx5.total_num_bfregs       = 16U;
  req->mlx5.num_low_latency_bfregs = 4U;
  req->mlx5.max_cqe_version        = 1U;
  req->mlx5.lib_caps               = MLX5_LIB_CAP_4K_UAR | MLX5_LIB_CAP_DYN_UAR;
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

  ulong const uar_resp_sz = offsetof( struct mlx5_ib_alloc_ucontext_resp, num_uars_per_page )+
                            sizeof(resp->mlx5.num_uars_per_page);
  if( FD_UNLIKELY( resp->mlx5.response_length<uar_resp_sz                              ||
                   resp->mlx5.cqe_version>1U                                           ||
                   resp->mlx5.max_sq_desc_sz<sizeof(fd_mlx5_sq_wqe_t)                  ||
                   resp->mlx5.max_rq_desc_sz<sizeof(fd_mlx5_rq_wqe_t)                  ||
                   resp->mlx5.log_uar_size!=(uint)fd_ulong_find_lsb( FD_MLX5_PAGE_SZ ) ||
                   resp->mlx5.num_uars_per_page!=1U                                    ||
                   resp->mlx5.tot_bfregs ) ) {
    FD_LOG_WARNING(( "unsupported mlx5 context capabilities (response length %u, CQE version %u, "
                     "max SQ descriptor %u, max RQ descriptor %u, log UAR size %u, UARs per page %u, "
                     "legacy BF registers %u)",
                     resp->mlx5.response_length, (uint)resp->mlx5.cqe_version,
                     (uint)resp->mlx5.max_sq_desc_sz, (uint)resp->mlx5.max_rq_desc_sz,
                     resp->mlx5.log_uar_size, resp->mlx5.num_uars_per_page, resp->mlx5.tot_bfregs ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  caps->max_send_wqe = resp->mlx5.max_send_wqebb;
  caps->max_recv_wr  = resp->mlx5.max_recv_wr;
  switch( resp->mlx5.eth_min_inline ) {
  case MLX5_USER_INLINE_MODE_NONE: caps->eth_min_inline_hdr_sz = 0U;                        break;
  case MLX5_USER_INLINE_MODE_L2:   caps->eth_min_inline_hdr_sz = FD_MLX5_ETH_INLINE_HDR_SZ; break;
  default:
    FD_LOG_WARNING(( "unsupported mlx5 minimum inline mode %u", (uint)resp->mlx5.eth_min_inline ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  return 0;
}

static int
fd_uverbs_query_device( fd_uverbs_ctx_t * ctx,
                        fd_mlx5_caps_t *  caps ) {
  fd_uverbs_query_device_req_t  req [1];
  fd_uverbs_query_device_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_QUERY_DEVICE,
                                   sizeof(req), sizeof(req), resp,
                                   sizeof(resp->core), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;

  struct ib_uverbs_query_device_resp const * core = &resp->core.base;
  caps->max_mr_size = core->max_mr_size;
  caps->max_cqe     = core->max_cqe;
  if( FD_UNLIKELY( resp->core.response_length<sizeof(*core) ||
                   !caps->max_mr_size                       ||
                   !core->max_qp_wr                         ||
                   !core->max_sge                           ||
                   !caps->max_cqe                           ||
                   core->phys_port_cnt<ctx->port_num ) ) {
    FD_LOG_WARNING(( "unsupported mlx5 device capabilities (max MR size %lu, max QP WRs %u, max SGEs %u, "
                     "max CQEs %u, physical ports %u, requested port %u)",
                     caps->max_mr_size, core->max_qp_wr, core->max_sge, caps->max_cqe,
                     (uint)core->phys_port_cnt, ctx->port_num ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  ulong const rss_caps_sz = offsetof( struct ib_uverbs_ex_query_device_resp, rss_caps )+
                            sizeof(resp->core.rss_caps);
  if( FD_UNLIKELY( resp->core.response_length<rss_caps_sz ) ) {
    FD_LOG_WARNING(( "mlx5 device query did not return RSS capabilities (response length %u, required %lu)",
                     resp->core.response_length, rss_caps_sz ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  if( FD_UNLIKELY( resp->core.rss_caps.max_rwq_indirection_table_size<FD_MLX5_INDIRECTION_COUNT ) ) {
    FD_LOG_WARNING(( "mlx5 RSS indirection table requires %lu entries, device supports only %u",
                     FD_MLX5_INDIRECTION_COUNT, resp->core.rss_caps.max_rwq_indirection_table_size ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  ulong const tunnel_caps_sz = offsetof( struct mlx5_ib_query_device_resp, tunnel_offloads_caps )+
                               sizeof(resp->mlx5.tunnel_offloads_caps);
  ulong const required_hash_fields = FD_MLX5_RX_HASH_IPV4_UDP | FD_MLX5_RX_HASH_INNER;

  if( FD_UNLIKELY( resp->mlx5.response_length<tunnel_caps_sz                                              ||
                   !(resp->mlx5.rss_caps.rx_hash_function & FD_MLX5_RX_HASH_FUNC_TOEPLITZ)                ||
                   (resp->mlx5.rss_caps.rx_hash_fields_mask & required_hash_fields)!=required_hash_fields ||
                   !(resp->mlx5.tunnel_offloads_caps & FD_MLX5_TUNNEL_OFFLOADS_GRE) ) ) {
    FD_LOG_WARNING(( "unsupported mlx5 GRE RSS capabilities (response length %u, hash functions %#x, "
                     "hash fields %#lx, tunnel offloads %#x)",
                     resp->mlx5.response_length, (uint)resp->mlx5.rss_caps.rx_hash_function,
                     (ulong)resp->mlx5.rss_caps.rx_hash_fields_mask, resp->mlx5.tunnel_offloads_caps ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  return 0;
}

static int
fd_uverbs_query_port( fd_uverbs_ctx_t * ctx ) {
  fd_uverbs_query_port_req_t       req [1];
  struct ib_uverbs_query_port_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response = (ulong)resp;
  req->port_num = (uchar)ctx->port_num;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_QUERY_PORT,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;

  if( FD_UNLIKELY( resp->link_layer!=FD_MLX5_LINK_LAYER_ETHERNET ) ) {
    FD_LOG_WARNING(( "unsupported mlx5 link layer %u, expected Ethernet (%u)",
                     (uint)resp->link_layer, FD_MLX5_LINK_LAYER_ETHERNET ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  return 0;
}

static fd_uverbs_ctx_t *
fd_uverbs_open_context( fd_uverbs_ctx_t * ctx,
                        fd_mlx5_caps_t *  caps,
                        char const *      rdma_name,
                        uint              port_num ) {
  fd_memset( ctx, 0, sizeof(*ctx) );
  fd_memset( caps, 0, sizeof(*caps) );
  ctx->cmd_fd   = -1;
  ctx->async_fd = -1;
  if( FD_UNLIKELY( !port_num || port_num>(uint)UCHAR_MAX ) ) {
    errno = EINVAL;
    return NULL;
  }
  ctx->port_num = port_num;

  char uverbs_name[ FD_UVERBS_NAME_MAX ];
  if( FD_UNLIKELY( fd_uverbs_resolve( uverbs_name, rdma_name ) ) ) return NULL;

  char path[ FD_RDMA_PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/dev/infiniband/%s", uverbs_name ) );
  ctx->cmd_fd = open( path, O_RDWR | O_CLOEXEC );
  if( FD_UNLIKELY( ctx->cmd_fd<0 ) ) return NULL;

  struct stat cmd_fd_stat;
  if( FD_UNLIKELY( fstat( ctx->cmd_fd, &cmd_fd_stat ) ) ) return NULL;
  if( FD_UNLIKELY( !S_ISCHR( cmd_fd_stat.st_mode ) ) ) {
    errno = ENODEV;
    return NULL;
  }

  if( FD_UNLIKELY( fd_uverbs_get_context( ctx, caps )  ||
                   fd_uverbs_query_device( ctx, caps ) ||
                   fd_uverbs_query_port( ctx ) ) ) return NULL;
  return ctx;
}

static fd_mlx5_pd_t *
fd_uverbs_alloc_pd( fd_mlx5_pd_t *      pd,
                    fd_uverbs_ctx_t *   ctx ) {
  if( FD_UNLIKELY( !pd ) ) {
    errno = EINVAL;
    return NULL;
  }
  fd_memset( pd, 0, sizeof(*pd) );
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 ) ) {
    errno = EINVAL;
    return NULL;
  }

  fd_uverbs_alloc_pd_req_t  req [1];
  fd_uverbs_alloc_pd_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );
  req->response = (ulong)resp;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_ALLOC_PD,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  pd->ctx    = ctx;
  pd->handle = resp->pd_handle;
  return pd;
}

static uint *
fd_uverbs_register_mr( uint *         lkey,
                       fd_mlx5_pd_t * pd,
                       void *         memory,
                       ulong          memory_sz,
                       ulong          iova,
                       ulong          max_mr_size ) {
  ulong memory_addr = (ulong)memory;
  if( FD_UNLIKELY( !memory || !memory_sz || memory_sz>ULONG_MAX-memory_addr || memory_sz>ULONG_MAX-iova ||
                   memory_sz>max_mr_size ||
                   (memory_addr & (FD_MLX5_PAGE_SZ-1UL))!=(iova & (FD_MLX5_PAGE_SZ-1UL)) ) ) {
    errno = EINVAL;
    return NULL;
  }

  fd_uverbs_reg_mr_req_t  req [1];
  fd_uverbs_reg_mr_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );
  req->response     = (ulong)resp;
  req->start        = memory_addr;
  req->length       = memory_sz;
  req->hca_va       = iova;
  req->pd_handle    = pd->handle;
  req->access_flags = IB_UVERBS_ACCESS_LOCAL_WRITE;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_REG_MR,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( pd->ctx->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  *lkey = resp->lkey;
  return lkey;
}

static void
fd_uverbs_init_ioctl_attr( struct ib_uverbs_attr * attr,
                           ushort                  attr_id,
                           ushort                  len,
                           ulong                   data ) {
  fd_memset( attr, 0, sizeof(*attr) );
  attr->attr_id = attr_id;
  attr->len     = len;
  attr->flags   = UVERBS_ATTR_F_MANDATORY;
  attr->data    = data;
}

static int
fd_uverbs_destroy_uar( fd_uverbs_ctx_t * ctx,
                       uint              handle ) {
  fd_uverbs_destroy_uar_req_t req[1];
  fd_memset( req, 0, sizeof(req) );
  req->hdr.length    = (ushort)sizeof(req);
  req->hdr.object_id = MLX5_IB_OBJECT_UAR;
  req->hdr.method_id = MLX5_IB_METHOD_UAR_OBJ_DESTROY;
  req->hdr.num_attrs = 1U;
  req->hdr.driver_id = RDMA_DRIVER_MLX5;
  fd_uverbs_init_ioctl_attr( req->attrs, MLX5_IB_ATTR_UAR_OBJ_DESTROY_HANDLE, 0U, handle );

  return (int)syscall( SYS_ioctl, ctx->cmd_fd, RDMA_VERBS_IOCTL, &req->hdr );
}

static ulong *
fd_uverbs_alloc_uar( fd_uverbs_ctx_t * ctx,
                     uint *            page_id,
                     ulong *           mmap_offset_out ) {
  fd_uverbs_alloc_uar_req_t req[1];
  fd_memset( req, 0, sizeof(req) );
  req->hdr.length    = (ushort)sizeof(req);
  req->hdr.object_id = MLX5_IB_OBJECT_UAR;
  req->hdr.method_id = MLX5_IB_METHOD_UAR_OBJ_ALLOC;
  req->hdr.num_attrs = 5U;
  req->hdr.driver_id = RDMA_DRIVER_MLX5;

  ulong mmap_offset = 0UL;
  uint  mmap_sz     = 0U;
  uint  uar_page_id = 0U;
  fd_uverbs_init_ioctl_attr( req->attrs+0, MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE,      0U, 0UL );
  fd_uverbs_init_ioctl_attr( req->attrs+1, MLX5_IB_ATTR_UAR_OBJ_ALLOC_TYPE,        8U, MLX5_IB_UAPI_UAR_ALLOC_TYPE_NC );
  fd_uverbs_init_ioctl_attr( req->attrs+2, MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET, 8U, (ulong)&mmap_offset );
  fd_uverbs_init_ioctl_attr( req->attrs+3, MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH, 4U, (ulong)&mmap_sz );
  fd_uverbs_init_ioctl_attr( req->attrs+4, MLX5_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID,     4U, (ulong)&uar_page_id );

  if( FD_UNLIKELY( syscall( SYS_ioctl, ctx->cmd_fd, RDMA_VERBS_IOCTL, &req->hdr ) ) ) return NULL;

  ulong handle_raw = req->attrs[0].data;
  if( FD_UNLIKELY( handle_raw>UINT_MAX || mmap_sz!=FD_MLX5_PAGE_SZ ||
                   (mmap_offset & (FD_MLX5_PAGE_SZ-1UL)) || mmap_offset>(ulong)LONG_MAX ) ) {
    FD_LOG_WARNING(( "invalid mlx5 UAR response (handle %lu, mapping size %u, mapping offset %#lx)",
                     handle_raw, mmap_sz, mmap_offset ));
    if( handle_raw<=UINT_MAX ) fd_uverbs_destroy_uar( ctx, (uint)handle_raw );
    errno = EPROTO;
    return NULL;
  }

  *page_id         = uar_page_id;
  *mmap_offset_out = mmap_offset;
  return mmap_offset_out;
}

volatile uchar *
fd_uverbs_map_uar( fd_uverbs_ctx_t * ctx,
                   ulong             mmap_offset ) {
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 ||
                   (mmap_offset & (FD_MLX5_PAGE_SZ-1UL)) || mmap_offset>(ulong)LONG_MAX ) ) {
    errno = EINVAL;
    return NULL;
  }
  void * uar_mapping = mmap( NULL, FD_MLX5_PAGE_SZ, PROT_WRITE, MAP_SHARED,
                             ctx->cmd_fd, (off_t)mmap_offset );
  if( FD_UNLIKELY( uar_mapping==MAP_FAILED ) ) return NULL;
  return (volatile uchar *)uar_mapping;
}

static int
fd_uverbs_create_comp_channel( fd_uverbs_ctx_t * ctx ) {
  fd_uverbs_create_comp_channel_req_t       req [1];
  struct ib_uverbs_create_comp_channel_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response = (ulong)resp;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;
  return (int)resp->fd;
}

static uint *
fd_uverbs_create_cq( uint *            handle,
                     fd_uverbs_ctx_t * ctx,
                     fd_mlx5_cq_t *    cq,
                     int               comp_channel_fd,
                     uint              page_id,
                     uint              max_cqe ) {
  if( FD_UNLIKELY( !handle ) ) {
    errno = EINVAL;
    return NULL;
  }
  *handle = 0U;
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 || !cq || !cq->entries || !cq->control ||
                   !fd_uint_is_pow2( cq->depth ) || cq->depth-1U>max_cqe || page_id>(uint)USHRT_MAX ) ) {
    errno = EINVAL;
    return NULL;
  }

  fd_uverbs_create_cq_req_t  req [1];
  fd_uverbs_create_cq_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response                = (ulong)resp;
  req->user_handle             = (ulong)cq;
  req->cqe                     = cq->depth-1U;
  req->comp_channel            = comp_channel_fd;
  req->mlx5.fields.buf_addr    = (ulong)cq->entries;
  req->mlx5.fields.db_addr     = (ulong)cq->control;
  req->mlx5.fields.cqe_size    = sizeof(fd_mlx5_cqe_t);
  req->mlx5.fields.flags       = MLX5_IB_CREATE_CQ_FLAGS_UAR_PAGE_INDEX;
  req->mlx5.uar.uar_page_index = (ushort)page_id;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_CREATE_CQ,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return NULL;
  if( FD_UNLIKELY( resp->cqe!=cq->depth-1U ) ) {
    fd_uverbs_destroy_cq_req_t       destroy[1];
    struct ib_uverbs_destroy_cq_resp destroy_resp[1];
    fd_memset( destroy,      0, sizeof(destroy)      );
    fd_memset( destroy_resp, 0, sizeof(destroy_resp) );

    destroy->response  = (ulong)destroy_resp;
    destroy->cq_handle = resp->cq_handle;
    FD_TEST( !fd_uverbs_init_cmd_hdr( &destroy->hdr, IB_USER_VERBS_CMD_DESTROY_CQ,
                                      sizeof(destroy), sizeof(destroy_resp) ) );
    fd_uverbs_write_cmd( ctx->cmd_fd, destroy, sizeof(destroy) );
    FD_LOG_WARNING(( "invalid mlx5 CQ response (CQEs %u, requested %u)", resp->cqe, cq->depth-1U ));
    errno = EPROTO;
    return NULL;
  }

  cq->cqn = resp->mlx5.cqn;
  *handle = resp->cq_handle;
  return handle;
}

static int
fd_uverbs_modify_qp( fd_uverbs_ctx_t * uverbs,
                     fd_mlx5_tx_qp_t * tx_qp,
                     uint              state ) {
  fd_uverbs_modify_qp_req_t req[1];
  fd_memset( req, 0, sizeof(req) );
  req->core.qp_handle = tx_qp->handle;
  req->core.attr_mask = FD_MLX5_QP_ATTR_STATE;
  req->core.qp_state  = (uchar)state;
  if( state==FD_MLX5_QPS_INIT ) {
    req->core.attr_mask |= FD_MLX5_QP_ATTR_PORT;
    req->core.port_num   = (uchar)uverbs->port_num;
  }
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_MODIFY_QP,
                                    sizeof(req), 0UL ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return -1;
  return 0;
}

static fd_mlx5_tx_qp_t *
fd_uverbs_create_tx_qp( fd_uverbs_ctx_t * uverbs,
                        fd_mlx5_tx_qp_t * tx_qp,
                        fd_mlx5_pd_t *    pd,
                        uint              tx_cq_handle,
                        uint              uar_page_id ) {
  if( FD_UNLIKELY( !uverbs || !tx_qp || !tx_qp->sq ||
                   !tx_qp->control || !pd || pd->ctx!=uverbs ) ) {
    errno = EINVAL;
    return NULL;
  }

  fd_uverbs_create_tx_qp_req_t  req [1];
  fd_uverbs_create_tx_qp_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response          = (ulong)resp;
  req->user_handle       = (ulong)tx_qp;
  req->pd_handle         = pd->handle;
  req->send_cq_handle    = tx_cq_handle;
  /* Linux requires both CQ handles even when max_recv_wr is zero. */
  req->recv_cq_handle    = tx_cq_handle;
  req->max_send_wr       = tx_qp->depth;
  req->max_send_sge      = 1U;
  req->qp_type           = IB_UVERBS_QPT_RAW_PACKET;
  req->mlx5.db_addr      = (ulong)tx_qp->control;
  req->mlx5.sq_wqe_count = tx_qp->depth;
  req->mlx5.flags        = MLX5_QP_FLAG_UAR_PAGE_INDEX;
  req->mlx5.uidx         = 0U;
  req->mlx5.bfreg_index  = uar_page_id;
  req->mlx5.sq_buf_addr  = (ulong)tx_qp->sq;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_CREATE_QP,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  if( FD_UNLIKELY( resp->core.max_send_wr<tx_qp->depth    ||
                   resp->core.max_recv_wr                 ||
                   resp->core.max_send_sge<1U             ||
                   resp->core.max_recv_sge                ||
                   resp->core.qpn>0xffffffU ) ) {
    FD_LOG_WARNING(( "invalid mlx5 QP response (max send WRs %u, max receive WRs %u, max send SGEs %u, "
                     "max receive SGEs %u, QPN %u)",
                     resp->core.max_send_wr, resp->core.max_recv_wr, resp->core.max_send_sge,
                     resp->core.max_recv_sge, resp->core.qpn ));
    errno = EPROTO;
    return NULL;
  }

  tx_qp->handle = resp->core.qp_handle;
  tx_qp->qpn    = resp->core.qpn;
  return tx_qp;
}

static fd_mlx5_tx_qp_t *
fd_uverbs_start_tx_qp( fd_uverbs_ctx_t * uverbs,
                       fd_mlx5_tx_qp_t * tx_qp ) {
  if( FD_UNLIKELY( fd_uverbs_modify_qp( uverbs, tx_qp, FD_MLX5_QPS_INIT ) ||
                   fd_uverbs_modify_qp( uverbs, tx_qp, FD_MLX5_QPS_RTR  ) ||
                   fd_uverbs_modify_qp( uverbs, tx_qp, FD_MLX5_QPS_RTS  ) ) ) return NULL;
  return tx_qp;
}

static fd_mlx5_rwq_t *
fd_uverbs_create_rwq( fd_uverbs_ctx_t * uverbs,
                      fd_mlx5_rwq_t *   rwq,
                      fd_mlx5_pd_t *    pd,
                      uint              rx_cq_handle ) {
  fd_uverbs_create_rwq_req_t  req [1];
  fd_uverbs_create_rwq_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->core.wq_type      = IB_UVERBS_WQT_RQ;
  req->core.user_handle  = (ulong)rwq;
  req->core.pd_handle    = pd->handle;
  req->core.cq_handle    = rx_cq_handle;
  req->core.max_wr       = rwq->depth;
  req->core.max_sge      = 1U;
  req->mlx5.buf_addr     = (ulong)rwq->rq;
  req->mlx5.db_addr      = (ulong)rwq->control;
  req->mlx5.rq_wqe_count = rwq->depth;
  req->mlx5.rq_wqe_shift = (uint)fd_ulong_find_lsb( sizeof(fd_mlx5_rq_wqe_t) );
  ulong const core_req_sz  = offsetof( fd_uverbs_create_rwq_req_t,  mlx5 );
  ulong const core_resp_sz = offsetof( fd_uverbs_create_rwq_resp_t, mlx5 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_WQ,
                                   core_req_sz, sizeof(req), resp,
                                   core_resp_sz, sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;
  if( FD_UNLIKELY( resp->core.max_wr<rwq->depth ||
                   resp->core.max_sge<1U        ||
                   resp->core.wqn>0xffffffU ) ) {
    FD_LOG_WARNING(( "invalid mlx5 receive WQ response (max WRs %u, max SGEs %u, WQN %u)",
                     resp->core.max_wr, resp->core.max_sge, resp->core.wqn ));
    errno = EPROTO;
    return NULL;
  }

  rwq->handle = resp->core.wq_handle;
  rwq->wqn    = resp->core.wqn;
  return rwq;
}

static fd_mlx5_rwq_t *
fd_uverbs_start_rwq( fd_uverbs_ctx_t * uverbs,
                     fd_mlx5_rwq_t *   rwq ) {
  fd_uverbs_modify_rwq_req_t req[1];
  fd_memset( req, 0, sizeof(req) );
  req->core.attr_mask     = FD_MLX5_WQ_ATTR_STATE | FD_MLX5_WQ_ATTR_CUR_STATE;
  req->core.wq_handle     = rwq->handle;
  req->core.wq_state      = FD_MLX5_WQS_RDY;
  req->core.curr_wq_state = FD_MLX5_WQS_RESET;
  ulong const core_req_sz = offsetof( fd_uverbs_modify_rwq_req_t, mlx5 );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_MODIFY_WQ,
                                   core_req_sz, sizeof(req), NULL, 0UL, 0UL ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  /* Explicitly disable CVLAN stripping. Some kernel configurations will
    still strip it anyway so we explicitly disable it so all providers
    follow the same software path. */
  fd_memset( req, 0, sizeof(req) );
  req->core.attr_mask     = FD_MLX5_WQ_ATTR_STATE | FD_MLX5_WQ_ATTR_CUR_STATE | FD_MLX5_WQ_ATTR_FLAGS;
  req->core.wq_handle     = rwq->handle;
  req->core.wq_state      = FD_MLX5_WQS_RDY;
  req->core.curr_wq_state = FD_MLX5_WQS_RDY;
  req->core.flags         = 0U;
  req->core.flags_mask    = FD_MLX5_WQ_FLAGS_CVLAN_STRIPPING;
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_MODIFY_WQ,
                                   core_req_sz, sizeof(req), NULL, 0UL, 0UL ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) {
    FD_LOG_WARNING(( "failed to disable mlx5 CVLAN stripping on WQ %u (%i-%s)",
                     rwq->wqn, errno, fd_io_strerror( errno ) ));
  }
  return rwq;
}

static uint *
fd_uverbs_create_rwq_ind_table( uint *                        handle,
                                fd_uverbs_ctx_t *             uverbs,
                                fd_mlx5_uverbs_tile_t const * tiles,
                                ulong                         tile_cnt ) {
  if( FD_UNLIKELY( 0==tile_cnt || tile_cnt>FD_MLX5_TILE_MAX ) ) {
    errno = EINVAL;
    return NULL;
  }

  ulong const req_sz = fd_ulong_align_up( sizeof(fd_uverbs_create_rwq_ind_table_req_t)+FD_MLX5_INDIRECTION_COUNT*sizeof(uint), 8UL );
  fd_uverbs_create_rwq_ind_table_req_t * req = aligned_alloc( 8UL, req_sz );
  if( FD_UNLIKELY( !req ) ) return NULL;
  struct ib_uverbs_ex_create_rwq_ind_table_resp resp[1];
  fd_memset( req,  0, req_sz );
  fd_memset( resp, 0, sizeof(resp) );
  req->log_ind_tbl_size = (uint)fd_ulong_find_lsb( FD_MLX5_INDIRECTION_COUNT );
  for( ulong i=0UL; i<FD_MLX5_INDIRECTION_COUNT; i++ ) req->wq_handles[ i ] = tiles[ i%tile_cnt ].rwq->handle;
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_RWQ_IND_TBL,
                                   req_sz, req_sz, resp,
                                   sizeof(resp), sizeof(resp) ) );
  int err = fd_uverbs_write_cmd( uverbs->cmd_fd, req, req_sz );
  int saved_errno = errno;
  free( req );
  if( FD_UNLIKELY( err ) ) {
    errno = saved_errno;
    return NULL;
  }
  *handle = resp->ind_tbl_handle;
  return handle;
}

static fd_mlx5_rss_qp_t *
fd_uverbs_create_rss_qp( fd_uverbs_ctx_t *  uverbs,
                         fd_mlx5_rss_qp_t * rss_qp,
                         fd_mlx5_pd_t *     pd,
                         uint               rwq_ind_table_handle,
                         ulong              hash_fields,
                         uint               flags ) {
  fd_uverbs_create_rss_qp_req_t  req [1];
  fd_uverbs_create_rss_qp_resp_t resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );
  req->core.user_handle         = (ulong)rss_qp;
  req->core.pd_handle           = pd->handle;
  req->core.qp_type             = IB_UVERBS_QPT_RAW_PACKET;
  req->core.comp_mask           = IB_UVERBS_CREATE_QP_MASK_IND_TABLE;
  req->core.rwq_ind_tbl_handle  = rwq_ind_table_handle;
  req->mlx5.rx_hash_fields_mask = hash_fields;
  req->mlx5.rx_hash_function    = FD_MLX5_RX_HASH_FUNC_TOEPLITZ;
  req->mlx5.rx_key_len          = FD_MLX5_RX_HASH_KEY_SZ;
  req->mlx5.flags               = flags;

  if( FD_UNLIKELY( !fd_rng_secure( req->mlx5.rx_hash_key, FD_MLX5_RX_HASH_KEY_SZ ) ) ) return NULL;

  ulong const core_req_sz  = offsetof( fd_uverbs_create_rss_qp_req_t,  mlx5 );
  ulong const core_resp_sz = offsetof( fd_uverbs_create_rss_qp_resp_t, mlx5 );

  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_QP,
                                   core_req_sz, sizeof(req), resp,
                                   core_resp_sz, sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return NULL;
  rss_qp->handle = resp->core.base.qp_handle;
  return rss_qp;
}

int
fd_uverbs_create_udp_flow( fd_uverbs_ctx_t *        uverbs,
                           fd_mlx5_rss_qp_t const * rss_qp,
                           uint                     dst_ip,
                           ushort                   dst_port ) {
  if( FD_UNLIKELY( !uverbs || uverbs->cmd_fd<0 || !rss_qp || !dst_port ||
                   !uverbs->port_num || uverbs->port_num>UCHAR_MAX ) ) {
    errno = EINVAL;
    return -1;
  }

  fd_uverbs_create_udp_flow_req_t   req [1];
  struct ib_uverbs_create_flow_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );
  ulong const core_req_sz = offsetof( fd_uverbs_create_udp_flow_req_t, mlx5_ncounters_data );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_FLOW,
                                   core_req_sz, sizeof(req), resp,
                                   sizeof(resp), sizeof(resp) ) );

  req->qp_handle           = rss_qp->handle;
  req->size                = sizeof(req->eth)+sizeof(req->ipv4)+sizeof(req->udp);
  req->num_of_specs        = 3U;
  req->port                = (uchar)uverbs->port_num;
  req->eth.type            = FD_MLX5_FLOW_SPEC_ETH;
  req->eth.size            = sizeof(req->eth);
  req->eth.val.ether_type  = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
  req->eth.mask.ether_type = USHORT_MAX;
  req->ipv4.type           = FD_MLX5_FLOW_SPEC_IPV4;
  req->ipv4.size           = sizeof(req->ipv4);
  req->ipv4.val.dst_ip     = dst_ip;
  req->ipv4.mask.dst_ip    = dst_ip ? UINT_MAX : 0U;
  req->udp.type            = FD_MLX5_FLOW_SPEC_UDP;
  req->udp.size            = sizeof(req->udp);
  req->udp.val.dst_port    = fd_ushort_bswap( dst_port );
  req->udp.mask.dst_port   = USHORT_MAX;

  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return -1;
  return 0;
}

int
fd_uverbs_create_gre_udp_flow( fd_uverbs_ctx_t *        uverbs,
                               fd_mlx5_rss_qp_t const * rss_qp,
                               uint                     inner_dst_ip,
                               ushort                   inner_dst_port ) {
  if( FD_UNLIKELY( !uverbs || uverbs->cmd_fd<0 || !rss_qp || !inner_dst_port ||
                   !uverbs->port_num || uverbs->port_num>UCHAR_MAX ) ) {
    errno = EINVAL;
    return -1;
  }

  fd_uverbs_create_gre_flow_req_t   req [1];
  struct ib_uverbs_create_flow_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );
  ulong const core_req_sz = offsetof( fd_uverbs_create_gre_flow_req_t, mlx5_ncounters_data );
  FD_TEST( !fd_uverbs_init_ex_hdr( &req->hdr, IB_USER_VERBS_EX_CMD_CREATE_FLOW,
                                   core_req_sz, sizeof(req), resp,
                                   sizeof(resp), sizeof(resp) ) );

  req->qp_handle    = rss_qp->handle;
  req->size         = sizeof(req->eth)+sizeof(req->outer_ipv4)+sizeof(req->gre)+
                      sizeof(req->inner_ipv4)+sizeof(req->inner_udp);
  req->num_of_specs = 5U;
  req->port         = (uchar)uverbs->port_num;
  req->eth = (struct ib_uverbs_flow_spec_eth) {
    .type = FD_MLX5_FLOW_SPEC_ETH,
    .size = sizeof(req->eth),
    .val  = { .ether_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .mask = { .ether_type = USHORT_MAX },
  };
  req->outer_ipv4 = (struct ib_uverbs_flow_spec_ipv4) {
    .type = FD_MLX5_FLOW_SPEC_IPV4,
    .size = sizeof(req->outer_ipv4),
    .val  = { .proto = FD_IP4_HDR_PROTOCOL_GRE },
    .mask = { .proto = UCHAR_MAX },
  };
  req->gre = (struct ib_uverbs_flow_spec_gre) {
    .type = FD_MLX5_FLOW_SPEC_GRE,
    .size = sizeof(req->gre),
    .val  = { .protocol = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .mask = { .protocol = USHORT_MAX },
  };
  req->inner_ipv4 = (struct ib_uverbs_flow_spec_ipv4) {
    .type = FD_MLX5_FLOW_SPEC_INNER | FD_MLX5_FLOW_SPEC_IPV4,
    .size = sizeof(req->inner_ipv4),
    .val  = { .dst_ip = inner_dst_ip, .proto = FD_IP4_HDR_PROTOCOL_UDP },
    .mask = { .dst_ip = inner_dst_ip ? UINT_MAX : 0U, .proto = UCHAR_MAX },
  };
  req->inner_udp = (struct ib_uverbs_flow_spec_tcp_udp) {
    .type = FD_MLX5_FLOW_SPEC_INNER | FD_MLX5_FLOW_SPEC_UDP,
    .size = sizeof(req->inner_udp),
    .val  = { .dst_port = fd_ushort_bswap( inner_dst_port ) },
    .mask = { .dst_port = USHORT_MAX },
  };

  if( FD_UNLIKELY( fd_uverbs_write_cmd( uverbs->cmd_fd, req, sizeof(req) ) ) ) return -1;
  return 0;
}

fd_mlx5_rss_qp_t *
fd_uverbs_init( fd_uverbs_ctx_t *       uverbs,
                fd_mlx5_uverbs_tile_t * tiles,
                ulong                   tile_cnt,
                fd_mlx5_rss_qp_t *      outer_rss_qp,
                fd_mlx5_rss_qp_t *      gre_rss_qp,
                char const *            rdma_name,
                uint                    port_num ) {
  if( FD_UNLIKELY( !uverbs || !tiles || 0==tile_cnt || tile_cnt>FD_MLX5_TILE_MAX || !outer_rss_qp || !gre_rss_qp ) ) {
    errno = EINVAL;
    return NULL;
  }
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    fd_mlx5_uverbs_tile_t const * tile = tiles+i;
    if( FD_UNLIKELY( !tile->rwq || !tile->tx_qp || !tile->lkey || !tile->packet_memory || !tile->packet_memory_sz ||
                     !tile->rwq->rq || !tile->rwq->control || tile->rwq->depth!=tile->rwq->rx_cq.depth ||
                     tile->tx_qp->depth!=tile->tx_qp->tx_cq.depth ) ) {
      errno = EINVAL;
      return NULL;
    }
  }

  fd_mlx5_caps_t caps[1];
  fd_mlx5_pd_t   pd[1];
  uint           rwq_ind_table_handle;
  if( FD_UNLIKELY( !fd_uverbs_open_context( uverbs, caps, rdma_name, port_num ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_uverbs_alloc_pd( pd, uverbs ) ) ) return NULL;

  for( ulong i=0UL; i<tile_cnt; i++ ) {
    fd_mlx5_uverbs_tile_t * tile = tiles+i;
    fd_mlx5_rwq_t *   rwq   = tile->rwq;
    fd_mlx5_tx_qp_t * tx_qp = tile->tx_qp;
    if( FD_UNLIKELY( !fd_uint_is_pow2( rwq->depth )      ||
                     !fd_uint_is_pow2( tx_qp->depth )    ||
                     rwq->depth>caps->max_recv_wr        ||
                     tx_qp->depth>caps->max_send_wqe     ||
                     rwq->depth-1U>caps->max_cqe         ||
                     tx_qp->depth-1U>caps->max_cqe ) ) {
      errno = EINVAL;
      return NULL;
    }

    int rx_comp_channel_fd = -1;
    if( tile->rx_comp_channel_fd ) {
      rx_comp_channel_fd = fd_uverbs_create_comp_channel( uverbs );
      if( FD_UNLIKELY( rx_comp_channel_fd<0 ) ) return NULL;
      *tile->rx_comp_channel_fd = rx_comp_channel_fd;
    }

    uint uar_page_id;
    uint rx_cq_handle;
    uint tx_cq_handle;
    if( FD_UNLIKELY( !fd_uverbs_alloc_uar( uverbs, &uar_page_id, &tx_qp->uar_mmap_offset )                                                       ||
                     !fd_uverbs_create_cq( &rx_cq_handle, uverbs, &rwq->rx_cq, rx_comp_channel_fd, uar_page_id, caps->max_cqe )                  ||
                     !fd_uverbs_create_cq( &tx_cq_handle, uverbs, &tx_qp->tx_cq, -1, uar_page_id, caps->max_cqe )                                ||
                     !fd_uverbs_register_mr( tile->lkey, pd, tile->packet_memory, tile->packet_memory_sz, tile->packet_iova, caps->max_mr_size ) ||
                     !fd_uverbs_create_tx_qp( uverbs, tx_qp, pd, tx_cq_handle, uar_page_id )                                                     ||
                     !fd_uverbs_start_tx_qp( uverbs, tx_qp )                                                                                     ||
                     !fd_uverbs_create_rwq( uverbs, rwq, pd, rx_cq_handle )                                                                      ||
                     !fd_uverbs_start_rwq( uverbs, rwq ) ) ) {
      return NULL;
    }
    tx_qp->tx_inline_hdr_sz = caps->eth_min_inline_hdr_sz;
  }

  if( FD_UNLIKELY( !fd_uverbs_create_rwq_ind_table( &rwq_ind_table_handle, uverbs, tiles, tile_cnt ) ||
                   !fd_uverbs_create_rss_qp( uverbs, outer_rss_qp, pd, rwq_ind_table_handle,
                                             FD_MLX5_RX_HASH_IPV4_UDP, 0U ) ||
                   !fd_uverbs_create_rss_qp( uverbs, gre_rss_qp, pd, rwq_ind_table_handle,
                                             FD_MLX5_RX_HASH_IPV4_UDP | FD_MLX5_RX_HASH_INNER,
                                             FD_MLX5_QP_TUNNEL_OFFLOADS ) ) ) return NULL;
  return outer_rss_qp;
}
