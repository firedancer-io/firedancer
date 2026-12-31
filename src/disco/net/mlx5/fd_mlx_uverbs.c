#define _GNU_SOURCE
#include "../fd_net_tile.h"
#include "fd_mlx_uverbs.h"
#include "../fd_linux_bond.h"
#include "../../../util/log/fd_log.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FD_MLX_LINK_LAYER_ETHERNET (2U)     /* IB_LINK_LAYER_ETHERNET */
#define FD_MLX_QP_ATTR_STATE       (1U)     /* IB_QP_STATE */
#define FD_MLX_QP_ATTR_PORT        (1U<<5)  /* IB_QP_PORT */
#define FD_UVERBS_NAME_MAX         (32UL)
#define FD_RDMA_PATH_MAX           (256UL)

/* Flat core uverbs request/response layouts (avoiding embedding kernel
   structs with trailing flexible arrays under ISO C17 -Wpedantic). */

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

struct fd_uverbs_create_comp_channel_req {
  struct ib_uverbs_cmd_hdr hdr;
  ulong                    response;
};
typedef struct fd_uverbs_create_comp_channel_req fd_uverbs_create_comp_channel_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_create_comp_channel_req_t)==16UL, uverbs_create_comp_channel_req_sz );

struct fd_uverbs_modify_qp_req {
  struct ib_uverbs_cmd_hdr hdr;
  struct ib_uverbs_qp_dest dest;
  struct ib_uverbs_qp_dest alt_dest;
  uint                     qp_handle;
  uint                     attr_mask;
  uint                     qkey;
  uint                     rq_psn;
  uint                     sq_psn;
  uint                     dest_qp_num;
  uint                     qp_access_flags;
  ushort                   pkey_index;
  ushort                   alt_pkey_index;
  uchar                    qp_state;
  uchar                    cur_qp_state;
  uchar                    path_mtu;
  uchar                    path_mig_state;
  uchar                    en_sqd_async_notify;
  uchar                    max_rd_atomic;
  uchar                    max_dest_rd_atomic;
  uchar                    min_rnr_timer;
  uchar                    port_num;
  uchar                    timeout;
  uchar                    retry_cnt;
  uchar                    rnr_retry;
  uchar                    alt_port_num;
  uchar                    alt_timeout;
  uchar                    reserved[ 2 ];
};
typedef struct fd_uverbs_modify_qp_req fd_uverbs_modify_qp_req_t;
FD_STATIC_ASSERT( sizeof(fd_uverbs_modify_qp_req_t)==sizeof(struct ib_uverbs_cmd_hdr)+sizeof(struct ib_uverbs_modify_qp), uverbs_modify_qp_req_sz );
FD_STATIC_ASSERT( sizeof(fd_uverbs_modify_qp_req_t)==120UL, uverbs_modify_qp_req_sz_exact );
FD_STATIC_ASSERT( offsetof(fd_uverbs_modify_qp_req_t, qp_handle)==sizeof(struct ib_uverbs_cmd_hdr)+offsetof(struct ib_uverbs_modify_qp, qp_handle), uverbs_modify_qp_handle_off );
FD_STATIC_ASSERT( offsetof(fd_uverbs_modify_qp_req_t, attr_mask)==sizeof(struct ib_uverbs_cmd_hdr)+offsetof(struct ib_uverbs_modify_qp, attr_mask), uverbs_modify_qp_attr_off   );
FD_STATIC_ASSERT( offsetof(fd_uverbs_modify_qp_req_t, qp_state )==sizeof(struct ib_uverbs_cmd_hdr)+offsetof(struct ib_uverbs_modify_qp, qp_state ), uverbs_modify_qp_state_off  );
FD_STATIC_ASSERT( offsetof(fd_uverbs_modify_qp_req_t, port_num )==sizeof(struct ib_uverbs_cmd_hdr)+offsetof(struct ib_uverbs_modify_qp, port_num ), uverbs_modify_qp_port_off   );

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
  if( FD_UNLIKELY( !fd_isdigit( (int)(uchar)buf[ 0 ] ) ) ) {
    errno = EPROTO;
    return -1;
  }

  char * end;
  errno = 0;
  ulong parsed_value = strtoul( buf, &end, 10 );
  if( FD_UNLIKELY( errno || end==buf || *end || parsed_value>UINT_MAX ) ) {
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

static int
fd_uverbs_name_valid( char const * name ) {
  ulong name_sz = strnlen( name, FD_UVERBS_NAME_MAX );
  if( name_sz==FD_UVERBS_NAME_MAX || name_sz==6UL || strncmp( name, "uverbs", 6UL ) ) return 0;
  for( char const * digit_cur=name+6; *digit_cur; digit_cur++ )
    if( *digit_cur<'0' || *digit_cur>'9' ) return 0;
  return 1;
}

static int
fd_rdma_dev_matches_driver( char const * rdma_name,
                            char const * driver_filter ) {
  char link_path[ FD_RDMA_PATH_MAX ];
  if( FD_UNLIKELY( !fd_cstr_printf_check( link_path, sizeof(link_path), NULL,
                                          "/sys/class/infiniband/%s/device/driver", rdma_name ) ) ) {
    errno = ENAMETOOLONG;
    return -1;
  }

  char target[ PATH_MAX ];
  long target_sz = readlink( link_path, target, sizeof(target) );
  if( FD_UNLIKELY( target_sz<0L ) ) {
    return (errno==ENOENT || errno==ENOTDIR) ? 0 : -1;
  }
  if( FD_UNLIKELY( (ulong)target_sz>=sizeof(target) ) ) {
    errno = ENAMETOOLONG;
    return -1;
  }
  if( FD_UNLIKELY( !target_sz ) ) return 0;
  target[ target_sz ] = '\0';

  char const * base = strrchr( target, '/' );
  base = base ? base+1 : target;
  return 0==strcmp( base, driver_filter );
}

static int
fd_rdma_port_contains_if( char const * rdma_name,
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

    int netdev_fd = open( netdev_name_path, O_RDONLY | O_CLOEXEC );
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
    if( FD_UNLIKELY( read_err==EINVAL || !read_sz ) ) continue;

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

static int
fd_rdma_port_matches_if( char const * rdma_name,
                         uint         port,
                         char const * interface_name ) {
  int match = fd_rdma_port_contains_if( rdma_name, port, interface_name );
  if( FD_UNLIKELY( match<0 ) ) return -1;
  if( match ) return 1;
  if( !fd_bonding_is_master( interface_name ) ) return 0;

  fd_bonding_slave_iter_t   iter_mem[1];
  fd_bonding_slave_iter_t * iter = fd_bonding_slave_iter_init( iter_mem, interface_name );
  while( !fd_bonding_slave_iter_done( iter ) ) {
    char const * slave_interface_name = fd_bonding_slave_iter_ele( iter );
    match = fd_rdma_port_contains_if( rdma_name, port, slave_interface_name );
    if( FD_UNLIKELY( match<0 ) ) return -1;
    if( match ) return 1;
    fd_bonding_slave_iter_next( iter );
  }
  return 0;
}

int
fd_uverbs_rdma_dev_find( char         rdma_name[ FD_MLX5_RDMA_NAME_MAX ],
                         uint *       rdma_port,
                         char const * interface_name,
                         char const * driver_filter ) {
  rdma_name[0] = '\0';
  *rdma_port   = 0U;

  DIR * infiniband_dir = opendir( "/sys/class/infiniband" );
  if( FD_UNLIKELY( !infiniband_dir ) ) return 0;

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
    if( driver_filter ) {
      int const drv_match = fd_rdma_dev_matches_driver( device_entry->d_name, driver_filter );
      if( FD_UNLIKELY( drv_match<0 ) ) {
        err = errno;
        break;
      }
      if( !drv_match ) continue;
    }

    char device_ports_path[ PATH_MAX ];
    int const device_ports_path_sz = snprintf( device_ports_path, sizeof(device_ports_path),
                                               "/sys/class/infiniband/%s/ports", device_entry->d_name );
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
        if( errno ) err = errno;
        break;
      }
      if( !fd_isdigit( (int)(uchar)port_entry->d_name[0] ) ) continue;
      char * port_end;
      ulong const port_num = strtoul( port_entry->d_name, &port_end, 10 );
      if( !port_num || *port_end || port_num>(ulong)UCHAR_MAX ) continue;

      int const match = fd_rdma_port_matches_if( device_entry->d_name, (uint)port_num, interface_name );
      if( FD_UNLIKELY( match<0 ) ) {
        err = errno;
        break;
      }
      if( !match ) continue;

      match_cnt++;
      if( match_cnt==1UL ) {
        ulong const name_len = strlen( device_entry->d_name );
        if( FD_UNLIKELY( name_len>=FD_MLX5_RDMA_NAME_MAX ) ) {
          err = ENAMETOOLONG;
          break;
        }
        fd_memcpy( rdma_name, device_entry->d_name, name_len+1UL );
        *rdma_port = (uint)port_num;
      }
    }
    if( FD_UNLIKELY( closedir( ports_dir ) && !err ) ) err = errno;
    if( FD_UNLIKELY( err ) ) break;
  }

  if( FD_UNLIKELY( closedir( infiniband_dir ) && !err ) ) err = errno;
  if( FD_UNLIKELY( err ) ) {
    rdma_name[0] = '\0';
    *rdma_port   = 0U;
    errno        = err;
    return 0;
  }
  if( FD_UNLIKELY( match_cnt!=1UL ) ) {
    errno        = match_cnt ? EEXIST : ENOENT;
    rdma_name[0] = '\0';
    *rdma_port   = 0U;
    return 0;
  }
  return 1;
}

int
fd_mlx5_rdma_dev_find( char         rdma_name[ FD_MLX5_RDMA_NAME_MAX ],
                       uint *       rdma_port,
                       char const * interface_name ) {
  return fd_uverbs_rdma_dev_find( rdma_name, rdma_port, interface_name, NULL );
}

int
fd_mlx5_uverbs_avail( void ) {
  struct stat class_stat;
  return !stat( "/sys/class/infiniband_verbs", &class_stat ) && S_ISDIR( class_stat.st_mode );
}

static int
fd_uverbs_resolve( char         uverbs_name[ FD_UVERBS_NAME_MAX ],
                   char const * rdma_name,
                   uint         expected_provider_abi,
                   char const * provider_name ) {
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
                   provider_abi!=expected_provider_abi ) ) {
    FD_LOG_WARNING(( "%s uverbs ABI mismatch (core %u, expected %u, provider %u, expected %u)",
                     provider_name, core_abi, (uint)IB_USER_VERBS_ABI_VERSION,
                     provider_abi, expected_provider_abi ));
    errno = EPROTONOSUPPORT;
    return -1;
  }

  fd_memcpy( uverbs_name, matched_uverbs_name, strlen(matched_uverbs_name)+1UL );
  return 0;
}

int
fd_uverbs_open_fd( fd_uverbs_ctx_t * ctx,
                   char const *      rdma_name,
                   uint              port_num,
                   uint              expected_provider_abi,
                   char const *      provider_name ) {
  if( FD_UNLIKELY( !ctx ) ) {
    errno = EINVAL;
    return -1;
  }
  fd_memset( ctx, 0, sizeof(*ctx) );
  ctx->cmd_fd   = -1;
  ctx->async_fd = -1;
  if( FD_UNLIKELY( !port_num || port_num>(uint)UCHAR_MAX ) ) {
    errno = EINVAL;
    return -1;
  }
  ctx->port_num = port_num;

  char uverbs_name[ FD_UVERBS_NAME_MAX ];
  if( FD_UNLIKELY( fd_uverbs_resolve( uverbs_name, rdma_name, expected_provider_abi, provider_name ) ) ) return -1;

  char path[ FD_RDMA_PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/dev/infiniband/%s", uverbs_name ) );
  ctx->cmd_fd = open( path, O_RDWR | O_CLOEXEC );
  if( FD_UNLIKELY( ctx->cmd_fd<0 ) ) return -1;

  struct stat cmd_fd_stat;
  if( FD_UNLIKELY( fstat( ctx->cmd_fd, &cmd_fd_stat ) ) ) {
    int const saved_errno = errno;
    fd_uverbs_close_ctx( ctx );
    errno = saved_errno;
    return -1;
  }
  if( FD_UNLIKELY( !S_ISCHR( cmd_fd_stat.st_mode ) ) ) {
    fd_uverbs_close_ctx( ctx );
    errno = ENODEV;
    return -1;
  }
  return 0;
}

void
fd_uverbs_close_ctx( fd_uverbs_ctx_t * ctx ) {
  if( !ctx ) return;
  if( ctx->async_fd>=0 ) { close( ctx->async_fd ); ctx->async_fd = -1; }
  if( ctx->cmd_fd  >=0 ) { close( ctx->cmd_fd   ); ctx->cmd_fd   = -1; }
}

void
fd_uverbs_cleanup_tiles( fd_uverbs_ctx_t *       uverbs,
                         fd_mlx5_uverbs_tile_t * tiles,
                         ulong                   tile_cnt ) {
  int const saved_errno = errno;
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    if( tiles[ i ].rx_comp_channel_fd && *tiles[ i ].rx_comp_channel_fd>=0 ) {
      close( *tiles[ i ].rx_comp_channel_fd );
      *tiles[ i ].rx_comp_channel_fd = -1;
    }
  }
  fd_uverbs_close_ctx( uverbs );
  errno = saved_errno;
}

volatile uchar *
fd_uverbs_map_uar( fd_uverbs_ctx_t const * ctx,
                   ulong                   mmap_offset ) {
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

int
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

int
fd_uverbs_query_port( fd_uverbs_ctx_t * ctx,
                      char const *      provider_name ) {
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 ) ) {
    errno = EINVAL;
    return -1;
  }
  fd_uverbs_query_port_req_t       req [1];
  struct ib_uverbs_query_port_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response = (ulong)resp;
  req->port_num = (uchar)ctx->port_num;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_QUERY_PORT,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;
  if( FD_UNLIKELY( resp->link_layer!=FD_MLX_LINK_LAYER_ETHERNET ) ) {
    FD_LOG_WARNING(( "unsupported %s link layer %u, expected Ethernet (%u)",
                     provider_name, (uint)resp->link_layer, FD_MLX_LINK_LAYER_ETHERNET ));
    errno = EPROTONOSUPPORT;
    return -1;
  }
  return 0;
}

fd_uverbs_pd_t *
fd_uverbs_alloc_pd( fd_uverbs_pd_t *  pd,
                    fd_uverbs_ctx_t * ctx,
                    ulong             resp_sz ) {
  if( FD_UNLIKELY( !pd ) ) {
    errno = EINVAL;
    return NULL;
  }
  fd_memset( pd, 0, sizeof(*pd) );
  uint resp[ 4 ];
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 || resp_sz<sizeof(uint) ||
                   resp_sz>sizeof(resp) || (resp_sz & 3UL) ) ) {
    errno = EINVAL;
    return NULL;
  }

  fd_uverbs_alloc_pd_req_t req[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );
  req->response = (ulong)resp;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_ALLOC_PD,
                                    sizeof(req), resp_sz ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return NULL;

  pd->ctx    = ctx;
  pd->handle = resp[ 0 ];
  return pd;
}

uint *
fd_uverbs_register_mr( uint *           lkey,
                       fd_uverbs_pd_t * pd,
                       void *           memory,
                       ulong            memory_sz,
                       ulong            iova,
                       ulong            max_mr_size ) {
  ulong memory_addr = (ulong)memory;
  if( FD_UNLIKELY( !lkey || !pd || !pd->ctx || pd->ctx->cmd_fd<0 ||
                   !memory || !memory_sz || memory_sz>ULONG_MAX-memory_addr || memory_sz>ULONG_MAX-iova ||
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

int
fd_uverbs_create_comp_channel( fd_uverbs_ctx_t * ctx ) {
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 ) ) {
    errno = EINVAL;
    return -1;
  }
  fd_uverbs_create_comp_channel_req_t       req [1];
  struct ib_uverbs_create_comp_channel_resp resp[1];
  fd_memset( req,  0, sizeof(req ) );
  fd_memset( resp, 0, sizeof(resp) );

  req->response = (ulong)resp;
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL,
                                    sizeof(req), sizeof(resp) ) );
  if( FD_UNLIKELY( fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) ) ) ) return -1;
  if( FD_UNLIKELY( resp->fd>(uint)INT_MAX ) ) {
    errno = EPROTO;
    return -1;
  }

  int fd = (int)resp->fd;
  int fl = fcntl( fd, F_GETFD );
  if( FD_UNLIKELY( fl<0 || fcntl( fd, F_SETFD, fl | FD_CLOEXEC ) ) ) {
    int const saved_errno = errno;
    close( fd );
    errno = saved_errno;
    return -1;
  }
  return fd;
}

int
fd_uverbs_modify_qp( fd_uverbs_ctx_t * ctx,
                     uint              qp_handle,
                     uint              state ) {
  if( FD_UNLIKELY( !ctx || ctx->cmd_fd<0 ) ) {
    errno = EINVAL;
    return -1;
  }
  fd_uverbs_modify_qp_req_t req[1];
  fd_memset( req, 0, sizeof(req) );
  req->qp_handle = qp_handle;
  req->attr_mask = FD_MLX_QP_ATTR_STATE;
  req->qp_state  = (uchar)state;
  if( state==FD_MLX_QPS_INIT ) {
    req->attr_mask |= FD_MLX_QP_ATTR_PORT;
    req->port_num   = (uchar)ctx->port_num;
  }
  FD_TEST( !fd_uverbs_init_cmd_hdr( &req->hdr, IB_USER_VERBS_CMD_MODIFY_QP,
                                    sizeof(req), 0UL ) );
  return fd_uverbs_write_cmd( ctx->cmd_fd, req, sizeof(req) );
}
