#ifndef HEADER_fd_src_discof_backup_fd_strmk_tile_h
#define HEADER_fd_src_discof_backup_fd_strmk_tile_h

/* fd_strmk_tile.h specifies the fast boot stream files.  The strmk tile
   writes them and the snapsv tile serves them over HTTP. */

#include "fd_backup.h"

/* The fast boot stream files are a pool like the snapshot files.  Each
   snapshot ends the current stream and starts one in the next file. */

#define FD_STRMK_POOL_MAX FD_SSARCHIVE_MAX_ENTRIES

#define FD_STRMK_FD_BASE (210000)
#define FD_STRMK_FD(    i ) (FD_STRMK_FD_BASE                   +(int)(i))
#define FD_STRMK_RO_FD( i ) (FD_STRMK_FD_BASE+(int)FD_STRMK_POOL_MAX+(int)(i))

/* The stream maker tells the file server a stream opened or closed. */

#define FD_STRMK_MSG_OPEN  (1UL)
#define FD_STRMK_MSG_CLOSE (2UL)

struct fd_strmk_msg {
  ulong slot;
  uint  idx;
  uchar hash[ 32 ];
};

typedef struct fd_strmk_msg fd_strmk_msg_t;

FD_PROTOTYPES_BEGIN

/* fd_strmk_stream_name formats the on-disk name of pool file idx. */

static inline char *
fd_strmk_stream_name( char  name[ static FD_SNAP_NAME_MAX ],
                      ulong idx ) {
  FD_TEST( fd_cstr_printf_check( name, FD_SNAP_NAME_MAX, NULL, "fast-boot-stream-%lu.tar.zst", idx ) );
  return name;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_backup_fd_strmk_tile_h */
