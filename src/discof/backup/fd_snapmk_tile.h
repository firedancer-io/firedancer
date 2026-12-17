#ifndef HEADER_fd_src_discof_backup_fd_snapmk_tile_h
#define HEADER_fd_src_discof_backup_fd_snapmk_tile_h

/* fd_snapmk_tile.h specifies the snapmk tile ABI.
   The snapmk tile is the IPC entrypoint for snapshot production. */

#include "fd_backup.h"
#include "../../tango/fd_tango_base.h"

/* SNAPMK_STATE_* give the lifecycle states of the snapshot pipeline. */

#define SNAPMK_STATE_IDLE                 0 /* clean, waiting for job */
#define SNAPMK_STATE_START                1
#define SNAPMK_STATE_TAR_HEADERS          2
#define SNAPMK_STATE_MANIFEST             3 /* writing manifest */
#define SNAPMK_STATE_ACCDB_CACHE          4 /* writing cached accounts */
#define SNAPMK_STATE_ACCDB_CACHE_FLUSH    5 /* flushing cached accounts */
#define SNAPMK_STATE_ACCDB_CACHE_FINISH   6 /* wait for flush to complete */
#define SNAPMK_STATE_ACCDB_DISK           7 /* writing on-disk accounts */
#define SNAPMK_STATE_ACCDB_DISK_FLUSH     8 /* flushing on-disk accounts */
#define SNAPMK_STATE_ACCDB_DISK_FINISH    9 /* wait for flush to complete */
#define SNAPMK_STATE_ACCDB_DELTA         10 /* writing incremental accounts */
#define SNAPMK_STATE_ACCDB_DELTA_FLUSH   11 /* flushing incremental accounts */
#define SNAPMK_STATE_ACCDB_DELTA_FINISH  12 /* waiting for flush to complete */
#define SNAPMK_STATE_STATUS_CACHE        13 /* writing status cache */
#define SNAPMK_STATE_EOF_MARKER          14 /* writing tar EOF marker */
#define SNAPMK_STATE_DONE                15 /* done, notify replay tile */
#define SNAPMK_STATE_FAIL                16 /* error state, doing cleanup */
#define SNAPMK_STATE_SLEEP               17 /* sleep until FUTEX_WAKE */
#define SNAPMK_STATE_STARTUP             18 /* waiting for system startup */
#define SNAPMK_STATE_STARTUP_BURST       19 /* publish pre-existing snaps */

/* snapmk_out ABI

   snapmk_out is a reliable tango link with dcache alloc policy.
   mcache descriptor fields as follows:
   - seq: sequence number
   - sig: payload type (FD_SNAPMK_MSG_*)
   - chunk: compressed payload pointer (fd_chunk_to_laddr wksp-relative)
   - sz: payload size
   - tspub: compressed tickcount event timestamp
   Other fields are reserved for future use.

   Consumers can replay found/created/deleted messages to reconstruct a
   live view of all available snapshots on the file system.*/

/* FD_SNAPMK_MSG_* give message types */

#define FD_SNAPMK_MSG_FOUND   1 /* fd_snapmk_msg_found_t */
#define FD_SNAPMK_MSG_CREATED 2 /* fd_snapmk_msg_created_t */
#define FD_SNAPMK_MSG_DELETED 3 /* fd_snapmk_msg_deleted_t */
#define FD_SNAPMK_MSG_STARTED 4 /* fd_snapmk_msg_started_t */
#define FD_SNAPMK_MSG_FAILED  5 /* fd_snapmk_msg_failed_t */

/* Worker control messages on snapmk_out carry no payload. */
#define FD_SNAPMK_MSG_CTRL_READ  6 /* start the disk pass */
#define FD_SNAPMK_MSG_CTRL_ERROR 7 /* stop work and drain queued data */
#define FD_SNAPMK_MSG_CTRL_FAIL  8 /* reset and acknowledge */

#define FD_SNAPMK_MSG_RELEASED 9 /* fd_snapmk_msg_released_t */

/* fd_snapmk_msg_found_t signals that a pre-existing snapshot was found
   on the file system.  That snapshot comes from a previous run or was
   just downloaded by the snapshot loading pipeline.

   A burst of these messages is also created after startup (once the
   snapshot loading pipeline finishes). */

struct fd_snapmk_msg_found {
  ulong slot;      /* snapshot slot */
  ulong base_slot; /* ULONG_MAX if full snapshot */
  ulong sz;        /* snapshot file size */
  uint  pool_idx;  /* FD_SNAP_FD( pool_idx ) -> snap file descriptor */
  uint  reserved;
  char  name[ FD_SNAP_NAME_MAX ];
  long  fs_timestamp; /* unix nanosecond timestamp from file (LONG_MAX if unknown) */
};

typedef struct fd_snapmk_msg_found fd_snapmk_msg_found_t;

/* fd_snapmk_msg_created_t signals that a new snapshot was just produced
   and is available on the file system. */

struct fd_snapmk_msg_created {
  ulong slot;      /* snapshot slot */
  ulong base_slot; /* ULONG_MAX if full snapshot */
  ulong sz;        /* snapshot file size */
  uint  pool_idx;  /* FD_SNAP_FD( pool_idx ) -> snap file descriptor */
  uint  reserved;
  char  name[ FD_SNAP_NAME_MAX ];
};

typedef struct fd_snapmk_msg_created fd_snapmk_msg_created_t;

/* fd_snapmk_msg_deleted_t signals that a snapshot is about to be
   deleted. */

struct fd_snapmk_msg_deleted {
  ulong slot;
  ulong base_slot; /* ULONG_MAX if full snapshot */
  uint  pool_idx; /* FD_SNAP_FD( pool_idx ) -> snap file descriptor */
  uint  reserved1;
  char  name[ FD_SNAP_NAME_MAX ];
};

typedef struct fd_snapmk_msg_deleted fd_snapmk_msg_deleted_t;

/* fd_snapmk_msg_started_t signals that the snapshot production pipeline
   has started.  Will eventually be followed by a created or failed msg. */

struct fd_snapmk_msg_started {
  ulong slot;
  ulong base_slot; /* ULONG_MAX if full snapshot */
  uint  pool_idx; /* FD_SNAP_FD( pool_idx ) -> snap file descriptor */
};

typedef struct fd_snapmk_msg_started fd_snapmk_msg_started_t;

/* The first error reported by the snapshot production pipeline. */

struct fd_snapmk_msg_failed {
  ulong           slot;
  ulong           base_slot; /* ULONG_MAX if full snapshot */
  fd_backup_err_t err;
};

typedef struct fd_snapmk_msg_failed fd_snapmk_msg_failed_t;

/* fd_snapmk_msg_released_t signals that snapmk no longer uses the
   snapshot bank (manifest and status cache are written).  The replay
   tile drops its reference and resumes rooting; accdb keeps the
   account versions the snapshot still needs.  Sent once per started
   snapshot, before created. */

struct fd_snapmk_msg_released {
  ulong slot;
};

typedef struct fd_snapmk_msg_released fd_snapmk_msg_released_t;

/* fd_snapmk_msg_t is the data payload behind the fd_frag_meta_t::chunk
   compressed offset. */

union fd_snapmk_msg {
  fd_snapmk_msg_found_t   found;
  fd_snapmk_msg_created_t created;
  fd_snapmk_msg_deleted_t deleted;
  fd_snapmk_msg_started_t started;
  fd_snapmk_msg_failed_t  failed;
  fd_snapmk_msg_released_t released;
};

typedef union fd_snapmk_msg fd_snapmk_msg_t;

#endif /* HEADER_fd_src_discof_backup_fd_snapmk_tile_h */
