#ifndef HEADER_fd_src_app_shared_fd_wksp_prefault_h
#define HEADER_fd_src_app_shared_fd_wksp_prefault_h

/* fd_wksp_prefault.h creates the backing file of a workspace and has
   the kernel zero its pages from several threads.  With one thread this
   takes seconds for the ~100 GiB of workspaces of a live validator. */

#include "../../util/fd_util_base.h"

#define FD_WKSP_PREFAULT_THREAD_MAX (32UL)

/* fd_wksp_prefault creates a file of page_cnt pages of page_sz bytes at
   path (which must not exist, on a mount with pages of page_sz) and
   faults in all pages on NUMA node numa_idx, using up to thread_max
   threads.  The threads are free to run on any CPU the process may use,
   so this should be called before tiles are running.

   Returns 0 on success.  The file can then be opened like an existing
   workspace file.  Returns -1 on failure and removes the file, unless
   it existed before, in which case it is not touched.  Failure is not
   fatal: the caller can still create the workspace the regular way,
   which also reports the reason (e.g. out of pages). */

int
fd_wksp_prefault( char const * path,
                  ulong        page_sz,
                  ulong        page_cnt,
                  ulong        numa_idx,
                  ulong        thread_max );

#endif /* HEADER_fd_src_app_shared_fd_wksp_prefault_h */
