#ifndef HEADER_fd_src_app_shared_boot_fd_boot_h
#define HEADER_fd_src_app_shared_boot_fd_boot_h

#include "../fd_config.h"
#include "../fd_config_file.h"
#include "../../../util/tile/fd_tile_private.h"

FD_PROTOTYPES_BEGIN

/* fd_boot_cpu_set is the CPU affinity the process was started with
   (e.g. from taskset or systemd), saved before booting pins the main
   thread to a single CPU.  Empty if it is not known. */

extern fd_cpuset_t fd_boot_cpu_set[ fd_cpuset_word_cnt ];

int
fd_main( int                        argc,
         char **                    _argv,
         fd_config_file_t * const * configs,
         void (* topo_init )( config_t * config ) );

int
fd_main_init( int *                      pargc,
              char ***                   pargv,
              config_t   *               config,
              const char *               opt_user_config_path,
              int                        is_local_cluster,
              int                        no_topo,
              char const *               log_path,
              fd_config_file_t * const * configs,
              int                        dev );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_app_shared_boot_fd_boot_h */
