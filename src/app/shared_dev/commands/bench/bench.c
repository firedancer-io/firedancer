#define _GNU_SOURCE
#include "bench.h"
#include "../../../shared/commands/configure/configure.h"
#include "../../../shared/commands/run/run.h"

#include "../../../shared/commands/watch/watch.h"
#include "../../../platform/fd_sys_util.h"
#include "../../../../disco/topo/fd_topob.h"
#include "../../../../disco/topo/fd_cpu_topo.h"
#include "../../../../disco/net/fd_net_tile.h"

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <sched.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <linux/capability.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <arpa/inet.h>

extern fd_topo_obj_callbacks_t * CALLBACKS[];

fd_topo_run_tile_t
fdctl_tile_run( fd_topo_tile_t const * tile );

void
update_config_for_dev( config_t * config );

int
bench_transaction_mode( char const * name ) {
  if( !strcmp( name, ""                ) ) return BENCHG_TRANSACTION_MODE_NOOP;
  if( !strcmp( name, "noop"            ) ) return BENCHG_TRANSACTION_MODE_NOOP;
  if( !strcmp( name, "sol-transfer"    ) ) return BENCHG_TRANSACTION_MODE_SOL_TRANSFER;
  if( !strcmp( name, "ptoken-transfer" ) ) return BENCHG_TRANSACTION_MODE_PTOKEN_TRANSFER;
  return -1;
}

void
bench_cmd_args( int *    pargc,
                char *** pargv,
                args_t * args ) {
  args->load.no_quic  = fd_env_strip_cmdline_contains( pargc, pargv, "--no-quic" );
  args->load.no_watch = fd_env_strip_cmdline_contains( pargc, pargv, "--no-watch" );
  args->load.duration = fd_env_strip_cmdline_ulong( pargc, pargv, "--duration", NULL, 0UL );
}

void
add_bench_topo( fd_topo_t  * topo,
                char const * affinity,
                ulong        benchg_tile_cnt,
                ulong        benchs_tile_cnt,
                ulong        accounts_cnt,
                int          transaction_mode,
                float        contending_fraction,
                float        cu_price_spread,
                ulong        conn_cnt,
                ushort       send_to_port,
                uint         send_to_ip_addr,
                ushort       rpc_port,
                uint         rpc_ip_addr ) {

  /* Each benchg has a link to each benchs (benchg i, benchs j is
     i*benchs_cnt+j), together as deep as the one link it used to have */
  if( FD_UNLIKELY( benchs_tile_cnt>FD_TOPO_MAX_TILE_OUT_LINKS ) ) FD_LOG_ERR(( "too many benchs tiles %lu", benchs_tile_cnt ));
  ulong benchg_s_depth = 65536UL/fd_ulong_pow2_up( benchs_tile_cnt );

  fd_topob_wksp( topo, "bench" );
  fd_topob_link( topo, "bencho_out", "bench", 128UL, 64UL, 1UL );
  for( ulong i=0UL; i<benchg_tile_cnt*benchs_tile_cnt; i++ ) fd_topob_link( topo, "benchg_s", "bench", benchg_s_depth, FD_TXN_MTU, 64UL ); /* benchg signs 64 at a time */

  int is_bench_auto_affinity = !strcmp( affinity, "auto" );

  ushort parsed_tile_to_cpu[ FD_TILE_MAX ];
  for( ulong i=0UL; i<FD_TILE_MAX; i++ ) parsed_tile_to_cpu[ i ] = USHORT_MAX;

  fd_topo_cpus_t cpus[1];
  fd_topo_cpus_init( cpus );

  ulong affinity_tile_cnt = 0UL;
  if( FD_LIKELY( !is_bench_auto_affinity ) ) affinity_tile_cnt = fd_topob_parse_affinity_cstr( affinity, parsed_tile_to_cpu, 0, 1 );

  ulong tile_to_cpu[ FD_TILE_MAX ] = {0};
  for( ulong i=0UL; i<affinity_tile_cnt; i++ ) {
    ushort cpu_idx = (ushort)( parsed_tile_to_cpu[ i ] & ~FD_TOPOB_CPU_SHARED );
    if( FD_UNLIKELY( parsed_tile_to_cpu[ i ]!=USHORT_MAX && cpu_idx>=cpus->cpu_cnt ) )
      FD_LOG_ERR(( "The CPU affinity string in the configuration file under [development.bench.affinity] specifies a CPU index of %hu, but the system "
                   "only has %lu CPUs. You should either change the CPU allocations in the affinity string, or increase the number of CPUs "
                   "in the system.",
                   cpu_idx, cpus->cpu_cnt ));
    tile_to_cpu[ i ] = fd_ulong_if( parsed_tile_to_cpu[ i ]==USHORT_MAX, ULONG_MAX, (ulong)parsed_tile_to_cpu[ i ] );
  }
  if( FD_LIKELY( !is_bench_auto_affinity ) ) {
    if( FD_UNLIKELY( affinity_tile_cnt<benchg_tile_cnt+1UL+benchs_tile_cnt ) )
      FD_LOG_ERR(( "The benchmark topology you are using has %lu bench tiles, but the CPU affinity specified "
                   "in the [development.bench.affinity] only provides for %lu cores. ",
                   benchg_tile_cnt+1UL+benchs_tile_cnt, affinity_tile_cnt ));
    else if( FD_UNLIKELY( affinity_tile_cnt>benchg_tile_cnt+1UL+benchs_tile_cnt ) )
      FD_LOG_WARNING(( "The benchmark topology you are using has %lu bench tiles, but the CPU affinity specified "
                       "in the [development.bench.affinity] provides for %lu cores. The extra cores will be unused.",
                       benchg_tile_cnt+1UL+benchs_tile_cnt, affinity_tile_cnt ));
  }
  fd_topo_tile_t * bencho = fd_topob_tile( topo, "bencho", "bench", "bench", tile_to_cpu[ 0 ], 0, 0, 0 );
  bencho->bencho.rpc_port    = rpc_port;
  bencho->bencho.rpc_ip_addr = rpc_ip_addr;
  for( ulong i=0UL; i<benchg_tile_cnt; i++ ) {
    fd_topo_tile_t * benchg = fd_topob_tile( topo, "benchg", "bench", "bench", tile_to_cpu[ i+1UL ], 0, 0, 0 );
    benchg->benchg.accounts_cnt        = accounts_cnt;
    benchg->benchg.mode                = transaction_mode;
    benchg->benchg.contending_fraction = contending_fraction;
    benchg->benchg.cu_price_spread     = cu_price_spread;
  }
  for( ulong i=0UL; i<benchs_tile_cnt; i++ ) {
    fd_topo_tile_t * benchs = fd_topob_tile( topo, "benchs", "bench", "bench", tile_to_cpu[ benchg_tile_cnt+1UL+i ], 0, 0, 0 );
    benchs->benchs.send_to_ip_addr = send_to_ip_addr;
    benchs->benchs.send_to_port    = send_to_port;
    benchs->benchs.conn_cnt        = conn_cnt;
  }

  fd_topob_tile_out( topo, "bencho", 0UL, "bencho_out", 0UL );
  if( FD_LIKELY( fd_topo_find_link( topo, "replay_slot", 0UL )!=ULONG_MAX ) ) {
    fd_topob_tile_in( topo, "bencho", 0UL, "metric_in", "replay_slot", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED ); /* fseq in a wksp replay maps */
  }
  for( ulong i=0UL; i<benchg_tile_cnt; i++ ) {
    fd_topob_tile_in( topo, "benchg", i, "bench", "bencho_out", 0, 1, 1 );
    for( ulong j=0UL; j<benchs_tile_cnt; j++ ) fd_topob_tile_out( topo, "benchg", i, "benchg_s", i*benchs_tile_cnt+j );
  }
  for( ulong i=0UL; i<benchg_tile_cnt; i++ ) {
    for( ulong j=0UL; j<benchs_tile_cnt; j++ ) {
      fd_topob_tile_in( topo, "benchs", j, "bench", "benchg_s", i*benchs_tile_cnt+j, 1, 1 );
    }
  }

  /* This will blow away previous auto topology layouts and recompute an auto topology. */
  if( FD_UNLIKELY( is_bench_auto_affinity ) ) fd_topob_auto_layout( topo );
  fd_topob_sleep_finish( topo );
  fd_topob_finish( topo, CALLBACKS );
}

void
fd_topo_initialize( config_t * config );

void
bench_topo( config_t * config ) {
  config->tiles.rpc.delay_startup = 0;

  fd_topo_initialize( config );

  ushort rpc_port;
  uint rpc_ip_addr;
  if( FD_UNLIKELY( !config->tiles.rpc.enabled ) ) FD_LOG_ERR(( "RPC tile must be enabled to run bench" ));
  rpc_port = config->tiles.rpc.rpc_listen_port;
  if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( config->tiles.rpc.rpc_listen_address, &rpc_ip_addr ) ) )
    FD_LOG_ERR(( "failed to parse rpc listen address `%s`", config->tiles.rpc.rpc_listen_address ));

  int is_auto_affinity = !strcmp( config->layout.affinity, "auto" );
  int is_bench_auto_affinity = !strcmp( config->development.bench.affinity, "auto" );

  if( FD_UNLIKELY( is_auto_affinity != is_bench_auto_affinity ) ) {
    FD_LOG_ERR(( "The CPU affinity string in the configuration file under [layout.affinity] and [development.bench.affinity] must all be set to 'auto' or all be set to a specific CPU affinity string." ));
  }

  int transaction_mode = bench_transaction_mode( config->development.bench.transaction_mode );
  if( FD_UNLIKELY( transaction_mode<0 ) )
    FD_LOG_ERR(( "unknown [development.bench.transaction_mode] `%s`", config->development.bench.transaction_mode ));

  add_bench_topo( &config->topo,
                  config->development.bench.affinity,
                  config->development.bench.benchg_tile_count,
                  config->development.bench.benchs_tile_count,
                  config->development.genesis.fund_initial_accounts,
                  transaction_mode, 0.0f, 0.0f,
                  config->layout.quic_tile_count,
                  config->tiles.quic.quic_transaction_listen_port,
                  config->net.ip_addr,
                  rpc_port,
                  rpc_ip_addr );
}

static pid_t bench_pid;

static void
bench_signal( int sig ) {
  kill( bench_pid, sig );
}

void
bench_cmd_fn( args_t *   args,
              config_t * config ) {

  if( args->load.no_quic ) {
    ushort port = config->tiles.quic.regular_transaction_listen_port;
    ulong benchs_tile_cnt = fd_topo_tile_name_cnt( &config->topo, "benchs" );
    for( ulong i=0UL; i<benchs_tile_cnt; i++ ) {
      fd_topo_tile_t * benchs = &config->topo.tiles[ fd_topo_find_tile( &config->topo, "benchs", i ) ];
      benchs->benchs.no_quic      = 1;
      benchs->benchs.send_to_port = port;
    }
  }

  config->topo.tiles[ fd_topo_find_tile( &config->topo, "bencho", 0UL ) ].bencho.duration_s = args->load.duration;

  /* Bench boots a fresh genesis each run, so a vote history left by an
     earlier run would hold votor back from leading. */
  ulong votor_idx = fd_topo_find_tile( &config->topo, "votor", 0UL );
  if( FD_LIKELY( votor_idx!=ULONG_MAX ) ) config->topo.tiles[ votor_idx ].votor.vote_history_path[ 0 ] = '\0';

  args_t configure_args = {
    .configure.command = CONFIGURE_CMD_INIT,
  };

  /* FD_BACKTEST_SHARED_HOST skips the host-global stages (irq-affinity,
     irq-balance, kworkers) so another instance on the host keeps its setup. */
  int shared_host = !!getenv( "FD_BACKTEST_SHARED_HOST" );
  ulong stage_cnt = 0UL;
  for( ulong i=0UL; STAGES[ i ]; i++ ) {
    if( shared_host && ( STAGES[ i ]==&fd_cfg_stage_irq_affinity || STAGES[ i ]==&fd_cfg_stage_irq_balance || STAGES[ i ]==&fd_cfg_stage_kworkers ) ) continue;
    configure_args.configure.stages[ stage_cnt++ ] = STAGES[ i ];
  }
  configure_cmd_fn( &configure_args, config );

  /* Everything past configure runs in a child: the tiles join the
     cpuset cgroup and drop privileges, so only a root parent outside
     it can dissolve the partition once they exit (or fail to boot) */
  bench_pid = fork();
  if( FD_UNLIKELY( bench_pid<0 ) ) FD_LOG_ERR(( "fork() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_LIKELY( bench_pid ) ) {
    struct sigaction sa = { .sa_handler = bench_signal };
    if( FD_UNLIKELY( sigaction( SIGINT, &sa, NULL ) || sigaction( SIGTERM, &sa, NULL ) ) )
      FD_LOG_ERR(( "sigaction() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    int wstatus;
    while( FD_UNLIKELY( -1==waitpid( bench_pid, &wstatus, 0 ) ) ) {
      if( FD_UNLIKELY( errno!=EINTR ) ) FD_LOG_ERR(( "waitpid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }

    configure_args = (args_t){ .configure.command = CONFIGURE_CMD_FINI, .configure.stages = { &fd_cfg_stage_cpuset } };
    configure_cmd_fn( &configure_args, config );
    fd_sys_util_exit_group( WIFSIGNALED( wstatus ) ? 128+WTERMSIG( wstatus ) : WEXITSTATUS( wstatus ) );
  }

  update_config_for_dev( config );

  run_firedancer_init( config, 1, 1 );

  if( 0==strcmp( config->net.provider, "xdp" ) ) {
    fd_topo_install_xdp_simple( &config->topo, config->net.bind_address_parsed );
  }

  initialize_accdb_fd( config );
  initialize_epoch_credits_fd( config );
  initialize_cost_tracker_fd( config );
  initialize_vote_stakes_fd( config );
  initialize_stake_delegations_fd( config );
  initialize_txncache_fd( config );
  initialize_votor_spill_fd( config );
  initialize_event_spool_fd( config );
  initialize_gui_geoip_fd( config );
  initialize_stake_accum_fd( config );
  initialize_store_fds( config );
  initialize_snapshot_fds( config );

  fd_topo_join_workspaces( &config->topo, FD_SHMEM_JOIN_MODE_READ_WRITE, FD_TOPO_CORE_DUMP_LEVEL_DISABLED );
  if( 0==strcmp( config->net.provider, "mlx5" ) ) {
    fd_topo_install_mlx5( &config->topo, NULL );
  }
  if( 0==strcmp( config->net.provider, "iavf" ) ) {
    fd_topo_install_iavf( &config->topo, NULL );
  }

  if( !args->load.no_watch ) {
    /* watch incompatible with sandbox */
    config->development.sandbox  = 0;
    config->development.no_clone = 1;

    int pipefd[2];
    if( FD_UNLIKELY( pipe2( pipefd, O_NONBLOCK ) ) ) FD_LOG_ERR(( "pipe2() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    args_t watch_args;
    watch_args.watch.drain_output_fd = pipefd[0];
    watch_args.watch.full = 1;
    if( FD_UNLIKELY( -1==dup2( pipefd[ 1 ], STDERR_FILENO ) ) ) FD_LOG_ERR(( "dup2() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    /* FIXME allow running sandboxed/multiprocess */
    fd_topo_run_single_process( &config->topo, config->uid, config->gid, fdctl_tile_run );
    watch_cmd_fn( &watch_args, config );
  } else {
    /* FIXME allow running sandboxed/multiprocess */
    fd_topo_run_single_process( &config->topo, config->uid, config->gid, fdctl_tile_run );
  }
}
