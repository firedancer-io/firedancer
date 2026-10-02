#define _GNU_SOURCE
#include "../main.h"

#include "../../firedancer/topology.h"
#include "../../firedancer/config.h"
#include "../../platform/fd_sys_util.h"
#include "../../shared/fd_config_file.h"
#include "../../shared/commands/configure/configure.h"
#include "../../shared/commands/ready.h"
#include "../../shared_dev/boot/fd_dev_boot.h"
#include "../../shared_dev/commands/wksp.h"
#include "../../shared_dev/commands/dev.h"
#include "../../../choreo/votor/fd_votor_pool.h"
#include "../../../discof/votor/fd_votor_tile.h"
#include "../../../discof/genesis/fd_genesi_tile.h"
#include "../../../disco/topo/fd_cpu_topo.h"
#include "../../../disco/topo/fd_topob.h"
#include "../../../disco/net/fd_net_tile.h"
#include "../../../util/pod/fd_pod.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/wait.h>
#include <sys/mman.h>

struct child_info {
  char const * name;
  int          pipefd;
  int          pid;
};

static int
firedancer_dev_configure( config_t * config,
                          int        pipefd ) {
  (void)pipefd;

  fd_log_thread_set( "configure" );
  args_t args = {
    .configure.command = CONFIGURE_CMD_FINI,
    .configure.stages  = {0},
  };

  ulong stage_idx = 0UL;
  for( ulong i=0UL; STAGES[i]; i++ ) {
    /* We can't run the kill stage, else it would kill the currently running
       tests. */
    if( FD_UNLIKELY( !strcmp( "kill", STAGES[ i ]->name ) ) ) continue;
    args.configure.stages[ stage_idx++ ] = STAGES[ i ];
  }

  fd_cap_chk_t * chk = fd_cap_chk_join( fd_cap_chk_new( __builtin_alloca_with_align( fd_cap_chk_footprint(), FD_CAP_CHK_ALIGN ) ) );
  configure_cmd_perm( &args, chk, config );
  FD_TEST( !fd_cap_chk_err_cnt( chk ) );
  configure_cmd_fn( &args, config );

  args.configure.command = CONFIGURE_CMD_INIT;
  configure_cmd_perm( &args, chk, config );
  FD_TEST( !fd_cap_chk_err_cnt( chk ) );
  configure_cmd_fn( &args, config );

  return 0;
}

static int
firedancer_dev_wksp( config_t * config,
                     int        pipefd ) {
  (void)pipefd;

  fd_log_thread_set( "wksp" );
  args_t args = {0};
  fd_cap_chk_t * chk = fd_cap_chk_join( fd_cap_chk_new( __builtin_alloca_with_align( fd_cap_chk_footprint(), FD_CAP_CHK_ALIGN ) ) );
  wksp_cmd_perm( &args, chk, config );
  ulong err_cnt = fd_cap_chk_err_cnt( chk );
  if( FD_UNLIKELY( err_cnt ) ) {
    for( ulong i=0UL; i<err_cnt; i++ ) FD_LOG_WARNING(( "%s", fd_cap_chk_err( chk, i ) ));
    FD_LOG_ERR(( "insufficient permissions to create workspaces" ));
  }
  wksp_cmd_fn( &args, config );
  return 0;
}

static int
firedancer_dev_ready( config_t * config,
                      int        pipefd ) {
  (void)pipefd;

  fd_log_thread_set( "ready" );
  args_t args = {
    .ready.ready_slot = 2UL,
  };
  ready_cmd_fn( &args, config );
  return 0;
}

static int
firedancer_dev_dev( config_t * config,
                    int        pipefd ) {
  fd_log_thread_set( "dev" );
  args_t args = {
    .dev.parent_pipefd      = pipefd,
    .dev.no_configure       = 1,
    .dev.no_init_workspaces = 1,
    .dev.no_watch           = 1,
  };
  fd_cap_chk_t * chk = fd_cap_chk_join( fd_cap_chk_new( __builtin_alloca_with_align( fd_cap_chk_footprint(), FD_CAP_CHK_ALIGN ) ) );
  dev_cmd_perm( &args, chk, config );
  FD_TEST( !fd_cap_chk_err_cnt( chk ) );
  dev_cmd_fn( &args, config );
  return 0;
}

static struct child_info
fork_child( char const * name,
            config_t * config,
            int (* child)( config_t * config, int pipefd ) ) {
  int pipefd[2] = {0};
  if( FD_UNLIKELY( -1==pipe( pipefd ) ) ) FD_LOG_ERR(( "pipe failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  int pid = fork();
  if( FD_UNLIKELY( -1==pid ) ) FD_LOG_ERR(( "fork failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  if( !pid ) {
    if( FD_UNLIKELY( -1==close( pipefd[ 0 ] ) ) ) FD_LOG_ERR(( "close failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    int result = child( config, pipefd[ 1 ] );
    fd_sys_util_exit_group( result );
  }
  if( FD_UNLIKELY( -1==close( pipefd[ 1 ] ) ) ) FD_LOG_ERR(( "close failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  return (struct child_info){ .name = name, .pipefd = pipefd[ 0 ], .pid = pid };
}

static ulong
wait_children( struct child_info * children,
               ulong               children_cnt,
               ulong               timeout_seconds ) {
  struct pollfd pfd[ 256 ];
  FD_TEST( children_cnt<=256 );
  for( ulong i=0; i<children_cnt; i++ ) {
    pfd[ i ] = (struct pollfd){
      .fd      = children[ i ].pipefd,
      .events  = 0,
    };
  }

  int exited_child_cnt = poll( pfd, children_cnt, (int)(timeout_seconds*1000UL) );
  if( FD_UNLIKELY( -1==exited_child_cnt ) ) FD_LOG_ERR(( "poll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( !exited_child_cnt ) ) FD_LOG_ERR(( "`%s` timed out", children[ 0 ].name ));

  ulong exited_child;
  for( exited_child=0; exited_child<children_cnt; exited_child++ ) {
    if( FD_UNLIKELY( pfd[ exited_child ].revents & POLLHUP ) ) break;
  }
  FD_TEST( exited_child<children_cnt );

  int wstatus;
  int exited_pid = waitpid( children[ exited_child ].pid, &wstatus, __WALL );
  if( FD_UNLIKELY( -1==exited_pid ) ) FD_LOG_ERR(( "waitpid failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  else if( FD_UNLIKELY( !exited_pid ) ) FD_LOG_ERR(( "`%s` did not exit", children[ exited_child ].name ));
  else if( FD_UNLIKELY( !WIFEXITED( wstatus ) ) ) FD_LOG_ERR(( "`%s` failed with signal %d (%s)", children[ exited_child ].name, WTERMSIG( wstatus ), strsignal( WTERMSIG( wstatus ) ) ));
  else if( FD_UNLIKELY( WEXITSTATUS( wstatus ) ) ) FD_LOG_ERR(( "`%s` failed with status %d", children[ exited_child ].name, WEXITSTATUS( wstatus ) ));

  if( FD_UNLIKELY( -1==close( children[ exited_child ].pipefd ) ) ) FD_LOG_ERR(( "close failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  return exited_child;
}

static void
test_rserve_shred_links( config_t const * config ) {
  fd_topo_t const * topo       = &config->topo;
  ulong             rserve_idx = fd_topo_find_tile( topo, "rserve", 0UL );
  if( FD_UNLIKELY( rserve_idx==ULONG_MAX ) ) return;

  fd_topo_tile_t const * rserve = &topo->tiles[ rserve_idx ];
  ulong shred_cnt = fd_topo_tile_name_cnt( topo, "shred" );
  for( ulong i=0UL; i<shred_cnt; i++ ) {
    ulong in_idx = fd_topo_find_tile_in_link( topo, rserve, "shred_out", i );
    if( in_idx==ULONG_MAX ) in_idx = fd_topo_find_tile_in_link( topo, rserve, "shred_bat", i ); /* efficient mode */
    FD_TEST( in_idx!=ULONG_MAX );
    FD_TEST( rserve->in_link_reliable[ in_idx ] );
  }
}

/* Under alpenglow in efficient mode rotor reads shred_bat (which then
   carries every FEC complete and eviction) and shred_out has no
   reader; performance mode keeps rotor on shred_out. */

static void
test_rotor_shred_links( config_t const * config ) {
  fd_topo_t const * topo      = &config->topo;
  ulong             rotor_idx = fd_topo_find_tile( topo, "repair", 0UL );
  if( FD_UNLIKELY( rotor_idx==ULONG_MAX ) ) return;

  int efficient = !strcmp( config->firedancer.layout.mode, "efficient" );
  fd_topo_tile_t const * rotor = &topo->tiles[ rotor_idx ];
  ulong shred_cnt = fd_topo_tile_name_cnt( topo, "shred" );
  for( ulong i=0UL; i<shred_cnt; i++ ) {
    ulong bat_in = fd_topo_find_tile_in_link( topo, rotor, "shred_bat", i );
    ulong out_in = fd_topo_find_tile_in_link( topo, rotor, "shred_out", i );
    FD_TEST( (bat_in!=ULONG_MAX)==efficient );
    FD_TEST( (out_in!=ULONG_MAX)==!efficient );
    FD_TEST( rotor->in_link_reliable[ efficient ? bat_in : out_in ] );
    if( efficient ) {
      ulong out_idx = fd_topo_find_link( topo, "shred_out", i );
      FD_TEST( out_idx!=ULONG_MAX );
      FD_TEST( fd_topo_find_link_consumer( topo, &topo->links[ out_idx ] )==ULONG_MAX );
    }
  }
}

/* In efficient mode with auto affinity the layout packs the mwaitx
   tile with the tiles it wakes most, so on a host with more than one
   L3 domain and a core for every pinned tile mwaitx shares its L3 with
   replay and execrp:0.  Smaller hosts keep the sequential layout. */

static void
test_efficient_l3_layout( config_t const * config ) {
  fd_topo_t const * topo = &config->topo;
  FD_TEST( !strcmp( config->firedancer.layout.mode, "efficient" ) );
  FD_TEST( !strcmp( config->layout.affinity, "auto" ) );

  fd_topo_cpus_t cpus[1];
  fd_topo_cpus_init( cpus );
  ulong physical_cnt = 0UL;
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) physical_cnt += cpus->cpu[ i ].online && ( cpus->cpu[ i ].sibling==ULONG_MAX || cpus->cpu[ i ].sibling>i );

  /* The same eligibility the layout applies */
  if( !fd_topo_cpus_l3_complete( cpus ) ) {
    FD_LOG_NOTICE(( "skipping the efficient L3 layout check: %lu L3 domains or a partial cache topology", cpus->l3_cnt ));
    return;
  }
  ulong l3_max_cores = 0UL; /* physical cores in the largest L3 domain */
  for( ulong l3=0UL; l3<cpus->l3_cnt; l3++ ) {
    ulong cores = 0UL;
    for( ulong k=0UL; k<cpus->cpu_cnt; k++ ) cores += cpus->cpu[ k ].l3_idx==l3 && cpus->cpu[ k ].online && ( cpus->cpu[ k ].sibling==ULONG_MAX || cpus->cpu[ k ].sibling>k );
    l3_max_cores = fd_ulong_max( l3_max_cores, cores );
  }

  ulong pinned_cnt = 0UL;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) pinned_cnt += topo->tiles[ i ].cpu_idx!=ULONG_MAX;
  /* The check below needs mwaitx, replay and execrp:0 to fit one
     domain; the layout only guarantees that when a domain has room */
  if( physical_cnt<pinned_cnt+topo->blocklist_cores_cnt || l3_max_cores<3UL ) {
    FD_LOG_NOTICE(( "skipping the efficient L3 layout check: %lu L3 domains (largest %lu cores), %lu physical cores, %lu pinned tiles", cpus->l3_cnt, l3_max_cores, physical_cnt, pinned_cnt ));
    return;
  }

  ulong mwaitx_idx = fd_topo_find_tile( topo, "mwaitx", 0UL );
  ulong replay_idx = fd_topo_find_tile( topo, "replay", 0UL );
  ulong execrp_idx = fd_topo_find_tile( topo, "execrp", 0UL );
  FD_TEST( mwaitx_idx!=ULONG_MAX && replay_idx!=ULONG_MAX && execrp_idx!=ULONG_MAX );
  ulong mwaitx_cpu = topo->tiles[ mwaitx_idx ].cpu_idx;
  ulong replay_cpu = topo->tiles[ replay_idx ].cpu_idx;
  ulong execrp_cpu = topo->tiles[ execrp_idx ].cpu_idx;
  FD_TEST( mwaitx_cpu<cpus->cpu_cnt && replay_cpu<cpus->cpu_cnt && execrp_cpu<cpus->cpu_cnt );
  FD_LOG_NOTICE(( "efficient layout: mwaitx cpu %lu (L3 %lu) replay cpu %lu (L3 %lu) execrp:0 cpu %lu (L3 %lu)",
                  mwaitx_cpu, cpus->cpu[ mwaitx_cpu ].l3_idx, replay_cpu, cpus->cpu[ replay_cpu ].l3_idx, execrp_cpu, cpus->cpu[ execrp_cpu ].l3_idx ));
  FD_TEST( cpus->cpu[ mwaitx_cpu ].l3_idx!=ULONG_MAX );
  FD_TEST( cpus->cpu[ mwaitx_cpu ].l3_idx==cpus->cpu[ replay_cpu ].l3_idx );
  FD_TEST( cpus->cpu[ mwaitx_cpu ].l3_idx==cpus->cpu[ execrp_cpu ].l3_idx );
  FD_TEST( mwaitx_cpu!=replay_cpu && mwaitx_cpu!=execrp_cpu && replay_cpu!=execrp_cpu );
}

/* Links folded into another wksp: the wksp is mapped by exactly the
   endpoint tiles of its links, no tile gains a mapping or a higher join
   mode (wksps are joined whole at the max mode), and a small fold still
   fits its pages. */

static int
folded_obj( fd_topo_t const * topo,
            char const *      link0,
            char const *      link1,
            ulong             obj_id ) {
  for( ulong i=0UL; i<topo->link_cnt; i++ ) {
    fd_topo_link_t const * l = &topo->links[ i ];
    if( strcmp( l->name, link0 ) && ( !link1 || strcmp( l->name, link1 ) ) ) continue;
    if( l->mcache_obj_id==obj_id || ( l->mtu && l->dcache_obj_id==obj_id ) ) return 1;
  }
  return 0;
}

static int
link_endpoint( fd_topo_t const * topo,
               char const *      name,
               ulong             tile_idx ) {
  int hit = 0;
  for( ulong i=0UL; i<topo->link_cnt; i++ ) {
    fd_topo_link_t const * l = &topo->links[ i ];
    if( strcmp( l->name, name ) ) continue;
    fd_topo_tile_t const * t = &topo->tiles[ tile_idx ];
    for( ulong j=0UL; j<t->in_cnt;  j++ ) hit |= t->in_link_id [ j ]==l->id;
    for( ulong j=0UL; j<t->out_cnt; j++ ) hit |= t->out_link_id[ j ]==l->id;
  }
  return hit;
}

static void
test_folded_wksp( fd_topo_t const * topo,
                  char const *      wksp_name,
                  char const *      link0,
                  char const *      link1,
                  ulong             page_cnt ) {
  ulong wksp_id = fd_topo_find_wksp( topo, wksp_name );
  if( wksp_id==ULONG_MAX ) return;
  ulong link_idx = fd_topo_find_link( topo, link0, 0UL );
  if( link_idx==ULONG_MAX ) return;
  FD_TEST( topo->objs[ topo->links[ link_idx ].mcache_obj_id ].wksp_id==wksp_id );
  if( link1 ) {
    link_idx = fd_topo_find_link( topo, link1, 0UL );
    FD_TEST( link_idx!=ULONG_MAX && topo->objs[ topo->links[ link_idx ].mcache_obj_id ].wksp_id==wksp_id );
  }
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t const * t = &topo->tiles[ i ];
    int mapped = 0;
    int host_mode = -1;
    int mode      = -1;
    for( ulong j=0UL; j<t->uses_obj_cnt; j++ ) {
      if( topo->objs[ t->uses_obj_id[ j ] ].wksp_id!=wksp_id ) continue;
      mapped = 1;
      mode   = fd_int_max( mode, t->uses_obj_mode[ j ] );
      if( !folded_obj( topo, link0, link1, t->uses_obj_id[ j ] ) ) host_mode = fd_int_max( host_mode, t->uses_obj_mode[ j ] );
    }
    FD_TEST( mapped==( link_endpoint( topo, link0, i ) || ( link1 && link_endpoint( topo, link1, i ) ) ) );
    FD_TEST( host_mode==mode );
  }
  fd_topo_wksp_t const * wksp = &topo->workspaces[ wksp_id ];
  if( page_cnt ) FD_TEST( wksp->page_sz==FD_SHMEM_HUGE_PAGE_SZ && wksp->page_cnt==page_cnt && !wksp->tail_page_cnt );
}

static void
test_folded_wksps( fd_topo_t const * topo ) {
  test_folded_wksp( topo, "replay",        "admin_replay",  "replay_admin",  0UL );
  test_folded_wksp( topo, "motor",         "poh_replay",    NULL,            0UL );
  test_folded_wksp( topo, "execle_busy",   "execle_pack",   NULL,            0UL );
  test_folded_wksp( topo, "snapct",        "snapct_repr",   NULL,            0UL );
  test_folded_wksp( topo, "netbase",       "iproute_out",   NULL,            0UL );
}

/* test_net_shred_links checks that every net producer tile has exactly
   one net_shred link to each shred tile, i.e. each net_shred out link
   has exactly one shred consumer and each shred tile is the consumer of
   exactly one of the producer's net_shred links.  The links may appear
   in any order among the producer's out links; fd_topo_net_shred_outs
   derives the steering map from each link's consumer.  A net producer
   is any tile with a net_shred out link, which covers every net
   provider as well as the loopback sock tile. */

static void
test_net_shred_links( fd_topo_t const * topo ) {
  ulong shred_cnt = fd_topo_tile_name_cnt( topo, "shred" );
  FD_TEST( shred_cnt );
  FD_TEST( shred_cnt<=64UL ); /* seen bitmask */

  ulong producer_cnt = 0UL;
  for( ulong t=0UL; t<topo->tile_cnt; t++ ) {
    fd_topo_tile_t const * net = &topo->tiles[ t ];
    ulong k    = 0UL; /* count of net_shred out links */
    ulong seen = 0UL; /* bit s set if a net_shred link to shred:s was seen */
    for( ulong o=0UL; o<net->out_cnt; o++ ) {
      fd_topo_link_t const * link = &topo->links[ net->out_link_id[ o ] ];
      if( strcmp( link->name, "net_shred" ) ) continue;

      ulong consumer = ULONG_MAX;
      for( ulong s=0UL; s<topo->tile_cnt; s++ ) {
        fd_topo_tile_t const * shred = &topo->tiles[ s ];
        if( strcmp( shred->name, "shred" ) ) continue;
        for( ulong i=0UL; i<shred->in_cnt; i++ ) {
          if( shred->in_link_id[ i ]!=link->id ) continue;
          if( FD_UNLIKELY( consumer!=ULONG_MAX ) ) {
            FD_LOG_ERR(( "net_shred:%lu consumed by multiple shred tiles", link->kind_id ));
          }
          consumer = shred->kind_id;
        }
      }
      if( FD_UNLIKELY( consumer==ULONG_MAX ) ) {
        FD_LOG_ERR(( "%s:%lu net_shred:%lu has no shred consumer", net->name, net->kind_id, link->kind_id ));
      }
      if( FD_UNLIKELY( consumer>=shred_cnt ) ) {
        FD_LOG_ERR(( "%s:%lu net_shred:%lu consumed by shred:%lu, expected < %lu",
                     net->name, net->kind_id, link->kind_id, consumer, shred_cnt ));
      }
      if( FD_UNLIKELY( seen & (1UL<<consumer) ) ) {
        FD_LOG_ERR(( "%s:%lu has multiple net_shred links to shred:%lu", net->name, net->kind_id, consumer ));
      }
      seen |= 1UL<<consumer;
      k++;
    }
    int is_net = !strcmp( net->name, "net"  ) ||
            !strcmp( net->name, "mlx5" ) ||
            !strcmp( net->name, "iavf" ) ||
            !strcmp( net->name, "sock" );
    /* Capture net tiles that have no links. */
    if( !k && !is_net ) continue;
    if( FD_UNLIKELY( k!=shred_cnt ) ) {
      FD_LOG_ERR(( "%s:%lu has %lu net_shred links, expected %lu", net->name, net->kind_id, k, shred_cnt ));
    }
    producer_cnt++;
  }
  FD_TEST( producer_cnt );

  for( ulong s=0UL; s<shred_cnt; s++ ) {
    ulong shred_idx = fd_topo_find_tile( topo, "shred", s );
    FD_TEST( shred_idx!=ULONG_MAX );
    fd_topo_tile_t const * shred = &topo->tiles[ shred_idx ];
    ulong n = 0UL;
    for( ulong i=0UL; i<shred->in_cnt; i++ ) {
      n += !strcmp( topo->links[ shred->in_link_id[ i ] ].name, "net_shred" );
    }
    if( FD_UNLIKELY( n!=producer_cnt ) ) {
      FD_LOG_ERR(( "shred:%lu has %lu net_shred links, expected %lu", s, n, producer_cnt ));
    }
  }
}

/* test_net_shred_links_reordered creates net_shred links in reverse
   shred order (sock:0->shred:1 before sock:0->shred:0) and checks both
   that test_net_shred_links accepts it and that fd_topo_net_shred_outs
   maps each shred tile to the out link it consumes. */

static void
test_net_shred_links_reordered( void ) {
  static fd_topo_t topo[1];
  FD_TEST( fd_topob_new( topo, "test_net_shred_reordered" ) );
  fd_topob_wksp( topo, "net_umem" );
  fd_pod_insert_cstr( topo->props, "net.provider", "socket" );

  fd_topo_tile_t * sock = fd_topob_tile( topo, "sock",  "net_umem", "net_umem", 0UL, 0, 0, 0 );
  fd_topob_tile( topo, "shred", "net_umem", "net_umem", 0UL, 0, 0, 0 );
  fd_topob_tile( topo, "shred", "net_umem", "net_umem", 0UL, 0, 0, 0 );

  fd_topos_net_shred_rx_link( topo, 0UL, 1UL, "net_umem", 128UL );
  fd_topos_net_shred_rx_link( topo, 0UL, 0UL, "net_umem", 128UL );

  test_net_shred_links( topo );

  ulong out_idx[ FD_NET_SHRED_OUT_MAX ];
  FD_TEST( fd_topo_net_shred_outs( topo, sock, out_idx )==2UL );
  FD_TEST( out_idx[ 1 ]==0UL );
  FD_TEST( out_idx[ 0 ]==1UL );
}

/* Check the efficient layout with the GUI enabled and a runtime window
   sized independently of the consensus and repair windows. */

static void
test_efficient_layout( config_t const * config ) {
  static config_t eff_config[1];
  *eff_config = *config;
  strcpy( eff_config->firedancer.layout.mode, "efficient" );
  eff_config->tiles.gui.enabled                          = 1;
  eff_config->firedancer.runtime.max_live_slots          = 256UL;
  eff_config->firedancer.consensus.max_unfinalized_slots = 1024UL;
  fd_topo_initialize( eff_config );
  test_folded_wksps( &eff_config->topo );
  test_efficient_l3_layout( eff_config );

  ulong votor_idx = fd_topo_find_tile( &eff_config->topo, "votor", 0UL );
  ulong gui_idx   = fd_topo_find_tile( &eff_config->topo, "gui",   0UL );
  FD_TEST( votor_idx!=ULONG_MAX && gui_idx!=ULONG_MAX );
  fd_topo_tile_t * votor = &eff_config->topo.tiles[ votor_idx ];
  fd_topo_tile_t * gui   = &eff_config->topo.tiles[ gui_idx ];
  FD_TEST( votor->votor.slot_max==1024UL+FD_VOTOR_REWARD_SLOT_DELTA );
  FD_TEST( gui->gui.max_live_slots==1024UL+FD_VOTOR_REWARD_SLOT_DELTA );

  eff_config->firedancer.consensus.max_unfinalized_slots = 512UL;
  fd_topo_configure_tile( gui, eff_config );
  FD_TEST( gui->gui.max_live_slots==512UL+FD_VOTOR_REWARD_SLOT_DELTA );

  eff_config->firedancer.runtime.max_live_slots = 1024UL;
  fd_topo_configure_tile( votor, eff_config );
  fd_topo_configure_tile( gui,   eff_config );
  FD_TEST( votor->votor.slot_max==512UL+FD_VOTOR_REWARD_SLOT_DELTA );
  FD_TEST( gui->gui.max_live_slots==1024UL );

  /* The minimum window includes the root and ends at the last slot of
     a leader window.  Finality can still advance after skipped slots. */
  ulong const min_unfinalized = 32UL;
  eff_config->firedancer.consensus.max_unfinalized_slots = min_unfinalized;
  fd_topo_configure_tile( votor, eff_config );
  FD_TEST( votor->votor.slot_max==min_unfinalized+FD_VOTOR_REWARD_SLOT_DELTA );

  ulong pool_fp = fd_votor_pool_footprint( votor->votor.slot_max, 16UL, VOTOR_SIG_PG_PER_SLOT*votor->votor.slot_max );
  FD_TEST( pool_fp );
  void * pool_mem = aligned_alloc( fd_votor_pool_align(), fd_ulong_align_up( pool_fp, fd_votor_pool_align() ) );
  FD_TEST( pool_mem );
  fd_votor_pool_t * pool = fd_votor_pool_join( fd_votor_pool_new( pool_mem, votor->votor.slot_max, 16UL, VOTOR_SIG_PG_PER_SLOT*votor->votor.slot_max, 42UL, -1 ) );
  FD_TEST( pool );

  static fd_epoch_info_t epoch_info[1];
  memset( epoch_info, 0, sizeof(epoch_info) );
  epoch_info->validator_cnt = 1UL;
  epoch_info->total_stake   = 1UL;

  fd_block_id_t root = { .slot = 0UL };
  fd_votor_pool_from_genesis ( pool, &root );
  fd_votor_pool_advance_epoch( pool, epoch_info, USHORT_MAX, 0UL );

  fd_bls_set_t bad[ fd_bls_set_word_cnt ];
  fd_block_id_t at_edge = { .slot = min_unfinalized-1UL, .hash = { .uc = { 31 } } };
  fd_cert_t edge_cert = { .kind = FD_CERT_KIND_NOTAR, .notar = { .slot = at_edge.slot, .shred_version = 1, .block_hash = at_edge.hash } };
  FD_TEST( fd_votor_pool_add_block( pool, &at_edge, &root, bad )==FD_VOTOR_POOL_SUCCESS );
  FD_TEST( fd_votor_pool_add_cert ( pool, &edge_cert, 1,   bad )==FD_VOTOR_POOL_SUCCESS );

  fd_block_id_t past_edge = { .slot = min_unfinalized, .hash = { .uc = { 32 } } };
  fd_cert_t past_cert = { .kind = FD_CERT_KIND_NOTAR, .notar = { .slot = past_edge.slot, .shred_version = 1, .block_hash = past_edge.hash } };
  FD_TEST( fd_votor_pool_add_block( pool, &past_edge, &at_edge, bad )==FD_VOTOR_POOL_ERR_SLOT_TOO_NEW );
  FD_TEST( fd_votor_pool_add_cert ( pool, &past_cert, 1,        bad )==FD_VOTOR_POOL_ERR_SLOT_TOO_NEW );

  for( ulong s=1UL; s<FD_VOTOR_SLOTS_PER_WINDOW; s++ ) {
    fd_cert_t skip = { .kind = FD_CERT_KIND_SKIP, .skip = { .slot = s, .shred_version = 1 } };
    FD_TEST( fd_votor_pool_add_cert( pool, &skip, 1, bad )==FD_VOTOR_POOL_SUCCESS );
  }
  fd_block_id_t next_win = { .slot = FD_VOTOR_SLOTS_PER_WINDOW, .hash = { .uc = { 4 } } };
  fd_cert_t next_ff = { .kind = FD_CERT_KIND_FAST_FINAL, .fast_final = { .slot = FD_VOTOR_SLOTS_PER_WINDOW, .shred_version = 1, .block_hash = next_win.hash } };
  FD_TEST( fd_votor_pool_add_block( pool, &next_win, &root, bad )==FD_VOTOR_POOL_SUCCESS );
  FD_TEST( fd_votor_pool_add_cert ( pool, &next_ff,  1,     bad )==FD_VOTOR_POOL_SUCCESS );
  FD_TEST( fd_votor_pool_finalized_slot( pool )==FD_VOTOR_SLOTS_PER_WINDOW );

  free( fd_votor_pool_delete( fd_votor_pool_leave( pool ) ) );

  for( int efficient=0; efficient<2; efficient++ ) {
    static config_t ag_config[1];
    *ag_config = *config;
    ag_config->firedancer.development.alpenglow = 1;
    if( efficient ) strcpy( ag_config->firedancer.layout.mode, "efficient" );
    ag_config->tiles.gui.enabled = 1;
    fd_topo_initialize( ag_config );
    FD_TEST( fd_topo_find_tile( &ag_config->topo, "repair", 0UL )!=ULONG_MAX );
    test_rotor_shred_links( ag_config );
    test_rserve_shred_links( ag_config );

    /* votor reads gossip_ciaddr (content changes and removes), the gui
       stays the only gossip_ciseen reader */
    fd_topo_tile_t const * votor = &ag_config->topo.tiles[ fd_topo_find_tile( &ag_config->topo, "votor", 0UL ) ];
    FD_TEST( fd_topo_find_tile_in_link( &ag_config->topo, votor, "gossip_ciaddr", 0UL )!=ULONG_MAX );
    FD_TEST( fd_topo_find_tile_in_link( &ag_config->topo, votor, "gossip_ciseen", 0UL )==ULONG_MAX );
  }
}

int
firedancer_dev_test_run( int     argc,
                         char ** argv,
                         int (* run)( config_t * config ) ) {
  int is_base_run = argc==1 ||
    (argc==5 && !strcmp( argv[ 1 ], "--log-path" ) && !strcmp( argv[ 3 ], "--log-level-stderr" ));

  if( FD_LIKELY( is_base_run ) ) {
    if( FD_UNLIKELY( -1==unshare( CLONE_NEWPID ) ) ) FD_LOG_ERR(( "unshare(CLONE_NEWPID) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    int pid = fork();
    if( FD_UNLIKELY( -1==pid ) ) FD_LOG_ERR(( "fork failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    if( !pid ) {
      fd_boot( &argc, &argv );
      fd_log_thread_set( "supervisor" );

      static config_t config[1];
      fd_config_load( 1, (char const *)firedancer_default_config, firedancer_default_config_sz, NULL, NULL, 0UL, NULL, 0UL, NULL, config, 1 /* dev */ );

      FD_TEST( config->firedancer.development.genesis.max_file_size_mib==16UL );

      config->firedancer.accounts.max_accounts           = 30000000UL;
      config->firedancer.runtime.max_live_slots          = 512UL;
      config->firedancer.consensus.max_unfinalized_slots = 512UL;
      config->development.hugetlbfs.min_size             = 0;
      config->telemetry                                  = 0;
      config->has_user_config                            = 1;

      fd_topo_initialize( config );
      test_net_shred_links( &config->topo );
      test_net_shred_links_reordered();
      test_folded_wksps( &config->topo );
      test_efficient_layout( config );

      ulong genesis_max_message_size = config->firedancer.development.genesis.max_file_size_mib<<20;
      ulong genesi_idx = fd_topo_find_tile( &config->topo, "genesi", 0UL );
      FD_TEST( genesi_idx!=ULONG_MAX );
      FD_TEST( config->topo.tiles[ genesi_idx ].genesi.max_message_size==genesis_max_message_size );
      ulong genesi_out_idx = fd_topo_find_link( &config->topo, "genesi_out", 0UL );
      FD_TEST( genesi_out_idx!=ULONG_MAX );
      FD_TEST( config->topo.links[ genesi_out_idx ].mtu==fd_genesi_tile_mtu( genesis_max_message_size ) );
      ulong replay_idx = fd_topo_find_tile( &config->topo, "replay", 0UL );
      FD_TEST( replay_idx!=ULONG_MAX );
      FD_TEST( config->topo.tiles[ replay_idx ].replay.genesis_max_message_size==genesis_max_message_size );

      config->log.log_fd = fd_log_private_logfile_fd();

      return run( config );
    } else {
      int wstatus;
      for(;;) {
        int exited_pid = waitpid( pid, &wstatus, __WALL );
        if( FD_UNLIKELY( -1==exited_pid && errno==EINTR ) ) continue;
        else if( FD_UNLIKELY( -1==exited_pid ) ) FD_LOG_ERR(( "waitpid failed (%i-%s)", errno, fd_io_strerror( errno ) ));
        else if( FD_UNLIKELY( !exited_pid ) ) FD_LOG_ERR(( "supervisor did not exit" ));
        break;
      }

      if( FD_UNLIKELY( !WIFEXITED( wstatus ) ) ) return 128 + WTERMSIG( wstatus );
      else if( FD_UNLIKELY( WEXITSTATUS( wstatus ) ) ) return WEXITSTATUS( wstatus );
    }
  } else {
    fd_config_file_t _default = (fd_config_file_t){
      .name    = "default",
      .data    = firedancer_default_config,
      .data_sz = firedancer_default_config_sz,
    };

    fd_config_file_t * configs[] = {
      &_default,
      NULL
    };

    return fd_dev_main( argc, argv, configs, fd_topo_initialize );
  }

  return 0;
}

static int
run_dev_main( char const * const * argv,
              int                  argc ) {
  int pid = fork();
  if( FD_UNLIKELY( -1==pid ) ) FD_LOG_ERR(( "fork failed (%i-%s)", errno, fd_io_strerror( errno ) ));

  if( !pid ) {
    fd_config_file_t _default = (fd_config_file_t){
      .name    = "default",
      .data    = firedancer_default_config,
      .data_sz = firedancer_default_config_sz,
    };
    fd_config_file_t * configs[] = { &_default, NULL };

    /* fd_dev_main takes a non-const argv (it rewrites the array in
       place while stripping flags), so copy the literals into a mutable
       array first. */
    char * mut_argv[ 16 ];
    FD_TEST( argc<(int)( sizeof( mut_argv )/sizeof( mut_argv[ 0 ] ) ) );
    for( int i=0; i<argc; i++ ) mut_argv[ i ] = (char *)argv[ i ];
    mut_argv[ argc ] = NULL;

    int ret = fd_dev_main( argc, mut_argv, configs, fd_topo_initialize );
    fd_sys_util_exit_group( ret );
  }

  int wstatus;
  for(;;) {
    int exited_pid = waitpid( pid, &wstatus, __WALL );
    if( FD_UNLIKELY( -1==exited_pid && errno==EINTR ) ) continue;
    if( FD_UNLIKELY( -1==exited_pid ) ) FD_LOG_ERR(( "waitpid failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    break;
  }

  if( FD_UNLIKELY( !WIFEXITED( wstatus ) ) ) FD_LOG_ERR(( "`firedancer-dev` exited with signal %d (%s)", WTERMSIG( wstatus ), strsignal( WTERMSIG( wstatus ) ) ));
  return WEXITSTATUS( wstatus );
}

static void
test_help_config_orderings( void ) {
  fd_log_thread_set( "help-config" );

  struct {
    char const * name;
    char const * argv[ 8 ];
    int          argc;
  } cases[] = {
    /* help with no subcommand */
    { "--help",                          { "firedancer-dev", "--help" },                                  2 },
    { "-h",                              { "firedancer-dev", "-h" },                                      2 },
    /* subcommand then help */
    { "<cmd> --help",                    { "firedancer-dev", "dev", "--help" },                           3 },
    { "<cmd> -h",                        { "firedancer-dev", "dev", "-h" },                               3 },
    /* --config before --help, no subcommand */
    { "--config X --help",               { "firedancer-dev", "--config", "/fake/path", "--help" },        4 },
    { "--help --config X",               { "firedancer-dev", "--help", "--config", "/fake/path" },        4 },
    /* --config and a subcommand, help in various positions */
    { "--config X <cmd> --help",         { "firedancer-dev", "--config", "/fake/path", "dev", "--help" }, 5 },
    { "<cmd> --config X --help",         { "firedancer-dev", "dev", "--config", "/fake/path", "--help" }, 5 },
    { "<cmd> --help --config X",         { "firedancer-dev", "dev", "--help", "--config", "/fake/path" }, 5 },
    { "--config X <cmd> -h",             { "firedancer-dev", "--config", "/fake/path", "dev", "-h" },     5 },
    /* --version is also handled before the config is loaded */
    { "--config X --version",            { "firedancer-dev", "--config", "/fake/path", "--version" },     4 },
  };

  for( ulong i=0UL; i<sizeof( cases )/sizeof( cases[ 0 ] ); i++ ) {
    int status = run_dev_main( cases[ i ].argv, cases[ i ].argc );
    if( FD_UNLIKELY( status ) ) FD_LOG_ERR(( "`firedancer-dev %s` exited %d, expected 0", cases[ i ].name, status ));
    FD_LOG_NOTICE(( "ok: `firedancer-dev %s`", cases[ i ].name ));
  }
}

static int
test_firedancer_dev( config_t * config ) {
  test_help_config_orderings();

  struct child_info configure = fork_child( "firedancer-dev configure", config, firedancer_dev_configure );
  wait_children( &configure, 1UL, 15UL );
  struct child_info wksp = fork_child( "firedancer-dev wksp", config, firedancer_dev_wksp );
  wait_children( &wksp, 1UL, 60UL );

  struct child_info dev = fork_child( "firedancer-dev dev", config, firedancer_dev_dev );
  struct child_info ready = fork_child( "firedancer-dev ready", config, firedancer_dev_ready );

  struct child_info children[ 2 ] = { ready, dev };
  ulong exited = wait_children( children, 2UL, 30UL );
  if( FD_UNLIKELY( exited!=0UL ) ) FD_LOG_ERR(( "`%s` exited unexpectedly", children[ exited ].name ));

  FD_LOG_NOTICE(( "pass" ));
  return 0;
}

int
main( int     argc,
      char ** argv ) {
  if( argc==2 && !strcmp( argv[ 1 ], "--topology-only" ) ) {
    fd_boot( &argc, &argv );
    static config_t config[ 1 ];
    fd_config_load( 1, (char const *)firedancer_default_config, firedancer_default_config_sz, NULL, NULL, 0UL, NULL, 0UL, NULL, config, 1 /* dev */ );
    fd_topo_initialize( config );
    test_net_shred_links( &config->topo );
    test_net_shred_links_reordered();
    test_folded_wksps( &config->topo );
    test_efficient_layout( config );
    fd_halt();
    return 0;
  }
  return firedancer_dev_test_run( argc, argv, test_firedancer_dev );
}
