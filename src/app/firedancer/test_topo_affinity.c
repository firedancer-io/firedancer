#include "topology.h"
#include "config.h"
#include "../shared/fd_action.h"
#include "../shared/fd_config_private.h"
#include "../platform/fd_config_extract.h"
#include "../../ballet/toml/fd_toml.h"
#include "../../disco/topo/fd_cpu_topo.h"
#include "../../util/pod/fd_pod.h"

#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

char const * FD_APP_NAME    = "Firedancer";
char const * FD_BINARY_NAME = "firedancer";

extern fd_topo_obj_callbacks_t fd_obj_cb_mcache;
extern fd_topo_obj_callbacks_t fd_obj_cb_dcache;
extern fd_topo_obj_callbacks_t fd_obj_cb_fseq;
extern fd_topo_obj_callbacks_t fd_obj_cb_metrics;
extern fd_topo_obj_callbacks_t fd_obj_cb_netdev_tbl;
extern fd_topo_obj_callbacks_t fd_obj_cb_neigh4_hmap;
extern fd_topo_obj_callbacks_t fd_obj_cb_keyswitch;
extern fd_topo_obj_callbacks_t fd_obj_cb_node_info;
extern fd_topo_obj_callbacks_t fd_obj_cb_wait_info;
extern fd_topo_obj_callbacks_t fd_obj_cb_execrp_result;
extern fd_topo_obj_callbacks_t fd_obj_cb_leader_txn_timing;
extern fd_topo_obj_callbacks_t fd_obj_cb_tile;
extern fd_topo_obj_callbacks_t fd_obj_cb_store;
extern fd_topo_obj_callbacks_t fd_obj_cb_fec_sets;
extern fd_topo_obj_callbacks_t fd_obj_cb_txncache;
extern fd_topo_obj_callbacks_t fd_obj_cb_accdb;
extern fd_topo_obj_callbacks_t fd_obj_cb_backup;
extern fd_topo_obj_callbacks_t fd_obj_cb_snapin_shmem;
extern fd_topo_obj_callbacks_t fd_obj_cb_banks;
extern fd_topo_obj_callbacks_t fd_obj_cb_progcache;
extern fd_topo_obj_callbacks_t fd_obj_cb_bpf_frames;
extern fd_topo_obj_callbacks_t fd_obj_cb_rnonce_ss;
extern fd_topo_obj_callbacks_t fd_obj_cb_footer_cache;
extern fd_topo_obj_callbacks_t fd_obj_cb_adminctl;
extern fd_topo_obj_callbacks_t fd_obj_cb_sleep;

fd_topo_obj_callbacks_t * CALLBACKS[] = {
  &fd_obj_cb_mcache,
  &fd_obj_cb_dcache,
  &fd_obj_cb_fseq,
  &fd_obj_cb_metrics,
  &fd_obj_cb_netdev_tbl,
  &fd_obj_cb_neigh4_hmap,
  &fd_obj_cb_keyswitch,
  &fd_obj_cb_node_info,
  &fd_obj_cb_wait_info,
  &fd_obj_cb_execrp_result,
  &fd_obj_cb_leader_txn_timing,
  &fd_obj_cb_tile,
  &fd_obj_cb_store,
  &fd_obj_cb_fec_sets,
  &fd_obj_cb_txncache,
  &fd_obj_cb_accdb,
  &fd_obj_cb_backup,
  &fd_obj_cb_snapin_shmem,
  &fd_obj_cb_banks,
  &fd_obj_cb_progcache,
  &fd_obj_cb_bpf_frames,
  &fd_obj_cb_rnonce_ss,
  &fd_obj_cb_footer_cache,
  &fd_obj_cb_adminctl,
  &fd_obj_cb_sleep,
  NULL,
};

extern fd_topo_run_tile_t fd_tile_net;
extern fd_topo_run_tile_t fd_tile_netlnk;
extern fd_topo_run_tile_t fd_tile_mlx5;
extern fd_topo_run_tile_t fd_tile_iavf;
extern fd_topo_run_tile_t fd_tile_sock;
extern fd_topo_run_tile_t fd_tile_quic;
extern fd_topo_run_tile_t fd_tile_verify;
extern fd_topo_run_tile_t fd_tile_dedup;
extern fd_topo_run_tile_t fd_tile_resolv;
extern fd_topo_run_tile_t fd_tile_pack;
extern fd_topo_run_tile_t fd_tile_execle;
extern fd_topo_run_tile_t fd_tile_motor;
extern fd_topo_run_tile_t fd_tile_shred;
extern fd_topo_run_tile_t fd_tile_sign;
extern fd_topo_run_tile_t fd_tile_metric;
extern fd_topo_run_tile_t fd_tile_event;
extern fd_topo_run_tile_t fd_tile_diag;
extern fd_topo_run_tile_t fd_tile_waker;
extern fd_topo_run_tile_t fd_tile_mwaitx;
extern fd_topo_run_tile_t fd_tile_gui;
extern fd_topo_run_tile_t fd_tile_rpc;
extern fd_topo_run_tile_t fd_tile_bundle;
extern fd_topo_run_tile_t fd_tile_genesi;
extern fd_topo_run_tile_t fd_tile_ipecho;
extern fd_topo_run_tile_t fd_tile_admin;
extern fd_topo_run_tile_t fd_tile_failov;
extern fd_topo_run_tile_t fd_tile_gossvf;
extern fd_topo_run_tile_t fd_tile_gossip;
extern fd_topo_run_tile_t fd_tile_repair;
extern fd_topo_run_tile_t fd_tile_rserve;
extern fd_topo_run_tile_t fd_tile_replay;
extern fd_topo_run_tile_t fd_tile_execrp;
extern fd_topo_run_tile_t fd_tile_votor;
extern fd_topo_run_tile_t fd_tile_accdb;
extern fd_topo_run_tile_t fd_tile_solcap;
extern fd_topo_run_tile_t fd_tile_snapct;
extern fd_topo_run_tile_t fd_tile_snapld;
extern fd_topo_run_tile_t fd_tile_snapdc;
extern fd_topo_run_tile_t fd_tile_snapin;
extern fd_topo_run_tile_t fd_tile_snapmk;
extern fd_topo_run_tile_t fd_tile_snapzp;
extern fd_topo_run_tile_t fd_tile_snaprd;
extern fd_topo_run_tile_t fd_tile_snapsv;

fd_topo_run_tile_t * TILES[] = {
  &fd_tile_net,
  &fd_tile_netlnk,
  &fd_tile_mlx5,
  &fd_tile_iavf,
  &fd_tile_sock,
  &fd_tile_quic,
  &fd_tile_verify,
  &fd_tile_dedup,
  &fd_tile_resolv,
  &fd_tile_pack,
  &fd_tile_execle,
  &fd_tile_motor,
  &fd_tile_shred,
  &fd_tile_sign,
  &fd_tile_metric,
  &fd_tile_event,
  &fd_tile_diag,
  &fd_tile_waker,
  &fd_tile_mwaitx,
  &fd_tile_gui,
  &fd_tile_rpc,
  &fd_tile_bundle,
  &fd_tile_gossvf,
  &fd_tile_gossip,
  &fd_tile_repair,
  &fd_tile_rserve,
  &fd_tile_replay,
  &fd_tile_execrp,
  &fd_tile_votor,
  &fd_tile_accdb,
  &fd_tile_snapct,
  &fd_tile_snapld,
  &fd_tile_snapdc,
  &fd_tile_snapin,
  &fd_tile_genesi,
  &fd_tile_ipecho,
  &fd_tile_admin,
  &fd_tile_failov,
  &fd_tile_solcap,
  &fd_tile_snapmk,
  &fd_tile_snapzp,
  &fd_tile_snaprd,
  &fd_tile_snapsv,
  NULL,
};

action_t * ACTIONS[] = {
  NULL,
};

static config_t cfg_base[1];
static config_t cfg_test[1];
static uchar    pod_mem[ 1UL<<20 ];
static uchar    toml_scratch[ 1UL<<18 ];

static void
load_default_config( config_t * cfg ) {
  memset( cfg, 0, sizeof(*cfg) );
  uchar * pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( pod );
  FD_TEST( fd_toml_parse( firedancer_default_config, firedancer_default_config_sz, pod, toml_scratch, sizeof(toml_scratch), NULL )==FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, cfg )==cfg );

  fd_cstr_ncpy( cfg->name, "test", sizeof(cfg->name) );
  fd_cstr_ncpy( cfg->net.provider, "socket", sizeof(cfg->net.provider) );
  cfg->net.ip_addr = 0x0100007fU; /* 127.0.0.1 */
  cfg->gossip.entrypoints_cnt = 1UL;
  fd_cstr_ncpy( cfg->gossip.entrypoints[ 0 ], "127.0.0.1:8001", sizeof(cfg->gossip.entrypoints[ 0 ]) );
  cfg->telemetry = 0;
  cfg->limits.max_cost_per_block   = 60000000UL;
  cfg->limits.max_shreds_per_block = 32768UL;
  cfg->limits.max_txn_per_slot     = 32768UL;
  cfg->firedancer.layout.enable_snapshot_production = 0;
  cfg->firedancer.snapshots.server.enabled          = 0;
}

static void
build_affinity_str( char * out,
                    ulong  out_sz,
                    ulong  cnt,
                    ulong  cpu_cnt ) {
  char * p   = out;
  char * end = out + out_sz;
  for( ulong i=0UL; i<cnt; i++ ) {
    int n = snprintf( p, (ulong)(end-p), "%s%lu", i ? "," : "", i % cpu_cnt );
    FD_TEST( n>0 && (ulong)n<(ulong)(end-p) );
    p += n;
  }
}

static int
is_backup_tile( char const * name ) {
  return !strcmp( name, "snapmk" ) ||
         !strcmp( name, "snapzp" ) ||
         !strcmp( name, "snaprd" ) ||
         !strcmp( name, "snapsv" );
}

static int
topo_init_succeeds( config_t * cfg ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    fd_topo_initialize( cfg );
    _exit( 0 );
  }
  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  return WIFEXITED( status ) && !WEXITSTATUS( status );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_topo_cpus_t cpus[1];
  fd_topo_cpus_init( cpus );
  FD_TEST( cpus->cpu_cnt>=1UL );

  /* Baseline topology with snapshot production off. */
  load_default_config( cfg_base );
  fd_cstr_ncpy( cfg_base->layout.affinity, "f128", sizeof(cfg_base->layout.affinity) );
  fd_topo_initialize( cfg_base );

  /* waker is added after the affinity check and does not consume an entry. */
  ulong base_non_waker = 0UL;
  for( ulong i=0UL; i<cfg_base->topo.tile_cnt; i++ ) {
    FD_TEST( !is_backup_tile( cfg_base->topo.tiles[ i ].name ) );
    if( strcmp( cfg_base->topo.tiles[ i ].name, "waker" ) ) base_non_waker++;
  }
  FD_TEST( base_non_waker>0UL );
  FD_TEST( !strcmp( cfg_base->topo.tiles[ base_non_waker ].name, "waker" ) );

  /* Rebuild baseline with an exact-sized explicit affinity string. */
  load_default_config( cfg_base );
  build_affinity_str( cfg_base->layout.affinity, sizeof(cfg_base->layout.affinity), base_non_waker, cpus->cpu_cnt );
  fd_topo_initialize( cfg_base );
  for( ulong i=0UL; i<base_non_waker; i++ ) {
    FD_TEST( cfg_base->topo.tiles[ i ].cpu_idx==(i % cpus->cpu_cnt) );
  }

  /* Case 1: Enabling snapshot production + server with the exact same
     affinity string must boot, preserve every existing tile's index and
     CPU, and float all backup tiles after them. */
  load_default_config( cfg_test );
  cfg_test->firedancer.layout.enable_snapshot_production = 1;
  cfg_test->firedancer.snapshots.server.enabled          = 1;
  build_affinity_str( cfg_test->layout.affinity, sizeof(cfg_test->layout.affinity), base_non_waker, cpus->cpu_cnt );
  fd_topo_initialize( cfg_test );

  ulong expected_backup = 1UL + cfg_test->firedancer.layout.snapzp_tile_count + 1UL + cfg_test->firedancer.layout.snapsv_tile_count;
  FD_TEST( cfg_test->topo.tile_cnt==cfg_base->topo.tile_cnt + expected_backup );

  for( ulong i=0UL; i<base_non_waker; i++ ) {
    fd_topo_tile_t const * a = &cfg_base->topo.tiles[ i ];
    fd_topo_tile_t const * b = &cfg_test->topo.tiles[ i ];
    FD_TEST( !strcmp( a->name, b->name ) );
    FD_TEST( a->kind_id==b->kind_id );
    FD_TEST( a->cpu_idx==b->cpu_idx );
  }
  ulong idx = base_non_waker;
  FD_TEST( !strcmp( cfg_test->topo.tiles[ idx ].name, "snapmk" ) && cfg_test->topo.tiles[ idx ].cpu_idx==ULONG_MAX ); idx++;
  for( ulong j=0UL; j<cfg_test->firedancer.layout.snapzp_tile_count; j++, idx++ ) {
    FD_TEST( !strcmp( cfg_test->topo.tiles[ idx ].name, "snapzp" ) && cfg_test->topo.tiles[ idx ].kind_id==j && cfg_test->topo.tiles[ idx ].cpu_idx==ULONG_MAX );
  }
  FD_TEST( !strcmp( cfg_test->topo.tiles[ idx ].name, "snaprd" ) && cfg_test->topo.tiles[ idx ].cpu_idx==ULONG_MAX ); idx++;
  for( ulong j=0UL; j<cfg_test->firedancer.layout.snapsv_tile_count; j++, idx++ ) {
    FD_TEST( !strcmp( cfg_test->topo.tiles[ idx ].name, "snapsv" ) && cfg_test->topo.tiles[ idx ].kind_id==j && cfg_test->topo.tiles[ idx ].cpu_idx==ULONG_MAX );
  }
  FD_TEST( !strcmp( cfg_test->topo.tiles[ idx ].name, "waker" ) && cfg_test->topo.tiles[ idx ].cpu_idx==ULONG_MAX );

  /* Case 2: Extra trailing entries (partial and full) pin backup tiles
     in order without shifting any existing tile. */
  ulong partial_extra = 2UL;
  load_default_config( cfg_test );
  cfg_test->firedancer.layout.enable_snapshot_production = 1;
  cfg_test->firedancer.snapshots.server.enabled          = 1;
  build_affinity_str( cfg_test->layout.affinity, sizeof(cfg_test->layout.affinity), base_non_waker + partial_extra, cpus->cpu_cnt );
  fd_topo_initialize( cfg_test );

  for( ulong i=0UL; i<base_non_waker; i++ ) {
    FD_TEST( !strcmp( cfg_base->topo.tiles[ i ].name, cfg_test->topo.tiles[ i ].name ) );
    FD_TEST( cfg_base->topo.tiles[ i ].cpu_idx==cfg_test->topo.tiles[ i ].cpu_idx );
  }
  for( ulong j=0UL; j<expected_backup; j++ ) {
    ulong expect = j<partial_extra ? ((base_non_waker + j) % cpus->cpu_cnt) : ULONG_MAX;
    FD_TEST( cfg_test->topo.tiles[ base_non_waker + j ].cpu_idx==expect );
  }

  /* Case 3: Full trailing entries covering all backup tiles pin them all,
     and extra trailing entries beyond all tiles leave existing tiles intact. */
  for( ulong extra=0UL; extra<=5UL; extra+=5UL ) {
    load_default_config( cfg_test );
    cfg_test->firedancer.layout.enable_snapshot_production = 1;
    cfg_test->firedancer.snapshots.server.enabled          = 1;
    build_affinity_str( cfg_test->layout.affinity, sizeof(cfg_test->layout.affinity), base_non_waker + expected_backup + extra, cpus->cpu_cnt );
    fd_topo_initialize( cfg_test );

    for( ulong i=0UL; i<base_non_waker; i++ ) {
      FD_TEST( !strcmp( cfg_base->topo.tiles[ i ].name, cfg_test->topo.tiles[ i ].name ) );
      FD_TEST( cfg_base->topo.tiles[ i ].cpu_idx==cfg_test->topo.tiles[ i ].cpu_idx );
    }
    for( ulong i=0UL; i<base_non_waker + expected_backup; i++ ) {
      FD_TEST( cfg_test->topo.tiles[ i ].cpu_idx==(i % cpus->cpu_cnt) );
    }
  }

  /* Case 4: Production on with server off floats only the 8 producer
     tiles after existing tiles. */
  load_default_config( cfg_test );
  cfg_test->firedancer.layout.enable_snapshot_production = 1;
  cfg_test->firedancer.snapshots.server.enabled          = 0;
  build_affinity_str( cfg_test->layout.affinity, sizeof(cfg_test->layout.affinity), base_non_waker, cpus->cpu_cnt );
  fd_topo_initialize( cfg_test );

  ulong expected_prod = 1UL + cfg_test->firedancer.layout.snapzp_tile_count + 1UL;
  FD_TEST( cfg_test->topo.tile_cnt==cfg_base->topo.tile_cnt + expected_prod );
  for( ulong i=0UL; i<base_non_waker; i++ ) {
    FD_TEST( !strcmp( cfg_base->topo.tiles[ i ].name, cfg_test->topo.tiles[ i ].name ) );
    FD_TEST( cfg_base->topo.tiles[ i ].cpu_idx==cfg_test->topo.tiles[ i ].cpu_idx );
  }
  for( ulong j=0UL; j<expected_prod; j++ ) {
    FD_TEST( is_backup_tile( cfg_test->topo.tiles[ base_non_waker + j ].name ) );
    FD_TEST( cfg_test->topo.tiles[ base_non_waker + j ].cpu_idx==ULONG_MAX );
  }

  /* Case 5: An affinity string shorter than the non-backup tiles must
     still fail boot. */
  load_default_config( cfg_test );
  cfg_test->firedancer.layout.enable_snapshot_production = 1;
  build_affinity_str( cfg_test->layout.affinity, sizeof(cfg_test->layout.affinity), base_non_waker - 1UL, cpus->cpu_cnt );
  FD_TEST( !topo_init_succeeds( cfg_test ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
