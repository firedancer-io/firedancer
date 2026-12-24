#include "topology.h"
#include "config.h"
#include "../shared/fd_action.h"
#include "../shared/fd_config_private.h"
#include "../platform/fd_config_extract.h"
#include "../../ballet/toml/fd_toml.h"
#include "../../disco/topo/fd_cpu_topo.h"
#include "../../util/pod/fd_pod.h"

#include <stdio.h>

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
extern fd_topo_run_tile_t fd_tile_pfetch;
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
  &fd_tile_pfetch,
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
init_topo( config_t * cfg,
           int        snap,
           ulong      affinity_cnt,
           ulong      cpu_cnt ) {
  load_default_config( cfg );
  cfg->firedancer.layout.enable_snapshot_production = snap;
  cfg->firedancer.snapshots.server.enabled          = snap;
  char * p   = cfg->layout.affinity;
  char * end = p + sizeof(cfg->layout.affinity);
  /* Shared entries so CPUs can repeat on small hosts */
  for( ulong i=0UL; i<affinity_cnt; i++ ) {
    int n = snprintf( p, (ulong)(end-p), "%ss%lu", i ? "," : "", i % cpu_cnt );
    FD_TEST( n>0 && (ulong)n<(ulong)(end-p) );
    p += n;
  }
  fd_topo_initialize( cfg );
}

static int
is_snap_tile( char const * name ) {
  return !strcmp( name, "snapmk" ) || !strcmp( name, "snapzp" ) ||
         !strcmp( name, "snaprd" ) || !strcmp( name, "snapsv" );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_topo_cpus_t cpus[1];
  fd_topo_cpus_init( cpus );
  ulong cpu_cnt = cpus->cpu_cnt;

  /* Snapshot tiles off.  Every tile before pfetch and waker takes an
     entry. */
  init_topo( cfg_base, 0, 128UL, cpu_cnt );
  fd_topo_t const * base = &cfg_base->topo;
  ulong n = fd_topo_find_tile( base, "pfetch", 0UL );
  FD_TEST( n!=ULONG_MAX && n+2UL==base->tile_cnt );

  /* Snapshot tiles on, same affinity: existing tiles keep their index
     and CPU, snapshot tiles and pfetch float after them. */
  init_topo( cfg_test, 1, n, cpu_cnt );
  fd_topo_t const * test = &cfg_test->topo;
  ulong snap_cnt = test->tile_cnt - base->tile_cnt;
  FD_TEST( snap_cnt>=4UL );
  for( ulong i=0UL; i<n; i++ ) {
    FD_TEST( !strcmp( base->tiles[ i ].name, test->tiles[ i ].name ) );
    FD_TEST( base->tiles[ i ].kind_id==test->tiles[ i ].kind_id );
    FD_TEST( base->tiles[ i ].cpu_idx==test->tiles[ i ].cpu_idx );
  }
  for( ulong i=n; i<n+snap_cnt; i++ ) {
    FD_TEST( is_snap_tile( test->tiles[ i ].name ) );
    FD_TEST( test->tiles[ i ].cpu_idx==ULONG_MAX );
  }
  FD_TEST( !strcmp( test->tiles[ n+snap_cnt ].name, "pfetch" ) && test->tiles[ n+snap_cnt ].cpu_idx==ULONG_MAX );

  /* Trailing entries pin the snapshot tiles and pfetch in order. */
  init_topo( cfg_test, 1, n+snap_cnt+1UL, cpu_cnt );
  for( ulong i=0UL; i<=n+snap_cnt; i++ ) FD_TEST( test->tiles[ i ].cpu_idx==i % cpu_cnt );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
