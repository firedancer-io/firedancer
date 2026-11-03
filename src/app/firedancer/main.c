#include "topology.h"
#include "config.h"
#include "../shared/boot/fd_boot.h"
#include "../shared/commands/configure/configure.h"
#include "../shared/fd_action.h"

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
extern fd_topo_obj_callbacks_t fd_obj_cb_accdb_window;
extern fd_topo_obj_callbacks_t fd_obj_cb_backup;
extern fd_topo_obj_callbacks_t fd_obj_cb_snapin_shmem;
extern fd_topo_obj_callbacks_t fd_obj_cb_banks;
extern fd_topo_obj_callbacks_t fd_obj_cb_progcache;
extern fd_topo_obj_callbacks_t fd_obj_cb_bpf_frames;
extern fd_topo_obj_callbacks_t fd_obj_cb_rnonce_ss;
extern fd_topo_obj_callbacks_t fd_obj_cb_footer_cache;
extern fd_topo_obj_callbacks_t fd_obj_cb_ed25519_cache;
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
  &fd_obj_cb_accdb_window,
  &fd_obj_cb_backup,
  &fd_obj_cb_snapin_shmem,
  &fd_obj_cb_banks,
  &fd_obj_cb_progcache,
  &fd_obj_cb_bpf_frames,
  &fd_obj_cb_rnonce_ss,
  &fd_obj_cb_footer_cache,
  &fd_obj_cb_ed25519_cache,
  &fd_obj_cb_adminctl,
  &fd_obj_cb_sleep,
  NULL,
};

configure_stage_t * STAGES[] = {
  &fd_cfg_stage_mlx5,
  &fd_cfg_stage_iavf,
  &fd_cfg_stage_hugetlbfs,
  &fd_cfg_stage_sysctl,
  &fd_cfg_stage_hyperthreads,
  &fd_cfg_stage_bonding,
  &fd_cfg_stage_ethtool_channels,
  &fd_cfg_stage_ethtool_offloads,
  &fd_cfg_stage_ethtool_loopback,
  &fd_cfg_stage_irq_balance,
  &fd_cfg_stage_irq_affinity,
  &fd_cfg_stage_sysfs_poll,
  &fd_cfg_stage_kworkers,
  &fd_cfg_stage_cpuset,
  &fd_cfg_stage_nohz_full,
  &fd_cfg_stage_rcu_nocbs,
  &fd_cfg_stage_console,
  &fd_cfg_stage_snapshots,
  NULL,
};

FD_STATIC_ASSERT( sizeof(STAGES)/sizeof(STAGES[0])<=CONFIGURE_STAGE_COUNT, stage_array_larger_than_configure_stage_count );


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
  &fd_tile_motor,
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

extern action_t fd_action_run;
extern action_t fd_action_run1;
extern action_t fd_action_configure;
extern action_t fd_action_monitor;
extern action_t fd_action_keys;
extern action_t fd_action_ready;
extern action_t fd_action_mem;
extern action_t fd_action_netconf;
extern action_t fd_action_help;
extern action_t fd_action_metrics;
extern action_t fd_action_version;
extern action_t fd_action_shred_version;
extern action_t fd_action_watch;
extern action_t fd_action_add_authorized_voter;
extern action_t fd_action_remove_all_authorized_voters;
extern action_t fd_action_add_shred_destination;
extern action_t fd_action_set_identity;
extern action_t fd_action_get_identity;
extern action_t fd_action_failover;
extern action_t fd_action_ps;
extern action_t fd_action_monitor_gossip;
extern action_t fd_action_snapshot_create;
extern action_t fd_action_wait;

action_t * ACTIONS[] = {
  &fd_action_run,
  &fd_action_run1,
  &fd_action_configure,
  &fd_action_monitor,
  &fd_action_keys,
  &fd_action_ready,
  &fd_action_mem,
  &fd_action_netconf,
  &fd_action_help,
  &fd_action_metrics,
  &fd_action_version,
  &fd_action_shred_version,
  &fd_action_add_authorized_voter,
  &fd_action_remove_all_authorized_voters,
  &fd_action_add_shred_destination,
  &fd_action_watch,
  &fd_action_monitor_gossip,
  &fd_action_set_identity,
  &fd_action_get_identity,
  &fd_action_failover,
  &fd_action_ps,
  &fd_action_snapshot_create,
  &fd_action_wait,
  NULL,
};

int
main( int     argc,
      char ** argv ) {
  fd_config_file_t _default = fd_config_file_default();
  fd_config_file_t testnet = fd_config_file_testnet();
  fd_config_file_t devnet = fd_config_file_devnet();
  fd_config_file_t mainnet = fd_config_file_mainnet();

  fd_config_file_t * configs[] = {
    &_default,
    &testnet,
    &devnet,
    &mainnet,
    NULL
  };

  return fd_main( argc, argv, configs, fd_topo_initialize );
}

/* Kind of a hack for now, we sometimes want to view bench generation
   in the monitor binary, but it's not part of the production binary. */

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
  (void)topo;
  (void)affinity;
  (void)benchg_tile_cnt;
  (void)benchs_tile_cnt;
  (void)accounts_cnt;
  (void)transaction_mode;
  (void)contending_fraction;
  (void)cu_price_spread;
  (void)conn_cnt;
  (void)send_to_port;
  (void)send_to_ip_addr;
  (void)rpc_port;
  (void)rpc_ip_addr;
}
