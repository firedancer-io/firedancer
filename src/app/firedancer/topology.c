#include "topology.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../shared/fd_config_json.h"

#include "../../discof/poh/fd_poh.h"
#include "../../discof/replay/fd_execrp.h"
#include "../../discof/genesis/fd_genesi_tile.h"
#include "../../discof/gossip/fd_gossip_tile.h"
#include "../../discof/resolv/fd_resolv_tile.h"
#include "../../discof/replay/fd_replay_tile.h"
#include "../../discof/replay/fd_sched.h"
#include "../../discof/votor/fd_votor_tile.h"
#include "../../choreo/votor/fd_vote_serde.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../ballet/bls/fd_bls.h"
#include "../../discof/failover/fd_failover_bus.h"
#include "../../discof/failover/fd_failover_proto.h"
#include "../../discof/backup/fd_snapmk_tile.h"
#include "../../discof/backup/fd_snapsv_tile.h"
#include "../../disco/shred/fd_shred_tile.h"
#include "../../disco/store/fd_store.h"
#include "../../disco/repair/fd_repair_tile.h"
#include "../../disco/repair/fd_repair.h"
#include "../../disco/repair/fd_repair_serde.h"
#include "../../disco/repair/fd_rserve.h"
#include "../../disco/net/fd_net_tile.h"
#include "../../discof/backup/fd_backup.h"
#include "../../discof/restore/fd_snapct_tile.h"
#include "../../disco/gui/fd_gui_config_parse.h"
#include "../../disco/quic/fd_tpu.h"
#include "../../disco/quic/fd_quic_tile.h"
#include "../../disco/tiles.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/topo/fd_topob.h"
#include "../../disco/topo/fd_cpu_topo.h"
#include "../../disco/bundle/fd_bundle_tile.h"
#include "../../disco/verify/fd_verify_tile.h"
#include "../../tango/dcache/fd_dcache.h"
#include "../../disco/diag/fd_diag_tile.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../discof/restore/utils/fd_ssctrl.h"
#include "../../discof/restore/utils/fd_ssmsg.h"
#include "../../flamenco/accdb/fd_accdb_cache.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"
#include "../../flamenco/capture/fd_solcap_writer.h"
#include "../../flamenco/events/fd_event_runtime.h"
#include "../../flamenco/progcache/fd_progcache.h"
#include "../../flamenco/runtime/fd_bpf_frames.h"
#include "../../flamenco/runtime/fd_bank.h"
#include "../../flamenco/runtime/fd_cost_tracker.h"

#include <sys/random.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

/* Minimum depth of each net_shred link after scaling
   net.ingress_buffer_size by 1/shred_tile_cnt. */
#define FD_NET_SHRED_DEPTH_MIN (4096UL)

/* rserve blockdb entries; FEC roots of all of them live in the store file tail */
#define RSERVE_BLOCKDB_MAX (1UL<<15)

extern fd_topo_obj_callbacks_t * CALLBACKS[];
extern fd_topo_run_tile_t *      TILES[];

/* Each QUIC tile has one quic_verify ring per verify tile, so a verify
   tile only polls its own frags.  The rings of a QUIC tile share its
   reassembly dcache and together expose about receive_buffer_size
   frags, as many as one link to every verify tile used to; a ring is
   at least each verify tile's share. */

static ulong
quic_verify_depth( fd_config_t const * config ) {
  ulong verify_cnt = config->layout.verify_tile_count;
  return fd_ulong_pow2_up( (config->tiles.verify.receive_buffer_size+verify_cnt-1UL)/verify_cnt );
}

static ulong
tile_max_event_sz( fd_topo_tile_t const * tile ) {
  for( fd_topo_run_tile_t ** t=TILES; *t; t++ ) {
    if( FD_UNLIKELY( !strcmp( (*t)->name, tile->name ) ) ) {
      return (*t)->max_event_sz ? (*t)->max_event_sz( tile ) : 0UL;
    }
  }
  return 0UL;
}

void
wire_event_links( fd_topo_t * topo ) {
  fd_topob_wksp( topo, "event_in" );
  ulong event_tile_idx = fd_topo_find_tile( topo, "event", 0UL );
  FD_TEST( event_tile_idx!=ULONG_MAX );
  fd_topo_tile_t * event_tile = &topo->tiles[ event_tile_idx ];
  event_tile->event.reasm_sz = 0UL;

  ulong tile_cnt = topo->tile_cnt;
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    fd_topo_tile_t * tile = &topo->tiles[ i ];
    if( FD_UNLIKELY( !strcmp( tile->name, "event" ) ) ) continue;

    ulong max_sz = tile_max_event_sz( tile );
    if( FD_LIKELY( !max_sz ) ) continue;

    char link_name[ sizeof(((fd_topo_link_t *)0)->name) ];
    FD_TEST( fd_cstr_printf_check( link_name, sizeof(link_name), NULL, "%s_event", tile->name ) );

    /* Big events travel as FD_EVENT_FRAG_MTU frags, so the dcache covers
       depth frags rather than depth max-size events. */
    ulong mtu   = fd_ulong_min( max_sz, FD_EVENT_FRAG_MTU );
    ulong depth = max_sz>FD_EVENT_FRAG_MTU ? 2048UL : 1024UL;

    fd_topo_link_t * link = fd_topob_link( topo, link_name, "event_in", depth, mtu, 1UL );
    link->permit_no_producers = 1; /* written outside fd_stem; topo sees no producer */
    FD_TEST( fd_pod_insertf_ulong( topo->props, max_sz, "obj.%lu.event_max_sz", link->dcache_obj_id ) );
    event_tile->event.reasm_sz += fd_ulong_align_up( max_sz, FD_EVENT_GEN_STRUCT_ALIGN );

    tile->event_link_id = link->id;

    fd_topob_tile_uses( topo, tile, &topo->objs[ link->mcache_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, tile, &topo->objs[ link->dcache_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );

    fd_topob_tile_in( topo, "event", 0UL, "metric_in", link_name, link->kind_id, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  }
}

void
wire_replay_diff_link( fd_topo_t * topo ) {
  ulong replay_tile_id = fd_topo_find_tile( topo, "replay", 0UL );
  if( FD_UNLIKELY( replay_tile_id==ULONG_MAX || !topo->tiles[ replay_tile_id ].replay.report_runtime_diffs ) ) return;
  fd_topo_tile_t * replay = &topo->tiles[ replay_tile_id ];

  fd_topo_link_t * link = fd_topob_link( topo, "replay_diff", "event_in", 65536UL, FD_EVENT_RUNTIME_DIFF_MTU, 1UL );
  link->permit_no_producers = 1;
  FD_TEST( fd_pod_insertf_ulong( topo->props, FD_EVENT_RUNTIME_DIFF_MTU, "obj.%lu.event_max_sz", link->dcache_obj_id ) );
  topo->tiles[ fd_topo_find_tile( topo, "event", 0UL ) ].event.reasm_sz += fd_ulong_align_up( FD_EVENT_RUNTIME_DIFF_MTU, FD_EVENT_GEN_STRUCT_ALIGN );

  fd_topob_tile_uses( topo, replay, &topo->objs[ link->mcache_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_topob_tile_uses( topo, replay, &topo->objs[ link->dcache_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );

  fd_topob_tile_in( topo, "event", 0UL, "metric_in", "replay_diff", link->kind_id, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
}

fd_topo_obj_t *
setup_topo_banks( fd_topo_t *  topo,
                  char const * wksp_name,
                  ulong        max_live_slots,
                  ulong        cache_cnt,
                  ulong        stake_delegation_cache_cnt,
                  ulong        bench_max_cost_per_block ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, "banks", wksp_name );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_live_slots,             "obj.%lu.max_live_slots",             obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, cache_cnt,                  "obj.%lu.cache_cnt",                  obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, stake_delegation_cache_cnt, "obj.%lu.stake_delegation_cache_cnt", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, bench_max_cost_per_block,   "obj.%lu.bench_max_cost_per_block",   obj->id ) );
  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof( ulong ) ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, seed, "obj.%lu.seed", obj->id ) );
  return obj;
}

fd_topo_obj_t *
setup_topo_footer_cache( fd_topo_t *  topo,
                         char const * wksp_name ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, "footer_cache", wksp_name );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  ulong execrp_tile_cnt = fd_topo_tile_name_cnt( topo, "execrp" );
  for( ulong i=0UL; i<execrp_tile_cnt; i++ ) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i ) ], obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( fd_pod_insertf_ulong( topo->props, obj->id, "footer_cache" ) );
  return obj;
}

fd_topo_obj_t *
setup_topo_execrp_result( fd_topo_t *  topo,
                          char const * wksp_name,
                          ulong        execrp_tile_cnt ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, "execrp_result", wksp_name );
  FD_TEST( fd_pod_insertf_ulong( topo->props, execrp_tile_cnt, "obj.%lu.execrp_tile_cnt", obj->id ) );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
  for( ulong i=0UL; i<execrp_tile_cnt; i++ ) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i ) ], obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( fd_pod_insertf_ulong( topo->props, obj->id, "execrp_result" ) );
  return obj;
}

fd_topo_obj_t *
setup_topo_fec_sets( fd_topo_t *  topo,
                     char const * wksp_name,
                     ulong        sz ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, "fec_sets", wksp_name );
  FD_TEST( fd_pod_insertf_ulong( topo->props, sz, "obj.%lu.sz",   obj->id ) );
  return obj;
}

/* Workspace bytes reserved for the topology's own layout around the cache. */
#define PROGCACHE_WKSP_OVERHEAD_SZ ( 3UL * fd_topo_workspace_align() )

ulong
setup_topo_progcache_min_sz( ulong txn_max ) {
  ulong min_sz = fd_progcache_shmem_min_sz( txn_max );
  if( FD_UNLIKELY( !min_sz ) ) return 0UL;
  /* Smallest huge-page multiple holding the cache minimum plus the overhead,
     so a workspace of exactly this size is what gets locked. */
  return fd_ulong_align_up( min_sz + PROGCACHE_WKSP_OVERHEAD_SZ, FD_SHMEM_HUGE_PAGE_SZ );
}

void
setup_topo_progcache( fd_topo_t *  topo,
                      char const * wksp_name,
                      ulong        txn_max,
                      ulong        wksp_size ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, "progcache", wksp_name );
  FD_TEST( fd_pod_insert_ulong(  topo->props, "progcache", obj->id ) );

  ulong min_wksp_sz = setup_topo_progcache_min_sz( txn_max );
  if( FD_UNLIKELY( !min_wksp_sz ) ) {
    FD_LOG_ERR(( "Invalid [runtime]: max_live_slots is invalid" ));
  }
  if( FD_UNLIKELY( wksp_size<min_wksp_sz ) ) {
    FD_LOG_ERR(( "Invalid [runtime]: program_cache_size_mib must be at least %lu", min_wksp_sz>>20 ));
  }

  /* The workspace is exactly program_cache_size_mib: the cache gets what is
     left after the overhead.  For the default 2048 that is 2 gigantic pages. */
  ulong progcache_sz        = wksp_size - PROGCACHE_WKSP_OVERHEAD_SZ;
  ulong progcache_footprint = fd_progcache_shmem_footprint( txn_max, progcache_sz );
  if( FD_UNLIKELY( !progcache_footprint ) ) {
    FD_LOG_ERR(( "Invalid [runtime]: program_cache_size_mib must be at least %lu", min_wksp_sz>>20 ));
  }

  FD_TEST( fd_pod_insertf_ulong( topo->props, txn_max, "obj.%lu.txn_max", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, progcache_sz, "obj.%lu.progcache_sz", obj->id ) );
}

fd_topo_obj_t *
setup_topo_bpf_frames( fd_topo_t *  topo,
                       char const * wksp_name,
                       ulong        frame_cnt,
                       ulong        local_cnt,
                       ulong        join_cnt ) {
  if( FD_UNLIKELY( local_cnt>FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 ) ) {
    FD_LOG_ERR(( "Invalid [runtime]: bpf_local_frames must be at most %lu", FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 ));
  }
  ulong frame_max = FD_BPF_FRAMES_CNT_MAX-join_cnt*local_cnt;
  if( FD_UNLIKELY( frame_cnt<FD_BPF_FRAMES_HELD_CNT( local_cnt ) || frame_cnt>frame_max ) ) {
    FD_LOG_ERR(( "Invalid [runtime]: bpf_shared_frames must be in [%lu,%lu]", FD_BPF_FRAMES_HELD_CNT( local_cnt ), frame_max ));
  }
  fd_topo_obj_t * obj = fd_topob_obj( topo, "bpf_frames", wksp_name );
  FD_TEST( fd_pod_insert_ulong(  topo->props, "bpf_frames", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, frame_cnt, "obj.%lu.frame_cnt",      obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, join_cnt,  "obj.%lu.joiner_cnt_max", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, local_cnt, "obj.%lu.local_cnt",      obj->id ) );
  return obj;
}

fd_topo_obj_t *
setup_topo_store( fd_topo_t *  topo,
                  char const * wksp_name,
                  ulong        fec_max,
                  ulong        fec_data_max,
                  ulong        shred_storage_gib,
                  ulong        shred_cache_mib,
                  ulong        fec_set_cnt,
                  ulong        max_shreds_per_block,
                  char const * db_path,
                  ulong        shred_tile_cnt ) {
  if( FD_UNLIKELY( !shred_cache_mib ) )
    FD_LOG_ERR(( "tiles.shred.shred_cache_size_mib must be non-zero; the FEC payload cache cannot be disabled" ));
  if( FD_UNLIKELY( shred_cache_mib>(ULONG_MAX>>20) ) )
    FD_LOG_ERR(( "tiles.shred.shred_cache_size_mib is too large: %lu", shred_cache_mib ));
  if( FD_UNLIKELY( shred_storage_gib>FD_SHREDB_MAX_SIZE_GIB ) )
    FD_LOG_ERR(( "tiles.rserve.shred_storage_limit_gib is %lu, but the maximum supported size is %lu GiB",
                 shred_storage_gib, FD_SHREDB_MAX_SIZE_GIB ));

  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof( ulong ) ) );

  fd_topo_obj_t * obj = fd_topob_obj( topo, "store", wksp_name );
  ulong shred_cache_bytes = shred_cache_mib << 20;
  FD_TEST( fd_pod_insertf_ulong( topo->props, fec_max,           "obj.%lu.fec_max",           obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, fec_data_max,      "obj.%lu.fec_data_max",      obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, shred_storage_gib, "obj.%lu.shred_storage_gib", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, shred_cache_bytes, "obj.%lu.shred_cache_bytes", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, fec_set_cnt,       "obj.%lu.fec_set_cnt",       obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_shreds_per_block, "obj.%lu.max_shreds_per_block", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, seed,              "obj.%lu.seed",              obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, shred_tile_cnt,    "obj.%lu.shred_tile_cnt",    obj->id ) );
  if( db_path ) {
    FD_TEST( fd_pod_insertf_cstr( topo->props, db_path,          "obj.%lu.disk_path",         obj->id ) );
  }
  return obj;
}

fd_topo_obj_t *
setup_topo_txncache( fd_topo_t *  topo,
                     char const * wksp_name,
                     ulong        max_live_slots,
                     ulong        max_txn_per_slot,
                     ulong        cache_footprint ) {
  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof( ulong ) ) );

  fd_topo_obj_t * obj = fd_topob_obj( topo, "txncache", wksp_name );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_live_slots,   "obj.%lu.max_live_slots",   obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_txn_per_slot, "obj.%lu.max_txn_per_slot", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, cache_footprint,  "obj.%lu.cache_footprint",  obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, seed,             "obj.%lu.seed",             obj->id ) );

  return obj;
}

fd_topo_obj_t *
setup_topo_ed25519_cache( fd_topo_t *  topo,
                          char const * wksp_name,
                          ulong        ent_cnt ) {
  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof( ulong ) ) );

  fd_topo_obj_t * obj = fd_topob_obj( topo, "ed_cache", wksp_name );
  FD_TEST( fd_pod_insertf_ulong( topo->props, ent_cnt, "obj.%lu.ent_cnt", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, seed,    "obj.%lu.seed",    obj->id ) );
  return obj;
}

fd_topo_obj_t *
setup_topo_accdb( fd_topo_t *  topo,
                  char const * wksp_name,
                  ulong        max_accounts,
                  ulong        max_live_slots,
                  ulong        max_account_writes_per_slot,
                  ulong        partition_cnt,
                  ulong        partition_sz,
                  ulong        cache_footprint,
                  int          bundle_enabled,
                  ulong        joiner_cnt,
                  ulong        max_incremental_accounts,
                  ulong        index_ram_entries ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, "accdb", wksp_name );

  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof( ulong ) ) );

  ulong cache_min_reserved = fd_accdb_cache_min_reserved( bundle_enabled );

  /* partition_cnt is a cap: the file cannot outgrow FD_ACCDB_FILE_SZ_MAX */
  FD_CHECK_ERR( partition_sz, "invalid [development.accdb.partition_size_gib]: must be non-zero" );
  partition_cnt = fd_ulong_min( partition_cnt, FD_ACCDB_FILE_SZ_MAX/partition_sz );

  FD_TEST( fd_pod_insertf_ulong( topo->props, max_accounts,       "obj.%lu.max_accounts",       obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_live_slots,     "obj.%lu.max_live_slots",     obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_account_writes_per_slot, "obj.%lu.max_account_writes_per_slot", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, partition_cnt,      "obj.%lu.partition_cnt",      obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, partition_sz,       "obj.%lu.partition_sz",       obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, cache_footprint,    "obj.%lu.cache_footprint",    obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, cache_min_reserved, "obj.%lu.cache_min_reserved", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, (ulong)!!bundle_enabled, "obj.%lu.bundle_enabled", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, joiner_cnt,         "obj.%lu.joiner_cnt",         obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, max_incremental_accounts, "obj.%lu.max_incremental_accounts", obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, seed,               "obj.%lu.seed",               obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, index_ram_entries,  "obj.%lu.index_ram_entries",  obj->id ) );

  return obj;
}

void
fd_topo_initialize( config_t * config ) {
  ulong net_tile_cnt    = config->layout.net_tile_count;
  ulong shred_tile_cnt  = config->layout.shred_tile_count;
  ulong quic_tile_cnt   = config->layout.quic_tile_count;
  ulong verify_tile_cnt = config->layout.verify_tile_count;
  ulong resolv_tile_cnt = config->firedancer.layout.resolv_tile_count;
  ulong dedup_tile_cnt  = config->firedancer.layout.dedup_tile_count;
  ulong execle_tile_cnt = config->firedancer.layout.execle_tile_count;
  ulong snapzp_tile_cnt = config->firedancer.layout.enable_snapshot_production
                          ? config->firedancer.layout.snapzp_tile_count : 0UL;
  ulong snapsv_tile_cnt = ( config->firedancer.snapshots.server.enabled &&
                            config->firedancer.layout.enable_snapshot_production )
                          ? config->firedancer.layout.snapsv_tile_count : 0UL;
  ulong snapdc_tile_cnt = config->firedancer.layout.snapdc_tile_count;
  ulong snapin_tile_cnt = config->firedancer.layout.snapin_tile_count;

  ulong gossvf_tile_cnt = config->firedancer.layout.gossvf_tile_count;
  ulong execrp_tile_cnt = config->firedancer.layout.execrp_tile_count;
  ulong sign_tile_cnt   = config->firedancer.layout.sign_tile_count;

  ulong genesis_max_message_size = config->firedancer.development.genesis.max_file_size_mib << 20;

  int snapshots_enabled   = !!config->gossip.entrypoints_cnt;
  int snapmk_enabled      = !!snapzp_tile_cnt;
  int rpc_enabled         = config->tiles.rpc.enabled;
  int telemetry_enabled   = config->telemetry && strcmp( config->tiles.event.url, "" );
  int leader_enabled      = !!config->firedancer.layout.enable_block_production;
  int rserve_enabled      = config->tiles.rserve.enabled;
  int efficient_mode      = !strcmp( config->firedancer.layout.mode, "efficient" );
  int failover_enabled    = 1;

  if( FD_UNLIKELY( snapmk_enabled ) ) {
    FD_CHECK_ERR( config->firedancer.snapshots.max_full_snapshots_to_keep,
                  "[snapshots.max_full_snapshots_to_keep] must be nonzero when [layout.snapzp_tile_count] is nonzero" );
    FD_CHECK_ERR( !config->firedancer.snapshots.incremental_snapshot_interval_blocks ||
                  config->firedancer.snapshots.max_incremental_snapshots_to_keep,
                  "[snapshots.max_incremental_snapshots_to_keep] must be nonzero when incremental snapshot production is enabled" );
  }

  fd_topo_t * topo = fd_topob_new( &config->topo, config->name );

  topo->max_page_size = fd_cstr_to_shmem_page_sz( config->hugetlbfs.max_page_size );
  topo->gigantic_page_threshold = config->hugetlbfs.gigantic_page_threshold_mib << 20;

  int solcap_enabled = strlen( config->capture.solcap_capture ) > 0;

  /*             topo, name */
  fd_topob_wksp( topo, "metric" );
  fd_topob_wksp( topo, "diag"   );
  fd_topob_wksp( topo, "genesi" );
  fd_topob_wksp( topo, "ipecho" );
  fd_topob_wksp( topo, "gossvf" );
  fd_topob_wksp( topo, "gossip" );
  fd_topob_wksp( topo, "shred"  );
  fd_topob_wksp( topo, "repair" );
  if( rserve_enabled ) fd_topob_wksp( topo, "rserve" );
  fd_topob_wksp( topo, "replay" )->demote_ok = 1; /* sched/rdisp ~200 2MiB pages, within STLB reach */
  fd_topob_wksp( topo, "accdb"  );
  fd_topob_wksp( topo, "execrp" )->demote_ok = 1; /* sequential-fill serialization buffers */
  fd_topob_wksp( topo, "votor"  )->demote_ok = 1; /* off the exec/replay/pack path */
  fd_topob_wksp( topo, "sign"   )->core_dump_level = FD_TOPO_CORE_DUMP_LEVEL_NEVER;
  fd_topob_wksp( topo, "admin"  )->core_dump_level = FD_TOPO_CORE_DUMP_LEVEL_NEVER;
  /* The failov tile keeps TLS session keys in its scratch, so its
     workspace stays out of core dumps like admin and sign. */
  if( FD_LIKELY( failover_enabled ) ) fd_topob_wksp( topo, "failov" )->core_dump_level = FD_TOPO_CORE_DUMP_LEVEL_NEVER;

  if( leader_enabled ) {
    fd_topob_wksp( topo, "quic"   );
    fd_topob_wksp( topo, "verify" );
    fd_topob_wksp( topo, "dedup"  );
    fd_topob_wksp( topo, "resolv" );
    fd_topob_wksp( topo, "pack"   );
    fd_topob_wksp( topo, "execle" )->demote_ok = 1; /* same layout as execrp, leader slots only */
    fd_topob_wksp( topo, "motor"  );
  } else {
    execle_tile_cnt = 0UL;
    resolv_tile_cnt = 0UL;
    quic_tile_cnt   = 0UL;
    verify_tile_cnt = 0UL;
    config->tiles.bundle.enabled = 0;
  }
  fd_topob_wksp( topo, "metric_in"    );
  if( FD_LIKELY( config->tiles.gui.enabled ) ) fd_topob_wksp( topo, "diag_gui" );
  if( FD_LIKELY( config->tiles.gui.enabled ) ) fd_topob_wksp( topo, "gossip_gui" );
  if( FD_LIKELY( config->tiles.gui.enabled ) ) fd_topob_wksp( topo, "votor_gui"  );
  if( FD_LIKELY( config->tiles.gui.enabled ) && !efficient_mode ) fd_topob_wksp( topo, "execrp_gui" );

  fd_topob_wksp( topo, "net_gossip"   );
  fd_topob_wksp( topo, "net_shred"    );
  fd_topob_wksp( topo, "net_repair"   );
  if( rserve_enabled ) fd_topob_wksp( topo, "net_rserve" );
  fd_topob_wksp( topo, "net_votor" );
  if( leader_enabled ) fd_topob_wksp( topo, "net_quic" );

  fd_topob_wksp( topo, "genesi_out"    );
  fd_topob_wksp( topo, "ipecho_out"    );
  fd_topob_wksp( topo, "gossvf_gossip" );
  fd_topob_wksp( topo, "gossip_gossvf" );
  fd_topob_wksp( topo, "gossip_ciaddr" );
  if( FD_LIKELY( config->tiles.gui.enabled ) ) fd_topob_wksp( topo, "gossip_ciseen" );
  fd_topob_wksp( topo, "gossip_misc"   );

  fd_topob_wksp( topo, "shred_out"     );
  fd_topob_wksp( topo, "shred_repair"  );
  if( efficient_mode ) fd_topob_wksp( topo, "shred_bat" );
  fd_topob_wksp( topo, "repair_out" );
  fd_topob_wksp( topo, "replay_epoch"  );
  fd_topob_wksp( topo, "replay_execrp" );
  fd_topob_wksp( topo, "replay_out"    );
  fd_topob_wksp( topo, "replay_slot"   );
  if( efficient_mode ) fd_topob_wksp( topo, "replay_bat" );
  fd_topob_wksp( topo, "votor_out" );

  if( leader_enabled ) {
    fd_topob_wksp( topo, "quic_verify"   );
    fd_topob_wksp( topo, "verify_dedup"  );
    fd_topob_wksp( topo, "dedup_resolv"  );
    fd_topob_wksp( topo, "resolv_pack"   );
    fd_topob_wksp( topo, "pack_poh"      );
    fd_topob_wksp( topo, "pack_execle"   );
    fd_topob_wksp( topo, "resolv_replay" );
    fd_topob_wksp( topo, "execle_poh"    );
    fd_topob_wksp( topo, "execle_busy"   );
    fd_topob_wksp( topo, "poh_shred"     );
  }

  fd_topob_wksp( topo, "adminctl"      )->core_dump_level = FD_TOPO_CORE_DUMP_LEVEL_NEVER;

  fd_topob_wksp( topo, "progcache"     )->demote_ok = 1; /* miss-path only, ~450 2MiB pages, within STLB reach */
  fd_topob_wksp( topo, "txncache"      );
  fd_topob_wksp( topo, "accdb_data"    )->core_dump_level = FD_TOPO_CORE_DUMP_LEVEL_FULL;
  fd_topob_wksp( topo, "banks"         )->demote_ok = 1; /* exec hot set (bank, cost tracker, lthash) ~460 2MiB pages, within STLB reach */
  fd_topo_wksp_t * store_wksp = fd_topob_wksp( topo, "store" );
  store_wksp->core_dump_level = FD_TOPO_CORE_DUMP_LEVEL_FULL;
  store_wksp->demote_ok = 1; /* bulk sequential FEC payload copies */
  fd_topob_wksp( topo, "rnonce"        );

  fd_topob_wksp( topo, "gossip_sign"   );
  fd_topob_wksp( topo, "sign_gossip"   );

  fd_topob_wksp( topo, "shred_sign"    );
  fd_topob_wksp( topo, "sign_shred"    );

  fd_topob_wksp( topo, "repair_sign"   );
  fd_topob_wksp( topo, "sign_repair"   );

  if( rserve_enabled ) {
    fd_topob_wksp( topo, "rserve_sign"   );
    fd_topob_wksp( topo, "sign_rserve"   );
    fd_topob_wksp( topo, "repair_rserve" );
  }

  fd_topob_wksp( topo, "votor_sign"  );
  fd_topob_wksp( topo, "sign_votor"  );
  fd_topob_wksp( topo, "votor_bls"   );
  fd_topob_wksp( topo, "bls_votor"   );

  if( FD_LIKELY( failover_enabled ) ) {
    fd_topob_wksp( topo, "failov_sign" );
    fd_topob_wksp( topo, "sign_failov" );
  }

  fd_topob_wksp( topo, "execrp_replay" );
  fd_topob_wksp( topo, "admin_shred"   );
  if( FD_LIKELY( failover_enabled ) ) {
    fd_topob_wksp( topo, "admin_failov" );
    fd_topob_wksp( topo, "failov_admin" );
    fd_topob_wksp( topo, "failov_votor" );
    fd_topob_wksp( topo, "votor_hist"   );
    if( !config->tiles.gui.enabled ) fd_topob_wksp( topo, "gossip_ciseen" );
  }

  if( FD_LIKELY( snapshots_enabled ) ) {
    fd_topob_wksp( topo, "snapct"      );
    fd_topob_wksp( topo, "snapld"      );
    fd_topob_wksp( topo, "snapdc"      );
    fd_topob_wksp( topo, "snapct_ld"   );
    fd_topob_wksp( topo, "snapld_dc"   );
    fd_topob_wksp( topo, "snapdc_in"   );
    fd_topob_wksp( topo, "snapin_ct"   );
    fd_topob_wksp( topo, "snapin_shmem" );

    if( FD_LIKELY( config->tiles.gui.enabled ) ) fd_topob_wksp( topo, "snapct_gui"  );
    if( FD_LIKELY( config->tiles.gui.enabled ) ) fd_topob_wksp( topo, "snapin_gui"  );
    fd_topob_wksp( topo, "snapin_manif" );
  }
  if( snapmk_enabled ) {
    fd_topob_wksp( topo, "snapmk"        );
    fd_topob_wksp( topo, "snapzp"        );
    fd_topob_wksp( topo, "snapmk_zp"     );
    fd_topob_wksp( topo, "replay_snapmk" );
    fd_topob_wksp( topo, "snapmk_out"    );
    fd_topob_wksp( topo, "snaprd"        );
    fd_topob_wksp( topo, "snaprd_out"    );
    if( snapsv_tile_cnt ) {
      fd_topob_wksp( topo, "snapsv"     );
      fd_topob_wksp( topo, "snapsv_out" );
    }
  }

  #define FOR(cnt) for( ulong i=0UL; i<cnt; i++ )

  /* shred_out carries at most one frag per received/reconstructed
     shred plus one per FEC completion: ~6k frags/s at mainnet load, so
     4096 is ~0.7s of buffer against consumers (rserve, rotor, gui) that
     drain frags in well under a microsecond. */
  ulong shred_depth = 4096UL;

  /* Under Alpenglow, repair redelivers every FEC set replay can hold when
     replay loses a parent bank, and polls nothing until that is
     published, so repair_out holds all of it. */

  ulong repair_out_depth = fd_ulong_pow2_up( config->firedancer.consensus.max_unfinalized_slots * (config->limits.max_shreds_per_block/FD_FEC_SHRED_CNT) );

  /*                                  topo, link_name,       wksp_name,       depth,                                    mtu,                           burst */
  /* gossip_net egress is ~5-20k pps: 8192 is 0.4-1.6s of net tile
     stall tolerance (net drains at line rate).  shred_net (turbine
     retransmit + leader shreds) can burst a few 100k pps on
     high-stake nodes: 16384 keeps 80+ ms of absorption there.  Both
     are consumed unreliably, so overrun drops the packet and the
     protocol retries. */
  /**/                 fd_topob_link( topo, "gossip_net",    "net_gossip",    8192UL,                                   FD_GOSSIP_NET_MTU,             1UL );
  FOR(shred_tile_cnt)  fd_topob_link( topo, "shred_net",     "net_shred",     16384UL,                                  FD_SHRED_NET_MTU,              1UL );
  /**/                 fd_topob_link( topo, "repair_net",    "net_repair",    config->net.ingress_buffer_size,          FD_REPAIR_NET_MTU,             1UL );
  FOR(quic_tile_cnt)   fd_topob_link( topo, "quic_net",      "net_quic",      config->net.ingress_buffer_size,          FD_QUIC_NET_MTU,               1UL );

  if( FD_LIKELY( rserve_enabled ) ) {
    /**/               fd_topob_link( topo, "rserve_net",    "net_rserve",    config->net.ingress_buffer_size,          FD_RSERVE_NET_MTU,             1UL );
    /**/               fd_topob_link( topo, "rserve_sign",   "rserve_sign",   FD_RSERVE_SIGN_MAX,                       32UL,                          1UL );
    /**/               fd_topob_link( topo, "sign_rserve",   "sign_rserve",   FD_RSERVE_SIGN_MAX,                       sizeof(fd_ed25519_sig_t),      1UL );
    /**/               fd_topob_link( topo, "repair_rserve", "repair_rserve", 2048UL,                                   sizeof(fd_repair_out_blk_t),   1UL );
  }

  if( FD_LIKELY( snapshots_enabled ) ) {
    /* TODO: Revisit the depths of all the snapshot links */
    /**/                 fd_topob_link( topo, "snapct_ld",     "snapct_ld",     128UL,                                    sizeof(fd_ssctrl_msg_t),       1UL );
    /**/                 fd_topob_link( topo, "snapld_dc",     "snapld_dc",     FD_SNAPSHOT_DATA_DEPTH,                   FD_SNAPSHOT_DATA_MTU,          1UL );
    FOR(snapdc_tile_cnt) fd_topob_link( topo, "snapdc_in",     "snapdc_in",     FD_SNAPSHOT_DC_IN_DEPTH,                  FD_SNAPSHOT_DATA_MTU,          1UL );

    /**/                 fd_topob_link( topo, "snapin_manif",  "snapin_manif",  2UL,                                      sizeof(fd_snapshot_manifest_t),1UL ); /* FULL, INCREMENTAL and DONE (empty); snapshot retries may publish again */
    /**/                 fd_topob_link( topo, "snapct_repr",   "snapct",        128UL,                                    0UL,                           1UL )->permit_no_consumers = 1; /* TODO: wire in repair later */
    if( FD_LIKELY( config->tiles.gui.enabled ) ) {
      /**/               fd_topob_link( topo, "snapct_gui",    "snapct_gui",    128UL,                                    sizeof(fd_snapct_update_t),    1UL );
      FOR(snapin_tile_cnt) fd_topob_link( topo, "snapin_gui",    "snapin_gui",    128UL,                                    FD_GUI_CONFIG_PARSE_MAX_VALID_ACCT_SZ, 1UL );
    }
    FOR(snapin_tile_cnt) fd_topob_link( topo, "snapin_ct",     "snapin_ct",     128UL,                                    0UL,                           1UL );
  }
  FOR(snapzp_tile_cnt) fd_topob_link( topo, "snapmk_zp",     "snapmk_zp",     1024UL,                                   sizeof(fd_backup_frag_t),      1UL );
  if( snapmk_enabled ) fd_topob_link( topo, "replay_snapmk", "replay_snapmk", 16UL,                                     sizeof(fd_replay_snap_start_t),1UL );
  if( snapmk_enabled ) fd_topob_link( topo, "snapmk_out",    "snapmk_out",    128UL,                                    sizeof(fd_snapmk_msg_t),       1UL );
  if( snapmk_enabled ) fd_topob_link( topo, "snaprd_out",    "snaprd_out",    16UL,                                     FD_BACKUP_RD_MTU,              1UL );
  FOR(snapsv_tile_cnt) fd_topob_link( topo, "snapsv_out",    "snapsv_out",    16384UL,                                  sizeof(fd_snapsv_msg_t),       1UL )->permit_no_consumers = 1;
  fd_topo_obj_t * zp_fseq = NULL;
  if( snapmk_enabled ) {
    zp_fseq = fd_topob_obj( topo, "fseq", "snapmk" );
    FD_TEST( fd_pod_insert_ulong( topo->props, "snapzp.fseq", zp_fseq->id ) );

    fd_topo_obj_t * backup = fd_topob_obj( topo, "backup", "snapmk" );
    FD_TEST( fd_pod_insertf_ulong( topo->props, config->firedancer.accounts.max_accounts, "obj.%lu.max_accounts", backup->id ) );
    FD_TEST( fd_pod_insert_ulong( topo->props, "backup", backup->id ) );
  }

  /**/                 fd_topob_link( topo, "genesi_out",    "genesi_out",    1UL,                                      fd_genesi_tile_mtu( genesis_max_message_size ), 1UL );
  /**/                 fd_topob_link( topo, "ipecho_out",    "ipecho_out",    2UL,                                      0UL,                           1UL );
  /* Mainnet post-filter gossip ingress is <=7.5k pps/link; 2048
     verified packets is ~0.27s of buffering at that rate (~27ms at
     10x), and the MTU is 25 KiB so depth is the dominant cost.
     Consumer is unreliable: overrun drops, gossip retransmits. */
  FOR(gossvf_tile_cnt) fd_topob_link( topo, "gossvf_gossip", "gossvf_gossip", 2048UL,                                   FD_GOSSIP_GOSSVF_MTU,          1UL );
  /**/                 fd_topob_link( topo, "gossip_gossvf", "gossip_gossvf", 2048UL,                                   sizeof(fd_gossip_ping_update_t), 1UL ); /* min pow2 >= gossip's STEM_BURST */
  /**/                 fd_topob_link( topo, "gossip_ciaddr", "gossip_ciaddr", 16384UL,                                  sizeof(fd_gossip_update_message_t), 1UL ); /* ~2 s of mainnet CI updates, >= gossip's STEM_BURST */
  if( FD_LIKELY( config->tiles.gui.enabled ) ) {
                       fd_topob_link( topo, "gossip_ciseen", "gossip_ciseen", 16384UL,                                  FD_GOSSIP_UPDATE_SZ_CONTACT_INFO, 1UL ); /* CONTACT_INFO and CONTACT_INFO_REMOVE only */
  }
  /**/                 fd_topob_link( topo, "gossip_misc",   "gossip_misc",   2048UL,                                   0UL,                                1UL ); /* WFS_DONE only, no duplicate-shred reader */

  if( FD_UNLIKELY( quic_tile_cnt && verify_tile_cnt+1UL>FD_TOPO_MAX_TILE_OUT_LINKS ) )
    FD_LOG_ERR(( "[layout.verify_tile_count] is %lu but a QUIC tile can publish to at most %lu verify tiles", verify_tile_cnt, FD_TOPO_MAX_TILE_OUT_LINKS-1UL ));
  FOR(quic_tile_cnt) { /* quic i, verify v is i*verify_cnt+v */
    ulong            depth = quic_verify_depth( config );
    ulong            reasm = config->tiles.quic.txn_reassembly_count;
    fd_topo_link_t * ring0 = fd_topob_link( topo, "quic_verify", "quic_verify", depth, sizeof(fd_tpu_msg_t), reasm );
    FD_TEST( fd_pod_insertf_ulong( topo->props, fd_dcache_req_data_sz( sizeof(fd_tpu_msg_t), depth*verify_tile_cnt, reasm, 1 ), "obj.%lu.data_sz", ring0->dcache_obj_id ) );
    for( ulong v=1UL; v<verify_tile_cnt; v++ ) fd_topob_link_shared( topo, "quic_verify", "quic_verify", depth, ring0 );
  }
  FOR(verify_tile_cnt*dedup_tile_cnt)
                       fd_topob_link( topo, "verify_dedup", "verify_dedup",   1024UL,                                   FD_TPU_PARSED_MTU,             FD_VERIFY_BATCH_TXN_MAX ); /* shallow enough to stay in cache */
  /**/                 fd_topob_link( topo, "replay_epoch",  "replay_epoch",  32UL,                                     FD_EPOCH_OUT_MTU,              1UL ); /* replay publishes two epochs at boot and must keep replay's STEM_BURST credits after */
  /* In efficient mode dedup and pack read replay_bat, which is
     replay_out with TXN_EXECUTED batched (see fd_replay_bat_rec_t), so
     they wake per batch rather than per transaction.  Without the gui
     replay_out then only stages messages; a short depth keeps the
     memory. */
  /**/                 fd_topob_link( topo, "replay_out",    "replay_out",    efficient_mode && !config->tiles.gui.enabled ? 64UL : 16384UL, sizeof(fd_replay_message_t),   1UL )->permit_no_consumers = 1; /* ~0.25s of per-txn msgs at 65k TPS catchup replay; floor, do not cut further */
  /**/                 fd_topob_link( topo, "replay_slot",   "replay_slot",   4096UL,                                   sizeof(fd_replay_message_t),   1UL );
  /**/                 fd_topob_link( topo, "replay_repair", "replay_slot",   16UL,                                     sizeof(fd_replay_message_t),   1UL ); /* REPLAY_SIG_MISSING_FEC; depth >= replay's STEM_BURST */
  if( efficient_mode ) fd_topob_link( topo, "replay_bat",    "replay_bat",    4096UL,                                   FD_REPLAY_BAT_MTU,             1UL )->permit_no_consumers = 1; /* ~330 MB like the old replay_out; 4096 batches are 4k-64k txns */
  char const * replay_rd = efficient_mode ? "replay_bat" : "replay_out";
  FOR(execrp_tile_cnt) fd_topob_link( topo, "replay_execrp", "replay_execrp", 64UL,                                     sizeof(fd_execrp_task_msg_t),  1UL ); /* one task in flight per tile; depth >= replay's STEM_BURST plus slack for credits refreshed only at housekeeping */
  /**/                 fd_topob_link( topo, "admin_replay",  "replay",        32UL,                                     0UL,                           1UL );
  /**/                 fd_topob_link( topo, "replay_admin",  "replay",        32UL,                                     0UL,                           1UL );
  /**/                 fd_topob_link( topo, "admin_shred",   "admin_shred",   32UL,                                     0UL,                           1UL );
  FOR(shred_tile_cnt)  fd_topob_link( topo, "shred_admin",   "admin_shred",   256UL,                                    0UL,                           1UL ); /* depth >= shred's STEM_BURST */
  if( FD_LIKELY( failover_enabled ) ) {
    /**/               fd_topob_link( topo, "admin_failov",  "admin_failov",  32UL,                                     FD_FAILOVER_BUS_MTU,           1UL );
    /**/               fd_topob_link( topo, "failov_admin",  "failov_admin",  32UL,                                     FD_FAILOVER_BUS_MTU,           1UL );
    /**/               fd_topob_link( topo, "failov_votor",  "failov_votor",  32UL,                                     FD_VOTOR_ADOPT_REQ_HDR_SZ+FD_FAILOVER_STATE_MAX, 1UL );
    /**/               fd_topob_link( topo, "votor_failov",  "failov_votor",  32UL,                                     sizeof(fd_votor_adopt_result_t), 1UL );
    /**/               fd_topob_link( topo, "votor_hist",    "votor_hist",    1024UL,                                   sizeof(fd_votor_hist_msg_t),     1UL );
    if( !config->tiles.gui.enabled ) {
                       fd_topob_link( topo, "gossip_ciseen", "gossip_ciseen", 65536UL*2UL,                              sizeof(fd_gossip_update_message_t), 1UL );
    }
  }
  ulong mblk_txn_max = fd_ulong_if( config->tiles.bundle.enabled, FD_PACK_MAX_TXN_PER_BUNDLE, 1UL ); /* pack schedules 1 txn per non-bundle microblock */
  if( leader_enabled ) {
    FOR(dedup_tile_cnt)    fd_topob_link( topo, "dedup_resolv",  "dedup_resolv",  16384UL,                                  FD_TPU_PARSED_MTU,             1UL );
    FOR(resolv_tile_cnt)   fd_topob_link( topo, "resolv_pack",   "resolv_pack",   4096UL,                                   FD_TPU_RESOLVED_MTU,           1UL );
    /**/                   fd_topob_link( topo, "pack_poh",      "pack_poh",      4096UL,                                   sizeof(fd_done_packing_t),     1UL );
    FOR(execle_tile_cnt)   fd_topob_link( topo, "execle_poh",    "execle_poh",    4096UL,                                   FD_EXECLE_POH_MTU_TXN( mblk_txn_max ), 1UL );
    FOR(execle_tile_cnt)   fd_topob_link( topo, "pack_execle",   "pack_execle",   128UL,                                     FD_PACK_EXECLE_MTU_TXN( mblk_txn_max ), 1UL ); /* execle returns credits per frag, so this can be shallow enough for pack to keep in cache */
    if( FD_LIKELY( config->tiles.pack.use_consumed_cus ) ) {
      FOR(execle_tile_cnt) fd_topob_link( topo, "execle_pack",   "execle_busy",   1024UL,                                   FD_PACK_REBATE_MAX_SZ,         1UL );
    }
    /**/                   fd_topob_link( topo, "poh_shred",     "poh_shred",     4096UL,                                   FD_POH_SHRED_MTU_TXN( mblk_txn_max ), 1UL );
    /**/                   fd_topob_link( topo, "poh_replay",    "motor",         4096UL,                                   sizeof(fd_poh_leader_slot_ended_t), 1UL );
  }

  FOR(resolv_tile_cnt) fd_topob_link( topo, "resolv_replay", "resolv_replay", 4096UL,                                   sizeof(fd_resolv_slot_exchanged_t), 1UL );

  FOR(shred_tile_cnt)  fd_topob_link( topo, "shred_sign",    "shred_sign",    128UL,                                    32UL,                          1UL );
  FOR(shred_tile_cnt)  fd_topob_link( topo, "sign_shred",    "sign_shred",    128UL,                                    sizeof(fd_ed25519_sig_t),      1UL );

  /**/                 fd_topob_link( topo, "gossip_sign",   "gossip_sign",   128UL,                                    2048UL,                        1UL ); /* TODO: Where does 2048 come from? Depth probably doesn't need to be 128 */
  /**/                 fd_topob_link( topo, "sign_gossip",   "sign_gossip",   128UL,                                    sizeof(fd_ed25519_sig_t),      1UL ); /* TODO: Depth probably doesn't need to be 128 */

  FOR(sign_tile_cnt-1) fd_topob_link( topo, "repair_sign",   "repair_sign",   256UL,                                    FD_REPAIR_SIG_SER_MAX,         1UL ); /* See repair_tile.c for explanation */
  FOR(sign_tile_cnt-1) fd_topob_link( topo, "sign_repair",   "sign_repair",   256UL,                                    sizeof(fd_ed25519_sig_t),      1UL );

  if( FD_LIKELY( failover_enabled ) ) {
    /**/               fd_topob_link( topo, "failov_sign",   "failov_sign",   128UL,                                    130UL,                         1UL );
    /**/               fd_topob_link( topo, "sign_failov",   "sign_failov",   128UL,                                    sizeof(fd_ed25519_sig_t),      1UL );
  }

  FOR(shred_tile_cnt)  fd_topob_link( topo, "shred_repair",  "shred_repair",  1024UL,                                   FD_REPAIR_NET_FRAME_MAX,        1UL                 );
  /* In efficient mode the readers of shred_out that tolerate a few ms
     (rserve, gui) read it batched on shred_bat instead, so they
     wake per batch rather than per shred (see fd_shred_bat_rec_t).
     rotor reads it too: the shred tile then also batches every FEC
     complete and eviction and flushes on each complete, so FEC
     completion is not delayed.  shred_out then has no reader.  2048
     batches are 32k-64k shreds, similar backpressure headroom to
     shred_out. */
  int rotor_bat = efficient_mode;
  FOR(shred_tile_cnt)  fd_topob_link( topo, "shred_out",     "shred_out",     shred_depth,                              sizeof(fd_shred_message_t),    FD_SHRED_STEM_BURST )->permit_no_consumers = !!rotor_bat;
  if( efficient_mode ) {
    FOR(shred_tile_cnt) fd_topob_link( topo, "shred_bat",    "shred_bat",     2048UL,                                   FD_SHRED_BAT_MTU,              1UL )->permit_no_consumers = 1;
  }
  char const * shred_rd = efficient_mode ? "shred_bat" : "shred_out";
  /**/                 fd_topob_link( topo, "repair_out",    "repair_out",    repair_out_depth,                         sizeof(fd_repair_out_fec_t),   1UL );

  FOR(execrp_tile_cnt) fd_topob_link( topo, "execrp_replay", "execrp_replay", 4096UL,                                   sizeof(fd_execrp_task_done_msg_t), 1UL ); /* sized for gui (reliable) lag, ~630ms/link at 65k TPS catchup */
  if( FD_LIKELY( config->tiles.gui.enabled ) ) {
    fd_topob_link( topo, "diag_gui", "diag_gui", 4UL, sizeof(fd_diag_system_resources_t), 1UL );
    /**/                 fd_topob_link( topo, "gossip_gui",  "gossip_gui",    256UL,                                    FD_GUI_GOSSIP_BW_MTU,          1UL );
    FOR(gossvf_tile_cnt) fd_topob_link( topo, "gossvf_gui",  "gossip_gui",    256UL,                                    FD_GUI_GOSSIP_BW_MTU,          1UL );
    /* The TXN_EXEC and LTHASH completions of execrp_replay, without
       the sigverify, poh and other ones. */
    if( !efficient_mode ) { /* the gui reads the transaction stream on replay_out instead */
    FOR(execrp_tile_cnt) fd_topob_link( topo, "execrp_gui",  "execrp_gui",    16384UL,                                  sizeof(fd_execrp_gui_msg_t),   1UL );
    }
  }

  ushort parsed_tile_to_cpu[ FD_TILE_MAX ];
  /* Unassigned tiles will be floating, unless auto topology is enabled. */
  for( ulong i=0UL; i<FD_TILE_MAX; i++ ) parsed_tile_to_cpu[ i ] = USHORT_MAX;

  int is_auto_affinity = !strcmp( config->layout.affinity, "auto" );

  fd_topo_cpus_t cpus[1];
  fd_topo_cpus_init( cpus );

  ulong affinity_tile_cnt = 0UL;
  if( FD_LIKELY( !is_auto_affinity ) ) affinity_tile_cnt = fd_topob_parse_affinity_cstr( config->layout.affinity, parsed_tile_to_cpu, 1, 1 );

  ulong tile_to_cpu[ FD_TILE_MAX ];
  for( ulong i=0UL; i<FD_TILE_MAX; i++ ) tile_to_cpu[ i ] = ULONG_MAX;

  for( ulong i=0UL; i<affinity_tile_cnt; i++ ) {
    ushort cpu_idx = (ushort)( parsed_tile_to_cpu[ i ] & ~FD_TOPOB_CPU_SHARED );
    if( FD_UNLIKELY( parsed_tile_to_cpu[ i ]!=USHORT_MAX && cpu_idx>=cpus->cpu_cnt ) )
      FD_LOG_ERR(( "The CPU affinity string in the configuration file under [layout.affinity] specifies a CPU index of %hu, but the system "
                   "only has %lu CPUs. You should either change the CPU allocations in the affinity string, or increase the number of CPUs "
                   "in the system.",
                   cpu_idx, cpus->cpu_cnt ));
    tile_to_cpu[ i ] = fd_ulong_if( parsed_tile_to_cpu[ i ]==USHORT_MAX, ULONG_MAX, (ulong)parsed_tile_to_cpu[ i ] );
  }

  if( FD_UNLIKELY( efficient_mode ) ) fd_topob_sleep( topo, "metric_in", tile_to_cpu[ topo->tile_cnt ] );

  fd_topos_net_tiles( topo, net_tile_cnt, &config->net, config->tiles.netlink.max_routes, config->tiles.netlink.max_peer_routes, config->tiles.netlink.max_neighbors, tile_to_cpu );

  /* Each RX link pins depth UMEM frames per net tile.  net_rserve
     carries inbound repair-serve requests (~5-20k pps aggregate,
     best-effort QoS where a dropped request just retries against
     another validator), so 2048 is 100ms+ of consumer stall
     tolerance.  Unreliable, drop-by-design. */
  FOR(net_tile_cnt) fd_topos_net_rx_link( topo, "net_gossvf", i, config->net.ingress_buffer_size );
  if( rserve_enabled ) FOR(net_tile_cnt) fd_topos_net_rx_link( topo, "net_rserve", i, 2048UL );
  if( leader_enabled ) FOR(net_tile_cnt) fd_topos_net_rx_link( topo, "net_quic",   i, config->net.ingress_buffer_size );

  /*                                  topo, tile_name, tile_wksp, metrics_wksp, cpu_idx,                       uses_id_keyswitch, uses_av_keyswitch, is_waker_client */
  /**/                 fd_topob_tile( topo, "metric",  "metric",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 1 );
  /**/                 fd_topob_tile( topo, "diag",    "diag",    "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 0 );
  if( FD_LIKELY( config->tiles.gui.enabled ) )
    fd_topob_tile_out( topo, "diag", 0UL, "diag_gui", 0UL );

  if( FD_LIKELY( snapshots_enabled ) ) {
    /**/                 fd_topob_tile( topo, "snapct", "snapct", "metric_in", tile_to_cpu[ topo->tile_cnt ],    0,                 0,                 1 )->allow_shutdown = 1;
    /**/                 fd_topob_tile( topo, "snapld", "snapld", "metric_in", tile_to_cpu[ topo->tile_cnt ],    0,                 0,                 1 )->allow_shutdown = 1;
    FOR(snapdc_tile_cnt) fd_topob_tile( topo, "snapdc", "snapdc", "metric_in", tile_to_cpu[ topo->tile_cnt ],    0,                 0,                 0 )->allow_shutdown = 1;
    FOR(snapin_tile_cnt) fd_topob_tile( topo, "snapin", "progcache", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 0 )->allow_shutdown = 1; /* scratch overlaid below */
  }
  if( snapmk_enabled ) {
    /**/                 fd_topob_tile( topo, "snapmk", "snapmk", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
    FOR(snapzp_tile_cnt) fd_topob_tile( topo, "snapzp", "snapzp", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
    /**/                 fd_topob_tile( topo, "snaprd", "snaprd", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
    FOR(snapsv_tile_cnt) fd_topob_tile( topo, "snapsv", "snapsv", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
  }

  /**/                 fd_topob_tile( topo, "genesi",  "genesi",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 1 )->allow_shutdown = 1;
  /**/                 fd_topob_tile( topo, "ipecho",  "ipecho",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 1 );
  FOR(gossvf_tile_cnt) fd_topob_tile( topo, "gossvf",  "gossvf",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 0,                 0 );
  /**/                 fd_topob_tile( topo, "gossip",  "gossip",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 0,                 0 );

  FOR(shred_tile_cnt)  fd_topob_tile( topo, "shred",   "shred",   "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 0,                 0 );
  /**/                 fd_topob_tile( topo, "repair",  "repair",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 0,                 0 );
  if( rserve_enabled) {
    /**/               fd_topob_tile( topo, "rserve",  "rserve",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 0,                 0 );
  }
  /**/                 fd_topob_tile( topo, "replay",  "replay",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 0,                 0 );
  /**/                 fd_topob_tile( topo, "accdb",   "accdb",   "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 0 );
  FOR(execrp_tile_cnt) fd_topob_tile( topo, "execrp",  "execrp",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,                 0,                 0 );
  /**/                 fd_topob_tile( topo, "votor",   "votor",   "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,                 1,                 0 );

  if( leader_enabled ) {
    FOR(quic_tile_cnt)   fd_topob_tile( topo, "quic",    "quic",    "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,               0,               0 );
    FOR(verify_tile_cnt) fd_topob_tile( topo, "verify",  "verify",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,               0,               0 );
    FOR(dedup_tile_cnt)  fd_topob_tile( topo, "dedup",   "dedup",   "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,               0,               0 );
    FOR(resolv_tile_cnt) fd_topob_tile( topo, "resolv",  "resolv",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,               0,               0 );
    /**/                 fd_topob_tile( topo, "pack",    "pack",    "metric_in",  tile_to_cpu[ topo->tile_cnt ], config->tiles.bundle.enabled, 0, 0 );
    FOR(execle_tile_cnt) fd_topob_tile( topo, "execle",  "execle",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,               0,               0 );
    /**/                 fd_topob_tile( topo, "motor",   "motor",   "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0,               0,               0 );
  }

  ulong dedup_route_seed;
  FD_TEST( fd_rng_secure( &dedup_route_seed, sizeof(ulong) ) );
  FD_TEST( fd_pod_insert_ulong( topo->props, "dedup_route_seed", dedup_route_seed ) );

  FOR(sign_tile_cnt)   fd_topob_tile( topo, "sign",    "sign",    "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1,               1,               0 );

  if( FD_UNLIKELY( rpc_enabled ) ) {
    fd_topob_wksp( topo, "rpc" );
    fd_topob_wksp( topo, "rpc_replay" );
    fd_topob_tile( topo, "rpc", "rpc", "metric_in", tile_to_cpu[ topo->tile_cnt ], 1, 0, 1 );
  }

  if( FD_UNLIKELY( solcap_enabled ) ) {
    fd_topob_wksp( topo, "solcap" );
    fd_topob_tile( topo, "solcap", "solcap", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
  }

  fd_topo_tile_t * admin_tile = fd_topob_tile( topo, "admin", "admin", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );

  /* Each net tile has one net_shred link per shred tile. the
     frags will be uniformly distributed across the shred tiles
     so we e can safely scale the depth of the net_shred link by
     1/shred_tile_cnt. */
  ulong ingress_depth   = config->net.ingress_buffer_size;
  ulong net_shred_depth = fd_ulong_pow2_up( (ingress_depth+shred_tile_cnt-1UL)/shred_tile_cnt );
  net_shred_depth       = fd_ulong_max( net_shred_depth, FD_NET_SHRED_DEPTH_MIN );
  net_shred_depth       = fd_ulong_min( net_shred_depth, ingress_depth );
  FOR(net_tile_cnt) for( ulong k=0UL; k<shred_tile_cnt; k++ )
                      fd_topos_net_shred_rx_link( topo, i, k, "metric_in", net_shred_depth );

  /*                                        topo, tile_name, tile_kind_id, fseq_wksp,   link_name,       link_kind_id, reliable,            polled */
  FOR(gossvf_tile_cnt) for( ulong j=0UL; j<net_tile_cnt; j++ )
                      fd_topob_tile_in(     topo, "gossvf",  i,            "metric_in", "net_gossvf",    j,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
  FOR(shred_tile_cnt) fd_topob_tile_in(     topo, "repair",  0UL,          "metric_in", "shred_repair",  i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* Repair pings and metadata responses are retried, may be dropped or overrun */
  /**/                fd_topob_tile_out(    topo, "repair",  0UL,                       "repair_net",    0UL                                                );
  FOR(quic_tile_cnt) for( ulong j=0UL; j<net_tile_cnt; j++ )
                      fd_topob_tile_in(     topo, "quic",    i,            "metric_in", "net_quic",      j,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
  FOR(shred_tile_cnt) fd_topos_tile_in_net( topo,                          "metric_in", "shred_net",     i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
  /**/                fd_topos_tile_in_net( topo,                          "metric_in", "gossip_net",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
  /**/                fd_topos_tile_in_net( topo,                          "metric_in", "repair_net",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
  FOR(quic_tile_cnt)  fd_topos_tile_in_net( topo,                          "metric_in", "quic_net",      i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */

  /**/                 fd_topob_tile_out(   topo, "genesi", 0UL,                        "genesi_out",    0UL                                                );
  /**/                 fd_topob_tile_in (   topo, "ipecho", 0UL,           "metric_in", "genesi_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_out(   topo, "ipecho", 0UL,                        "ipecho_out",    0UL                                                );

  FOR(gossvf_tile_cnt) fd_topob_tile_out(   topo, "gossvf", i,                          "gossvf_gossip", i                                                  );
  FOR(gossvf_tile_cnt) fd_topob_tile_in (   topo, "gossvf", i,             "metric_in", "gossip_ciaddr", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(gossvf_tile_cnt) fd_topob_tile_in (   topo, "gossvf", i,             "metric_in", "gossip_gossvf", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(gossvf_tile_cnt) fd_topob_tile_in (   topo, "gossvf", i,             "metric_in", "ipecho_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(gossvf_tile_cnt) fd_topob_tile_in (   topo, "gossvf", i,             "metric_in", "replay_epoch",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in (   topo, "gossip", 0UL,           "metric_in", "replay_epoch",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_out(   topo, "gossip", 0UL,                        "gossip_ciaddr", 0UL                                                );
  if( FD_LIKELY( config->tiles.gui.enabled ) ) {
                       fd_topob_tile_out(   topo, "gossip", 0UL,                        "gossip_ciseen", 0UL                                                );
  }
  /**/                 fd_topob_tile_out(   topo, "gossip", 0UL,                        "gossip_misc",   0UL                                                );
  /**/                 fd_topob_tile_out(   topo, "gossip", 0UL,                        "gossip_net",    0UL                                                );
  /**/                 fd_topob_tile_in (   topo, "gossip", 0UL,           "metric_in", "ipecho_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(gossvf_tile_cnt) fd_topob_tile_in (   topo, "gossip", 0UL,           "metric_in", "gossvf_gossip", i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_out(   topo, "gossip", 0UL,                        "gossip_gossvf", 0UL                                                );
  if( rserve_enabled ) {
    FOR(net_tile_cnt) fd_topob_tile_in(     topo, "rserve",  0UL,          "metric_in", "net_rserve",    i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
    FOR(shred_tile_cnt) fd_topob_tile_in(   topo, "rserve",  0UL,          "metric_in", shred_rd,        i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/              fd_topob_tile_out(    topo, "rserve",  0UL,                       "rserve_net",    0UL                                                );
    /**/              fd_topos_tile_in_net( topo,                          "metric_in", "rserve_net",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers of networking fragments, may be dropped or overrun */
    /**/              fd_topob_tile_out(    topo, "repair",  0UL,                       "repair_rserve", 0UL                                                );
    /**/              fd_topob_tile_in(     topo, "rserve",  0UL,          "metric_in", "repair_rserve", 0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  }
  if( snapshots_enabled ) {
                       fd_topob_tile_in (   topo, "gossip",  0UL,          "metric_in", "snapin_manif",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  }
  int snapshots_gossip_enabled = config->firedancer.snapshots.sources.gossip.allow_any || config->firedancer.snapshots.sources.gossip.allow_list_cnt>0UL;
  if( FD_LIKELY( snapshots_enabled ) ) {
    if( FD_LIKELY( snapshots_gossip_enabled ) ) {
      /**/            fd_topob_tile_in (    topo, "snapct",  0UL,          "metric_in", "gossip_ciaddr", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    }

                      fd_topob_tile_in (    topo, "snapct",  0UL,          "metric_in", "snapld_dc",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
                      fd_topob_tile_out(    topo, "snapct",  0UL,                       "snapct_ld",     0UL                                                );
                      fd_topob_tile_out(    topo, "snapct",  0UL,                       "snapct_repr",   0UL                                                );
    if( FD_LIKELY( config->tiles.gui.enabled ) ) {
      /**/            fd_topob_tile_out(    topo, "snapct",  0UL,                       "snapct_gui",    0UL                                                );
    }


    FOR(snapin_tile_cnt) fd_topob_tile_out(    topo, "snapin",  i,                       "snapin_ct",    i                                                   );
    FOR(snapin_tile_cnt) fd_topob_tile_in (    topo, "snapct",  0UL,          "metric_in", "snapin_ct",    i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/              fd_topob_tile_in (    topo, "snapld",  0UL,          "metric_in", "snapct_ld",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/              fd_topob_tile_out(    topo, "snapld",  0UL,                       "snapld_dc",     0UL                                                );

    FOR(snapdc_tile_cnt) fd_topob_tile_in (    topo, "snapdc",  i,            "metric_in", "snapld_dc",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    FOR(snapdc_tile_cnt) fd_topob_tile_out(    topo, "snapdc",  i,                      "snapdc_in",     i                                                  );

    for( ulong t=0UL; t<snapin_tile_cnt; t++ ) {
      FOR(snapdc_tile_cnt) fd_topob_tile_in( topo, "snapin", t, "metric_in", "snapdc_in", i, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    }
    /**/              fd_topob_tile_in (    topo, "snapin",  0UL,          "metric_in", "genesi_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    if( FD_LIKELY( config->tiles.gui.enabled ) ) {
      FOR(snapin_tile_cnt) fd_topob_tile_out(    topo, "snapin", i,                          "snapin_gui",    i                                                  );
    }
                      fd_topob_tile_out(    topo, "snapin",  0UL,                       "snapin_manif",  0UL                                                );
  }

  /**/                 fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", "genesi_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", "gossip_ciaddr", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", "replay_epoch",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", "replay_slot",   0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", "replay_repair", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(shred_tile_cnt)  fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", rotor_bat ? "shred_bat" : "shred_out", i, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  if( snapshots_enabled ) {
                       fd_topob_tile_in(    topo, "repair",  0UL,          "metric_in", "snapin_manif",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  }
  /**/                 fd_topob_tile_out(   topo, "repair",  0UL,                       "repair_out",    0                                                  );

  /**/                 fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "repair_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "genesi_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_out(   topo, "replay",  0UL,                       "replay_out",    0UL                                                );
  /**/                 fd_topob_tile_out(   topo, "replay",  0UL,                       "replay_slot",   0UL                                                );
  /**/                 fd_topob_tile_out(   topo, "replay",  0UL,                       "replay_repair", 0UL                                                );
  if( efficient_mode ) { fd_topob_tile_out( topo, "replay",  0UL,                       "replay_bat",    0UL                                                ); }
  /**/                 fd_topob_tile_out(   topo, "replay",  0UL,                       "replay_epoch",  0UL                                                );
  FOR(execrp_tile_cnt) fd_topob_tile_out(   topo, "replay",  0UL,                       "replay_execrp", i                                                  );
  FOR(execrp_tile_cnt) fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "execrp_replay", i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  if(leader_enabled)  {fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "poh_replay",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );}
  FOR(resolv_tile_cnt) fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "resolv_replay", i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "ipecho_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "gossip_misc",   0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  if( FD_LIKELY( snapshots_enabled ) ) {
                       fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "snapin_manif",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  }
  if( snapmk_enabled ) {
    /*               */fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "snapmk_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /*               */fd_topob_tile_in (   topo, "gossip",  0UL,          "metric_in", "snapmk_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  }
  FOR(snapsv_tile_cnt) fd_topob_tile_in (   topo, "snapsv",  i,            "metric_in", "snapmk_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(snapsv_tile_cnt) fd_topob_tile_out(   topo, "snapsv",  i,                         "snapsv_out",    i                                                  );
  /**/                 fd_topob_tile_in (   topo, "replay",  0UL,          "metric_in", "admin_replay",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_out(   topo, "replay",  0UL,                       "replay_admin",  0UL                                                );
  /**/                 fd_topob_tile_out(   topo, "admin",   0UL,                       "admin_replay",  0UL                                                );
  /**/                 fd_topob_tile_in (   topo, "admin",   0UL,          "metric_in", "replay_admin",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  /**/                 fd_topob_tile_out(   topo, "admin",   0UL,                       "admin_shred",   0UL                                                );
  FOR(shred_tile_cnt)  fd_topob_tile_in (   topo, "admin",   0UL,          "metric_in", "shred_admin",   i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(shred_tile_cnt)  fd_topob_tile_in (   topo, "shred",   i,            "metric_in", "admin_shred",   0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  if( FD_LIKELY( failover_enabled ) ) {
    if( !config->tiles.gui.enabled ) {
                       fd_topob_tile_out(   topo, "gossip",  0UL,                       "gossip_ciseen", 0UL                                                );
    }
    /**/               fd_topob_tile_out(   topo, "admin",   0UL,                       "admin_failov",  0UL                                                );
    /**/               fd_topob_tile_in (   topo, "admin",   0UL,          "metric_in", "failov_admin",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  }

  FOR(execrp_tile_cnt) fd_topob_tile_in (   topo, "execrp",  i,            "metric_in", "replay_execrp", i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(execrp_tile_cnt) fd_topob_tile_out(   topo, "execrp",  i,                         "execrp_replay", i                                                  );

  if( leader_enabled ) {
    FOR(quic_tile_cnt)   fd_topob_tile_out( topo, "quic",    i,                         "quic_net",      i                                                  );
    FOR(quic_tile_cnt)   for( ulong v=0UL; v<verify_tile_cnt; v++ ) fd_topob_tile_out( topo, "quic", i, "quic_verify", i*verify_tile_cnt+v );
    /* Each verify tile reads its own ring of every QUIC tile, QUIC
       publishes round robin over the rings. */
    FOR(verify_tile_cnt) for( ulong j=0UL; j<quic_tile_cnt; j++ )
                         fd_topob_tile_in(  topo, "verify",  i,            "metric_in", "quic_verify",   j*verify_tile_cnt+i, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED ); /* No reliable consumers, verify tiles may be overrun */
    FOR(verify_tile_cnt) for( ulong d=0UL; d<dedup_tile_cnt; d++ ) fd_topob_tile_out( topo, "verify", i, "verify_dedup", i*dedup_tile_cnt+d );
    FOR(dedup_tile_cnt)  for( ulong v=0UL; v<verify_tile_cnt; v++ ) fd_topob_tile_in( topo, "dedup", i, "metric_in", "verify_dedup", v*dedup_tile_cnt+i, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    FOR(dedup_tile_cnt)  fd_topob_tile_in(  topo, "dedup",   i,            "metric_in", replay_rd,       0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    FOR(dedup_tile_cnt)  fd_topob_tile_out( topo, "dedup",   i,                         "dedup_resolv",  i                                                  );
    FOR(resolv_tile_cnt) for( ulong d=0UL; d<dedup_tile_cnt; d++ ) fd_topob_tile_in( topo, "resolv", i, "metric_in", "dedup_resolv", d, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    FOR(resolv_tile_cnt) fd_topob_tile_in(  topo, "resolv",  i,            "metric_in", "replay_slot",   0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    FOR(resolv_tile_cnt) fd_topob_tile_out( topo, "resolv",  i,                         "resolv_pack",   i                                                  );
    FOR(resolv_tile_cnt) fd_topob_tile_out( topo, "resolv",  i,                         "resolv_replay", i                                                  );
    FOR(resolv_tile_cnt) fd_topob_tile_in(  topo, "pack",    0UL,          "metric_in", "resolv_pack",   i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                 fd_topob_tile_in(  topo, "pack",    0UL,          "metric_in", replay_rd,       0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    FOR(execle_tile_cnt) fd_topob_tile_out(  topo, "pack",   0UL,                       "pack_execle",   i                                                  );
    /**/                 fd_topob_tile_out(  topo, "pack",   0UL,                       "pack_poh" ,     0UL                                                );
    if( FD_LIKELY( config->tiles.pack.use_consumed_cus ) ) {
      FOR(execle_tile_cnt) fd_topob_tile_in(  topo, "pack",  0UL,          "metric_in", "execle_pack",   i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_UNPOLLED ); /* pack drains rebates from after_credit; a drain per iteration cannot fall a depth behind */
    }
    FOR(execle_tile_cnt) fd_topob_tile_in ( topo, "execle",  i,            "metric_in", "pack_execle",   i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    FOR(execle_tile_cnt) fd_topob_tile_out( topo, "execle",  i,                         "execle_poh",    i                                                  );
    if( FD_LIKELY( config->tiles.pack.use_consumed_cus ) ) {
      FOR(execle_tile_cnt)fd_topob_tile_out(topo, "execle",  i,                         "execle_pack",   i                                                  );
    }
    FOR(execle_tile_cnt) fd_topob_tile_in ( topo, "motor",   0UL,          "metric_in", "execle_poh",    i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                 fd_topob_tile_in ( topo, "motor",   0UL,          "metric_in", "pack_poh",      0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                 fd_topob_tile_in ( topo, "motor",   0UL,          "metric_in", "replay_slot",   0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                 fd_topob_tile_out( topo, "motor",   0UL,                       "poh_shred",     0UL                                                );
    /**/                 fd_topob_tile_out( topo, "motor",   0UL,                       "poh_replay",    0UL                                                );
    FOR(shred_tile_cnt)  fd_topob_tile_in ( topo, "shred",   i,            "metric_in", "poh_shred",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  }

  FOR(shred_tile_cnt)    fd_topob_tile_in ( topo, "shred",   i,            "metric_in", "replay_epoch",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(shred_tile_cnt)    fd_topob_tile_in ( topo, "shred",   i,            "metric_in", "gossip_ciaddr", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(shred_tile_cnt)    fd_topob_tile_out( topo, "shred",   i,                         "shred_out",     i                                                  );
  FOR(shred_tile_cnt)    fd_topob_tile_in ( topo, "shred",   i,            "metric_in", "ipecho_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
  FOR(shred_tile_cnt)    fd_topob_tile_in ( topo, "shred",   i,            "metric_in", "replay_slot",   0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  FOR(shred_tile_cnt)    fd_topob_tile_out( topo, "shred",   i,                         "shred_net",     i                                                  );

  if( FD_LIKELY( telemetry_enabled ) ) {
    fd_topob_wksp( topo, "event"      );
    fd_topob_wksp( topo, "event_sign" );
    fd_topob_wksp( topo, "sign_event" );
    fd_topob_link( topo, "event_sign", "event_sign", 128UL, 317UL, 1UL );
    fd_topob_link( topo, "sign_event", "sign_event", 128UL, 64UL, 1UL );
    fd_topob_tile( topo, "event", "event", "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1, 0, 1 );
    fd_topob_tile_in(  topo, "event",  0UL, "metric_in", "genesi_out", 0UL, FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
    fd_topob_tile_in(  topo, "event",  0UL, "metric_in", "ipecho_out", 0UL, FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );

    if( FD_UNLIKELY( config->development.event.report_shreds ) ) {
      /* TODO: This needs to be reliable, else we could miss shreds that
         are required to replay the chain, but we can't change it yet as
         the XDP tile does not support reliable consumers. */
      FOR(net_tile_cnt*shred_tile_cnt) fd_topob_tile_in(  topo, "event", 0UL, "metric_in", "net_shred", i, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
    }

    if( FD_UNLIKELY( config->development.event.report_transactions && leader_enabled ) ) {
      FOR(dedup_tile_cnt) fd_topob_tile_in( topo, "event", 0UL, "metric_in", "dedup_resolv", i, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    }

    fd_topob_tile_in(  topo, "sign",   0UL, "metric_in", "event_sign", 0UL, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
    fd_topob_tile_out( topo, "event",  0UL,              "event_sign", 0UL                                         );
    fd_topob_tile_in(  topo, "event",  0UL, "metric_in", "sign_event", 0UL, FD_TOPOB_UNRELIABLE, FD_TOPOB_UNPOLLED );
    fd_topob_tile_out( topo, "sign",   0UL,              "sign_event", 0UL                                         );
  }

  if( FD_UNLIKELY( config->tiles.bundle.enabled ) ) {
    fd_topob_wksp( topo, "bundle_verif" );
    fd_topob_wksp( topo, "bundle_sign"  );
    fd_topob_wksp( topo, "sign_bundle"  );
    fd_topob_wksp( topo, "pack_sign"    );
    fd_topob_wksp( topo, "sign_pack"    );
    fd_topob_wksp( topo, "bundle"       );

    /**/                 fd_topob_link( topo, "bundle_verif", "bundle_verif", config->tiles.verify.receive_buffer_size, FD_TPU_PARSED_MTU,         1UL );
    /**/                 fd_topob_link( topo, "bundle_sign",  "bundle_sign",  65536UL,                                  9UL,                       1UL );
    /**/                 fd_topob_link( topo, "sign_bundle",  "sign_bundle",  128UL,                                    64UL,                      1UL );
    /**/                 fd_topob_link( topo, "pack_sign",    "pack_sign",    65536UL,                                  1232UL,                    1UL );
    /**/                 fd_topob_link( topo, "sign_pack",    "sign_pack",    128UL,                                    64UL,                      1UL );

    /**/                 fd_topob_tile( topo, "bundle",  "bundle",  "metric_in", tile_to_cpu[ topo->tile_cnt ], 1, 0, 1 );

    /**/                 fd_topob_tile_out( topo, "bundle", 0UL, "bundle_verif", 0UL );
    FOR(verify_tile_cnt) fd_topob_tile_in(  topo, "verify", i,             "metric_in", "bundle_verif",   0UL,        FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );

    /**/                 fd_topob_tile_in(  topo, "sign",   0UL,           "metric_in", "bundle_sign",    0UL,        FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
    /**/                 fd_topob_tile_out( topo, "bundle", 0UL,                        "bundle_sign",    0UL                                                );
    /**/                 fd_topob_tile_in(  topo, "bundle", 0UL,           "metric_in", "sign_bundle",    0UL,        FD_TOPOB_UNRELIABLE, FD_TOPOB_UNPOLLED );
    /**/                 fd_topob_tile_out( topo, "sign",   0UL,                        "sign_bundle",    0UL                                                );

    if( leader_enabled ) {
      /**/               fd_topob_tile_in(  topo, "sign",   0UL,           "metric_in", "pack_sign",      0UL,        FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
      /**/               fd_topob_tile_out( topo, "pack",   0UL,                        "pack_sign",      0UL                                                );
      /**/               fd_topob_tile_in(  topo, "pack",   0UL,           "metric_in", "sign_pack",      0UL,        FD_TOPOB_UNRELIABLE, FD_TOPOB_UNPOLLED );
      /**/               fd_topob_tile_out( topo, "sign",   0UL,                        "sign_pack",      0UL                                                );
    }

    if( leader_enabled ) fd_topob_tile_in(  topo, "bundle", 0UL,           "metric_in", "replay_slot",    0UL,        FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );

    if( config->tiles.gui.enabled ) { /* GUI is the only consumer of bundle_status */
      fd_topob_wksp( topo, "bundle_status" );
      /* bundle_status must be kind of deep, to prevent exhausting
         shared flow control credits when publishing many packets at
         once. */
      fd_topob_link( topo, "bundle_status", "bundle_status", 128UL, sizeof(fd_bundle_block_engine_update_t), 1UL );
      fd_topob_tile_out( topo, "bundle", 0UL, "bundle_status", 0UL );
    }
  }

  /* Sign links don't need to be reliable because each requester has a
     small bounded number of requests in flight: one for the tiles that
     sign synchronously and read the response out of band in a spin
     loop (their response link is not polled by fd_stem), and up to
     FD_SHRED_SIGN_PEND_MAX for shred, which takes its responses as
     ordinary polled frags.

     TODO: This can probably be fixed now to be reliable ... ? */
  /*                                        topo, tile_name, tile_kind_id, fseq_wksp,   link_name,      link_kind_id, reliable,            polled */
  /**/                 fd_topob_tile_in (   topo, "sign",    0UL,          "metric_in", "gossip_sign",  0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
  /**/                 fd_topob_tile_out(   topo, "gossip",  0UL,                       "gossip_sign",  0UL                                                  );
  /**/                 fd_topob_tile_in (   topo, "gossip",  0UL,          "metric_in", "sign_gossip",  0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
  /**/                 fd_topob_tile_out(   topo, "sign",    0UL,                       "sign_gossip",  0UL                                                  );

  for( ulong i=0UL; i<shred_tile_cnt; i++ ) {
    /**/               fd_topob_tile_in (   topo, "sign",    0UL,          "metric_in", "shred_sign",   i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
    /**/               fd_topob_tile_out(   topo, "shred",   i,                         "shred_sign",   i                                                    );
    /**/               fd_topob_tile_in (   topo, "shred",   i,            "metric_in", "sign_shred",   i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
    /**/               fd_topob_tile_out(   topo, "sign",    0UL,                       "sign_shred",   i                                                    );
    /**/               fd_topob_tile_out(   topo, "shred",   i,                         "shred_repair", i                                                    ); /* after the fixed NET_OUT_IDX and SIGN_OUT_IDX */
    /**/               fd_topob_tile_out(   topo, "shred",   i,                         "shred_admin",  i                                                    );
  }
  /* after shred_out, shred_net and shred_sign: the shred tile addresses
     those outs by index */
  if( efficient_mode ) {
    FOR(shred_tile_cnt)  fd_topob_tile_out( topo, "shred",   i,                         "shred_bat",     i                                                  );
  }

  FOR(sign_tile_cnt-1UL) fd_topob_tile_out( topo, "repair",  0UL,                       "repair_sign",  i                                                    );
  FOR(sign_tile_cnt-1UL) fd_topob_tile_in ( topo, "sign",    i+1UL,        "metric_in", "repair_sign",  i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
  FOR(sign_tile_cnt-1UL) fd_topob_tile_out( topo, "sign",    i+1UL,                     "sign_repair",  i                                                    );
  FOR(sign_tile_cnt-1UL) fd_topob_tile_in ( topo, "repair",  0UL,          "metric_in", "sign_repair",  i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   ); /* This link is polled because the signing requests are asynchronous */

  if( rserve_enabled ) {
    /**/                 fd_topob_tile_in (   topo, "sign",    0UL,          "metric_in", "rserve_sign",  0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
    /**/                 fd_topob_tile_out(   topo, "rserve",  0UL,                       "rserve_sign",  0UL                                                  );
    /**/                 fd_topob_tile_in (   topo, "rserve",  0UL,          "metric_in", "sign_rserve",  0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
    /**/                 fd_topob_tile_out(   topo, "sign",    0UL,                       "sign_rserve",  0UL                                                  );
  }

  if( FD_LIKELY( failover_enabled ) ) {
    /**/               fd_topob_tile_in (   topo, "sign",    0UL,          "metric_in", "failov_sign",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
    /**/               fd_topob_tile_out(   topo, "sign",    0UL,                       "sign_failov",  0UL                                                  );
  }

  if( FD_UNLIKELY( rpc_enabled ) ) {
    fd_topob_link( topo, "rpc_replay", "rpc_replay", 8UL, 0UL, 1UL );
    fd_topob_tile_out( topo, "rpc", 0UL, "rpc_replay", 0UL );

    fd_topob_tile_in( topo, "rpc",    0UL, "metric_in", "replay_slot",  0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    fd_topob_tile_in( topo, "rpc",    0UL, "metric_in", "genesi_out",   0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    fd_topob_tile_in( topo, "replay", 0UL, "metric_in", "rpc_replay",   0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    fd_topob_tile_in( topo, "rpc",    0UL, "metric_in", "gossip_ciaddr", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    fd_topob_tile_in( topo, "rpc",    0UL, "metric_in", "replay_epoch", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  }

  if( FD_UNLIKELY( solcap_enabled ) ) {
    fd_topob_link( topo, "cap_repl", "solcap", 32UL, SOLCAP_WRITE_ACCOUNT_DATA_MTU, 1UL );
    fd_topob_tile_out( topo, "replay", 0UL, "cap_repl", 0UL );
    fd_topob_tile_in( topo, "solcap", 0UL, "metric_in", "cap_repl", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    FOR(execrp_tile_cnt) fd_topob_link( topo, "cap_execrp", "solcap", 32UL, SOLCAP_WRITE_ACCOUNT_DATA_MTU, 1UL );
    FOR(execrp_tile_cnt) fd_topob_tile_out( topo, "execrp", i, "cap_execrp", i );
    FOR(execrp_tile_cnt) fd_topob_tile_in( topo, "solcap", 0UL, "metric_in", "cap_execrp", i, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  }

  if( snapmk_enabled ) {
    /**/                 fd_topob_tile_out( topo, "replay", 0UL,              "replay_snapmk", 0UL                                     );
    /**/                 fd_topob_tile_in ( topo, "snapmk", 0UL, "metric_in", "replay_snapmk", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    /**/                 fd_topob_tile_in ( topo, "snapmk", 0UL, "metric_in", "snaprd_out",    0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    FOR(snapzp_tile_cnt) fd_topob_tile_out( topo, "snapmk", 0UL,              "snapmk_zp",     i                                       );
    FOR(snapzp_tile_cnt) fd_topob_tile_in ( topo, "snapzp", i,   "metric_in", "snapmk_zp",     i,   FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
    /**/                 fd_topob_tile_out( topo, "snapmk", 0UL,              "snapmk_out",    0UL                                     );
    /**/                 fd_topob_tile_out( topo, "snaprd", 0UL,              "snaprd_out",    0UL                                     );
  }

  fd_topo_obj_t * admin_ctl = fd_topob_obj_named( topo, "adminctl", "adminctl", "admin" );
  FD_TEST( fd_pod_insertf_ulong( topo->props, admin_ctl->id, "adminctl" ) );
  fd_topob_tile_uses( topo, admin_tile, admin_ctl, FD_SHMEM_JOIN_MODE_READ_WRITE );

  /* There is a special fseq that sits between the pack, execle, and poh
     tiles to indicate when the execle/poh tiles are done processing a
     microblock.  Pack uses this to determine when to "unlock" accounts
     that it marked as locked because they were being used. */

  for( ulong i=0UL; i<execle_tile_cnt; i++ ) {
    fd_topo_obj_t * busy_obj = fd_topob_obj( topo, "fseq", "execle_busy" );

    fd_topo_tile_t * pack_tile = &topo->tiles[ fd_topo_find_tile( topo, "pack", 0UL ) ];
    fd_topo_tile_t * execle_tile = &topo->tiles[ fd_topo_find_tile( topo, "execle", i ) ];
    fd_topob_tile_uses( topo, pack_tile, busy_obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
    fd_topob_tile_uses( topo, execle_tile, busy_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    FD_TEST( fd_pod_insertf_ulong( topo->props, busy_obj->id, "execle_busy.%lu", i ) );
  }

  /* Repair and shred share a secret they use to generate the nonces.
     It's not super security sensitive, but for good hygiene, we make it
     an object. */
  if( 1 /* just restrict the scope for these variables in this big function */ ) {
    fd_topo_obj_t * rnonce_ss_obj = fd_topob_obj( topo, "rnonce_ss", "rnonce" );
    fd_topo_tile_t * repair_tile = &topo->tiles[ fd_topo_find_tile( topo, "repair", 0UL ) ];
    fd_topob_tile_uses( topo, repair_tile, rnonce_ss_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    for( ulong i=0UL; i<shred_tile_cnt; i++ ) {
      fd_topo_tile_t * shred_tile = &topo->tiles[ fd_topo_find_tile( topo, "shred", i ) ];
      fd_topob_tile_uses( topo, shred_tile, rnonce_ss_obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
    }
    FD_TEST( fd_pod_insertf_ulong( topo->props, rnonce_ss_obj->id, "rnonce_ss" ) );
  }

  /* node_info holds various rarely-changing config that cannot be
     represented as simple scalar metrics */
  fd_topo_obj_t * node_info_obj = fd_topob_obj( topo, "node_info", "replay" );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], node_info_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( fd_pod_insertf_ulong( topo->props, node_info_obj->id, "node_info" ) );

  /* wait_info holds data for the wait command's safe-restart-window checks */
  fd_topo_obj_t * wait_info_obj = fd_topob_obj( topo, "wait_info", "replay" );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], wait_info_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( fd_pod_insertf_ulong( topo->props, wait_info_obj->id, "wait_info" ) );

  if( leader_enabled ) {
    fd_topo_obj_t * ldr_tt_obj = fd_topob_obj( topo, "ldr_tt", "motor" );
    FD_TEST( fd_pod_insertf_ulong( topo->props, config->limits.max_txn_per_slot, "obj.%lu.max_txn_per_slot", ldr_tt_obj->id ) );
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "motor",  0UL ) ], ldr_tt_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], ldr_tt_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
    FD_TEST( fd_pod_insertf_ulong( topo->props, ldr_tt_obj->id, "ldr_tt" ) );
  }

  FD_STATIC_ASSERT( FD_SCHED_MAX_STAGING_LANES+2UL<=FD_BANKS_COST_TRACKER_CACHE_MAX, cost_tracker_pins_fit_window );
  ulong min_bank_cache_cnt = fd_ulong_min( execrp_tile_cnt, FD_SCHED_MAX_STAGING_LANES )+2UL;
  if( FD_UNLIKELY( config->firedancer.runtime.bank_cache_cnt<min_bank_cache_cnt ) ) {
    FD_LOG_ERR(( "Invalid [runtime]: bank_cache_cnt is %lu, but it must be at least %lu (2 more than the smaller of [layout] "
                 "execrp_tile_count %lu and %lu replay staging lanes).  Increase [runtime] bank_cache_cnt.",
                 config->firedancer.runtime.bank_cache_cnt, min_bank_cache_cnt, execrp_tile_cnt, FD_SCHED_MAX_STAGING_LANES ));
  }
  fd_topo_obj_t * banks_obj = setup_topo_banks( topo, "banks", config->firedancer.runtime.max_live_slots, config->firedancer.runtime.bank_cache_cnt, config->firedancer.runtime.stake_delegation_cache_cnt, config->development.bench.max_cost_per_block );
  /**/                 fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], banks_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i   ) ], banks_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  setup_topo_footer_cache( topo, "banks" );
  setup_topo_execrp_result( topo, "execrp_replay", execrp_tile_cnt );
  FOR(execle_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execle", i   ) ], banks_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(resolv_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "resolv", i   ) ], banks_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
  if( snapmk_enabled ) {
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapmk", 0UL ) ], banks_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  }
  if( FD_LIKELY( snapshots_enabled ) ) {
    FOR(snapin_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapin", i ) ], banks_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  }
  FD_TEST( fd_pod_insertf_ulong( topo->props, banks_obj->id, "banks" ) );

  if( FD_UNLIKELY( config->firedancer.runtime.max_live_slots<32UL ) ) FD_LOG_ERR(( "max_live_slots must be >= 32" ));
  if( FD_UNLIKELY( !config->firedancer.runtime.stake_delegation_cache_cnt ||
                   config->firedancer.runtime.stake_delegation_cache_cnt>FD_RUNTIME_MAX_STAKE_ACCOUNTS ) ) {
    FD_LOG_ERR(( "stake_delegation_cache_cnt must be in [1,%lu]", FD_RUNTIME_MAX_STAKE_ACCOUNTS ));
  }

  setup_topo_progcache( topo, "progcache",
      config->firedancer.runtime.max_live_slots,
      config->firedancer.runtime.program_cache_size_mib<<20 );
  ulong progcache_obj_id; FD_TEST( (progcache_obj_id = fd_pod_query_ulong( topo->props, "progcache", ULONG_MAX ))!=ULONG_MAX );
  fd_topo_obj_t * progcache_obj = &topo->objs[ progcache_obj_id ];

  /**/                 fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], progcache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  /**/                 fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "accdb",  0UL ) ], progcache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i   ) ], progcache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(execle_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execle", i   ) ], progcache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );

  fd_topob_wksp( topo, "bpf_frames" );
  fd_topo_obj_t * bpf_frames_obj = setup_topo_bpf_frames( topo, "bpf_frames", config->firedancer.runtime.bpf_shared_frames, config->firedancer.runtime.bpf_local_frames, execrp_tile_cnt+execle_tile_cnt );
  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i   ) ], bpf_frames_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(execle_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execle", i   ) ], bpf_frames_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  /* snapin scratch lives in the progcache value arena, which holds
     nothing until replay boots; replay holds DONE until every snapin
     tile has halted.  Network-facing snapshot tiles stay out. */
  if( FD_LIKELY( snapshots_enabled ) ) {
    ulong arena_lo, arena_hi;
    FD_TEST( fd_progcache_shmem_arena( fd_pod_queryf_ulong( topo->props, 0UL, "obj.%lu.txn_max",      progcache_obj_id ),
                                       fd_pod_queryf_ulong( topo->props, 0UL, "obj.%lu.progcache_sz", progcache_obj_id ),
                                       &arena_lo, &arena_hi ) );
    FD_TEST( fd_pod_insertf_ulong( topo->props, arena_lo, "obj.%lu.overlay_lo", progcache_obj_id ) );
    FD_TEST( fd_pod_insertf_ulong( topo->props, arena_hi, "obj.%lu.overlay_hi", progcache_obj_id ) );
    FOR(snapin_tile_cnt) fd_topob_obj_overlay( topo, &topo->objs[ topo->tiles[ fd_topo_find_tile( topo, "snapin", i ) ].tile_obj_id ], progcache_obj );
    ulong idx_ram = config->firedancer.accounts.index_ram_entries;
    if( idx_ram && idx_ram<config->firedancer.accounts.max_accounts ) {
      for( ulong i=0UL; i<snapin_tile_cnt; i++ ) { /* one per tile: writers stage in it */
        fd_topo_obj_t * win = fd_topob_obj( topo, "accdb_window", "progcache" );
        fd_topob_obj_overlay( topo, win, progcache_obj );
        fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapin", i ) ], win, FD_SHMEM_JOIN_MODE_READ_WRITE );
        FD_TEST( fd_pod_insertf_ulong( topo->props, win->id, "accdb_window.%lu", i ) );
      }
    }
  }

  if( FD_LIKELY( config->tiles.gui.enabled ) ) {
    fd_topob_wksp( topo, "gui"        )->demote_ok = 1; /* non-consensus http server */

    /**/                 fd_topob_tile(     topo, "gui",     "gui",     "metric_in",  tile_to_cpu[ topo->tile_cnt ], 1, 0, 1 );

    /**/                   fd_topob_tile_out( topo, "gossip", 0UL,                        "gossip_gui",    0UL                                                );
    FOR(gossvf_tile_cnt)   fd_topob_tile_out( topo, "gossvf", i,                          "gossvf_gui",    i                                                  );
    if( !efficient_mode ) {
    FOR(execrp_tile_cnt)   fd_topob_tile_out( topo, "execrp", i,                          "execrp_gui",    i                                                  );
    }

    /*                                        topo, tile_name, tile_kind_id, fseq_wksp,   link_name,       link_kind_id, reliable,            polled */
    FOR(gossvf_tile_cnt)   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "gossvf_gui",    i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "repair_net",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
    FOR(shred_tile_cnt)    fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", shred_rd,        i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "gossip_gui",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "gossip_ciseen", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "replay_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "replay_epoch",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "genesi_out",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "diag_gui",      0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
    if( leader_enabled ) {
      /**/                 fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "pack_poh",      0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
      FOR(execle_tile_cnt) fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "pack_execle",   i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
      FOR(execle_tile_cnt) fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "execle_poh",    i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    }
    if( !efficient_mode ) {
    FOR(execrp_tile_cnt)   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "execrp_gui",    i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    }

    if( FD_LIKELY( snapshots_enabled ) ) {
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "snapct_gui",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    FOR(snapin_tile_cnt)   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "snapin_gui",    i,            FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "snapin_manif",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    }
    FOR(snapsv_tile_cnt)   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "snapsv_out",    i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
    if( FD_UNLIKELY( config->tiles.bundle.enabled ) ) {
    /**/                   fd_topob_tile_in(  topo, "gui",    0UL,           "metric_in", "bundle_status", 0UL,         FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    }
  }

  if( FD_LIKELY( failover_enabled ) ) {
    /**/               fd_topob_tile(       topo, "failov",  "failov",  "metric_in",  tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );

    /**/               fd_topob_tile_in (   topo, "failov",  0UL,          "metric_in", "gossip_ciseen", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/               fd_topob_tile_in (   topo, "failov",  0UL,          "metric_in", "admin_failov",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/               fd_topob_tile_out(   topo, "failov",  0UL,                       "failov_admin",  0UL                                                );
    /**/               fd_topob_tile_in (   topo, "failov",  0UL,          "metric_in", "votor_hist",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/               fd_topob_tile_out(   topo, "failov",  0UL,                       "failov_votor",  0UL                                                );
    /**/               fd_topob_tile_in (   topo, "failov",  0UL,          "metric_in", "votor_failov",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED );
    /**/               fd_topob_tile_out(   topo, "failov",  0UL,                       "failov_sign",   0UL                                                );
    /**/               fd_topob_tile_in (   topo, "failov",  0UL,          "metric_in", "sign_failov",   0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_UNPOLLED );
  }
  if( FD_LIKELY( !is_auto_affinity ) ) {
    if( FD_UNLIKELY( affinity_tile_cnt<topo->tile_cnt ) )
      FD_LOG_ERR(( "The topology you are using has %lu tiles, but the CPU affinity specified in the config tile as [layout.affinity] only provides for %lu cores. "
                   "You should either increase the number of cores dedicated to Firedancer in the affinity string, or decrease the number of cores needed by reducing "
                   "the total tile count. You can reduce the tile count by decreasing individual tile counts in the [layout] section of the configuration file.",
                   topo->tile_cnt, affinity_tile_cnt ));
    if( FD_UNLIKELY( affinity_tile_cnt>topo->tile_cnt ) )
      FD_LOG_WARNING(( "The topology you are using has %lu tiles, but the CPU affinity specified in the config tile as [layout.affinity] provides for %lu cores. "
                       "Not all cores in the affinity will be used by Firedancer. You may wish to increase the number of tiles in the system by increasing "
                       "individual tile counts in the [layout] section of the configuration file.",
                       topo->tile_cnt, affinity_tile_cnt ));
  } else {
    ushort blocklist_cores[ FD_TILE_MAX ];
    topo->blocklist_cores_cnt = fd_topob_parse_affinity_cstr( config->layout.blocklist_cores, blocklist_cores, 0, 0 );
    if( FD_UNLIKELY( topo->blocklist_cores_cnt>FD_TILE_MAX ) ) {
      FD_LOG_ERR(( "The CPU string in the configuration file under [layout.blocklist_cores] specifies more CPUs than Firedancer can use. "
                    "You should reduce the number of CPUs in the excluded cores string." ));
    }

    for( ulong i=0UL; i<topo->blocklist_cores_cnt; i++ ) {
      /* Since we use fd_topob_parse_affinity_cstr() like for affinity, the user
         may input a string containing `f`. That's parsed correctly, but it's
         meaningless for blocklisted cores, so we reject it here.  */
      if( FD_UNLIKELY( blocklist_cores[ i ]==USHORT_MAX ) ) {
        FD_LOG_ERR(( "The CPU string in the configuration file under [layout.blocklist_cores] contains invalid values: `f`. "
                      "You should fix the excluded cores string." ));
      }
      topo->blocklist_cores_cpu_idx[ i ] = blocklist_cores[ i ];
    }
  }

  /* Alpenglow links and tile connections.  The optional GUI tile has
     been created by this point. */
  /**/               fd_topob_link( topo, "votor_out",     "votor_out",     8192UL,                                   sizeof(fd_votor_msg_t),                        FD_VOTOR_OUT_BURST );
  /**/               fd_topob_link( topo, "votor_net",     "net_votor",     32768UL,                                  FD_VOTOR_NET_MTU,                              FD_VOTOR_NET_BURST ); /* as shred_net: fan-out publishes as it goes and rides depth, burst covers only the deferred aio flush */
  /**/               fd_topob_link( topo, "votor_sign",    "votor_sign",    128UL,                                    FD_KEYGUARD_SIGN_REQ_MTU,                      1UL ); /* TLS 1.3 CertificateVerify payload or vote history file body */
  /**/               fd_topob_link( topo, "sign_votor",    "sign_votor",    128UL,                                    FD_BLS_SIG_SZ,                                 1UL ); /* ed25519 sig (TLS, vote history) or BLS pubkey */
  /**/               fd_topob_link( topo, "votor_bls",     "votor_bls",     128UL,                                    FD_VOTE_SIGNING_SER_MAX,                       1UL ); /* BLS vote signing preimage */
  /**/               fd_topob_link( topo, "bls_votor",     "bls_votor",     128UL,                                    FD_BLS_SIG_SZ,                                 1UL ); /* BLS vote sig */
  FOR(net_tile_cnt)  fd_topos_net_rx_link( topo, "net_votor", i, config->net.ingress_buffer_size );

  /**/               fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "replay_slot",   0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
  /**/               fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "replay_epoch",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
  /**/               fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "gossip_ciaddr", 0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
  /**/               fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "ipecho_out",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
  FOR(net_tile_cnt)  fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "net_votor",     i,            FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   ); /* No reliable consumers of networking fragments, may be dropped or overrun */

  /* Votor's first two outputs must be votor_out and votor_net. */
  /**/               fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_out",     0UL                                                  );
  /**/               fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_net",     0UL                                                  );
  /**/               fd_topos_tile_in_net( topo,                        "metric_in", "votor_net",     0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   ); /* No reliable consumers of networking fragments, may be dropped or overrun */

  /**/               fd_topob_tile_in (   topo, "repair", 0UL,          "metric_in", "votor_out",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   ); /* certified blocks to repair */
  /**/               fd_topob_tile_in (   topo, "replay", 0UL,          "metric_in", "votor_out",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
  if( config->tiles.gui.enabled ) {
    /**/             fd_topob_link(       topo, "votor_gui",     "votor_gui",     1024UL,                                   FD_VOTOR_GUI_MTU,                              1UL );
    /**/             fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_gui",     0UL                                                  );
    /**/             fd_topob_tile_in (   topo, "gui",    0UL,          "metric_in", "votor_out",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
    /**/             fd_topob_tile_in (   topo, "gui",    0UL,          "metric_in", "votor_gui",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   ); /* vote activity for the Votes track */
  }
  if( rpc_enabled ) {
    /**/             fd_topob_tile_in (   topo, "rpc",    0UL,          "metric_in", "votor_out",     0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
  }

  if( FD_LIKELY( failover_enabled ) ) {
    /**/             fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "failov_votor",  0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
    /**/             fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_hist",    0UL                                                  );
    /**/             fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_failov",  0UL                                                  );
  }
  /**/               fd_topob_tile_in (   topo, "sign",   0UL,          "metric_in", "votor_sign",    0UL,          FD_TOPOB_RELIABLE,   FD_TOPOB_POLLED   );
  /**/               fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_sign",    0UL                                                  );
  /**/               fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "bls_votor",     0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   ); /* Polled because vote signing is asynchronous.  Before sign_votor: the stem numbers polled ins only, so an unpolled in must come last */
  /**/               fd_topob_tile_in (   topo, "votor",  0UL,          "metric_in", "sign_votor",    0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_UNPOLLED );
  /**/               fd_topob_tile_out(   topo, "sign",   0UL,                       "sign_votor",    0UL                                                  );
  /**/               fd_topob_tile_in (   topo, "sign",   0UL,          "metric_in", "votor_bls",     0UL,          FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED   );
  /**/               fd_topob_tile_out(   topo, "votor",  0UL,                       "votor_bls",     0UL                                                  );
  /**/               fd_topob_tile_out(   topo, "sign",   0UL,                       "bls_votor",     0UL                                                  );

  /* Grant the admin tile access to every keyswitch object in the
     topology for add authorized voters and set identity. */
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    if( topo->tiles[ i ].id_keyswitch_obj_id!=ULONG_MAX ) fd_topob_tile_uses( topo, admin_tile, &topo->objs[ topo->tiles[ i ].id_keyswitch_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );
    if( topo->tiles[ i ].av_keyswitch_obj_id!=ULONG_MAX ) fd_topob_tile_uses( topo, admin_tile, &topo->objs[ topo->tiles[ i ].av_keyswitch_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );
  }

  if( 0==strcmp( config->net.provider, "mlx5" ) || 0==strcmp( config->net.provider, "iavf" ) ) {
    ulong net_tile_id = fd_topo_find_tile( topo, fd_net_tile_name( config->net.provider ), 0UL );
    FD_TEST( net_tile_id!=ULONG_MAX );
    fd_topos_sock_lo( topo, &topo->tiles[ net_tile_id ] );
  }

  /* Auto layout must run after all fd_topob_tile() calls so every tile gets a blocklist-aware CPU assignment. */
  if( FD_UNLIKELY( is_auto_affinity ) ) fd_topob_auto_layout( topo );

  ulong fec_set_cnt = fd_shred_tile_fec_set_cnt( FD_SHRED_FIREDANCER_FEC_EXPOSURE,
                                                  config->tiles.shred.max_pending_shred_sets );
  ulong store_fec_set_cnt = shred_tile_cnt*fec_set_cnt;

  /* store_fec_max is the maximum number of FEC sets Store retains.

      With Alpenglow, Store is sized to repair's window of
      N = consensus.max_unfinalized_slots slots, each of which can hold up to
      fec_sets_per_slot FEC sets per version of its block.  The number of versions in the window
      is bounded as follows.

      Assume 20% of stake is malicious, every malicious leader
      equivocates FD_VOTOR_EQVOC_MAX (7) versions of each of its
      slots, and honest leaders produce one.  The expected number of
      versions is then (0.8 + 0.2*7)*N = 2.2*N.  In general, bounding
      P(V > budget) to z standard deviations needs a budget of
      ~N*(2.2 + 4.8*z/sqrt(N)).

      We size for 2.5*N (the same factor fd_repair_footprint sizes its
      blk pool with), which leaves 0.3*N of headroom, ie.
      ~0.0625*sqrt(N) standard deviations.  The probability that a
      window holds more than 2.5*N versions is:

        N =  2048  ~2.5e-3
        N =  4096  ~4.2e-5
        N = 30000  ~3e-26

      This is for a uniformly random window.  The leader schedule is
      known an epoch in advance, so an adversary can target the densest
      window in the epoch, which is somewhat worse.

      Fixed 32-data-shred sets need 1024 FEC sets per slot; legacy
      variable sets can contain one data shred and need up to 32768. */

  ulong fec_sets_per_slot = fd_ulong_if( config->firedancer.development.fixed_fec_sets,
                                         config->limits.max_shreds_per_block/FD_FEC_SHRED_CNT, config->limits.max_shreds_per_block );
  ulong store_fec_max = ( 5UL*config->firedancer.consensus.max_unfinalized_slots+1UL )/2UL * fec_sets_per_slot; /* every FEC set of every blk repair holds */

  /* 32 shreds * 995 payload bytes = 31840 bytes with fixed_fec_sets = true
     67 shreds * 955 payload bytes = 63985 bytes with fixed_fec_sets = false */

  ulong store_fec_data_max = fd_ulong_if( config->firedancer.development.fixed_fec_sets, 31840UL, 63985UL );
  fd_topo_obj_t * store_obj = setup_topo_store( topo, "store", store_fec_max, store_fec_data_max,
                                                rserve_enabled ? config->tiles.rserve.shred_storage_limit_gib : 0UL,
                                                config->tiles.shred.shred_cache_size_mib,
                                                store_fec_set_cnt,
                                                config->limits.max_shreds_per_block,
                                                config->paths.shredb,
                                                shred_tile_cnt );
  FOR(shred_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "shred", i ) ], store_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], store_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "repair", 0UL ) ], store_obj, FD_SHMEM_JOIN_MODE_READ_WRITE ); /* repair */
  if( rserve_enabled ) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "rserve", 0UL ) ], store_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  if( rserve_enabled ) FD_TEST( fd_pod_insertf_ulong( topo->props, RSERVE_BLOCKDB_MAX*FD_BLOCKDB_ROOTS_SZ, "obj.%lu.tail_sz", store_obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, store_obj->id, "store" ) );

  fd_topo_obj_t * txncache_obj = setup_topo_txncache( topo, "txncache", config->firedancer.runtime.max_live_slots, 2UL*config->limits.max_txn_per_slot /* sig + message hash */, config->firedancer.runtime.transaction_cache_size_mib<<20 );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], txncache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  if( FD_LIKELY( snapshots_enabled ) ) {
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapin", 0UL ) ], txncache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  }
  if( snapmk_enabled ) {
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapmk", 0UL ) ], txncache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  }
  FOR(execle_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execle", i ) ], txncache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i ) ], txncache_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( fd_pod_insertf_ulong( topo->props, txncache_obj->id, "txncache" ) );

  fd_topo_obj_t * execrp_ed_obj = setup_topo_ed25519_cache( topo, "execrp", FD_EXECRP_ED25519_CACHE_ENT_CNT );
  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i ) ], execrp_ed_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( fd_pod_insertf_ulong( topo->props, execrp_ed_obj->id, "ed25519_cache.execrp" ) );

  /* Snapin and genesi are mutually exclusive accdb writers. */
  ulong accdb_joiners = 3UL+execle_tile_cnt+execrp_tile_cnt+resolv_tile_cnt
                      + fd_ulong_if( snapshots_enabled, snapin_tile_cnt, 1UL );
  ulong partition_sz = config->development.accdb.partition_size_gib*(1UL<<30UL);
  fd_topo_obj_t * accdb_obj = setup_topo_accdb( topo, "accdb_data",
      config->firedancer.accounts.max_accounts,
      config->firedancer.runtime.max_live_slots,
      FD_RUNTIME_MAX_ACC_WRITES_PER_SLOT,
      8192UL,
      partition_sz,
      config->firedancer.accounts.cache_size_gib*(1UL<<30UL),
      config->tiles.bundle.enabled,
      accdb_joiners,
      snapmk_enabled ? config->firedancer.snapshots.max_incremental_snapshot_accounts : 0UL,
      config->firedancer.accounts.index_ram_entries );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "accdb", 0UL ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  if( FD_UNLIKELY( !snapshots_enabled ) ) {
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "genesi", 0UL ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  }
  if( FD_LIKELY( snapshots_enabled ) ) {
    fd_topo_obj_t * shmem_obj = fd_topob_obj( topo, "snapin_shmem", "snapin_shmem" );
    FD_TEST( fd_pod_insertf_ulong( topo->props, shmem_obj->id, "snapin_shmem" ) );

    fd_topo_obj_t * dc_ticket_obj = fd_topob_obj_named( topo, "fseq", "snapdc", "frame_ticket" );
    FOR(snapdc_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapdc", i ) ], dc_ticket_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );

    FOR(snapin_tile_cnt) {
      fd_topo_tile_t * snapin_tile = &topo->tiles[ fd_topo_find_tile( topo, "snapin", i ) ];
      fd_topob_tile_uses( topo, snapin_tile, accdb_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
      fd_topob_tile_uses( topo, snapin_tile, shmem_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    }
  }
  fd_topo_obj_t * backup_obj = NULL;
  if( snapmk_enabled ) {
    ulong backup_obj_id = fd_pod_query_ulong( topo->props, "backup", ULONG_MAX );
    FD_TEST( backup_obj_id!=ULONG_MAX );
    backup_obj = &topo->objs[ backup_obj_id ];

    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapmk", 0UL ) ], accdb_obj,       FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapmk", 0UL ) ], zp_fseq,         FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapmk", 0UL ) ], backup_obj,  FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snaprd", 0UL ) ], accdb_obj,       FD_SHMEM_JOIN_MODE_READ_ONLY  );
  }
  FOR(snapzp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapzp", i ) ], accdb_obj,       FD_SHMEM_JOIN_MODE_READ_ONLY  );
  FOR(snapzp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapzp", i ) ], zp_fseq,         FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(snapzp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapzp", i ) ], backup_obj,  FD_SHMEM_JOIN_MODE_READ_WRITE );
  if( snapmk_enabled ) {
    ulong snaprd_out_link_id = fd_topo_find_link( topo, "snaprd_out", 0UL );
    FD_TEST( snaprd_out_link_id!=ULONG_MAX );
    fd_topo_obj_t * snaprd_out_dcache_obj = &topo->objs[ topo->links[ snaprd_out_link_id ].dcache_obj_id ];
    FOR(snapzp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "snapzp", i ) ], snaprd_out_dcache_obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
  }

  FOR(execle_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execle", i ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  if( FD_UNLIKELY( rpc_enabled ) ) {
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "rpc", 0UL ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
  }
  FOR(resolv_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "resolv", i ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
  if( FD_LIKELY( config->tiles.gui.enabled ) ) {
    fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "gui", 0UL ) ], accdb_obj, FD_SHMEM_JOIN_MODE_READ_ONLY );
  }
  FD_TEST( fd_pod_insertf_ulong( topo->props, accdb_obj->id, "accdb" ) );

  /* Each shred tile publishes the highest slot it relayed on turbine
     (getMaxRetransmitSlot) into an fseq that rpc reads on request. */
  if( FD_UNLIKELY( rpc_enabled ) ) {
    fd_topo_tile_t * rpc_tile = &topo->tiles[ fd_topo_find_tile( topo, "rpc", 0UL ) ];
    FOR(shred_tile_cnt) {
      fd_topo_obj_t * fseq_obj = fd_topob_obj( topo, "fseq", "metric" );
      fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "shred", i ) ], fseq_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
      fd_topob_tile_uses( topo, rpc_tile,                                              fseq_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
      FD_TEST( fd_pod_insertf_ulong( topo->props, fseq_obj->id, "shred_rtx.%lu", i ) );
    }
  }

  /* Per-RO-joiner accdb epoch fseq objects.  Each read-only accdb
     consumer (e.g. the rpc tile) owns a small fseq that it writes its
     current epoch into, so that the accdb compaction tile can defer
     partition reclamation while the RO consumer is mid-read.  The
     accdb tile maps each of these fseqs read-only and passes the
     pointer array to fd_accdb_new via external_epoch_slots[]. */
  if( FD_UNLIKELY( rpc_enabled ) ) {
    fd_topo_obj_t * fseq_obj = fd_topob_obj( topo, "fseq", "metric" );
    fd_topo_tile_t * rpc_tile   = &topo->tiles[ fd_topo_find_tile( topo, "rpc",   0UL ) ];
    fd_topo_tile_t * accdb_tile = &topo->tiles[ fd_topo_find_tile( topo, "accdb", 0UL ) ];
    fd_topob_tile_uses( topo, rpc_tile,   fseq_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, accdb_tile, fseq_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
    FD_TEST( fd_pod_insertf_ulong( topo->props, fseq_obj->id, "accdb_epoch.rpc" ) );
  }
  for( ulong i=0UL; i<resolv_tile_cnt; i++ ) {
    fd_topo_obj_t * fseq_obj = fd_topob_obj( topo, "fseq", "metric" );
    fd_topo_tile_t * resolv_tile = &topo->tiles[ fd_topo_find_tile( topo, "resolv", i   ) ];
    fd_topo_tile_t * accdb_tile  = &topo->tiles[ fd_topo_find_tile( topo, "accdb",  0UL ) ];
    fd_topob_tile_uses( topo, resolv_tile, fseq_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, accdb_tile,  fseq_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
    FD_TEST( fd_pod_insertf_ulong( topo->props, fseq_obj->id, "accdb_epoch.resolv.%lu", i ) );
  }
  for( ulong i=0UL; i<snapzp_tile_cnt; i++ ) {
    fd_topo_obj_t * fseq_obj = fd_topob_obj( topo, "fseq", "metric" );
    fd_topo_tile_t * snapzp_tile = &topo->tiles[ fd_topo_find_tile( topo, "snapzp", i   ) ];
    fd_topo_tile_t * accdb_tile  = &topo->tiles[ fd_topo_find_tile( topo, "accdb",  0UL ) ];
    fd_topob_tile_uses( topo, snapzp_tile, fseq_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, accdb_tile,  fseq_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
    FD_TEST( fd_pod_insertf_ulong( topo->props, fseq_obj->id, "accdb_epoch.snapzp.%lu", i ) );
  }
  if( snapmk_enabled ) {
    fd_topo_obj_t * fseq_obj = fd_topob_obj( topo, "fseq", "metric" );
    fd_topo_tile_t * snapmk_tile = &topo->tiles[ fd_topo_find_tile( topo, "snapmk", 0UL ) ];
    fd_topo_tile_t * accdb_tile  = &topo->tiles[ fd_topo_find_tile( topo, "accdb",  0UL ) ];
    fd_topob_tile_uses( topo, snapmk_tile, fseq_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
    fd_topob_tile_uses( topo, accdb_tile,  fseq_obj, FD_SHMEM_JOIN_MODE_READ_ONLY  );
    FD_TEST( fd_pod_insert_ulong( topo->props, "accdb_epoch.snapmk", fseq_obj->id ) );
  }

  fd_pod_insert_int( topo->props, "sandbox", config->development.sandbox ? 1 : 0 );

  fd_topob_waker( topo );

  fd_topob_sleep_finish( topo );

  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_configure_tile( &topo->tiles[ i ], config );
    if( FD_UNLIKELY( !strcmp( topo->tiles[ i ].name, "gui" ) ) ) topo->tiles[ i ].gui.tile_cnt = topo->tile_cnt;
    if( FD_UNLIKELY( ( !strcmp( topo->tiles[ i ].name, "net" ) || !strcmp( topo->tiles[ i ].name, "sock" ) || !strcmp( topo->tiles[ i ].name, "mlx5" ) || !strcmp( topo->tiles[ i ].name, "iavf" ) ) ) ) {
      topo->tiles[ i ].net.votor_quic_client_listen_port = config->firedancer.development.votor.quic_client_listen_port;
      topo->tiles[ i ].net.votor_quic_server_listen_port = config->firedancer.development.votor.quic_server_listen_port;
    }
  }

  if( FD_LIKELY( telemetry_enabled ) ) {
    wire_event_links( topo );
    wire_replay_diff_link( topo );

    fd_topo_tile_t * event_tile = &topo->tiles[ fd_topo_find_tile( topo, "event", 0UL ) ];
    for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
      fd_topob_tile_uses( topo, event_tile, &topo->objs[ topo->tiles[ i ].metrics_obj_id ], FD_SHMEM_JOIN_MODE_READ_ONLY );
    }
  }

  if( FD_LIKELY( telemetry_enabled ) ) {
    topo->resolved_config_json_len = fd_config_to_json( config, topo->resolved_config_json, sizeof(topo->resolved_config_json) );
    topo->user_config_json_len     = fd_config_user_toml_to_json( config, topo->user_config_json, sizeof(topo->user_config_json) );
  }

  FOR(net_tile_cnt) fd_topos_net_tile_finish( topo, i );
  fd_topob_finish( topo, CALLBACKS );
  config->topo = *topo;
}

static void
parse_listen_addr( char const *    cstr,
                   char const *    key,
                   fd_ip6_addr_t * out ) {
  if( FD_UNLIKELY( !fd_cstr_to_ip46_addr( cstr, out ) ) )
    FD_LOG_ERR(( "[%s] `%s` is not a valid IPv4 or IPv6 address", key, cstr ));
  if( FD_UNLIKELY( fd_ip6_addr_is_scoped( out->addr ) && !out->scope_id ) )
    FD_LOG_ERR(( "[%s] `%s` is scoped to a network interface, which must be named by a "
                 "zone ID (e.g. `%s%%eth0`)", key, cstr, cstr ));
}

static int
wfs_hash_is_zero( fd_config_t const * config ) {
  return !strcmp( config->firedancer.consensus.wait_for_supermajority_with_bank_hash, "" );
}

static void
wfs_decode_bank_hash( fd_config_t const * config,
                      fd_hash_t *         out ) {
  if( FD_LIKELY( wfs_hash_is_zero( config ) ) ) {
    memset( out->uc, 0, sizeof(fd_hash_t) );
  } else if( FD_UNLIKELY( !fd_base58_decode_32( config->firedancer.consensus.wait_for_supermajority_with_bank_hash, out->uc ) ) ) {
    FD_LOG_ERR(( "[consensus.wait_for_supermajority_with_bank_hash] failed to parse" ));
  }
}

/* Stack sizes from the GCC -O3 static call graph plus indirect
   callbacks, VLAs and the signal handler (>=2.4x headroom).  exec*
   keep per-depth VMs in fd_runtime_t, so CPI nesting fits in 2 MiB.
   Unlisted tiles and builds the analysis does not cover keep the
   default. */
static ulong
fd_topo_tile_stack_sz( char const * name ) {
#if defined(FD_HAS_OPTIMIZATION) && defined(FD_USING_GCC) && !FD_HAS_ASAN && !FD_HAS_MSAN && !FD_HAS_UBSAN
  static char const * const deep[] = { "replay", "votor", "genesi", "gui", "snapct", "snapld", "snapin" };
  static char const * const shallow[] = { "netlnk", "mlx5", "metric", "diag", "snapdc", "ipecho", "gossvf", "gossip", "repair",
                                          "shred", "rserve", "accdb", "quic", "verify", "dedup", "resolv", "pack",
                                          "motor", "sign", "rpc", "admin", "event", "sock", "waker", "execrp", "execle" };
  for( ulong i=0UL; i<sizeof(deep)/sizeof(deep[0]); i++ )       if( !strcmp( name, deep[ i ]    ) ) return 4UL<<20;
  for( ulong i=0UL; i<sizeof(shallow)/sizeof(shallow[0]); i++ ) if( !strcmp( name, shallow[ i ] ) ) return 2UL<<20;
#else
  (void)name;
#endif
  return FD_TILE_PRIVATE_STACK_SZ;
}

void
fd_topo_configure_tile( fd_topo_tile_t * tile,
                        fd_config_t *    config ) {
  tile->stack_sz = fd_topo_tile_stack_sz( tile->name );
  /* With [failover.boot_to_standby] every tile boots under the junk key
     generated at boot, and [paths.identity_key] is only the identity
     failover hands off.  The sign and failov tiles get that path too,
     they load the failover identity from it. */
  int          boot_to_standby   = config->firedancer.failover.boot_to_standby;
  char const * identity_key_path = boot_to_standby ? FD_KEYLOAD_FAILOVER_JUNK : config->paths.identity_key;

  if( FD_UNLIKELY( !strcmp( tile->name, "metric" ) ) ) {

    if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( config->tiles.metric.prometheus_listen_address, &tile->metric.prometheus_listen_addr ) ) )
      FD_LOG_ERR(( "failed to parse prometheus listen address `%s`", config->tiles.metric.prometheus_listen_address ));
    tile->metric.prometheus_listen_port = config->tiles.metric.prometheus_listen_port;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "event" ) ) ) {

    fd_cstr_ncpy( tile->event.identity_key_path, identity_key_path, sizeof(tile->event.identity_key_path) );
    fd_cstr_ncpy( tile->event.url, config->tiles.event.url, sizeof(tile->event.url) );
    tile->event.tx_rate_mbps = config->development.event.max_upload_rate_mbps;
    fd_cstr_ncpy( tile->event.action, config->action, sizeof(tile->event.action) );
    FD_TEST( fd_cstr_printf_check( tile->event.accounts_path,  sizeof(tile->event.accounts_path),  NULL, "%s", config->paths.accounts  ) );
    FD_TEST( fd_cstr_printf_check( tile->event.snapshots_path, sizeof(tile->event.snapshots_path), NULL, "%s", config->paths.snapshots ) );
    FD_TEST( fd_cstr_printf_check( tile->event.log_path,       sizeof(tile->event.log_path),       NULL, "%s", config->log.path        ) );
    FD_TEST( fd_cstr_printf_check( tile->event.shredb_path,    sizeof(tile->event.shredb_path),    NULL, "%s", config->paths.shredb    ) );
    FD_TEST( fd_cstr_printf_check( tile->event.guidb_path,     sizeof(tile->event.guidb_path),     NULL, "%s", config->paths.guidb     ) );
    FD_TEST( fd_cstr_printf_check( tile->event.net_interface,  sizeof(tile->event.net_interface),  NULL, "%s", config->net.interface   ) );
    tile->event.boot_timestamp_nanos = config->boot_timestamp_nanos;
    fd_memcpy( tile->event.launch_cpus, config->launch_cpus, sizeof(tile->event.launch_cpus) );
    FD_TEST( fd_cstr_printf_check( tile->event.launch_cgroup, sizeof(tile->event.launch_cgroup), NULL, "%s", config->launch_cgroup ) );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "net"   ) ||
                          !strcmp( tile->name, "sock"  ) ||
                          !strcmp( tile->name, "mlx5" ) ||
                          !strcmp( tile->name, "iavf" ) ) ) {

    tile->net.shred_listen_port                = config->tiles.shred.shred_listen_port;
    if( config->firedancer.layout.enable_block_production ) {
      tile->net.quic_transaction_listen_port   = config->tiles.quic.quic_transaction_listen_port;
      tile->net.legacy_transaction_listen_port = config->tiles.quic.regular_transaction_listen_port;
    }
    tile->net.gossip_listen_port               = config->gossip.port;
    tile->net.repair_client_listen_port        = config->tiles.repair.repair_client_listen_port;
    tile->net.repair_serve_listen_port         = fd_ushort_if( config->tiles.rserve.enabled, config->tiles.rserve.repair_serve_listen_port, 0 );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "netlnk" ) ) ) {

  } else if( FD_UNLIKELY( !strcmp( tile->name, "ipecho") ) ) {

    tile->ipecho.expected_shred_version = config->consensus.expected_shred_version;
    tile->ipecho.bind_address           = config->net.ip_addr;
    tile->ipecho.bind_port              = config->gossip.port;
    tile->ipecho.entrypoints_cnt        = config->gossip.entrypoints_cnt;
    for( ulong i=0UL; i<tile->ipecho.entrypoints_cnt; i++ )
      fd_cstr_ncpy( tile->ipecho.entrypoints[ i ], config->gossip.entrypoints[ i ], sizeof(tile->ipecho.entrypoints[ i ]) );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "genesi" ) ) ) {

    tile->genesi.validate_genesis_hash = config->firedancer.development.genesis.validate_genesis_hash;
    tile->genesi.allow_download = config->firedancer.snapshots.genesis_download;
    fd_cstr_ncpy( tile->genesi.genesis_path, config->paths.genesis, sizeof(tile->genesi.genesis_path) );
    tile->genesi.expected_shred_version = config->consensus.expected_shred_version;
    tile->genesi.entrypoints_cnt        = config->gossip.entrypoints_cnt;
    for( ulong i=0UL; i<tile->genesi.entrypoints_cnt; i++ )
      fd_cstr_ncpy( tile->genesi.entrypoints[ i ], config->gossip.entrypoints[ i ], sizeof(tile->genesi.entrypoints[ i ]) );

    tile->genesi.has_expected_genesis_hash = !!strcmp( config->consensus.expected_genesis_hash, "" );

    if( FD_UNLIKELY( strcmp( config->consensus.expected_genesis_hash, "" ) && !fd_base58_decode_32( config->consensus.expected_genesis_hash, tile->genesi.expected_genesis_hash ) ) ) {
      FD_LOG_ERR(( "failed to decode [consensus.expected_genesis_hash] \"%s\" as base58", config->consensus.expected_genesis_hash ));
    }

    tile->genesi.target_gid      = config->gid;
    tile->genesi.target_uid      = config->uid;

    tile->genesi.max_live_slots   = config->firedancer.runtime.max_live_slots;
    tile->genesi.accdb_obj_id     = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    tile->genesi.max_message_size = config->firedancer.development.genesis.max_file_size_mib << 20;
    FD_TEST( tile->genesi.accdb_obj_id!=ULONG_MAX );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "admin" ) ) ) {

    fd_cstr_ncpy( tile->admin.identity_key_path, identity_key_path, sizeof(tile->admin.identity_key_path) );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "failov" ) ) ) {

    fd_cstr_ncpy( tile->failov.identity_key_path, identity_key_path,           sizeof(tile->failov.identity_key_path) );
    fd_cstr_ncpy( tile->failov.target_key_path,   config->paths.identity_key,  sizeof(tile->failov.target_key_path)   );
    tile->failov.listen = config->firedancer.failover.enabled;
    if( FD_UNLIKELY( tile->failov.listen && !fd_cstr_to_ip4_addr( config->firedancer.failover.listen_address, &tile->failov.listen_addr ) ) )
      FD_LOG_ERR(( "[failover.listen_address] `%s` must be an IPv4 address, host names are not accepted", config->firedancer.failover.listen_address ));
    tile->failov.port = config->firedancer.failover.listen_port;
    fd_cstr_ncpy( tile->failov.gossip_host, config->firedancer.gossip.host, sizeof(tile->failov.gossip_host) );
    tile->failov.gossip_addr.addr = config->net.ip_addr;
    tile->failov.gossip_addr.port = fd_ushort_bswap( config->gossip.port );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "gossvf") ) ) {

    fd_cstr_ncpy( tile->gossvf.identity_key_path, identity_key_path, sizeof(tile->gossvf.identity_key_path) );
    tile->gossvf.tcache_depth          = (1UL<<21)-2UL; /* ~2-7 min dedup window at 10x mainnet gossip pps; 2^k-2 keeps the map at 2^(k+1); TODO: user defined option */
    tile->gossvf.shred_version         = 0U;
    tile->gossvf.allow_private_address = config->development.gossip.allow_private_address;
    tile->gossvf.boot_timestamp_nanos   = config->boot_timestamp_nanos;

    tile->gossvf.entrypoints_cnt = config->gossip.entrypoints_cnt;
    for( ulong i=0UL; i<tile->gossvf.entrypoints_cnt; i++ ) {
      fd_cstr_ncpy( tile->gossvf.entrypoints[ i ], config->gossip.entrypoints[ i ], sizeof(tile->gossvf.entrypoints[ i ]) );
    }

    fd_cstr_ncpy( tile->gossvf.gossip_host, config->firedancer.gossip.host, sizeof(tile->gossvf.gossip_host) );
    tile->gossvf.gossip_addr.addr = config->net.ip_addr;
    tile->gossvf.gossip_addr.port = fd_ushort_bswap( config->gossip.port );

    tile->gossvf.src_addr.addr = config->net.ip_addr;
    tile->gossvf.src_addr.port = fd_ushort_bswap( config->gossip.port );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "gossip" ) ) ) {

    fd_cstr_ncpy( tile->gossip.gossip_host, config->firedancer.gossip.host, sizeof(tile->gossip.gossip_host) );
    tile->gossip.net_ip_addr            = config->net.ip_addr;
    tile->gossip.ip_addr                = config->net.ip_addr;
    tile->gossip.bind_ip_addr           = config->net.ip_addr;
    fd_cstr_ncpy( tile->gossip.identity_key_path, identity_key_path, sizeof(tile->gossip.identity_key_path) );
    tile->gossip.expected_shred_version = config->consensus.expected_shred_version;
    tile->gossip.max_entries            = config->tiles.gossip.max_entries;
    tile->gossip.boot_timestamp_nanos   = config->boot_timestamp_nanos;

    tile->gossip.wait_for_supermajority_at_slot      = config->firedancer.consensus.wait_for_supermajority_at_slot;
    tile->gossip.wait_for_supermajority_hash_is_zero = wfs_hash_is_zero( config );

    tile->gossip.ports.gossip           = config->gossip.port;
    tile->gossip.ports.tvu              = config->tiles.shred.shred_listen_port;
    tile->gossip.ports.tpu              = config->tiles.quic.regular_transaction_listen_port;
    tile->gossip.ports.tpu_quic         = config->tiles.quic.quic_transaction_listen_port;
    tile->gossip.ports.repair           = config->tiles.repair.repair_client_listen_port;
    tile->gossip.ports.rserve           = fd_ushort_if( config->tiles.rserve.enabled, config->tiles.rserve.repair_serve_listen_port, 0 );
    tile->gossip.ports.votor            = config->firedancer.development.votor.quic_server_listen_port;

    /* Peers download snapshots through the rpc port, which redirects
       to the snapshot server.  We advertise an IPv4 address, so both
       must take IPv4 connections from other hosts. */
    tile->gossip.ports.rpc = 0;
    int snapsv_enabled = fd_topo_find_tile( &config->topo, "snapsv", 0UL )!=ULONG_MAX;
    if( config->tiles.rpc.enabled && snapsv_enabled ) {
      char const * rpc_address    = config->tiles.rpc.rpc_listen_address;
      char const * snapsv_address = config->firedancer.snapshots.server.http_listen_address;
      if( !snapsv_address[0] ) snapsv_address = rpc_address;

      fd_ip6_addr_t rpc_addr;
      fd_ip6_addr_t snapsv_addr;
      parse_listen_addr( rpc_address,    "tiles.rpc.rpc_listen_address",         &rpc_addr    );
      parse_listen_addr( snapsv_address, "snapshots.server.http_listen_address", &snapsv_addr );

      /* An IPv4 address or the IPv6 wildcard takes IPv4 connections. */
      int rpc_takes_ip4    = fd_ip6_addr_is_ip4_mapped( rpc_addr.addr    ) || fd_ip6_addr_is_unspecified( rpc_addr.addr    );
      int snapsv_takes_ip4 = fd_ip6_addr_is_ip4_mapped( snapsv_addr.addr ) || fd_ip6_addr_is_unspecified( snapsv_addr.addr );
      int any_loopback     = fd_ip6_addr_is_loopback( rpc_addr.addr ) || fd_ip6_addr_is_loopback( snapsv_addr.addr );
      if( rpc_takes_ip4 && snapsv_takes_ip4 && !any_loopback ) {
        tile->gossip.ports.rpc = (ushort)config->tiles.rpc.rpc_listen_port;
      }
    }

    tile->gossip.entrypoints_cnt        = config->gossip.entrypoints_cnt;
    for( ulong i=0UL; i<tile->gossip.entrypoints_cnt; i++ ) {
      fd_cstr_ncpy( tile->gossip.entrypoints[ i ], config->gossip.entrypoints[ i ], sizeof(tile->gossip.entrypoints[ i ]) );
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapct" ) ) ) {

    fd_memcpy( tile->snapct.snapshots_path, config->paths.snapshots, PATH_MAX );
    tile->snapct.entrypoints_cnt = fd_ulong_min( config->gossip.entrypoints_cnt, FD_TOPO_GOSSIP_ENTRYPOINTS_MAX );
    for( ulong i=0UL; i<tile->snapct.entrypoints_cnt; i++ ) {
      fd_cstr_ncpy( tile->snapct.entrypoints[ i ], config->gossip.entrypoints[ i ], sizeof(tile->snapct.entrypoints[ i ]) );
    }
    tile->snapct.sources.max_local_full_effective_age = config->firedancer.snapshots.sources.max_local_full_effective_age;
    tile->snapct.sources.max_local_incremental_age    = config->firedancer.snapshots.sources.max_local_incremental_age;
    tile->snapct.incremental_snapshots                = config->firedancer.snapshots.incremental_snapshots;
    tile->snapct.max_full_snapshots_to_keep           = config->firedancer.snapshots.max_full_snapshots_to_keep;
    tile->snapct.max_incremental_snapshots_to_keep    = config->firedancer.snapshots.max_incremental_snapshots_to_keep;
    tile->snapct.max_retry_abort                      = config->firedancer.snapshots.max_retry_abort;
    tile->snapct.wait_for_peers_timeout_nanos         = (long)( config->firedancer.snapshots.wait_for_peers_timeout_seconds * (ulong)1e9 );
    tile->snapct.wfs_slot                             = config->firedancer.consensus.wait_for_supermajority_at_slot;
    tile->snapct.wfs_hash_is_zero                     = wfs_hash_is_zero( config );
    tile->snapct.wfs_shred_version                    = config->consensus.expected_shred_version;
    tile->snapct.sources.gossip.allow_any             = config->firedancer.snapshots.sources.gossip.allow_any;
    tile->snapct.sources.gossip.allow_list_cnt        = config->firedancer.snapshots.sources.gossip.allow_list_cnt;
    tile->snapct.sources.gossip.block_list_cnt        = config->firedancer.snapshots.sources.gossip.block_list_cnt;
    tile->snapct.sources.servers_cnt                  = config->firedancer.snapshots.sources.servers_cnt;
    for( ulong i=0UL; i<tile->snapct.sources.gossip.allow_list_cnt; i++ ) {
      if( FD_UNLIKELY( !fd_base58_decode_32( config->firedancer.snapshots.sources.gossip.allow_list[ i ], tile->snapct.sources.gossip.allow_list[ i ].uc ) ) ) {
        FD_LOG_ERR(( "[snapshots.sources.gossip.allow_list[%lu]] invalid (%s)", i, config->firedancer.snapshots.sources.gossip.allow_list[ i ] ));
      }
    }
    for( ulong i=0UL; i<tile->snapct.sources.gossip.block_list_cnt; i++ ) {
      if( FD_UNLIKELY( !fd_base58_decode_32( config->firedancer.snapshots.sources.gossip.block_list[ i ], tile->snapct.sources.gossip.block_list[ i ].uc ) ) ) {
        FD_LOG_ERR(( "[snapshots.sources.gossip.block_list[%lu]] invalid (%s)", i, config->firedancer.snapshots.sources.gossip.block_list[ i ] ));
      }
    }

    for( ulong i=0UL; i<tile->snapct.sources.servers_cnt; i++ ) {
      fd_cstr_ncpy( tile->snapct.sources.servers[ i ],
                    config->firedancer.snapshots.sources.servers[ i ],
                    sizeof(tile->snapct.sources.servers[ i ]) );
    }
  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapld" ) ) ) {

    fd_memcpy( tile->snapld.snapshots_path, config->paths.snapshots, PATH_MAX );
    tile->snapld.incremental_snapshots             = config->firedancer.snapshots.incremental_snapshots;
    tile->snapld.min_download_speed_mibs           = config->firedancer.snapshots.min_download_speed_mibs;
    tile->snapld.wfs_slot                          = config->firedancer.consensus.wait_for_supermajority_at_slot;
    tile->snapld.wfs_hash_is_zero                  = wfs_hash_is_zero( config );
    tile->snapld.wfs_shred_version                 = config->consensus.expected_shred_version;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapdc" ) ) ) {

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapin" ) ) ) {

    tile->snapin.wait_for_supermajority_at_slot = config->firedancer.consensus.wait_for_supermajority_at_slot;
    wfs_decode_bank_hash( config, &tile->snapin.wait_for_supermajority_with_bank_hash );
    tile->snapin.expected_shred_version = config->consensus.expected_shred_version;
    tile->snapin.max_live_slots  = config->firedancer.runtime.max_live_slots;
    tile->snapin.max_txn_per_slot = config->limits.max_txn_per_slot;
    tile->snapin.accdb_obj_id = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    tile->snapin.txncache_obj_id = fd_pod_query_ulong( config->topo.props, "txncache", ULONG_MAX );
    tile->snapin.banks_obj_id = fd_pod_query_ulong( config->topo.props, "banks", ULONG_MAX );
    tile->snapin.shmem_obj_id = fd_pod_query_ulong( config->topo.props, "snapin_shmem", ULONG_MAX );
    tile->snapin.accdb_window_obj_id = fd_pod_queryf_ulong( config->topo.props, ULONG_MAX, "accdb_window.%lu", tile->kind_id );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "repair" ) ) ) {
    tile->repair.slot_max = config->firedancer.consensus.max_unfinalized_slots;
    /* link_ancestors <-> fd_repair_blk_notarized recurse <=blk_max deep (fd_repair_footprint), 160 B per level */
    tile->stack_sz = fd_ulong_max( tile->stack_sz, fd_ulong_align_up( (1UL<<20) + 2UL*160UL*(( 5UL*tile->repair.slot_max+1UL )/2UL), FD_SHMEM_HUGE_PAGE_SZ ) );
    tile->repair.fec_max  = fd_pod_queryf_ulong( config->topo.props, ULONG_MAX, "obj.%lu.fec_max", fd_pod_query_ulong( config->topo.props, "store", ULONG_MAX ) ); /* as many FEC sets as Store */
    tile->repair.max_shreds_per_block = config->limits.max_shreds_per_block;
    tile->repair.repair_client_listen_port = config->tiles.repair.repair_client_listen_port;
    tile->repair.allow_private_address = config->development.gossip.allow_private_address;
    tile->repair.report_repair_requests = config->development.event.report_repair_requests;

    for( ulong i=0; i<tile->in_cnt; i++ ) {
      if( !strcmp( config->topo.links[ tile->in_link_id[ i ] ].name, "sign_repair" ) ) {
        tile->repair.repair_sign_depth = config->topo.links[ tile->in_link_id[ i ] ].depth;
        break;
      }
    }
    tile->repair.repair_sign_cnt = config->firedancer.layout.sign_tile_count - 1; /* -1 because this excludes the keyguard client */
    fd_cstr_ncpy( tile->repair.identity_key_path, identity_key_path, sizeof(tile->repair.identity_key_path) );
  } else if( FD_UNLIKELY( !strcmp( tile->name, "rserve" ) ) ) {
    tile->rserve.repair_serve_listen_port = config->tiles.rserve.repair_serve_listen_port;
    tile->rserve.max_shreds_per_block = config->limits.max_shreds_per_block;
    tile->rserve.ping_cache_entries = 1UL<<16; /* TODO: Configure this from some global metric? */
    tile->rserve.blockdb_max = RSERVE_BLOCKDB_MAX;
    tile->rserve.blockdb_win_max = 1UL<<10; /* ~7 min of blocks, older roots are on disk */
    fd_cstr_ncpy( tile->rserve.identity_key_path, identity_key_path, sizeof(tile->rserve.identity_key_path) );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "replay" ) )) {

    /* Please maintain same field order as fd_topo.h */

    tile->replay.boot_timestamp_nanos = config->boot_timestamp_nanos;

    tile->replay.accdb_obj_id = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    FD_TEST( tile->replay.accdb_obj_id !=ULONG_MAX );
    tile->replay.txncache_obj_id = fd_pod_query_ulong( config->topo.props, "txncache", ULONG_MAX );
    FD_TEST( tile->replay.txncache_obj_id !=ULONG_MAX );

    fd_cstr_ncpy( tile->replay.identity_key_path, identity_key_path, sizeof(tile->replay.identity_key_path) );
    fd_cstr_ncpy( tile->replay.vote_account_path, config->paths.vote_account, sizeof(tile->replay.vote_account_path) );

    tile->replay.expected_shred_version = config->consensus.expected_shred_version;

    tile->replay.sched_depth = config->tiles.replay.max_transaction_lookahead_buffer_size;
    wfs_decode_bank_hash( config, &tile->replay.wait_for_supermajority_with_bank_hash );
    tile->replay.wait_for_supermajority_at_slot = config->firedancer.consensus.wait_for_supermajority_at_slot;

    tile->replay.max_live_slots = config->firedancer.runtime.max_live_slots;
    tile->replay.genesis_max_message_size = config->firedancer.development.genesis.max_file_size_mib << 20;
    tile->replay.full_snapshot_interval_blocks        = config->firedancer.snapshots.full_snapshot_interval_blocks;
    tile->replay.incremental_snapshot_interval_blocks = config->firedancer.snapshots.incremental_snapshot_interval_blocks;

    fd_cstr_ncpy( tile->replay.genesis_path, config->paths.genesis, sizeof(tile->replay.genesis_path) );

    tile->replay.max_txn_per_slot     = config->limits.max_txn_per_slot;
    tile->replay.max_shreds_per_block = config->limits.max_shreds_per_block;

    /* not specified by [tiles.replay] */

    tile->replay.capture_start_slot = config->capture.capture_start_slot;
    fd_cstr_ncpy( tile->replay.solcap_capture, config->capture.solcap_capture, sizeof(tile->replay.solcap_capture) );
    fd_cstr_ncpy( tile->replay.dump_proto_dir, config->capture.dump_proto_dir, sizeof(tile->replay.dump_proto_dir) );
    tile->replay.dump_block_to_pb = config->capture.dump_block_to_pb;
    tile->replay.report_runtime_diffs = config->development.event.report_runtime_diffs;
    fd_cstr_ncpy( tile->replay.schedule_strategy, config->tiles.pack.schedule_strategy, sizeof(tile->replay.schedule_strategy) );

    if( FD_UNLIKELY( config->tiles.bundle.enabled ) ) {
#define PARSE_BUNDLE_PUBKEY( _tile, f ) \
      if( FD_UNLIKELY( !fd_base58_decode_32( config->tiles.bundle.f, tile->_tile.bundle.f ) ) )  \
        FD_LOG_ERR(( "[tiles.bundle.enabled] set to true, but failed to parse [tiles.bundle."#f"] %s", config->tiles.bundle.f ));
      tile->replay.bundle.enabled = 1;
      PARSE_BUNDLE_PUBKEY( replay, tip_distribution_program_addr );
      PARSE_BUNDLE_PUBKEY( replay, tip_payment_program_addr      );
      fd_cstr_ncpy( tile->replay.bundle.vote_account_path, config->paths.vote_account, sizeof(tile->replay.bundle.vote_account_path) );
    } else {
      fd_memset( &tile->replay.bundle, '\0', sizeof(tile->replay.bundle) );
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "execrp" ) ) ) {

    tile->execrp.txncache_obj_id  = fd_pod_query_ulong( config->topo.props, "txncache",  ULONG_MAX ); FD_TEST( tile->execrp.txncache_obj_id !=ULONG_MAX );
    tile->execrp.progcache_obj_id = fd_pod_query_ulong( config->topo.props, "progcache", ULONG_MAX ); FD_TEST( tile->execrp.progcache_obj_id!=ULONG_MAX );
    tile->execrp.accdb_obj_id     = fd_pod_query_ulong( config->topo.props, "accdb",     ULONG_MAX ); FD_TEST( tile->execrp.accdb_obj_id    !=ULONG_MAX );
    tile->execrp.bpf_frames_obj_id = fd_pod_query_ulong( config->topo.props, "bpf_frames", ULONG_MAX ); FD_TEST( tile->execrp.bpf_frames_obj_id!=ULONG_MAX );
    tile->execrp.ed25519_cache_obj_id = fd_pod_query_ulong( config->topo.props, "ed25519_cache.execrp", ULONG_MAX ); FD_TEST( tile->execrp.ed25519_cache_obj_id!=ULONG_MAX );

    tile->execrp.max_live_slots  = config->firedancer.runtime.max_live_slots;
    tile->execrp.jit_arena_sz    = config->firedancer.runtime.jit ? config->firedancer.runtime.jit_arena_size_mib<<20 : 0UL;

    tile->execrp.capture_start_slot = config->capture.capture_start_slot;
    fd_cstr_ncpy( tile->execrp.solcap_capture, config->capture.solcap_capture, sizeof(tile->execrp.solcap_capture) );
    fd_cstr_ncpy( tile->execrp.dump_proto_dir, config->capture.dump_proto_dir, sizeof(tile->execrp.dump_proto_dir) );
    fd_cstr_ncpy( tile->execrp.dump_syscall_name_filter, config->capture.dump_syscall_name_filter, sizeof(tile->execrp.dump_syscall_name_filter) );
    fd_cstr_ncpy( tile->execrp.dump_instr_program_id_filter, config->capture.dump_instr_program_id_filter, sizeof(tile->execrp.dump_instr_program_id_filter) );
    tile->execrp.dump_instr_to_pb = config->capture.dump_instr_to_pb;
    tile->execrp.dump_txn_to_pb = config->capture.dump_txn_to_pb;
    tile->execrp.dump_txn_as_fixture = config->capture.dump_txn_as_fixture;
    tile->execrp.dump_syscall_to_pb = config->capture.dump_syscall_to_pb;
    tile->execrp.report_runtime_diffs = config->development.event.report_runtime_diffs;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "votor" ) ) ) {
    tile->votor.quic_client_listen_port = config->firedancer.development.votor.quic_client_listen_port;
    tile->votor.quic_server_listen_port = config->firedancer.development.votor.quic_server_listen_port;
    tile->votor.ip_addr                 = config->net.ip_addr;
    tile->votor.slot_max                = config->firedancer.consensus.max_unfinalized_slots + FD_VOTOR_REWARD_SLOT_DELTA;
    fd_cstr_ncpy( tile->votor.identity_key_path, identity_key_path, sizeof(tile->votor.identity_key_path) );
    fd_cstr_ncpy( tile->votor.vote_history_path, config->paths.vote_history, sizeof(tile->votor.vote_history_path) );
    tile->votor.target_gid = config->gid;
    tile->votor.target_uid = config->uid;
    tile->votor.authorized_voter_paths_cnt = config->firedancer.paths.authorized_voter_paths_cnt;
    tile->votor.wait_for_supermajority_at_slot      = config->firedancer.consensus.wait_for_supermajority_at_slot;
    tile->votor.wait_for_supermajority_hash_is_zero = wfs_hash_is_zero( config );
    tile->votor.expected_shred_version              = config->consensus.expected_shred_version;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "accdb" ) ) ) {

    tile->accdb.accdb_obj_id = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    tile->accdb.max_live_slots = config->firedancer.runtime.max_live_slots;

    tile->accdb.rpc_epoch_obj_id = fd_pod_query_ulong( config->topo.props, "accdb_epoch.rpc", ULONG_MAX );

    tile->accdb.resolv_epoch_obj_cnt = config->firedancer.layout.enable_block_production ? config->firedancer.layout.resolv_tile_count : 0UL;
    FD_TEST( tile->accdb.resolv_epoch_obj_cnt<=sizeof(tile->accdb.resolv_epoch_obj_ids)/sizeof(tile->accdb.resolv_epoch_obj_ids[0]) );
    for( ulong i=0UL; i<tile->accdb.resolv_epoch_obj_cnt; i++ ) {
      tile->accdb.resolv_epoch_obj_ids[ i ] = fd_pod_queryf_ulong( config->topo.props, ULONG_MAX, "accdb_epoch.resolv.%lu", i );
      FD_TEST( tile->accdb.resolv_epoch_obj_ids[ i ]!=ULONG_MAX );
    }

    tile->accdb.snapmk_epoch_obj_id = fd_pod_query_ulong( config->topo.props, "accdb_epoch.snapmk", ULONG_MAX );

    tile->accdb.snapzp_epoch_obj_cnt = config->firedancer.layout.enable_snapshot_production
                                       ? config->firedancer.layout.snapzp_tile_count : 0UL;
    FD_TEST( tile->accdb.snapzp_epoch_obj_cnt<=sizeof(tile->accdb.snapzp_epoch_obj_ids)/sizeof(tile->accdb.snapzp_epoch_obj_ids[0]) );
    for( ulong i=0UL; i<tile->accdb.snapzp_epoch_obj_cnt; i++ ) {
      tile->accdb.snapzp_epoch_obj_ids[ i ] = fd_pod_queryf_ulong( config->topo.props, ULONG_MAX, "accdb_epoch.snapzp.%lu", i );
      /* might not exist for topos without snapshot creation */
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "quic" ) ) ) {

    tile->quic.reasm_cnt                      = config->tiles.quic.txn_reassembly_count;
    tile->quic.out_depth                      = (uint)quic_verify_depth( config );
    tile->quic.max_concurrent_connections     = config->tiles.quic.max_concurrent_connections;
    tile->quic.max_concurrent_handshakes      = config->tiles.quic.max_concurrent_handshakes;
    tile->quic.quic_transaction_listen_port   = config->tiles.quic.quic_transaction_listen_port;
    tile->quic.idle_timeout_millis            = config->tiles.quic.idle_timeout_millis;
    tile->quic.ack_delay_millis               = config->tiles.quic.ack_delay_millis;
    tile->quic.retry                          = config->tiles.quic.retry;
    fd_cstr_fini( fd_cstr_append_cstr_safe( fd_cstr_init( tile->quic.key_log_path ), config->tiles.quic.ssl_key_log_file, sizeof(tile->quic.key_log_path) ) );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "verify" ) ) ) {

    tile->verify.tcache_depth = config->tiles.verify.signature_cache_size;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "dedup" ) ) ) {

    tile->dedup.tcache_depth = config->tiles.dedup.signature_cache_size;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "resolv" ) ) ) {

    tile->resolv.max_live_slots = config->firedancer.runtime.max_live_slots;
    tile->resolv.accdb_obj_id   = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    FD_TEST( tile->resolv.accdb_obj_id!=ULONG_MAX );
    tile->resolv.accdb_epoch_fseq_obj_id = fd_pod_queryf_ulong( config->topo.props, ULONG_MAX, "accdb_epoch.resolv.%lu", tile->kind_id );
    FD_TEST( tile->resolv.accdb_epoch_fseq_obj_id!=ULONG_MAX );
    tile->resolv.acct_blocklist_cnt = config->tiles.pack.account_blocklist_cnt;

    for( ulong i=0UL; i<tile->resolv.acct_blocklist_cnt; i++ ) {
      if( FD_UNLIKELY( NULL==fd_base58_decode_32( config->tiles.pack.account_blocklist[i], tile->resolv.acct_blocklist[i].uc ) ) ) {
        FD_LOG_ERR(( "could not parse account %s at index %lu in [tiles.pack.account_blocklist]", config->tiles.pack.account_blocklist[i], i ));
      }
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "pack" ) ) ) {

    tile->pack.max_pending_transactions      = config->tiles.pack.max_pending_transactions;
    tile->pack.execle_tile_count             = config->firedancer.layout.execle_tile_count;
    tile->pack.max_cost_per_block            = config->limits.max_cost_per_block;
    tile->pack.max_shreds_per_block          = config->limits.max_shreds_per_block;
    tile->pack.bench_max_shreds_per_block    = config->development.bench.max_shreds_per_block;
    tile->pack.use_consumed_cus              = config->tiles.pack.use_consumed_cus;
    tile->pack.schedule_strategy             = config->tiles.pack.schedule_strategy_enum;
    tile->pack.acct_blocklist_cnt            = config->tiles.pack.account_blocklist_cnt;

    for( ulong i=0UL; i<tile->pack.acct_blocklist_cnt; i++ ) {
      if( FD_UNLIKELY( NULL==fd_base58_decode_32( config->tiles.pack.account_blocklist[i], tile->pack.acct_blocklist[i].uc ) ) ) {
        FD_LOG_ERR(( "could not parse account %s at index %lu in [tiles.pack.account_blocklist]", config->tiles.pack.account_blocklist[i], i ));
      }
    }

    if( FD_UNLIKELY( config->tiles.bundle.enabled ) ) {

      tile->pack.bundle.enabled = 1;
      PARSE_BUNDLE_PUBKEY( pack, tip_distribution_program_addr );
      PARSE_BUNDLE_PUBKEY( pack, tip_payment_program_addr      );
      PARSE_BUNDLE_PUBKEY( pack, tip_distribution_authority    );
      tile->pack.bundle.commission_bps = config->tiles.bundle.commission_bps;
      fd_cstr_ncpy( tile->pack.bundle.identity_key_path, identity_key_path, sizeof(tile->pack.bundle.identity_key_path) );
      fd_cstr_ncpy( tile->pack.bundle.vote_account_path, config->paths.vote_account, sizeof(tile->pack.bundle.vote_account_path) );
    } else {
      fd_memset( &tile->pack.bundle, '\0', sizeof(tile->pack.bundle) );
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "execle" ) ) ) {

    tile->execle.txncache_obj_id    = fd_pod_query_ulong( config->topo.props, "txncache",  ULONG_MAX ); FD_TEST( tile->execle.txncache_obj_id !=ULONG_MAX );
    tile->execle.progcache_obj_id   = fd_pod_query_ulong( config->topo.props, "progcache", ULONG_MAX ); FD_TEST( tile->execle.progcache_obj_id!=ULONG_MAX );
    tile->execle.accdb_obj_id       = fd_pod_query_ulong( config->topo.props, "accdb",     ULONG_MAX ); FD_TEST( tile->execle.accdb_obj_id    !=ULONG_MAX );
    tile->execle.bpf_frames_obj_id  = fd_pod_query_ulong( config->topo.props, "bpf_frames", ULONG_MAX ); FD_TEST( tile->execle.bpf_frames_obj_id!=ULONG_MAX );
    tile->execle.max_live_slots     = config->firedancer.runtime.max_live_slots;
    tile->execle.jit_arena_sz       = config->firedancer.runtime.jit ? config->firedancer.runtime.jit_arena_size_mib<<20 : 0UL;
    tile->execle.report_runtime_diffs = config->development.event.report_runtime_diffs;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "motor" ) ) ) {
    fd_cstr_ncpy( tile->motor.identity_key_path, identity_key_path, sizeof(tile->motor.identity_key_path) );

    tile->motor.execle_cnt = config->firedancer.layout.execle_tile_count;
    tile->motor.max_txn_per_slot = config->limits.max_txn_per_slot;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "shred" ) ) ) {

    fd_cstr_ncpy( tile->shred.identity_key_path, identity_key_path, sizeof(tile->shred.identity_key_path) );

    tile->shred.fec_exposure                  = FD_SHRED_FIREDANCER_FEC_EXPOSURE;
    tile->shred.fec_resolver_depth            = config->tiles.shred.max_pending_shred_sets;
    tile->shred.slot_max                      = config->firedancer.consensus.max_unfinalized_slots;
    tile->shred.expected_shred_version        = config->consensus.expected_shred_version;
    tile->shred.shred_listen_port             = config->tiles.shred.shred_listen_port;
    tile->shred.max_shreds_per_block          = config->limits.max_shreds_per_block;
    tile->shred.bench_max_shreds_per_block    = config->development.bench.max_shreds_per_block;
    tile->shred.adtl_dests_retransmit_cnt     = config->tiles.shred.additional_shred_destinations_retransmit_cnt;
    tile->shred.adtl_dests_leader_cnt         = config->tiles.shred.additional_shred_destinations_leader_cnt;
    fd_memcpy( tile->shred.adtl_dests_retransmit, config->tiles.shred.additional_shred_destinations_retransmit,
               tile->shred.adtl_dests_retransmit_cnt*sizeof(tile->shred.adtl_dests_retransmit[ 0 ]) );
    fd_memcpy( tile->shred.adtl_dests_leader, config->tiles.shred.additional_shred_destinations_leader,
               tile->shred.adtl_dests_leader_cnt*sizeof(tile->shred.adtl_dests_leader[ 0 ]) );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "sign" ) ) ) {

    fd_cstr_ncpy( tile->sign.identity_key_path, identity_key_path, sizeof(tile->sign.identity_key_path) );
    tile->sign.failover_junk_fd = -1;
    tile->sign.failover_enabled = fd_topo_find_tile( &config->topo, "failov", 0UL )!=ULONG_MAX;

    tile->sign.authorized_voter_paths_cnt = config->firedancer.paths.authorized_voter_paths_cnt;
    for( ulong i=0UL; i<tile->sign.authorized_voter_paths_cnt; i++ ) {
      fd_cstr_ncpy( tile->sign.authorized_voter_paths[ i ], config->firedancer.paths.authorized_voter_paths[ i ], sizeof(tile->sign.authorized_voter_paths[ i ]) );
    }
    if( FD_UNLIKELY( config->tiles.bundle.enabled ) ) {
      PARSE_BUNDLE_PUBKEY( sign, tip_distribution_program_addr );
      PARSE_BUNDLE_PUBKEY( sign, tip_payment_program_addr      );
    } else {
      /* 0xFF.. is not an invocable program */
      memset( tile->sign.bundle.tip_distribution_program_addr, '\xFF', 32UL );
      memset( tile->sign.bundle.tip_payment_program_addr,      '\xFF', 32UL );
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "diag" ) ) ) {

    tile->diag.is_voting = strcmp( config->paths.vote_account, "" );

    fd_cstr_ncpy( tile->diag.shreds_path,    config->tiles.rserve.enabled                         ? config->paths.shredb    : "", sizeof(tile->diag.shreds_path)    );
    fd_cstr_ncpy( tile->diag.snapshots_path, config->firedancer.layout.enable_snapshot_production ? config->paths.snapshots : "", sizeof(tile->diag.snapshots_path) );
    fd_cstr_ncpy( tile->diag.accounts_path,  config->paths.accounts,  sizeof(tile->diag.accounts_path) );
    fd_cstr_ncpy( tile->diag.gui_path,       config->paths.guidb,     sizeof(tile->diag.gui_path)      );
    fd_cstr_ncpy( tile->diag.log_path,       config->log.path,        sizeof(tile->diag.log_path)      );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "waker" ) ) ) {

  } else if( FD_UNLIKELY( !strcmp( tile->name, "mwaitx" ) ) ) {

  } else if( FD_UNLIKELY( !strcmp( tile->name, "gui" ) ) ) {

    if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( config->tiles.gui.gui_listen_address, &tile->gui.listen_addr ) ) )
      FD_LOG_ERR(( "failed to parse gui listen address `%s`", config->tiles.gui.gui_listen_address ));
    tile->gui.listen_port = config->tiles.gui.gui_listen_port;
    tile->gui.max_txn_per_slot = config->limits.max_txn_per_slot;
    tile->gui.is_voting = strcmp( config->paths.vote_account, "" );
    fd_cstr_ncpy( tile->gui.cluster, config->cluster, sizeof(tile->gui.cluster) );
    fd_cstr_ncpy( tile->gui.identity_key_path, identity_key_path, sizeof(tile->gui.identity_key_path) );
    fd_cstr_ncpy( tile->gui.vote_key_path, config->paths.vote_account, sizeof(tile->gui.vote_key_path) );
    fd_cstr_ncpy( tile->gui.accounts_database_path, config->paths.accounts, sizeof(tile->gui.accounts_database_path) );
    fd_cstr_ncpy( tile->gui.gui_database_path, config->paths.guidb, sizeof(tile->gui.gui_database_path) );
    tile->gui.max_http_connections      = config->tiles.gui.max_http_connections;
    tile->gui.max_websocket_connections = config->tiles.gui.max_websocket_connections;
    tile->gui.send_buffer_size_mb       = config->tiles.gui.send_buffer_size_mb;
    tile->gui.db_size_gib               = config->tiles.gui.db_size_gib;
    tile->gui.schedule_strategy         = config->tiles.pack.schedule_strategy_enum;
    tile->gui.websocket_compression     = 1;
    tile->gui.max_live_slots            = fd_ulong_max( config->firedancer.consensus.max_unfinalized_slots + FD_VOTOR_REWARD_SLOT_DELTA,
                                                        config->firedancer.runtime.max_live_slots );
    fd_cstr_ncpy( tile->gui.wfs_bank_hash, config->firedancer.consensus.wait_for_supermajority_with_bank_hash, sizeof(tile->gui.wfs_bank_hash) );
    tile->gui.wfs_slot               = config->firedancer.consensus.wait_for_supermajority_at_slot;
    tile->gui.expected_shred_version = config->consensus.expected_shred_version;
    tile->gui.cache_size_gib         = config->firedancer.accounts.cache_size_gib;
    tile->gui.accdb_obj_id           = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    FD_TEST( tile->gui.accdb_obj_id!=ULONG_MAX );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "rpc" ) ) ) {

    parse_listen_addr( config->tiles.rpc.rpc_listen_address, "tiles.rpc.rpc_listen_address", &tile->rpc.listen_addr );
    tile->rpc.listen_port = config->tiles.rpc.rpc_listen_port;
    tile->rpc.delay_startup = config->tiles.rpc.delay_startup;
    tile->rpc.max_http_connections      = config->tiles.rpc.max_http_connections;
    tile->rpc.max_websocket_connections = config->tiles.rpc.max_websocket_connections;
    tile->rpc.send_buffer_size_mb       = config->tiles.rpc.send_buffer_size_mb;

    tile->rpc.max_live_slots           = config->firedancer.runtime.max_live_slots;
    tile->rpc.genesis_max_message_size = config->firedancer.development.genesis.max_file_size_mib << 20;

    tile->rpc.accdb_obj_id = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    FD_TEST( tile->rpc.accdb_obj_id!=ULONG_MAX );
    tile->rpc.accdb_epoch_fseq_obj_id = fd_pod_query_ulong( config->topo.props, "accdb_epoch.rpc", ULONG_MAX );
    FD_TEST( tile->rpc.accdb_epoch_fseq_obj_id!=ULONG_MAX );

    fd_cstr_ncpy( tile->rpc.identity_key_path, identity_key_path, sizeof(tile->rpc.identity_key_path) );

    tile->rpc.snapshot_server_enabled = fd_topo_find_tile( &config->topo, "snapsv", 0UL )!=ULONG_MAX;
    if( FD_LIKELY( tile->rpc.snapshot_server_enabled ) ) {
      if( config->firedancer.gossip.host[0] ) {
        fd_cstr_ncpy( tile->rpc.snapshot_server_host, config->firedancer.gossip.host,
                      sizeof(tile->rpc.snapshot_server_host) );
      } else {
        FD_TEST( fd_cstr_printf_check( tile->rpc.snapshot_server_host, sizeof(tile->rpc.snapshot_server_host), NULL,
                                      FD_IP4_ADDR_FMT, FD_IP4_ADDR_FMT_ARGS( config->net.ip_addr ) ) );
      }

      uint listen_port = config->firedancer.snapshots.server.http_listen_port;
      FD_CHECK_ERR( listen_port && listen_port<=USHORT_MAX,
                    "[snapshots.server.http_listen_port] must be in [1,65535]" );
      tile->rpc.snapshot_server_port = (ushort)listen_port;
    }

  } else if( FD_UNLIKELY( !strcmp( tile->name, "backt" ) ) ) {

    tile->backtest.root_distance = config->firedancer.development.backtest.root_distance;
    fd_cstr_ncpy( tile->backtest.ledger_format, config->firedancer.development.ledger_input.format, sizeof(tile->backtest.ledger_format) );
    fd_cstr_ncpy( tile->backtest.ledger_path, config->firedancer.development.ledger_input.path, PATH_MAX );
    tile->backtest.end_slot = config->firedancer.development.ledger_input.end_slot;
    tile->backtest.boot_timestamp_nanos = config->boot_timestamp_nanos;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "bundle" ) ) ) {
    fd_cstr_ncpy( tile->bundle.url, config->tiles.bundle.url, sizeof(tile->bundle.url) );
    tile->bundle.url_len = strnlen( tile->bundle.url, sizeof(tile->bundle.url)-1UL );
    fd_cstr_ncpy( tile->bundle.sni, config->tiles.bundle.tls_domain_name, sizeof(tile->bundle.sni) );
    tile->bundle.sni_len = strnlen( tile->bundle.sni, sizeof(tile->bundle.sni)-1UL );
    fd_cstr_ncpy( tile->bundle.identity_key_path, identity_key_path, sizeof(tile->bundle.identity_key_path) );
    fd_cstr_ncpy( tile->bundle.key_log_path, config->development.bundle.ssl_key_log_file, sizeof(tile->bundle.key_log_path) );
    tile->bundle.buf_sz = config->development.bundle.buffer_size_kib<<10;
    tile->bundle.keepalive_interval_nanos = config->tiles.bundle.keepalive_interval_millis * (ulong)1e6;
    tile->bundle.tls_cert_verify = !!config->tiles.bundle.tls_cert_verify;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "solcap" ) ) ) {

    tile->solcap.capture_start_slot = config->capture.capture_start_slot;
    fd_cstr_ncpy( tile->solcap.solcap_capture, config->capture.solcap_capture, sizeof(tile->solcap.solcap_capture) );
    tile->solcap.recent_only = config->capture.recent_only;
    tile->solcap.recent_slots_per_file = config->capture.recent_slots_per_file;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapmk" ) ) ) {

    tile->snapmk.accdb_obj_id       = fd_pod_query_ulong( config->topo.props, "accdb",              ULONG_MAX ); FD_TEST( tile->snapmk.accdb_obj_id!=ULONG_MAX );
    tile->snapmk.accdb_epoch_obj_id = fd_pod_query_ulong( config->topo.props, "accdb_epoch.snapmk", ULONG_MAX ); FD_TEST( tile->snapmk.accdb_epoch_obj_id!=ULONG_MAX );
    tile->snapmk.visited_set_obj_id = fd_pod_query_ulong( config->topo.props, "backup",         ULONG_MAX ); FD_TEST( tile->snapmk.visited_set_obj_id!=ULONG_MAX );
    tile->snapmk.banks_obj_id       = fd_pod_query_ulong( config->topo.props, "banks",              ULONG_MAX ); FD_TEST( tile->snapmk.banks_obj_id!=ULONG_MAX );
    tile->snapmk.zp_fseq_id         = fd_pod_query_ulong( config->topo.props, "snapzp.fseq",        ULONG_MAX ); FD_TEST( tile->snapmk.zp_fseq_id!=ULONG_MAX );
    tile->snapmk.txncache_obj_id    = fd_pod_query_ulong( config->topo.props, "txncache",           ULONG_MAX ); FD_TEST( tile->snapmk.txncache_obj_id!=ULONG_MAX );
    tile->snapmk.max_accounts       = config->firedancer.accounts.max_accounts;
    tile->snapmk.max_live_slots     = config->firedancer.runtime.max_live_slots;
    tile->snapmk.max_txn_per_slot   = config->limits.max_txn_per_slot;
    tile->snapmk.max_full_snapshots_to_keep        = config->firedancer.snapshots.max_full_snapshots_to_keep;
    tile->snapmk.max_incremental_snapshots_to_keep = config->firedancer.snapshots.max_incremental_snapshots_to_keep;
    fd_cstr_ncpy( tile->snapmk.snapshots_path, config->paths.snapshots, PATH_MAX );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapzp" ) ) ) {

    tile->snapzp.accdb_obj_id       = fd_pod_query_ulong( config->topo.props, "accdb",              ULONG_MAX ); FD_TEST( tile->snapzp.accdb_obj_id!=ULONG_MAX );
    tile->snapzp.accdb_epoch_obj_id = fd_pod_queryf_ulong( config->topo.props, ULONG_MAX, "accdb_epoch.snapzp.%lu", tile->kind_id ); FD_TEST( tile->snapzp.accdb_epoch_obj_id!=ULONG_MAX );
    tile->snapzp.visited_set_obj_id = fd_pod_query_ulong( config->topo.props, "backup",         ULONG_MAX ); FD_TEST( tile->snapzp.visited_set_obj_id!=ULONG_MAX );
    tile->snapzp.zp_fseq_id         = fd_pod_query_ulong( config->topo.props, "snapzp.fseq",        ULONG_MAX ); FD_TEST( tile->snapzp.zp_fseq_id!=ULONG_MAX );
    tile->snapzp.max_live_slots     = config->firedancer.runtime.max_live_slots;
    tile->snapzp.snap_fd_cnt        = config->firedancer.snapshots.max_full_snapshots_to_keep+
                                      config->firedancer.snapshots.max_incremental_snapshots_to_keep;

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snaprd" ) ) ) {

    tile->snaprd.accdb_obj_id = fd_pod_query_ulong( config->topo.props, "accdb", ULONG_MAX );
    FD_TEST( tile->snaprd.accdb_obj_id!=ULONG_MAX );

  } else if( FD_UNLIKELY( !strcmp( tile->name, "snapsv" ) ) ) {

    tile->snapsv.snap_max      = config->firedancer.snapshots.max_full_snapshots_to_keep +
                                 config->firedancer.snapshots.max_incremental_snapshots_to_keep;
    tile->snapsv.conn_max      = config->firedancer.snapshots.server.max_http_connections;
    tile->snapsv.io_worker_cnt = config->firedancer.layout.snapsv_io_worker_count;
    tile->snapsv.idle_timeout_millis = config->firedancer.snapshots.server.idle_timeout_millis;
    tile->snapsv.send_timeout_millis = config->firedancer.snapshots.server.send_timeout_millis;
    tile->snapsv.send_buffer_size_kib = config->firedancer.snapshots.server.send_buffer_size_kib;

    /* An empty listen address defaults to the RPC listen address */
    char const * listen_address = config->firedancer.snapshots.server.http_listen_address;
    char const * listen_key     = "snapshots.server.http_listen_address";
    if( FD_LIKELY( !listen_address[0] ) ) {
      listen_address = config->tiles.rpc.rpc_listen_address;
      listen_key     = "tiles.rpc.rpc_listen_address";
    }
    parse_listen_addr( listen_address, listen_key, &tile->snapsv.listen_addr );

    uint listen_port = config->firedancer.snapshots.server.http_listen_port;
    FD_CHECK_ERR( listen_port && listen_port<=USHORT_MAX,
                  "[snapshots.server.http_listen_port] must be in [1,65535]" );
    tile->snapsv.listen_port = (ushort)listen_port;

  } else {
    FD_LOG_ERR(( "unknown tile name `%s`", tile->name ));
  }
}
