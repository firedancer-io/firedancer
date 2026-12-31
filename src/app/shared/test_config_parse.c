#include "fd_config_private.h"
#include "../platform/fd_config_extract.h"
#include "../../ballet/toml/fd_toml.h"
#include "../../discof/backup/fd_snapsv_tile.h"

#include <sys/wait.h>
#include <unistd.h>

static char const cfg_str_1[] =
  "[gossip]\n"
  "  entrypoints = [\"208.91.106.45:8080\"]";

static char const cfg_str_oversized_array[] =
  "[ledger]\n"
  "  account_indexes = [\"01234567890123456789012345678901\"]";

static char const cfg_str_invalid_aliased_array[] =
  "[consensus]\n"
  "  authorized_voter_paths = [1]";

static char const cfg_str_2[] =
  "wumbo = \"mini\"";

/* Auto config specific */
static char const cfg_str_3[] =
  "[net.xdp]\n  xdp_zero_copy = \"auto\"\n  native_bond = \"auto\"";
static char const cfg_str_4[] =
  "[net.xdp]\n  xdp_zero_copy = \"something wrong\"";
static char const cfg_str_5[] =
  "[development.genesis]\n"
  "  max_file_size_mib = 33";
static char const cfg_str_vote_history[] =
  "[paths]\n"
  "  vote_history = \"/data/{name}/vote_history\"\n";
static char const cfg_str_failover[] =
  "[failover]\n"
  "  enabled = true\n"
  "  boot_to_standby = true\n"
  "  listen_address = \"10.0.0.1\"\n"
  "  listen_port = 9010";
static char const * const cfg_str_deprecated[] = {
  "[consensus]\n  wait_for_vote_to_start_leader = \"auto\"",
  "[consensus]\n  wait_for_vote_to_start_leader = \"true\"",
  "[consensus]\n  wait_for_vote_to_start_leader = \"false\"",
  "[consensus]\n  wait_for_vote_to_start_leader = \"garbage\"",
  "[consensus]\n  wait_for_vote_to_start_leader = true",
  "[consensus]\n  wait_for_vote_to_start_leader = false",
  "[consensus]\n  wait_for_vote_to_start_leader = 42",
  "[development.bundle]\n  buffer_size_kib = 2048",
  "[runtime]\n  bpf_shared_frames = 20\n  bpf_local_frames = 2",
};

static char const cfg_str_iavf[] =
  "[net]\nprovider = \"iavf\"\n"
  "[net.iavf]\nrx_queue_size = 128\ntx_queue_size = 64\n";

static char const cfg_str_mlx4[] =
  "[net]\nprovider = \"mlx4\"\n"
  "[net.mlx4]\nrx_queue_size = 2048\ntx_queue_size = 1024\nlisten_gre = true\n";

extern uchar const firedancer_default_config[];
extern ulong const firedancer_default_config_sz;

static int
uint_config_is_valid( config_t * config,
                      uint *     field,
                      uint       value ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    *field = value;
    fd_config_validate( config );
    _exit( 0 );
  }

  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  return WIFEXITED( status ) && !WEXITSTATUS( status );
}

static int
ulong_config_is_valid( config_t * config,
                       ulong *    field,
                       ulong      value ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    *field = value;
    fd_config_validate( config );
    _exit( 0 );
  }

  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  return WIFEXITED( status ) && !WEXITSTATUS( status );
}

static int
vote_history_path_is_valid( char const * path ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    char toml[ 256 ];
    FD_TEST( fd_cstr_printf_check( toml, sizeof(toml), NULL, "[paths]\n  vote_history = \"%s\"", path ) );
    static uchar pod_mem[ 1UL<<16 ];
    static uchar scratch[ 4096 ];
    static config_t config[1];
    uchar * pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
    FD_TEST( fd_toml_parse( toml, strlen( toml ), pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
    _exit( fd_config_extract_pod( pod, config )!=config ); /* exits 1 on an invalid path */
  }

  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  return WIFEXITED( status ) && !WEXITSTATUS( status );
}


/* Runs fd_config_validate_consensus on the given combination and
   reports whether it was accepted.  It exits the process on rejection,
   so run it in a child. */

static int
consensus_is_valid( ulong        wfs_slot,
                    char const * bank_hash,
                    ushort       shred_version ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    static config_t config[1];
    config->firedancer.consensus.wait_for_supermajority_at_slot = wfs_slot;
    fd_cstr_ncpy( config->firedancer.consensus.wait_for_supermajority_with_bank_hash, bank_hash,
                  sizeof(config->firedancer.consensus.wait_for_supermajority_with_bank_hash) );
    config->consensus.expected_shred_version = shred_version;
    fd_config_validate_consensus( config );
    _exit( 0 );
  }

  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  return WIFEXITED( status ) && !WEXITSTATUS( status );
}

/* Validates the config with the given failover knobs in a child, so the
   FD_LOG_ERR paths can be checked. */

static int
failover_is_valid( config_t *   config,
                   int          enabled,
                   int          boot_to_standby,
                   char const * listen_address,
                   ushort       listen_port,
                   char const * vote_account ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    config->firedancer.development.genesis.max_file_size_mib = 4055UL;
    config->firedancer.failover.enabled                      = enabled;
    config->firedancer.failover.boot_to_standby              = boot_to_standby;
    config->firedancer.failover.listen_port                  = listen_port;
    fd_cstr_ncpy( config->firedancer.failover.listen_address, listen_address, sizeof(config->firedancer.failover.listen_address) );
    fd_cstr_ncpy( config->paths.vote_account, vote_account, sizeof(config->paths.vote_account) );
    fd_config_validate( config );
    _exit( 0 );
  }

  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  return WIFEXITED( status ) && !WEXITSTATUS( status );
}

/* Validates the config with the given snapshot production and server
   knobs in a child, so the FD_LOG_ERR paths can be checked. */

static int
snapshots_is_valid( config_t * config,
                    int        enable_prod,
                    uint       snapzp_cnt,
                    ulong      full_interval,
                    ulong      incr_interval,
                    uint       keep_full,
                    uint       keep_incr,
                    ulong      max_incr_accts,
                    int        server_enabled,
                    ulong      max_http_conns,
                    ulong      send_buf_kib ) {
  int pid = fork();
  FD_TEST( pid>=0 );
  if( FD_UNLIKELY( !pid ) ) {
    config->firedancer.layout.enable_snapshot_production              = enable_prod;
    config->firedancer.layout.snapzp_tile_count                       = snapzp_cnt;
    config->firedancer.snapshots.full_snapshot_interval_blocks        = full_interval;
    config->firedancer.snapshots.incremental_snapshot_interval_blocks = incr_interval;
    config->firedancer.snapshots.max_full_snapshots_to_keep           = keep_full;
    config->firedancer.snapshots.max_incremental_snapshots_to_keep    = keep_incr;
    config->firedancer.snapshots.max_incremental_snapshot_accounts    = max_incr_accts;
    config->firedancer.snapshots.server.enabled                       = server_enabled;
    config->firedancer.snapshots.server.max_http_connections          = max_http_conns;
    config->firedancer.snapshots.server.send_buffer_size_kib          = send_buf_kib;
    fd_config_validate( config );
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

  /* Parse a basic config string */

  static uchar pod_mem[ 1UL<<16 ];
  uchar * pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );

  static uchar scratch[ 4096 ];
  FD_TEST( fd_toml_parse( cfg_str_1, sizeof(cfg_str_1)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );

  static config_t config[1];
  FD_TEST( fd_config_extract_pod( pod, config ) == config );

  FD_TEST( config->gossip.entrypoints_cnt == 1 );
  FD_TEST( 0==strcmp( config->gossip.entrypoints[0], "208.91.106.45:8080" ) );

  /* Maximum-sized URLs and shred destinations survive config extraction. */

  char endpoint[ FD_URL_MAX ];
  fd_memcpy( endpoint, "https://", 8UL );
  fd_memset( endpoint+8UL, 'a', FD_FQDN_BUF_MAX-1UL );
  fd_memcpy( endpoint+8UL+FD_FQDN_BUF_MAX-1UL, ":65535", 6UL );
  endpoint[ FD_URL_MAX-1UL ] = '\0';

  char  cfg_str_limits[ 4096 ];
  ulong cfg_str_limits_sz;
  FD_TEST( fd_cstr_printf_check( cfg_str_limits, sizeof(cfg_str_limits), &cfg_str_limits_sz,
                                "[snapshots.sources]\n"
                                "servers = [\"%s\"]\n"
                                "[tiles.bundle]\n"
                                "url = \"%s\"\n"
                                "[tiles.shred]\n"
                                "additional_shred_destinations_retransmit = [\"%s\"]\n"
                                "additional_shred_destinations_leader = [\"%s\"]\n",
                                endpoint, endpoint, endpoint+8UL, endpoint+8UL ) );

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_limits, cfg_str_limits_sz, pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config )==config );
  FD_TEST( config->firedancer.snapshots.sources.servers_cnt==1UL );
  FD_TEST( !strcmp( config->firedancer.snapshots.sources.servers[0], endpoint ) );
  FD_TEST( !strcmp( config->tiles.bundle.url, endpoint ) );
  FD_TEST( config->tiles.shred.additional_shred_destinations_retransmit_cnt==1UL &&
           !strcmp( config->tiles.shred.additional_shred_destinations_retransmit[ 0 ], endpoint+8UL ) );
  FD_TEST( config->tiles.shred.additional_shred_destinations_leader_cnt==1UL &&
           !strcmp( config->tiles.shred.additional_shred_destinations_leader[ 0 ], endpoint+8UL ) );

  /* Reject invalid direct and aliased array elements. */

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_oversized_array, sizeof(cfg_str_oversized_array)-1UL, pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
  FD_TEST( !fd_config_extract_pod( pod, config ) );

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_invalid_aliased_array, sizeof(cfg_str_invalid_aliased_array)-1UL, pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
  FD_TEST( !fd_config_extract_pod( pod, config ) );

  /* Reject unrecognized config keys */

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_2, sizeof(cfg_str_2)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( !fd_config_extract_pod( pod, config ) );

  /* The default config must parse fine */

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( firedancer_default_config, firedancer_default_config_sz, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config ) == config );
  fd_config_validate( config );  /* exits process with code 1 on failure */
  FD_TEST( config->tiles.pack.max_block_size_kib==8000UL );
  FD_TEST(  ulong_config_is_valid( config, &config->tiles.pack.max_block_size_kib,   0UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->tiles.pack.max_block_size_kib, 300UL ) );
  FD_TEST(  ulong_config_is_valid( config, &config->tiles.pack.max_block_size_kib, 301UL ) );

  FD_TEST( !uint_config_is_valid( config, &config->tiles.quic.max_concurrent_connections, 0U            ) );
  FD_TEST(  uint_config_is_valid( config, &config->tiles.quic.max_concurrent_connections, 1U            ) );
  FD_TEST(  uint_config_is_valid( config, &config->tiles.quic.max_concurrent_connections, 1U<<20        ) );
  FD_TEST( !uint_config_is_valid( config, &config->tiles.quic.max_concurrent_connections, (1U<<20) + 1U ) );

  FD_TEST( !uint_config_is_valid( config, &config->tiles.quic.ack_delay_millis, 0U     ) );
  FD_TEST(  uint_config_is_valid( config, &config->tiles.quic.ack_delay_millis, 1U     ) );
  FD_TEST(  uint_config_is_valid( config, &config->tiles.quic.ack_delay_millis, 16383U ) );
  FD_TEST( !uint_config_is_valid( config, &config->tiles.quic.ack_delay_millis, 16384U ) );
  FD_TEST( 0==strcmp( config->tiles.quic.ssl_key_log_file, "" ) );

  {
    static char const cfg_str_keylog[] =
      "[tiles.quic]\n"
      "  ssl_key_log_file = \"/tmp/quic.keylog\"\n";
    uchar * kl_pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
    FD_TEST( fd_toml_parse( cfg_str_keylog, sizeof(cfg_str_keylog)-1UL, kl_pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
    FD_TEST( fd_config_extract_pod( kl_pod, config )==config );
    FD_TEST( 0==strcmp( config->tiles.quic.ssl_key_log_file, "/tmp/quic.keylog" ) );
    config->tiles.quic.ssl_key_log_file[ 0 ] = '\0';
  }

  strcpy( config->net.provider, "auto" );
  fd_config_validate( config );
  strcpy( config->net.provider, "xdp" );

  /* bzip2's avail_in and avail_out fields are uint. */

  memset( &config->firedancer, 0, sizeof(config->firedancer) );
  config->firedancer.layout.sign_tile_count          = 2U;
  config->firedancer.layout.resolv_tile_count        = 1U;
  config->firedancer.layout.dedup_tile_count         = 1U;
  config->firedancer.layout.execle_tile_count        = 1U;
  config->firedancer.layout.snapdc_tile_count        = 1U;
  config->firedancer.layout.snapin_tile_count        = 4U;
  config->firedancer.layout.snapzp_tile_count        = 1U;
  config->firedancer.layout.snapsv_tile_count        = 1U;
  config->firedancer.layout.snapsv_io_worker_count   = 1U;
  config->firedancer.snapshots.wait_for_peers_timeout_seconds = 1UL;
  config->firedancer.snapshots.server.idle_timeout_millis      = 100UL;
  config->firedancer.snapshots.server.send_timeout_millis      = 100UL;
  config->firedancer.snapshots.server.send_buffer_size_kib     = 64UL;
  config->firedancer.accounts.max_accounts                     = 1UL;
  config->firedancer.accounts.cache_size_gib                   = 1UL;
  config->firedancer.runtime.program_cache_size_mib            = 32UL;
  config->firedancer.runtime.transaction_cache_size_mib        = 640UL;
  config->firedancer.development.genesis.max_file_size_mib     = 33UL;
  config->firedancer.consensus.max_unfinalized_slots           = 32UL;
  strcpy( config->firedancer.layout.mode, "performance" );

  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_iavf, sizeof(cfg_str_iavf)-1UL, pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config )==config );
  FD_TEST( 0==strcmp( config->net.provider, "iavf" ) );
  FD_TEST( config->net.iavf.rx_queue_size==128U && config->net.iavf.tx_queue_size==64U );
  config->layout.net_tile_count = 1U;
  fd_config_validate( config );

  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_mlx4, sizeof(cfg_str_mlx4)-1UL, pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config )==config );
  FD_TEST( 0==strcmp( config->net.provider, "mlx4" ) );
  FD_TEST( config->net.mlx4.rx_queue_size==2048U && config->net.mlx4.tx_queue_size==1024U && config->net.mlx4.listen_gre==1 );
  config->layout.net_tile_count = 1U;
  fd_config_validate( config );
  FD_TEST( !uint_config_is_valid( config, &config->net.mlx4.rx_queue_size, 64U    ) );
  FD_TEST(  uint_config_is_valid( config, &config->net.mlx4.rx_queue_size, 128U   ) );
  FD_TEST( !uint_config_is_valid( config, &config->net.mlx4.rx_queue_size, 3000U  ) );
  FD_TEST( !uint_config_is_valid( config, &config->net.mlx4.rx_queue_size, 16384U ) );
  FD_TEST( !uint_config_is_valid( config, &config->net.mlx4.tx_queue_size, 64U    ) );
  FD_TEST(  uint_config_is_valid( config, &config->net.mlx4.tx_queue_size, 128U   ) );
  FD_TEST( !uint_config_is_valid( config, &config->net.mlx4.tx_queue_size, 3000U  ) );
  FD_TEST( !uint_config_is_valid( config, &config->net.mlx4.tx_queue_size, 16384U ) );
  FD_TEST( !uint_config_is_valid( config, &config->layout.net_tile_count,  0U     ) );
  FD_TEST( !uint_config_is_valid( config, &config->layout.net_tile_count,  3U     ) );
  FD_TEST( !uint_config_is_valid( config, &config->layout.net_tile_count,  16U    ) );
  FD_TEST(  uint_config_is_valid( config, &config->layout.net_tile_count,  8U     ) );
  strcpy( config->net.provider, "xdp" );

  FD_TEST(  ulong_config_is_valid( config, &config->firedancer.development.genesis.max_file_size_mib, 4055UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.development.genesis.max_file_size_mib, 4056UL ) );

  FD_TEST(  ulong_config_is_valid( config, &config->development.accdb.partition_size_gib, 1UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->development.accdb.partition_size_gib, 0UL ) );
  FD_TEST(  ulong_config_is_valid( config, &config->development.accdb.partition_size_gib, 1UL<<17 ) );
  FD_TEST( !ulong_config_is_valid( config, &config->development.accdb.partition_size_gib, (1UL<<17)+1UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->development.accdb.partition_size_gib, 1UL<<34 ) );

  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.consensus.max_unfinalized_slots, 16UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.consensus.max_unfinalized_slots, 31UL ) );
  FD_TEST(  ulong_config_is_valid( config, &config->firedancer.consensus.max_unfinalized_slots, 32UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.consensus.max_unfinalized_slots, 48UL ) );
  FD_TEST(  ulong_config_is_valid( config, &config->firedancer.consensus.max_unfinalized_slots, 64UL ) );

  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.snapshots.server.send_buffer_size_kib, 0UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.snapshots.server.send_buffer_size_kib, 48UL ) );
  FD_TEST(  ulong_config_is_valid( config, &config->firedancer.snapshots.server.send_buffer_size_kib, 64UL ) );
  FD_TEST( !ulong_config_is_valid( config, &config->firedancer.snapshots.server.send_buffer_size_kib, 4194304UL ) );

  FD_TEST(  failover_is_valid( config, 1, 0, "0.0.0.0",   8010, "vote.json" ) );
  FD_TEST(  failover_is_valid( config, 1, 0, "10.0.0.1",  8010, "vote.json" ) );
  FD_TEST( !failover_is_valid( config, 1, 0, "0.0.0.0",   0,    "vote.json" ) );
  FD_TEST( !failover_is_valid( config, 1, 0, "localhost", 8010, "vote.json" ) );
  FD_TEST(  failover_is_valid( config, 1, 0, "0.0.0.0",   8010, ""          ) );
  FD_TEST(  failover_is_valid( config, 0, 0, "",          0,    ""          ) );
  /* boot_to_standby needs failover enabled */
  FD_TEST(  failover_is_valid( config, 1, 1, "0.0.0.0",   8010, "vote.json" ) );
  FD_TEST(  failover_is_valid( config, 1, 1, "0.0.0.0",   8010, ""          ) );
  FD_TEST( !failover_is_valid( config, 0, 1, "0.0.0.0",   8010, "vote.json" ) );
  FD_TEST( !failover_is_valid( config, 0, 1, "",          0,    ""          ) );

  /* Snapshot production and server validation. */
  /* Production off: production/server-specific values ignored, while
     server-requires-production still applies. */
  FD_TEST(  snapshots_is_valid( config, 0, FD_TOPO_MAX_TILE_OUT_LINKS,    0UL,   200UL, 0U, 0U, (ulong)UINT_MAX+1UL,   0, 1UL,                    1048576UL ) );
  FD_TEST( !snapshots_is_valid( config, 0, 1U,                            0UL,   0UL,   0U, 0U, 0UL,                   1, 128UL,                  64UL      ) );

  /* Production on: snapzp_tile_count, manual-only, full-only, and full+incremental. */
  FD_TEST(  snapshots_is_valid( config, 1, FD_TOPO_MAX_TILE_OUT_LINKS-1U, 0UL,   0UL,   1U, 0U, 0UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, FD_TOPO_MAX_TILE_OUT_LINKS,    0UL,   0UL,   1U, 0U, 0UL,                   0, 0UL,                    64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 0UL,   1U, 0U, 0UL,                   0, 0UL,                    64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 99UL,  1U, 1U, 1UL,                   0, 0UL,                    64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 0UL,   1U, 0U, (ulong)UINT_MAX,       0, 0UL,                    64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, (ulong)UINT_MAX,       0, 0UL,                    64UL      ) );

  /* Production on: invalid intervals, retention, and incremental tracker bounds. */
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  0U, 1U, 1UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            0UL,   0UL,   0U, 0U, 0UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            0UL,   200UL, 1U, 1U, 1UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 100UL, 1U, 1U, 1UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 200UL, 1U, 1U, 1UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 0U, 1UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 0UL,                   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, (ulong)UINT_MAX+1UL,   0, 0UL,                    64UL      ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 0UL,   1U, 0U, (ulong)UINT_MAX+1UL,   0, 0UL,                    64UL      ) );

  /* Snapshot server: max_http_connections in [1, FD_SNAPSV_CONN_MAX]
     and total registered iobuf at most FD_SNAPSV_IOBUF_MAX_SZ (1 GiB). */
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, 0UL,                    64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, 1UL,                    64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, FD_SNAPSV_CONN_MAX,     128UL     ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, FD_SNAPSV_CONN_MAX,     256UL     ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, FD_SNAPSV_CONN_MAX+1UL, 64UL      ) );
  FD_TEST(  snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, 1UL,                    524288UL  ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, 1UL,                    524289UL  ) );
  FD_TEST( !snapshots_is_valid( config, 1, 1U,                            100UL, 50UL,  1U, 1U, 1UL,                   1, 1UL,                    ULONG_MAX ) );

  /* Ensure we can selectively override a field */

  config->gossip.port = 9191;
  config->gossip.entrypoints_cnt = 2;
  strcpy( config->gossip.entrypoints[0], "foo" );
  strcpy( config->gossip.entrypoints[1], "bar" );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_1, sizeof(cfg_str_1)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config ) == config );
  FD_TEST( config->gossip.entrypoints_cnt == 1 );
  FD_TEST( 0==strcmp( config->gossip.entrypoints[0], "208.91.106.45:8080" ) );
  FD_TEST( config->gossip.port == 9191 );  /* unchanged */

  /* Test passing "auto" leads to 2 for auto configure fields */

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_3, sizeof(cfg_str_3)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config ) == config );
  FD_TEST( config->net.xdp.xdp_zero_copy == FD_BOOLAF_AUTO );
  FD_TEST( config->net.xdp.native_bond   == FD_BOOLAU_AUTO );

  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_4, sizeof(cfg_str_4)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( !fd_config_extract_pod( pod, config ) );

  /* Only boolaf settings accept "force". */

  static struct { char const * key; int accepted; } const force_cases[] = {
    { "net.xdp.xdp_zero_copy",                  1 },
    { "net.xdp.native_bond",                    0 },
    { "net.xdp.listen_gre",                     0 }
  };
  for( ulong i=0UL; i<sizeof(force_cases)/sizeof(force_cases[0]); i++ ) {
    char toml[ 128 ];
    FD_TEST( fd_cstr_printf_check( toml, sizeof(toml), NULL,
                                  "%s = \"force\"", force_cases[ i ].key ) );
    memset( config, 0, sizeof(config_t) );
    pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
    FD_TEST( fd_toml_parse( toml, strlen(toml), pod, scratch, sizeof(scratch), NULL )==FD_TOML_SUCCESS );
    FD_TEST( (fd_config_extract_pod( pod, config )==config)==force_cases[ i ].accepted );
    if( force_cases[ i ].accepted ) FD_TEST( config->net.xdp.xdp_zero_copy==FD_BOOLAF_FORCE );
  }

  /* Parse runtime genesis limits */

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_5, sizeof(cfg_str_5)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config ) == config );
  FD_TEST( config->firedancer.development.genesis.max_file_size_mib == 33UL );

  /* Parse the vote history file options */

  memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_vote_history, sizeof(cfg_str_vote_history)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config ) == config );
  FD_TEST( !strcmp( config->paths.vote_history, "/data/{name}/vote_history" ) );

  FD_TEST(  vote_history_path_is_valid( ""                   ) ); /* default */
  FD_TEST(  vote_history_path_is_valid( "/data/vote_history" ) );
  FD_TEST(  vote_history_path_is_valid( "/data/"             ) );
  FD_TEST( !vote_history_path_is_valid( "data/vote_history"  ) ); /* relative */


  /* The WFS tuple.  A mistake here either breaks a coordinated
     restart or rejects a valid non-WFS config, so pin the whole
     matrix. */

# define HASH "7LSPxRVx5cX1cPVgeEDqB6o2YjMMnH21CxZywpeesWiC"

  /* WFS fully configured, or off. */
  FD_TEST(  consensus_is_valid( 100UL, HASH, 1234 ) );
  FD_TEST(  consensus_is_valid( 0UL,   "",   0    ) );
  FD_TEST(  consensus_is_valid( 0UL,   "",   1234 ) );

  /* Slot and bank hash are configured together or not at all, and a
     bank hash needs a shred version to classify against. */
  FD_TEST( !consensus_is_valid( 100UL, "",   1234 ) );
  FD_TEST( !consensus_is_valid( 0UL,   HASH, 1234 ) );
  FD_TEST( !consensus_is_valid( 100UL, HASH, 0    ) );

  /* An all-zeros bank hash, and a slot no boot could ever match. */
  FD_TEST( !consensus_is_valid( 100UL, "11111111111111111111111111111111", 1234 ) );
  FD_TEST( !consensus_is_valid( ULONG_MAX, HASH, 1234 ) );

# undef HASH

  /* Parse the failover knobs */

  fd_memset( config, 0, sizeof(config_t) );
  pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
  FD_TEST( fd_toml_parse( cfg_str_failover, sizeof(cfg_str_failover)-1, pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
  FD_TEST( fd_config_extract_pod( pod, config ) == config );
  FD_TEST( config->firedancer.failover.enabled );
  FD_TEST( config->firedancer.failover.boot_to_standby );
  FD_TEST( !strcmp( config->firedancer.failover.listen_address, "10.0.0.1" ) );
  FD_TEST( config->firedancer.failover.listen_port==9010 );

  /* A removed option that existing configs may still set is accepted
     and ignored, whatever its value type. */

  for( ulong i=0UL; i<sizeof(cfg_str_deprecated)/sizeof(cfg_str_deprecated[0]); i++ ) {
    fd_memset( config, 0, sizeof(config_t) );
    pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );
    FD_TEST( fd_toml_parse( cfg_str_deprecated[ i ], strlen( cfg_str_deprecated[ i ] ), pod, scratch, sizeof(scratch), NULL ) == FD_TOML_SUCCESS );
    FD_TEST( fd_config_extract_pod( pod, config ) == config );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
}
