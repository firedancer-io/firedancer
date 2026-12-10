#define _GNU_SOURCE
#include "fd_config.h"
#include "fd_auto_net.h"
#include "fd_config_private.h"

#include "../platform/fd_net_util.h"
#include "../platform/fd_sys_util.h"
#include "../../util/tile/fd_tile_private.h"
#include "../../ballet/toml/fd_toml.h"
#include "../../disco/bundle/fd_bundle_tile.h"
#include "../../disco/genesis/fd_genesis_cluster.h"
#include "../../discof/genesis/fd_genesi_tile.h"
#include "../../disco/net/fd_net_tile.h"
#include "../../disco/net/fd_linux_bond.h"
#include "../../disco/net/iavf/fd_iavf.h"
#include "../../disco/pack/fd_pack_cost.h"
#include "../../disco/pack/fd_microblock.h"
#include "../../disco/shred/fd_shred_batch.h"
#include "../../ballet/shred/fd_shred.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../discof/restore/utils/fd_ssarchive.h"
#include "../../discof/backup/fd_snapsv_tile.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"

#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h> /* strtoul */
#include <sys/utsname.h>
#include <sys/mman.h>

/* TODO: Rewrite this ... */

static inline void
replace( char *       in,
         const char * pat,
         const char * sub ) {
  char * replace = strstr( in, pat );
  if( FD_LIKELY( replace ) ) {
    ulong pat_len = strlen( pat );
    ulong sub_len = strlen( sub );
    ulong in_len  = strlen( in );
    if( FD_UNLIKELY( pat_len > in_len ) ) return;

    ulong total_len = in_len - pat_len + sub_len;
    if( FD_UNLIKELY( total_len >= PATH_MAX ) )
      FD_LOG_ERR(( "configuration scratch directory path too long: `%s`", in ));

    uchar after[PATH_MAX] = {0};
    fd_memcpy( after, replace + pat_len, strlen( replace + pat_len ) );
    fd_memcpy( replace, sub, sub_len );
    ulong after_len = strlen( ( const char * ) after );
    fd_memcpy( replace + sub_len, after, after_len );
    in[ total_len ] = '\0';
  }
}


FD_FN_CONST static inline int
parse_log_level( char const * level ) {
  if( FD_UNLIKELY( !strcmp( level, "DEBUG" ) ) )    return 0;
  if( FD_UNLIKELY( !strcmp( level, "INFO"  ) ) )    return 1;
  if( FD_UNLIKELY( !strcmp( level, "NOTICE"  ) ) )  return 2;
  if( FD_UNLIKELY( !strcmp( level, "WARNING"  ) ) ) return 3;
  if( FD_UNLIKELY( !strcmp( level, "ERR" ) ) )      return 4;
  if( FD_UNLIKELY( !strcmp( level, "CRIT" ) ) )     return 5;
  if( FD_UNLIKELY( !strcmp( level, "ALERT" ) ) )    return 6;
  if( FD_UNLIKELY( !strcmp( level, "EMERG" ) ) )    return 7;
  return -1;
}

FD_FN_CONST static inline int
parse_core_dump_level( char const * level ) {
  if( FD_UNLIKELY( !strcmp( level, "disabled" ) ) )       return FD_TOPO_CORE_DUMP_LEVEL_DISABLED;
  if( FD_UNLIKELY( !strcmp( level, "minimal"  ) ) )       return FD_TOPO_CORE_DUMP_LEVEL_MINIMAL;
  if( FD_UNLIKELY( !strcmp( level, "regular"  ) ) )       return FD_TOPO_CORE_DUMP_LEVEL_REGULAR;
  if( FD_UNLIKELY( !strcmp( level, "full"     ) ) )       return FD_TOPO_CORE_DUMP_LEVEL_FULL;
  return -1;
}

void
fd_config_load_buf( fd_config_t * out,
                    char const *  buf,
                    ulong         sz,
                    char const *  path ) {
  static uchar pod_mem[ 1UL<<26 ];
  uchar * pod = fd_pod_join( fd_pod_new( pod_mem, sizeof(pod_mem) ) );

  fd_toml_err_info_t toml_err[1];
  uchar scratch[ 4096 ];
  int toml_errc = fd_toml_parse( buf, sz, pod, scratch, sizeof(scratch), toml_err );
  if( FD_UNLIKELY( toml_errc!=FD_TOML_SUCCESS ) ) {
    switch( toml_errc ) {
    case FD_TOML_ERR_POD:
      FD_LOG_ERR(( "Failed to parse config file (%s): ran out of buffer space while parsing", path ));
      break;
    case FD_TOML_ERR_SCRATCH:
      FD_LOG_ERR(( "Failed to parse config file (%s) at line %lu: ran out of scratch space while parsing", path, toml_err->line ));
      break;
    case FD_TOML_ERR_KEY:
      FD_LOG_ERR(( "Failed to parse config file (%s) at line %lu: oversize key", path, toml_err->line ));
      break;
    case FD_TOML_ERR_DUP:
      FD_LOG_ERR(( "Failed to parse config file (%s) at line %lu: duplicate key", path, toml_err->line ));
      break;
    case FD_TOML_ERR_RANGE:
      FD_LOG_ERR(( "Failed to parse config file (%s) at line %lu: invalid value for key", path, toml_err->line ));
      break;
    case FD_TOML_ERR_PARSE:
      FD_LOG_ERR(( "Failed to parse config file (%s) at line %lu", path, toml_err->line ));
      break;
    default:
      FD_LOG_ERR(( "Failed to parse config file (%s): %s", path, fd_toml_strerror( toml_errc ) ));
      break;
    }
  }

  if( FD_UNLIKELY( !fd_config_extract_pod( pod, out ) ) ) FD_LOG_ERR(( "Failed to parse config file (%s): there are unrecognized keys logged above", path ));

  fd_pod_delete( fd_pod_leave( pod ) );
}

static void
fd_config_fillf( fd_config_t * config ) {
  if( FD_UNLIKELY( strcmp( config->firedancer.layout.mode, "performance" ) && strcmp( config->firedancer.layout.mode, "efficient" ) ) )
    FD_LOG_ERR(( "[layout.mode] %s not recognized", config->firedancer.layout.mode ));

  if( FD_UNLIKELY( strcmp( config->paths.accounts, "" ) ) ) {
    replace( config->paths.accounts, "{user}", config->user );
    replace( config->paths.accounts, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.accounts, sizeof(config->paths.accounts), NULL, "%s/accounts.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.stake_delegations, "" ) ) ) {
    replace( config->paths.stake_delegations, "{user}", config->user );
    replace( config->paths.stake_delegations, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.stake_delegations, sizeof(config->paths.stake_delegations), NULL, "%s/stakedelegations.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.epoch_credits, "" ) ) ) {
    replace( config->paths.epoch_credits, "{user}", config->user );
    replace( config->paths.epoch_credits, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.epoch_credits, sizeof(config->paths.epoch_credits), NULL, "%s/epochcredits.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.cost_tracker, "" ) ) ) {
    replace( config->paths.cost_tracker, "{user}", config->user );
    replace( config->paths.cost_tracker, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.cost_tracker, sizeof(config->paths.cost_tracker), NULL, "%s/costtracker.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.vote_stakes, "" ) ) ) {
    replace( config->paths.vote_stakes, "{user}", config->user );
    replace( config->paths.vote_stakes, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.vote_stakes, sizeof(config->paths.vote_stakes), NULL, "%s/votestakes.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.txncache, "" ) ) ) {
    replace( config->paths.txncache, "{user}", config->user );
    replace( config->paths.txncache, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.txncache, sizeof(config->paths.txncache), NULL, "%s/txncache.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.shredb, "" ) ) ) {
    replace( config->paths.shredb, "{user}", config->user );
    replace( config->paths.shredb, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.shredb, sizeof(config->paths.shredb), NULL, "%s/shreds.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.guidb, "" ) ) ) {
    replace( config->paths.guidb, "{user}", config->user );
    replace( config->paths.guidb, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.guidb, sizeof(config->paths.guidb), NULL, "%s/gui.db", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.vote_history, "" ) ) ) {
    replace( config->paths.vote_history, "{user}", config->user );
    replace( config->paths.vote_history, "{name}", config->name );
  } else {
    fd_cstr_ncpy( config->paths.vote_history, config->paths.base, sizeof(config->paths.vote_history) );
  }

  for( ulong i=0UL; i<config->firedancer.paths.authorized_voter_paths_cnt; i++ ) {
    replace( config->firedancer.paths.authorized_voter_paths[ i ], "{user}", config->user );
    replace( config->firedancer.paths.authorized_voter_paths[ i ], "{name}", config->name );
  }
}

static void
fd_config_fill_net( fd_config_t * config ) {
  if( FD_UNLIKELY( !strcmp( config->net.interface, "" ) ) ) {
    uint ifindex;
    int result = fd_net_util_internet_ifindex( &ifindex );
    if( FD_UNLIKELY( -1==result && errno!=ENODEV ) ) FD_LOG_ERR(( "could not get network device index (%i-%s)", errno, fd_io_strerror( errno ) ));
    else if( FD_UNLIKELY( -1==result ) )
      FD_LOG_ERR(( "no network device found which routes to 8.8.8.8. If no network "
                   "interface is specified in the configuration file, Firedancer "
                   "tries to use the first network interface found which routes to "
                   "8.8.8.8. You can see what this is by running `ip route get 8.8.8.8` "
                   "You can fix this error by specifying a network interface to bind to in "
                   "your configuration file under [net.interface]" ));

    if( FD_UNLIKELY( !if_indextoname( ifindex, config->net.interface ) ) )
      FD_LOG_ERR(( "could not get name of interface with index %u", ifindex ));
  }

  if( FD_UNLIKELY( !if_nametoindex( config->net.interface ) ) )
    FD_LOG_ERR(( "configuration specifies network interface `%s` which does not exist", config->net.interface ));

  char driver[ NAME_SZ ];
  fd_net_get_driver( driver, sizeof(driver), config->net.interface );
  if( !strcmp( config->net.provider, "mlx5" ) && FD_UNLIKELY( strcmp( driver, "mlx5_core" ) ) ) {
    FD_LOG_ERR(( "[net.provider] is set to \"mlx5\" but the network interface in use is not using the "
                 "mlx5_core driver. Please ensure you are using a Mellanox ConnectX NIC of version 4 "
                 "or newer. interface `%s` uses `%s`", config->net.interface, driver ));
  }

  if( 0==strcmp( config->net.provider, "iavf" ) ) {
    char members[ FD_IAVF_MEMBER_MAX ][ 16 ];
    ulong member_cnt;
    if( FD_UNLIKELY( -1==fd_iavf_member_interfaces( config->net.interface, members, &member_cnt ) ) ) {
      int err = errno;
      if( err==EOPNOTSUPP && fd_bonding_is_active_backup( config->net.interface ) ) {
        FD_LOG_ERR(( "IAVF does not support bond `%s` in active-backup mode. "
                     "Only 802.3ad (LACP) bonds are currently supported.", config->net.interface ));
      }
      FD_LOG_ERR(( "IAVF requires ice or i40e PFs on a physical interface or 802.3ad bond (%i-%s)", err, fd_io_strerror( err ) ));
    }
  }

  uint iface_ip;
  if( FD_UNLIKELY( -1==fd_net_util_if_addr( config->net.interface, &iface_ip ) ) )
    FD_LOG_ERR(( "could not get IP address for interface `%s`", config->net.interface ));

  if( FD_UNLIKELY( strcmp( config->firedancer.gossip.host, "" ) ) ) {
    uint gossip_ip_addr = iface_ip;
    int  has_gossip_ip4 = 0;
    if( FD_UNLIKELY( strlen( config->firedancer.gossip.host )<=15UL ) ) {
      /* Only sets gossip_ip_addr if it's a valid IPv4 address, otherwise assume it's a DNS name */
      has_gossip_ip4 = fd_cstr_to_ip4_addr( config->firedancer.gossip.host, &gossip_ip_addr );
    }
    if( FD_UNLIKELY( !fd_ip4_addr_is_public( gossip_ip_addr ) && config->is_live_cluster && has_gossip_ip4 ) )
      FD_LOG_ERR(( "Trying to use [gossip.host] " FD_IP4_ADDR_FMT " for listening to incoming "
                    "transactions, but it is part of a private network and will not be routable "
                    "for other Solana network nodes.", FD_IP4_ADDR_FMT_ARGS( gossip_ip_addr ) ));
  } else if( FD_UNLIKELY( !fd_ip4_addr_is_public( iface_ip ) && config->is_live_cluster ) ) {
    FD_LOG_ERR(( "Trying to use network interface `%s` for listening to incoming transactions, "
                  "but it has IPv4 address " FD_IP4_ADDR_FMT " which is part of a private network "
                  "and will not be routable for other Solana network nodes. If you are running "
                  "behind a NAT and this interface is publicly reachable, you can continue by "
                  "manually specifying the IP address to advertise in your configuration under "
                  "[gossip.host].", config->net.interface, FD_IP4_ADDR_FMT_ARGS( iface_ip ) ));
  }

  config->net.ip_addr = iface_ip;
}

void
fd_config_validate_consensus( fd_config_t const * config ) {
  int has_bank_hash = !!strcmp( config->firedancer.consensus.wait_for_supermajority_with_bank_hash, "" );
  int has_slot      = !!config->firedancer.consensus.wait_for_supermajority_at_slot;

  if( FD_UNLIKELY( has_bank_hash && !has_slot ) ) {
    FD_LOG_ERR(( "[consensus.wait_for_supermajority_with_bank_hash] is set but "
                 "[consensus.wait_for_supermajority_at_slot] is 0 (disabled). "
                 "Both must be configured together." ));
  }
  if( FD_UNLIKELY( has_slot && !has_bank_hash ) ) {
    FD_LOG_ERR(( "[consensus.wait_for_supermajority_at_slot] is set but "
                 "[consensus.wait_for_supermajority_with_bank_hash] is empty. "
                 "Both must be configured together." ));
  }
  /* Makes string-empty and byte-zero hash_is_zero agree (fd_wfs.h).
     Canonical base58 makes this the only all-zeros encoding. */
  if( FD_UNLIKELY( has_bank_hash && !strcmp( config->firedancer.consensus.wait_for_supermajority_with_bank_hash,
                                            "11111111111111111111111111111111" ) ) ) {
    FD_LOG_ERR(( "[consensus.wait_for_supermajority_with_bank_hash] decodes to all zeros, "
                 "which is not a valid bank hash." ));
  }
  if( FD_UNLIKELY( has_bank_hash && !config->consensus.expected_shred_version ) ) {
    FD_LOG_ERR(( "[consensus.wait_for_supermajority_with_bank_hash] requires "
                 "[consensus.expected_shred_version] to be nonzero." ));
  }
  if( FD_UNLIKELY( config->firedancer.consensus.wait_for_supermajority_at_slot==ULONG_MAX ) ) {
    FD_LOG_ERR(( "[consensus.wait_for_supermajority_at_slot] is ULONG_MAX. "
                 "No boot slot could ever match it." ));
  }
}

void
fd_config_fill( fd_config_t * config,
                int           is_local_cluster,
                int           dev ) {
  struct utsname utsname;
  if( FD_UNLIKELY( -1==uname( &utsname ) ) )
    FD_LOG_ERR(( "could not get uname (%i-%s)", errno, fd_io_strerror( errno ) ));
  fd_cstr_ncpy( config->hostname, utsname.nodename, sizeof(config->hostname) ); /* Just truncate the name if it's too long to fit */

  ulong cluster = fd_genesis_cluster_identify( config->consensus.expected_genesis_hash );
  config->is_live_cluster = cluster!=FD_CLUSTER_UNKNOWN;
  strcpy( config->cluster, fd_genesis_cluster_name( cluster ) );

  if( FD_UNLIKELY( !strcmp( config->user, "" ) ) ) {
    const char * user = fd_sys_util_login_user();
    if( FD_UNLIKELY( !user ) )                                                                 FD_LOG_ERR(( "could not automatically determine a user to run Firedancer as. You must specify a [user] in your configuration TOML file." ));
    if( FD_UNLIKELY( strlen( user )>=sizeof( config->user ) ) )                                FD_LOG_ERR(( "user name `%s` is too long", user ));
    strncpy( config->user, user, sizeof(config->user) );
  }

  if( FD_UNLIKELY( -1==fd_sys_util_user_to_uid( config->user, &config->uid, &config->gid ) ) ) FD_LOG_ERR(( "configuration file wants firedancer to run as user `%s` but it does not exist", config->user ));
  if( FD_UNLIKELY( !config->uid || !config->gid ) )                                            FD_LOG_ERR(( "firedancer cannot run as root. please specify a non-root user in the configuration file" ));
  if( FD_UNLIKELY( getuid()!=0U && config->uid!=getuid() ) )                                   FD_LOG_ERR(( "running as uid %u, but config specifies uid %u", getuid(), config->uid ));
  if( FD_UNLIKELY( getgid()!=0U && config->gid!=getgid() ) )                                   FD_LOG_ERR(( "running as gid %u, but config specifies gid %u", getgid(), config->gid ));

  FD_TEST( fd_cstr_printf_check( config->hugetlbfs.gigantic_page_mount_path,
    sizeof(config->hugetlbfs.gigantic_page_mount_path),
    NULL,
    "%s/.gigantic",
    config->hugetlbfs.mount_path ) );
  FD_TEST( fd_cstr_printf_check( config->hugetlbfs.huge_page_mount_path,
    sizeof(config->hugetlbfs.huge_page_mount_path),
    NULL,
    "%s/.huge",
    config->hugetlbfs.mount_path ) );

  ulong max_page_sz = fd_cstr_to_shmem_page_sz( config->hugetlbfs.max_page_size );
  if( FD_UNLIKELY( max_page_sz!=FD_SHMEM_HUGE_PAGE_SZ && max_page_sz!=FD_SHMEM_GIGANTIC_PAGE_SZ ) ) FD_LOG_ERR(( "[hugetlbfs.max_page_size] must be \"huge\" or \"gigantic\"" ));

  replace( config->log.path, "{user}", config->user );
  replace( config->log.path, "{name}", config->name );

  if( FD_LIKELY( !strcmp( "auto", config->log.colorize ) ) )       config->log.colorize1 = 2;
  else if( FD_LIKELY( !strcmp( "true", config->log.colorize ) ) )  config->log.colorize1 = 1;
  else if( FD_LIKELY( !strcmp( "false", config->log.colorize ) ) ) config->log.colorize1 = 0;
  else  FD_LOG_ERR(( "[log.colorize] must be one of \"auto\", \"true\", or \"false\"" ));

  if( FD_LIKELY( 2==config->log.colorize1 ) ) {
    config->log.colorize1 = fd_log_should_colorize();
  }

  config->log.level_logfile1 = parse_log_level( config->log.level_logfile );
  config->log.level_stderr1  = parse_log_level( config->log.level_stderr );
  if( FD_UNLIKELY( !strcmp( config->log.level_flush, "NONE" ) ) ) config->log.level_flush1 = 8;
  else                                                            config->log.level_flush1 = parse_log_level( config->log.level_flush );
  if( FD_UNLIKELY( -1==config->log.level_logfile1 ) ) FD_LOG_ERR(( "unrecognized [log.level_logfile] `%s`", config->log.level_logfile ));
  if( FD_UNLIKELY( -1==config->log.level_stderr1 ) )  FD_LOG_ERR(( "unrecognized [log.level_stderr] `%s`", config->log.level_stderr ));
  if( FD_UNLIKELY( -1==config->log.level_flush1 ) )   FD_LOG_ERR(( "unrecognized [log.level_flush] `%s`", config->log.level_flush ));

  config->development.core_dump_level = parse_core_dump_level( config->development.core_dump );
  if( FD_UNLIKELY( -1==config->development.core_dump_level ) ) FD_LOG_ERR(( "unrecognized [development.core_dump] `%s`", config->development.core_dump ));

  replace( config->paths.base, "{user}", config->user );
  replace( config->paths.base, "{name}", config->name );

  if( FD_UNLIKELY( !strcmp( config->paths.identity_key, "" ) ) ) {
    /* Development binaries generate an identity key on boot. */
    if( FD_UNLIKELY( config->is_live_cluster && !dev ) ) FD_LOG_ERR(( "configuration file must specify [paths.identity_key] when joining a live cluster" ));

    FD_TEST( fd_cstr_printf_check( config->paths.identity_key,
                                   sizeof(config->paths.identity_key),
                                   NULL,
                                   "%s/identity.json",
                                   config->paths.base ) );
  } else {
    replace( config->paths.identity_key, "{user}", config->user );
    replace( config->paths.identity_key, "{name}", config->name );
  }

  replace( config->paths.vote_account, "{user}", config->user );
  replace( config->paths.vote_account, "{name}", config->name );

  if( FD_UNLIKELY( strcmp( config->paths.snapshots, "" ) ) ) {
    replace( config->paths.snapshots, "{user}", config->user );
    replace( config->paths.snapshots, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.snapshots, sizeof(config->paths.snapshots), NULL, "%s/snapshots", config->paths.base ) );
  }

  if( FD_UNLIKELY( strcmp( config->paths.genesis, "" ) ) ) {
    replace( config->paths.genesis, "{user}", config->user );
    replace( config->paths.genesis, "{name}", config->name );
  } else {
    FD_TEST( fd_cstr_printf_check( config->paths.genesis, sizeof(config->paths.genesis), NULL, "%s/genesis.bin", config->paths.base ) );
  }

  long ts = -fd_log_wallclock();
  config->is_dev = dev;

  config->tick_per_ns_mu = dev ? fd_tempo_tick_per_ns_dev( &config->tick_per_ns_sigma )
                               : fd_tempo_tick_per_ns    ( &config->tick_per_ns_sigma );
  FD_LOG_INFO(( "calibrating fd_tempo tick_per_ns took %ld ms", (fd_log_wallclock()+ts)/(1000L*1000L) ));

  if( 0!=strcmp( config->net.bind_address, "" ) ) {
    if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( config->net.bind_address, &config->net.bind_address_parsed ) ) ) {
      FD_LOG_ERR(( "`net.bind_address` is not a valid IPv4 address" ));
    }
  }

  if(      FD_LIKELY( !strcmp( config->tiles.pack.schedule_strategy, "perf"     ) ) ) config->tiles.pack.schedule_strategy_enum = 0;
  else if( FD_LIKELY( !strcmp( config->tiles.pack.schedule_strategy, "balanced" ) ) ) config->tiles.pack.schedule_strategy_enum = 1;
  else if( FD_LIKELY( !strcmp( config->tiles.pack.schedule_strategy, "revenue"  ) ) ) {
    FD_LOG_ERR(( "the revenue scheduler has been removed.  Please update [tiles.pack.schedule_strategy]" ));
  }
  else if( FD_LIKELY( !strcmp( config->tiles.pack.schedule_strategy, "auction"  ) ) ) config->tiles.pack.schedule_strategy_enum = 2;
  else FD_LOG_ERR(( "[tiles.pack.schedule_strategy] %s not recognized", config->tiles.pack.schedule_strategy ));

  char const * protocol = config->tiles.bundle.block_engine.protocol;
  if( FD_UNLIKELY( !!config->tiles.bundle.block_engine.url[ 0 ]!=!!protocol[ 0 ] ) ) {
    FD_LOG_ERR(( "[tiles.bundle.block_engine] url and protocol must be specified together" ));
  }

  if( protocol[ 0 ] ) {
    if(      FD_LIKELY( !strcmp( protocol, "harmonic" ) ) ) config->tiles.bundle.block_engine.protocol_enum = FD_BUNDLE_PROTOCOL_HARMONIC;
    else if( FD_LIKELY( !strcmp( protocol, "bam"      ) ) ) config->tiles.bundle.block_engine.protocol_enum = FD_BUNDLE_PROTOCOL_BAM;
    else FD_LOG_ERR(( "[tiles.bundle.block_engine.protocol] \"%s\" not recognized", protocol ));
  }

  if( FD_UNLIKELY( config->tiles.bundle.block_engine.harmonic.relayer_url[ 0 ] &&
                   config->tiles.bundle.block_engine.protocol_enum!=FD_BUNDLE_PROTOCOL_HARMONIC ) ) {
    FD_LOG_ERR(( "[tiles.bundle.block_engine.harmonic.relayer_url] requires [tiles.bundle.block_engine.protocol] = \"harmonic\"" ));
  }

  char const * strategy = config->tiles.bundle.block_engine.harmonic.strategy;
  if(      FD_LIKELY( !strcmp( strategy, "fba"  ) ) ) config->tiles.bundle.block_engine.harmonic.strategy_enum = FD_BUNDLE_STRATEGY_FBA;
  else if( FD_LIKELY( !strcmp( strategy, "fifo" ) ) ) config->tiles.bundle.block_engine.harmonic.strategy_enum = FD_BUNDLE_STRATEGY_FIFO;
  else if( FD_LIKELY( !strcmp( strategy, "mrev" ) ) ) config->tiles.bundle.block_engine.harmonic.strategy_enum = FD_BUNDLE_STRATEGY_MREV;
  else FD_LOG_ERR(( "[tiles.bundle.block_engine.harmonic.strategy] %s not recognized", strategy ));

  if( FD_UNLIKELY( config->tiles.bundle.block_engine.pack_local_remaining_millis>10000UL ) ) {
    FD_LOG_ERR(( "[tiles.bundle.block_engine.pack_local_remaining_millis] must be at most 10000" ));
  }

  if( FD_UNLIKELY( config->tiles.bundle.block_engine.protocol_enum==FD_BUNDLE_PROTOCOL_BAM ) ) {
    FD_LOG_ERR(( "unimplemented" ));
  }
  fd_config_fill_net( config );
  fd_config_fillf( config );

  fd_auto_net( config );
  if( FD_UNLIKELY( !strcmp( config->net.provider, "auto" ) ) ) {
    FD_LOG_ERR(( "failed to resolve automatic network provider" ));
  }
  fd_config_validate( config );

  config->limits.max_cost_per_block   = fd_ulong_if( !!config->development.bench.max_cost_per_block,   config->development.bench.max_cost_per_block,   FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND );
  config->limits.max_shreds_per_block = fd_ulong_if( !!config->development.bench.max_shreds_per_block, config->development.bench.max_shreds_per_block, FD_SHRED_BLK_MAX );
  config->limits.max_txn_per_slot     = fd_ulong_min( config->limits.max_cost_per_block/FD_PACK_MIN_TXN_COST,
                                                      (config->limits.max_shreds_per_block*FD_SHRED_DATA_PAYLOAD_MAX - 65UL*sizeof(fd_entry_batch_header_t))/FD_TXN_MIN_SERIALIZED_SZ ); /* 64 ticks + one giant microblock */
  if( FD_LIKELY( !config->development.bench.max_cost_per_block && !config->development.bench.max_shreds_per_block ) ) FD_TEST( config->limits.max_txn_per_slot==FD_MAX_TXN_PER_SLOT );

  ulong max_block_size_kib = config->limits.max_shreds_per_block * FD_SHRED_MIN_SZ / 1024UL;
  if( FD_UNLIKELY( config->tiles.pack.max_block_size_kib>max_block_size_kib ) ) {
    FD_LOG_WARNING(( "[tiles.pack.max_block_size_kib] %lu KiB exceeds the protocol limit, reducing to %lu KiB",
                     config->tiles.pack.max_block_size_kib, max_block_size_kib ));
    config->tiles.pack.max_block_size_kib = max_block_size_kib;
  }

  if( FD_LIKELY( config->is_live_cluster) ) {
    if( FD_UNLIKELY( !config->development.sandbox ) )                            FD_LOG_ERR(( "trying to join a live cluster, but configuration disables the sandbox which is a development only feature" ));
    if( FD_UNLIKELY( config->development.no_clone ) )                            FD_LOG_ERR(( "trying to join a live cluster, but configuration disables multiprocess which is a development only feature" ));
    if( FD_UNLIKELY( config->development.bench.max_cost_per_block ) )            FD_LOG_ERR(( "trying to join a live cluster, but configuration sets [development.bench.max_cost_per_block] which is a development only feature" ));
    if( FD_UNLIKELY( config->development.bench.max_shreds_per_block ) )          FD_LOG_ERR(( "trying to join a live cluster, but configuration sets [development.bench.max_shreds_per_block] which is a development only feature" ));
    if( FD_UNLIKELY( config->development.bench.disable_blockstore_from_slot ) )  FD_LOG_ERR(( "trying to join a live cluster, but configuration has a non-zero value for [development.bench.disable_blockstore_from_slot] which is a development only feature" ));
    if( FD_UNLIKELY( config->development.bench.disable_status_cache ) )          FD_LOG_ERR(( "trying to join a live cluster, but configuration enables [development.bench.disable_status_cache] which is a development only feature" ));
  }

  /* When running a local cluster, some options are overridden by default
     to make starting and running in development environments a little
     easier and less strict. */
  if( FD_UNLIKELY( is_local_cluster ) ) {
    if( FD_LIKELY( !strcmp( config->paths.vote_account, "" ) ) ) {
      FD_TEST( fd_cstr_printf_check( config->paths.vote_account,
                                     sizeof( config->paths.vote_account ),
                                     NULL,
                                     "%s/vote-account.json",
                                     config->paths.base ) );
    }

    strncpy( config->cluster, "development", sizeof(config->cluster) );
  }

  fd_config_validate_consensus( config );

}

#define CFG_HAS_NON_EMPTY( key ) do {                  \
  if( !strnlen( config->key, sizeof(config->key) ) ) { \
    FD_LOG_ERR(( "missing `%s`", #key ));              \
  }                                                    \
} while(0)

#define CFG_HAS_NON_ZERO( key ) do {                           \
  if( !config->key ) { FD_LOG_ERR(( "missing `%s`", #key )); } \
} while(0)

#define CFG_HAS_POW2( key ) do {                       \
  ulong value = (ulong)( config -> key );              \
  if( !value || !fd_ulong_is_pow2( value ) ) {         \
    FD_LOG_ERR(( "`%s` must be a power of 2", #key )); \
  }                                                    \
} while(0)

static void
fd_config_validatef( fd_configf_t const * config ) {
  CFG_HAS_NON_EMPTY( layout.mode );
  CFG_HAS_NON_ZERO( layout.sign_tile_count );
  CFG_HAS_NON_ZERO( layout.resolv_tile_count );
  CFG_HAS_NON_ZERO( layout.dedup_tile_count );
  CFG_HAS_NON_ZERO( layout.execle_tile_count );
  CFG_HAS_NON_ZERO( layout.snapzp_tile_count );
  CFG_HAS_NON_ZERO( layout.snapsv_tile_count );
  CFG_HAS_NON_ZERO( layout.snapsv_io_worker_count );
  CFG_HAS_NON_ZERO( layout.snapdc_tile_count );
  CFG_HAS_NON_ZERO( layout.snapin_tile_count );
  if( FD_UNLIKELY( config->layout.sign_tile_count < 2 ) ) {
    FD_LOG_ERR(( "layout.sign_tile_count must be >= 2" ));
  }

  if( FD_UNLIKELY( config->snapshots.sources.gossip.allow_any && config->snapshots.sources.gossip.allow_list_cnt>0UL ) ) {
    FD_LOG_ERR(( "`snapshots.sources.gossip` has an explicit list of %lu allowed peer(s) in `allow_list` "
                 "but also allows any peer with `allow_any=true`. `allow_list` has no effect and may "
                 "give a false sense of security. Please modify one of the two options and restart.",
                 config->snapshots.sources.gossip.allow_list_cnt ));
  }
  for( ulong i=0UL; i<config->snapshots.sources.gossip.allow_list_cnt; i++ ) {
    for( ulong j=0UL; j<config->snapshots.sources.gossip.block_list_cnt; j++ ) {
      if( FD_UNLIKELY( 0==strcmp( config->snapshots.sources.gossip.allow_list[ i ], config->snapshots.sources.gossip.block_list[ j ] ) ) ) {
        FD_LOG_ERR(( "`snapshots.sources.gossip` has repeated public key `%s` in both allow[%lu] and block[%lu] lists.  "
                     "Please modify one of the two options and restart.", config->snapshots.sources.gossip.allow_list[ i ], i, j ));

      }
    }
  }

  if( FD_UNLIKELY( config->snapshots.server.enabled && !config->layout.enable_snapshot_production ) ) {
    FD_LOG_ERR(( "[snapshots.server].enabled=true requires [layout].enable_snapshot_production=true" ));
  }
  if( FD_UNLIKELY( config->snapshots.server.enabled &&
                   ( !config->snapshots.server.max_http_connections ||
                     config->snapshots.server.max_http_connections>FD_SNAPSV_CONN_MAX ) ) ) {
    FD_LOG_ERR(( "`snapshots.server.max_http_connections` is %lu but must be in [1,%lu]",
                 config->snapshots.server.max_http_connections, FD_SNAPSV_CONN_MAX ));
  }
  if( FD_UNLIKELY( config->snapshots.server.enabled &&
                   config->snapshots.server.send_buffer_size_kib>(FD_SNAPSV_IOBUF_MAX_SZ>>11)/config->snapshots.server.max_http_connections ) ) {
    FD_LOG_ERR(( "`snapshots.server.max_http_connections` (%lu) * 2 * `snapshots.server.send_buffer_size_kib` (%lu KiB) exceeds the %lu GiB registered buffer limit",
                 config->snapshots.server.max_http_connections,
                 config->snapshots.server.send_buffer_size_kib,
                 FD_SNAPSV_IOBUF_MAX_SZ>>30 ));
  }

  CFG_HAS_NON_ZERO( snapshots.wait_for_peers_timeout_seconds );
  if( FD_UNLIKELY( config->snapshots.server.idle_timeout_millis<100UL ||
                   config->snapshots.server.idle_timeout_millis>=60000UL ) ) {
    FD_LOG_ERR(( "`snapshots.server.idle_timeout_millis` must be in [100,60000)" ));
  }
  if( FD_UNLIKELY( config->snapshots.server.send_timeout_millis<100UL ||
                   config->snapshots.server.send_timeout_millis>=60000UL ) ) {
    FD_LOG_ERR(( "`snapshots.server.send_timeout_millis` must be in [100,60000)" ));
  }
  if( FD_UNLIKELY( !config->snapshots.server.send_buffer_size_kib ||
                   !fd_ulong_is_pow2( config->snapshots.server.send_buffer_size_kib ) ||
                   config->snapshots.server.send_buffer_size_kib > 2097152UL ) ) {
    FD_LOG_ERR(( "`snapshots.server.send_buffer_size_kib` must be a power of two in [1, 2097152]" ));
  }

  if( FD_UNLIKELY( config->snapshots.max_full_snapshots_to_keep>FD_SSARCHIVE_MAX_ENTRIES ) ) {
    FD_LOG_ERR(( "`snapshots.max_full_snapshots_to_keep` is %u but must be at most %lu",
                 config->snapshots.max_full_snapshots_to_keep, FD_SSARCHIVE_MAX_ENTRIES ));
  }
  if( FD_UNLIKELY( config->snapshots.max_incremental_snapshots_to_keep>FD_SSARCHIVE_MAX_ENTRIES ) ) {
    FD_LOG_ERR(( "`snapshots.max_incremental_snapshots_to_keep` is %u but must be at most %lu",
                 config->snapshots.max_incremental_snapshots_to_keep, FD_SSARCHIVE_MAX_ENTRIES ));
  }

  if( config->layout.enable_snapshot_production ) {
    /* snapmk has one out-link per snapzp tile plus snapmk_out. */
    if( FD_UNLIKELY( config->layout.snapzp_tile_count>FD_TOPO_MAX_TILE_OUT_LINKS-1UL ) ) {
      FD_LOG_ERR(( "`layout.snapzp_tile_count` is %u but must be at most %lu",
                   config->layout.snapzp_tile_count, FD_TOPO_MAX_TILE_OUT_LINKS-1UL ));
    }
    if( FD_UNLIKELY( !config->snapshots.max_full_snapshots_to_keep ) ) {
      FD_LOG_ERR(( "`snapshots.max_full_snapshots_to_keep` must be nonzero when `layout.enable_snapshot_production` is true" ));
    }
    if( config->snapshots.incremental_snapshot_interval_blocks ) {
      if( FD_UNLIKELY( !config->snapshots.full_snapshot_interval_blocks ) ) {
        FD_LOG_ERR(( "`snapshots.incremental_snapshot_interval_blocks` requires nonzero `snapshots.full_snapshot_interval_blocks`" ));
      }
      if( FD_UNLIKELY( config->snapshots.incremental_snapshot_interval_blocks>=config->snapshots.full_snapshot_interval_blocks ) ) {
        FD_LOG_ERR(( "`snapshots.incremental_snapshot_interval_blocks` (%lu) must be less than `snapshots.full_snapshot_interval_blocks` (%lu)",
                     config->snapshots.incremental_snapshot_interval_blocks,
                     config->snapshots.full_snapshot_interval_blocks ));
      }
      if( FD_UNLIKELY( !config->snapshots.max_incremental_snapshots_to_keep ) ) {
        FD_LOG_ERR(( "`snapshots.max_incremental_snapshots_to_keep` must be nonzero when incremental snapshot production is enabled" ));
      }
      if( FD_UNLIKELY( !config->snapshots.max_incremental_snapshot_accounts ) ) {
        FD_LOG_ERR(( "`snapshots.max_incremental_snapshot_accounts` must be nonzero when incremental snapshot production is enabled" ));
      }
    }
    if( FD_UNLIKELY( config->snapshots.max_incremental_snapshot_accounts>UINT_MAX ) ) {
      FD_LOG_ERR(( "`snapshots.max_incremental_snapshot_accounts` is %lu but must be at most %u",
                   config->snapshots.max_incremental_snapshot_accounts, UINT_MAX ));
    }
  }

  CFG_HAS_NON_ZERO( accounts.max_accounts   );
  CFG_HAS_NON_ZERO( accounts.cache_size_gib );

  CFG_HAS_NON_ZERO( development.genesis.max_file_size_mib );
  if( FD_UNLIKELY( config->development.genesis.max_file_size_mib>FD_GENESIS_MAX_FILE_SIZE_MIB ) ) {
    FD_LOG_ERR(( "`development.genesis.max_file_size_mib` must be at most %lu", FD_GENESIS_MAX_FILE_SIZE_MIB ));
  }

  CFG_HAS_NON_ZERO( runtime.program_cache_size_mib );
  CFG_HAS_NON_ZERO( runtime.transaction_cache_size_mib );
  if( FD_UNLIKELY( config->runtime.transaction_cache_size_mib>(ULONG_MAX>>20) ) ) {
    FD_LOG_ERR(( "runtime.transaction_cache_size_mib is too large: %lu", config->runtime.transaction_cache_size_mib ));
  }

  CFG_HAS_POW2( consensus.max_unfinalized_slots );
  if( FD_UNLIKELY( config->consensus.max_unfinalized_slots<32UL ) ) {
    FD_LOG_ERR(( "`consensus.max_unfinalized_slots` must be at least 32" ));
  }
}

static void
fd_config_validate_failover( fd_config_t const * config ) {
  fd_configf_t const * f = &config->firedancer;

  if( FD_UNLIKELY( f->failover.boot_to_standby && !f->failover.enabled ) ) {
    FD_LOG_ERR(( "[failover.boot_to_standby] is true, so [failover.enabled] must be true" ));
  }
  if( FD_LIKELY( !f->failover.enabled ) ) return;
  if( FD_UNLIKELY( !f->failover.listen_port ) ) {
    FD_LOG_ERR(( "[failover.listen_port] must not be zero" ));
  }
  uint listen_addr;
  if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( f->failover.listen_address, &listen_addr ) ) ) {
    FD_LOG_ERR(( "[failover.listen_address] `%s` must be an IPv4 address, host names are not accepted", f->failover.listen_address ));
  }
}

void
fd_config_validate( fd_config_t const * config ) {
  fd_config_validatef( &config->firedancer );
  fd_config_validate_failover( config );

  CFG_HAS_NON_ZERO( development.accdb.partition_size_gib );
  if( FD_UNLIKELY( config->development.accdb.partition_size_gib>(FD_ACCDB_FILE_SZ_MAX>>30) ) ) {
    FD_LOG_ERR(( "`development.accdb.partition_size_gib` must be at most %lu", FD_ACCDB_FILE_SZ_MAX>>30 ));
  }

  if( FD_UNLIKELY( config->tiles.gui.enabled && config->tiles.gui.db_size_gib<10UL ) )
    FD_LOG_ERR(( "invalid [tiles.gui.db_size_gib]: must be at least 10 GiB" ));

  if( FD_UNLIKELY( config->tiles.bundle.enabled && !config->tiles.pack.use_consumed_cus ) )
    FD_LOG_ERR(( "[tiles.bundle.enabled] requires [tiles.pack.use_consumed_cus]" ));

  CFG_HAS_NON_EMPTY( name );
  CFG_HAS_NON_EMPTY( paths.base );

  CFG_HAS_NON_EMPTY( log.colorize );
  CFG_HAS_NON_EMPTY( log.level_logfile );
  CFG_HAS_NON_EMPTY( log.level_stderr );
  CFG_HAS_NON_EMPTY( log.level_flush );

  CFG_HAS_NON_EMPTY( layout.affinity );
  CFG_HAS_NON_EMPTY( layout.blocklist_cores );
  CFG_HAS_NON_ZERO ( layout.net_tile_count );
  CFG_HAS_NON_ZERO ( layout.quic_tile_count );
  CFG_HAS_NON_ZERO ( layout.verify_tile_count );
  CFG_HAS_NON_ZERO ( layout.shred_tile_count );

  CFG_HAS_NON_EMPTY( hugetlbfs.mount_path );
  CFG_HAS_NON_EMPTY( hugetlbfs.max_page_size );

  CFG_HAS_NON_ZERO( net.ingress_buffer_size );

  ulong bench_cost   = config->development.bench.max_cost_per_block;
  ulong bench_shreds = config->development.bench.max_shreds_per_block;
  if( FD_UNLIKELY( bench_cost && (bench_cost<FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND || bench_cost>=UINT_MAX) ) ) /* fd_pack_limits_t: [0,UINT_MAX) */
    FD_LOG_ERR(( "invalid [development.bench.max_cost_per_block]: must be 0 or in [%lu,%u)", FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND, UINT_MAX ));
  if( FD_UNLIKELY( bench_shreds && (bench_shreds%FD_SHRED_BLK_MAX || bench_shreds>FD_SHRED_BLK_MAX_RAISED) ) )
    FD_LOG_ERR(( "invalid [development.bench.max_shreds_per_block]: must be 0 or a multiple of %lu up to %lu", (ulong)FD_SHRED_BLK_MAX, FD_SHRED_BLK_MAX_RAISED ));
  if( FD_UNLIKELY( config->development.event.max_upload_rate_mbps>(ulong)LONG_MAX/125000UL ) )
    FD_LOG_ERR(( "invalid [development.event.max_upload_rate_mbps]: must be at most %lu", (ulong)LONG_MAX/125000UL ));

  if( 0==strcmp( config->net.provider, "xdp" ) ) {
    if( 0!=strcmp( config->net.xdp.xdp_mode, "skb"     ) &&
        0!=strcmp( config->net.xdp.xdp_mode, "drv"     ) &&
        0!=strcmp( config->net.xdp.xdp_mode, "auto"    ) &&
        0!=strcmp( config->net.xdp.xdp_mode, "default" ) ) {
      FD_LOG_ERR(( "invalid `net.xdp.xdp_mode`: \"%s\"; must be \"skb\", \"drv\", \"auto\" or \"default\"",
                   config->net.xdp.xdp_mode ));
    }

    if( 0!=strcmp( config->net.xdp.poll_mode, "prefbusy" ) &&
        0!=strcmp( config->net.xdp.poll_mode, "softirq"  ) &&
        0!=strcmp( config->net.xdp.poll_mode, "auto"     ) ) {
      FD_LOG_ERR(( "invalid `net.xdp.poll_mode`: \"%s\"; must be \"prefbusy\", \"softirq\" or \"auto\"",
                   config->net.xdp.poll_mode ));
    }

    CFG_HAS_POW2     ( net.xdp.xdp_rx_queue_size );
    CFG_HAS_POW2     ( net.xdp.xdp_tx_queue_size );
    if( 0!=strcmp( config->net.xdp.rss_queue_mode, "dedicated" ) &&
        0!=strcmp( config->net.xdp.rss_queue_mode, "simple"    ) &&
        0!=strcmp( config->net.xdp.rss_queue_mode, "auto"      ) ) {
      FD_LOG_ERR(( "invalid `net.xdp.rss_queue_mode`: \"%s\"; must be \"simple\", \"dedicated\" or \"auto\"",
                   config->net.xdp.rss_queue_mode ));
    }
  } else if( 0==strcmp( config->net.provider, "mlx5" ) ) {
    CFG_HAS_POW2( net.mlx5.rx_queue_size );
    CFG_HAS_POW2( net.mlx5.tx_queue_size );
    if( FD_UNLIKELY( config->net.mlx5.rx_queue_size<=FD_MLX5_BATCH_SIZE ||
                     config->net.mlx5.tx_queue_size< FD_MLX5_BATCH_SIZE ) ) {
      FD_LOG_ERR(( "invalid mlx5 queue depth: RX must exceed %u and TX must be at least %u",
                   FD_MLX5_BATCH_SIZE, FD_MLX5_BATCH_SIZE ));
    }
    if( FD_UNLIKELY( config->net.mlx5.rx_queue_size>FD_MLX5_QUEUE_DEPTH_MAX ||
                     config->net.mlx5.tx_queue_size>FD_MLX5_QUEUE_DEPTH_MAX ) ) {
      FD_LOG_ERR(( "invalid mlx5 queue depth: RX and TX must not exceed %u", FD_MLX5_QUEUE_DEPTH_MAX ));
    }
  } else if( 0==strcmp( config->net.provider, "iavf" ) ) {
    CFG_HAS_POW2( net.iavf.rx_queue_size );
    CFG_HAS_POW2( net.iavf.tx_queue_size );
    if( FD_UNLIKELY( config->net.iavf.rx_queue_size<=FD_IAVF_BATCH_SIZE ||
                     config->net.iavf.rx_queue_size>FD_IAVF_QUEUE_DEPTH_MAX ) ) {
      FD_LOG_ERR(( "invalid iavf RX queue depth %u: must exceed %u and must not exceed %u",
                   config->net.iavf.rx_queue_size, FD_IAVF_BATCH_SIZE, FD_IAVF_QUEUE_DEPTH_MAX ));
    }
    if( FD_UNLIKELY( config->net.iavf.tx_queue_size<FD_IAVF_BATCH_SIZE ||
                     config->net.iavf.tx_queue_size>FD_IAVF_QUEUE_DEPTH_MAX ) ) {
      FD_LOG_ERR(( "invalid iavf TX queue depth %u: must be at least %u and must not exceed %u",
                   config->net.iavf.tx_queue_size, FD_IAVF_BATCH_SIZE, FD_IAVF_QUEUE_DEPTH_MAX ));
    }
    if( FD_UNLIKELY( config->layout.net_tile_count>FD_IAVF_TILE_MAX ) ) {
      FD_LOG_ERR(( "invalid iavf net tile count %u: must be between 1 and %lu",
                   config->layout.net_tile_count, FD_IAVF_TILE_MAX ));
    }
  } else if( 0==strcmp( config->net.provider, "socket" ) ) {
    CFG_HAS_NON_ZERO( net.socket.receive_buffer_size );
    CFG_HAS_NON_ZERO( net.socket.send_buffer_size );
  } else if( 0==strcmp( config->net.provider, "auto" ) ) {
    /* "auto" is resolved after interface discovery in fd_config_fill(). */
  } else {
    FD_LOG_ERR(( "invalid `net.provider`: \"%s\"; must be \"auto\", \"xdp\", \"socket\", \"mlx5\" or \"iavf\"",
                 config->net.provider ));
  }

  CFG_HAS_NON_ZERO( tiles.netlink.max_routes           );
  CFG_HAS_NON_ZERO( tiles.netlink.max_peer_routes      );
  CFG_HAS_NON_ZERO( tiles.netlink.max_neighbors        );

  if( FD_UNLIKELY( !config->tiles.quic.max_concurrent_connections ||
                   config->tiles.quic.max_concurrent_connections > (1U<<20) ) ) {
    FD_LOG_ERR(( "`tiles.quic.max_concurrent_connections` must be in range [1, 1048576]" ));
  }
  CFG_HAS_NON_ZERO( tiles.quic.txn_reassembly_count );
  CFG_HAS_NON_ZERO( tiles.quic.max_concurrent_handshakes );
  if( FD_UNLIKELY( !config->tiles.quic.ack_delay_millis ||
                   config->tiles.quic.ack_delay_millis > 16383U ) ) {
    FD_LOG_ERR(( "`tiles.quic.ack_delay_millis` must be in range [1, 16383]" ));
  }

  CFG_HAS_NON_ZERO( tiles.verify.signature_cache_size );
  CFG_HAS_NON_ZERO( tiles.verify.receive_buffer_size );

  CFG_HAS_NON_ZERO( tiles.dedup.signature_cache_size );

  CFG_HAS_NON_ZERO( tiles.pack.max_pending_transactions );

  ulong min_block_size_kib = (FD_SHRED_BATCH_PACK_MIN_SHREDS * FD_SHRED_MIN_SZ + 1023UL) / 1024UL;
  if( FD_UNLIKELY( config->tiles.pack.max_block_size_kib && config->tiles.pack.max_block_size_kib<min_block_size_kib ) )
    FD_LOG_ERR(( "invalid [tiles.pack.max_block_size_kib]: must be 0 or at least %lu KiB", min_block_size_kib ));

  CFG_HAS_NON_ZERO( tiles.shred.max_pending_shred_sets );

  if( FD_UNLIKELY( config->tiles.bundle.keepalive_interval_millis <    3000 ||
                   config->tiles.bundle.keepalive_interval_millis > 3600000 ) ) {
    FD_LOG_ERR(( "`tiles.bundle.keepalive_interval_millis` must be in range [3000, 3,600,000]" ));
  }

  CFG_HAS_NON_EMPTY( development.core_dump );

  CFG_HAS_NON_ZERO( development.genesis.target_tick_duration_micros );
  CFG_HAS_NON_ZERO( development.genesis.ticks_per_slot );
  CFG_HAS_NON_ZERO( development.genesis.fund_initial_accounts );
  CFG_HAS_NON_ZERO( development.genesis.fund_initial_amount_lamports );

  CFG_HAS_NON_ZERO ( development.bench.benchg_tile_count );
  CFG_HAS_NON_ZERO ( development.bench.benchs_tile_count );
  CFG_HAS_NON_EMPTY( development.bench.affinity );
}

#undef CFG_HAS_NON_EMPTY
#undef CFG_HAS_NON_ZERO
#undef CFG_HAS_POW2

void
fd_config_load( int           is_local_cluster,
                char const *  default_config,
                ulong         default_config_sz,
                char const *  override_config,
                char const *  override_config_path,
                ulong         override_config_sz,
                char const *  user_config,
                ulong         user_config_sz,
                char const *  user_config_path,
                fd_config_t * config,
                int           dev ) {
  memset( config, 0, sizeof(config_t) );
  config->boot_timestamp_nanos = fd_log_wallclock();

  FD_STATIC_ASSERT( sizeof(config->launch_cpus)==8UL*fd_cpuset_word_cnt, launch_cpus );
  if( FD_UNLIKELY( fd_cpuset_getaffinity( 0, (fd_cpuset_t *)config->launch_cpus ) ) ) memset( config->launch_cpus, 0, sizeof(config->launch_cpus) );

  /* Before any tile joins the cpuset isolation cgroup, which carries
     none of the service's limits. */
  char cgroup[ 4096 ];
  int  cgroup_fd = open( "/proc/self/cgroup", O_RDONLY|O_CLOEXEC );
  long cgroup_sz = cgroup_fd<0 ? -1L : read( cgroup_fd, cgroup, sizeof(cgroup)-1UL );
  if( FD_LIKELY( cgroup_fd>=0 ) ) close( cgroup_fd );
  cgroup[ fd_long_max( cgroup_sz, 0L ) ] = '\0';
  char const * v2 = !strncmp( cgroup, "0::", 3UL ) ? cgroup : strstr( cgroup, "\n0::" );
  if( FD_LIKELY( v2 ) ) {
    v2 += v2[ 0 ]=='\n' ? 4UL : 3UL;
    ulong len = strcspn( v2, "\n" );
    FD_TEST( fd_cstr_printf_check( config->launch_cgroup, sizeof(config->launch_cgroup), NULL, "%.*s", (int)len, v2 ) );
  }

  fd_config_load_buf( config, default_config, default_config_sz, "default.toml" );
  fd_config_validate( config );
  if( FD_UNLIKELY( override_config ) ) {
    fd_config_load_buf( config, override_config, override_config_sz, override_config_path );
    fd_config_validate( config );
  }
  if( FD_LIKELY( user_config ) ) {
    fd_config_load_buf( config, user_config, user_config_sz, user_config_path );
    fd_config_validate( config );
    if( FD_UNLIKELY( user_config_sz>sizeof(config->user_config)-1UL ) ) {
      if( FD_UNLIKELY( config->telemetry && config->tiles.event.url[ 0 ] ) ) {
        FD_LOG_ERR(( "config file (%s) is too large (%lu bytes, max %lu) to report in telemetry", user_config_path, user_config_sz, sizeof(config->user_config)-1UL ));
      }
    } else {
      fd_memcpy( config->user_config, user_config, user_config_sz );
      config->user_config[ user_config_sz ] = '\0';
      config->user_config_len = user_config_sz;
    }
  }

  fd_config_fill( config, is_local_cluster, dev );
}

int
fd_config_to_memfd( fd_config_t const * config ) {
  int config_memfd = memfd_create( "fd_config", 0 );
  if( FD_UNLIKELY( -1==config_memfd ) ) return -1;
  if( FD_UNLIKELY( -1==ftruncate( config_memfd, sizeof( config_t ) ) ) ) {
    if( FD_UNLIKELY( close( config_memfd ) ) ) FD_LOG_WARNING(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    return -1;
  }

  uchar * bytes = mmap( NULL, sizeof( config_t ), PROT_READ|PROT_WRITE, MAP_SHARED, config_memfd, 0 );
  if( FD_UNLIKELY( bytes==MAP_FAILED ) ) {
    if( FD_UNLIKELY( close( config_memfd ) ) ) FD_LOG_WARNING(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    return -1;
  }

  fd_memcpy( bytes, config, sizeof( config_t ) );
  if( FD_UNLIKELY( munmap( bytes, sizeof( config_t ) ) ) ) {
    FD_LOG_WARNING(( "munmap() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    return -1;
  }

  return config_memfd;
}
