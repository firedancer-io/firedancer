#include "fd_auto_net.c" /* fd_auto_net_apply is static */

#include <sys/wait.h>

/* Test the auto config resolution policy with hand built system
   info.  The scrape functions (uname, sysfs, bonding) are not
   covered here. */

static fd_config_t config[1];

static void
reset_auto( uint net_tile_cnt ) {
  memset( config, 0, sizeof(fd_config_t) );
  strcpy( config->net.provider,           "xdp"  );
  strcpy( config->net.xdp.xdp_mode,       "auto" );
  strcpy( config->net.xdp.poll_mode,      "auto" );
  strcpy( config->net.xdp.rss_queue_mode, "auto" );
  config->net.xdp.xdp_zero_copy = FD_BOOLAF_AUTO;
  config->net.xdp.native_bond   = 2;
  config->net.xdp.listen_gre    = 2;
  config->layout.net_tile_count = net_tile_cnt;
}

static void
reset_provider_auto( uint net_tile_cnt ) {
  reset_auto( net_tile_cnt );
  strcpy( config->net.provider, "auto" );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* Auto selects mlx5 only for a supported driver, kernel and RDMA port.
     Otherwise it falls back to XDP. */

  fd_auto_info_t info1 = { .linux_major=7, .linux_minor=0, .driver="mlx5_core",
                           .has_mlx5_rdma_port=1, .has_uverbs=1 };

  reset_provider_auto( 1U );
  fd_auto_net_apply( config, &info1 );
  FD_TEST( 0==strcmp( config->net.provider, "mlx5" ) );

  reset_provider_auto( 3U );
  fd_auto_net_apply( config, &info1 );
  FD_TEST( 0==strcmp( config->net.provider, "mlx5" ) );

  reset_provider_auto( 1U );
  fd_auto_info_t info_old_mlx5 = { .linux_major=5, .linux_minor=13, .driver="mlx5_core" };
  fd_auto_net_apply( config, &info_old_mlx5 );
  FD_TEST( 0==strcmp( config->net.provider, "xdp" ) );

  reset_provider_auto( 1U );
  fd_auto_info_t info_i40e = { .linux_major=7, .linux_minor=0, .driver="i40e" };
  fd_auto_net_apply( config, &info_i40e );
  FD_TEST( 0==strcmp( config->net.provider, "xdp" ) );

  reset_provider_auto( 1U );
  fd_auto_info_t info_no_rdma = info1;
  info_no_rdma.has_mlx5_rdma_port = 0;
  fd_auto_net_apply( config, &info_no_rdma );
  FD_TEST( 0==strcmp( config->net.provider, "xdp" ) );

  /* Auto falls back to XDP when uverbs is unavailable and its module
     cannot be found.  An installed module can be loaded by configure. */

  reset_provider_auto( 1U );
  fd_auto_info_t info_no_uverbs = info1;
  info_no_uverbs.has_uverbs = 0;
  fd_auto_net_apply( config, &info_no_uverbs );
  FD_TEST( 0==strcmp( config->net.provider, "xdp" ) );

  reset_provider_auto( 1U );
  fd_auto_info_t info_uverbs_module = info_no_uverbs;
  info_uverbs_module.has_uverbs_module = 1;
  fd_auto_net_apply( config, &info_uverbs_module );
  FD_TEST( 0==strcmp( config->net.provider, "mlx5" ) );

  /* IAVF kernel, PF and VFIO requirements */
  struct {
    char const * driver;
    ulong linux_major, linux_minor;
    int iavf_pf_checks_passed, has_vfio, has_vfio_module;
    uint net_tile_cnt;
    uint is_bonded_if:1;
    char const * provider;
  } const iavf_cases[] = {
    { "ice",  5, 14, 1, 1, 0, (uint)FD_IAVF_TILE_MAX,    0U, "iavf" },
    { "i40e", 5, 13, 1, 1, 0, 1U,                       0U, "xdp"  },
    { "i40e", 6,  0, 1, 1, 0, 1U,                       0U, "iavf" },
    { "ice",  6,  0, 0, 1, 0, 1U,                       0U, "xdp"  },
    { "ice",  6,  0, 1, 0, 0, 1U,                       0U, "xdp"  },
    { "ice",  6,  0, 1, 0, 1, 1U,                       0U, "iavf" },
    { "ice",  5, 14, 1, 1, 0, 1U,                       1U, "xdp"  },
    { "ice",  6,  4, 1, 1, 0, 1U,                       1U, "xdp"  },
    { "ice",  6,  5, 1, 1, 0, 1U,                       1U, "iavf" },
    { "ice",  7,  0, 1, 1, 0, 1U,                       1U, "iavf" },
    { "i40e", 5, 14, 1, 1, 0, 1U,                       1U, "iavf" }
  };
  for( ulong i=0UL; i<sizeof(iavf_cases)/sizeof(iavf_cases[0]); i++ ) {
    fd_auto_info_t info = { .linux_major=iavf_cases[i].linux_major, .linux_minor=iavf_cases[i].linux_minor,
                           .is_bonded_if=iavf_cases[i].is_bonded_if,
                           .iavf_pf_checks_passed=iavf_cases[i].iavf_pf_checks_passed, .has_vfio=iavf_cases[i].has_vfio,
                           .has_vfio_module=iavf_cases[i].has_vfio_module };
    strcpy( info.driver, iavf_cases[i].driver );
    reset_provider_auto( iavf_cases[i].net_tile_cnt );
    fd_auto_net_apply( config, &info );
    FD_TEST( 0==strcmp( config->net.provider, iavf_cases[i].provider ) );

    reset_auto( iavf_cases[i].net_tile_cnt );
    fd_auto_net_apply( config, &info );
    FD_TEST( 0==strcmp( config->net.provider, "xdp" ) );

    strcpy( config->net.provider, "iavf" );
    fd_auto_net_apply( config, &info );
    FD_TEST( 0==strcmp( config->net.provider, "iavf" ) );
  }

  /* Explicit providers bypass automatic provider requirements. */

  reset_auto( 1U );
  fd_auto_net_apply( config, &info1 );
  FD_TEST( 0==strcmp( config->net.provider, "xdp" ) );

  reset_auto( 3U );
  strcpy( config->net.provider, "mlx5" );
  fd_auto_net_apply( config, &info_i40e );
  FD_TEST( 0==strcmp( config->net.provider, "mlx5" ) );

  /* Supported NIC on a recent kernel */

  reset_auto( 1U );
  fd_auto_net_apply( config, &info1 );
  FD_TEST( 0==strcmp( config->net.xdp.xdp_mode,  "drv"      ) );
  FD_TEST( 0==strcmp( config->net.xdp.poll_mode, "prefbusy" ) );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "auto" ) );
  FD_TEST( config->net.xdp.xdp_zero_copy==1 );
  FD_TEST( config->net.xdp.native_bond  ==0 );
  FD_TEST( config->net.xdp.listen_gre   ==0 );

  /* Unsupported NIC falls back to safe defaults */

  reset_auto( 1U );
  fd_auto_info_t info2 = { .linux_major=7, .linux_minor=0, .driver="ixgbe" };
  fd_auto_net_apply( config, &info2 );
  FD_TEST( 0==strcmp( config->net.xdp.xdp_mode,  "skb"     ) );
  FD_TEST( 0==strcmp( config->net.xdp.poll_mode, "softirq" ) );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "auto" ) );
  FD_TEST( config->net.xdp.xdp_zero_copy==0 );
  FD_TEST( config->net.xdp.native_bond  ==0 );
  FD_TEST( config->net.xdp.listen_gre   ==0 );

  /* An UP GRE interface enables GRE.  mlx5 supports GRE ntuple
     rules while an unsupported driver falls back to simple queue mode. */

  reset_auto( 1U );
  fd_auto_info_t info_gre_mlx5 = info1;
  info_gre_mlx5.is_using_gre = 1;
  fd_auto_net_apply( config, &info_gre_mlx5 );
  FD_TEST( config->net.xdp.listen_gre==1 );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "auto" ) );

  reset_auto( 1U );
  fd_auto_info_t info_gre_ixgbe = info2;
  info_gre_ixgbe.is_using_gre = 1;
  fd_auto_net_apply( config, &info_gre_ixgbe );
  FD_TEST( config->net.xdp.listen_gre==1 );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "simple" ) );

  /* Explicit values are not changed by auto configuration. */

  reset_auto( 1U );
  config->net.xdp.listen_gre = 0;
  strcpy( config->net.xdp.rss_queue_mode, "dedicated" );
  fd_auto_net_apply( config, &info_gre_mlx5 );
  FD_TEST( config->net.xdp.listen_gre==0 );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "dedicated" ) );

  /* Supported NIC on an old kernel falls back to safe defaults */

  reset_auto( 4U );
  fd_auto_info_t info3 = { .linux_major=1, .linux_minor=0, .driver="mlx5_core",
                           .is_virtual_if=1, .is_bonded_if=1, .is_lacp_if=1,
                           .bonded_if_slave_count=2U };
  fd_auto_net_apply( config, &info3 );
  FD_TEST( 0==strcmp( config->net.xdp.xdp_mode,  "skb"     ) );
  FD_TEST( 0==strcmp( config->net.xdp.poll_mode, "softirq" ) );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "auto" ) );
  FD_TEST( config->net.xdp.xdp_zero_copy==0 );
  FD_TEST( config->net.xdp.native_bond  ==0 );
  FD_TEST( config->net.xdp.listen_gre   ==0 );

  /* Bonded mlx5 on a recent kernel enables native bond and drv */

  reset_auto( 4U );
  fd_auto_info_t info4 = info3;
  info4.linux_major = 7;
  info4.linux_minor = 0;
  fd_auto_net_apply( config, &info4 );
  FD_TEST( config->net.xdp.native_bond==1 );
  FD_TEST( 0==strcmp( config->net.xdp.xdp_mode, "drv" ) );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "auto" ) );
  FD_TEST( config->net.xdp.xdp_zero_copy==1 );
  FD_TEST( config->net.xdp.listen_gre==0 );

  /* A bond that is not in 802.3ad mode (e.g. active-backup) does not
     enable native bond, and therefore stays in skb mode */

  reset_auto( 4U );
  fd_auto_info_t info5 = info4;
  info5.is_lacp_if = 0;
  fd_auto_net_apply( config, &info5 );
  FD_TEST( config->net.xdp.native_bond==0 );
  FD_TEST( 0==strcmp( config->net.xdp.xdp_mode, "skb" ) );

  /* Non XDP provider still collapses "auto" fields to defaults */

  reset_auto( 1U );
  strcpy( config->net.provider, "socket" );
  fd_auto_net_apply( config, &info1 );
  FD_TEST( 0==strcmp( config->net.xdp.xdp_mode,  "skb"     ) );
  FD_TEST( 0==strcmp( config->net.xdp.poll_mode, "softirq" ) );
  FD_TEST( 0==strcmp( config->net.xdp.rss_queue_mode, "simple" ) );
  FD_TEST( config->net.xdp.xdp_zero_copy==0 );
  FD_TEST( config->net.xdp.native_bond  ==0 );
  FD_TEST( config->net.xdp.listen_gre   ==0 );

  /* Unsafe drivers accept a force override, but reject ordinary true. */

  static char const * const unsafe_drivers[] = { "i40e", "ice", "bnxt_en" };
  static int const zc_values[] = { FD_BOOLAF_FALSE, FD_BOOLAF_AUTO, FD_BOOLAF_FORCE };
  for( ulong i=0UL; i<sizeof(unsafe_drivers)/sizeof(unsafe_drivers[0]); i++ ) {
    fd_auto_info_t unsafe_info = { .linux_major=7, .linux_minor=0 };
    strcpy( unsafe_info.driver, unsafe_drivers[ i ] );
    for( ulong j=0UL; j<sizeof(zc_values)/sizeof(zc_values[0]); j++ ) {
      reset_auto( 1U );
      config->net.xdp.xdp_zero_copy = zc_values[ j ];
      fd_auto_net_apply( config, &unsafe_info );
      FD_TEST( config->net.xdp.xdp_zero_copy==(zc_values[ j ]==FD_BOOLAF_AUTO ? FD_BOOLAF_FALSE : zc_values[ j ]) );
    }

    int pid = fork();
    FD_TEST( pid>=0 );
    if( !pid ) {
      reset_provider_auto( 1U );
      config->net.xdp.xdp_zero_copy = FD_BOOLAF_TRUE;
      fd_auto_net_apply( config, &unsafe_info );
      _exit( 0 );
    }
    int status;
    FD_TEST( waitpid( pid, &status, 0 )==pid );
    FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
}
