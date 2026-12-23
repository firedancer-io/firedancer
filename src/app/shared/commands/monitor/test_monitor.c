#include "monitor.c"

/* Referenced by fdctl_shared's action machinery, unused here. */

char const *              FD_APP_NAME    = "Firedancer";
char const *              FD_BINARY_NAME = "firedancer";
action_t *                ACTIONS[]      = { NULL };
fd_topo_run_tile_t *      TILES[]        = { NULL };
fd_topo_obj_callbacks_t * CALLBACKS[]    = { NULL };

/* Lives in fddev_shared, only used by the monitor's bench mode. */

void
add_bench_topo( fd_topo_t *  topo                FD_PARAM_UNUSED,
                char const * affinity            FD_PARAM_UNUSED,
                ulong        benchg_tile_cnt     FD_PARAM_UNUSED,
                ulong        benchs_tile_cnt     FD_PARAM_UNUSED,
                ulong        accounts_cnt        FD_PARAM_UNUSED,
                int          transaction_mode    FD_PARAM_UNUSED,
                float        contending_fraction FD_PARAM_UNUSED,
                float        cu_price_spread     FD_PARAM_UNUSED,
                ulong        conn_cnt            FD_PARAM_UNUSED,
                ushort       send_to_port        FD_PARAM_UNUSED,
                uint         send_to_ip_addr     FD_PARAM_UNUSED,
                ushort       rpc_port            FD_PARAM_UNUSED,
                uint         rpc_ip_addr         FD_PARAM_UNUSED ) {
  FD_LOG_ERR(( "unexpected call" ));
}

#define DEPTH      (128UL)
#define TILE_CNT   (2UL)
#define IN_CNT     (4UL)
#define POLLED_CNT (2UL)

static fd_topo_t topo[1];

static uchar mcache_mem [ IN_CNT   ][ FD_MCACHE_FOOTPRINT( DEPTH, 0UL )  ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar fseq_mem   [ TILE_CNT ][ IN_CNT ][ FD_FSEQ_FOOTPRINT        ] __attribute__((aligned(FD_FSEQ_ALIGN)));
static uchar metrics_mem[ TILE_CNT ][ FD_METRICS_FOOTPRINT( POLLED_CNT ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

/* Only polled in links have a metrics slot, so unpolled in links must
   not shift the slots of the polled links after them. */

static void
test_link_snap_unpolled( void ) {
  topo->link_cnt = IN_CNT;
  for( ulong j=0UL; j<IN_CNT; j++ ) {
    topo->links[ j ].mcache = fd_mcache_join( fd_mcache_new( mcache_mem[ j ], DEPTH, 0UL, 0UL ) );
    FD_TEST( topo->links[ j ].mcache );
  }

  /* The in links of each tile are unpolled, polled, unpolled, polled */
  topo->tile_cnt = TILE_CNT;
  for( ulong i=0UL; i<TILE_CNT; i++ ) {
    fd_topo_tile_t * tile = &topo->tiles[ i ];
    tile->in_cnt = IN_CNT;
    for( ulong j=0UL; j<IN_CNT; j++ ) {
      tile->in_link_id  [ j ] = j;
      tile->in_link_poll[ j ] = (int)( j&1UL );
      tile->in_link_fseq[ j ] = fd_fseq_join( fd_fseq_new( fseq_mem[ i ][ j ], 0UL ) );
      FD_TEST( tile->in_link_fseq[ j ] );
    }

    /* Every polled link has distinct counters */
    tile->metrics = fd_metrics_new( metrics_mem[ i ], POLLED_CNT );
    for( ulong k=0UL; k<POLLED_CNT; k++ ) {
      volatile ulong * link_metrics = fd_metrics_link_in( tile->metrics, k );
      link_metrics[ FD_METRICS_COUNTER_LINK_FRAG_CONSUMED_OFF       ] =   73UL + 10UL*i + k;
      link_metrics[ FD_METRICS_COUNTER_LINK_FRAG_CONSUMED_BYTES_OFF ] = 7300UL + 10UL*i + k;
    }
    volatile ulong * tile_metrics = fd_metrics_tile( tile->metrics );
    tile_metrics[ FD_METRICS_GAUGE_TILE_PID_OFF ] = 1222UL;
    tile_metrics[ FD_METRICS_GAUGE_TILE_TID_OFF ] = 1244UL;
  }

  link_snap_t snap[ TILE_CNT*IN_CNT ];
  link_snap( snap, topo );

  for( ulong i=0UL; i<TILE_CNT; i++ ) {
    for( ulong k=0UL; k<POLLED_CNT; k++ ) {
      link_snap_t const * unpolled = &snap[ IN_CNT*i + 2UL*k       ];
      link_snap_t const * polled   = &snap[ IN_CNT*i + 2UL*k + 1UL ];
      FD_TEST( unpolled->fseq_diag_tot_cnt==0UL );
      FD_TEST( unpolled->fseq_diag_tot_sz ==0UL );
      FD_TEST( polled->fseq_diag_tot_cnt==  73UL + 10UL*i + k );
      FD_TEST( polled->fseq_diag_tot_sz ==7300UL + 10UL*i + k );
    }
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_link_snap_unpolled();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
