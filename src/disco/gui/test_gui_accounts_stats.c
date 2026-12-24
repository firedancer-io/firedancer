/* test_gui_accounts_stats checks that fd_gui_accounts_stats_snap folds
   the accdb tile's own disk IO (writeback and compaction) into the
   Accounts page aggregate and into the accdb tile row. */

#include "fd_gui.c"

#include <stdlib.h>

static ulong *
test_metrics_new( void ) {
  void * mem = aligned_alloc( FD_METRICS_ALIGN, FD_METRICS_FOOTPRINT( 0UL ) );
  FD_TEST( mem );
  return fd_metrics_new( mem, 0UL );
}

static void
test_tile_init( fd_topo_t *  topo,
                ulong        idx,
                char const * name,
                ulong *      metrics ) {
  fd_topo_tile_t * tile = &topo->tiles[ idx ];
  tile->id      = idx;
  tile->kind_id = 0UL;
  tile->metrics = metrics;
  strcpy( tile->name, name );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_topo_t * topo = calloc( 1UL, sizeof(fd_topo_t) );
  FD_TEST( topo );
  ulong * accdb_m  = test_metrics_new();
  ulong * execle_m = test_metrics_new();
  test_tile_init( topo, 0UL, "accdb",  accdb_m  );
  test_tile_init( topo, 1UL, "execle", execle_m );
  topo->tile_cnt = 2UL;

  ulong      gui_sz = fd_ulong_align_up( sizeof(fd_gui_t), alignof(fd_gui_t) );
  fd_gui_t * gui    = aligned_alloc( alignof(fd_gui_t), gui_sz );
  FD_TEST( gui );
  memset( gui, 0, gui_sz );
  gui->topo = topo;

  /* Slot order as built by fd_gui_new: RW joiners first, accdb last. */
  gui->summary.accdb->accdb_tile_cnt          = 2UL;
  gui->summary.accdb->accdb_tile_topo_idx[ 0 ] = 1;
  gui->summary.accdb->accdb_tile_kind    [ 0 ] = FD_GUI_ACCDB_TILE_KIND_RW;
  gui->summary.accdb->accdb_tile_topo_idx[ 1 ] = 0;
  gui->summary.accdb->accdb_tile_kind    [ 1 ] = FD_GUI_ACCDB_TILE_KIND_ACCDB;

  volatile ulong * am = fd_metrics_tile( accdb_m  );
  volatile ulong * em = fd_metrics_tile( execle_m );

  /* A compaction that read 4096 bytes and relocated 2048 of them with
     one write, and no writebacks yet. */
  am[ MIDX( COUNTER, ACCDB, DISK_READ_BYTES    ) ] = 4096UL;
  am[ MIDX( COUNTER, ACCDB, DISK_WRITTEN_BYTES ) ] = 2048UL;
  am[ MIDX( COUNTER, ACCDB, COMPACTION_WRITTEN ) ] =    1UL;
  am[ MIDX( COUNTER, ACCDB, WRITEBACK_WRITTEN  ) ] =    0UL;

  em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_READ_BYTES    ) ] = 100UL;
  em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_READ          ) ] =   5UL;
  em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_WRITTEN_BYTES ) ] = 200UL;
  em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_WRITTEN       ) ] =   3UL;

  fd_gui_accounts_stats_t * cur = gui->summary.accounts_stats_current;
  fd_gui_accounts_stats_snap( gui, cur );

  FD_TEST( cur->bytes_read         ==4096UL+100UL );
  FD_TEST( cur->read_ops           ==5UL          );
  FD_TEST( cur->bytes_written      ==2048UL+200UL );
  FD_TEST( cur->bytes_written_accdb==2048UL       );
  FD_TEST( cur->write_ops          ==1UL+3UL      );

  FD_TEST( gui->summary.accdb->tile_cur_bytes_read   [ 0 ]==100UL  );
  FD_TEST( gui->summary.accdb->tile_cur_bytes_written[ 0 ]==200UL  );
  FD_TEST( gui->summary.accdb->tile_cur_write_ops    [ 0 ]==3UL    );
  FD_TEST( gui->summary.accdb->tile_cur_bytes_read   [ 1 ]==4096UL );
  FD_TEST( gui->summary.accdb->tile_cur_bytes_written[ 1 ]==2048UL );
  FD_TEST( gui->summary.accdb->tile_cur_write_ops    [ 1 ]==1UL    );

  /* Writebacks and compaction writes both count as write operations. */
  am[ MIDX( COUNTER, ACCDB, WRITEBACK_WRITTEN ) ] = 7UL;
  fd_gui_accounts_stats_snap( gui, cur );
  FD_TEST( cur->write_ops                               ==7UL+1UL+3UL );
  FD_TEST( gui->summary.accdb->tile_cur_write_ops[ 1 ]==7UL+1UL     );
  FD_TEST( cur->bytes_read                              ==4096UL+100UL );

  /* Random counters: every IO total is the sum of the per-tile rows. */
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1234U, 0UL ) );
  for( ulong iter=0UL; iter<10000UL; iter++ ) {
    am[ MIDX( COUNTER, ACCDB,  DISK_READ_BYTES          ) ] = fd_rng_ulong( rng )>>2;
    am[ MIDX( COUNTER, ACCDB,  DISK_WRITTEN_BYTES       ) ] = fd_rng_ulong( rng )>>2;
    am[ MIDX( COUNTER, ACCDB,  WRITEBACK_WRITTEN        ) ] = fd_rng_ulong( rng )>>2;
    am[ MIDX( COUNTER, ACCDB,  COMPACTION_WRITTEN       ) ] = fd_rng_ulong( rng )>>2;
    em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_READ_BYTES    ) ] = fd_rng_ulong( rng )>>2;
    em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_WRITTEN_BYTES ) ] = fd_rng_ulong( rng )>>2;
    em[ MIDX( COUNTER, EXECLE, ACCDB_DISK_WRITTEN       ) ] = fd_rng_ulong( rng )>>2;
    fd_gui_accounts_stats_snap( gui, cur );
    fd_gui_accdb_stats_t const * a = gui->summary.accdb;
    FD_TEST( a->tile_cur_bytes_read   [ 1 ]==am[ MIDX( COUNTER, ACCDB, DISK_READ_BYTES    ) ] );
    FD_TEST( a->tile_cur_bytes_written[ 1 ]==am[ MIDX( COUNTER, ACCDB, DISK_WRITTEN_BYTES ) ] );
    FD_TEST( a->tile_cur_write_ops    [ 1 ]==am[ MIDX( COUNTER, ACCDB, WRITEBACK_WRITTEN  ) ] +
                                             am[ MIDX( COUNTER, ACCDB, COMPACTION_WRITTEN ) ] );
    FD_TEST( cur->bytes_read   ==a->tile_cur_bytes_read   [ 0 ]+a->tile_cur_bytes_read   [ 1 ] );
    FD_TEST( cur->bytes_written==a->tile_cur_bytes_written[ 0 ]+a->tile_cur_bytes_written[ 1 ] );
    FD_TEST( cur->write_ops    ==a->tile_cur_write_ops    [ 0 ]+a->tile_cur_write_ops    [ 1 ] );
  }
  fd_rng_delete( fd_rng_leave( rng ) );

  free( gui );
  free( execle_m );
  free( accdb_m );
  free( topo );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
