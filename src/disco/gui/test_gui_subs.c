#include "fd_gui_subs.h"
#include <stdlib.h>
#include <string.h>

static void
test_topic_names( void ) {
  for( ulong t=0UL; t<FD_GUI_TOPIC_CNT; t++ ) {
    char const * name = fd_gui_topic_name( t );
    FD_TEST( name );
    FD_TEST( fd_gui_topic_from_str( name, strlen( name ) )==t );
  }
  FD_TEST( !fd_gui_topic_name( FD_GUI_TOPIC_CNT ) );
  FD_TEST( fd_gui_topic_from_str( "nonexistent", 11UL )==ULONG_MAX );
  FD_TEST( fd_gui_topic_from_str( "", 0UL )==ULONG_MAX );
  FD_TEST( fd_gui_topic_from_str( "summary2", 8UL )==ULONG_MAX );
}

static void
test_subs_registry( void ) {
  ulong const max_conns = 200UL;
  ulong align = fd_gui_subs_align();
  ulong fp    = fd_gui_subs_footprint( max_conns );
  FD_TEST( fp>0UL );

  void * mem = aligned_alloc( align, fp );
  FD_TEST( mem );
  fd_gui_subs_t * subs = fd_gui_subs_join( fd_gui_subs_new( mem, max_conns ) );
  FD_TEST( subs );

  for( ulong t=0UL; t<FD_GUI_TOPIC_CNT; t++ ) {
    FD_TEST( !fd_gui_subs_has_subscribers( subs, t ) );
  }

  ulong added = 0UL, removed = 0UL;
  ulong m0 = (1UL<<FD_GUI_TOPIC_SUMMARY) | (1UL<<FD_GUI_TOPIC_OVERVIEW);
  fd_gui_subs_set( subs, 0UL, m0, &added, &removed );
  FD_TEST( added==m0 );
  FD_TEST( removed==0UL );
  FD_TEST( fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_SUMMARY ) );
  FD_TEST( fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_OVERVIEW ) );
  FD_TEST( !fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_ACCOUNTS ) );
  FD_TEST( fd_gui_subs_is_subscribed( subs, 0UL, FD_GUI_TOPIC_SUMMARY ) );
  FD_TEST( !fd_gui_subs_is_subscribed( subs, 0UL, FD_GUI_TOPIC_ACCOUNTS ) );

  /* Idempotent set yields zero diff */
  fd_gui_subs_set( subs, 0UL, m0, &added, &removed );
  FD_TEST( added==0UL );
  FD_TEST( removed==0UL );

  /* High conn_id (>128) tests multi-word bitmask */
  ulong m150 = (1UL<<FD_GUI_TOPIC_SUMMARY) | (1UL<<FD_GUI_TOPIC_ACCOUNTS);
  fd_gui_subs_set( subs, 150UL, m150, &added, &removed );
  FD_TEST( added==m150 );
  FD_TEST( removed==0UL );
  FD_TEST( fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_ACCOUNTS ) );

  FD_TEST( fd_gui_subs_conn_mask( subs, 0UL )==m0 );
  FD_TEST( fd_gui_subs_conn_mask( subs, 150UL )==m150 );
  ulong const * sum_mask = subs->topic_masks + FD_GUI_TOPIC_SUMMARY * subs->mask_word_cnt;
  FD_TEST( sum_mask[ 0 ] == 1UL );
  FD_TEST( sum_mask[ 1 ] == 0UL );
  FD_TEST( sum_mask[ 2 ] == (1UL<<(150UL-128UL)) );

  /* Update conn 0: drop OVERVIEW, add GOSSIP_STATS */
  ulong m0_next = (1UL<<FD_GUI_TOPIC_SUMMARY) | (1UL<<FD_GUI_TOPIC_GOSSIP_STATS);
  fd_gui_subs_set( subs, 0UL, m0_next, &added, &removed );
  FD_TEST( added==(1UL<<FD_GUI_TOPIC_GOSSIP_STATS) );
  FD_TEST( removed==(1UL<<FD_GUI_TOPIC_OVERVIEW) );
  FD_TEST( !fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_OVERVIEW ) );
  FD_TEST( fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_GOSSIP_STATS ) );
  FD_TEST( fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_SUMMARY ) );

  /* Close conn 0: SUMMARY still held by 150, GOSSIP_STATS empty */
  fd_gui_subs_ws_close( subs, 0UL );
  FD_TEST( fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_SUMMARY ) );
  FD_TEST( !fd_gui_subs_has_subscribers( subs, FD_GUI_TOPIC_GOSSIP_STATS ) );
  FD_TEST( sum_mask[ 0 ] == 0UL );
  FD_TEST( sum_mask[ 2 ] == (1UL<<(150UL-128UL)) );

  /* Close conn 150: everything empty */
  fd_gui_subs_ws_close( subs, 150UL );
  for( ulong t=0UL; t<FD_GUI_TOPIC_CNT; t++ ) {
    FD_TEST( !fd_gui_subs_has_subscribers( subs, t ) );
  }

  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_topic_names();
  test_subs_registry();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
