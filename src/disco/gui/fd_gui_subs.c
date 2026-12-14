#include "fd_gui_subs.h"

#include <string.h>

static char const * const fd_gui_topic_names[ FD_GUI_TOPIC_CNT ] = {
  [ FD_GUI_TOPIC_SUMMARY          ] = "summary",
  [ FD_GUI_TOPIC_EPOCH_SUMMARY    ] = "epoch_summary",
  [ FD_GUI_TOPIC_PEER_STATS       ] = "peer_stats",
  [ FD_GUI_TOPIC_ACCOUNTS_SUMMARY ] = "accounts_summary",
  [ FD_GUI_TOPIC_ACCOUNTS         ] = "accounts",
  [ FD_GUI_TOPIC_OVERVIEW         ] = "overview",
  [ FD_GUI_TOPIC_SHREDS           ] = "shreds",
  [ FD_GUI_TOPIC_SLOT             ] = "slot",
  [ FD_GUI_TOPIC_GOSSIP_STATS     ] = "gossip_stats",
  [ FD_GUI_TOPIC_GOSSIP_TRAFFIC   ] = "gossip_traffic",
  [ FD_GUI_TOPIC_GOSSIP_RAW       ] = "gossip_raw",
  [ FD_GUI_TOPIC_STARTUP          ] = "startup",
  [ FD_GUI_TOPIC_EPOCH            ] = "epoch",
  [ FD_GUI_TOPIC_PEERS            ] = "peers",
  [ FD_GUI_TOPIC_SNAPSHOT_SERVER  ] = "snapshot_server",
};

FD_FN_CONST ulong
fd_gui_subs_align( void ) {
  return alignof(fd_gui_subs_t);
}

FD_FN_CONST ulong
fd_gui_subs_footprint( ulong max_ws_conn_cnt ) {
  ulong mask_word_cnt = (max_ws_conn_cnt + 63UL) >> 6;
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_gui_subs_t), sizeof(fd_gui_subs_t) );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),         max_ws_conn_cnt * sizeof(ulong) );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),         FD_GUI_TOPIC_CNT * mask_word_cnt * sizeof(ulong) );
  return FD_LAYOUT_FINI( l, fd_gui_subs_align() );
}

void *
fd_gui_subs_new( void * shmem,
                 ulong  max_ws_conn_cnt ) {
  if( FD_UNLIKELY( !shmem ) ) return NULL;
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_gui_subs_align() ) ) ) return NULL;

  ulong mask_word_cnt = (max_ws_conn_cnt + 63UL) >> 6;

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_gui_subs_t * subs        = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_gui_subs_t), sizeof(fd_gui_subs_t) );
  ulong *         conn_topics = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),         max_ws_conn_cnt * sizeof(ulong) );
  ulong *         topic_masks = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),         FD_GUI_TOPIC_CNT * mask_word_cnt * sizeof(ulong) );
  FD_SCRATCH_ALLOC_FINI( l, fd_gui_subs_align() );

  subs->max_ws_conn_cnt = max_ws_conn_cnt;
  subs->mask_word_cnt   = mask_word_cnt;
  subs->conn_topics     = conn_topics;
  subs->topic_masks     = topic_masks;
  fd_memset( subs->topic_cnt, 0, sizeof(subs->topic_cnt) );
  if( FD_LIKELY( max_ws_conn_cnt ) ) {
    fd_memset( conn_topics, 0, max_ws_conn_cnt * sizeof(ulong) );
    fd_memset( topic_masks, 0, FD_GUI_TOPIC_CNT * mask_word_cnt * sizeof(ulong) );
  }

  return shmem;
}

fd_gui_subs_t *
fd_gui_subs_join( void * shsubs ) {
  return (fd_gui_subs_t *)shsubs;
}

void *
fd_gui_subs_leave( fd_gui_subs_t * subs ) {
  return (void *)subs;
}

void *
fd_gui_subs_delete( void * shsubs ) {
  return shsubs;
}

FD_FN_CONST char const *
fd_gui_topic_name( ulong topic ) {
  if( FD_UNLIKELY( topic>=FD_GUI_TOPIC_CNT ) ) return NULL;
  return fd_gui_topic_names[ topic ];
}

ulong
fd_gui_topic_from_str( char const * name,
                       ulong        name_len ) {
  if( FD_UNLIKELY( !name || !name_len ) ) return ULONG_MAX;
  for( ulong t=0UL; t<FD_GUI_TOPIC_CNT; t++ ) {
    char const * tn = fd_gui_topic_names[ t ];
    if( strlen( tn )==name_len && !memcmp( tn, name, name_len ) ) return t;
  }
  return ULONG_MAX;
}

void
fd_gui_subs_set( fd_gui_subs_t * subs,
                 ulong           ws_conn_id,
                 ulong           new_topic_mask,
                 ulong *         out_added_mask,
                 ulong *         out_removed_mask ) {
  FD_TEST( subs && ws_conn_id<subs->max_ws_conn_cnt );

  ulong valid_mask = (1UL << FD_GUI_TOPIC_CNT) - 1UL;
  new_topic_mask  &= valid_mask;

  ulong old_mask = subs->conn_topics[ ws_conn_id ];
  ulong added    = new_topic_mask & ~old_mask;
  ulong removed  = old_mask       & ~new_topic_mask;

  ulong word = ws_conn_id >> 6;
  ulong bit  = 1UL << (ws_conn_id & 63UL);

  ulong m = added;
  while( m ) {
    ulong t = (ulong)fd_ulong_find_lsb( m );
    m &= m - 1UL;
    subs->topic_masks[ t*subs->mask_word_cnt + word ] |= bit;
    subs->topic_cnt[ t ]++;
  }

  m = removed;
  while( m ) {
    ulong t = (ulong)fd_ulong_find_lsb( m );
    m &= m - 1UL;
    subs->topic_masks[ t*subs->mask_word_cnt + word ] &= ~bit;
    FD_TEST( subs->topic_cnt[ t ]>0UL );
    subs->topic_cnt[ t ]--;
  }

  subs->conn_topics[ ws_conn_id ] = new_topic_mask;

  if( out_added_mask   ) *out_added_mask   = added;
  if( out_removed_mask ) *out_removed_mask = removed;
}
