#ifndef HEADER_fd_src_disco_gui_fd_gui_subs_h
#define HEADER_fd_src_disco_gui_fd_gui_subs_h

#include "../../util/fd_util.h"
#include "../../waltz/http/fd_http_server.h"

/* 1:1 GUI WebSocket subscription topics.  Each server-pushed stream
   uses its subscription topic as the envelope "topic" field. */

#define FD_GUI_TOPIC_SUMMARY          ( 0UL)
#define FD_GUI_TOPIC_EPOCH_SUMMARY    ( 1UL)
#define FD_GUI_TOPIC_PEER_STATS       ( 2UL)
#define FD_GUI_TOPIC_ACCOUNTS_SUMMARY ( 3UL)
#define FD_GUI_TOPIC_ACCOUNTS         ( 4UL)
#define FD_GUI_TOPIC_OVERVIEW         ( 5UL)
#define FD_GUI_TOPIC_SHREDS           ( 6UL)
#define FD_GUI_TOPIC_SLOT             ( 7UL)
#define FD_GUI_TOPIC_GOSSIP_STATS     ( 8UL)
#define FD_GUI_TOPIC_GOSSIP_TRAFFIC   ( 9UL)
#define FD_GUI_TOPIC_GOSSIP_RAW       (10UL)
#define FD_GUI_TOPIC_STARTUP          (11UL)
#define FD_GUI_TOPIC_EPOCH            (12UL)
#define FD_GUI_TOPIC_PEERS            (13UL)
#define FD_GUI_TOPIC_SNAPSHOT_SERVER  (14UL)
#define FD_GUI_TOPIC_CNT              (15UL)

FD_STATIC_ASSERT( FD_GUI_TOPIC_CNT<=64UL, gui_topic_cnt_fits_ulong );

struct fd_gui_subs {
  ulong   max_ws_conn_cnt;
  ulong   mask_word_cnt;
  ulong   topic_cnt[ FD_GUI_TOPIC_CNT ];
  ulong * conn_topics; /* [ max_ws_conn_cnt ] */
  ulong * topic_masks; /* [ FD_GUI_TOPIC_CNT * mask_word_cnt ] */
};

typedef struct fd_gui_subs fd_gui_subs_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_gui_subs_align( void );

FD_FN_CONST ulong
fd_gui_subs_footprint( ulong max_ws_conn_cnt );

void *
fd_gui_subs_new( void * shmem,
                 ulong  max_ws_conn_cnt );

fd_gui_subs_t *
fd_gui_subs_join( void * shsubs );

void *
fd_gui_subs_leave( fd_gui_subs_t * subs );

void *
fd_gui_subs_delete( void * shsubs );

FD_FN_CONST char const *
fd_gui_topic_name( ulong topic );

ulong
fd_gui_topic_from_str( char const * name,
                       ulong        name_len );

static inline int
fd_gui_subs_has_subscribers( fd_gui_subs_t const * subs,
                             ulong                 topic ) {
  if( FD_UNLIKELY( !subs ) ) return 1;
  return subs->topic_cnt[ topic ]>0UL;
}

static inline int
fd_gui_subs_is_subscribed( fd_gui_subs_t const * subs,
                           ulong                 ws_conn_id,
                           ulong                 topic ) {
  if( FD_UNLIKELY( !subs ) ) return 1;
  return (int)((subs->conn_topics[ ws_conn_id ] >> topic) & 1UL);
}

static inline ulong
fd_gui_subs_conn_mask( fd_gui_subs_t const * subs,
                       ulong                 ws_conn_id ) {
  if( FD_UNLIKELY( !subs ) ) return 0UL;
  return subs->conn_topics[ ws_conn_id ];
}

/* Sets ws_conn_id's subscribed topic bitmask to new_topic_mask (bits
   >= FD_GUI_TOPIC_CNT are ignored).  Optionally outputs the added and
   removed topic bitmasks. */

void
fd_gui_subs_set( fd_gui_subs_t * subs,
                 ulong           ws_conn_id,
                 ulong           new_topic_mask,
                 ulong *         out_added_mask,
                 ulong *         out_removed_mask );

static inline void
fd_gui_subs_ws_close( fd_gui_subs_t * subs,
                      ulong           ws_conn_id ) {
  if( FD_UNLIKELY( !subs ) ) return;
  fd_gui_subs_set( subs, ws_conn_id, 0UL, NULL, NULL );
}

/* Multicast the currently staged HTTP WS message to all connections
   subscribed to topic.  When subs==NULL (unit tests that bypass
   subscription wiring), falls back to fd_http_server_ws_broadcast. */

static inline int
fd_gui_subs_publish( fd_gui_subs_t const * subs,
                     fd_http_server_t *    http,
                     ulong                 topic ) {
  if( FD_UNLIKELY( !subs ) ) return fd_http_server_ws_broadcast( http );
  return fd_http_server_ws_multicast( http, subs->topic_masks + topic*subs->mask_word_cnt, subs->mask_word_cnt );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_gui_fd_gui_subs_h */
