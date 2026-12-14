/* The frontend assets are pre-built and statically compiled into the
   binary here.  To regenerate them, run

    $ git clone https://github.com/firedancer-io/firedancer-frontend.git frontend
    $ make frontend

   from the repository root. */

#include "../../disco/gui/generated/http_import_dist.h"

/* STATIC_FILES is the null-terminated list of frontend assets baked into
   the binary.  It is defined in generated/http_import_dist.c and accessed
   in the gui_http_request callback. */

#include <sys/socket.h> /* SOCK_CLOEXEC, SOCK_NONBLOCK needed for seccomp filter */
#include <linux/falloc.h> /* FALLOC_FL_ZERO_RANGE, FALLOC_FL_KEEP_SIZE needed for seccomp filter */

#include <linux/futex.h>
#include "generated/fd_gui_tile_seccomp.h"

#include "../../disco/tiles.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../../disco/keyguard/fd_keyswitch.h"
#include "../../disco/gui/fd_gui.h"
#include "../../disco/gui/fd_gui_printf.h"
#include "../../disco/gui/fd_gui_subs.h"
#include "../../disco/gui/fd_gui_store.h"
#include "../../disco/gui/fd_gui_hist.h"
#include "../../ballet/json/fd_jtok.h"
#include "../../discof/replay/fd_execrp.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/net/fd_net_tile.h"
#include "../../disco/waker/fd_waker.h"
#include "../../disco/sleep/fd_sleep.h"
#include "../../disco/fd_clock_tile.h"
#include "../../discof/genesis/fd_genesi_tile.h" // TODO: Layering violation
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/base64/fd_base64.h"
#include "../../waltz/http/fd_http_server.h"
#include "../../waltz/http/fd_http_server_private.h"
#include "../../disco/repair/fd_repair_serde.h"
#include "../../discof/replay/fd_replay_tile.h"
#include "../../discof/votor/fd_votor_tile.h"
#include "../../disco/shred/fd_shred_tile.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"

/* We're not going to use the TOWER DB, but need to keep its metric
   for backwards compatibility, so then we need an explicit mapping. */

FD_STATIC_ASSERT( FD_METRICS_ENUM_GUI_DB_TYPE_CNT==FD_GUI_HIST_CNT+1UL, gui_db_enum );

static ulong const gui_db_type_idx[ FD_GUI_HIST_CNT ] = {
  [ FD_GUI_HIST_SCHEDULER_COUNTS ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_SCHEDULER_COUNTS_IDX,
  [ FD_GUI_HIST_TILE_TIMERS      ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TILE_TIMERS_IDX,
  [ FD_GUI_HIST_SHRED_EVENTS     ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_SHRED_EVENTS_IDX,
  [ FD_GUI_HIST_TXN_START        ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TXN_START_IDX,
  [ FD_GUI_HIST_TXN_END          ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TXN_END_IDX,
  [ FD_GUI_HIST_SLOT             ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_SLOT_IDX,
  [ FD_GUI_HIST_LEADER_SLOT      ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_LEADER_SLOT_IDX,
  [ FD_GUI_HIST_EPOCH            ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_EPOCH_IDX,
  [ FD_GUI_HIST_TILE_STATS       ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TILE_STATS_IDX,
  [ FD_GUI_HIST_TXN_WATERFALL    ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TXN_WATERFALL_IDX,
  [ FD_GUI_HIST_TIMELINE_DAY     ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TIMELINE_DAY_IDX,
  [ FD_GUI_HIST_REPLAY_TXN       ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_REPLAY_TXN_IDX,
  [ FD_GUI_HIST_TIMELINE_TILE_DAY ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TIMELINE_TILE_DAY_IDX,
  [ FD_GUI_HIST_FEC_EVENTS       ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_FEC_EVENTS_IDX,
  [ FD_GUI_HIST_FEC_EVENT_ARCHIVE ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_FEC_EVENT_ARCHIVE_IDX,
  [ FD_GUI_HIST_REPLAY_SLOT_STATE ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_REPLAY_SLOT_STATE_IDX,
  [ FD_GUI_HIST_TIMELINE_TILE_STATE_DAY ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_TIMELINE_TILE_STATE_DAY_IDX,
  [ FD_GUI_HIST_VOTES                   ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_VOTES_IDX,
  [ FD_GUI_HIST_VOTE_EVENTS             ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_VOTE_EVENTS_IDX,
  [ FD_GUI_HIST_REPLAY_LTHASH           ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_REPLAY_LTHASH_IDX,
  [ FD_GUI_HIST_REPLAY_TXN_BATCH        ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_REPLAY_TXN_BATCH_IDX,
  [ FD_GUI_HIST_REPLAY_LTHASH_BATCH     ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_REPLAY_LTHASH_BATCH_IDX,
  [ FD_GUI_HIST_VOTE_BATCH              ] = FD_METRICS_ENUM_GUI_DB_TYPE_V_VOTE_BATCH_IDX,
};

#define IN_KIND_PACK_EXECLE   ( 2UL)
#define IN_KIND_PACK_POH      ( 3UL)
#define IN_KIND_EXECLE_POH    ( 4UL)
#define IN_KIND_SHRED_OUT     ( 5UL) /* firedancer only */
#define IN_KIND_GOSSVF_GUI    ( 6UL) /* firedancer only */
#define IN_KIND_GOSSIP_GUI    ( 7UL) /* firedancer only */
#define IN_KIND_GOSSIP_OUT    ( 8UL) /* firedancer only */
#define IN_KIND_SNAPCT        ( 9UL) /* firedancer only */
#define IN_KIND_REPAIR_NET    (10UL) /* firedancer only */
#define IN_KIND_REPLAY_OUT    (12UL) /* firedancer only */
#define IN_KIND_EPOCH         (13UL) /* firedancer only */
#define IN_KIND_GENESI_OUT    (14UL) /* firedancer only */
#define IN_KIND_SNAPIN        (15UL) /* firedancer only */
#define IN_KIND_EXECRP_REPLAY (16UL) /* firedancer only */
#define IN_KIND_BUNDLE        (17UL)
#define IN_KIND_SNAPIN_MANIF  (18UL) /* firedancer only */
#define IN_KIND_SNAPSV_OUT    (19UL) /* firedancer only */
#define IN_KIND_DIAG          (20UL) /* firedancer only */
#define IN_KIND_VOTOR_OUT     (21UL) /* firedancer only */
#define IN_KIND_VOTOR_GUI     (22UL) /* firedancer only */

FD_IMPORT_BINARY( firedancer_svg, "book/public/fire.svg" );

/* While inputs are busy, sockets are still served this often */
#define FD_GUI_SERVE_INTERVAL_NS (1000000L)

#define FD_HTTP_SERVER_GUI_MAX_REQUEST_LEN       65536
#define FD_HTTP_SERVER_GUI_MAX_WS_RECV_FRAME_LEN 65536
#define FD_HTTP_SERVER_GUI_MAX_WS_SEND_FRAME_CNT 8192

/* Minimum time between accepted websocket upgrades */
#define FD_GUI_WS_UPGRADE_INTERVAL_NANOS (250L*1000L*1000L)

#define FD_GUI_TIMELINE_RAW_RESPONSE_MAX (40UL<<20)
/* Per-row JSON bounds incl. commas: Meta 355 B, Revenue 176 B. */
FD_STATIC_ASSERT( FD_GUI_TIMELINE_QUERY_TXN_MAX*480UL+4096UL<=FD_GUI_TIMELINE_RAW_RESPONSE_MAX, txn_response_bound );
/* query_tile_states: <=24 B/state (with Idle) + per-lane segment bytes
   (txn 76 B, slot 44 B, lthash 48 B). */
FD_STATIC_ASSERT( (2UL*FD_GUI_TIMELINE_QUERY_STATE_ENTRY_MAX+FD_GUI_TILE_STATE_POS_CNT)*24UL +
                  2UL*FD_GUI_TIMELINE_QUERY_TXN_MAX*76UL + FD_GUI_TIMELINE_QUERY_SLOT_STATE_MAX*44UL +
                  FD_GUI_TIMELINE_QUERY_LTHASH_MAX*48UL +
                  4096UL<=FD_GUI_TIMELINE_RAW_RESPONSE_MAX, tile_states_response_bound );
FD_STATIC_ASSERT( FD_GUI_TIMELINE_QUERY_SHRED_MAX*56UL+4096UL<=FD_GUI_TIMELINE_RAW_RESPONSE_MAX, shred_response_bound );
/* query_slots: slot_delta 21, two ts delta strings 22, shred_cnt 11,
   skipped and mine 21 each, three fee strings 23 = 187 bytes. */
FD_STATIC_ASSERT( FD_GUI_TIMELINE_QUERY_SLOT_MAX*192UL+4096UL<=FD_GUI_TIMELINE_RAW_RESPONSE_MAX, slot_response_bound );
/* query_votes: per row slot_delta 21, event 3, event_ts_delta string 22,
   stake and cumulative_stake strings 23 each, bytes including commas. */
FD_STATIC_ASSERT( FD_GUI_TIMELINE_QUERY_VOTE_MAX*92UL+4096UL<=FD_GUI_TIMELINE_RAW_RESPONSE_MAX, vote_response_bound );
/* Agg shreds has five numeric arrays: four counts and slot_duration.
   Agg txn has four numeric arrays.  Agg revenue has three ulong-string
   arrays.  With commas, these use at most 5*21=105, 4*21=84 and
   3*23=69 bytes for each bucket.  Agg votes has three latency lines
   of an ns average and two stake fractions of at most 7 bytes, at most
   3*21+2*7=77 bytes for each bucket.  All are in the shared 512-byte
   budget.  Agg cpu and tile states are per tile: cpu at most 256 tiles
   of 4 bytes per bucket, tile states 11 us values of at most 12 bytes
   (a 12h bucket is 11 digits) per cell, plus brackets. */
FD_STATIC_ASSERT( FD_GUI_TIMELINE_QUERY_MAX_BUCKETS*512UL+4096UL<=FD_GUI_TIMELINE_RAW_RESPONSE_MAX, agg_response_bound );
FD_STATIC_ASSERT( FD_GUI_TILE_STATE_POS_CNT*FD_GUI_TIMELINE_QUERY_MAX_BUCKETS*(FD_GUI_TILE_STATE_CNT*12UL+3UL)+FD_GUI_TILE_STATE_POS_CNT*64UL+4096UL<=
                  FD_GUI_TIMELINE_RAW_RESPONSE_MAX, agg_tile_states_response_bound );
FD_STATIC_ASSERT( FD_EXECRP_LTHASH_BATCH_MAX<=UCHAR_MAX, lthash_cnt_fits );
FD_STATIC_ASSERT( 2UL*FD_GUI_TIMELINE_RAW_RESPONSE_MAX+(FD_GUI_TIMELINE_RAW_RESPONSE_MAX>>8)<FD_GUI_HTTP_MIN_SEND_BUFFER_SZ,
                  compressed_response_bound );

static fd_http_server_params_t
derive_http_params( fd_topo_tile_t const * tile ) {
  if( FD_UNLIKELY( tile->gui.send_buffer_size_mb<(FD_GUI_HTTP_MIN_SEND_BUFFER_SZ>>20) || tile->gui.send_buffer_size_mb>(ULONG_MAX>>20) ) ) {
    FD_LOG_ERR(( "[tiles.gui.send_buffer_size_mb] must be at least %lu MiB and fit in ulong bytes", FD_GUI_HTTP_MIN_SEND_BUFFER_SZ>>20 ));
  }
  return (fd_http_server_params_t) {
    .max_connection_cnt    = tile->gui.max_http_connections,
    .max_ws_connection_cnt = tile->gui.max_websocket_connections,
    .max_request_len       = FD_HTTP_SERVER_GUI_MAX_REQUEST_LEN,
    .max_ws_recv_frame_len = FD_HTTP_SERVER_GUI_MAX_WS_RECV_FRAME_LEN,
    .max_ws_send_frame_cnt = FD_HTTP_SERVER_GUI_MAX_WS_SEND_FRAME_CNT,
    .outgoing_buffer_sz    = tile->gui.send_buffer_size_mb * (1UL<<20UL),
    .send_buffer_sz        = 4UL<<20UL,
    .compress_websocket    = tile->gui.websocket_compression,
  };
}

struct fd_gui_in_ctx {
  fd_wksp_t * mem;
  ulong       mtu;
  ulong       chunk0;
  ulong       wmark;
};

typedef struct fd_gui_in_ctx fd_gui_in_ctx_t;

struct fd_gui_out_ctx {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
};

typedef struct fd_gui_out_ctx fd_gui_out_ctx_t;

typedef struct {
  fd_topo_t const * topo;
  ulong             seed;

  int snapshots_enabled;

  fd_gui_t * gui;
  fd_gui_store_t * db;
  fd_gui_peers_ctx_t * peers;
  fd_gui_subs_t * subs;

  long last_ws_upgrade_nanos;

  /* epoch_pending[ conn_id ] is 1 while that client still needs epoch
     info, see fd_gui_ws_send_epochs. */
  ulong max_ws_conn_cnt;
  int * epoch_pending;
  ulong epoch_pending_cnt;

  long deadline_ticks;
  long serve_ticks;
  long serve_due_ticks;

  fd_clock_tile_t clock[1];

  ulong chunk;
  union {
    struct {
      ulong slot;
      ulong shred_idx;
    } repair_net;

    fd_gui_gossip_bw_rec_t gossip_bw[ FD_GUI_GOSSIP_BW_REC_MAX ];

    struct {
      fd_snapsv_msg_t snapsv_out;
      int             snapsv_eom;
    };

    fd_votor_msg_t votor_out;
  } parsed;

  fd_http_server_t * gui_server;

  char index_html_etag[ 3 ][ 24 ]; /* plain, zstd, gzip */
  char index_html_link[ 1024 ];


  /* The tile is a waker client: the server runs in epoll mode on the
     inherited inner epoll fd and fd servicing is gated on the waker
     readiness fseq.  See fd_waker.h. */
  ulong   waker_client_idx;
  ulong * waker_fseq;

  fd_keyswitch_t * keyswitch;
  uchar const *    identity_key;

  int               has_vote_key;
  fd_pubkey_t const vote_key[ 1UL ];

  ulong           in_kind[ FD_TOPO_MAX_TILE_IN_LINKS ];
  ulong           in_bank_idx[ FD_TOPO_MAX_TILE_IN_LINKS ];
  fd_gui_in_ctx_t in[ FD_TOPO_MAX_TILE_IN_LINKS ];
} fd_gui_ctx_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = alignof( fd_gui_ctx_t );
  a = fd_ulong_max( a, fd_http_server_align() );
  a = fd_ulong_max( a, fd_gui_peers_align() );
  a = fd_ulong_max( a, fd_gui_align() );
  a = fd_ulong_max( a, fd_gui_subs_align() );
  return a;
}

static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  fd_http_server_params_t http_param = derive_http_params( tile );
  ulong http_fp = fd_http_server_footprint( http_param );
  if( FD_UNLIKELY( !http_fp ) ) FD_LOG_ERR(( "Invalid [tiles.gui] config parameters" ));

  ulong store_bytes = tile->gui.db_size_gib<=(ULONG_MAX>>30) ? (tile->gui.db_size_gib<<30) : 0UL;
  ulong store_fp    = fd_gui_hist_store_footprint( store_bytes, tile->gui.tile_cnt );
  if( FD_UNLIKELY( !store_fp ) ) {
    fd_gui_store_desc_t descs[ FD_GUI_HIST_CNT ];
    ulong min_bytes = fd_gui_store_min_size( FD_GUI_HIST_CNT, fd_gui_hist_db_descs( descs, 0UL, tile->gui.tile_cnt ) );
    ulong min_gib   = (min_bytes + (1UL<<30) - 1UL) >> 30;
    ulong min_mib   = (min_bytes + (1UL<<20) - 1UL) >> 20;
    FD_LOG_ERR(( "invalid [tiles.gui.db_size_gib]: %lu GiB is too small for %lu tiles (minimum is %lu GiB / %lu MiB)",
                 tile->gui.db_size_gib, tile->gui.tile_cnt, min_gib, min_mib ));
  }

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_gui_ctx_t ), sizeof( fd_gui_ctx_t ) );
  l = FD_LAYOUT_APPEND( l, fd_http_server_align(),  http_fp );
  l = FD_LAYOUT_APPEND( l, fd_gui_peers_align(),    fd_gui_peers_footprint( http_param.max_ws_connection_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_gui_align(),          fd_gui_footprint( tile->gui.tile_cnt, tile->gui.max_live_slots, tile->gui.max_txn_per_slot ) );
  l = FD_LAYOUT_APPEND( l, fd_gui_store_align(),    store_fp );
  l = FD_LAYOUT_APPEND( l, fd_gui_subs_align(),     fd_gui_subs_footprint( http_param.max_ws_connection_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof( int ),          http_param.max_ws_connection_cnt*sizeof( int ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
during_housekeeping( fd_gui_ctx_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    fd_gui_set_identity( ctx->gui, ctx->keyswitch->bytes );
    fd_gui_peers_set_identity( ctx->peers, ctx->keyswitch->bytes );
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

static inline void
gui_db_metric_copy( ulong         off,
                    ulong const * values ) {
  for( ulong i=0UL; i<FD_GUI_HIST_CNT; i++ ) fd_metrics_tl[ off+gui_db_type_idx[ i ] ] = values[ i ];
}

static inline void
metrics_write( fd_gui_ctx_t * ctx ) {
  FD_MGAUGE_SET( GUI, CONN_OPEN,           ctx->gui_server->metrics.connection_cnt    );
  FD_MGAUGE_SET( GUI, WEBSOCKET_CONN_OPEN, ctx->gui_server->metrics.ws_connection_cnt );

  FD_MCNT_SET( GUI, WEBSOCKET_FRAME_TX, ctx->gui_server->metrics.frames_written );
  FD_MCNT_SET( GUI, WEBSOCKET_FRAME_RX, ctx->gui_server->metrics.frames_read    );

  FD_MCNT_SET( GUI, CONN_TX_BYTES, ctx->gui_server->metrics.bytes_written );
  FD_MCNT_SET( GUI, CONN_RX_BYTES, ctx->gui_server->metrics.bytes_read    );

  FD_MGAUGE_SET( GUI, DISK_ALLOCATED_BYTES, fd_gui_store_file_sz( ctx->db ) );

  ulong db_cnt = fd_gui_store_cnt( ctx->db );

  ulong used_bytes  [ FD_GUI_HIST_CNT ];
  ulong cap_bytes   [ FD_GUI_HIST_CNT ]; ulong free_bytes  [ FD_GUI_HIST_CNT ];
  ulong used_slots  [ FD_GUI_HIST_CNT ];
  ulong cap_slots   [ FD_GUI_HIST_CNT ]; ulong free_slots  [ FD_GUI_HIST_CNT ];
  memset( used_bytes, 0, sizeof(used_bytes) );
  memset( cap_bytes,  0, sizeof(cap_bytes)  ); memset( free_bytes, 0, sizeof(free_bytes) );
  memset( used_slots, 0, sizeof(used_slots) );
  memset( cap_slots,  0, sizeof(cap_slots)  ); memset( free_slots, 0, sizeof(free_slots) );

  for( ulong i=0UL; i<db_cnt; i++ ) {
    fd_gui_store_ring_stats( ctx->db, i,
                             &used_bytes[ i ],
                             &cap_bytes[ i ],  &free_bytes[ i ],
                             &used_slots[ i ],
                             &cap_slots[ i ],  &free_slots[ i ] );
  }

  gui_db_metric_copy( MIDX( GAUGE, GUI, DB_USED_BYTES       ), used_bytes );
  gui_db_metric_copy( MIDX( GAUGE, GUI, DB_ALLOCATED_BYTES  ), cap_bytes  );
  FD_MGAUGE_SET( GUI, DB_FREE_BYTES, fd_gui_store_free_region_cnt( ctx->db )*FD_GUI_STORE_REGION_SZ ); /* shared by every ring */
  gui_db_metric_copy( MIDX( GAUGE, GUI, DB_RECORD_USED      ), used_slots );
  gui_db_metric_copy( MIDX( GAUGE, GUI, DB_RECORD_ALLOCATED ), cap_slots  );

  fd_gui_store_metrics_t const * dm = fd_gui_store_metrics( ctx->db );
  fd_gui_hist_metrics_t const * hist = fd_gui_hist_metrics( ctx->gui );
  static ulong const zero_hist_metrics[ FD_GUI_HIST_CNT ] = { 0UL };
  ulong const * hist_map_full = hist ? hist->map_full : zero_hist_metrics;
  ulong const * hist_reserves = hist ? hist->reserves  : zero_hist_metrics;
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_KV_QUERIED                   ), dm->kv_lookups      );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_TIME_SERIES_RECORD_APPENDED  ), dm->ts_appends      );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_TIME_SERIES_SCANNED          ), dm->ts_reads        );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_TIME_SERIES_RECORD_READ      ), dm->ts_read_records );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_RECORD_EVICTED               ), dm->evict_records   );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_EVICTION_PASS_COMPLETED      ), dm->evicts          );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_REGION_CLAIMED               ), dm->region_grows    );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_REGION_RELEASED              ), dm->region_reclaims );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_RECORD_DROPPED               ), hist_map_full       );
  gui_db_metric_copy( MIDX( COUNTER, GUI, DB_FORCED_EVICT_WRITE_COMPLETED ), hist_reserves       );
}

static inline void
deadline_update( fd_gui_ctx_t * ctx,
                 long           now ) {
  long due = fd_long_min( fd_gui_next_deadline( ctx->gui ), fd_gui_peers_next_deadline( ctx->peers ) );
  ctx->deadline_ticks = due-now>=FD_SLEEP_PARK_CAP_NS ? LONG_MAX : fd_clock_tile_wallclock_to_tickcount( ctx->clock, due );
}

static long
next_deadline( fd_gui_ctx_t const * ctx ) {
  return ctx->deadline_ticks;
}

static void
before_credit( fd_gui_ctx_t *      ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  int idle = stem->caught_up || stem->now>=ctx->serve_due_ticks;
  int due  = stem->now>=ctx->deadline_ticks;
  if( FD_LIKELY( !idle && !due ) ) return;
  if( FD_LIKELY( idle ) ) ctx->serve_due_ticks = stem->now + ctx->serve_ticks;

  int charge_busy_server = 0;
  long now = fd_clock_tile_now( ctx->clock );
  /* Wake protocol (fd_waker.h): only service fds when the waker
     raised our readiness word.  Clear FIRST, service a bounded
     amount, rearm LAST.  The drain is deliberately bounded (gui is
     a reliable consumer of hot links; unbounded fd work here would
     backpressure replay): EPOLL_CTL_MOD re-polls the inner set
     immediately, so leftover or raced readiness re-fires the outer
     set; servicing resumes on the next idle pass. */
  if( FD_UNLIKELY( idle && fd_fseq_query( ctx->waker_fseq )==1UL ) ) {
    fd_fseq_update( ctx->waker_fseq, 0UL );
    /* 8 matches a browser's per-host parallel connection budget */
    charge_busy_server = fd_http_server_epoll_poll( ctx->gui_server, 8UL );
    fd_waker_client_rearm( ctx->waker_client_idx );
  }

  if( FD_LIKELY( idle ) ) charge_busy_server |= fd_gui_peers_ws_send_pending( ctx->peers );

  /* Likewise the epochs deferred from open, one client per pass. */
  if( FD_UNLIKELY( idle && ctx->epoch_pending_cnt ) ) {
    for( ulong conn_id=0UL; conn_id<ctx->max_ws_conn_cnt; conn_id++ ) {
      if( FD_LIKELY( !ctx->epoch_pending[ conn_id ] ) ) continue;
      ctx->epoch_pending[ conn_id ] = 0;
      ctx->epoch_pending_cnt--;
      fd_gui_ws_send_epochs( ctx->gui, conn_id );
      charge_busy_server = 1;
      break;
    }
  }

  int charge_poll = 0;
  charge_poll |= fd_gui_poll( ctx->gui, now );
  charge_poll |= fd_gui_peers_poll( ctx->peers, now );

  deadline_update( ctx, now );

  *charge_busy = charge_busy_server | charge_poll;
}

static int
before_frag( fd_gui_ctx_t * ctx,
             ulong          in_idx,
             ulong          seq,
             ulong          sig ) {
  (void)seq;

  if( FD_LIKELY( ctx->in_kind[ in_idx ]==IN_KIND_EXECRP_REPLAY && sig>>32!=FD_EXECRP_TT_TXN_EXEC &&
                 sig>>32!=FD_EXECRP_TT_LTHASH_SUB && sig>>32!=FD_EXECRP_TT_LTHASH_ADD ) ) return 1;

  if( FD_LIKELY( ctx->in_kind[ in_idx ]==IN_KIND_GOSSIP_OUT &&
                 (sig==FD_GOSSIP_UPDATE_TAG_WFS_DONE || sig==FD_GOSSIP_UPDATE_TAG_PEER_SATURATED) ) ) return 1;
  return 0;
}

static inline void
during_frag( fd_gui_ctx_t * ctx,
             ulong          in_idx,
             ulong          seq FD_PARAM_UNUSED,
             ulong          sig,
             ulong          chunk,
             ulong          sz,
             ulong          ctl ) {
  uchar * src = (uchar *)fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );

  if( FD_LIKELY( ctx->in_kind[ in_idx ]==IN_KIND_EPOCH ) ) {
    fd_epoch_info_msg_t * epoch_info = (fd_epoch_info_msg_t *)src;
    FD_TEST( epoch_info->staked_vote_cnt<=MAX_STAKE_WEIGHTS );
    FD_TEST( epoch_info->staked_id_cnt<=MAX_STAKE_WEIGHTS );
    sz = fd_epoch_info_msg_sz( epoch_info->staked_vote_cnt, epoch_info->staked_id_cnt );
  }

  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_GENESI_OUT ) ) {
    sz = sig;
  }

  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_DIAG ) ) {
    sz = sig;
  }

  if( FD_LIKELY( ctx->in_kind[ in_idx ]==IN_KIND_REPLAY_OUT ) ) {
    if( FD_LIKELY( sig!=REPLAY_SIG_SLOT_COMPLETED     &&
                   sig!=REPLAY_SIG_BECAME_LEADER      &&
                   sig!=REPLAY_SIG_UPDATE_PARENT_BANK &&
                   sig!=REPLAY_SIG_ROOT_ADVANCED      &&
                   sig!=REPLAY_SIG_TXN_EXECUTED &&
                   sig!=REPLAY_SIG_SLOT_STATES ) ) return;
  }

  if( FD_UNLIKELY( (sz>0UL && (chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark)) || sz>ctx->in[ in_idx ].mtu ) )
    FD_LOG_ERR(( "in_kind %lu chunk %lu %lu corrupt, not in range [%lu,%lu] or too large (%lu)", ctx->in_kind[ in_idx ], chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark, ctx->in[ in_idx ].mtu ));

  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_REPAIR_NET: {
      ctx->parsed.repair_net.slot = ULONG_MAX;
      uchar * payload;
      ulong payload_sz;
      if( FD_LIKELY( fd_ip4_udp_hdr_strip( src, sz, &payload, &payload_sz, NULL, NULL, NULL ) ) ) {
        fd_repair_shred_t shred;
        fd_ed25519_sig_t  signature;
        fd_pubkey_t       sender;
        fd_pubkey_t       recipient;
        ulong             timestamp;
        uint              nonce;
        if( FD_LIKELY( fd_repair_req_window_index_de( payload, payload_sz, &shred, signature, &sender, &recipient, &timestamp, &nonce ) ) ) {
          if( FD_UNLIKELY( shred.slot==0 ) ) break;
          ctx->parsed.repair_net.slot = shred.slot;
          ctx->parsed.repair_net.shred_idx = shred.shred_idx;
        }
      }
      break;
    }
    case IN_KIND_GOSSVF_GUI:
    case IN_KIND_GOSSIP_GUI: {
      FD_TEST( sz<=sizeof(ctx->parsed.gossip_bw) && !(sz%sizeof(fd_gui_gossip_bw_rec_t)) );
      fd_memcpy( ctx->parsed.gossip_bw, src, sz );
      break;
    }
    case IN_KIND_SNAPSV_OUT: {
      FD_TEST( sz<=sizeof(ctx->parsed.snapsv_out) );
      fd_memcpy( &ctx->parsed.snapsv_out, src, sz );
      ctx->parsed.snapsv_eom = fd_frag_meta_ctl_eom( ctl );
      break;
    }
    case IN_KIND_VOTOR_OUT: {
      if( FD_UNLIKELY( sz!=sizeof(fd_votor_msg_t) ) ) break;
      fd_memcpy( &ctx->parsed.votor_out, src, sz );
      break;
    }
  }

  ctx->chunk = chunk;
}

static inline void
after_frag( fd_gui_ctx_t *      ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)stem;

  uchar * src = (uchar *)fd_chunk_to_laddr( ctx->in[ in_idx ].mem, ctx->chunk );

  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_EXECRP_REPLAY: {
      if( FD_LIKELY( sig>>32==FD_EXECRP_TT_TXN_EXEC ) ) {
        fd_execrp_task_done_msg_t * msg = (fd_execrp_task_done_msg_t *)src;

        long tsorig_ns = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tsorig );
        long tspub_ns  = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub  );
        fd_gui_handle_exec_txn_done( ctx->gui, msg->txn_exec->slot, msg->txn_exec->start_shred_idx, msg->txn_exec->end_shred_idx, tsorig_ns, tspub_ns, fd_clock_tile_now( ctx->clock ) );
      } else {
        fd_execrp_task_done_msg_t const * msg = (fd_execrp_task_done_msg_t const *)src;
        int kind = sig>>32==FD_EXECRP_TT_LTHASH_SUB ? FD_GUI_LTHASH_KIND_SUB : FD_GUI_LTHASH_KIND_ADD;
        fd_gui_handle_lthash_done( ctx->gui, sig&0xFFFFFFFFUL, kind, msg->lthash->slot, msg->lthash->cnt,
                                   msg->lthash->tick_start, msg->lthash->tick_end, fd_clock_tile_now( ctx->clock ) );
      }

      break;
    }
    case IN_KIND_VOTOR_OUT: {
      if( FD_UNLIKELY( sz!=sizeof(fd_votor_msg_t) ) ) return;

      fd_votor_msg_t const * msg = &ctx->parsed.votor_out;

      long now      = fd_clock_tile_now( ctx->clock );
      long tspub_ns = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub );
      switch( sig ) {
        case FD_VOTOR_SIG_CERTED: {
          fd_votor_certed_t const * certed = &msg->certed;
          if( FD_LIKELY( certed->kind<=FD_CERT_KIND_SKIP ) ) fd_gui_handle_vote_event( ctx->gui, certed->slot, FD_GUI_VOTE_EVENT_CERT+(uint)certed->kind, tspub_ns, now );
          switch( certed->kind ) {
            case FD_CERT_KIND_FINAL:          fd_gui_handle_ag_finalized( ctx->gui, certed->slot, &certed->block_id, FD_GUI_AG_FINAL_SLOW     ); break;
            case FD_CERT_KIND_FAST_FINAL:     fd_gui_handle_ag_finalized( ctx->gui, certed->slot, &certed->block_id, FD_GUI_AG_FINAL_FAST     ); break;
            case FD_CERT_KIND_NOTAR:          fd_gui_handle_ag_notarized( ctx->gui, certed->slot, &certed->block_id, FD_GUI_AG_NOTAR_REGULAR  ); break;
            case FD_CERT_KIND_NOTAR_FALLBACK: fd_gui_handle_ag_notarized( ctx->gui, certed->slot, &certed->block_id, FD_GUI_AG_NOTAR_FALLBACK ); break;
            case FD_CERT_KIND_SKIP:           fd_gui_handle_ag_skip_cert( ctx->gui, certed->slot );                                            break;
            default:                                                                                                                          break;
          }
          break;
        }
        case FD_VOTOR_SIG_LEADER:       fd_gui_handle_ag_leader( ctx->gui, msg->leader.parent_slot ); break;
        case FD_VOTOR_SIG_PARENT_READY: fd_gui_handle_vote_event( ctx->gui, msg->parent_ready.slot, FD_GUI_VOTE_EVENT_PARENT_READY, tspub_ns, now ); break;
        default:                        break;
      }
      break;
    }
    case IN_KIND_VOTOR_GUI: {
      if( FD_UNLIKELY( !sz || sz>FD_VOTOR_GUI_MTU || sz%sizeof(fd_votor_gui_rec_t) ) ) FD_LOG_ERR(( "invalid votor_gui message size %lu", sz ));
      fd_gui_handle_votor_gui( ctx->gui, (fd_votor_gui_rec_t const *)src, sz/sizeof(fd_votor_gui_rec_t), fd_clock_tile_now( ctx->clock ) );
      break;
    }
    case IN_KIND_REPLAY_OUT: {
      if( FD_UNLIKELY( sig==REPLAY_SIG_SLOT_COMPLETED ) ) {
        fd_replay_slot_completed_t const * slot_completed =  (fd_replay_slot_completed_t const *)src;

        fd_gui_handle_replay_update( ctx->gui, slot_completed, fd_clock_tile_now( ctx->clock ) );
        fd_gui_peers_handle_slot_completed( ctx->peers, slot_completed->slot, slot_completed->epoch, &slot_completed->footer );
      } else if( FD_UNLIKELY( sig==REPLAY_SIG_BECAME_LEADER || sig==REPLAY_SIG_UPDATE_PARENT_BANK ) ) {
        fd_became_leader_t * became_leader = (fd_became_leader_t *)src; /* fd_replay_update_parent_bank_t is one */
        fd_gui_became_leader( ctx->gui, became_leader->slot, became_leader->slot_start_ns, became_leader->slot_end_ns, became_leader->limits.slot_max_cost, became_leader->max_microblocks_in_slot, became_leader->bank_seq );
      } else if( FD_UNLIKELY( sig==REPLAY_SIG_ROOT_ADVANCED ) ) {
        fd_replay_root_advanced_t const * ra = (fd_replay_root_advanced_t const *)src;
        fd_gui_handle_root_advanced( ctx->gui, ra->slot, ra->bank_seq, fd_clock_tile_now( ctx->clock ) );
      } else if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED ) ) {
        if( FD_UNLIKELY( sz!=sizeof(fd_replay_txn_executed_t) ) ) FD_LOG_ERR(( "invalid replay transaction message size %lu", sz ));
        fd_gui_handle_replay_txn( ctx->gui, (fd_replay_txn_executed_t const *)src, fd_clock_tile_now( ctx->clock ) );
      } else if( FD_LIKELY( sig==REPLAY_SIG_SLOT_STATES ) ) {
        if( FD_UNLIKELY( sz!=sizeof(fd_replay_slot_states_t) ) ) FD_LOG_ERR(( "invalid replay slot states message size %lu", sz ));
        fd_gui_handle_replay_slot_states( ctx->gui, (fd_replay_slot_states_t const *)src, fd_clock_tile_now( ctx->clock ) );
      } else {
        return;
      }
      break;
    }
    case IN_KIND_EPOCH: {
      fd_epoch_info_msg_t * epoch_info = (fd_epoch_info_msg_t *)src;
      fd_gui_handle_epoch_info( ctx->gui, epoch_info, fd_clock_tile_now( ctx->clock ) );
      fd_gui_peers_handle_epoch_info( ctx->peers, epoch_info, fd_clock_tile_now( ctx->clock ) );
      if( fd_gui_wfs_mode( ctx->gui )!=FD_WFS_MODE_NOOP ) fd_gui_peers_start_wfs( ctx->peers, epoch_info, fd_clock_tile_now( ctx->clock ) );
      break;
    }
    case IN_KIND_SNAPIN: {
      fd_gui_peers_handle_config_account( ctx->peers, src, sz, sig );
      break;
    }
    case IN_KIND_SNAPIN_MANIF: {
      if( fd_ssmsg_sig_message( sig )!=FD_SSMSG_DONE ) {
        fd_gui_stage_snapshot_manifest( ctx->gui, (fd_snapshot_manifest_t const *)src );
      }
      break;
    }
    case IN_KIND_GENESI_OUT: {
      fd_genesis_meta_t const * meta = (fd_genesis_meta_t const *)src;
      fd_gui_handle_genesis_hash( ctx->gui, &meta->genesis_hash );
      break;
    }
    case IN_KIND_SHRED_OUT: {
      long tsorig_nanos = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tsorig );
      uint sig_src      = fd_shred_sig_src( sig );
      /* Skip repair shreds that have already been received via turbine. */
      if( FD_LIKELY( ( sig_src==SHRED_SIG_SRC_TURBINE || sig_src==SHRED_SIG_SRC_REPAIR || sig_src==SHRED_SIG_SRC_BAD_REPAIR ) &&
                     fd_shred_sig_res( sig )!=SHRED_SIG_RESULT_DUPLICATE ) ) {
        fd_shred_base_t const * msg = (fd_shred_base_t const *)fd_type_pun_const( src );
        ulong slot      = msg->shred.slot;
        ulong shred_idx = msg->shred.idx;
        int is_turbine  = sig_src==SHRED_SIG_SRC_TURBINE;
        /* tsorig is the timestamp when the shred was received by the shred tile */
        fd_gui_handle_shred( ctx->gui, slot, shred_idx, msg->shred.fec_set_idx, is_turbine, tsorig_nanos, fd_clock_tile_now( ctx->clock ) );
      }
      if( FD_UNLIKELY( sig==SHRED_SIG_FEC_COMPLETE || sig==SHRED_SIG_FEC_COMPLETE_LEADER ) ) {
        fd_fec_complete_t const * msg = (fd_fec_complete_t const *)src;
        fd_gui_timeline_handle_fec( ctx->gui, msg->last_shred_hdr.slot, sig==SHRED_SIG_FEC_COMPLETE_LEADER,
                                    fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub ),
                                    msg->turbine_shred_cnt, msg->repair_shred_cnt, msg->reconstructed_shred_cnt,
                                    fd_clock_tile_now( ctx->clock ) );
      }
      if( FD_UNLIKELY( sig==SHRED_SIG_FEC_COMPLETE_LEADER ) ) {
        fd_fec_complete_t const * complete_msg = (fd_fec_complete_t const *)fd_type_pun_const( src );
        fd_gui_handle_leader_fec( ctx->gui, complete_msg->last_shred_hdr.slot, FD_FEC_SHRED_CNT, complete_msg->last_shred_hdr.data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE, tsorig_nanos, fd_clock_tile_now( ctx->clock ) );
      }
      break;
    }
    case IN_KIND_SNAPCT: {
      fd_gui_handle_snapshot_update( ctx->gui, (fd_snapct_update_t *)src );
      break;
    }
    case IN_KIND_SNAPSV_OUT: {
      long sample_time_nanos = fd_frag_meta_ts_decomp( tspub, fd_clock_tile_now( ctx->clock ) );
      fd_gui_handle_snapsv_update( ctx->gui, sig, &ctx->parsed.snapsv_out, sz, ctx->parsed.snapsv_eom, sample_time_nanos );
      break;
    }
    case IN_KIND_REPAIR_NET: {
      if( FD_UNLIKELY( ctx->parsed.repair_net.slot==ULONG_MAX ) ) break;
      long tsorig_ns = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tsorig );
      fd_gui_handle_repair_request( ctx->gui, ctx->parsed.repair_net.slot, ctx->parsed.repair_net.shred_idx, tsorig_ns, fd_clock_tile_now( ctx->clock ) );
      break;
    }
    case IN_KIND_GOSSVF_GUI:
    case IN_KIND_GOSSIP_GUI: {
      fd_gui_peers_handle_gossip_bw( ctx->peers, ctx->parsed.gossip_bw, sz/sizeof(fd_gui_gossip_bw_rec_t), ctx->in_kind[ in_idx ]==IN_KIND_GOSSVF_GUI );
      break;
    }
    case IN_KIND_GOSSIP_OUT: {
      fd_gui_peers_handle_gossip_update( ctx->peers, (fd_gossip_update_message_t *)src, fd_clock_tile_now( ctx->clock ) );
      break;
    }
    case IN_KIND_PACK_POH: {
      if( FD_UNLIKELY( sz==sizeof(fd_pack_update_parent_t) || sz==sizeof(fd_pack_resume_t) ) ) break; /* the slot switches parent, it goes on */
      if( FD_UNLIKELY( sig==FD_PACK_MSG_DONE_DRAINING ) ) fd_gui_done_draining( ctx->gui, fd_clock_tile_now( ctx->clock ) );
      else                                                fd_gui_unbecame_leader( ctx->gui, fd_disco_execle_sig_slot( sig ), (fd_done_packing_t const *)src );
      break;
    }
    case IN_KIND_PACK_EXECLE: {
      FD_TEST( sz>=sizeof(fd_microblock_execle_trailer_t) );
      FD_TEST( (sz-sizeof(fd_microblock_execle_trailer_t))%sizeof(fd_txn_e_t)==0UL );

      if( FD_LIKELY( fd_disco_poh_sig_pkt_type( sig )==POH_PKT_TYPE_MICROBLOCK ) ) {
        fd_microblock_execle_trailer_t trailer[1];
        fd_memcpy( trailer, src+sz-sizeof(fd_microblock_execle_trailer_t), sizeof(fd_microblock_execle_trailer_t) );
        long tspub_ns = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub );
        fd_gui_microblock_execution_begin( ctx->gui,
                                          tspub_ns,
                                          fd_disco_poh_sig_slot( sig ),
                                          (fd_txn_e_t *)src,
                                          (sz-sizeof( fd_microblock_execle_trailer_t ))/sizeof( fd_txn_e_t ),
                                          (uint)trailer->microblock_idx,
                                          trailer->pack_txn_idx,
                                          trailer->bank_seq,
                                          fd_clock_tile_now( ctx->clock ) );
      } else {
        FD_LOG_ERR(( "unexpected poh packet type %lu", fd_disco_poh_sig_pkt_type( sig ) ));
      }
      /* The link is shallow; return the credit now, like the execle. */
      fd_stem_credit_return( stem, in_idx, seq+1UL );
      break;
    }
    case IN_KIND_EXECLE_POH: {
      FD_TEST( sz>=sizeof(fd_microblock_trailer_t) );
      FD_TEST( (sz-sizeof(fd_microblock_trailer_t))%sizeof(fd_txn_p_t)==0UL );

      fd_microblock_trailer_t trailer[1];
      fd_memcpy( trailer, src+sz-sizeof(fd_microblock_trailer_t), sizeof(fd_microblock_trailer_t) );
      long tspub_ns = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub );
      ulong txn_cnt = (sz-sizeof( fd_microblock_trailer_t ))/sizeof(fd_txn_p_t);
      fd_gui_microblock_execution_end( ctx->gui,
                                      tspub_ns,
                                      ctx->in_bank_idx[ in_idx ],
                                      fd_disco_execle_sig_slot( sig ),
                                      txn_cnt,
                                      (fd_txn_p_t *)src,
                                      trailer->pack_txn_idx,
                                      trailer->txn_ns_dt,
                                      trailer->exec_end_ticks,
                                      trailer->tips,
                                      trailer->bank_seq,
                                      fd_clock_tile_now( ctx->clock ) );
      break;
    }
    case IN_KIND_BUNDLE: {
      fd_gui_handle_block_engine_update( ctx->gui, (fd_bundle_block_engine_update_t *)src );
      break;
    }
    case IN_KIND_DIAG: {
      fd_gui_handle_diag_snapshot( ctx->gui, src, sig );
      break;
    }
    default: FD_LOG_ERR(( "unexpected in_kind %lu", ctx->in_kind[ in_idx ] ));
  }
}

static int
returnable_frag( fd_gui_ctx_t *      ctx,
                 ulong               in_idx,
                 ulong               seq    FD_PARAM_UNUSED,
                 ulong               sig    FD_PARAM_UNUSED,
                 ulong               chunk  FD_PARAM_UNUSED,
                 ulong               sz     FD_PARAM_UNUSED,
                 ulong               ctl    FD_PARAM_UNUSED,
                 ulong               tsorig FD_PARAM_UNUSED,
                 ulong               tspub  FD_PARAM_UNUSED,
                 fd_stem_context_t * stem   FD_PARAM_UNUSED ) {
  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_REPLAY_OUT && !ctx->gui->epoch.has_epoch_schedule ) ) return 1; /* epoch info not received yet: defer polling */
  return 0;
}

static fd_http_server_response_t
gui_http_request( fd_http_server_request_t const * request ) {
  if( FD_UNLIKELY( request->method!=FD_HTTP_SERVER_METHOD_GET ) ) {
    return (fd_http_server_response_t){
      .status = 405,
    };
  }

  if( FD_LIKELY( !strcmp( request->path, "/websocket" ) ) ) {
    /* Rate limit websocket upgrades so a reconnect loop cannot keep
       the tile busy and backpressure replay. */
    if( FD_LIKELY( request->headers.upgrade_websocket ) ) {
      fd_gui_ctx_t * ctx = (fd_gui_ctx_t *)request->ctx;
      long now = fd_clock_tile_now( ctx->clock );
      if( FD_UNLIKELY( now-ctx->last_ws_upgrade_nanos<FD_GUI_WS_UPGRADE_INTERVAL_NANOS ) ) {
        return (fd_http_server_response_t){
          .status = 503,
        };
      }
      ctx->last_ws_upgrade_nanos = now;
    }
    return (fd_http_server_response_t){
      .status            = 200,
      .upgrade_websocket = 1,
      .compress_websocket = request->headers.compress_websocket,
    };
  } else if( FD_LIKELY( !strcmp( request->path, "/favicon.svg" ) ) ) {
    return (fd_http_server_response_t){
      .status            = 200,
      .static_body       = firedancer_svg,
      .static_body_len   = firedancer_svg_sz,
      .content_type      = "image/svg+xml",
      .cache_control     = "public, max-age=86400",
      .upgrade_websocket = 0,
    };
  }

  int is_vite_page = !strcmp( request->path, "/" ) ||
                     !strcmp( request->path, "/slotDetails" ) ||
                     !strcmp( request->path, "/leaderSchedule" ) ||
                     !strcmp( request->path, "/gossip") ||
                     !strcmp( request->path, "/accounts") ||
                     !strcmp( request->path, "/replay") ||
                     !strncmp( request->path, "/?", strlen("/?") ) ||
                     !strncmp( request->path, "/slotDetails?", strlen("/slotDetails?") ) ||
                     !strncmp( request->path, "/leaderSchedule?", strlen("/leaderSchedule?") ) ||
                     !strncmp( request->path, "/gossip?", strlen("/gossip?") ) ||
                     !strncmp( request->path, "/accounts?", strlen("/accounts?") ) ||
                     !strncmp( request->path, "/replay?", strlen("/replay?") );

  for( fd_http_static_file_t const * f = STATIC_FILES; f->name; f++ ) {
    if( !strcmp( request->path, f->name ) ||
        (!strcmp( f->name, "/index.html" ) && is_vite_page) ) {
      char const * content_type = NULL;

      char const * ext = strrchr( f->name, '.' );
      if( FD_LIKELY( ext ) ) {
        if( !strcmp( ext, ".html" ) ) content_type = "text/html; charset=utf-8";
        else if( !strcmp( ext, ".css" ) ) content_type = "text/css";
        else if( !strcmp( ext, ".js" ) ) content_type = "application/javascript";
        else if( !strcmp( ext, ".svg" ) ) content_type = "image/svg+xml";
        else if( !strcmp( ext, ".woff" ) ) content_type = "font/woff";
        else if( !strcmp( ext, ".woff2" ) ) content_type = "font/woff2";
        else if( !strcmp( ext, ".wasm" ) ) content_type = "application/wasm";
      }

      char const * cache_control = NULL;
      if( FD_LIKELY( !strncmp( request->path, "/assets", 7 ) ) ) cache_control = "public, max-age=31536000, immutable";
      else if( FD_LIKELY( !strcmp( f->name, "/index.html" ) ) )  cache_control = "no-cache";
      else if( FD_UNLIKELY( !strcmp( f->name, "/version" ) ) )   cache_control = "no-cache";

      const uchar * data = f->data;
      ulong data_len = *(f->data_len);

      int q_zstd = 0;
      int q_gzip = 0;
      if( FD_LIKELY( request->headers.accept_encoding ) ) {
        q_zstd = fd_http_server_accept_encoding_q( request->headers.accept_encoding, "zstd" );
        q_gzip = fd_http_server_accept_encoding_q( request->headers.accept_encoding, "gzip" );
      }

      /* the client's preferred acceptable coding, zstd on a tie; a
         variant that did not shrink is not worth the decode */
      int zstd_ok = q_zstd && f->zstd_data && *(f->zstd_data_len)<data_len;
      int gzip_ok = q_gzip && f->gzip_data && *(f->gzip_data_len)<data_len;
      char const * content_encoding = NULL;
      ulong enc_idx = 0UL;
      if( FD_LIKELY( zstd_ok && (q_zstd>=q_gzip || !gzip_ok) ) ) {
        content_encoding = "zstd";
        data = f->zstd_data;
        data_len = *(f->zstd_data_len);
        enc_idx = 1UL;
      } else if( FD_LIKELY( gzip_ok ) ) {
        content_encoding = "gzip";
        data = f->gzip_data;
        data_len = *(f->gzip_data_len);
        enc_idx = 2UL;
      }

      char const * etag = NULL;
      char const * link = NULL;
      if( FD_LIKELY( !strcmp( f->name, "/index.html" ) ) ) {
        fd_gui_ctx_t * ctx = (fd_gui_ctx_t *)request->ctx;
        etag = ctx->index_html_etag[ enc_idx ];
        link = ctx->index_html_link[ 0 ] ? ctx->index_html_link : NULL;
        if( FD_UNLIKELY( fd_http_server_etag_matches( request->headers.if_none_match, etag ) ) ) {
          return (fd_http_server_response_t){
            .status        = 304,
            .cache_control = cache_control,
            .vary          = "Accept-Encoding",
            .etag          = etag,
            .link          = link,
          };
        }
      }

      return (fd_http_server_response_t){
        .status            = 200,
        .static_body       = data,
        .static_body_len   = data_len,
        .content_type      = content_type,
        .cache_control     = cache_control,
        .content_encoding  = content_encoding,
        .vary              = "Accept-Encoding",
        .etag              = etag,
        .link              = link,
        .upgrade_websocket = 0,
      };
    }
  }

  return (fd_http_server_response_t){
    .status            = 404,
  };
}

static void
gui_ws_open( ulong  conn_id,
             void * _ctx ) {
  fd_gui_ctx_t * ctx = (fd_gui_ctx_t *)_ctx;

  long now = fd_clock_tile_now( ctx->clock );
  fd_gui_peers_ws_open( ctx->peers, conn_id, now );
  fd_gui_ws_open( ctx->gui, conn_id, now );
}

static void
gui_ws_close( ulong  conn_id,
              int    reason,
              void * _ctx ) {
  (void) reason;
  fd_gui_ctx_t * ctx = (fd_gui_ctx_t *)_ctx;
  if( FD_UNLIKELY( ctx->epoch_pending[ conn_id ] ) ) {
    ctx->epoch_pending[ conn_id ] = 0;
    ctx->epoch_pending_cnt--;
  }
  fd_gui_subs_ws_close( ctx->subs, conn_id );
  fd_gui_peers_ws_close( ctx->peers, conn_id );
}

static int
gui_ws_handle_sub( fd_gui_ctx_t * ctx,
                   ulong          ws_conn_id,
                   uchar const *  data,
                   ulong          data_len ) {
  ulong         id        = 0UL; int has_id = 0;
  fd_jtok_str_t topic     = {0};
  fd_jtok_str_t key       = {0};
  char const *  params    = NULL;
  ulong         params_sz = 0UL;

  fd_jtok_t j[1]; fd_jtok_init( j, data, data_len );
  fd_jtok_str_t member;
  fd_jtok_obj_enter( j );
  while( fd_jtok_obj_next( j, &member ) ) {
    if(      fd_jtok_str_eq( &member, "id"     ) ) { fd_jtok_ulong( j, &id ); has_id = 1; }
    else if( fd_jtok_str_eq( &member, "topic"  ) ) fd_jtok_str( j, &topic );
    else if( fd_jtok_str_eq( &member, "key"    ) ) fd_jtok_str( j, &key );
    else if( fd_jtok_str_eq( &member, "params" ) ) {
      if( FD_UNLIKELY( fd_jtok_peek( j )!=FD_JTOK_OBJ ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;
      fd_jtok_raw( j, &params, &params_sz );
    }
  }
  if( FD_UNLIKELY( fd_jtok_fini( j ) || !has_id || !topic.ptr || !key.ptr ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;

  if( FD_LIKELY( !fd_jtok_str_eq( &topic, "subscribe" ) || !fd_jtok_str_eq( &key, "set" ) ) ) {
    return FD_HTTP_SERVER_CONNECTION_CLOSE_UNKNOWN_METHOD;
  }
  if( FD_UNLIKELY( !params ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;

  ulong desired_mask = 0UL;
  int   has_topics   = 0;

  fd_jtok_t jp[1]; fd_jtok_init( jp, params, params_sz );
  fd_jtok_str_t pmem;
  fd_jtok_obj_enter( jp );
  while( fd_jtok_obj_next( jp, &pmem ) ) {
    if( fd_jtok_str_eq( &pmem, "topics" ) ) {
      has_topics = 1;
      if( FD_UNLIKELY( fd_jtok_peek( jp )!=FD_JTOK_ARR ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;
      fd_jtok_arr_enter( jp );
      while( fd_jtok_arr_next( jp ) ) {
        fd_jtok_str_t tstr = {0};
        fd_jtok_str( jp, &tstr );
        if( FD_UNLIKELY( !tstr.ptr ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;
        char tbuf[ 32UL ];
        long tlen = fd_jtok_str_decode( &tstr, tbuf, sizeof(tbuf) );
        if( FD_UNLIKELY( tlen<=0L ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;
        ulong tid = fd_gui_topic_from_str( tbuf, (ulong)tlen );
        if( FD_UNLIKELY( tid==ULONG_MAX ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;
        desired_mask |= (1UL << tid);
      }
    }
  }
  if( FD_UNLIKELY( fd_jtok_fini( jp ) || !has_topics ) ) return FD_HTTP_SERVER_CONNECTION_CLOSE_BAD_REQUEST;

  ulong added_mask   = 0UL;
  ulong removed_mask = 0UL;
  fd_gui_subs_set( ctx->subs, ws_conn_id, desired_mask, &added_mask, &removed_mask );

  for( ulong r = removed_mask; r; r &= r-1UL ) {
    ulong tid = (ulong)fd_ulong_find_lsb( r );
    if( tid==FD_GUI_TOPIC_EPOCH && ctx->epoch_pending[ ws_conn_id ] ) {
      ctx->epoch_pending[ ws_conn_id ] = 0;
      ctx->epoch_pending_cnt--;
    }
    fd_gui_peers_on_topic_unsubscribed( ctx->peers, ws_conn_id, tid );
  }

  fd_gui_printf_sub_set_response( ctx->gui_server, id, desired_mask );
  if( FD_UNLIKELY( fd_http_server_ws_send( ctx->gui_server, ws_conn_id ) ) ) return 0;

  long now = fd_clock_tile_now( ctx->clock );
  for( ulong a = added_mask; a; a &= a-1UL ) {
    ulong tid = (ulong)fd_ulong_find_lsb( a );
    if( FD_UNLIKELY( !fd_gui_subs_is_subscribed( ctx->subs, ws_conn_id, tid ) ) ) break;
    if( tid==FD_GUI_TOPIC_EPOCH ) {
      if( FD_LIKELY( !ctx->epoch_pending[ ws_conn_id ] ) ) {
        ctx->epoch_pending[ ws_conn_id ] = 1;
        ctx->epoch_pending_cnt++;
      }
      continue;
    }
    fd_gui_send_topic_snapshot( ctx->gui, ws_conn_id, tid, now );
    if( FD_UNLIKELY( !fd_gui_subs_is_subscribed( ctx->subs, ws_conn_id, tid ) ) ) break;
    fd_gui_peers_send_topic_snapshot( ctx->peers, ws_conn_id, tid, now );
  }

  return 0;
}

static void
gui_ws_message( ulong         ws_conn_id,
                uchar const * data,
                ulong         data_len,
                void *        _ctx ) {
  fd_gui_ctx_t * ctx = (fd_gui_ctx_t *)_ctx;

  int reason = gui_ws_handle_sub( ctx, ws_conn_id, data, data_len );
  if( FD_LIKELY( reason==FD_HTTP_SERVER_CONNECTION_CLOSE_UNKNOWN_METHOD ) ) reason = fd_gui_ws_message( ctx->gui, ws_conn_id, data, data_len );
  if( FD_UNLIKELY( reason==FD_HTTP_SERVER_CONNECTION_CLOSE_UNKNOWN_METHOD ) ) reason = fd_gui_peers_ws_message( ctx->peers, ws_conn_id, data, data_len );

  if( FD_UNLIKELY( reason<0 ) ) fd_http_server_ws_close( ctx->gui_server, ws_conn_id, reason );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  fd_http_server_params_t http_param = derive_http_params( tile );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gui_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_gui_ctx_t ), sizeof( fd_gui_ctx_t ) );
  FD_TEST( fd_rng_secure( &ctx->seed, sizeof(ctx->seed) ) );
  http_param.treap_seed = ctx->seed;
  fd_http_server_t * _gui = FD_SCRATCH_ALLOC_APPEND( l, fd_http_server_align(), fd_http_server_footprint( http_param ) );
                     FD_SCRATCH_ALLOC_APPEND( l, fd_gui_peers_align(),    fd_gui_peers_footprint( http_param.max_ws_connection_cnt ) );
                     FD_SCRATCH_ALLOC_APPEND( l, fd_gui_align(),          fd_gui_footprint( tile->gui.tile_cnt, tile->gui.max_live_slots, tile->gui.max_txn_per_slot ) );
  void * _db       = FD_SCRATCH_ALLOC_APPEND( l, fd_gui_store_align(),       fd_gui_hist_store_footprint( tile->gui.db_size_gib<<30, tile->gui.tile_cnt ) );

  fd_http_server_callbacks_t gui_callbacks = {
    .request    = gui_http_request,
    .ws_open    = gui_ws_open,
    .ws_close   = gui_ws_close,
    .ws_message = gui_ws_message,
  };
  ctx->gui_server = fd_http_server_join( fd_http_server_new( _gui, http_param, gui_callbacks, ctx ) );

  ctx->waker_client_idx = tile->waker_client_idx;
  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  fd_http_server_listen( ctx->gui_server, FD_WAKER_INNER_FD( ctx->waker_client_idx ), tile->gui.listen_addr, tile->gui.listen_port );

  FD_LOG_NOTICE(( "gui server listening at %shttp://" FD_IP4_ADDR_FMT ":%u%s", fd_log_style_bold(), FD_IP4_ADDR_FMT_ARGS( tile->gui.listen_addr ), tile->gui.listen_port, fd_log_style_normal() ));

  ctx->db = fd_gui_store_join( fd_gui_hist_store_new( _db, tile->gui.gui_database_path, tile->gui.db_size_gib<<30, tile->gui.tile_cnt, ctx->seed ) );
  if( FD_UNLIKELY( !ctx->db ) ) FD_LOG_ERR(( "fd_gui_hist_store_new(%s) failed; gui tile cannot start", tile->gui.gui_database_path ));

  if( FD_UNLIKELY( !strcmp( tile->gui.identity_key_path, "" ) ) )
    FD_LOG_ERR(( "identity_key_path not set" ));

  ctx->identity_key = fd_keyload_load( tile->gui.identity_key_path, /* pubkey only: */ 1 );

  if( FD_UNLIKELY( !strcmp( tile->gui.vote_key_path, "" ) ) ) {
    ctx->has_vote_key = 0;
  } else {
    ctx->has_vote_key = 1;
    if( FD_UNLIKELY( !fd_base58_decode_32( tile->gui.vote_key_path, (uchar *)ctx->vote_key->uc ) ) ) {
      const uchar * vote_key = fd_keyload_load( tile->gui.vote_key_path, /* pubkey only: */ 1 );
      fd_memcpy( (uchar *)ctx->vote_key->uc, vote_key, 32UL );
    }
  }
}

static int
index_html_refs( fd_http_static_file_t const * html,
                 char const *                  name ) {
  ulong name_len = strlen( name );
  if( FD_UNLIKELY( name_len>*(html->data_len) ) ) return 0;
  for( ulong i=0UL; i<=*(html->data_len)-name_len; i++ ) if( FD_UNLIKELY( !memcmp( html->data+i, name, name_len ) ) ) return 1;
  return 0;
}

/* One ETag per index.html representation (plain, zstd, gzip).  Returns
   the index.html static file. */

static fd_http_static_file_t const *
index_html_etag_init( fd_gui_ctx_t * ctx ) {
  fd_http_static_file_t const * index_html = NULL;
  for( fd_http_static_file_t const * f = STATIC_FILES; f->name; f++ ) {
    if( FD_UNLIKELY( !strcmp( f->name, "/index.html" ) ) ) index_html = f;
  }
  FD_TEST( index_html );

  fd_http_static_file_t const * f = index_html;
  uchar hash[ 32 ];
  uchar const * rep_data[ 3 ]     = { f->data,     f->zstd_data,     f->gzip_data     };
  ulong const * rep_data_len[ 3 ] = { f->data_len, f->zstd_data_len, f->gzip_data_len };
  for( ulong e=0UL; e<3UL; e++ ) {
    ctx->index_html_etag[ e ][ 0 ] = '\0';
    if( FD_UNLIKELY( !rep_data[ e ] ) ) continue;
    fd_sha256_hash( rep_data[ e ], *(rep_data_len[ e ]), hash );
    char b64[ FD_BASE64_ENC_SZ( 9UL )+1UL ];
    b64[ fd_base64_encode( b64, hash, 9UL ) ] = '\0';
    FD_TEST( fd_cstr_printf_check( ctx->index_html_etag[ e ], sizeof(ctx->index_html_etag[ e ]), NULL, "\"%s\"", b64 ) );
  }
  return index_html;
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  fd_http_server_params_t http_param = derive_http_params( tile );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gui_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_gui_ctx_t ), sizeof( fd_gui_ctx_t )                                    );
                       FD_SCRATCH_ALLOC_APPEND( l, fd_http_server_align(),  fd_http_server_footprint( http_param )                    );
  void * _peers        = FD_SCRATCH_ALLOC_APPEND( l, fd_gui_peers_align(),    fd_gui_peers_footprint( http_param.max_ws_connection_cnt) );
  void * _gui          = FD_SCRATCH_ALLOC_APPEND( l, fd_gui_align(),          fd_gui_footprint( tile->gui.tile_cnt, tile->gui.max_live_slots, tile->gui.max_txn_per_slot ) );
                         FD_SCRATCH_ALLOC_APPEND( l, fd_gui_store_align(),    fd_gui_hist_store_footprint( tile->gui.db_size_gib<<30, tile->gui.tile_cnt ) );
  void * _subs         = FD_SCRATCH_ALLOC_APPEND( l, fd_gui_subs_align(),     fd_gui_subs_footprint( http_param.max_ws_connection_cnt ) );
  int * _epoch_pending = FD_SCRATCH_ALLOC_APPEND( l, alignof( int ),          http_param.max_ws_connection_cnt*sizeof( int ) );

  fd_http_static_file_t const * index_html = index_html_etag_init( ctx );

  char const * preload_js     = NULL;
  char const * preload_css    = NULL;
  char const * preload_worker = NULL;
  char const * preload_wasm   = NULL;
  char const * split_js[ 16 ];
  ulong        split_js_cnt   = 0UL;
  for( fd_http_static_file_t const * f = STATIC_FILES; f->name; f++ ) {
    char const * ext = strrchr( f->name, '.' );
    if( FD_UNLIKELY( !ext ) ) continue;
    if( FD_UNLIKELY( !strncmp( f->name, "/assets/index-", 14UL ) ) ) {
      if( !strcmp( ext, ".js" ) ) {
        if( FD_UNLIKELY( index_html_refs( index_html, f->name ) ) )                              preload_js = f->name;
        else if( FD_LIKELY( split_js_cnt<sizeof(split_js)/sizeof(split_js[ 0 ]) ) )              split_js[ split_js_cnt++ ] = f->name;
      }
      else if( !strcmp( ext, ".css" ) && index_html_refs( index_html, f->name ) )                preload_css = f->name;
    }
    else if( FD_UNLIKELY( !strncmp( f->name, "/assets/wsWorker-", 17UL ) && !strcmp( ext, ".js"   ) ) ) preload_worker = f->name;
    else if( FD_UNLIKELY( !strncmp( f->name, "/assets/zstd-dec-", 17UL ) && !strcmp( ext, ".wasm" ) ) ) preload_wasm   = f->name;
    else if( FD_UNLIKELY( !strncmp( f->name, "/assets/UplotReact-", 19UL ) && !strcmp( ext, ".js" ) &&
                          split_js_cnt<sizeof(split_js)/sizeof(split_js[ 0 ]) ) )                split_js[ split_js_cnt++ ] = f->name;
  }

  ctx->index_html_link[ 0 ] = '\0';
  ulong off = 0UL, sz;
  if( FD_LIKELY( preload_js ) ) {
    FD_TEST( fd_cstr_printf_check( ctx->index_html_link+off, sizeof(ctx->index_html_link)-off, &sz, "%s<%s>; rel=modulepreload", off ? ", " : "", preload_js ) );
    off += sz;
  }
  if( FD_LIKELY( preload_css ) ) {
    FD_TEST( fd_cstr_printf_check( ctx->index_html_link+off, sizeof(ctx->index_html_link)-off, &sz, "%s<%s>; rel=preload; as=style; crossorigin", off ? ", " : "", preload_css ) );
    off += sz;
  }
  if( FD_LIKELY( preload_worker ) ) {
    FD_TEST( fd_cstr_printf_check( ctx->index_html_link+off, sizeof(ctx->index_html_link)-off, &sz, "%s<%s>; rel=preload; as=worker", off ? ", " : "", preload_worker ) );
    off += sz;
  }
  if( FD_LIKELY( preload_wasm ) ) {
    FD_TEST( fd_cstr_printf_check( ctx->index_html_link+off, sizeof(ctx->index_html_link)-off, &sz, "%s<%s>; rel=preload; as=fetch; crossorigin", off ? ", " : "", preload_wasm ) );
    off += sz;
  }
  for( ulong i=0UL; i<split_js_cnt; i++ ) {
    FD_TEST( fd_cstr_printf_check( ctx->index_html_link+off, sizeof(ctx->index_html_link)-off, &sz, "%s<%s>; rel=modulepreload", off ? ", " : "", split_js[ i ] ) );
    off += sz;
  }

  ctx->snapshots_enabled = ULONG_MAX!=fd_topo_find_tile( topo, "snapct", 0UL );

  fd_clock_tile_init( ctx->clock );

  ctx->topo = topo;
  ctx->peers = fd_gui_peers_join( fd_gui_peers_new( _peers, ctx->gui_server, ctx->topo, http_param.max_ws_connection_cnt, tile->gui.wfs_bank_hash, ctx->seed, fd_clock_tile_now( ctx->clock ) ) );
  /* The gui only reads partition stats from the accdb shmem; it never
     reads account data from disk, so it does not join the accdb fd. */
  fd_accdb_shmem_t * accdb_shmem = NULL;
  if( FD_LIKELY( tile->gui.accdb_obj_id!=ULONG_MAX ) ) {
    void * accdb_shmem_raw = fd_topo_obj_laddr( topo, tile->gui.accdb_obj_id );
    FD_TEST( accdb_shmem_raw );
    accdb_shmem = fd_accdb_shmem_join( accdb_shmem_raw );
    FD_TEST( accdb_shmem );
  }
  ctx->gui   = fd_gui_join( fd_gui_new( _gui, ctx->gui_server, fd_version_cstr, tile->gui.cluster, ctx->identity_key, ctx->has_vote_key, ctx->vote_key->uc, tile->gui.max_live_slots, tile->gui.max_txn_per_slot, ctx->snapshots_enabled, tile->gui.is_voting, tile->gui.schedule_strategy, tile->gui.wfs_bank_hash, tile->gui.expected_shred_version, tile->gui.wfs_slot, tile->gui.accounts_database_path, tile->gui.gui_database_path, ctx->db, ctx->topo, accdb_shmem, fd_clock_tile_now( ctx->clock ) ) );
  FD_TEST( ctx->gui );
  FD_TEST( ctx->db );

  ctx->subs = fd_gui_subs_join( fd_gui_subs_new( _subs, http_param.max_ws_connection_cnt ) );
  FD_TEST( ctx->subs );
  ctx->gui->subs   = ctx->subs;
  ctx->peers->subs = ctx->subs;
  if( FD_LIKELY( ctx->identity_key ) ) fd_gui_peers_set_identity( ctx->peers, ctx->identity_key );

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );

  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  ctx->waker_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->waker_fseq_obj_id ) );
  FD_TEST( ctx->waker_fseq );

  ctx->last_ws_upgrade_nanos = LONG_MIN/2L;
  ctx->max_ws_conn_cnt   = http_param.max_ws_connection_cnt;
  ctx->epoch_pending     = _epoch_pending;
  ctx->epoch_pending_cnt = 0UL;
  ctx->serve_ticks       = (long)( fd_tempo_tick_per_ns( NULL )*(double)FD_GUI_SERVE_INTERVAL_NS );
  ctx->serve_due_ticks   = 0L;
  memset( ctx->epoch_pending, 0, ctx->max_ws_conn_cnt*sizeof( int ) );
  deadline_update( ctx, fd_clock_tile_now( ctx->clock ) );
  FD_TEST( tile->in_cnt<=sizeof(ctx->in)/sizeof(ctx->in[0]) );

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    if( FD_LIKELY( !strcmp( link->name, "pack_execle"  ) ) ) ctx->in_kind[ i ] = IN_KIND_PACK_EXECLE;
    else if( FD_LIKELY( !strcmp( link->name, "pack_poh"     ) ) ) ctx->in_kind[ i ] = IN_KIND_PACK_POH;
    else if( FD_LIKELY( !strcmp( link->name, "execle_poh"   ) ) ) ctx->in_kind[ i ] = IN_KIND_EXECLE_POH;
    else if( FD_LIKELY( !strcmp( link->name, "shred_out"    ) ) ) ctx->in_kind[ i ] = IN_KIND_SHRED_OUT;
    else if( FD_LIKELY( !strcmp( link->name, "gossvf_gui"   ) ) ) ctx->in_kind[ i ] = IN_KIND_GOSSVF_GUI;
    else if( FD_LIKELY( !strcmp( link->name, "gossip_gui"    ) ) ) ctx->in_kind[ i ] = IN_KIND_GOSSIP_GUI;
    else if( FD_LIKELY( !strcmp( link->name, "gossip_ciseen" ) ) ) ctx->in_kind[ i ] = IN_KIND_GOSSIP_OUT;
    else if( FD_LIKELY( !strcmp( link->name, "snapct_gui"    ) ) ) ctx->in_kind[ i ] = IN_KIND_SNAPCT;
    else if( FD_LIKELY( !strcmp( link->name, "repair_net"    ) ) ) ctx->in_kind[ i ] = IN_KIND_REPAIR_NET;
    else if( FD_LIKELY( !strcmp( link->name, "replay_out"    ) ) ) ctx->in_kind[ i ] = IN_KIND_REPLAY_OUT;
    else if( FD_LIKELY( !strcmp( link->name, "replay_epoch"  ) ) ) ctx->in_kind[ i ] = IN_KIND_EPOCH;
    else if( FD_LIKELY( !strcmp( link->name, "genesi_out"    ) ) ) ctx->in_kind[ i ] = IN_KIND_GENESI_OUT;
    else if( FD_LIKELY( !strcmp( link->name, "snapin_gui"    ) ) ) ctx->in_kind[ i ] = IN_KIND_SNAPIN;
    else if( FD_LIKELY( !strcmp( link->name, "snapin_manif"  ) ) ) ctx->in_kind[ i ] = IN_KIND_SNAPIN_MANIF;
    else if( FD_LIKELY( !strcmp( link->name, "snapsv_out"    ) ) ) ctx->in_kind[ i ] = IN_KIND_SNAPSV_OUT;
    else if( FD_LIKELY( !strcmp( link->name, "execrp_replay" ) ) ) ctx->in_kind[ i ] = IN_KIND_EXECRP_REPLAY;
    else if( FD_LIKELY( !strcmp( link->name, "bundle_status"  ) ) ) ctx->in_kind[ i ] = IN_KIND_BUNDLE;
    else if( FD_LIKELY( !strcmp( link->name, "diag_gui"       ) ) ) ctx->in_kind[ i ] = IN_KIND_DIAG;
    else if( FD_LIKELY( !strcmp( link->name, "votor_out"      ) ) ) ctx->in_kind[ i ] = IN_KIND_VOTOR_OUT;
    else if( FD_LIKELY( !strcmp( link->name, "votor_gui"      ) ) ) ctx->in_kind[ i ] = IN_KIND_VOTOR_GUI;
    else FD_LOG_ERR(( "gui tile has unexpected input link %lu %s", i, link->name ));

    if( FD_LIKELY( !strcmp( link->name, "execle_poh" ) ) ) {
      ulong producer = fd_topo_find_link_producer( topo, &topo->links[ tile->in_link_id[ i ] ] );
      ctx->in_bank_idx[ i ] = topo->tiles[ producer ].kind_id;
    }

    ctx->in[ i ].mem    = link_wksp->wksp;
    ctx->in[ i ].mtu    = link->mtu;
    ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, link->dcache );
    ctx->in[ i ].wmark  = fd_dcache_compact_wmark ( ctx->in[ i ].mem, link->dcache, link->mtu );
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gui_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_gui_ctx_t ), sizeof( fd_gui_ctx_t ) );

  uint epoll_inner_fd = (uint)FD_WAKER_INNER_FD( tile->waker_client_idx );
  uint epoll_outer_fd = (uint)FD_WAKER_OUTER_FD;

  populate_sock_filter_policy_fd_gui_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)fd_http_server_fd( ctx->gui_server ), (uint)fd_gui_store_fd( ctx->db ), epoll_inner_fd, epoll_outer_fd );
  return sock_filter_policy_fd_gui_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gui_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_gui_ctx_t ), sizeof( fd_gui_ctx_t ) );

  if( FD_UNLIKELY( out_fds_cnt<6UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = fd_http_server_fd( ctx->gui_server ); /* gui listen socket */
  out_fds[ out_cnt++ ] = fd_gui_store_fd( ctx->db ); /* historical store data file */
  out_fds[ out_cnt++ ] = FD_WAKER_OUTER_FD;                             /* waker outer epoll fd (rearm) */
  out_fds[ out_cnt++ ] = FD_WAKER_INNER_FD( tile->waker_client_idx );   /* waker inner epoll fd */
  return out_cnt;
}

static ulong
rlimit_file_cnt( fd_topo_t const *      topo FD_PARAM_UNUSED,
                 fd_topo_tile_t const * tile ) {
  /* pipefd, socket, stderr, logfile, guidb, and one spare for new accept() connections */
  ulong base = 6UL;
  return base + tile->gui.max_http_connections + tile->gui.max_websocket_connections;
}

#define STEM_BURST (2UL)

/* See explanation in fd_pack */
#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_gui_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_gui_ctx_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_RETURNABLE_FRAG     returnable_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../../disco/stem/fd_stem.c"

#ifndef FD_TILE_TEST
fd_topo_run_tile_t fd_tile_gui = {
  .name                     = "gui",
  .rlimit_file_cnt_fn       = rlimit_file_cnt,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
#endif
