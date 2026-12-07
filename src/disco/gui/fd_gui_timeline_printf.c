#include "fd_gui_printf_private.h"
#include "fd_gui_hist.h"

static void
fd_gui_timeline_limit( fd_gui_t *   gui,
                       char const * key,
                       ulong        id ) {
  if( FD_UNLIKELY( gui->chunk.mode ) ) {
    gui->chunk.limit = 1;
    return;
  }
  jsonp_open_envelope( gui->http, "timeline", key );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "error" );
  jsonp_string( gui->http, "code", "result_limit_exceeded" );
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
}

static int
fd_gui_timeline_bounds_max( fd_gui_t * gui,
                            int        dbi,
                            long       hi_max ) {
  long lo;
  long hi;
  int have = fd_gui_event_bounds( gui, dbi, &lo, &hi );
  if( have ) hi = fd_long_min( hi, hi_max );
  if( have && hi>lo ) {
    jsonp_long_as_str( gui->http, "available_start_ns", lo );
    jsonp_long_as_str( gui->http, "available_end_ns", hi );
  } else {
    jsonp_null( gui->http, "available_start_ns" );
    jsonp_null( gui->http, "available_end_ns" );
  }
  return have && hi>lo;
}

static int
fd_gui_timeline_bounds( fd_gui_t * gui,
                        int        dbi ) {
  return fd_gui_timeline_bounds_max( gui, dbi, LONG_MAX );
}

static void
fd_gui_timeline_open( fd_gui_t *   gui,
                      char const * key,
                      ulong        id,
                      char const * granularity,
                      int          dbi,
                      long         start,
                      long         end ) {
  if( gui->chunk.mode ) {
    jsonp_open_object( gui->http, NULL );
    jsonp_long_as_str( gui->http, "chunk_ts", start );
    jsonp_long_as_str( gui->http, "chunk_dur", end-start );
    return;
  }
  jsonp_open_envelope( gui->http, "timeline", key );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  if( granularity ) jsonp_string( gui->http, "granularity", granularity );
  fd_gui_timeline_bounds( gui, dbi );
  jsonp_open_array( gui->http, "chunks" );
  jsonp_open_object( gui->http, NULL );
  jsonp_long_as_str( gui->http, "chunk_ts", start );
  jsonp_long_as_str( gui->http, "chunk_dur", end-start );
}

static void
fd_gui_timeline_close( fd_gui_t * gui ) {
  jsonp_close_object( gui->http );
  if( gui->chunk.mode ) {
    jsonp_strip_trailing_comma( gui->http );
    return;
  }
  jsonp_close_array( gui->http );
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
}

/* fd_gui_timeline_day_bounds returns the span of live day records.
   Returns 1 and sets *start / *end if any are available, else 0. */

static int
fd_gui_timeline_day_bounds( fd_gui_t * gui,
                            long *     start,
                            long *     end ) {
  long first, last;
  if( FD_UNLIKELY( !gui->db || !gui->hist ||
                   !fd_gui_store_ts_live_timestamp_bounds( gui->db, FD_GUI_HIST_TIMELINE_DAY, &first, &last ) ||
                   first<FD_GUI_TIMELINE_DAY_NS ) ) return 0;

  *start = first-FD_GUI_TIMELINE_DAY_NS;
  *end   = last;
  return 1;
}

static int
fd_gui_timeline_query_events( fd_gui_t * gui,
                              long       start,
                              long       end,
                              ulong      id,
                              int        fec ) {
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  fd_gui_shred_event_t * events = gui->timeline_scratch.events;
  ulong n              = 0UL;
  ulong reference_slot = ULONG_MAX;
  long  reference_ts   = LONG_MAX;
  int   limit          = 0;
  fd_gui_chunk_run_t const * run = &gui->chunk_run;
  if( run->active && end-start==FD_GUI_CHUNK_NS && !(start%FD_GUI_CHUNK_NS) &&
      (ulong)(start/FD_GUI_CHUNK_NS)>=run->k0 && (ulong)(start/FD_GUI_CHUNK_NS)<run->k1 ) {
    ulong i = (ulong)(start/FD_GUI_CHUNK_NS)-run->k0;
    n = run->ev_off[ i+1UL ]-run->ev_off[ i ];
    if( FD_UNLIKELY( n>FD_GUI_TIMELINE_QUERY_SHRED_MAX ) ) {
      limit = 1;
    } else if( n ) {
      fd_memcpy( events, run->ev+run->ev_off[ i ], n*sizeof(fd_gui_shred_event_t) );
    }
  } else {
    fd_gui_shred_event_iter_t it;
    if( fec ) fd_gui_fec_event_iter_begin( gui, &it, start, end );
    else      fd_gui_shred_event_hist_iter_begin( gui, &it, start, end );
    /* Rare duplicate slot-complete markers are acceptable for
       monitoring; return each recorded event in the requested window. */
    while( fd_gui_shred_event_iter_next( &it ) ) {
      if( FD_UNLIKELY( n==FD_GUI_TIMELINE_QUERY_SHRED_MAX ) ) {
        limit = 1;
        break;
      }
      events[ n++ ] = it.event;
    }
    fd_gui_shred_event_iter_end( &it );
  }
  if( FD_UNLIKELY( limit ) ) {
    fd_gui_timeline_limit( gui, "query_shreds", id );
    goto done;
  }
  for( ulong i=0UL; i<n; i++ ) {
    reference_slot = fd_ulong_min( reference_slot, events[ i ].slot );
    reference_ts   = fd_long_min( reference_ts, events[ i ].event_time_ns );
  }
  fd_gui_timeline_open( gui, "query_shreds", id, fec ? "fec" : "shred", fec ? FD_GUI_HIST_FEC_EVENTS : FD_GUI_HIST_SHRED_EVENTS, start, end );
  if( n ) {
    jsonp_ulong( gui->http, "reference_slot", reference_slot );
    jsonp_long_as_str( gui->http, "reference_ts", reference_ts );
  } else {
    jsonp_null( gui->http, "reference_slot" );
    jsonp_null( gui->http, "reference_ts" );
  }
  jsonp_open_array( gui->http, "slot_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, events[ i ].slot-reference_slot );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "idx" );
  for( ulong i=0UL; i<n; i++ ) {
    if( events[ i ].idx==USHORT_MAX ) jsonp_null( gui->http, NULL );
    else jsonp_ulong( gui->http, NULL, events[ i ].idx );
  }
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "event" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, events[ i ].event );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "event_ts_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_long_as_str( gui->http, NULL, events[ i ].event_time_ns-reference_ts );
  jsonp_close_array( gui->http );
  fd_gui_timeline_close( gui );
 done:
  return 0;
}

int
fd_gui_printf_timeline_query_shreds( fd_gui_t * gui,
                                     long       start,
                                     long       end,
                                     ulong      id ) {
  return fd_gui_timeline_query_events( gui, start, end, id, 0 );
}

int
fd_gui_printf_timeline_query_fec_events( fd_gui_t * gui,
                                         long       start,
                                         long       end,
                                         ulong      id ) {
  return fd_gui_timeline_query_events( gui, start, end, id, 1 );
}

typedef fd_gui_store_replay_txn_t const * fd_gui_timeline_txn_ptr_t;
#define SORT_NAME fd_gui_timeline_txn_sort
#define SORT_KEY_T fd_gui_timeline_txn_ptr_t
#define SORT_BEFORE(a,b) (((a)->slot<(b)->slot) || (((a)->slot==(b)->slot) && ((a)->txn_idx<(b)->txn_idx)))
#include "../../util/tmpl/fd_sort.c"
typedef fd_gui_store_replay_txn_batch_t const * fd_gui_timeline_txn_batch_ptr_t;
#define SORT_NAME fd_gui_timeline_txn_batch_sort
#define SORT_KEY_T fd_gui_timeline_txn_batch_ptr_t
#define SORT_BEFORE(a,b) (((a)->slot<(b)->slot) || (((a)->slot==(b)->slot) && ((a)->batch_idx<(b)->batch_idx)))
#include "../../util/tmpl/fd_sort.c"
#define SORT_NAME fd_gui_timeline_state_sort
#define SORT_KEY_T fd_gui_timeline_state_entry_t
#define SORT_BEFORE(a,b) (((a).pos<(b).pos) || (((a).pos==(b).pos) && ((a).lo<(b).lo)))
#include "../../util/tmpl/fd_sort.c"

static int
fd_gui_timeline_scan( fd_gui_t *           gui,
                      fd_gui_hist_iter_t * it,
                      int                  dbi,
                      long                 start,
                      long                 end ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return -1;
  /* Rows are inserted after their timestamps, so only the upper bound
     needs a margin.  shortcut: a row inserted more than
     FD_GUI_TIMELINE_SCAN_MARGIN_NS after the window ends is missed.
     Votes carry the votor's clock, so allow for skew below too. */
  int  votor = dbi==FD_GUI_HIST_VOTES || dbi==FD_GUI_HIST_VOTE_EVENTS || dbi==FD_GUI_HIST_VOTE_BATCH;
  long lo    = votor ? fd_long_sat_sub( start, FD_GUI_TIMELINE_SCAN_MARGIN_NS ) : start;
  long hi    = fd_long_sat_add( end-1L, FD_GUI_TIMELINE_SCAN_MARGIN_NS );
  return fd_gui_hist_range_begin( gui, it, dbi, fd_long_max( LONG_MIN+1L, lo ), fd_long_min( LONG_MAX-1L, hi ), NULL, NULL );
}

struct fd_gui_timeline_rows {
  void const *         rec;
  void const * const * run;
  ulong                run_i;
  ulong                run_n;
  fd_gui_hist_iter_t   it;
};
typedef struct fd_gui_timeline_rows fd_gui_timeline_rows_t;

static int
fd_gui_timeline_rows_begin( fd_gui_t *               gui,
                            fd_gui_timeline_rows_t * r,
                            int                      dbi,
                            long                     start,
                            long                     end ) {
  r->rec   = NULL;
  r->run   = NULL;
  r->run_i = 0UL;
  r->run_n = 0UL;
  fd_gui_chunk_run_t const * run = &gui->chunk_run;
  if( run->active && end-start==FD_GUI_CHUNK_NS && !(start%FD_GUI_CHUNK_NS) ) {
    ulong k = (ulong)(start/FD_GUI_CHUNK_NS);
    if( k>=run->k0 && k<run->k1 ) {
      for( ulong s=0UL; s<FD_GUI_CHUNK_RUN_SETS; s++ ) {
        if( run->dbi[ s ]!=dbi ) continue;
        ulong const * off = run->off[ s ];
        r->run   = run->rows + off[ k-run->k0 ];
        r->run_n = off[ k-run->k0+1UL ] - off[ k-run->k0 ];
        return 0;
      }
    }
  }
  return fd_gui_timeline_scan( gui, &r->it, dbi, start, end );
}

static int
fd_gui_timeline_rows_next( fd_gui_timeline_rows_t * r ) {
  if( r->run ) {
    if( r->run_i==r->run_n ) return 0;
    r->rec = r->run[ r->run_i++ ];
    return 1;
  }
  if( !fd_gui_hist_range_next( &r->it ) ) return 0;
  r->rec = r->it.rec;
  return 1;
}

static void
fd_gui_timeline_rows_end( fd_gui_timeline_rows_t * r ) {
  if( !r->run ) fd_gui_hist_range_end( &r->it );
}

int
fd_gui_printf_timeline_query_txn_meta( fd_gui_t * gui,
                                       long       start,
                                       long       end,
                                       ulong      id ) {
  char const * key = "query_txn_meta";
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  fd_gui_timeline_txn_ptr_t * txns = gui->timeline_scratch.txns;
  ulong n       = 0UL;
  ulong refslot = ULONG_MAX;
  long  refts   = LONG_MAX;
  int   rc      = 0;
  int   limit   = 0;
  if( gui->db && gui->hist ) {
    fd_gui_timeline_rows_t it;
    rc = fd_gui_timeline_rows_begin( gui, &it, FD_GUI_HIST_REPLAY_TXN, start, end );
    if( FD_UNLIKELY( rc ) ) goto done;
    while( fd_gui_timeline_rows_next( &it ) ) {
      fd_gui_store_replay_txn_t const * t = it.rec;
      if( t->completion_time_ns<start || t->completion_time_ns>=end ) continue;
      if( FD_UNLIKELY( n==FD_GUI_TIMELINE_QUERY_TXN_MAX ) ) {
        limit = 1;
        break;
      }
      txns[ n++ ] = t;
      refslot = fd_ulong_min( refslot, t->slot );
      long const stage[ 7 ] = { t->sigverify_start_ns, t->sigverify_end_ns, t->load_start_ns, t->check_start_ns,
                                t->exec_start_ns, t->commit_start_ns, t->commit_end_ns };
      for( ulong i=0UL; i<7UL; i++ ) if( stage[ i ]!=LONG_MAX ) refts = fd_long_min( refts, stage[ i ] );
    }
    fd_gui_timeline_rows_end( &it );
  }
  if( FD_UNLIKELY( limit ) ) {
    fd_gui_timeline_limit( gui, key, id );
    goto done;
  }
  fd_gui_timeline_txn_sort_inplace( txns, n );
  fd_gui_timeline_open( gui, key, id, NULL, FD_GUI_HIST_REPLAY_TXN, start, end );
  if( n ) jsonp_ulong( gui->http, "reference_slot", refslot );
  else jsonp_null( gui->http, "reference_slot" );
  if( refts!=LONG_MAX ) jsonp_long_as_str( gui->http, "reference_ts", refts );
  else jsonp_null( gui->http, "reference_ts" );
#define ARRAY(name,printer,value) do { \
  jsonp_open_array( gui->http, name ); \
  for( ulong i=0UL; i<n; i++ ) printer( gui->http, NULL, (value) ); \
  jsonp_close_array( gui->http ); \
} while(0)
#define NULLABLE_ARRAY(name,field,null) do { \
  jsonp_open_array( gui->http, name ); \
  for( ulong i=0UL; i<n; i++ ) { \
    if( txns[ i ]->field==(null) ) jsonp_null( gui->http, NULL ); \
    else jsonp_ulong( gui->http, NULL, txns[ i ]->field ); \
  } \
  jsonp_close_array( gui->http ); \
} while(0)
  ARRAY( "slot_delta", jsonp_ulong, txns[ i ]->slot-refslot );
  ARRAY( "txn_idx", jsonp_ulong, txns[ i ]->txn_idx );
  ARRAY( "txn_exec_idx", jsonp_ulong, txns[ i ]->txn_exec_idx );
  NULLABLE_ARRAY( "txn_sigverify_exec_idx", txn_sigverify_exec_idx, ULONG_MAX );
  NULLABLE_ARRAY( "txn_start_shred_idx", txn_start_shred_idx, UINT_MAX );
  NULLABLE_ARRAY( "txn_end_shred_idx", txn_end_shred_idx, UINT_MAX );
  jsonp_open_array( gui->http, "txn_signature" );
  for( ulong i=0UL; i<n; i++ ) {
    FD_BASE58_ENCODE_64_BYTES( txns[ i ]->signature, sig );
    jsonp_string( gui->http, NULL, sig );
  }
  jsonp_close_array( gui->http );
  NULLABLE_ARRAY( "txn_compute_units_requested", compute_units_requested, 0U );
  ARRAY( "txn_compute_units_consumed", jsonp_ulong, txns[ i ]->compute_units_consumed );
  ARRAY( "txn_transaction_fee", jsonp_ulong_as_str, txns[ i ]->transaction_fee );
  ARRAY( "txn_priority_fee", jsonp_ulong_as_str, txns[ i ]->priority_fee );
  ARRAY( "txn_tips", jsonp_ulong_as_str, txns[ i ]->tips );
  ARRAY( "txn_is_fees_only", jsonp_bool, txns[ i ]->is_fees_only );
  ARRAY( "txn_load_start_ts_delta", jsonp_long_as_str, fd_long_sat_sub( txns[ i ]->load_start_ns, refts ) );
  ARRAY( "txn_commit_end_ts_delta", jsonp_long_as_str, fd_long_sat_sub( txns[ i ]->commit_end_ns, refts ) );
  ARRAY( "txn_error_code", jsonp_ulong, txns[ i ]->error_code );
#undef NULLABLE_ARRAY
#undef ARRAY
  fd_gui_timeline_close( gui );
 done:
  return rc;
}

static int
fd_gui_timeline_revenue_row( void const * r,
                             int          batch,
                             ulong *      slot,
                             ulong *      exec_idx,
                             long *       start,
                             long *       end,
                             ulong        fees[ 3 ],
                             ulong *      cnt ) {
  if( batch ) {
    fd_gui_store_replay_txn_batch_t const * b = r;
    if( !b->exec_txn_cnt ) return 0;
    *slot = b->slot; *exec_idx = b->txn_exec_idx; *start = b->load_start_ns; *end = b->completion_time_ns;
    fees[ 0 ] = b->txn_fees; fees[ 1 ] = b->prio_fees; fees[ 2 ] = b->tips;
    *cnt = b->exec_txn_cnt;
  } else {
    fd_gui_store_replay_txn_t const * t = r;
    *slot = t->slot; *exec_idx = t->txn_exec_idx; *start = t->load_start_ns; *end = t->completion_time_ns;
    fd_gui_store_replay_txn_revenue( t, &fees[ 0 ], &fees[ 1 ], &fees[ 2 ] );
    *cnt = 1UL;
  }
  return (fees[ 0 ] || fees[ 1 ] || fees[ 2 ]) && *start!=LONG_MAX && *end>*start;
}

int
fd_gui_printf_timeline_query_revenue( fd_gui_t * gui,
                                      long       start,
                                      long       end,
                                      ulong      id,
                                      int        batch ) {
  char const * key = "query_revenue";
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  fd_gui_timeline_txn_ptr_t *       txns    = gui->timeline_scratch.txns;
  fd_gui_timeline_txn_batch_ptr_t * batches = gui->timeline_scratch.txn_batches;
  int           dbi     = batch ? FD_GUI_HIST_REPLAY_TXN_BATCH : FD_GUI_HIST_REPLAY_TXN;
  ulong         n       = 0UL;
  ulong         refslot = ULONG_MAX;
  long          refts   = LONG_MAX;
  int           rc      = 0;
  int           limit   = 0;
  if( gui->db && gui->hist ) {
    fd_gui_timeline_rows_t it;
    rc = fd_gui_timeline_rows_begin( gui, &it, dbi, start, end );
    if( FD_UNLIKELY( rc ) ) goto done;
    while( fd_gui_timeline_rows_next( &it ) ) {
      ulong slot, exec_idx, fees[ 3 ], cnt;
      long  lo, hi;
      if( !fd_gui_timeline_revenue_row( it.rec, batch, &slot, &exec_idx, &lo, &hi, fees, &cnt ) ) continue;
      /* Each row belongs to the window holding its end, so adjacent
         windows never repeat a row. */
      if( hi<start || hi>=end ) continue;
      if( FD_UNLIKELY( n==FD_GUI_TIMELINE_QUERY_TXN_MAX ) ) {
        limit = 1;
        break;
      }
      if( batch ) batches[ n++ ] = it.rec;
      else        txns   [ n++ ] = it.rec;
      refslot = fd_ulong_min( refslot, slot );
      refts   = fd_long_min( refts, lo );
    }
    fd_gui_timeline_rows_end( &it );
  }
  if( FD_UNLIKELY( limit ) ) {
    fd_gui_timeline_limit( gui, key, id );
    goto done;
  }
  if( batch ) fd_gui_timeline_txn_batch_sort_inplace( batches, n );
  else        fd_gui_timeline_txn_sort_inplace( txns, n );
  fd_gui_timeline_open( gui, key, id, batch ? "txn_batch" : "txn", dbi, start, end );
  if( n ) {
    jsonp_ulong( gui->http, "reference_slot", refslot );
    jsonp_long_as_str( gui->http, "reference_ts", refts );
  } else {
    jsonp_null( gui->http, "reference_slot" );
    jsonp_null( gui->http, "reference_ts" );
  }
  static char const * const names[ 8 ] = {
    "slot_delta", "exec_idx", "start_ts_delta", "end_ts_delta", "txn_fees", "prio_fees", "tips", "txn_cnt"
  };
  for( ulong out=0UL; out<8UL; out++ ) {
    jsonp_open_array( gui->http, names[ out ] );
    for( ulong i=0UL; i<n; i++ ) {
      ulong slot = 0UL, exec_idx = 0UL, fees[ 3 ] = { 0UL }, cnt = 0UL;
      long  lo = 0L, hi = 0L;
      void const * r = batch ? (void const *)batches[ i ] : (void const *)txns[ i ];
      fd_gui_timeline_revenue_row( r, batch, &slot, &exec_idx, &lo, &hi, fees, &cnt );
      switch( out ) {
        case 0UL: jsonp_ulong( gui->http, NULL, slot-refslot ); break;
        case 1UL: jsonp_ulong( gui->http, NULL, exec_idx ); break;
        case 2UL: jsonp_long_as_str( gui->http, NULL, lo-refts ); break;
        case 3UL: jsonp_long_as_str( gui->http, NULL, hi-refts ); break;
        case 4UL: case 5UL: case 6UL: jsonp_ulong_as_str( gui->http, NULL, fees[ out-4UL ] ); break;
        default:  jsonp_ulong( gui->http, NULL, cnt ); break;
      }
    }
    jsonp_close_array( gui->http );
  }
  fd_gui_timeline_close( gui );
 done:
  return rc;
}

/* query_tile_states output arrays, one walk each.  The count walk only
   counts segments. */

#define FD_GUI_STATES_OUT_COUNT          (-1)
#define FD_GUI_STATES_OUT_STATE_CNT      (0)
#define FD_GUI_STATES_OUT_STATE          (1)
#define FD_GUI_STATES_OUT_DUR            (2)
#define FD_GUI_STATES_OUT_SLOT_STATE_LO  (3)
#define FD_GUI_STATES_OUT_SLOT_STATE_CNT (4)
#define FD_GUI_STATES_OUT_SLOT_DELTA     (5)
#define FD_GUI_STATES_OUT_TXN_STATE_LO   (6)
#define FD_GUI_STATES_OUT_TXN_STATE_CNT  (7)
#define FD_GUI_STATES_OUT_TXN_SLOT_DELTA (8)
#define FD_GUI_STATES_OUT_TXN_IDX        (9)
#define FD_GUI_STATES_OUT_TXN_ERROR_CODE (10)
#define FD_GUI_STATES_OUT_LTHASH_STATE_LO   (11)
#define FD_GUI_STATES_OUT_LTHASH_SLOT_DELTA (12)
#define FD_GUI_STATES_OUT_LTHASH_KIND       (13)
#define FD_GUI_STATES_OUT_LTHASH_ACCT_CNT   (14)
#define FD_GUI_STATES_OUT_TILE_START        (15)
#define FD_GUI_STATES_OUT_CNT               (16)

#define FD_GUI_STATES_LANE_EXEC      (0)
#define FD_GUI_STATES_LANE_SIGVERIFY (1)
#define FD_GUI_STATES_LANE_SLOT      (2)
#define FD_GUI_STATES_LANE_LTHASH    (3)
#define FD_GUI_STATES_LANE_CNT       (4)

static ulong
fd_gui_tile_states_row_slot( void const * r,
                             int          lane,
                             int          batch ) {
  switch( lane ) {
    case FD_GUI_STATES_LANE_SLOT:   return ((fd_gui_store_replay_slot_state_t const *)r)->slot;
    case FD_GUI_STATES_LANE_LTHASH: return batch ? ((fd_gui_store_replay_lthash_batch_t const *)r)->slot
                                                 : ((fd_gui_store_replay_lthash_t const *)r)->slot;
    default:                        return batch ? ((fd_gui_store_replay_txn_batch_t const *)r)->slot
                                                 : ((fd_gui_store_replay_txn_t const *)r)->slot;
  }
}

static void
fd_gui_tile_states_flush( fd_gui_t * gui,
                          int        out,
                          uint       row,
                          int        lane,
                          ulong      lo,
                          ulong      cnt,
                          ulong      refslot,
                          int        batch ) {
  if( !cnt ) return;
  void const * r = gui->timeline_scratch.tile_states.rows[ row ];
  if( batch ) {
    switch( out ) {
      case FD_GUI_STATES_OUT_SLOT_STATE_LO:  jsonp_ulong( gui->http, NULL, lo );                                               break;
      case FD_GUI_STATES_OUT_SLOT_STATE_CNT: jsonp_ulong( gui->http, NULL, cnt );                                              break;
      case FD_GUI_STATES_OUT_SLOT_DELTA:     jsonp_ulong( gui->http, NULL, fd_gui_tile_states_row_slot( r, lane, 1 )-refslot ); break;
      default: break;
    }
    return;
  }
  fd_gui_store_replay_txn_t const *        t = r;
  fd_gui_store_replay_slot_state_t const * s = r;
  fd_gui_store_replay_lthash_t const *     l = r;
  if( lane==FD_GUI_STATES_LANE_LTHASH ) {
    /* An lthash row is one state, so a segment is one state. */
    switch( out ) {
      case FD_GUI_STATES_OUT_LTHASH_STATE_LO:   jsonp_ulong( gui->http, NULL, lo );              break;
      case FD_GUI_STATES_OUT_LTHASH_SLOT_DELTA: jsonp_ulong( gui->http, NULL, l->slot-refslot ); break;
      case FD_GUI_STATES_OUT_LTHASH_KIND:       jsonp_ulong( gui->http, NULL, l->kind );         break;
      case FD_GUI_STATES_OUT_LTHASH_ACCT_CNT:   jsonp_ulong( gui->http, NULL, l->cnt );          break;
      default: break;
    }
    return;
  }
  if( lane==FD_GUI_STATES_LANE_SLOT ) {
    switch( out ) {
      case FD_GUI_STATES_OUT_SLOT_STATE_LO:  jsonp_ulong( gui->http, NULL, lo );               break;
      case FD_GUI_STATES_OUT_SLOT_STATE_CNT: jsonp_ulong( gui->http, NULL, cnt );              break;
      case FD_GUI_STATES_OUT_SLOT_DELTA:     jsonp_ulong( gui->http, NULL, s->slot-refslot );  break;
      default: break;
    }
    return;
  }
  switch( out ) {
    case FD_GUI_STATES_OUT_TXN_STATE_LO:   jsonp_ulong( gui->http, NULL, lo );              break;
    case FD_GUI_STATES_OUT_TXN_STATE_CNT:  jsonp_ulong( gui->http, NULL, cnt );             break;
    case FD_GUI_STATES_OUT_TXN_SLOT_DELTA: jsonp_ulong( gui->http, NULL, t->slot-refslot ); break;
    case FD_GUI_STATES_OUT_TXN_IDX:        jsonp_ulong( gui->http, NULL, t->txn_idx );      break;
    case FD_GUI_STATES_OUT_TXN_ERROR_CODE:
      if( lane==FD_GUI_STATES_LANE_SIGVERIFY ) jsonp_null( gui->http, NULL );
      else jsonp_ulong( gui->http, NULL, t->error_code );
      break;
    default: break;
  }
}

/* Prints one query_tile_states array from sorted intervals (Idle fills
   gaps; overlapping intervals clamp to predecessor end) and counts
   segments per lane into seg_cnt. */

static void
fd_gui_tile_states_walk( fd_gui_t * gui,
                         ulong      n,
                         long       start,
                         long       end,
                         ulong      refslot,
                         int        out,
                         ulong      seg_cnt_out[ FD_GUI_STATES_LANE_CNT ],
                         int        batch ) {
  fd_gui_timeline_state_entry_t const * e = gui->timeline_scratch.tile_states.entries;
  ulong k = 0UL; /* global state index */
  ulong j = 0UL;
  (void)end;
  for( ulong pos=0UL; pos<gui->tile_state.pos_cnt; pos++ ) {
    long  t        = j<n && e[ j ].pos==pos ? e[ j ].lo : LONG_MIN;
    if( out==FD_GUI_STATES_OUT_TILE_START ) {
      if( t!=LONG_MIN ) jsonp_long_as_str( gui->http, NULL, t-start );
      else              jsonp_null( gui->http, NULL );
    }
    ulong pos_cnt  = 0UL;
    uint  seg_row  = 0U;
    int   seg_lane = -1;
    ulong seg_lo   = 0UL;
    ulong seg_cnt  = 0UL;
    for( ;; j++ ) {
      if( j==n || e[ j ].pos!=pos ) break;
      long  lo    = fd_long_max( e[ j ].lo, t );
      if( e[ j ].hi<=lo ) continue; /* covered by its predecessors */
      for( int idle=lo>t; idle>=0; idle-- ) {
        /* idle==1 emits the gap before the interval, idle==0 the
           interval itself. */
        int   lane  = idle ? -1 : e[ j ].lane;
        uint  row   = idle ? 0U : e[ j ].row;
        ulong state = idle ? FD_GUI_TILE_STATE_IDLE : e[ j ].state;
        long  dur   = idle ? lo-t : e[ j ].hi-lo;
        void const * const * rows = gui->timeline_scratch.tile_states.rows;
        int same;
        if( batch ) {
          same = ( lane<0 )==( seg_lane<0 ) && ( lane<0 ||
                 fd_gui_tile_states_row_slot( rows[ row ], lane, 1 )==fd_gui_tile_states_row_slot( rows[ seg_row ], seg_lane, 1 ) );
        } else {
          same = lane==seg_lane && ( row==seg_row || ( lane==FD_GUI_STATES_LANE_SLOT &&
                 ((fd_gui_store_replay_slot_state_t const *)rows[ row ])->slot==((fd_gui_store_replay_slot_state_t const *)rows[ seg_row ])->slot ) );
        }
        if( !same ) {
          if( seg_lane>=0 ) {
            seg_cnt_out[ seg_lane ]++;
            fd_gui_tile_states_flush( gui, out, seg_row, seg_lane, seg_lo, seg_cnt, refslot, batch );
          }
          seg_lane = lane;
          seg_row  = row;
          seg_lo   = k;
          seg_cnt  = 0UL;
        }
        seg_cnt++;
        if(      out==FD_GUI_STATES_OUT_STATE ) jsonp_ulong( gui->http, NULL, state );
        else if( out==FD_GUI_STATES_OUT_DUR   ) jsonp_ulong( gui->http, NULL, (ulong)dur );
        k++;
        pos_cnt++;
      }
      t = e[ j ].hi;
    }
    if( seg_lane>=0 ) {
      seg_cnt_out[ seg_lane ]++;
      fd_gui_tile_states_flush( gui, out, seg_row, seg_lane, seg_lo, seg_cnt, refslot, batch );
    }
    if( out==FD_GUI_STATES_OUT_STATE_CNT ) jsonp_ulong( gui->http, NULL, pos_cnt );
  }
}

/* fd_gui_tile_states_push adds the state [lo,hi) if the window
   [start,end) owns it, i.e. start<=hi<end.  Owned states are reported
   whole, so a state may begin before start and adjacent windows report
   each state exactly once. */

static ulong
fd_gui_tile_states_push( fd_gui_timeline_state_entry_t * e,
                         ulong                           n,
                         long                            lo,
                         long                            hi,
                         long                            start,
                         long                            end,
                         ulong                           row,
                         ulong                           pos,
                         ulong                           state,
                         int                             lane ) {
  if( FD_UNLIKELY( lo>=hi || hi<start || hi>=end ) ) return n;
  e[ n ] = (fd_gui_timeline_state_entry_t){ .lo=lo, .hi=hi, .row=(uint)row, .pos=(ushort)pos, .state=(uchar)state, .lane=(uchar)lane };
  return n+1UL;
}

int
fd_gui_printf_timeline_query_tile_states( fd_gui_t * gui,
                                          long       start,
                                          long       end,
                                          ulong      id,
                                          int        batch ) {
  char const * key = "query_tile_states";
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  void const **                   rows     = gui->timeline_scratch.tile_states.rows;
  fd_gui_timeline_state_entry_t * e        = gui->timeline_scratch.tile_states.entries;
  ulong                           exec_cnt = gui->tile_state.exec_cnt;
  int                             dbi      = batch ? FD_GUI_HIST_REPLAY_TXN_BATCH : FD_GUI_HIST_REPLAY_TXN;
  ulong row_cnt  = 0UL;
  ulong n        = 0UL;
  ulong refslot  = ULONG_MAX;
  int   rc       = 0;
  int   limit    = 0;
  if( gui->db && gui->hist ) {
    /* Only replay rows: leader rows have no sigverify lane and index
       execle tiles. */
    fd_gui_timeline_rows_t it;
    rc = fd_gui_timeline_rows_begin( gui, &it, dbi, start, end );
    if( FD_UNLIKELY( rc ) ) goto done;
    while( fd_gui_timeline_rows_next( &it ) ) {
      ulong slot, sv_idx, ex_idx;
      long  comp_ns, sv_lo, sv_hi, load_ns, check_ns, exec_ns, comm_lo, comm_hi;
      if( batch ) {
        fd_gui_store_replay_txn_batch_t const * b = it.rec;
        if( b->is_leader ) continue;
        slot     = b->slot;
        sv_idx   = b->txn_sigverify_exec_idx;
        ex_idx   = b->txn_exec_idx;
        comp_ns  = b->completion_time_ns;
        sv_lo    = b->sigverify_start_ns;
        sv_hi    = b->sigverify_end_ns;
        load_ns  = b->load_start_ns;
        check_ns = b->check_start_ns;
        exec_ns  = b->exec_start_ns;
        comm_lo  = b->commit_start_ns;
        comm_hi  = b->commit_end_ns;
      } else {
        fd_gui_store_replay_txn_t const * t = it.rec;
        if( t->txn_sigverify_exec_idx==ULONG_MAX ) continue;
        slot     = t->slot;
        sv_idx   = t->txn_sigverify_exec_idx;
        ex_idx   = t->txn_exec_idx;
        comp_ns  = t->completion_time_ns;
        sv_lo    = t->sigverify_start_ns;
        sv_hi    = t->sigverify_end_ns;
        load_ns  = t->load_start_ns;
        check_ns = t->check_start_ns;
        exec_ns  = t->exec_start_ns;
        comm_lo  = t->commit_start_ns;
        comm_hi  = t->commit_end_ns;
      }
      if( comp_ns<start || fd_long_min( sv_lo, load_ns )>=end ) continue;
      if( FD_UNLIKELY( row_cnt==FD_GUI_TIMELINE_QUERY_TXN_MAX ) ) { limit = 1; break; }
      ulong n0 = n;
      if( sv_idx<exec_cnt ) {
        n = fd_gui_tile_states_push( e, n, sv_lo, sv_hi, start, end, row_cnt, sv_idx,
                                     batch ? FD_GUI_TILE_STATE_SIGVERIFY_BATCH : FD_GUI_TILE_STATE_SIGVERIFY, FD_GUI_STATES_LANE_SIGVERIFY );
      }
      if( ex_idx<exec_cnt ) {
        uchar state[ 4 ];
        long  ts   [ 5 ];
        ulong sn = fd_gui_txn_exec_states( load_ns, check_ns, exec_ns, comm_lo, comm_hi, state, ts );
        for( ulong i=0UL; i<sn; i++ ) {
          ulong st = batch ? (ulong)state[ i ]+FD_GUI_TILE_STATE_BATCH_OFF : (ulong)state[ i ];
          n = fd_gui_tile_states_push( e, n, ts[ i ], ts[ i+1UL ], start, end, row_cnt, ex_idx, st, FD_GUI_STATES_LANE_EXEC );
        }
      }
      if( n==n0 ) continue; /* no state of this row ends in the window */
      refslot = fd_ulong_min( refslot, slot );
      rows[ row_cnt++ ] = it.rec;
    }
    fd_gui_timeline_rows_end( &it );
    if( FD_UNLIKELY( limit ) ) goto done;

    /* Lthash tasks run on execrp tiles between txns. */
    ulong lthash_cnt = 0UL;
    rc = fd_gui_timeline_rows_begin( gui, &it, batch ? FD_GUI_HIST_REPLAY_LTHASH_BATCH : FD_GUI_HIST_REPLAY_LTHASH, start, end );
    if( FD_UNLIKELY( rc ) ) goto done;
    while( fd_gui_timeline_rows_next( &it ) ) {
      long  l_start, l_end;
      ulong l_pos, l_slot;
      if( batch ) {
        fd_gui_store_replay_lthash_batch_t const * b = it.rec;
        l_start = b->start_ns;
        l_end   = b->end_ns;
        l_pos   = b->exec_idx;
        l_slot  = b->slot;
      } else {
        fd_gui_store_replay_lthash_t const * l = it.rec;
        l_start = l->start_ns;
        l_end   = l->end_ns;
        l_pos   = l->exec_idx;
        l_slot  = l->slot;
      }
      if( l_pos>=exec_cnt || l_start>=l_end || l_end<start || l_end>=end ) continue;
      refslot = fd_ulong_min( refslot, l_slot );
      if( FD_UNLIKELY( lthash_cnt==FD_GUI_TIMELINE_QUERY_LTHASH_MAX ) ) { limit = 1; break; }
      n = fd_gui_tile_states_push( e, n, l_start, l_end, start, end, row_cnt, l_pos,
                                   batch ? FD_GUI_TILE_STATE_LTHASH_BATCH : FD_GUI_TILE_STATE_LTHASH, FD_GUI_STATES_LANE_LTHASH );
      rows[ row_cnt++ ] = it.rec;
      lthash_cnt++;
    }
    fd_gui_timeline_rows_end( &it );
    if( FD_UNLIKELY( limit ) ) goto done;

    if( gui->tile_state.pos_cnt>exec_cnt ) {
      ulong slot_cnt = 0UL;
      rc = fd_gui_timeline_rows_begin( gui, &it, FD_GUI_HIST_REPLAY_SLOT_STATE, start, end );
      if( FD_UNLIKELY( rc ) ) goto done;
      while( fd_gui_timeline_rows_next( &it ) ) {
        fd_gui_store_replay_slot_state_t const * s = it.rec;
        if( s->start_ns>=s->end_ns || s->end_ns<start || s->end_ns>=end ) continue;
        if( FD_UNLIKELY( slot_cnt==FD_GUI_TIMELINE_QUERY_SLOT_STATE_MAX ) ) { limit = 1; break; }
        n = fd_gui_tile_states_push( e, n, s->start_ns, s->end_ns, start, end, row_cnt, exec_cnt, s->state, FD_GUI_STATES_LANE_SLOT );
        refslot = fd_ulong_min( refslot, s->slot );
        rows[ row_cnt++ ] = s;
        slot_cnt++;
      }
      fd_gui_timeline_rows_end( &it );
    }
  }
 done:
  if( FD_UNLIKELY( limit ) ) fd_gui_timeline_limit( gui, key, id );
  if( FD_UNLIKELY( rc || limit ) ) return rc;

  fd_gui_timeline_state_sort_inplace( e, n );
  /* Overlapping rows can split a row into several segments.  Bound the
     segments so the response fits (see tile_states_response_bound). */
  ulong seg_cnt[ FD_GUI_STATES_LANE_CNT ] = { 0UL };
  fd_gui_tile_states_walk( gui, n, start, end, refslot, FD_GUI_STATES_OUT_COUNT, seg_cnt, batch );
  if( FD_UNLIKELY( seg_cnt[ FD_GUI_STATES_LANE_EXEC ]+seg_cnt[ FD_GUI_STATES_LANE_SIGVERIFY ]>2UL*FD_GUI_TIMELINE_QUERY_TXN_MAX ||
                   seg_cnt[ FD_GUI_STATES_LANE_SLOT ]>FD_GUI_TIMELINE_QUERY_SLOT_STATE_MAX ||
                   seg_cnt[ FD_GUI_STATES_LANE_LTHASH ]>FD_GUI_TIMELINE_QUERY_LTHASH_MAX ) ) {
    fd_gui_timeline_limit( gui, key, id );
    return 0;
  }
  fd_gui_timeline_open( gui, key, id, batch ? "txn_batch" : "txn", dbi, start, end );
  jsonp_long_as_str( gui->http, "start_ts", start );
  if( refslot!=ULONG_MAX ) jsonp_ulong( gui->http, "reference_slot", refslot );
  else jsonp_null( gui->http, "reference_slot" );
  jsonp_open_array( gui->http, "tile" );
  for( ulong pos=0UL; pos<gui->tile_state.pos_cnt; pos++ ) {
    ulong ordinal = fd_gui_tile_ordinal( gui, gui->tile_state.topo_idx[ pos ] );
    if( FD_LIKELY( ordinal!=ULONG_MAX ) ) jsonp_ulong( gui->http, NULL, ordinal );
    else                                  jsonp_null( gui->http, NULL );
  }
  jsonp_close_array( gui->http );
  static char const * const names[ FD_GUI_STATES_OUT_CNT ] = {
    "state_cnt", "state", "dur", "slot_state_lo", "slot_state_cnt", "slot_delta",
    "txn_state_lo", "txn_state_cnt", "txn_slot_delta", "txn_idx", "txn_error_code",
    "lthash_state_lo", "lthash_slot_delta", "lthash_kind", "lthash_acct_cnt", "tile_start_ts_delta"
  };
  for( int out=FD_GUI_STATES_OUT_STATE_CNT; out<FD_GUI_STATES_OUT_CNT; out++ ) {
    jsonp_open_array( gui->http, names[ out ] );
    fd_gui_tile_states_walk( gui, n, start, end, refslot, out, seg_cnt, batch );
    jsonp_close_array( gui->http );
  }
  fd_gui_timeline_close( gui );
  return 0;
}

static char const *
fd_gui_chunk_key( int kind ) {
  switch( kind ) {
    case FD_GUI_CHUNK_KIND_TILE_STATES_TXN:
    case FD_GUI_CHUNK_KIND_TILE_STATES_BATCH: return "query_tile_states";
    case FD_GUI_CHUNK_KIND_TXN_META:          return "query_txn_meta";
    case FD_GUI_CHUNK_KIND_REVENUE_TXN:
    case FD_GUI_CHUNK_KIND_REVENUE_BATCH:     return "query_revenue";
    default:                                  return "query_shreds";
  }
}

static char const *
fd_gui_chunk_granularity( int kind ) {
  switch( kind ) {
    case FD_GUI_CHUNK_KIND_TILE_STATES_TXN:
    case FD_GUI_CHUNK_KIND_REVENUE_TXN:       return "txn";
    case FD_GUI_CHUNK_KIND_TILE_STATES_BATCH:
    case FD_GUI_CHUNK_KIND_REVENUE_BATCH:     return "txn_batch";
    case FD_GUI_CHUNK_KIND_TXN_META:          return NULL;
    case FD_GUI_CHUNK_KIND_SHREDS:            return "shred";
    default:                                  return "fec";
  }
}

static int
fd_gui_chunk_dbi( int kind ) {
  switch( kind ) {
    case FD_GUI_CHUNK_KIND_TILE_STATES_BATCH:
    case FD_GUI_CHUNK_KIND_REVENUE_BATCH:     return FD_GUI_HIST_REPLAY_TXN_BATCH;
    case FD_GUI_CHUNK_KIND_SHREDS:            return FD_GUI_HIST_SHRED_EVENTS;
    case FD_GUI_CHUNK_KIND_FEC:               return FD_GUI_HIST_FEC_EVENTS;
    default:                                  return FD_GUI_HIST_REPLAY_TXN;
  }
}

static int
fd_gui_chunk_print( fd_gui_t * gui,
                    int        kind,
                    long       start,
                    long       end ) {
  gui->chunk.limit = 0;
  switch( kind ) {
    case FD_GUI_CHUNK_KIND_TILE_STATES_TXN:   fd_gui_printf_timeline_query_tile_states( gui, start, end, 0UL, 0 ); break;
    case FD_GUI_CHUNK_KIND_TILE_STATES_BATCH: fd_gui_printf_timeline_query_tile_states( gui, start, end, 0UL, 1 ); break;
    case FD_GUI_CHUNK_KIND_TXN_META:          fd_gui_printf_timeline_query_txn_meta   ( gui, start, end, 0UL    ); break;
    case FD_GUI_CHUNK_KIND_REVENUE_TXN:       fd_gui_printf_timeline_query_revenue    ( gui, start, end, 0UL, 0 ); break;
    case FD_GUI_CHUNK_KIND_REVENUE_BATCH:     fd_gui_printf_timeline_query_revenue    ( gui, start, end, 0UL, 1 ); break;
    case FD_GUI_CHUNK_KIND_SHREDS:            fd_gui_timeline_query_events            ( gui, start, end, 0UL, 0 ); break;
    default:                                  fd_gui_timeline_query_events            ( gui, start, end, 0UL, 1 ); break;
  }
  return gui->chunk.limit || gui->http->stage_err;
}

static void
fd_gui_chunk_header( fd_gui_t * gui,
                     int        kind,
                     ulong      id,
                     long       hi_max ) {
  char const * granularity = fd_gui_chunk_granularity( kind );
  jsonp_open_envelope( gui->http, "timeline", fd_gui_chunk_key( kind ) );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  if( granularity ) jsonp_string( gui->http, "granularity", granularity );
  fd_gui_timeline_bounds_max( gui, fd_gui_chunk_dbi( kind ), hi_max );
  jsonp_open_array( gui->http, "chunks" );
}

static int
fd_gui_chunk_stage_plain( fd_gui_t * gui,
                          int        kind,
                          long       start,
                          long       end,
                          ulong      id ) {
  gui->chunk.fallback_cnt++;
  fd_http_server_unstage( gui->http );
  fd_gui_chunk_header( gui, kind, id, LONG_MAX );
  gui->chunk.mode = 1;
  int err = fd_gui_chunk_print( gui, kind, start, end );
  gui->chunk.mode = 0;
  if( FD_UNLIKELY( err ) ) {
    int limit = gui->chunk.limit;
    fd_http_server_unstage( gui->http );
    if( limit ) fd_gui_timeline_limit( gui, fd_gui_chunk_key( kind ), id );
  } else {
    fd_http_server_memcpy( gui->http, (uchar const *)"]}}", 3UL );
  }
  return 0;
}

static int
fd_gui_chunk_run_span( int          kind,
                       ulong        s,
                       void const * rec,
                       ulong *      ka,
                       ulong *      kb ) {
  long lo, hi;
  if( s==0UL ) {
    switch( kind ) {
      case FD_GUI_CHUNK_KIND_TXN_META: {
        fd_gui_store_replay_txn_t const * t = rec;
        lo = hi = t->completion_time_ns;
        break;
      }
      case FD_GUI_CHUNK_KIND_REVENUE_TXN:
      case FD_GUI_CHUNK_KIND_REVENUE_BATCH: {
        ulong slot, exec_idx, fees[ 3 ], txn_cnt;
        if( !fd_gui_timeline_revenue_row( rec, kind==FD_GUI_CHUNK_KIND_REVENUE_BATCH, &slot, &exec_idx, &lo, &hi, fees, &txn_cnt ) ) return 0;
        lo = hi;
        break;
      }
      case FD_GUI_CHUNK_KIND_TILE_STATES_TXN: {
        fd_gui_store_replay_txn_t const * t = rec;
        if( t->txn_sigverify_exec_idx==ULONG_MAX ) return 0;
        lo = fd_long_min( t->sigverify_start_ns, t->load_start_ns ); hi = t->completion_time_ns;
        break;
      }
      default: { /* FD_GUI_CHUNK_KIND_TILE_STATES_BATCH */
        fd_gui_store_replay_txn_batch_t const * b = rec;
        if( b->is_leader ) return 0;
        lo = fd_long_min( b->sigverify_start_ns, b->load_start_ns ); hi = b->completion_time_ns;
        break;
      }
    }
  } else {
    fd_gui_store_replay_slot_state_t const * st = rec;
    FD_STATIC_ASSERT( offsetof( fd_gui_store_replay_slot_state_t,   end_ns )==offsetof( fd_gui_store_replay_lthash_t, end_ns ), layout );
    FD_STATIC_ASSERT( offsetof( fd_gui_store_replay_lthash_batch_t, end_ns )==offsetof( fd_gui_store_replay_lthash_t, end_ns ), layout );
    lo = hi = st->end_ns;
  }
  if( hi<0L || hi<lo ) return 0;
  lo = fd_long_max( lo, 0L );
  *ka = (ulong)(lo/FD_GUI_CHUNK_NS);
  *kb = (ulong)(hi/FD_GUI_CHUNK_NS);
  long ins_w = *(long const *)rec / FD_GUI_HIST_RES_1S_NS;
  while( *ka<=*kb && fd_long_sat_add( (long)(*ka+1UL)*FD_GUI_CHUNK_NS-1L, FD_GUI_TIMELINE_SCAN_MARGIN_NS )/FD_GUI_HIST_RES_1S_NS<ins_w ) (*ka)++;
  return *ka<=*kb;
}

static int
fd_gui_chunk_run_collect( fd_gui_t * gui,
                          int        kind,
                          ulong      k0,
                          ulong      k1 ) {
  fd_gui_chunk_run_t * run = &gui->chunk_run;
  ulong cnt = k1-k0;
  long  start = (long)k0*FD_GUI_CHUNK_NS;
  long  end   = (long)k1*FD_GUI_CHUNK_NS;
  run->k0 = k0;
  run->k1 = k1;

  if( kind==FD_GUI_CHUNK_KIND_SHREDS || kind==FD_GUI_CHUNK_KIND_FEC ) {
    for( ulong s=0UL; s<FD_GUI_CHUNK_RUN_SETS; s++ ) run->dbi[ s ] = -1;
    ulong n = 0UL;
    int   full = 0;
    fd_gui_shred_event_iter_t it;
    if( kind==FD_GUI_CHUNK_KIND_FEC ) fd_gui_fec_event_iter_begin( gui, &it, start, end );
    else                              fd_gui_shred_event_hist_iter_begin( gui, &it, start, end );
    while( fd_gui_shred_event_iter_next( &it ) ) {
      if( FD_UNLIKELY( n==FD_GUI_CHUNK_RUN_ROW_MAX ) ) { full = 1; break; }
      run->ev_tmp[ n++ ] = it.event;
    }
    fd_gui_shred_event_iter_end( &it );
    if( FD_UNLIKELY( full ) ) return -1;
    ulong * off = run->ev_off;
    for( ulong i=0UL; i<=cnt; i++ ) off[ i ] = 0UL;
    for( ulong i=0UL; i<n; i++ ) off[ (ulong)(run->ev_tmp[ i ].event_time_ns/FD_GUI_CHUNK_NS)-k0+1UL ]++;
    for( ulong i=0UL; i<cnt; i++ ) off[ i+1UL ] += off[ i ];
    ulong pos[ FD_GUI_CHUNK_RUN_MAX ];
    for( ulong i=0UL; i<cnt; i++ ) pos[ i ] = off[ i ];
    for( ulong i=0UL; i<n; i++ ) run->ev[ pos[ (ulong)(run->ev_tmp[ i ].event_time_ns/FD_GUI_CHUNK_NS)-k0 ]++ ] = run->ev_tmp[ i ];
    return 0;
  }

  int dbi[ FD_GUI_CHUNK_RUN_SETS ] = { -1, -1, -1 };
  switch( kind ) {
    case FD_GUI_CHUNK_KIND_TILE_STATES_TXN:
      dbi[ 0 ] = FD_GUI_HIST_REPLAY_TXN;
      dbi[ 1 ] = FD_GUI_HIST_REPLAY_LTHASH;
      if( gui->tile_state.pos_cnt>gui->tile_state.exec_cnt ) dbi[ 2 ] = FD_GUI_HIST_REPLAY_SLOT_STATE;
      break;
    case FD_GUI_CHUNK_KIND_TILE_STATES_BATCH:
      dbi[ 0 ] = FD_GUI_HIST_REPLAY_TXN_BATCH;
      dbi[ 1 ] = FD_GUI_HIST_REPLAY_LTHASH_BATCH;
      if( gui->tile_state.pos_cnt>gui->tile_state.exec_cnt ) dbi[ 2 ] = FD_GUI_HIST_REPLAY_SLOT_STATE;
      break;
    case FD_GUI_CHUNK_KIND_TXN_META:      dbi[ 0 ] = FD_GUI_HIST_REPLAY_TXN;       break;
    case FD_GUI_CHUNK_KIND_REVENUE_TXN:   dbi[ 0 ] = FD_GUI_HIST_REPLAY_TXN;       break;
    case FD_GUI_CHUNK_KIND_REVENUE_BATCH: dbi[ 0 ] = FD_GUI_HIST_REPLAY_TXN_BATCH; break;
    default: return -1;
  }

  ulong n = 0UL;
  for( ulong s=0UL; s<FD_GUI_CHUNK_RUN_SETS; s++ ) {
    run->dbi[ s ] = dbi[ s ];
    if( dbi[ s ]<0 ) continue;
    ulong n0 = n;
    fd_gui_hist_iter_t it;
    if( FD_UNLIKELY( fd_gui_timeline_scan( gui, &it, dbi[ s ], start, end ) ) ) return -1;
    int full = 0;
    while( fd_gui_hist_range_next( &it ) ) {
      ulong ka, kb;
      if( !fd_gui_chunk_run_span( kind, s, it.rec, &ka, &kb ) ) continue;
      if( kb<k0 || ka>=k1 ) continue;
      ka = fd_ulong_max( ka, k0 );
      kb = fd_ulong_min( kb, k1-1UL );
      if( ka>kb ) continue;
      if( FD_UNLIKELY( n+(kb-ka+1UL)>FD_GUI_CHUNK_RUN_ROW_MAX ) ) { full = 1; break; }
      run->tmp[ n++ ] = (__typeof__(run->tmp[0])){ .rec=it.rec, .ka=(uint)(ka-k0), .kb=(uint)(kb-k0) };
      n += kb-ka;
    }
    fd_gui_hist_range_end( &it );
    if( FD_UNLIKELY( full ) ) return -1;
    ulong * off = run->off[ s ];
    for( ulong i=0UL; i<=cnt; i++ ) off[ i ] = 0UL;
    for( ulong i=n0; i<n; ) {
      for( ulong j=run->tmp[ i ].ka; j<=run->tmp[ i ].kb; j++ ) off[ j+1UL ]++;
      i += 1UL+run->tmp[ i ].kb-run->tmp[ i ].ka;
    }
    off[ 0 ] = n0;
    for( ulong i=0UL; i<cnt; i++ ) off[ i+1UL ] += off[ i ];
    ulong pos[ FD_GUI_CHUNK_RUN_MAX ];
    for( ulong i=0UL; i<cnt; i++ ) pos[ i ] = off[ i ];
    for( ulong i=n0; i<n; ) {
      for( ulong j=run->tmp[ i ].ka; j<=run->tmp[ i ].kb; j++ ) run->rows[ pos[ j ]++ ] = run->tmp[ i ].rec;
      i += 1UL+run->tmp[ i ].kb-run->tmp[ i ].ka;
    }
  }
  return 0;
}

int
fd_gui_printf_timeline_query_chunked( fd_gui_t * gui,
                                      int        compressed,
                                      int        kind,
                                      long       start,
                                      long       end,
                                      ulong      id ) {
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;

  fd_gui_chunk_t * c = &gui->chunk;
  if( FD_UNLIKELY( !c->data || !compressed ) ) return fd_gui_chunk_stage_plain( gui, kind, start, end, id );

  if( FD_UNLIKELY( !c->sep_sz ) ) {
    c->sep_sz   = fd_http_server_compress( gui->http, c->sep,   sizeof(c->sep),   (uchar const *)",",   1UL );
    c->close_sz = fd_http_server_compress( gui->http, c->close, sizeof(c->close), (uchar const *)"]}}", 3UL );
    if( FD_UNLIKELY( !c->sep_sz || !c->close_sz ) ) FD_LOG_ERR(( "failed to compress chunk separators" ));
  }

  ulong k0 = (ulong)(start/FD_GUI_CHUNK_NS);
  ulong k1 = fd_ulong_min( (ulong)((end-1L)/FD_GUI_CHUNK_NS)+1UL, fd_gui_chunk_edge( c, kind ) );
  k1 = fd_ulong_max( k0, fd_ulong_min( k1, k0+FD_GUI_CHUNK_QUERY_MAX ) );

  fd_gui_chunk_run_t * run = &gui->chunk_run;
  ulong sz = 0UL;
  ulong k  = k0;
  for( ; k<k1; k++ ) {
    fd_gui_chunk_entry_t const * e = fd_gui_chunk_get( c, kind, k );
    if( FD_LIKELY( e ) ) {
      c->hit_cnt++;
    } else {
      c->miss_cnt++;
      if( !run->active || k>=run->k1 ) {
        run->active = 0;
        ulong size = run->size[ kind ] ? run->size[ kind ] : FD_GUI_CHUNK_RUN_MAX;
        for(;;) {
          ulong kr = k+1UL;
          while( kr<k1 && kr<k+size && !fd_gui_chunk_get( c, kind, kr ) ) kr++;
          if( kr==k+1UL ) break;
          if( FD_LIKELY( !fd_gui_chunk_run_collect( gui, kind, k, kr ) ) ) {
            run->active = 1;
            size = fd_ulong_min( 2UL*size, FD_GUI_CHUNK_RUN_MAX );
            break;
          }
          size = fd_ulong_max( 1UL, (kr-k)/2UL );
        }
        run->size[ kind ] = size;
      }
      c->mode = 1;
      int err = fd_gui_chunk_print( gui, kind, (long)k*FD_GUI_CHUNK_NS, (long)(k+1UL)*FD_GUI_CHUNK_NS );
      c->mode = 0;
      ulong len = 0UL;
      if( FD_LIKELY( !err ) ) len = fd_http_server_stage_compress( gui->http, fd_gui_chunk_prepare( c ), FD_GUI_CHUNK_SZ_MAX );
      else                    fd_http_server_unstage( gui->http );
      if( FD_UNLIKELY( !len ) ) {
        run->active = 0;
        return fd_gui_chunk_stage_plain( gui, kind, start, end, id );
      }
      fd_gui_chunk_publish( c, kind, k, len );
      e = fd_gui_chunk_get( c, kind, k );
    }
    if( FD_UNLIKELY( k>k0 && sz+e->len+c->sep_sz>FD_GUI_CHUNK_RESPONSE_MAX ) ) break;
    sz += e->len+c->sep_sz;
  }
  run->active = 0;
  k1 = k;

  for( k=k0; k<k1; k++ ) if( FD_UNLIKELY( !fd_gui_chunk_get( c, kind, k ) ) ) break;
  k1 = k;

  uchar hdr[ 1024 ];
  fd_gui_chunk_header( gui, kind, id, (long)k1*FD_GUI_CHUNK_NS );
  ulong hdr_sz = fd_http_server_stage_compress( gui->http, hdr, sizeof(hdr) );
  if( FD_UNLIKELY( !hdr_sz ) ) FD_LOG_ERR(( "failed to compress chunk header" ));

  fd_http_server_memcpy( gui->http, hdr, hdr_sz );
  for( k=k0; k<k1; k++ ) {
    fd_gui_chunk_entry_t const * e = fd_gui_chunk_get( c, kind, k );
    if( k>k0 ) fd_http_server_memcpy( gui->http, c->sep, c->sep_sz );
    fd_http_server_memcpy( gui->http, fd_gui_chunk_bytes( c, e ), e->len );
  }
  fd_http_server_memcpy( gui->http, c->close, c->close_sz );
  return 1;
}

/* fd_gui_timeline_epoch_in_window returns epoch e if its record is
   sane and its timeline slot range overlaps [start,end), else NULL. */

static fd_gui_epoch_t const *
fd_gui_timeline_epoch_in_window( fd_gui_t * gui,
                                 ulong      e,
                                 long       start,
                                 long       end ) {
  fd_gui_epoch_t const * epoch = fd_gui_epoch( gui, e );
  if( epoch && epoch->epoch==e && epoch->slot_cnt && epoch->slot_cnt<=MAX_SLOTS_PER_EPOCH &&
      epoch->start_slot<=ULONG_MAX-(epoch->slot_cnt-1UL) && epoch->timeline_slot_lo_idx<=epoch->timeline_slot_hi_idx &&
      epoch->timeline_slot_hi_idx<epoch->slot_cnt &&
      epoch->timeline_slot_min_start_ns<end && epoch->timeline_slot_max_end_ns>start ) return epoch;
  return NULL;
}

/* fd_gui_timeline_blk_overlaps returns 1 if the block holding slot
   index *i may hold an interval overlapping [start,end).  Otherwise it
   returns 0 and advances *i to the last index of the block, so the
   caller's next iteration starts the following block. */

static inline int
fd_gui_timeline_blk_overlaps( fd_gui_epoch_t const * epoch,
                              ulong *                i,
                              long                   start,
                              long                   end ) {
  ulong blk = *i/FD_GUI_TIMELINE_SLOT_BLK_SZ;
  if( FD_LIKELY( epoch->timeline_blk_min_start_ns[ blk ]<end && epoch->timeline_blk_max_end_ns[ blk ]>start ) ) return 1;
  *i = blk*FD_GUI_TIMELINE_SLOT_BLK_SZ + FD_GUI_TIMELINE_SLOT_BLK_SZ - 1UL;
  return 0;
}

int
fd_gui_timeline_slots_collect( fd_gui_t *                     gui,
                               long                           start,
                               long                           end,
                               fd_gui_timeline_query_slot_t * rows,
                               ulong                          max,
                               ulong *                        cnt ) {
  if( FD_UNLIKELY( !gui || !cnt || start<0L || end<=start || end==LONG_MAX || (max && !rows) ) ) return -1;
  *cnt = 0UL;
  if( !gui->db || gui->epoch.current_epoch==ULONG_MAX ) return 0;
  ulong hi = gui->epoch.current_epoch==ULONG_MAX-1UL ? ULONG_MAX : gui->epoch.current_epoch+1UL;
  ulong lo = hi>FD_GUI_HIST_MAX_EPOCHS ? hi-FD_GUI_HIST_MAX_EPOCHS : 0UL;
  for( ulong e=lo;; e++ ) {
    fd_gui_epoch_t const * epoch = fd_gui_timeline_epoch_in_window( gui, e, start, end );
    if( epoch ) {
      for( ulong i=epoch->timeline_slot_lo_idx; i<=epoch->timeline_slot_hi_idx; i++ ) {
        if( FD_UNLIKELY( !fd_gui_timeline_blk_overlaps( epoch, &i, start, end ) ) ) continue;
        uchar state = epoch->timeline_slot_state[ i ];
        long  rs    = epoch->timeline_slot_start_ns[ i ];
        long  re    = epoch->timeline_slot_end_ns[ i ];
        if( !(state & FD_GUI_TIMELINE_SLOT_STATE_VALID) || rs<0L || re<=rs || rs>=end || re<=start ) continue;
        if( FD_UNLIKELY( *cnt==max ) ) return 1;
        rows[ (*cnt)++ ] = (fd_gui_timeline_query_slot_t){
          .slot     = epoch->start_slot + i,
          .start_ns = rs,
          .end_ns   = re,
          .shred_cnt= epoch->timeline_slot_shred_cnt[ i ],
          .skipped  = (uchar)!!(state & FD_GUI_TIMELINE_SLOT_STATE_SKIPPED),
          .mine     = (uchar)!!(state & FD_GUI_TIMELINE_SLOT_STATE_MINE)
        };
      }
    }
    if( e==hi ) break;
  }
  return 0;
}

#define SORT_NAME        fd_gui_timeline_query_event_sort
#define SORT_KEY_T       fd_gui_timeline_query_event_t
#define SORT_BEFORE(a,b) ( (a).slot<(b).slot || ( (a).slot==(b).slot && (a).ts<(b).ts ) )
#include "../../util/tmpl/fd_sort.c"

int
fd_gui_timeline_events_collect( fd_gui_t *                      gui,
                                long                            start,
                                long                            end,
                                fd_gui_timeline_query_event_t * rows,
                                ulong                           max,
                                ulong *                         cnt ) {
  if( FD_UNLIKELY( !gui || !cnt || start<0L || end<=start || end==LONG_MAX || (max && !rows) ) ) return -1;
  *cnt = 0UL;
  if( !gui->db ) return 0;

  ulong first = fd_gui_first_replay_slot( gui );
  if( FD_UNLIKELY( first==ULONG_MAX ) ) first = 0UL;
  ulong ev_cnt = gui->events.cnt;
  ulong ev_lo  = ev_cnt>FD_GUI_TIMELINE_EVENT_MAX ? ev_cnt-FD_GUI_TIMELINE_EVENT_MAX : 0UL;
  for( ulong i=ev_lo; i<ev_cnt; i++ ) {
    fd_gui_timeline_event_t const * ev = &gui->events.ring[ i%FD_GUI_TIMELINE_EVENT_MAX ];
    if( ev->ts<start || ev->ts>=end ) continue;
    ulong identity = ULONG_MAX;
    if( ev->identity!=ULONG_MAX ) {
      if( FD_UNLIKELY( ev->identity>=gui->identity_events.cnt ||
                       ev->identity+FD_GUI_IDENTITY_EVENT_MAX<gui->identity_events.cnt ) ) continue;
      identity = ev->identity%FD_GUI_IDENTITY_EVENT_MAX;
    }
    if( FD_UNLIKELY( *cnt==max ) ) return 1;
    rows[ (*cnt)++ ] = (fd_gui_timeline_query_event_t){
      .slot     = fd_ulong_if( ev->slot==ULONG_MAX, first, ev->slot ),
      .ts       = ev->ts,
      .event    = ev->kind,
      .identity = identity
    };
  }
  fd_gui_timeline_query_event_sort_inplace( rows, *cnt );
  return 0;
}

/* fd_gui_timeline_slot_hull returns the hull of every retained slot
   interval in [*first,*last), or *first>=*last if there is none. */

static void
fd_gui_timeline_slot_hull( fd_gui_t * gui,
                           long *     _first,
                           long *     _last ) {
  long first = LONG_MAX;
  long last  = LONG_MIN;
  if( gui->db && gui->epoch.current_epoch!=ULONG_MAX ) {
    ulong hi = gui->epoch.current_epoch==ULONG_MAX-1UL ? ULONG_MAX : gui->epoch.current_epoch+1UL;
    ulong lo = hi>FD_GUI_HIST_MAX_EPOCHS ? hi-FD_GUI_HIST_MAX_EPOCHS : 0UL;
    for( ulong e=lo;; e++ ) {
      fd_gui_epoch_t const * epoch = fd_gui_epoch( gui, e );
      if( epoch && epoch->timeline_slot_lo_idx<=epoch->timeline_slot_hi_idx && epoch->timeline_slot_hi_idx<epoch->slot_cnt ) {
        /* Arrival order need not match slot order, so use the hull of
           every interval written rather than the range endpoints. */
        first = fd_long_min( first, epoch->timeline_slot_min_start_ns );
        last  = fd_long_max( last,  epoch->timeline_slot_max_end_ns   );
      }
      if( e==hi ) break;
    }
  }
  *_first = first;
  *_last  = last;
}

static void
fd_gui_timeline_slot_bounds( fd_gui_t * gui ) {
  long first, last;
  fd_gui_timeline_slot_hull( gui, &first, &last );
  if( first<last ) {
    jsonp_long_as_str( gui->http, "available_start_ns", first );
    jsonp_long_as_str( gui->http, "available_end_ns", last );
  } else {
    jsonp_null( gui->http, "available_start_ns" );
    jsonp_null( gui->http, "available_end_ns" );
  }
}

/* Prints event-ring available_start_ns (process start or post-wrap
   eviction) and available_end_ns (newest rooted slot end, capped at
   now - FD_GUI_TIMELINE_WRITTEN_LAG_NS). */

static void
fd_gui_timeline_event_bounds( fd_gui_t * gui ) {
  long first, last;
  fd_gui_timeline_slot_hull( gui, &first, &last );
  long lo = gui->events.evicted ? fd_long_sat_add( gui->events.evicted_ts, 1L ) : gui->summary.startup_time_nanos;
  long hi = first<last ? last : LONG_MIN;
  if( FD_LIKELY( first<last && gui->now>0L ) ) hi = fd_long_min( hi, fd_long_sat_sub( gui->now, FD_GUI_TIMELINE_WRITTEN_LAG_NS ) );
  if( lo<hi ) {
    jsonp_long_as_str( gui->http, "available_start_ns", lo );
    jsonp_long_as_str( gui->http, "available_end_ns", hi );
  } else {
    jsonp_null( gui->http, "available_start_ns" );
    jsonp_null( gui->http, "available_end_ns" );
  }
}

/* Exclusive completeness edge for aggregate queries, capped at end:
   now - FD_GUI_TIMELINE_WRITTEN_LAG_NS, further capped by newest rooted
   slot (query_agg_slots) or earliest open stake slot (query_agg_votes). */

static long
fd_gui_timeline_written_end( fd_gui_t *   gui,
                             char const * key,
                             long         end ) {
  if( !strcmp( key, "query_agg_slots" ) ) {
    long first, last;
    fd_gui_timeline_slot_hull( gui, &first, &last );
    if( FD_LIKELY( first<last ) ) end = fd_long_min( end, last );
  } else if( !strcmp( key, "query_agg_votes" ) ) {
    for( ulong e=0UL; e<FD_GUI_VOTE_SLOT_CNT; e++ ) {
      if( gui->votes.batch[ e ].slot!=ULONG_MAX && gui->votes.batch[ e ].slot_ts>=0L ) {
        end = fd_long_min( end, gui->votes.batch[ e ].slot_ts );
      }
    }
  }
  long now = gui->now;
  if( FD_UNLIKELY( now<=0L ) ) return end; /* no clock yet */
  return fd_long_min( end, fd_long_sat_sub( now, FD_GUI_TIMELINE_WRITTEN_LAG_NS ) );
}

static void
fd_gui_timeline_avail( fd_gui_t * gui,
                       int        avail,
                       long       start,
                       long       end ) {
  if( FD_LIKELY( avail && start<end ) ) {
    jsonp_long_as_str( gui->http, "available_start_ns", start );
    jsonp_long_as_str( gui->http, "available_end_ns", end );
  } else {
    jsonp_null( gui->http, "available_start_ns" );
    jsonp_null( gui->http, "available_end_ns" );
  }
}

int
fd_gui_printf_timeline_query_slots( fd_gui_t * gui,
                                    long       start,
                                    long       end,
                                    ulong      id ) {
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  fd_gui_timeline_query_slot_t * rows = gui->timeline_scratch.slots;
  ulong n  = 0UL;
  int   rc = fd_gui_timeline_slots_collect( gui, start, end, rows, FD_GUI_TIMELINE_QUERY_SLOT_MAX, &n );
  if( FD_UNLIKELY( rc<0 ) ) goto done;
  if( FD_UNLIKELY( rc>0 ) ) {
    fd_gui_timeline_limit( gui, "query_slots", id );
    rc = 0;
    goto done;
  }
  long reference_ts = LONG_MAX;
  for( ulong i=0UL; i<n; i++ ) {
    reference_ts = fd_long_min( reference_ts, rows[ i ].start_ns );
    fd_gui_slot_t const * slot = rows[ i ].skipped ? NULL : fd_gui_slot_get_canon( gui, rows[ i ].slot );
    rows[ i ].fees[ 0 ] = slot ? slot->transaction_fee : ULONG_MAX;
    rows[ i ].fees[ 1 ] = slot ? slot->priority_fee    : ULONG_MAX;
    rows[ i ].fees[ 2 ] = slot ? slot->tips            : ULONG_MAX;
  }
  jsonp_open_envelope( gui->http, "timeline", "query_slots" );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  fd_gui_timeline_slot_bounds( gui );
  if( n ) {
    jsonp_ulong( gui->http, "reference_slot", rows[ 0 ].slot );
    jsonp_long_as_str( gui->http, "reference_ts", reference_ts );
  } else {
    jsonp_null( gui->http, "reference_slot" );
    jsonp_null( gui->http, "reference_ts" );
  }
  jsonp_open_array( gui->http, "slot_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, rows[ i ].slot-rows[ 0 ].slot );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "start_ts_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_long_as_str( gui->http, NULL, rows[ i ].start_ns-reference_ts );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "end_ts_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_long_as_str( gui->http, NULL, rows[ i ].end_ns-reference_ts );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "shred_cnt" );
  for( ulong i=0UL; i<n; i++ ) {
    if( FD_UNLIKELY( rows[ i ].shred_cnt==UINT_MAX ) ) jsonp_null( gui->http, NULL );
    else                                               jsonp_ulong( gui->http, NULL, rows[ i ].shred_cnt );
  }
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "skipped" );
  for( ulong i=0UL; i<n; i++ ) {
    if( rows[ i ].skipped ) jsonp_ulong( gui->http, NULL, rows[ i ].slot-rows[ 0 ].slot );
  }
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "mine" );
  for( ulong i=0UL; i<n; i++ ) {
    if( rows[ i ].mine ) jsonp_ulong( gui->http, NULL, rows[ i ].slot-rows[ 0 ].slot );
  }
  jsonp_close_array( gui->http );
  /* Revenue of the slot's canonical block.  null for skipped slots and
     slots whose block has no completed record. */
  for( ulong f=0UL; f<3UL; f++ ) {
    static char const * const fee_names[ 3 ] = { "txn_fees", "prio_fees", "tips" };
    jsonp_open_array( gui->http, fee_names[ f ] );
    for( ulong i=0UL; i<n; i++ ) {
      if( rows[ i ].fees[ f ]==ULONG_MAX ) jsonp_null( gui->http, NULL );
      else                                 jsonp_ulong_as_str( gui->http, NULL, rows[ i ].fees[ f ] );
    }
    jsonp_close_array( gui->http );
  }
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
 done:
  return rc;
}

#define SORT_NAME        fd_gui_timeline_vote_sort
#define SORT_KEY_T       fd_gui_store_vote_t const *
#define SORT_BEFORE(a,b) (((a)->ts_ns<(b)->ts_ns) || (((a)->ts_ns==(b)->ts_ns) && ((a)->event<(b)->event)))
#include "../../util/tmpl/fd_sort.c"

/* fd_gui_timeline_votes_collect appends the rows of it with ts_ns in
   [start,end) to rows (n in use).  Returns -1 past
   FD_GUI_TIMELINE_QUERY_VOTE_MAX rows. */

static int
fd_gui_timeline_votes_collect( fd_gui_hist_iter_t *          it,
                               fd_gui_store_vote_t const **  rows,
                               ulong *                       n,
                               long                          start,
                               long                          end ) {
  int rc = 0;
  while( fd_gui_hist_range_next( it ) ) {
    fd_gui_store_vote_t const * v = it->rec;
    if( v->ts_ns<start || v->ts_ns>=end ) continue;
    if( FD_UNLIKELY( *n==FD_GUI_TIMELINE_QUERY_VOTE_MAX ) ) { rc = -1; break; }
    rows[ (*n)++ ] = v;
  }
  fd_gui_hist_range_end( it );
  return rc;
}

int
fd_gui_printf_timeline_query_votes( fd_gui_t * gui,
                                    long       start,
                                    long       end,
                                    ulong      id,
                                    int        batch ) {
  char const * key = "query_votes";
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  fd_gui_store_vote_t const ** rows = gui->timeline_scratch.votes.rows;
  fd_gui_store_vote_t *        open = gui->timeline_scratch.votes.open;
  int   dbi   = batch ? FD_GUI_HIST_VOTE_BATCH : FD_GUI_HIST_VOTES;
  ulong n     = 0UL;
  ulong open_n = 0UL;
  int   limit = 0;
  if( gui->db && gui->hist ) {
    int dbs[ 2 ] = { FD_GUI_HIST_VOTE_EVENTS, dbi };
    for( int i=0; i<2 && !limit; i++ ) {
      fd_gui_hist_iter_t it;
      if( FD_UNLIKELY( fd_gui_timeline_scan( gui, &it, dbs[ i ], start, end ) ) ) return -1;
      limit = fd_gui_timeline_votes_collect( &it, rows, &n, start, end );
    }
    if( batch && !limit ) {
      limit = fd_gui_vote_batch_collect_open( gui, rows, &n, FD_GUI_TIMELINE_QUERY_VOTE_MAX,
                                              open, &open_n, FD_GUI_TIMELINE_QUERY_VOTE_OPEN_MAX, start, end )<0;
    }
  }
  if( FD_UNLIKELY( limit ) ) {
    fd_gui_timeline_limit( gui, key, id );
    return 0;
  }
  fd_gui_timeline_vote_sort_inplace( rows, n );
  ulong refslot = ULONG_MAX;
  for( ulong i=0UL; i<n; i++ ) refslot = fd_ulong_min( refslot, rows[ i ]->slot );

  jsonp_open_envelope( gui->http, "timeline", key );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  jsonp_string( gui->http, "granularity", batch ? "vote_batch" : "vote" );
  fd_gui_timeline_bounds( gui, dbi );
  if( n ) {
    jsonp_ulong( gui->http, "reference_slot", refslot );
    jsonp_long_as_str( gui->http, "reference_ts", rows[ 0 ]->ts_ns );
  } else {
    jsonp_null( gui->http, "reference_slot" );
    jsonp_null( gui->http, "reference_ts" );
  }
  jsonp_open_array( gui->http, "slot_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, rows[ i ]->slot-refslot );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "event" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, rows[ i ]->event );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "event_ts_delta" );
  for( ulong i=0UL; i<n; i++ ) jsonp_long_as_str( gui->http, NULL, rows[ i ]->ts_ns-rows[ 0 ]->ts_ns );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "stake" );
  for( ulong i=0UL; i<n; i++ ) {
    if( fd_gui_vote_event_has_stake( rows[ i ]->event ) ) jsonp_ulong_as_str( gui->http, NULL, rows[ i ]->stake );
    else                                                  jsonp_null( gui->http, NULL );
  }
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "cumulative_stake" );
  for( ulong i=0UL; i<n; i++ ) {
    if( fd_gui_vote_event_has_stake( rows[ i ]->event ) && rows[ i ]->cum_stake!=FD_GUI_VOTE_CUM_UNKNOWN ) jsonp_ulong_as_str( gui->http, NULL, rows[ i ]->cum_stake );
    else                                                                                                   jsonp_null( gui->http, NULL );
  }
  jsonp_close_array( gui->http );
  /* Total stake only changes at epoch boundaries, so it is reported
     once for the epoch of the lowest voted slot and, if the window
     crosses into the next epoch, once more for votes from
     next_epoch_start_slot on. */
  ulong lo_vote = ULONG_MAX; /* row of the lowest voted slot */
  for( ulong i=0UL; i<n; i++ ) {
    if( !fd_gui_vote_event_has_stake( rows[ i ]->event ) ) continue;
    if( lo_vote==ULONG_MAX || rows[ i ]->slot<rows[ lo_vote ]->slot ) lo_vote = i;
  }
  ulong next_slot0 = ULONG_MAX;
  ulong next_vote  = ULONG_MAX; /* a row voting at or past next_slot0 */
  if( lo_vote!=ULONG_MAX && gui->epoch.has_epoch_schedule ) {
    ulong epoch = fd_slot_to_epoch( &gui->epoch.epoch_schedule, rows[ lo_vote ]->slot, NULL );
    next_slot0  = fd_epoch_slot0( &gui->epoch.epoch_schedule, epoch+1UL );
    for( ulong i=0UL; i<n && next_vote==ULONG_MAX; i++ ) {
      if( fd_gui_vote_event_has_stake( rows[ i ]->event ) && rows[ i ]->slot>=next_slot0 ) next_vote = i;
    }
  }
  if( lo_vote!=ULONG_MAX ) jsonp_ulong_as_str( gui->http, "total_stake", rows[ lo_vote ]->total_stake );
  else                     jsonp_null( gui->http, "total_stake" );
  if( next_vote!=ULONG_MAX ) {
    jsonp_ulong( gui->http, "next_epoch_start_slot", next_slot0 );
    jsonp_ulong_as_str( gui->http, "next_total_stake", rows[ next_vote ]->total_stake );
  } else {
    jsonp_null( gui->http, "next_epoch_start_slot" );
    jsonp_null( gui->http, "next_total_stake" );
  }
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
  return 0;
}

int
fd_gui_printf_timeline_query_events( fd_gui_t * gui,
                                     long       start,
                                     long       end,
                                     ulong      id ) {
  if( FD_UNLIKELY( start<0L || end<=start || end==LONG_MAX ) ) return -1;
  fd_gui_timeline_query_event_t * rows = gui->timeline_scratch.slot_events;
  ulong n  = 0UL;
  int   rc = fd_gui_timeline_events_collect( gui, start, end, rows, FD_GUI_TIMELINE_QUERY_EVENT_MAX, &n );
  if( FD_UNLIKELY( rc<0 ) ) return rc;
  if( FD_UNLIKELY( rc>0 ) ) {
    fd_gui_timeline_limit( gui, "query_events", id );
    return 0;
  }
  jsonp_open_envelope( gui->http, "timeline", "query_events" );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  fd_gui_timeline_event_bounds( gui );
  jsonp_open_array( gui->http, "event" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, rows[ i ].event );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "slot" );
  for( ulong i=0UL; i<n; i++ ) jsonp_ulong( gui->http, NULL, rows[ i ].slot );
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "ts" );
  for( ulong i=0UL; i<n; i++ ) jsonp_long_as_str( gui->http, NULL, rows[ i ].ts );
  jsonp_close_array( gui->http );
  static char const * const identity_cols[ 4 ] = { "identity_result", "identity_from", "identity_to", "identity_notes" };
  for( ulong c=0UL; c<4UL; c++ ) {
    jsonp_open_array( gui->http, identity_cols[ c ] );
    for( ulong i=0UL; i<n; i++ ) {
      if( FD_LIKELY( rows[ i ].identity==ULONG_MAX ) ) continue;
      fd_gui_identity_event_t const * ev = &gui->identity_events.event[ rows[ i ].identity ];
      switch( c ) {
        case 0UL: jsonp_string( gui->http, NULL, ev->result ); break;
        case 3UL: jsonp_string( gui->http, NULL, ev->notes  ); break;
        default: {
          uchar const * key = c==1UL ? ev->from : ev->to;
          char b58[ FD_BASE58_ENCODED_32_SZ ];
          fd_base58_encode_32( key, NULL, b58 );
          jsonp_string( gui->http, NULL, b58 );
          break;
        }
      }
    }
    jsonp_close_array( gui->http );
  }

  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
  return 0;
}

/* fd_gui_timeline_duration_query calculates the slot duration of each
   bucket. */

static void
fd_gui_timeline_duration_query( fd_gui_timeline_query_bucket_t * buckets,
                                ulong                            count ) {
  for( ulong i=0UL; i<count; i++ ) {
    ulong wall  = buckets[ i ].fields[ FD_GUI_TIMELINE_FIELD_DURATION_WALL  ];
    ulong slots = buckets[ i ].fields[ FD_GUI_TIMELINE_FIELD_DURATION_SLOTS ];
    if( wall==ULONG_MAX || slots==ULONG_MAX || !slots ) continue;
    int sh = fd_int_max( fd_ulong_find_msb_w_default( wall, 0 )-38, 0 ); /* wall>>sh<2^39, so wall*FD_GUI_TIMELINE_SLOT_UNIT<2^63 */
    wall  >>= sh;
    slots >>= sh;
    buckets[ i ].slot_duration = FD_LIKELY( slots ) ? ( wall*FD_GUI_TIMELINE_SLOT_UNIT + slots/2UL ) / slots : ULONG_MAX-1UL;
  }
}

int
fd_gui_printf_timeline_query_agg( fd_gui_t *   gui,
                                  char const * key,
                                  char const * granularity,
                                  ulong        g,
                                  long         reference,
                                  ulong        count,
                                  ulong        id ) {
  if( FD_UNLIKELY( reference<0L || !count || count>FD_GUI_TIMELINE_QUERY_MAX_BUCKETS || g>=FD_GUI_TIMELINE_GRANULARITY_CNT ) ) return -1;
  int   stored;
  ulong merge_cnt;
  if( FD_UNLIKELY( fd_gui_timeline_tier( key, g, &stored, &merge_cnt ) ) ) return -1;
  ulong ns = fd_gui_timeline_granularity_ns( g );
  if( FD_UNLIKELY( (ulong)reference+count*ns>=(ulong)LONG_MAX ) ) return -1; /* window end must be representable */

  fd_gui_timeline_query_bucket_t * b = gui->timeline_scratch.buckets;
  for( ulong i=0UL; i<count; i++ ) {
    memset( b[ i ].fields, 0xFF, sizeof(b[ i ].fields) );
    b[ i ].slot_duration = ULONG_MAX;
    b[ i ].has_day       = 0;
    memset( b[ i ].vote_lat_sum, 0, sizeof(b[ i ].vote_lat_sum) );
    memset( b[ i ].vote_lat_cnt, 0, sizeof(b[ i ].vote_lat_cnt) );
  }
  int votes = !strcmp( key, "query_agg_votes" );

  /* The buckets are visited in ascending time order, so the record
     for the previous bucket's day is reused until the query crosses
     into the next day. */

  ulong step        = fd_gui_timeline_stored_granularity_ns[ stored ];
  ulong cur_day_idx = ULONG_MAX;
  fd_gui_timeline_day_t const * cur_day = NULL;
  for( ulong i=0UL; i<count; i++ ) {
    for( ulong j=0UL; j<merge_cnt; j++ ) {
      ulong ts      = (ulong)reference + i*ns + j*step;
      ulong day_idx = ts/(ulong)FD_GUI_TIMELINE_DAY_NS;
      if( FD_UNLIKELY( day_idx!=cur_day_idx ) ) {
        cur_day_idx = day_idx;
        cur_day     = fd_gui_timeline_day_get( gui, day_idx );
      }
      if( FD_UNLIKELY( !cur_day ) ) continue;
      b[ i ].has_day = 1;
      ulong idx = (ts%(ulong)FD_GUI_TIMELINE_DAY_NS) / step;
      for( int f=0; f<FD_GUI_TIMELINE_FIELD_CNT; f++ ) {
        if( !fd_gui_timeline_tier_has_field( stored, f ) ) continue; /* unused by this query */
        b[ i ].fields[ f ] = fd_gui_timeline_combine( b[ i ].fields[ f ], fd_gui_timeline_field_get( cur_day, (int)stored, f, idx ), f );
      }
      if( votes ) {
        for( ulong l=0UL; l<FD_GUI_VOTE_LINE_CNT; l++ ) {
          ulong sum, cnt;
          fd_gui_timeline_vote_lat_get( cur_day, l, stored, idx, &sum, &cnt );
          b[ i ].vote_lat_sum[ l ] = fd_ulong_sat_add( b[ i ].vote_lat_sum[ l ], sum );
          b[ i ].vote_lat_cnt[ l ] += cnt;
        }
      }
    }
  }
  if( votes ) {
    /* Slots still tracked are not stored yet, add them from their
       running totals. */
    for( ulong e=0UL; e<FD_GUI_VOTE_SLOT_CNT; e++ ) {
      long  ts;
      ulong ppm[ 2 ];
      if( !fd_gui_vote_stake_open( gui, e, &ts, ppm ) || ts<reference ) continue;
      ulong i = (ulong)(ts-reference)/ns;
      if( i>=count ) continue;
      for( ulong l=0UL; l<2UL; l++ ) {
        b[ i ].vote_lat_sum[ FD_GUI_VOTE_STAKE_NOTAR+l ] += ppm[ l ];
        b[ i ].vote_lat_cnt[ FD_GUI_VOTE_STAKE_NOTAR+l ]++;
      }
    }
  }
  if( !strcmp( key, "query_agg_shreds" ) ) fd_gui_timeline_duration_query( b, count );
  if( !strcmp( key, "query_agg_slots" ) ) {
    /* Counts are zero, not unknown, wherever a day record exists. */
    int counts[ 3 ] = { FD_GUI_TIMELINE_FIELD_SKIPPED, FD_GUI_TIMELINE_FIELD_MINE, FD_GUI_TIMELINE_FIELD_MINE_SKIPPED };
    for( ulong i=0UL; i<count; i++ ) {
      if( !b[ i ].has_day ) continue;
      for( int j=0; j<3; j++ ) b[ i ].fields[ counts[ j ] ] = fd_ulong_if( b[ i ].fields[ counts[ j ] ]==ULONG_MAX, 0UL, b[ i ].fields[ counts[ j ] ] );
      /* An identity switch between replay and rooting can count a skip
         that mine missed. */
      b[ i ].fields[ FD_GUI_TIMELINE_FIELD_MINE_SKIPPED ] = fd_ulong_min( b[ i ].fields[ FD_GUI_TIMELINE_FIELD_MINE_SKIPPED ], b[ i ].fields[ FD_GUI_TIMELINE_FIELD_MINE ] );
    }
  }
  jsonp_open_envelope( gui->http, "timeline", key );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  jsonp_string( gui->http, "granularity", granularity );
  jsonp_long_as_str( gui->http, "reference_ts_ns", reference );
  long avail_start = 0L, avail_end = 0L;
  int  avail = fd_gui_timeline_day_bounds( gui, &avail_start, &avail_end );
  if( FD_LIKELY( avail ) ) avail_end = fd_gui_timeline_written_end( gui, key, avail_end );
  fd_gui_timeline_avail( gui, avail, avail_start, avail_end );
#define AGG_ARRAY(name,field,string) do { \
  jsonp_open_array( gui->http, name ); \
  for( ulong i=0UL; i<count; i++ ) { \
    ulong v = b[ i ].fields[ FD_GUI_TIMELINE_FIELD_##field ]; \
    if( v==ULONG_MAX ) jsonp_null( gui->http, NULL ); \
    else if( string ) jsonp_ulong_as_str( gui->http, NULL, v ); \
    else jsonp_ulong( gui->http, NULL, v ); \
  } \
  jsonp_close_array( gui->http ); \
} while(0)
  if( !strcmp( key, "query_agg_slots" ) ) {
    AGG_ARRAY( "start_slot", START_SLOT, 0 );
    AGG_ARRAY( "end_slot", END_SLOT, 0 );
    AGG_ARRAY( "skipped", SKIPPED, 0 );
    AGG_ARRAY( "mine", MINE, 0 );
    AGG_ARRAY( "mine_skipped", MINE_SKIPPED, 0 );
  } else if( !strcmp( key, "query_agg_votes" ) ) {
    /* Average latency per line, null where the bucket has no samples
       (including buckets without a day record). */
    static char const * const lat_names[ FD_GUI_VOTE_LAT_CNT ] = {
      [ FD_GUI_VOTE_LAT_NOTAR      ] = "notarized_latency_ns",
      [ FD_GUI_VOTE_LAT_FAST_FINAL ] = "finalized_fast_latency_ns",
      [ FD_GUI_VOTE_LAT_SLOW_FINAL ] = "finalized_slow_latency_ns",
    };
    for( ulong l=0UL; l<FD_GUI_VOTE_LAT_CNT; l++ ) {
      jsonp_open_array( gui->http, lat_names[ l ] );
      for( ulong i=0UL; i<count; i++ ) {
        ulong cnt = b[ i ].vote_lat_cnt[ l ];
        if( !cnt ) jsonp_null( gui->http, NULL );
        else       jsonp_ulong( gui->http, NULL, fd_ulong_sat_mul( b[ i ].vote_lat_sum[ l ]/cnt, 1000UL ) + (b[ i ].vote_lat_sum[ l ]%cnt)*1000UL/cnt );
      }
      jsonp_close_array( gui->http );
    }
    /* Average fraction of the total stake that voted, null where the
       bucket has no sampled slots. */
    static char const * const stake_names[ 2 ] = { "notar_stake", "finalized_stake" };
    for( ulong l=0UL; l<2UL; l++ ) {
      jsonp_open_array( gui->http, stake_names[ l ] );
      for( ulong i=0UL; i<count; i++ ) {
        ulong cnt = b[ i ].vote_lat_cnt[ FD_GUI_VOTE_STAKE_NOTAR+l ];
        if( !cnt ) jsonp_null( gui->http, NULL );
        else       jsonp_double_4dp( gui->http, NULL, (double)b[ i ].vote_lat_sum[ FD_GUI_VOTE_STAKE_NOTAR+l ]/(double)cnt/1e6 );
      }
      jsonp_close_array( gui->http );
    }
  } else if( !strcmp( key, "query_agg_shreds" ) ) {
    AGG_ARRAY( "turbine", TURBINE, 0 );
    AGG_ARRAY( "repair", REPAIR, 0 );
    AGG_ARRAY( "reconstructed", RECONSTRUCTED, 0 );
    AGG_ARRAY( "published", PUBLISHED, 0 );
    jsonp_open_array( gui->http, "slot_duration" );
    for( ulong i=0UL; i<count; i++ ) {
      if( b[ i ].slot_duration==ULONG_MAX ) jsonp_null( gui->http, NULL );
      else jsonp_ulong( gui->http, NULL, b[ i ].slot_duration );
    }
    jsonp_close_array( gui->http );
  } else if( !strcmp( key, "query_agg_compute" ) ) {
    AGG_ARRAY( "compute_units", COMPUTE_UNITS, 0 );
    ulong max = ULONG_MAX;
    for( ulong i=0UL; i<count; i++ ) {
      max = fd_gui_timeline_combine( max, b[ i ].fields[ FD_GUI_TIMELINE_FIELD_MAX_COMPUTE ], FD_GUI_TIMELINE_FIELD_MAX_COMPUTE );
    }
    if( max==ULONG_MAX ) jsonp_null( gui->http, "max_compute_units" );
    else jsonp_ulong( gui->http, "max_compute_units", max );
  } else if( !strcmp( key, "query_agg_revenue" ) ) {
    AGG_ARRAY( "txn_fees", TXN_FEES, 1 );
    AGG_ARRAY( "prio_fees", PRIO_FEES, 1 );
    AGG_ARRAY( "tips", TIPS, 1 );
  } else if( !strcmp( key, "query_agg_txn" ) ) {
    AGG_ARRAY( "success_nonvote_transactions", NONVOTE_SUCCESS, 0 );
    AGG_ARRAY( "failed_nonvote_transactions", NONVOTE_FAILED, 0 );
    AGG_ARRAY( "success_vote_transactions", VOTE_SUCCESS, 0 );
    AGG_ARRAY( "failed_vote_transactions", VOTE_FAILED, 0 );
  }
#undef AGG_ARRAY
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
  return 0;
}

/* fd_gui_tile_from_ordinal is the inverse of fd_gui_tile_ordinal,
   returning ULONG_MAX for an ordinal past the reported tiles. */

static ulong
fd_gui_tile_from_ordinal( fd_gui_t * gui,
                          ulong      ordinal ) {
  for( ulong i=0UL; i<gui->summary.tile_cnt; i++ ) {
    ulong idx = gui->summary.tile[ i ];
    if( FD_UNLIKELY( !strncmp( gui->topo->tiles[ idx ].name, "bench", 5UL ) ) ) continue;
    if( !ordinal-- ) return idx;
  }
  return ULONG_MAX;
}

int
fd_gui_printf_timeline_query_agg_cpu( fd_gui_t *    gui,
                                      char const *  granularity,
                                      ulong         g,
                                      long          reference,
                                      ulong         count,
                                      ulong const * ordinals,
                                      ulong         tile_cnt,
                                      ulong         id ) {
  if( FD_UNLIKELY( reference<0L || !count || count>FD_GUI_TIMELINE_QUERY_MAX_BUCKETS || g>=FD_GUI_TIMELINE_GRANULARITY_CNT ) ) return -1;
  if( FD_UNLIKELY( !tile_cnt || tile_cnt>FD_TOPO_MAX_TILES ) ) return -1;
  ulong tiles[ FD_TOPO_MAX_TILES ];
  for( ulong t=0UL; t<tile_cnt; t++ ) {
    tiles[ t ] = fd_gui_tile_from_ordinal( gui, ordinals[ t ] );
    if( FD_UNLIKELY( tiles[ t ]==ULONG_MAX ) ) return -1;
    for( ulong u=0UL; u<t; u++ ) if( FD_UNLIKELY( tiles[ u ]==tiles[ t ] ) ) return -1;
  }

  int   stored;
  ulong merge_cnt;
  if( FD_UNLIKELY( fd_gui_timeline_tier( "query_agg_cpu", g, &stored, &merge_cnt ) ) ) return -1;
  ulong ns   = fd_gui_timeline_granularity_ns( g );
  ulong step = fd_gui_timeline_stored_granularity_ns[ stored ];
  if( FD_UNLIKELY( (ulong)reference%ns ) ) return -1; /* buckets must not cross a day */
  if( FD_UNLIKELY( (ulong)reference+count*ns>=(ulong)LONG_MAX ) ) return -1; /* window end must be representable */

  long avail_start = 0L, avail_end = 0L;
  ulong lo_day, hi_day;
  int  avail = fd_gui_timeline_tile_day_bounds( gui, &lo_day, &hi_day );
  if( FD_LIKELY( avail ) ) {
    avail_start = (long)(lo_day*(ulong)FD_GUI_TIMELINE_DAY_NS);
    avail_end   = (long)((hi_day+1UL)*(ulong)FD_GUI_TIMELINE_DAY_NS); /* records only exist for representable days */
    avail_end   = fd_gui_timeline_written_end( gui, "query_agg_cpu", avail_end );
  }

  jsonp_open_envelope( gui->http, "timeline", "query_agg_cpu" );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  jsonp_string( gui->http, "granularity", granularity );
  jsonp_long_as_str( gui->http, "reference_ts_ns", reference );
  fd_gui_timeline_avail( gui, avail, avail_start, avail_end );
  jsonp_open_array( gui->http, "utilization" );
  for( ulong t=0UL; t<tile_cnt; t++ ) {
    /* Each requested tile is merged from its own day records; a missing
       record leaves that tile's buckets empty.  The buckets are visited
       in ascending time order, so a day's record is looked up once. */
    memset( gui->timeline_scratch.cpu, 0, count*sizeof(gui->timeline_scratch.cpu[ 0 ]) );
    ulong cur_day_idx = ULONG_MAX;
    fd_gui_timeline_tile_day_t const * cur_day = NULL;
    for( ulong i=0UL; i<count; i++ ) {
      /* Query buckets are aligned multiples of the tier and days are
         multiples of every query granularity, so a bucket's tier
         buckets are contiguous within one day record. */
      ulong ts      = (ulong)reference + i*ns;
      ulong day_idx = ts/(ulong)FD_GUI_TIMELINE_DAY_NS;
      if( FD_UNLIKELY( day_idx!=cur_day_idx ) ) {
        cur_day_idx = day_idx;
        cur_day     = fd_gui_timeline_tile_day_get( gui, day_idx, tiles[ t ] );
      }
      if( FD_UNLIKELY( !cur_day ) ) continue;
      ulong idx = (ts%(ulong)FD_GUI_TIMELINE_DAY_NS) / step;
      uint  sum = 0U;
      uint  cnt = 0U;
      if( stored==FD_GUI_TIMELINE_GRANULARITY_25MS ) {
        uchar const * v = cur_day->util_25ms+idx;
        for( ulong j=0UL; j<merge_cnt; j++ ) {
          if( v[ j ]==FD_GUI_CPU_UTIL_UNKNOWN ) continue;
          sum += v[ j ]-1U; /* stored +1 */
          cnt++;
        }
      } else {
        for( ulong j=0UL; j<merge_cnt; j++ ) {
          ulong s, c;
          fd_gui_timeline_cpu_get( cur_day, stored, idx+j, &s, &c );
          sum += (uint)s;
          cnt += (uint)c;
        }
      }
      gui->timeline_scratch.cpu[ i ].sum = sum;
      gui->timeline_scratch.cpu[ i ].cnt = cnt;
    }

    jsonp_open_array( gui->http, NULL );
    for( ulong i=0UL; i<count; i++ ) {
      ulong sum = gui->timeline_scratch.cpu[ i ].sum;
      ulong cnt = gui->timeline_scratch.cpu[ i ].cnt;
      if( !cnt ) jsonp_null( gui->http, NULL );
      else jsonp_ulong( gui->http, NULL, (sum + cnt/2UL)/cnt );
    }
    jsonp_close_array( gui->http );
  }
  jsonp_close_array( gui->http );
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
  return 0;
}

static ulong
fd_gui_timeline_tile_state_get( fd_gui_timeline_tile_state_day_t const * rec,
                                int                                      stored,
                                ulong                                    idx,
                                ulong                                    s ) {
  switch( stored ) {
#define FD_GUI_TILE_STATE_GET( g, T, unit ) \
    case FD_GUI_TIMELINE_GRANULARITY_##g: return (ulong)rec->dur_##g[ idx ][ s ]*(ulong)unit;
    FD_GUI_TIMELINE_TILE_STATE_MAP( FD_GUI_TILE_STATE_GET )
#undef FD_GUI_TILE_STATE_GET
    default: FD_LOG_ERR(( "unexpected tile state granularity %d", stored ));
  }
}

int
fd_gui_printf_timeline_query_agg_tile_states( fd_gui_t *   gui,
                                              char const * granularity,
                                              ulong        g,
                                              long         reference,
                                              ulong        count,
                                              ulong        id ) {
  if( FD_UNLIKELY( reference<0L || !count || count>FD_GUI_TIMELINE_QUERY_MAX_BUCKETS || g>=FD_GUI_TIMELINE_GRANULARITY_CNT ) ) return -1;
  ulong         tile_cnt = gui->tile_state.pos_cnt;
  ulong const * tiles    = gui->tile_state.topo_idx;

  int   stored;
  ulong merge_cnt;
  if( FD_UNLIKELY( fd_gui_timeline_tier( "query_agg_tile_states", g, &stored, &merge_cnt ) ) ) return -1;
  long ns   = (long)fd_gui_timeline_granularity_ns( g );
  long step = (long)fd_gui_timeline_stored_granularity_ns[ stored ];
  if( FD_UNLIKELY( (ulong)reference+count*(ulong)ns>=(ulong)LONG_MAX ) ) return -1; /* window end must be representable */

  ulong lo_day, hi_day;
  int  avail = fd_gui_timeline_tile_state_day_bounds( gui, &lo_day, &hi_day );

  jsonp_open_envelope( gui->http, "timeline", "query_agg_tile_states" );
  jsonp_ulong( gui->http, "id", id );
  jsonp_open_object( gui->http, "value" );
  jsonp_string( gui->http, "granularity", granularity );
  jsonp_long_as_str( gui->http, "reference_ts_ns", reference );
  /* records only exist for representable days */
  long avail_start = avail ? (long)(lo_day*(ulong)FD_GUI_TIMELINE_DAY_NS) : 0L;
  long avail_end   = avail ? fd_gui_timeline_written_end( gui, "query_agg_tile_states", (long)((hi_day+1UL)*(ulong)FD_GUI_TIMELINE_DAY_NS) ) : 0L;
  fd_gui_timeline_avail( gui, avail, avail_start, avail_end );
  jsonp_open_array( gui->http, "tiles" );
  for( ulong t=0UL; t<tile_cnt; t++ ) {
    ulong ordinal = fd_gui_tile_ordinal( gui, tiles[ t ] );
    if( FD_LIKELY( ordinal!=ULONG_MAX ) ) jsonp_ulong( gui->http, NULL, ordinal );
    else                                  jsonp_null( gui->http, NULL );
  }
  jsonp_close_array( gui->http );
  jsonp_open_array( gui->http, "tile_states" );
  for( ulong t=0UL; t<tile_cnt; t++ ) {
    /* Like query_agg_cpu: buckets ascend, a bucket's tier buckets are
       contiguous within one day record.  Idle is the bucket's recorded
       time not in another state. */
    memset( gui->timeline_scratch.agg_tile_states, 0, count*sizeof(gui->timeline_scratch.agg_tile_states[ 0 ]) );
    ulong cur_day_idx = ULONG_MAX;
    fd_gui_timeline_tile_state_day_t const * cur_day = NULL;
    for( ulong i=0UL; i<count; i++ ) {
      long  ts      = reference + (long)i*ns;
      ulong day_idx = (ulong)ts/(ulong)FD_GUI_TIMELINE_DAY_NS;
      if( FD_UNLIKELY( day_idx!=cur_day_idx ) ) {
        cur_day_idx = day_idx;
        cur_day     = fd_gui_timeline_tile_state_day_get( gui, day_idx, tiles[ t ] );
      }
      if( FD_UNLIKELY( !cur_day ) ) continue;
      if( !cur_day->last_ns ) continue;
      long known = fd_long_min( ts+ns, cur_day->last_ns ) - fd_long_max( ts, cur_day->first_ns );
      if( known<=0L ) continue;
      ulong   idx = (ulong)(ts%FD_GUI_TIMELINE_DAY_NS) / (ulong)step;
      ulong * v   = gui->timeline_scratch.agg_tile_states[ i ].ns;
      ulong   sum = 0UL;
      for( ulong s=1UL; s<FD_GUI_TILE_STATE_CNT; s++ ) {
        for( ulong j=0UL; j<merge_cnt; j++ ) v[ s ] += fd_gui_timeline_tile_state_get( cur_day, stored, idx+j, s-1UL );
        sum += v[ s ];
      }
      v[ FD_GUI_TILE_STATE_IDLE ] = (ulong)known - fd_ulong_min( sum, (ulong)known );
      gui->timeline_scratch.agg_tile_states[ i ].have = 1;
    }

    jsonp_open_array( gui->http, NULL );
    for( ulong s=0UL; s<FD_GUI_TILE_STATE_CNT; s++ ) {
      jsonp_open_array( gui->http, NULL );
      for( ulong i=0UL; i<count; i++ ) {
        if( !gui->timeline_scratch.agg_tile_states[ i ].have ) jsonp_null( gui->http, NULL );
        else jsonp_ulong( gui->http, NULL, gui->timeline_scratch.agg_tile_states[ i ].ns[ s ]/1000UL );
      }
      jsonp_close_array( gui->http );
    }
    jsonp_close_array( gui->http );
  }
  jsonp_close_array( gui->http );
  jsonp_close_object( gui->http );
  jsonp_close_envelope( gui->http );
  return 0;
}
