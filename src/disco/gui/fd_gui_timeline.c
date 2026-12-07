#include "fd_gui.h"
#include "fd_gui_hist.h"
#include "fd_gui_metrics.h"
#include "../metrics/fd_metrics.h"
#include "../../choreo/votor/fd_vote.h"
#include "../../disco/pack/fd_pack_cost.h"
#include "../../discof/admin/fd_adminctl.h"
#include "../../discof/failover/fd_failover_bus.h"

void
fd_gui_timeline_event_record( fd_gui_t * gui,
                              uint       kind,
                              ulong      slot,
                              long       ts,
                              ulong      identity ) {
  if( FD_UNLIKELY( ts<0L || ts==LONG_MAX ) ) return;
  fd_gui_timeline_event_t * e = &gui->events.ring[ gui->events.cnt%FD_GUI_TIMELINE_EVENT_MAX ];
  if( FD_UNLIKELY( gui->events.cnt>=FD_GUI_TIMELINE_EVENT_MAX ) ) {
    gui->events.evicted    = 1;
    gui->events.evicted_ts = fd_long_max( gui->events.evicted_ts, e->ts );
  }
  *e = (fd_gui_timeline_event_t){ .ts=ts, .slot=slot, .identity=identity, .kind=kind };
  gui->events.cnt++;
}

static void
fd_gui_identity_stake_cstr( fd_gui_t *    gui,
                            uchar const * identity,
                            char *        buf,
                            ulong         buf_sz ) {
  fd_gui_epoch_t const * epoch = fd_gui_current_epoch( gui );
  if( FD_UNLIKELY( !epoch ) ) { fd_cstr_printf( buf, buf_sz, NULL, "Unknown Stake" ); return; }
  ulong lamports = 0UL;
  for( ulong i=0UL; i<epoch->stakes_cnt; i++ ) {
    if( !memcmp( epoch->stakes[ i ].id_key.uc, identity, 32UL ) ) lamports = fd_ulong_sat_add( lamports, epoch->stakes[ i ].stake );
  }
  double sol = (double)lamports/1e9;
  if(      sol>=1e9 ) fd_cstr_printf( buf, buf_sz, NULL, "%.1fB Sol Stake", sol/1e9 );
  else if( sol>=1e6 ) fd_cstr_printf( buf, buf_sz, NULL, "%.1fM Sol Stake", sol/1e6 );
  else if( sol>=1e3 ) fd_cstr_printf( buf, buf_sz, NULL, "%.1fK Sol Stake", sol/1e3 );
  else                fd_cstr_printf( buf, buf_sz, NULL, "%.0f Sol Stake",  sol     );
}

FD_FN_CONST static char const *
fd_gui_identity_result_name( ulong result ) {
  switch( result ) {
  case FD_ADMINCTL_RESULT_SUCCESS:                     return "success";
  case FD_ADMINCTL_RESULT_UNKNOWN_COMMAND:             return "unknown_command";
  case FD_ADMINCTL_RESULT_ABI_VERSION_MISMATCH:        return "abi_version_mismatch";
  case FD_ADMINCTL_RESULT_ABI_SIZE_MISMATCH:           return "abi_size_mismatch";
  case FD_ADMINCTL_RESULT_UNSUPPORTED:                 return "unsupported";
  case FD_SET_IDENTITY_RESULT_KEYPAIR_MISMATCH:        return "keypair_mismatch";
  case FD_SET_IDENTITY_RESULT_INVALID_VOTE_HISTORY:    return "invalid_vote_history";
  case FD_SET_IDENTITY_RESULT_SAME_IDENTITY:           return "same_identity";
  case FD_SET_IDENTITY_RESULT_AUTHORIZED_VOTER:        return "authorized_voter";
  case FD_FAILOVER_CONTROL_RESULT_BUSY:                return "busy";
  case FD_FAILOVER_CONTROL_RESULT_NOT_HOLDER:          return "not_holder";
  case FD_FAILOVER_CONTROL_RESULT_IN_PROGRESS:         return "in_progress";
  case FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED:     return "handoff_aborted";
  case FD_FAILOVER_CONTROL_RESULT_PEER_HOLDS:          return "peer_holds";
  case FD_FAILOVER_CONTROL_RESULT_NO_FINAL_HISTORY:    return "no_final_history";
  case FD_FAILOVER_CONTROL_RESULT_NO_HOLDER_ADDRESS:   return "no_holder_address";
  case FD_FAILOVER_CONTROL_RESULT_REPLAY_BEHIND:       return "replay_behind";
  case FD_FAILOVER_CONTROL_RESULT_TIMEOUT:             return "timeout";
  case FD_FAILOVER_CONTROL_RESULT_PEER_RESTARTED:      return "peer_restarted";
  case FD_FAILOVER_CONTROL_RESULT_ADOPTION_FAILED:     return "adoption_failed";
  case FD_FAILOVER_CONTROL_RESULT_SWITCH_FAILED:       return "switch_failed";
  case FD_FAILOVER_CONTROL_RESULT_HOLDS_OTHER:         return "holds_other";
  case FD_FAILOVER_CONTROL_RESULT_IDENTITY_CHANGED:    return "identity_changed";
  case FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE:         return "holder_live";
  case FD_FAILOVER_CONTROL_RESULT_NO_PEER:             return "no_peer";
  case FD_FAILOVER_CONTROL_RESULT_ALREADY_HOLDS:       return "already_holds";
  case FD_FAILOVER_CONTROL_RESULT_HANDED_OFF:          return "handed_off";
  default:                                             return NULL;
  }
}

static uint
fd_gui_identity_kind( fd_admin_gui_event_t const * ev ) {
  switch( ev->kind ) {
  case FD_ADMIN_GUI_EVENT_SET_IDENTITY:     return FD_GUI_TIMELINE_EVENT_IDENTITY_SET;
  case FD_ADMIN_GUI_EVENT_FAILOVER_PROMOTE: return FD_GUI_TIMELINE_EVENT_IDENTITY_PROMOTE;
  case FD_ADMIN_GUI_EVENT_FAILOVER_DEMOTE:  return FD_GUI_TIMELINE_EVENT_IDENTITY_HANDOFF;
  case FD_ADMIN_GUI_EVENT_FAILOVER_CMD:
    if( ev->reason==FD_ADMIN_GUI_REASON_UNREADABLE ) return FD_GUI_TIMELINE_EVENT_IDENTITY_PROMOTE;
    if( ev->cmd==FD_ADMINCTL_FAILOVER_CMD_PROMOTE || (ev->flags & FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER) ) return FD_GUI_TIMELINE_EVENT_IDENTITY_TAKEOVER;
    return FD_GUI_TIMELINE_EVENT_IDENTITY_PROMOTE;
  default: return 0U;
  }
}

static void
fd_gui_identity_notes( fd_admin_gui_event_t const * ev,
                       char *                       notes ) {
  ulong len = 0UL;
  char * p  = fd_cstr_init( notes );
# define NOTE( s ) do { char const * _s = (s); ulong _l = strlen( _s ); \
                        if( len && len+1UL<FD_GUI_IDENTITY_NOTES_MAX ) { p = fd_cstr_append_char( p, ' ' ); len += 1UL; } \
                        _l = fd_ulong_min( _l, FD_GUI_IDENTITY_NOTES_MAX-1UL-len ); \
                        p = fd_cstr_append_text( p, _s, _l ); len += _l; } while(0)
  int cmd  = ev->kind==FD_ADMIN_GUI_EVENT_FAILOVER_CMD;
  int peer = ev->kind==FD_ADMIN_GUI_EVENT_FAILOVER_PROMOTE || ev->kind==FD_ADMIN_GUI_EVENT_FAILOVER_DEMOTE;
  int ok   = ev->result==FD_ADMINCTL_RESULT_SUCCESS || ev->result==FD_FAILOVER_CONTROL_RESULT_ALREADY_HOLDS;
  if( ev->reason==FD_ADMIN_GUI_REASON_UNREADABLE ) {
    if( cmd ) NOTE( "The command could not be read, likely because the command line tool and the validator are different versions." );
  } else if( ev->reason==FD_ADMIN_GUI_REASON_STALE ) {
    NOTE( "The failover request was dropped because set-identity changed this node's identity after the request was made." );
  } else if( ev->kind==FD_ADMIN_GUI_EVENT_SET_IDENTITY ) {
    if( ev->result==FD_SET_IDENTITY_RESULT_KEYPAIR_MISMATCH ) NOTE( "The public key in the key file does not match its private key." );
  } else if( peer ) {
    if( !ok ) NOTE( ev->kind==FD_ADMIN_GUI_EVENT_FAILOVER_PROMOTE ?
                    "The demoted node handed over the staked identity after a failover command was run on it." :
                    "A failover command on the promoted node asked this node, the demoted node, to hand over the staked identity and switch to a dummy key." );
  } else if( ev->result==FD_ADMINCTL_RESULT_UNKNOWN_COMMAND ) {
    ulong known = FD_ADMINCTL_FAILOVER_FLAG_YES|FD_ADMINCTL_FAILOVER_FLAG_FORCE|FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER;
    int   force = !!(ev->flags & FD_ADMINCTL_FAILOVER_FLAG_FORCE), takeover = !!(ev->flags & FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER);
    if(      ev->cmd>=FD_ADMINCTL_FAILOVER_CMD_CNT )                   NOTE( "The command was refused because this validator does not know it." );
    else if( ev->flags & ~known )                                     NOTE( "The command was refused because it had options this validator does not know." );
    else if( force && !takeover )                                     NOTE( "The command was refused because --force can only be used with failover takeover." );
    else if( ev->cmd==FD_ADMINCTL_FAILOVER_CMD_PROMOTE && !takeover ) NOTE( "The command was refused because it asked to take the identity without being a takeover." );
    else                                                              NOTE( "The command was refused because it was malformed." );
  } else if( ev->result==FD_ADMINCTL_RESULT_UNSUPPORTED ) {
    NOTE( "Failover is not enabled on this validator." );
  } else if( cmd ) {
    int force = !!(ev->flags & FD_ADMINCTL_FAILOVER_FLAG_FORCE);
    if(      ev->cmd==FD_ADMINCTL_FAILOVER_CMD_PREFLIGHT ) NOTE( "This was the check a failover command runs first, and it refused before anything changed." );
    else if( ev->cmd==FD_ADMINCTL_FAILOVER_CMD_PROMOTE   ) NOTE( "This was the second attempt of a takeover: the promoted node took the staked identity without help from the demoted node." );
    else if( ev->flags & FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER ) NOTE( "This was the first attempt of a takeover: the promoted node asked the demoted node to hand over the staked identity." );
    if( force ) {
      int live = !!(ev->bypassed & FD_FAILOVER_BYPASS_HOLDER_LIVE);
      int seen = !!(ev->bypassed & FD_FAILOVER_BYPASS_HOLDER_SEEN);
      if(      live && seen ) NOTE( "It went ahead only because of --force: the demoted node still looked alive and was seen running the staked identity." );
      else if( live         ) NOTE( "It went ahead only because of --force: the demoted node still looked alive." );
      else if( seen         ) NOTE( "It went ahead only because of --force: the demoted node was seen running the staked identity." );
      else if( ok && ev->cmd!=FD_ADMINCTL_FAILOVER_CMD_PREFLIGHT ) NOTE( "It was run with --force, but would have worked without it because the demoted node already looked down." );
      else                    NOTE( "It was run with --force." );
    }
    if( ev->bypassed & FD_FAILOVER_BYPASS_HISTORY_INCOMPLETE ) NOTE( "The promoted node started voting without the demoted node's record of past votes." );
    if( ev->retargeted && !ok ) NOTE( "The failover target changed while the command was running." );
  }
# undef NOTE
  fd_cstr_fini( p );
}

static uchar const fd_gui_identity_unknown_key[ 32 ] = { /* base58 Unknown111111111111111111111111111111111111 */
  0x07, 0x1e, 0x6a, 0xcc, 0xa1, 0x12, 0x9d, 0xcf,
  0x2f, 0x10, 0xd7, 0xb1, 0xee, 0xcb, 0x94, 0x50,
  0xad, 0x22, 0x6f, 0xf0, 0xdb, 0x0e, 0xc1, 0x22,
  0x20, 0xd5, 0xc4, 0x90, 0x00, 0x00, 0x00, 0x00 };

void
fd_gui_handle_identity_event( fd_gui_t *                   gui,
                              fd_admin_gui_event_t const * event ) {
  uint kind = fd_gui_identity_kind( event );
  if( FD_UNLIKELY( !kind ) ) return;
  ulong idx = gui->identity_events.cnt%FD_GUI_IDENTITY_EVENT_MAX;
  fd_gui_identity_event_t * dst = &gui->identity_events.event[ idx ];
  dst->ts_ns = event->ts_ns;
  dst->kind  = kind;
  fd_memcpy( dst->from, event->from, 32UL );
  fd_memcpy( dst->to, event->reason==FD_ADMIN_GUI_REASON_UNREADABLE ? fd_gui_identity_unknown_key : event->to, 32UL );
  char const * name = event->reason==FD_ADMIN_GUI_REASON_STALE ? "stale" : fd_gui_identity_result_name( event->result );
  if( name ) fd_cstr_ncpy( dst->result, name, sizeof(dst->result) );
  else       fd_cstr_printf( dst->result, sizeof(dst->result), NULL, "%#lx", event->result );
  fd_gui_identity_notes( event, dst->notes );
  if( event->result==FD_ADMINCTL_RESULT_SUCCESS && event->reason!=FD_ADMIN_GUI_REASON_STALE ) {
    char from[ 64 ]; char to[ 64 ]; char line[ 160 ];
    fd_gui_identity_stake_cstr( gui, dst->from, from, sizeof(from) );
    fd_gui_identity_stake_cstr( gui, dst->to,   to,   sizeof(to)   );
    ulong line_len;
    fd_cstr_printf( line, sizeof(line), &line_len, "%s -> %s", from, to );
    ulong len = strlen( dst->notes );
    ulong max = FD_GUI_IDENTITY_NOTES_MAX-1UL-line_len;
    if( len ) {
      len = fd_ulong_min( len, max-1UL );
      dst->notes[ len++ ] = ' ';
    }
    fd_memcpy( dst->notes+len, line, line_len+1UL );
  }
  gui->identity_events.slot[ idx ] = gui->summary.slot_estimated;
  fd_gui_timeline_event_record( gui, kind, gui->summary.slot_estimated, dst->ts_ns, gui->identity_events.cnt );
  gui->identity_events.cnt++;
}

void
fd_gui_timeline_record_boot( fd_gui_t * gui ) {
  ulong slot = fd_gui_boot_snapshot_slot( gui );
  if( FD_UNLIKELY( slot==ULONG_MAX ) ) return;
  if( !gui->events.boot ) {
    fd_gui_timeline_event_record( gui, FD_GUI_TIMELINE_EVENT_BOOT, slot, gui->summary.startup_time_nanos, ULONG_MAX );
    if( gui->events.cnt && gui->events.ring[ (gui->events.cnt-1UL)%FD_GUI_TIMELINE_EVENT_MAX ].kind==FD_GUI_TIMELINE_EVENT_BOOT ) gui->events.boot = gui->events.cnt;
    return;
  }
  /* The incremental snapshot loads after the full one: boot is at the
     snapshot this run actually started from. */
  ulong seq = gui->events.boot-1UL;
  if( FD_LIKELY( seq+FD_GUI_TIMELINE_EVENT_MAX>=gui->events.cnt ) ) gui->events.ring[ seq%FD_GUI_TIMELINE_EVENT_MAX ].slot = slot;
}

fd_gui_timeline_granularity_t const fd_gui_timeline_granularities[ FD_GUI_TIMELINE_GRANULARITY_CNT ] = {
  { "25ms",  25000000UL       },
  { "50ms",  50000000UL       },
  { "100ms", 100000000UL      },
  { "250ms", 250000000UL      },
  { "500ms", 500000000UL      },
  { "1s",    1000000000UL     },
  { "2s",    2000000000UL     },
  { "4s",    4000000000UL     },
  { "8s",    8000000000UL     },
  { "15s",   15000000000UL    },
  { "30s",   30000000000UL    },
  { "1m",    60000000000UL    },
  { "2m",    120000000000UL   },
  { "4m",    240000000000UL   },
  { "8m",    480000000000UL   },
  { "15m",   900000000000UL   },
  { "30m",   1800000000000UL  },
  { "1h",    3600000000000UL  },
  { "2h",    7200000000000UL  },
  { "4h",    14400000000000UL },
  { "8h",    28800000000000UL },
  { "12h",   43200000000000UL },
  { "1d",    86400000000000UL }
};

ulong const fd_gui_timeline_stored_granularity_ns[ FD_GUI_TIMELINE_STORED_GRANULARITY_CNT ] = {
  [ FD_GUI_TIMELINE_GRANULARITY_25MS  ] = 25000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_100MS ] = 100000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_250MS ] = 250000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_2S    ] = 2000000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_15S   ] = 15000000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_2M    ] = 120000000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_15M   ] = 900000000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_2H    ] = 7200000000000UL,
  [ FD_GUI_TIMELINE_GRANULARITY_12H   ] = 43200000000000UL
};

/* Stored tiers available to each aggregate query.  The shortest tier
   is the query's minimum granularity.  FD_GUI_TIMELINE_TIERS_DAY are
   the tiers holding every field of the day record. */

#define FD_GUI_TIMELINE_TIERS_DAY ( (1UL<<FD_GUI_TIMELINE_GRANULARITY_250MS) | (1UL<<FD_GUI_TIMELINE_GRANULARITY_2S)  | \
                                   (1UL<<FD_GUI_TIMELINE_GRANULARITY_15S)   | (1UL<<FD_GUI_TIMELINE_GRANULARITY_2M)  | \
                                   (1UL<<FD_GUI_TIMELINE_GRANULARITY_15M)   | (1UL<<FD_GUI_TIMELINE_GRANULARITY_2H)  | \
                                   (1UL<<FD_GUI_TIMELINE_GRANULARITY_12H) )

static ulong
fd_gui_timeline_tiers( char const * key ) {
  if( !strcmp( key, "query_agg_cpu" ) ) return FD_GUI_TIMELINE_TIERS_DAY | (1UL<<FD_GUI_TIMELINE_GRANULARITY_25MS);
  if( !strcmp( key, "query_agg_compute" ) ||
      !strcmp( key, "query_agg_revenue" ) ) return FD_GUI_TIMELINE_TIERS_DAY | (1UL<<FD_GUI_TIMELINE_GRANULARITY_100MS);
  if( !strcmp( key, "query_agg_shreds" ) ||
      !strcmp( key, "query_agg_tile_states" ) ||
      !strcmp( key, "query_agg_slots"  ) ||
      !strcmp( key, "query_agg_txn"    ) ||
      !strcmp( key, "query_agg_votes"  ) ) return FD_GUI_TIMELINE_TIERS_DAY;
  return 0UL;
}

int
fd_gui_timeline_tier( char const * key,
                      ulong        g,
                      int *        stored,
                      ulong *      merge_cnt ) {
  if( FD_UNLIKELY( g>=FD_GUI_TIMELINE_GRANULARITY_CNT ) ) return -1;
  ulong tiers = fd_gui_timeline_tiers( key );
  if( FD_UNLIKELY( !tiers ) ) return -1;
  ulong ns = fd_gui_timeline_granularity_ns( g );
  if( FD_UNLIKELY( ns<fd_gui_timeline_stored_granularity_ns[ fd_ulong_find_lsb( tiers ) ] ) ) return -1;
  for( int t=(int)FD_GUI_TIMELINE_STORED_GRANULARITY_CNT-1; t>=0; t-- ) {
    if( !(tiers & (1UL<<t)) ) continue;
    ulong tier_ns = fd_gui_timeline_stored_granularity_ns[ t ];
    if( tier_ns>ns || ns%tier_ns ) continue;
    *stored    = t;
    *merge_cnt = ns/tier_ns;
    return 0;
  }
  return -1;
}

/* fd_gui_timeline_day_end_ns returns the end timestamp of the calendar
   day day_idx. */

static inline long
fd_gui_timeline_day_end_ns( ulong day_idx ) {
  if( FD_UNLIKELY( day_idx>=(ulong)LONG_MAX/(ulong)FD_GUI_TIMELINE_DAY_NS ) ) return LONG_MAX;
  return (long)((day_idx+1UL)*(ulong)FD_GUI_TIMELINE_DAY_NS);
}

fd_gui_timeline_day_t *
fd_gui_timeline_day_get( fd_gui_t * gui,
                         ulong      day_idx ) {
  long end_time_ns = fd_gui_timeline_day_end_ns( day_idx );
  if( FD_UNLIKELY( !gui->db || !gui->hist || end_time_ns==LONG_MAX ) ) return NULL;

  fd_gui_hist_iter_t it;
  if( FD_UNLIKELY( fd_gui_hist_range_begin( gui, &it, FD_GUI_HIST_TIMELINE_DAY, end_time_ns, end_time_ns, NULL, NULL ) ) ) return NULL;
  fd_gui_timeline_day_t * day = fd_gui_hist_range_next( &it ) ? (fd_gui_timeline_day_t *)it.rec : NULL;
  fd_gui_hist_range_end( &it );
  return day;
}

/* fd_gui_timeline_day_creatable returns 1 if a record for day_idx may
   be created at time now: no later than tomorrow (event clocks can run
   slightly ahead) and no earlier than yesterday. */

static inline int
fd_gui_timeline_day_creatable( ulong day_idx,
                               long  now ) {
  if( FD_UNLIKELY( now<0L || fd_gui_timeline_day_end_ns( day_idx )==LONG_MAX ) ) return 0;
  ulong today = (ulong)now/(ulong)FD_GUI_TIMELINE_DAY_NS;
  return day_idx<=today+1UL && day_idx+1UL>=today;
}

/* fd_gui_timeline_day_for_event returns the record for the day an
   event belongs to, creating an empty one if needed, or NULL.  Records
   are zero-initialized (zero reads as no data), which the store does
   cheaply (see fd_gui_store_zero). */

static fd_gui_timeline_day_t *
fd_gui_timeline_day_for_event( fd_gui_t * gui,
                               ulong      day_idx,
                               long       now ) {
  fd_gui_timeline_day_t * day = fd_gui_timeline_day_get( gui, day_idx );
  if( FD_LIKELY( day ) || FD_UNLIKELY( !gui->db || !gui->hist || !fd_gui_timeline_day_creatable( day_idx, now ) ) ) return day;
  /* The day DB is a time series, so days are created in order. */
  long end_time_ns = fd_gui_timeline_day_end_ns( day_idx );
  long first, last;
  if( fd_gui_store_ts_live_timestamp_bounds( gui->db, FD_GUI_HIST_TIMELINE_DAY, &first, &last ) && last>=end_time_ns ) return NULL;
  day = fd_gui_hist_ts_emplace( gui, FD_GUI_HIST_TIMELINE_DAY, end_time_ns );
  if( FD_UNLIKELY( !day ) ) return NULL;
  fd_gui_store_zero( gui->db, day, sizeof(fd_gui_timeline_day_t) );
  day->insert_time_ns = now;
  day->end_time_ns    = end_time_ns;
  return day;
}

/* fd_gui_timeline_tile_rec returns the record of tile_idx for day_idx
   in per-tile day DB dbi (records of rec_sz bytes, starting with their
   key then insert_time_ns), creating an empty one if needed, or NULL. */

static void *
fd_gui_timeline_tile_rec( fd_gui_t * gui,
                          int        dbi,
                          ulong      rec_sz,
                          ulong      day_idx,
                          ulong      tile_idx,
                          long       now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return NULL;
  fd_gui_hist_tile_day_key_t key = { .day_idx=day_idx, .tile_idx=tile_idx };
  void * rec = fd_gui_hist_kv_get( gui, dbi, &key );
  if( FD_LIKELY( rec ) || FD_UNLIKELY( !fd_gui_timeline_day_creatable( day_idx, now ) ) ) return rec;
  rec = fd_gui_hist_kv_get_or_create( gui, dbi, &key );
  if( FD_UNLIKELY( !rec ) ) return NULL;
  fd_gui_store_zero( gui->db, rec, rec_sz );
  *(fd_gui_hist_tile_day_key_t *)rec           = key;
  *(long *)((uchar *)rec+sizeof(key))          = now; /* insert_time_ns */
  return rec;
}

/* fd_gui_timeline_count_add adds 1 to field in the bucket containing
   ts_ns, at every stored granularity of day. */

static void
fd_gui_timeline_count_add( fd_gui_timeline_day_t * day,
                           int                     field,
                           long                    ts_ns ) {
  ulong day_ns = (ulong)ts_ns % (ulong)FD_GUI_TIMELINE_DAY_NS;
  for( int g=FD_GUI_TIMELINE_GRANULARITY_250MS; g<(int)FD_GUI_TIMELINE_STORED_GRANULARITY_CNT; g++ ) {
    fd_gui_timeline_field_accum( day, g, field, day_ns/fd_gui_timeline_stored_granularity_ns[ g ], 1UL );
  }
}

/* Record leader_skip, epoch_start, and catch_up events for newly rooted
   slot s once its interval is known. */

static void
fd_gui_timeline_record_rooted( fd_gui_t *             gui,
                               fd_gui_epoch_t const * epoch,
                               ulong                  s ) {
  ulong idx   = s - epoch->start_slot;
  uchar state = epoch->timeline_slot_state[ idx ];
  long  rs    = epoch->timeline_slot_start_ns[ idx ];
  long  re    = epoch->timeline_slot_end_ns[ idx ];
  long  start = rs>=0L && rs!=LONG_MAX ? rs : ( re>=0L && re!=LONG_MAX ? re : LONG_MAX );

  if( (state & FD_GUI_TIMELINE_SLOT_STATE_SKIPPED) && rs>=0L && re>rs && re!=LONG_MAX ) {
    /* STATE_MINE only means our block replayed; a leader slot we never
       produced must still count, so check the schedule. */
    fd_pubkey_t const * leader = fd_gui_get_slot_leader( epoch, s );
    if( leader && !memcmp( leader->uc, gui->summary.identity_key->uc, 32UL ) ) {
      fd_gui_timeline_event_record( gui, FD_GUI_TIMELINE_EVENT_LEADER_SKIP, s, rs+(re-rs)/2L, ULONG_MAX );
    }
  }
  if( start==LONG_MAX ) return;
  if( s==epoch->start_slot ) fd_gui_timeline_event_record( gui, FD_GUI_TIMELINE_EVENT_EPOCH_START, s, start, ULONG_MAX );
  ulong first = fd_gui_first_replay_slot( gui );
  if( !gui->events.catch_up && first!=ULONG_MAX && s>=first ) {
    /* A rooted slot right after the snapshot can lack an interval
       (skipped with nothing replayed before it to bound its start):
       the next rooted slot with one stands in. */
    fd_gui_timeline_event_record( gui, FD_GUI_TIMELINE_EVENT_CATCH_UP, first, start, ULONG_MAX );
    gui->events.catch_up = 1;
  }
}

/* fd_gui_timeline_root_block records the timeline interval of newly
   rooted block c and of the skipped slots between c and its parent.
   Skipped slots at or below prev_rooted were recorded by an earlier
   root.  c must be a copy: creating day records can evict slot
   records. */

void
fd_gui_timeline_root_block( fd_gui_t *            gui,
                            fd_gui_slot_t const * c,
                            ulong                 prev_rooted,
                            long                  now ) {
  long ct = c->completed_time;
  long pt = c->parent_completed_time;
  if( FD_UNLIKELY( ct<0L || ct==LONG_MAX || c->parent_slot>=c->slot ) ) return;
  int   have_pt = pt>=0L && pt<=ct;
  ulong count   = c->slot - c->parent_slot;       /* slots advanced: count-1 skipped, then c */
  ulong dur     = fd_ulong_if( have_pt, (ulong)(ct-pt), 0UL );

  for( ulong k=1UL; k<=count; k++ ) {
    ulong s = c->parent_slot + k;
    if( prev_rooted!=ULONG_MAX && s<=prev_rooted ) continue;
    fd_gui_epoch_t * epoch = fd_gui_get_epoch_by_slot( gui, s );
    if( FD_UNLIKELY( !epoch || s<epoch->start_slot || s-epoch->start_slot>=fd_ulong_min( epoch->slot_cnt, MAX_SLOTS_PER_EPOCH ) ) ) continue;
    ulong idx   = s - epoch->start_slot;
    uchar state = epoch->timeline_slot_state[ idx ];
    uchar flags = (uchar)(FD_GUI_TIMELINE_SLOT_STATE_VALID | (state & FD_GUI_TIMELINE_SLOT_STATE_STARTED));
    long  first = (state & FD_GUI_TIMELINE_SLOT_STATE_STARTED) ? epoch->timeline_slot_first_shred_ns[ idx ] : LONG_MAX;

    if( k==count ) {
      /* c landed: first shred arrival to replay completion. */
      epoch->timeline_slot_start_ns[ idx ]  = first;
      epoch->timeline_slot_end_ns[ idx ]    = ct;
      epoch->timeline_slot_shred_cnt[ idx ] = c->shred_cnt;
      epoch->timeline_slot_state[ idx ]     = (uchar)(flags | (c->mine ? FD_GUI_TIMELINE_SLOT_STATE_MINE : 0U));
      fd_gui_epoch_timeline_slot_note( epoch, idx );
      fd_gui_timeline_record_rooted( gui, epoch, s );
      continue;
    }

    /* s was skipped.  If a fork of it replayed, use the earliest
       completion; otherwise give it an even share of the parent -> c
       gap. */
    long end_ns    = LONG_MAX;
    uint shred_cnt = UINT_MAX;
    fd_gui_hist_kv_slot_iter_t it[ 1 ];
    for( fd_gui_hist_kv_iter_begin( gui, it, FD_GUI_HIST_SLOT, s ); it->rec; fd_gui_hist_kv_iter_next( it ) ) {
      fd_gui_slot_t const * fork = (fd_gui_slot_t const *)it->rec;
      if( fork->completed_time>=0L && fork->completed_time<end_ns ) { end_ns = fork->completed_time; shred_cnt = fork->shred_cnt; }
    }
    int  replayed = end_ns!=LONG_MAX;
    long lo       = pt + (long)(((uint128)(k-1UL)*dur)/count);
    long hi       = pt + (long)(((uint128)k*dur)/count);
    epoch->timeline_slot_start_ns[ idx ]  = replayed ? first     : (have_pt ? lo : LONG_MAX);
    epoch->timeline_slot_end_ns[ idx ]    = replayed ? end_ns    : (have_pt ? hi : LONG_MAX);
    epoch->timeline_slot_shred_cnt[ idx ] = replayed ? shred_cnt : UINT_MAX;
    /* Our block for s replayed but did not land.  Uses the current
       identity, like query_events. */
    int mine = replayed && fd_gui_slot_is_mine( gui, s );
    epoch->timeline_slot_state[ idx ] = (uchar)(flags | FD_GUI_TIMELINE_SLOT_STATE_SKIPPED | (mine ? FD_GUI_TIMELINE_SLOT_STATE_MINE : 0U));
    fd_gui_epoch_timeline_slot_note( epoch, idx );
    fd_gui_timeline_record_rooted( gui, epoch, s );

    /* Day aggregates last, since creating a day can evict records.  A
       skip with no parent time has no midpoint and is not counted. */
    if( have_pt ) {
      long mid = lo+(hi-lo)/2L;
      fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)mid/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
      if( day ) fd_gui_timeline_count_add( day, FD_GUI_TIMELINE_FIELD_SKIPPED, mid );
    }
    if( mine ) {
      fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)end_ns/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
      if( day ) fd_gui_timeline_count_add( day, FD_GUI_TIMELINE_FIELD_MINE_SKIPPED, end_ns );
    }
  }
}


void
fd_gui_timeline_handle_fec( fd_gui_t * gui,
                            ulong      slot,
                            int        published,
                            long       timestamp_ns,
                            ulong      turbine,
                            ulong      repair,
                            ulong      reconstructed,
                            long       now ) {
  if( FD_UNLIKELY( slot==ULONG_MAX || timestamp_ns<0L || timestamp_ns==LONG_MAX ||
                   turbine>2UL*FD_FEC_SHRED_CNT || repair>2UL*FD_FEC_SHRED_CNT ||
                   reconstructed>2UL*FD_FEC_SHRED_CNT ) ) return;
  fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)timestamp_ns/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
  if( FD_UNLIKELY( !day ) ) return;
  ulong day_ns = (ulong)timestamp_ns % (ulong)FD_GUI_TIMELINE_DAY_NS;
  for( int g=FD_GUI_TIMELINE_GRANULARITY_250MS; g<(int)FD_GUI_TIMELINE_STORED_GRANULARITY_CNT; g++ ) {
    ulong idx = day_ns / fd_gui_timeline_stored_granularity_ns[ g ];
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_START_SLOT,    idx, slot );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_END_SLOT,      idx, slot );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_TURBINE,       idx, turbine );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_REPAIR,        idx, repair );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_RECONSTRUCTED, idx, reconstructed );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_PUBLISHED,     idx, published ? 2UL*FD_FEC_SHRED_CNT : 0UL );
  }
}

void
fd_gui_timeline_handle_txn( fd_gui_t * gui,
                            ulong      slot,
                            long       timestamp_ns,
                            ulong      compute_units,
                            ulong      max_compute_units,
                            ulong      transaction_fee,
                            ulong      priority_fee,
                            ulong      tips,
                            int        txn_succeeded,
                            long       now ) {
  if( FD_UNLIKELY( slot==ULONG_MAX || timestamp_ns<0L || timestamp_ns==LONG_MAX ) ) return;
  fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)timestamp_ns/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
  if( FD_UNLIKELY( !day ) ) return;
  ulong day_ns = (ulong)timestamp_ns % (ulong)FD_GUI_TIMELINE_DAY_NS;
  for( int g=FD_GUI_TIMELINE_GRANULARITY_250MS; g<(int)FD_GUI_TIMELINE_STORED_GRANULARITY_CNT; g++ ) {
    ulong idx = day_ns / fd_gui_timeline_stored_granularity_ns[ g ];
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_START_SLOT,       idx, slot );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_END_SLOT,         idx, slot );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_COMPUTE_UNITS,    idx, compute_units );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_MAX_COMPUTE,      idx, max_compute_units );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_TXN_FEES,         idx, transaction_fee );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_PRIO_FEES,        idx, priority_fee );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_TIPS,             idx, tips );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_NONVOTE_SUCCESS,  idx, !!txn_succeeded );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_NONVOTE_FAILED,   idx, !txn_succeeded );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_VOTE_SUCCESS,     idx, 0UL );
    fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_VOTE_FAILED,      idx, 0UL );
  }
  ulong idx = day_ns / fd_gui_timeline_stored_granularity_ns[ FD_GUI_TIMELINE_GRANULARITY_100MS ];
  fd_gui_timeline_field_accum( day, FD_GUI_TIMELINE_GRANULARITY_100MS, FD_GUI_TIMELINE_FIELD_COMPUTE_UNITS, idx, compute_units );
  fd_gui_timeline_field_accum( day, FD_GUI_TIMELINE_GRANULARITY_100MS, FD_GUI_TIMELINE_FIELD_MAX_COMPUTE,   idx, max_compute_units );
  fd_gui_timeline_field_accum( day, FD_GUI_TIMELINE_GRANULARITY_100MS, FD_GUI_TIMELINE_FIELD_TXN_FEES,      idx, transaction_fee );
  fd_gui_timeline_field_accum( day, FD_GUI_TIMELINE_GRANULARITY_100MS, FD_GUI_TIMELINE_FIELD_PRIO_FEES,     idx, priority_fee );
  fd_gui_timeline_field_accum( day, FD_GUI_TIMELINE_GRANULARITY_100MS, FD_GUI_TIMELINE_FIELD_TIPS,          idx, tips );
}

int
fd_gui_timeline_mine_add( fd_gui_t * gui,
                          long       timestamp_ns,
                          long       now ) {
  if( FD_UNLIKELY( timestamp_ns<0L || timestamp_ns==LONG_MAX ) ) return 0;
  fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)timestamp_ns/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
  if( FD_UNLIKELY( !day ) ) return 0;
  fd_gui_timeline_count_add( day, FD_GUI_TIMELINE_FIELD_MINE, timestamp_ns );
  return 1;
}

fd_gui_timeline_tile_day_t *
fd_gui_timeline_tile_day_get( fd_gui_t * gui,
                              ulong      day_idx,
                              ulong      tile_idx ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return NULL;
  fd_gui_hist_tile_day_key_t key = { .day_idx=day_idx, .tile_idx=tile_idx };
  return fd_gui_hist_kv_get( gui, FD_GUI_HIST_TIMELINE_TILE_DAY, &key );
}

int
fd_gui_timeline_tile_day_bounds( fd_gui_t * gui,
                                 ulong *    lo_day,
                                 ulong *    hi_day ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return 0;
  ulong lo = ULONG_MAX;
  ulong hi = 0UL;
  fd_gui_store_kv_scan_t it;
  fd_gui_store_kv_scan_begin( gui->db, &it, FD_GUI_HIST_TIMELINE_TILE_DAY );
  while( fd_gui_store_kv_scan_next( &it ) ) {
    fd_gui_hist_tile_day_key_t const * key = it.rec; /* records start with their key */
    lo = fd_ulong_min( lo, key->day_idx );
    hi = fd_ulong_max( hi, key->day_idx );
  }
  if( lo==ULONG_MAX ) return 0;
  *lo_day = lo;
  *hi_day = hi;
  return 1;
}

void
fd_gui_cpu_util_snap( fd_gui_t * gui, long now ) {
  if( FD_UNLIKELY( now<FD_GUI_CPU_UTIL_SAMPLE_NS ) ) return;
  ulong slot = (ulong)now/(ulong)FD_GUI_CPU_UTIL_SAMPLE_NS - 1UL;
  if( FD_UNLIKELY( gui->cpu_util.last_slot!=ULONG_MAX && slot<=gui->cpu_util.last_slot ) ) return;
  gui->cpu_util.last_slot = slot;

  ulong start_ns = slot*(ulong)FD_GUI_CPU_UTIL_SAMPLE_NS;
  ulong day_idx  = start_ns/(ulong)FD_GUI_TIMELINE_DAY_NS;
  ulong day_ns   = start_ns%(ulong)FD_GUI_TIMELINE_DAY_NS;
  for( ulong i=0UL; i<gui->tile_cnt; i++ ) {
    fd_topo_tile_t const * tile = &gui->topo->tiles[ i ];
    if( FD_UNLIKELY( !tile->metrics ) ) continue;
    volatile ulong const * live = fd_metrics_tile( tile->metrics ) + MIDX( COUNTER, TILE, REGIME_DURATION_NANOS );
    ulong timers[ FD_METRICS_ENUM_TILE_REGIME_CNT ];
    for( ulong j=0UL; j<FD_METRICS_ENUM_TILE_REGIME_CNT; j++ ) timers[ j ] = live[ j ];
    ulong total = fd_metrics_enum_group_sum( timers, (1UL<<FD_METRICS_ENUM_TILE_REGIME_CNT)-1UL );
    ulong idle  = fd_metrics_enum_group_sum( timers, FD_METRICS_ENUM_TILE_REGIME_G_IDLE_MASK | FD_METRICS_ENUM_TILE_REGIME_G_BACKPRESSURE_MASK );
    ulong dt    = total - gui->cpu_util.total[ i ];
    ulong di    = idle  - gui->cpu_util.idle [ i ];
    /* A tile that has not published since the last sample keeps its
       reference, so its next sample covers the whole gap. */
    if( FD_UNLIKELY( !dt ) ) continue;
    if( FD_UNLIKELY( !gui->cpu_util.total[ i ] ) ) {
      gui->cpu_util.total[ i ] = total;
      gui->cpu_util.idle [ i ] = idle;
      continue;
    }

    fd_gui_timeline_tile_day_t * rec = fd_gui_timeline_tile_rec( gui, FD_GUI_HIST_TIMELINE_TILE_DAY, sizeof(fd_gui_timeline_tile_day_t), day_idx, i, now );
    gui->cpu_util.total[ i ] = total;
    gui->cpu_util.idle [ i ] = idle;
    if( FD_UNLIKELY( !rec ) ) continue;
    ulong busy = dt - fd_ulong_min( di, dt );
    uchar util = (uchar)( ( busy*FD_GUI_CPU_UTIL_MAX + dt/2UL )/dt );
    ulong idx = day_ns/(ulong)FD_GUI_CPU_UTIL_SAMPLE_NS;
    if( FD_UNLIKELY( rec->util_25ms[ idx ]!=FD_GUI_CPU_UTIL_UNKNOWN ) ) continue; /* already sampled */
    rec->util_25ms[ idx ] = (uchar)( util+1U ); /* stored +1, 0 is unknown */
    fd_gui_timeline_cpu_add( rec, day_ns, util );
  }
}

fd_gui_timeline_tile_state_day_t *
fd_gui_timeline_tile_state_day_get( fd_gui_t * gui,
                                    ulong      day_idx,
                                    ulong      tile_idx ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return NULL;
  fd_gui_hist_tile_day_key_t key = { .day_idx=day_idx, .tile_idx=tile_idx };
  return fd_gui_hist_kv_get( gui, FD_GUI_HIST_TIMELINE_TILE_STATE_DAY, &key );
}

int
fd_gui_timeline_tile_state_day_bounds( fd_gui_t * gui,
                                       ulong *    lo_day,
                                       ulong *    hi_day ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return 0;
  ulong lo = ULONG_MAX;
  ulong hi = 0UL;
  fd_gui_store_kv_scan_t it;
  fd_gui_store_kv_scan_begin( gui->db, &it, FD_GUI_HIST_TIMELINE_TILE_STATE_DAY );
  while( fd_gui_store_kv_scan_next( &it ) ) {
    fd_gui_hist_tile_day_key_t const * key = it.rec; /* records start with their key */
    lo = fd_ulong_min( lo, key->day_idx );
    hi = fd_ulong_max( hi, key->day_idx );
  }
  if( lo==ULONG_MAX ) return 0;
  *lo_day = lo;
  *hi_day = hi;
  return 1;
}

/* fd_gui_timeline_tile_state_day_rec returns the tile state record of
   tile_idx for day_idx, creating it if needed, or NULL. */

static fd_gui_timeline_tile_state_day_t *
fd_gui_timeline_tile_state_day_rec( fd_gui_t * gui,
                                    ulong      day_idx,
                                    ulong      tile_idx,
                                    long       now ) {
  return fd_gui_timeline_tile_rec( gui, FD_GUI_HIST_TIMELINE_TILE_STATE_DAY, sizeof(fd_gui_timeline_tile_state_day_t), day_idx, tile_idx, now );
}

/* fd_gui_tile_state_add adds [lo,hi) of state to the tile state records
   of tile position pos, splitting it across 250ms buckets.  The 2s tier
   adds the change of the 250ms bucket's ns total, coarser tiers the
   change of its us total, so they stay exact sums of the 250ms
   buckets. */

static void
fd_gui_tile_state_add( fd_gui_t * gui,
                       ulong      pos,
                       ulong      state,
                       long       lo,
                       long       hi,
                       long       now ) {
  if( FD_UNLIKELY( pos>=gui->tile_state.pos_cnt || state==FD_GUI_TILE_STATE_IDLE || state>=FD_GUI_TILE_STATE_CNT ||
                   lo<0L || hi<=lo || hi==LONG_MAX ) ) return;
  /* Bound the work for a corrupt interval: no state lasts a day. */
  lo = fd_long_max( lo, hi-FD_GUI_TIMELINE_DAY_NS );
  long const step = (long)fd_gui_timeline_stored_granularity_ns[ FD_GUI_TIMELINE_GRANULARITY_250MS ];
  fd_gui_timeline_tile_state_day_t * rec = NULL;
  ulong rec_day = ULONG_MAX;
  ulong s       = state-1UL;
  while( lo<hi ) {
    ulong day_idx = (ulong)lo/(ulong)FD_GUI_TIMELINE_DAY_NS;
    long  day_ns  = lo%FD_GUI_TIMELINE_DAY_NS;
    long  end     = fd_long_min( hi, lo-day_ns%step+step );
    if( day_idx!=rec_day ) {
      rec     = fd_gui_timeline_tile_state_day_rec( gui, day_idx, gui->tile_state.topo_idx[ pos ], now );
      rec_day = day_idx;
    }
    if( FD_LIKELY( rec ) ) {
      rec->first_ns = rec->last_ns ? fd_long_min( rec->first_ns, lo ) : lo;
      rec->last_ns  = fd_long_max( rec->last_ns, end );
      ulong b       = (ulong)(day_ns/step);
      ulong old_ns  = rec->dur_250MS[ b ][ s ];
      ulong new_ns  = fd_ulong_min( old_ns+(ulong)(end-lo), (ulong)step ); /* overlapping input saturates */
      ulong d_ns    = new_ns - old_ns;
      ulong d_us    = new_ns/1000UL - old_ns/1000UL;
      rec->dur_250MS[ b ][ s ] = (uint)new_ns;
      rec->dur_2S[ (ulong)day_ns/fd_gui_timeline_stored_granularity_ns[ FD_GUI_TIMELINE_GRANULARITY_2S ] ][ s ] += (uint)d_ns;
#define FD_GUI_TILE_STATE_ADD( g, T, unit ) \
      if( unit!=1L ) rec->dur_##g[ (ulong)day_ns/fd_gui_timeline_stored_granularity_ns[ FD_GUI_TIMELINE_GRANULARITY_##g ] ][ s ] += (T)d_us;
      FD_GUI_TIMELINE_TILE_STATE_MAP( FD_GUI_TILE_STATE_ADD )
#undef FD_GUI_TILE_STATE_ADD
    }
    lo = end;
  }
}

/* fd_gui_timeline_duration_credit credits one block interval to the
   buckets of one calendar day.  The block interval is [parent,parent+gap)
   and advances slot_units/FD_GUI_TIMELINE_SLOT_UNIT slots.  [lo,hi) is the
   part of the interval in this day. */

static void
fd_gui_timeline_duration_credit( fd_gui_timeline_day_t * day,
                                 ulong                   day_start,
                                 ulong                   lo,
                                 ulong                   hi,
                                 ulong                   parent,
                                 ulong                   gap,
                                 ulong                   slot_units ) {
  /* If gap*slot_units does not fit into ulong, the function shifts the
     time offsets and gap right by the same amount. */
  int sh = 0;
  while( FD_UNLIKELY( (gap>>sh)>ULONG_MAX/slot_units ) ) sh++;
#define SLOTS_AT(t) ( (((t)-parent)>>sh)*slot_units / (gap>>sh) )
  for( int g=FD_GUI_TIMELINE_GRANULARITY_250MS; g<(int)FD_GUI_TIMELINE_STORED_GRANULARITY_CNT; g++ ) {
    ulong w = fd_gui_timeline_stored_granularity_ns[ g ];
    for( ulong idx=(lo-day_start)/w; day_start+idx*w<hi; idx++ ) {
      ulong b0 = fd_ulong_max( lo, day_start+idx*w );
      ulong b1 = fd_ulong_min( hi, day_start+(idx+1UL)*w );
      fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_DURATION_WALL,  idx, b1-b0 );
      fd_gui_timeline_field_accum( day, g, FD_GUI_TIMELINE_FIELD_DURATION_SLOTS, idx, SLOTS_AT( b1 )-SLOTS_AT( b0 ) );
    }
  }
#undef SLOTS_AT
}

/* Spread a replayed block's slot progress over wall time since its
   parent completed, capping the credited gap at max_consecutive_skips. */

void
fd_gui_timeline_slot_duration( fd_gui_t *            gui,
                               fd_gui_slot_t const * slot,
                               long                  now ) {
  if( FD_UNLIKELY( slot->slot==ULONG_MAX || slot->parent_slot>=slot->slot ||
                  slot->parent_completed_time<0L || slot->parent_completed_time==LONG_MAX ||
                  slot->completed_time==LONG_MAX || slot->completed_time<=slot->parent_completed_time ) ) return;
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  /* Store operations can evict slot.  After this point, use only local
     copies. */
  ulong parent    = (ulong)slot->parent_completed_time;
  ulong completed = (ulong)slot->completed_time;
  ulong slot_units = fd_ulong_min( slot->slot-slot->parent_slot, gui->max_consecutive_skips )*FD_GUI_TIMELINE_SLOT_UNIT;
  ulong last_day  = (completed-1UL)/(ulong)FD_GUI_TIMELINE_DAY_NS;
  if( FD_UNLIKELY( !fd_gui_timeline_day_for_event( gui, last_day, now ) ) ) return;

  /* Do not look up days that are older than the oldest retained day. */
  long first, last;
  if( FD_UNLIKELY( !fd_gui_store_ts_live_timestamp_bounds( gui->db, FD_GUI_HIST_TIMELINE_DAY, &first, &last ) ) ) return;
  ulong first_day = fd_ulong_max( parent/(ulong)FD_GUI_TIMELINE_DAY_NS, (ulong)first/(ulong)FD_GUI_TIMELINE_DAY_NS-1UL );
  for( ulong d=first_day; d<=last_day; d++ ) {
    fd_gui_timeline_day_t * day = fd_gui_timeline_day_get( gui, d );
    if( FD_UNLIKELY( !day ) ) continue;
    ulong day_start = d*(ulong)FD_GUI_TIMELINE_DAY_NS;
    ulong lo        = fd_ulong_max( parent,    day_start );
    ulong hi        = fd_ulong_min( completed, day_start+(ulong)FD_GUI_TIMELINE_DAY_NS );
    fd_gui_timeline_duration_credit( day, day_start, lo, hi, parent, completed-parent, slot_units );
  }
}

void
fd_gui_record_replay_txn( fd_gui_t *                        gui,
                          fd_gui_store_replay_txn_t const * rec ) {
  ulong txn_fee, prio_fee, tips;
  fd_gui_store_replay_txn_revenue( rec, &txn_fee, &prio_fee, &tips );

  if( FD_LIKELY( rec->is_committable ) ) fd_gui_timeline_handle_txn( gui, rec->slot, rec->commit_end_ns, rec->compute_units_consumed,
                                                                     rec->block_compute_unit_limit, txn_fee, prio_fee,
                                                                     tips, !rec->error_code, rec->insert_time_ns );
  fd_gui_hist_ts_append( gui, FD_GUI_HIST_REPLAY_TXN, rec );
  fd_gui_txn_batch_add( gui, rec );
  fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TXN_META )|FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_REVENUE_TXN ),
                     rec->completion_time_ns, rec->completion_time_ns );
  fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_TXN ),
                     fd_gui_chunk_lo( rec->sigverify_end_ns, fd_gui_chunk_lo( rec->check_start_ns, fd_gui_chunk_lo( rec->exec_start_ns, fd_gui_chunk_lo( rec->commit_start_ns, rec->commit_end_ns ) ) ) ),
                     rec->completion_time_ns );
}

static void
fd_gui_txn_batch_emit( fd_gui_t *                gui,
                       fd_gui_txn_batch_open_t * b,
                       long                      now ) {
  ulong n = (ulong)b->r.exec_txn_cnt + (ulong)b->r.sigverify_txn_cnt;
  if( FD_UNLIKELY( !n ) ) return;

  b->r.insert_time_ns = now;
  b->r.batch_idx      = gui->tile_state.txn_batch_seq++;

  if( b->r.sigverify_txn_cnt ) {
    b->r.sigverify_start_ns = b->r.sigverify_end_ns - (long)b->dur[ 0 ];
    b->r.completion_time_ns = b->r.sigverify_end_ns;
    b->r.error_code         = 0U;
  } else {
    ulong total = b->dur[ 0 ] + b->dur[ 1 ] + b->dur[ 2 ] + b->dur[ 3 ];
    long  end   = b->r.commit_end_ns;
    long  cur   = end - (long)total;
    long * stage[ 4 ] = { &b->r.load_start_ns, &b->r.check_start_ns, &b->r.exec_start_ns, &b->r.commit_start_ns };
    for( ulong j=0UL; j<4UL; j++ ) {
      if( !(b->present & (1U<<j)) ) { *stage[ j ] = LONG_MAX; continue; }
      *stage[ j ] = cur;
      cur += (long)b->dur[ j ];
    }
    b->r.completion_time_ns = end;

    uint best_code = b->codes[ 0 ];
    ulong best_cnt = 0UL;
    for( ulong i=0UL; i<n; i++ ) {
      uint  c   = b->codes[ i ];
      ulong cnt = 0UL;
      for( ulong j=0UL; j<n; j++ ) cnt += (b->codes[ j ]==c);
      if( cnt>best_cnt || (cnt==best_cnt && c<best_code) ) { best_cnt = cnt; best_code = c; }
    }
    b->r.error_code = best_code;
  }

  fd_gui_hist_ts_append( gui, FD_GUI_HIST_REPLAY_TXN_BATCH, &b->r );
  fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_REVENUE_BATCH ), b->r.completion_time_ns, b->r.completion_time_ns );
  fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_BATCH ),
                     fd_gui_chunk_lo( b->r.sigverify_end_ns, fd_gui_chunk_lo( b->r.check_start_ns, fd_gui_chunk_lo( b->r.exec_start_ns, fd_gui_chunk_lo( b->r.commit_start_ns, b->r.commit_end_ns ) ) ) ),
                     b->r.completion_time_ns );
  b->r.exec_txn_cnt      = 0U;
  b->r.sigverify_txn_cnt = 0U;
}

static void
fd_gui_txn_batch_lane( fd_gui_t *                        gui,
                       ulong                             lane,
                       ulong                             tile,
                       long                              lo,
                       long                              hi,
                       fd_gui_store_replay_txn_t const * rec ) {
  if( FD_UNLIKELY( tile>=FD_GUI_TXN_BATCH_TILE_MAX || lo<0L || hi<lo || hi==LONG_MAX ) ) return;
  fd_gui_txn_batch_open_t * b = &gui->tile_state.txn_open[ lane ][ tile ];
  ulong n = (ulong)b->r.exec_txn_cnt + (ulong)b->r.sigverify_txn_cnt;

  if( n ) {
    long  prev_end  = lane==FD_GUI_TXN_BATCH_LANE_SIGVERIFY ? b->r.sigverify_end_ns : b->r.commit_end_ns;
    ulong prev_dur  = lane==FD_GUI_TXN_BATCH_LANE_SIGVERIFY
                    ? b->dur[ 0 ]
                    : b->dur[ 0 ] + b->dur[ 1 ] + b->dur[ 2 ] + b->dur[ 3 ];
    long  new_dur   = (long)prev_dur + (hi-lo);
    int   joins     = n<FD_GUI_TXN_BATCH_MAX_TXN &&
                      lo>=prev_end - FD_GUI_TXN_BATCH_GAP_NS &&
                      lo<=prev_end + FD_GUI_TXN_BATCH_GAP_NS &&
                      new_dur<=FD_GUI_TXN_BATCH_SPAN_MAX_NS;
    if( !joins ) {
      fd_gui_txn_batch_emit( gui, b, rec->insert_time_ns );
      n = 0UL;
    }
  }

  if( !n ) {
    memset( b, 0, sizeof(*b) );
    b->r.slot                   = rec->slot;
    b->r.txn_idx                = rec->txn_idx;
    b->r.txn_exec_idx           = lane==FD_GUI_TXN_BATCH_LANE_SIGVERIFY ? ULONG_MAX : tile;
    b->r.txn_sigverify_exec_idx = lane==FD_GUI_TXN_BATCH_LANE_SIGVERIFY ? tile : ULONG_MAX;
    b->r.sigverify_start_ns     = LONG_MAX;
    b->r.sigverify_end_ns       = LONG_MAX;
    b->r.load_start_ns          = LONG_MAX;
    b->r.check_start_ns         = LONG_MAX;
    b->r.exec_start_ns          = LONG_MAX;
    b->r.commit_start_ns        = LONG_MAX;
    b->r.commit_end_ns          = LONG_MAX;
    b->r.is_leader              = (uchar)(lane==FD_GUI_TXN_BATCH_LANE_LEADER);
    b->r.sigverify_txn_idx      = lane==FD_GUI_TXN_BATCH_LANE_SIGVERIFY ? rec->txn_idx : ULONG_MAX;
  }

  if( lane==FD_GUI_TXN_BATCH_LANE_SIGVERIFY ) {
    if( b->r.sigverify_end_ns==LONG_MAX || hi>=b->r.sigverify_end_ns ) {
      b->r.sigverify_end_ns = hi;
      b->r.slot             = rec->slot;
    }
    b->dur[ 0 ] += (ulong)(hi-lo);
    b->r.sigverify_txn_cnt++;
  } else {
    if( b->r.commit_end_ns==LONG_MAX || hi>=b->r.commit_end_ns ) {
      b->r.commit_end_ns = hi;
      b->r.slot          = rec->slot;
    }
    uchar st[ 4 ];
    long  ts[ 5 ];
    ulong m = fd_gui_txn_exec_states( rec->load_start_ns, rec->check_start_ns, rec->exec_start_ns, rec->commit_start_ns, rec->commit_end_ns, st, ts );
    for( ulong i=0UL; i<m; i++ ) {
      ulong j = (ulong)(st[ i ]-FD_GUI_TILE_STATE_LOADING);
      b->present  |= 1U<<j;
      b->dur[ j ] += (ulong)(ts[ i+1UL ]-ts[ i ]);
    }
    b->codes[ b->r.exec_txn_cnt ] = rec->error_code;
    b->r.exec_txn_cnt++;
    ulong tf, pf, tips;
    fd_gui_store_replay_txn_revenue( rec, &tf, &pf, &tips );
    b->r.txn_fees  += tf;
    b->r.prio_fees += pf;
    b->r.tips      += tips;
  }

  long due = rec->insert_time_ns + FD_GUI_TXN_BATCH_IDLE_NS;
  if( gui->tile_state.txn_flush_ns>due ) gui->tile_state.txn_flush_ns = due;
}

void
fd_gui_txn_batch_add( fd_gui_t *                        gui,
                      fd_gui_store_replay_txn_t const * rec ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  if( rec->txn_sigverify_exec_idx!=ULONG_MAX && rec->sigverify_start_ns!=LONG_MAX && rec->sigverify_end_ns!=LONG_MAX ) {
    fd_gui_txn_batch_lane( gui, FD_GUI_TXN_BATCH_LANE_SIGVERIFY, rec->txn_sigverify_exec_idx,
                           rec->sigverify_start_ns, rec->sigverify_end_ns, rec );
  }
  uchar st[ 4 ];
  long  ts[ 5 ];
  ulong m = fd_gui_txn_exec_states( rec->load_start_ns, rec->check_start_ns, rec->exec_start_ns, rec->commit_start_ns, rec->commit_end_ns, st, ts );
  if( FD_LIKELY( m ) ) {
    ulong lane = rec->txn_sigverify_exec_idx==ULONG_MAX ? FD_GUI_TXN_BATCH_LANE_LEADER : FD_GUI_TXN_BATCH_LANE_EXEC;
    fd_gui_txn_batch_lane( gui, lane, rec->txn_exec_idx, ts[ 0 ], ts[ m ], rec );
  }
}

void
fd_gui_txn_batch_flush( fd_gui_t * gui,
                        long       now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist || now<gui->tile_state.txn_flush_ns ) ) return;
  long next = LONG_MAX;
  for( ulong l=0UL; l<FD_GUI_TXN_BATCH_LANE_CNT; l++ ) {
    for( ulong t=0UL; t<FD_GUI_TXN_BATCH_TILE_MAX; t++ ) {
      fd_gui_txn_batch_open_t * b = &gui->tile_state.txn_open[ l ][ t ];
      if( !b->r.exec_txn_cnt && !b->r.sigverify_txn_cnt ) continue;
      long end = l==FD_GUI_TXN_BATCH_LANE_SIGVERIFY ? b->r.sigverify_end_ns : b->r.commit_end_ns;
      if( now-end>=FD_GUI_TXN_BATCH_IDLE_NS ) fd_gui_txn_batch_emit( gui, b, now );
      else                                    next = fd_long_min( next, end+FD_GUI_TXN_BATCH_IDLE_NS );
    }
  }
  gui->tile_state.txn_flush_ns = next;
}

void
fd_gui_handle_replay_txn( fd_gui_t *                       gui,
                          fd_replay_txn_executed_t const * txn,
                          long                             now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist || txn->tick_sigverify_done==LONG_MAX || txn->tick_commit_end==LONG_MAX ) ) return;
  long  tick_now   = fd_tickcount();
  ulong requested  = fd_pack_compute_cost( TXN( txn->txn ), txn->txn->payload, NULL, NULL, NULL, NULL, NULL );
  fd_gui_store_replay_txn_t rec = {
    .insert_time_ns           = now,
    .completion_time_ns       = fd_gui_tick_to_nanos( gui, now, tick_now, fd_long_max( txn->tick_sigverify_done, txn->tick_commit_end ) ),
    .block_compute_unit_limit = txn->max_compute_units,
    .slot                     = txn->slot,
    .bank_seq                 = txn->bank_seq,
    .txn_idx                  = txn->index_in_slot,
    .txn_exec_idx             = txn->exec_tile_idx,
    .txn_sigverify_exec_idx   = txn->sigverify_exec_tile_idx,
    .txn_start_shred_idx      = txn->txn->start_shred_idx,
    .txn_end_shred_idx        = txn->txn->end_shred_idx,
    .sigverify_start_ns       = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_sigverify_disp ),
    .sigverify_end_ns         = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_sigverify_done ),
    .load_start_ns            = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_load_start ),
    .check_start_ns           = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_check_start ),
    .exec_start_ns            = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_exec_start ),
    .commit_start_ns          = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_commit_start ),
    .commit_end_ns            = fd_gui_tick_to_nanos( gui, now, tick_now, txn->tick_commit_end ),
    .transaction_fee          = txn->transaction_fee,
    .priority_fee             = txn->priority_fee,
    .tips                     = txn->tips,
    .compute_units_requested  = (uint)requested,
    .compute_units_consumed   = txn->compute_units_consumed,
    .error_code               = (uint)(-(long)txn->txn_err),
    .is_committable           = (uchar)!!txn->is_committable,
    .is_fees_only             = (uchar)!!txn->is_fees_only,
  };
  fd_memcpy( rec.signature, txn->txn->payload+TXN( txn->txn )->signature_off, FD_TXN_SIGNATURE_SZ );
  fd_gui_record_replay_txn( gui, &rec );

  /* Execrp kind ids are tile state positions. */
  if( FD_LIKELY( rec.txn_sigverify_exec_idx<gui->tile_state.exec_cnt ) ) {
    fd_gui_tile_state_add( gui, rec.txn_sigverify_exec_idx, FD_GUI_TILE_STATE_SIGVERIFY, rec.sigverify_start_ns, rec.sigverify_end_ns, now );
  }
  if( FD_UNLIKELY( rec.txn_exec_idx>=gui->tile_state.exec_cnt ) ) return;
  uchar state[ 4 ];
  long  ts   [ 5 ];
  ulong n = fd_gui_txn_exec_states( rec.load_start_ns, rec.check_start_ns, rec.exec_start_ns, rec.commit_start_ns, rec.commit_end_ns, state, ts );
  for( ulong i=0UL; i<n; i++ ) fd_gui_tile_state_add( gui, rec.txn_exec_idx, state[ i ], ts[ i ], ts[ i+1UL ], now );
}

void
fd_gui_handle_replay_slot_states( fd_gui_t *                      gui,
                                  fd_replay_slot_states_t const * msg,
                                  long                            now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  long tick_now = fd_tickcount();
  ulong cnt = fd_ulong_min( msg->cnt, FD_SCHED_SLOT_STATE_MAX );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_sched_slot_state_t const * s = &msg->states[ i ];
    if( FD_UNLIKELY( s->state<FD_SCHED_SLOT_STATE_BLOCKED_TILES || s->state>FD_SCHED_SLOT_STATE_FINISH ) ) continue;
    fd_gui_store_replay_slot_state_t rec = {
      .insert_time_ns = now,
      .start_ns       = fd_gui_tick_to_nanos( gui, now, tick_now, s->start_tick ),
      .end_ns         = fd_gui_tick_to_nanos( gui, now, tick_now, s->end_tick ),
      .slot           = s->slot,
      .state          = s->state + (FD_GUI_TILE_STATE_BLOCKED_ON_TILES-FD_SCHED_SLOT_STATE_BLOCKED_TILES)
    };
    if( FD_UNLIKELY( rec.end_ns<rec.start_ns ) ) continue;
    fd_gui_hist_ts_append( gui, FD_GUI_HIST_REPLAY_SLOT_STATE, &rec );
    fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_TXN )|FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_BATCH ), rec.end_ns, rec.end_ns );
    fd_gui_tile_state_add( gui, gui->tile_state.exec_cnt, rec.state, rec.start_ns, rec.end_ns, now );
  }
}

void
fd_gui_handle_lthash_done( fd_gui_t * gui,
                           ulong      exec_idx,
                           int        kind,
                           ulong      slot,
                           ulong      cnt,
                           long       tick_start,
                           long       tick_end,
                           long       now ) {
  if( FD_UNLIKELY( tick_end<tick_start ) ) return;
  long tick_now = fd_tickcount();
  fd_gui_lthash_record( gui, exec_idx, kind, slot, cnt, fd_gui_tick_to_nanos( gui, now, tick_now, tick_start ),
                        fd_gui_tick_to_nanos( gui, now, tick_now, tick_end ), now );
}

void
fd_gui_lthash_record( fd_gui_t * gui,
                      ulong      exec_idx,
                      int        kind,
                      ulong      slot,
                      ulong      cnt,
                      long       start_ns,
                      long       end_ns,
                      long       now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  if( FD_UNLIKELY( exec_idx>=gui->tile_state.exec_cnt || !cnt || cnt>UCHAR_MAX || end_ns<start_ns ) ) return;
  fd_gui_store_replay_lthash_t rec = {
    .insert_time_ns = now,
    .start_ns       = start_ns,
    .end_ns         = end_ns,
    .slot           = slot,
    .exec_idx       = (ushort)exec_idx,
    .kind           = (uchar)kind,
    .cnt            = (uchar)cnt
  };
  fd_gui_hist_ts_append( gui, FD_GUI_HIST_REPLAY_LTHASH, &rec );
  fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_TXN ), rec.end_ns, rec.end_ns );
  fd_gui_tile_state_add( gui, exec_idx, FD_GUI_TILE_STATE_LTHASH, rec.start_ns, rec.end_ns, now );

  fd_gui_store_replay_lthash_batch_t * b = &gui->tile_state.lthash_open[ exec_idx ];
  if( b->task_cnt ) {
    long  dur   = (b->end_ns-b->start_ns) + (end_ns-start_ns);
    int   joins = b->task_cnt<FD_GUI_TXN_BATCH_MAX_TXN &&
                  start_ns>=b->end_ns-FD_GUI_TXN_BATCH_GAP_NS &&
                  start_ns<=b->end_ns+FD_GUI_TXN_BATCH_GAP_NS &&
                  dur<=FD_GUI_TXN_BATCH_SPAN_MAX_NS;
    if( !joins ) {
      b->insert_time_ns = now;
      fd_gui_hist_ts_append( gui, FD_GUI_HIST_REPLAY_LTHASH_BATCH, b );
      fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_BATCH ), b->end_ns, b->end_ns );
      b->task_cnt = 0U;
    }
  }
  if( !b->task_cnt ) {
    *b = (fd_gui_store_replay_lthash_batch_t){
      .insert_time_ns = now,
      .start_ns       = start_ns,
      .end_ns         = end_ns,
      .slot           = slot,
      .acct_cnt       = (uint)cnt,
      .exec_idx       = (ushort)exec_idx,
      .task_cnt       = 1U
    };
  } else {
    long dur = (b->end_ns-b->start_ns) + (end_ns-start_ns);
    if( end_ns>=b->end_ns ) {
      b->end_ns = end_ns;
      b->slot   = slot;
    }
    b->start_ns  = b->end_ns - dur;
    b->acct_cnt += (uint)cnt;
    b->task_cnt++;
  }
}

void
fd_gui_lthash_batch_flush( fd_gui_t * gui,
                           long       now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  for( ulong i=0UL; i<gui->tile_state.exec_cnt; i++ ) {
    fd_gui_store_replay_lthash_batch_t * b = &gui->tile_state.lthash_open[ i ];
    if( !b->task_cnt || now-b->end_ns<FD_GUI_LTHASH_BATCH_IDLE_NS ) continue;
    b->insert_time_ns = now;
    fd_gui_hist_ts_append( gui, FD_GUI_HIST_REPLAY_LTHASH_BATCH, b );
    fd_gui_chunk_note( &gui->chunk, FD_GUI_CHUNK_MASK( FD_GUI_CHUNK_KIND_TILE_STATES_BATCH ), b->end_ns, b->end_ns );
    b->task_cnt = 0U;
  }
}

/* Vote latency helpers (see FD_GUI_VOTE_LAT_*).  Window start comes
   from the window's first ParentReady. */

#define FD_GUI_VOTE_WINDOW_SLOTS (4UL) /* FD_VOTOR_SLOTS_PER_WINDOW */

static void
fd_gui_vote_lat_parent_ready( fd_gui_t * gui,
                              ulong      slot,
                              long       ts_ns ) {
  ulong window = slot/FD_GUI_VOTE_WINDOW_SLOTS;
  __typeof__(gui->votes.parent_ready[0]) * pr = &gui->votes.parent_ready[ window%FD_GUI_VOTE_SLOT_CNT ];
  ulong first = window*FD_GUI_VOTE_WINDOW_SLOTS;
  if( FD_UNLIKELY( pr->slot!=ULONG_MAX && pr->slot>=first ) ) return; /* first wins, older windows never replace newer ones */
  pr->slot  = first;
  pr->ts_ns = ts_ns;
}

/* fd_gui_vote_lat_start returns the start of slot, or LONG_MAX if its
   window's ParentReady or the slot duration is unknown. */

static long
fd_gui_vote_lat_start( fd_gui_t * gui,
                       ulong      slot ) {
  ulong window = slot/FD_GUI_VOTE_WINDOW_SLOTS;
  ulong first  = window*FD_GUI_VOTE_WINDOW_SLOTS;
  __typeof__(gui->votes.parent_ready[0]) const * pr = &gui->votes.parent_ready[ window%FD_GUI_VOTE_SLOT_CNT ];
  if( FD_UNLIKELY( pr->slot!=first ) ) return LONG_MAX;
  fd_gui_epoch_t const * epoch = fd_gui_get_epoch_by_slot( gui, slot );
  if( FD_UNLIKELY( !epoch || epoch->target_slot_duration_ns<=0L ) ) return LONG_MAX;
  return pr->ts_ns + (long)(slot-first)*epoch->target_slot_duration_ns;
}

static void
fd_gui_vote_lat_sample( fd_gui_t * gui,
                        ulong      line,
                        ulong      slot,
                        long       ts_ns,
                        long       now ) {
  long start = fd_gui_vote_lat_start( gui, slot );
  if( FD_UNLIKELY( start==LONG_MAX || ts_ns<start ) ) {
    gui->votes.lat_missing_cnt++;
    return;
  }
  fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)ts_ns/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
  if( FD_UNLIKELY( !day ) ) return;
  fd_gui_timeline_vote_lat_add( day, line, (ulong)ts_ns%(ulong)FD_GUI_TIMELINE_DAY_NS, (ulong)(ts_ns-start)/1000UL );
}

static void
fd_gui_vote_lat_line( fd_gui_t * gui,
                      uint *     lat,
                      ulong      line,
                      ulong      slot,
                      long       ts_ns,
                      long       now ) {
  if( *lat & (1U<<line) ) return;
  *lat |= 1U<<line;
  fd_gui_vote_lat_sample( gui, line, slot, ts_ns, now );
}

/* Sample latency lines completed by cert kind (FD_CERT_KIND_*).
   SLOW_FINAL waits for both Final and Notar; FastFinal also notarizes. */

static void
fd_gui_vote_lat_cert( fd_gui_t * gui,
                      void *     _e,
                      ulong      slot,
                      uint       kind,
                      long       ts_ns,
                      long       now ) {
  __typeof__(gui->votes.slot[0]) * e = _e;
  int notarized = !!( e->lat & (1U<<FD_GUI_VOTE_LAT_NOTAR) );
  switch( kind ) {
    case 0U: /* FD_CERT_KIND_FINAL */
      if( notarized ) fd_gui_vote_lat_line( gui, &e->lat, FD_GUI_VOTE_LAT_SLOW_FINAL, slot, ts_ns, now );
      else            e->final_ts_ns = ts_ns;
      break;
    case 1U: /* FD_CERT_KIND_FAST_FINAL */
      fd_gui_vote_lat_line( gui, &e->lat, FD_GUI_VOTE_LAT_FAST_FINAL, slot, ts_ns, now );
      __attribute__((fallthrough));
    case 2U: /* FD_CERT_KIND_NOTAR */
      fd_gui_vote_lat_line( gui, &e->lat, FD_GUI_VOTE_LAT_NOTAR, slot, ts_ns, now );
      if( FD_UNLIKELY( e->final_ts_ns!=LONG_MAX ) ) {
        fd_gui_vote_lat_line( gui, &e->lat, FD_GUI_VOTE_LAT_SLOW_FINAL, slot, fd_long_max( ts_ns, e->final_ts_ns ), now );
        e->final_ts_ns = LONG_MAX;
      }
      break;
    default: break;
  }
}

void
fd_gui_handle_vote_event( fd_gui_t * gui,
                          ulong      slot,
                          uint       event,
                          long       ts_ns,
                          long       now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  if( FD_UNLIKELY( event<FD_GUI_VOTE_EVENT_CERT || event>=FD_GUI_VOTE_EVENT_BATCH || slot==ULONG_MAX || ts_ns<0L ) ) return;
  /* Only the first of each marker per slot is kept (votor can create
     and then accept the same cert, or retransmit). */
  __typeof__(gui->votes.slot[0]) * e = &gui->votes.slot[ slot%FD_GUI_VOTE_SLOT_CNT ];
  if( FD_UNLIKELY( e->slot!=slot ) ) {
    if( FD_UNLIKELY( e->slot!=ULONG_MAX && e->slot>slot ) ) return;
    e->slot        = slot;
    e->events      = 0U;
    e->lat         = 0U;
    e->final_ts_ns = LONG_MAX;
  }
  if( e->events & (1U<<event) ) return;
  e->events |= 1U<<event;
  fd_gui_store_vote_t row = { .insert_time_ns = now, .ts_ns = ts_ns, .slot = slot, .event = (uchar)event };
  fd_gui_hist_ts_append( gui, FD_GUI_HIST_VOTE_EVENTS, &row );

  if( event==FD_GUI_VOTE_EVENT_PARENT_READY ) {
    fd_gui_vote_lat_parent_ready( gui, slot, ts_ns );
  } else if( event<FD_GUI_VOTE_EVENT_CERT+5U ) {
    fd_gui_vote_lat_cert( gui, e, slot, event-FD_GUI_VOTE_EVENT_CERT, ts_ns, now );
  }
}

/* fd_gui_vote_cum_add adds stake to the running total of slot's votes
   of kind and returns the new total, or FD_GUI_VOTE_CUM_UNKNOWN if the
   slot is older than the one tracked in its entry.  fd_gui_vote_cum_get
   returns the total without adding. */

static ulong
fd_gui_vote_cum_add( fd_gui_t * gui,
                     ulong      slot,
                     ulong      kind,
                     ulong      stake ) {
  __typeof__(gui->votes.cum[0]) * e = &gui->votes.cum[ slot%FD_GUI_VOTE_CUM_SLOT_CNT ];
  if( FD_UNLIKELY( e->slot!=slot ) ) {
    if( FD_UNLIKELY( e->slot!=ULONG_MAX && e->slot>slot ) ) return FD_GUI_VOTE_CUM_UNKNOWN;
    e->slot = slot;
    for( ulong k=0UL; k<FD_GUI_VOTE_KIND_CNT; k++ ) e->stake[ k ] = 0UL;
  }
  e->stake[ kind ] = fd_ulong_sat_add( e->stake[ kind ], stake );
  return e->stake[ kind ];
}

static ulong
fd_gui_vote_cum_get( fd_gui_t const * gui,
                     ulong            slot,
                     ulong            kind ) {
  __typeof__(gui->votes.cum[0]) const * e = &gui->votes.cum[ slot%FD_GUI_VOTE_CUM_SLOT_CNT ];
  return e->slot==slot ? e->stake[ kind ] : FD_GUI_VOTE_CUM_UNKNOWN;
}

/* fd_gui_vote_stake_ppm computes slot's notar and finalize stake
   fractions in parts per million of total_stake from the running
   totals.  Returns 0 if they are unknown. */

static int
fd_gui_vote_stake_ppm( fd_gui_t const * gui,
                       ulong            slot,
                       ulong            total_stake,
                       ulong            ppm[ 2 ] ) {
  if( FD_UNLIKELY( !total_stake ) ) return 0;
  ulong stake[ 2 ] = { fd_gui_vote_cum_get( gui, slot, FD_VOTE_KIND_NOTAR ),
                       fd_gui_vote_cum_get( gui, slot, FD_VOTE_KIND_FINAL ) };
  for( ulong i=0UL; i<2UL; i++ ) {
    if( FD_UNLIKELY( stake[ i ]==FD_GUI_VOTE_CUM_UNKNOWN ) ) return 0;
    ppm[ i ] = (ulong)( (uint128)fd_ulong_min( stake[ i ], total_stake )*(uint128)1000000UL/(uint128)total_stake );
  }
  return 1;
}

/* fd_gui_vote_stake_sample adds slot's stake fractions to the stake
   lines of the day bucket containing ts_ns.  Called once per slot,
   when its stake line entry is taken over. */

static void
fd_gui_vote_stake_sample( fd_gui_t * gui,
                          ulong      slot,
                          long       ts_ns,
                          ulong      total_stake,
                          long       now ) {
  ulong ppm[ 2 ];
  if( FD_UNLIKELY( ts_ns<0L || !fd_gui_vote_stake_ppm( gui, slot, total_stake, ppm ) ) ) return;
  fd_gui_timeline_day_t * day = fd_gui_timeline_day_for_event( gui, (ulong)ts_ns/(ulong)FD_GUI_TIMELINE_DAY_NS, now );
  if( FD_UNLIKELY( !day ) ) return;
  ulong day_ns = (ulong)ts_ns%(ulong)FD_GUI_TIMELINE_DAY_NS;
  for( ulong i=0UL; i<2UL; i++ ) fd_gui_timeline_vote_lat_add( day, FD_GUI_VOTE_STAKE_NOTAR+i, day_ns, ppm[ i ] );
}

int
fd_gui_vote_stake_open( fd_gui_t const * gui,
                        ulong            i,
                        long *           ts_ns,
                        ulong            ppm[ 2 ] ) {
  __typeof__(gui->votes.batch[0]) const * b = &gui->votes.batch[ i ];
  if( FD_UNLIKELY( b->slot==ULONG_MAX || b->slot_ts<0L ) ) return 0;
  *ts_ns = b->slot_ts;
  return fd_gui_vote_stake_ppm( gui, b->slot, b->total_stake, ppm );
}

static ulong
fd_gui_vote_batch_rows( fd_gui_t *          gui,
                        ulong               entry_idx,
                        long                now,
                        fd_gui_store_vote_t * out ) {
  __typeof__(gui->votes.batch[0]) const * b = &gui->votes.batch[ entry_idx ];
  if( FD_UNLIKELY( b->slot==ULONG_MAX || !b->pt_cnt ) ) return 0UL;

  ulong buf_stake[ FD_GUI_VOTE_KIND_CNT ] = {0};
  for( ulong i=0UL; i<b->pt_cnt; i++ ) buf_stake[ b->pt[ i ].kind ] = fd_ulong_sat_add( buf_stake[ b->pt[ i ].kind ], b->pt[ i ].stake );

  ulong base_cum[ FD_GUI_VOTE_KIND_CNT ];
  for( ulong k=0UL; k<FD_GUI_VOTE_KIND_CNT; k++ ) {
    ulong c = fd_gui_vote_cum_get( gui, b->slot, k );
    base_cum[ k ] = ( c==FD_GUI_VOTE_CUM_UNKNOWN || c<buf_stake[ k ] ) ? FD_GUI_VOTE_CUM_UNKNOWN : c - buf_stake[ k ];
  }

  double inv_ts    = 1.0 / (double)FD_GUI_VOTE_BATCH_EPS_TS_NS;
  double eps_stake = (double)b->total_stake * (double)FD_GUI_VOTE_BATCH_EPS_STAKE_BPS / 10000.0;
  double inv_stake = eps_stake>0.0 ? 1.0 / eps_stake : 0.0;

  ulong * cum   = gui->votes.batch_cum;
  ulong * stack = gui->votes.batch_stack;
  uchar * keep  = gui->votes.batch_keep;
  ulong   out_n = 0UL;

  for( ulong k=0UL; k<FD_GUI_VOTE_KIND_CNT; k++ ) {
    ulong m = 0UL;
    ulong acc = 0UL;
    for( ulong i=0UL; i<b->pt_cnt; i++ ) {
      if( b->pt[ i ].kind!=k ) continue;
      acc = fd_ulong_sat_add( acc, b->pt[ i ].stake );
      cum[ m ]  = acc;
      keep[ m ] = 0U;
      stack[ m ] = i;
      m++;
    }
    if( !m ) continue;

    ulong * idx = stack + FD_GUI_VOTE_BATCH_PTS_MAX;
    for( ulong j=0UL; j<m; j++ ) idx[ j ] = stack[ j ];

    keep[ 0 ] = 1U;
    keep[ m-1UL ] = 1U;
    if( m>2UL ) {
      ulong sp = 0UL;
      stack[ sp++ ] = 0UL;
      stack[ sp++ ] = m-1UL;
      while( sp ) {
        ulong hi = stack[ --sp ];
        ulong lo = stack[ --sp ];
        if( hi<=lo+1UL ) continue;
        double x0 = (double)(b->pt[ idx[ lo ] ].ts_ns - b->ts_lo) * inv_ts;
        double y0 = (double)cum[ lo ] * inv_stake;
        double dx = (double)(b->pt[ idx[ hi ] ].ts_ns - b->pt[ idx[ lo ] ].ts_ns) * inv_ts;
        double dy = (double)(cum[ hi ] - cum[ lo ]) * inv_stake;
        double len2 = dx*dx + dy*dy;
        double best_d2 = -1.0;
        ulong  best_j  = lo;
        for( ulong j=lo+1UL; j<hi; j++ ) {
          double px = (double)(b->pt[ idx[ j ] ].ts_ns - b->ts_lo) * inv_ts - x0;
          double py = (double)cum[ j ] * inv_stake - y0;
          double d2;
          if( len2>0.0 ) {
            double cross = px*dy - py*dx;
            d2 = (cross*cross) / len2;
          } else {
            d2 = px*px + py*py;
          }
          if( d2>best_d2 ) { best_d2 = d2; best_j = j; }
        }
        if( best_d2>1.0 ) {
          keep[ best_j ] = 1U;
          ulong l_lo = lo,     l_hi = best_j;
          ulong r_lo = best_j, r_hi = hi;
          if( l_hi-l_lo < r_hi-r_lo ) {
            if( r_hi>r_lo+1UL ) { stack[ sp++ ] = r_lo; stack[ sp++ ] = r_hi; }
            if( l_hi>l_lo+1UL ) { stack[ sp++ ] = l_lo; stack[ sp++ ] = l_hi; }
          } else {
            if( l_hi>l_lo+1UL ) { stack[ sp++ ] = l_lo; stack[ sp++ ] = l_hi; }
            if( r_hi>r_lo+1UL ) { stack[ sp++ ] = r_lo; stack[ sp++ ] = r_hi; }
          }
        }
      }
    }

    ulong prev_cum = 0UL;
    for( ulong j=0UL; j<m; j++ ) {
      if( !keep[ j ] ) continue;
      ulong d_stake = cum[ j ] - prev_cum;
      ulong row_cum = base_cum[ k ]==FD_GUI_VOTE_CUM_UNKNOWN ? FD_GUI_VOTE_CUM_UNKNOWN : fd_ulong_sat_add( base_cum[ k ], cum[ j ] );
      out[ out_n++ ] = (fd_gui_store_vote_t){
        .insert_time_ns = now,
        .ts_ns          = b->pt[ idx[ j ] ].ts_ns,
        .slot           = b->slot,
        .stake          = d_stake,
        .cum_stake      = row_cum,
        .total_stake    = b->total_stake,
        .event          = (uchar)(FD_GUI_VOTE_EVENT_BATCH+k)
      };
      prev_cum = cum[ j ];
    }
  }
  return out_n;
}

static void
fd_gui_vote_batch_flush_entry( fd_gui_t * gui,
                               ulong      entry_idx,
                               long       now ) {
  __typeof__(gui->votes.batch[0]) * b = &gui->votes.batch[ entry_idx ];
  if( FD_UNLIKELY( b->slot==ULONG_MAX || !b->pt_cnt ) ) return;
  ulong n = fd_gui_vote_batch_rows( gui, entry_idx, now, gui->votes.batch_rows );
  for( ulong i=0UL; i<n; i++ ) fd_gui_hist_ts_append( gui, FD_GUI_HIST_VOTE_BATCH, &gui->votes.batch_rows[ i ] );
  b->pt_cnt   = 0UL;
  b->first_ns = LONG_MAX;
  b->last_ns  = LONG_MIN;
  b->ts_lo    = LONG_MAX;
  b->ts_hi    = LONG_MIN;
}

int
fd_gui_vote_batch_collect_open( fd_gui_t *                   gui,
                                fd_gui_store_vote_t const ** rows,
                                ulong *                      n,
                                ulong                        max,
                                fd_gui_store_vote_t *        open,
                                ulong *                      open_n,
                                ulong                        open_max,
                                long                         start,
                                long                         end ) {
  for( ulong i=0UL; i<FD_GUI_VOTE_SLOT_CNT; i++ ) {
    __typeof__(gui->votes.batch[0]) const * b = &gui->votes.batch[ i ];
    if( b->slot==ULONG_MAX || !b->pt_cnt ) continue;
    if( b->ts_hi<start || b->ts_lo>=end ) continue;
    ulong m = fd_gui_vote_batch_rows( gui, i, b->last_ns, gui->votes.batch_rows );
    for( ulong j=0UL; j<m; j++ ) {
      fd_gui_store_vote_t const * r = &gui->votes.batch_rows[ j ];
      if( r->ts_ns<start || r->ts_ns>=end ) continue;
      if( FD_UNLIKELY( *n>=max || *open_n>=open_max ) ) return -1;
      open[ *open_n ] = *r;
      rows[ (*n)++ ]  = &open[ (*open_n)++ ];
    }
  }
  return 0;
}

void
fd_gui_vote_batch_flush( fd_gui_t * gui,
                         long       now,
                         int        force ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  if( !force && now<gui->votes.batch_flush_ns ) return;
  long next = LONG_MAX;
  for( ulong i=0UL; i<FD_GUI_VOTE_SLOT_CNT; i++ ) {
    __typeof__(gui->votes.batch[0]) * b = &gui->votes.batch[ i ];
    if( b->slot==ULONG_MAX || !b->pt_cnt ) continue;
    long due = fd_long_min( b->last_ns+FD_GUI_VOTE_BATCH_IDLE_NS, b->first_ns+FD_GUI_VOTE_BATCH_AGE_NS );
    if( force || now>=due ) fd_gui_vote_batch_flush_entry( gui, i, now );
    else                    next = fd_long_min( next, due );
  }
  gui->votes.batch_flush_ns = next;
}

static ulong
fd_gui_vote_batch_add( fd_gui_t *                 gui,
                       fd_votor_gui_rec_t const * r,
                       long                       now ) {
  ulong entry_idx = r->slot%FD_GUI_VOTE_SLOT_CNT;
  __typeof__(gui->votes.batch[0]) * b = &gui->votes.batch[ entry_idx ];

  if( FD_UNLIKELY( b->slot!=r->slot ) ) {
    if( FD_UNLIKELY( b->slot!=ULONG_MAX && b->slot>r->slot ) ) {
      ulong cum = fd_gui_vote_cum_add( gui, r->slot, r->sub, r->stake );
      fd_gui_store_vote_t row = {
        .insert_time_ns = now,
        .ts_ns          = r->ts_ns,
        .slot           = r->slot,
        .stake          = r->stake,
        .cum_stake      = cum,
        .total_stake    = r->total_stake,
        .event          = (uchar)(FD_GUI_VOTE_EVENT_BATCH+r->sub)
      };
      fd_gui_hist_ts_append( gui, FD_GUI_HIST_VOTE_BATCH, &row );
      gui->votes.batch_late_cnt++;
      return cum;
    }
    if( FD_LIKELY( b->slot!=ULONG_MAX ) ) {
      fd_gui_vote_batch_flush_entry( gui, entry_idx, now );
      fd_gui_vote_stake_sample( gui, b->slot, b->slot_ts, b->total_stake, now );
    }
    b->slot     = r->slot;
    b->slot_ts  = r->ts_ns;
    b->pt_cnt   = 0UL;
    b->first_ns = LONG_MAX;
    b->last_ns  = LONG_MIN;
    b->ts_lo    = LONG_MAX;
    b->ts_hi    = LONG_MIN;
  } else if( FD_UNLIKELY( b->pt_cnt>=FD_GUI_VOTE_BATCH_PTS_MAX ) ) {
    fd_gui_vote_batch_flush_entry( gui, entry_idx, now );
  }

  ulong cum = fd_gui_vote_cum_add( gui, r->slot, r->sub, r->stake );
  b->total_stake = r->total_stake;
  if( !b->pt_cnt ) {
    b->first_ns = now;
    b->ts_lo    = r->ts_ns;
    b->ts_hi    = r->ts_ns;
  } else {
    b->ts_lo = fd_long_min( b->ts_lo, r->ts_ns );
    b->ts_hi = fd_long_max( b->ts_hi, r->ts_ns );
  }
  b->last_ns = now;
  b->pt[ b->pt_cnt++ ] = (fd_gui_vote_batch_pt_t){ .ts_ns = r->ts_ns, .stake = r->stake, .kind = r->sub };
  long due = fd_long_min( b->last_ns+FD_GUI_VOTE_BATCH_IDLE_NS, b->first_ns+FD_GUI_VOTE_BATCH_AGE_NS );
  if( gui->votes.batch_flush_ns>due ) gui->votes.batch_flush_ns = due;
  return cum;
}

void
fd_gui_handle_votor_gui( fd_gui_t *                 gui,
                         fd_votor_gui_rec_t const * recs,
                         ulong                      rec_cnt,
                         long                       now ) {
  if( FD_UNLIKELY( !gui->db || !gui->hist ) ) return;
  for( ulong i=0UL; i<rec_cnt; i++ ) {
    fd_votor_gui_rec_t const * r = &recs[ i ];
    if( FD_UNLIKELY( r->kind>FD_VOTOR_GUI_REC_KIND_VOTE_ACK || r->sub>=FD_GUI_VOTE_KIND_CNT || r->slot==ULONG_MAX || r->ts_ns<0L ) ) continue;
    if( r->kind==FD_VOTOR_GUI_REC_KIND_VOTE_CAST ) { fd_gui_handle_vote_event( gui, r->slot, FD_GUI_VOTE_EVENT_CAST+r->sub, r->ts_ns, now ); continue; }
    if( r->kind==FD_VOTOR_GUI_REC_KIND_VOTE_ACK  ) { fd_gui_handle_vote_event( gui, r->slot, FD_GUI_VOTE_EVENT_ACK +r->sub, r->ts_ns, now ); continue; }
    /* Approximate: later BLS rejections are not subtracted, and
       notar-fallback votes across block hashes can double count. */
    ulong cum = fd_gui_vote_batch_add( gui, r, now );
    fd_gui_store_vote_t row = {
      .insert_time_ns = now,
      .ts_ns          = r->ts_ns,
      .slot           = r->slot,
      .stake          = r->stake,
      .cum_stake      = cum,
      .total_stake    = r->total_stake,
      .event          = (uchar)(FD_GUI_VOTE_EVENT_VOTE+r->sub)
    };
    fd_gui_hist_ts_append( gui, FD_GUI_HIST_VOTES, &row );
  }
}

