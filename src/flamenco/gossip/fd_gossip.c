#include "fd_gossip.h"
#include "fd_bloom.h"
#include "fd_gossip_message.h"
#include "fd_gossip_txbuild.h"
#include "fd_active_set.h"
#include "fd_ping_tracker.h"
#include "fd_prune_finder.h"
#include "fd_gossip_wsample.h"
#include "fd_gossip_hset.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../leaders/fd_leaders_base.h"
#include "../../util/fd_hash32.h"

FD_STATIC_ASSERT( FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT==FD_GOSSIP_MESSAGE_CNT,
                  "FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT must match FD_GOSSIP_MESSAGE_CNT" );

FD_STATIC_ASSERT( FD_METRICS_ENUM_CRDS_VALUE_TYPE_CNT==FD_GOSSIP_VALUE_CNT,
                  "FD_METRICS_ENUM_CRDS_VALUE_TYPE_CNT must match FD_GOSSIP_VALUE_CNT" );

#define BLOOM_FALSE_POSITIVE_RATE (0.1)
#define BLOOM_NUM_KEYS            (8.0)

struct stake {
  fd_pubkey_t pubkey;
  ulong       stake;

  struct {
    ulong prev;
    ulong next;
  } map;

  struct {
    ulong next;
  } pool;
};

typedef struct stake stake_t;

/* The stake pool is reset and repopulated on each
   fd_gossip_stakes_update. */
#define POOL_NAME  stake_pool
#define POOL_T     stake_t
#define POOL_IDX_T ulong
#define POOL_NEXT  pool.next
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME               stake_map
#define MAP_KEY                pubkey
#define MAP_ELE_T              stake_t
#define MAP_KEY_T              fd_pubkey_t
#define MAP_PREV               map.prev
#define MAP_NEXT               map.next
#define MAP_KEY_EQ(k0,k1)      fd_pubkey_eq( k0, k1 )
#define MAP_KEY_HASH(key,seed) fd_hash32( (key)->uc, (seed) )
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

struct fd_gossip_private {
  uchar               identity_pubkey[ 32UL ];
  ulong               identity_stake;
  ulong               snapshot_hashes_wallclock; /* our latest publication or withdrawal, in ms */

  fd_gossip_metrics_t metrics[1];

  fd_gossip_wsample_t * wsample;
  fd_crds_t *           crds;
  fd_gossip_purged_t *  purged;
  fd_active_set_t *     active_set;
  fd_ping_tracker_t *   ping_tracker;
  fd_prune_finder_t *   prune_finder;

  fd_sha256_t sha256[1];
  fd_sha512_t sha512[1];

  ulong         entrypoints_cnt;
  fd_ip4_port_t entrypoints[ 16UL ];

  fd_rng_t * rng;

  struct {
    ulong         count;
    stake_t *     pool;
    stake_map_t * map;
  } stake;

  struct {
    long next_pull_request;
    long next_active_set_refresh;
    long next_contact_info_refresh;
    long next_flush_push_state;
    long next_pull_contact_info;
  } timers;

  /* Token-bucket rate limiter for outbound pull response data.
     Matches Agave's DataBudget: replenished every 100ms with
     num_staked*1024 bytes, capped at 5x that amount.  Only
     pull responses are rate-limited; push messages are not. */
  struct {
    ulong remaining;           /* bytes remaining in budget */
    long last_replenish_nanos; /* last replenish timestamp in nanos  */
  } outbound_budget;

  /* Per-request iteration budget for the CRDS hash scan in
     rx_pull_request.  Reset at the start of each request. */
  struct {
    ulong remaining;
  } scan_budget;

  /* Sign requests in flight, oldest first.  The signer answers in
     order; each holds the finished packet except the signature. */
  ulong sign_pend_head;
  ulong sign_pend_cnt;
  struct {
    uchar             kind;    /* SIGN_PEND_* */
    fd_ip4_port_t     peer;    /* SIGN_PEND_SEND */
    ushort            sz;
    ushort            sig_off;
    uchar             data[ FD_GOSSIP_VALUE_MAX_SZ ];
    fd_gossip_value_t value[1]; /* SIGN_PEND_VALUE, SIGN_PEND_CONTACT_INFO */
    ulong             gen;      /* SIGN_PEND_*CONTACT_INFO: my_contact_info.gen when requested */
  } sign_pend[ FD_GOSSIP_SIGN_PEND_MAX ];


  /* Callbacks */
  fd_gossip_sign_fn   sign_fn;
  void *              sign_ctx;

  fd_gossip_send_fn   send_fn;
  void *              send_ctx;

  fd_ping_tracker_change_fn ping_tracker_change_fn;
  void *                    ping_tracker_change_fn_ctx;

  struct {
    uchar             crds_val[ FD_GOSSIP_VALUE_MAX_SZ ];
    ulong             crds_val_sz;
    ulong             gen;
    int               refresh_due;
    fd_gossip_value_t ci[1];

    uchar             pull_val[ FD_GOSSIP_VALUE_MAX_SZ ];
    ulong             pull_val_sz;
    int               pull_pending;
  } my_contact_info;

  fd_gossip_out_ctx_t * gossip_net_out;
};

FD_FN_CONST ulong
fd_gossip_align( void ) {
  return 128uL;
}

FD_FN_CONST ulong
fd_gossip_footprint( ulong max_values,
                     ulong entrypoints_len ) {
  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_gossip_t),     sizeof(fd_gossip_t)                                               );
  l = FD_LAYOUT_APPEND( l, fd_gossip_purged_align(), fd_gossip_purged_footprint( max_values )                          );
  l = FD_LAYOUT_APPEND( l, fd_gossip_wsample_align(),fd_gossip_wsample_footprint( FD_CONTACT_INFO_TABLE_SIZE )         );
  l = FD_LAYOUT_APPEND( l, fd_crds_align(),          fd_crds_footprint( max_values )                                   );
  l = FD_LAYOUT_APPEND( l, fd_active_set_align(),    fd_active_set_footprint()                                         );
  l = FD_LAYOUT_APPEND( l, fd_ping_tracker_align(),  fd_ping_tracker_footprint( entrypoints_len )                      );
  l = FD_LAYOUT_APPEND( l, fd_prune_finder_align(),  fd_prune_finder_footprint()                                       );
  l = FD_LAYOUT_APPEND( l, stake_pool_align(),       stake_pool_footprint( MAX_SHRED_DESTS )                           );
  l = FD_LAYOUT_APPEND( l, stake_map_align(),        stake_map_footprint( stake_map_chain_cnt_est( MAX_SHRED_DESTS ) ) );
  l = FD_LAYOUT_FINI( l, fd_gossip_align() );
  return l;
}

static void
ping_tracker_change( void *        _ctx,
                     uchar const * peer_pubkey,
                     fd_ip4_port_t peer_address,
                     long          now,
                     int           change_type ) {
  fd_gossip_t * ctx = (fd_gossip_t *)_ctx;

  if( FD_UNLIKELY( !memcmp( peer_pubkey, ctx->identity_pubkey, 32UL ) ) ) return;

  if( FD_LIKELY( change_type==FD_PING_TRACKER_CHANGE_TYPE_ACTIVE ) ) {
    fd_gossip_purged_drain_no_contact_info( ctx->purged, peer_pubkey );
  }

  ulong ci_idx = fd_crds_ci_idx( ctx->crds, peer_pubkey );

  if( FD_UNLIKELY( ci_idx!=ULONG_MAX ) ) {
    fd_gossip_contact_info_t const * ci = fd_crds_ci( ctx->crds, ci_idx );
    if( FD_UNLIKELY( ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ||
                     ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4!=peer_address.addr ||
                     ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port!=peer_address.port ) ) ci_idx = ULONG_MAX;
  }

  if( FD_UNLIKELY( ci_idx!=ULONG_MAX ) ) {
    switch( change_type ) {
      case FD_PING_TRACKER_CHANGE_TYPE_ACTIVE:
        fd_gossip_wsample_ping_tracked( ctx->wsample, ci_idx, 1 );
        break;
      case FD_PING_TRACKER_CHANGE_TYPE_INACTIVE:
      case FD_PING_TRACKER_CHANGE_TYPE_INACTIVE_STAKED:
        fd_gossip_wsample_ping_tracked( ctx->wsample, ci_idx, 0 );
        fd_active_set_remove_peer( ctx->active_set, ci_idx );
        break;
      default: FD_LOG_ERR(( "Unknown change type %d", change_type )); return;
    }
  }

  ctx->ping_tracker_change_fn( ctx->ping_tracker_change_fn_ctx, peer_pubkey, peer_address, now, change_type );
}

#define SIGN_PEND_SEND              (0) /* a packet for peer */
#define SIGN_PEND_VALUE             (1) /* one of our CRDS values: insert and push */
#define SIGN_PEND_CONTACT_INFO      (2) /* our contact info: store, insert and push */
#define SIGN_PEND_PULL_CONTACT_INFO (3) /* our contact info, for pull requests only */

#define PULL_CONTACT_INFO_INTERVAL_NANOS (100L*1000L*1000L)

static int
sign_request( fd_gossip_t *             gossip,
              int                       kind,
              fd_ip4_port_t const *     peer,
              fd_gossip_value_t const * value,
              uchar const *             data,
              ulong                     sz,
              ulong                     sig_off,
              uchar const *             signable,
              ulong                     signable_sz,
              int                       sign_type ) {
  if( FD_UNLIKELY( gossip->sign_pend_cnt>=FD_GOSSIP_SIGN_PEND_MAX ) ) {
    gossip->metrics->sign_pend_full_cnt++;
    return 0;
  }

  ulong idx = (gossip->sign_pend_head+gossip->sign_pend_cnt)%FD_GOSSIP_SIGN_PEND_MAX;
  gossip->sign_pend_cnt++;
  gossip->sign_pend[ idx ].kind    = (uchar)kind;
  gossip->sign_pend[ idx ].peer    = peer ? *peer : (fd_ip4_port_t){0};
  gossip->sign_pend[ idx ].sz      = (ushort)sz;
  gossip->sign_pend[ idx ].sig_off = (ushort)sig_off;
  fd_memcpy( gossip->sign_pend[ idx ].data, data, sz );
  if( FD_UNLIKELY( value ) ) *gossip->sign_pend[ idx ].value = *value;

  gossip->sign_fn( gossip->sign_ctx, signable, signable_sz, sign_type );

  return 1;
}


void
fd_gossip_sign_response( fd_gossip_t *       gossip,
                         uchar const *       signature,
                         fd_stem_context_t * stem,
                         long                now ) {
  FD_TEST( gossip->sign_pend_cnt );
  ulong idx = gossip->sign_pend_head;
  gossip->sign_pend_head = (idx+1UL)%FD_GOSSIP_SIGN_PEND_MAX;
  gossip->sign_pend_cnt--;

  uchar * data = gossip->sign_pend[ idx ].data;
  ulong   sz   = gossip->sign_pend[ idx ].sz;
  fd_memcpy( data+gossip->sign_pend[ idx ].sig_off, signature, 64UL );

  switch( gossip->sign_pend[ idx ].kind ) {
  case SIGN_PEND_SEND: {
    gossip->send_fn( gossip->send_ctx, stem, data, sz, &gossip->sign_pend[ idx ].peer, (ulong)now );
    uint tag = FD_LOAD( uint, data );
    gossip->metrics->message_tx[ tag ]++;
    gossip->metrics->message_tx_bytes[ tag ] += sz+42UL; /* 42 = sizeof(fd_ip4_udp_hdrs_t) */
    break;
  }
  case SIGN_PEND_VALUE: {
    fd_gossip_value_t * value = gossip->sign_pend[ idx ].value;
    if( FD_UNLIKELY( value->tag==FD_GOSSIP_VALUE_SNAPSHOT_HASHES && value->wallclock<gossip->snapshot_hashes_wallclock ) ) break;
    fd_memcpy( value->signature, signature, 64UL );
    int origin_active = 0; /* Value doesn't matter, since is_me=1 it's never used. */
    if( FD_UNLIKELY( fd_crds_insert( gossip->crds, value, data, sz, gossip->identity_stake, origin_active, 1, 0, now, stem, NULL ) ) ) break;
    fd_active_set_push( gossip->active_set, data, sz, gossip->identity_pubkey, gossip->identity_stake, stem, now, 1 );
    break;
  }
  case SIGN_PEND_CONTACT_INFO: {
    /* The contact info changed again since this was requested */
    if( FD_UNLIKELY( gossip->sign_pend[ idx ].gen!=gossip->my_contact_info.gen ) ) break;

    fd_gossip_value_t * value = gossip->sign_pend[ idx ].value;
    fd_memcpy( value->signature, signature, 64UL );
    fd_memcpy( gossip->my_contact_info.crds_val, data, sz );
    gossip->my_contact_info.crds_val_sz = sz;
    fd_memcpy( gossip->my_contact_info.pull_val, data, sz );
    gossip->my_contact_info.pull_val_sz = sz;
    int origin_active = 0; /* Value doesn't matter, since is_me=1 it's never used. */
    fd_crds_insert( gossip->crds, value, data, sz, gossip->identity_stake, origin_active, 1, 0, now, stem, NULL );
    fd_active_set_push( gossip->active_set, data, sz, gossip->identity_pubkey, gossip->identity_stake, stem, now, 1 );
    break;
  }
  case SIGN_PEND_PULL_CONTACT_INFO: {
    gossip->my_contact_info.pull_pending = 0;
    if( FD_UNLIKELY( gossip->sign_pend[ idx ].gen!=gossip->my_contact_info.gen ) ) break;
    fd_memcpy( gossip->my_contact_info.pull_val, data, sz );
    gossip->my_contact_info.pull_val_sz = sz;
    break;
  }
  default: FD_LOG_CRIT(( "unknown sign pend kind %u", gossip->sign_pend[ idx ].kind ));
  }
}

ulong
fd_gossip_sign_pend_cnt( fd_gossip_t const * gossip ) {
  return gossip->sign_pend_cnt;
}

static inline void
refresh_contact_info( fd_gossip_t * gossip ) {
  gossip->my_contact_info.gen++;
  gossip->my_contact_info.refresh_due = 1;
}

static void
request_contact_info( fd_gossip_t * gossip,
                      long          now ) {
  fd_memcpy( gossip->my_contact_info.ci->origin, gossip->identity_pubkey, 32UL );
  gossip->my_contact_info.ci->wallclock = (ulong)FD_NANOSEC_TO_MILLI( now );
  uchar serialized[ FD_GOSSIP_VALUE_MAX_SZ ];
  long sz = fd_gossip_value_serialize( gossip->my_contact_info.ci, serialized, FD_GOSSIP_VALUE_MAX_SZ );
  FD_TEST( sz!=-1L );

  ulong idx = (gossip->sign_pend_head+gossip->sign_pend_cnt)%FD_GOSSIP_SIGN_PEND_MAX;
  if( FD_UNLIKELY( !sign_request( gossip, SIGN_PEND_CONTACT_INFO, NULL, gossip->my_contact_info.ci, serialized, (ulong)sz, 0UL, serialized+64UL, (ulong)sz-64UL, FD_KEYGUARD_SIGN_TYPE_ED25519 ) ) ) {
    gossip->my_contact_info.refresh_due = 1; /* queue full: retry next advance */
    return;
  }
  gossip->sign_pend[ idx ].gen = gossip->my_contact_info.gen;
}

static void
request_pull_contact_info( fd_gossip_t * gossip,
                           long          now ) {
  fd_gossip_value_t ci[1] = { *gossip->my_contact_info.ci };
  fd_memcpy( ci->origin, gossip->identity_pubkey, 32UL );
  ci->wallclock = (ulong)FD_NANOSEC_TO_MILLI( now );
  uchar serialized[ FD_GOSSIP_VALUE_MAX_SZ ];
  long sz = fd_gossip_value_serialize( ci, serialized, FD_GOSSIP_VALUE_MAX_SZ );
  FD_TEST( sz!=-1L );

  ulong idx = (gossip->sign_pend_head+gossip->sign_pend_cnt)%FD_GOSSIP_SIGN_PEND_MAX;
  if( FD_UNLIKELY( !sign_request( gossip, SIGN_PEND_PULL_CONTACT_INFO, NULL, NULL, serialized, (ulong)sz, 0UL, serialized+64UL, (ulong)sz-64UL, FD_KEYGUARD_SIGN_TYPE_ED25519 ) ) ) return;
  gossip->sign_pend[ idx ].gen        = gossip->my_contact_info.gen;
  gossip->my_contact_info.pull_pending = 1;
}

void *
fd_gossip_new( void *                           shmem,
               fd_rng_t *                       rng,
               uchar const                      ping_seed[ static 32 ],
               ulong                            max_values,
               ulong                            entrypoints_len,
               fd_ip4_port_t const *            entrypoints,
               uchar const *                    identity_pubkey,
               fd_gossip_contact_info_t const * my_contact_info,
               long                             now,
               fd_gossip_send_fn                send_fn,
               void *                           send_ctx,
               fd_gossip_sign_fn                sign_fn,
               void *                           sign_ctx,
               fd_ping_tracker_change_fn        ping_tracker_change_fn,
               void *                           ping_tracker_change_fn_ctx,
               fd_gossip_activity_update_fn     activity_update_fn,
               void *                           activity_update_fn_ctx,
               fd_gossip_out_ctx_t *            gossip_update_out,
               fd_gossip_out_ctx_t *            gossip_net_out ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_gossip_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( entrypoints_len>16UL ) ) {
    FD_LOG_WARNING(( "entrypoints_cnt must be in [0, 16]" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_pow2( max_values ) ) ) {
    FD_LOG_WARNING(( "max_values must be a power of 2" ));
    return NULL;
  }

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_gossip_t * gossip  = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_gossip_t),      sizeof(fd_gossip_t)                                               );
  void * purged         = FD_SCRATCH_ALLOC_APPEND( l, fd_gossip_purged_align(),  fd_gossip_purged_footprint( max_values )                          );
  void * wsample        = FD_SCRATCH_ALLOC_APPEND( l, fd_gossip_wsample_align(), fd_gossip_wsample_footprint( FD_CONTACT_INFO_TABLE_SIZE )         );
  void * crds           = FD_SCRATCH_ALLOC_APPEND( l, fd_crds_align(),           fd_crds_footprint( max_values )                                   );
  void * active_set     = FD_SCRATCH_ALLOC_APPEND( l, fd_active_set_align(),     fd_active_set_footprint()                                         );
  void * ping_tracker   = FD_SCRATCH_ALLOC_APPEND( l, fd_ping_tracker_align(),   fd_ping_tracker_footprint( entrypoints_len )                      );
  void * prune_finder   = FD_SCRATCH_ALLOC_APPEND( l, fd_prune_finder_align(),   fd_prune_finder_footprint()                                       );
  void * stake_pool     = FD_SCRATCH_ALLOC_APPEND( l, stake_pool_align(),        stake_pool_footprint( MAX_SHRED_DESTS )                           );
  void * stake_weights  = FD_SCRATCH_ALLOC_APPEND( l, stake_map_align(),         stake_map_footprint( stake_map_chain_cnt_est( MAX_SHRED_DESTS ) ) );

  gossip->gossip_net_out  = gossip_net_out;

  gossip->entrypoints_cnt = entrypoints_len;
  fd_memcpy( gossip->entrypoints, entrypoints, entrypoints_len*sizeof(fd_ip4_port_t) );

  gossip->purged = fd_gossip_purged_join( fd_gossip_purged_new( purged, rng, max_values ) );
  FD_TEST( gossip->purged );

  gossip->wsample = fd_gossip_wsample_join( fd_gossip_wsample_new( wsample, rng, FD_CONTACT_INFO_TABLE_SIZE ) );
  FD_TEST( gossip->wsample );

  gossip->crds = fd_crds_join( fd_crds_new( crds, entrypoints, entrypoints_len, gossip->wsample, active_set, rng, max_values, gossip->purged, activity_update_fn, activity_update_fn_ctx, gossip_update_out ) );
  FD_TEST( gossip->crds );

  gossip->active_set = fd_active_set_join( fd_active_set_new( active_set, gossip->wsample, gossip->crds, rng, identity_pubkey, 0UL, send_fn, send_ctx ) );
  FD_TEST( gossip->active_set );

  gossip->ping_tracker = fd_ping_tracker_join( fd_ping_tracker_new( ping_tracker, ping_seed, gossip->entrypoints_cnt, gossip->entrypoints, ping_tracker_change, gossip ) );
  FD_TEST( gossip->ping_tracker );

  gossip->prune_finder = fd_prune_finder_join( fd_prune_finder_new( prune_finder, fd_rng_ulong( rng ) ) );
  FD_TEST( gossip->prune_finder );

  gossip->stake.count = 0UL;
  gossip->stake.pool = stake_pool_join( stake_pool_new( stake_pool, MAX_SHRED_DESTS ) );
  FD_TEST( gossip->stake.pool );

  gossip->stake.map = stake_map_join( stake_map_new( stake_weights, stake_map_chain_cnt_est( MAX_SHRED_DESTS ), fd_rng_ulong( rng ) ) );
  FD_TEST( gossip->stake.map );

  FD_TEST( fd_sha256_join( fd_sha256_new( gossip->sha256 ) ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( gossip->sha512 ) ) );

  gossip->rng = rng;

  gossip->timers.next_pull_request = 0L;
  gossip->timers.next_active_set_refresh = 0L;
  gossip->timers.next_contact_info_refresh = 0L;
  gossip->timers.next_flush_push_state = 0L;
  gossip->timers.next_pull_contact_info = 0L;

  gossip->outbound_budget.remaining            = 0UL;
  gossip->outbound_budget.last_replenish_nanos = now;

  gossip->sign_pend_head = 0UL;
  gossip->sign_pend_cnt  = 0UL;
  gossip->snapshot_hashes_wallclock = 0UL;
  gossip->my_contact_info.crds_val_sz = 0UL;
  gossip->my_contact_info.gen         = 0UL;
  gossip->my_contact_info.refresh_due = 0;
  gossip->my_contact_info.pull_val_sz  = 0UL;
  gossip->my_contact_info.pull_pending = 0;

  gossip->send_fn  = send_fn;
  gossip->send_ctx = send_ctx;
  gossip->sign_fn  = sign_fn;
  gossip->sign_ctx = sign_ctx;
  gossip->ping_tracker_change_fn     = ping_tracker_change_fn;
  gossip->ping_tracker_change_fn_ctx = ping_tracker_change_fn_ctx;

  gossip->my_contact_info.ci->tag = FD_GOSSIP_VALUE_CONTACT_INFO;
  *gossip->my_contact_info.ci->contact_info = *my_contact_info;
  fd_memcpy( gossip->identity_pubkey, identity_pubkey, 32UL );
  gossip->identity_stake = 0UL;
  refresh_contact_info( gossip );

  fd_memset( gossip->metrics, 0, sizeof(fd_gossip_metrics_t) );

  return gossip;
}

fd_gossip_t *
fd_gossip_join( void * shgossip ) {
  if( FD_UNLIKELY( !shgossip ) ) {
    FD_LOG_WARNING(( "NULL shgossip" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shgossip, fd_gossip_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shgossip" ));
    return NULL;
  }

  return (fd_gossip_t *)shgossip;
}

fd_gossip_metrics_t const *
fd_gossip_metrics( fd_gossip_t const * gossip ) {
  return gossip->metrics;
}

fd_crds_metrics_t const *
fd_gossip_crds_metrics( fd_gossip_t const * gossip ) {
  return fd_crds_metrics( gossip->crds );
}

fd_ping_tracker_metrics_t const *
fd_gossip_ping_tracker_metrics( fd_gossip_t const * gossip ) {
  return fd_ping_tracker_metrics( gossip->ping_tracker );
}

fd_gossip_purged_metrics_t const *
fd_gossip_purged_metrics2( fd_gossip_t const * gossip ) {
  return fd_gossip_purged_metrics( gossip->purged );
}

fd_active_set_metrics_t const *
fd_gossip_active_set_metrics2( fd_gossip_t const * gossip ) {
  return fd_active_set_metrics( gossip->active_set );
}

static fd_ip4_port_t
random_entrypoint( fd_gossip_t const * gossip ) {
  ulong idx = fd_rng_ulong_roll( gossip->rng, gossip->entrypoints_cnt );
  return gossip->entrypoints[ idx ];
}

static ulong
get_stake( fd_gossip_t const * gossip,
           uchar const *       pubkey ) {
  stake_t const * entry = stake_map_ele_query_const( gossip->stake.map, (fd_pubkey_t const *)pubkey, NULL, gossip->stake.pool );
  if( FD_UNLIKELY( !entry ) ) return 0UL;
  return entry->stake;
}

void
fd_gossip_set_identity( fd_gossip_t * gossip,
                        uchar const * identity_pubkey,
                        long          now,
                        ulong         identity_outset ) {
  int identity_changed = memcmp( gossip->identity_pubkey, identity_pubkey, 32UL );
  if( FD_UNLIKELY( !identity_changed ) ) return;

  ulong new_ci_idx = fd_crds_ci_idx( gossip->crds, identity_pubkey );

  /* The new identity may already exist in CRDS as a normal peer (active
     in the wsample and potentially present in the active set).  We
     must deactivate it before updating identity_pubkey to maintain the
     invariant that our own identity is never sampleable. */
  if( FD_UNLIKELY( new_ci_idx!=ULONG_MAX ) ) fd_active_set_remove_peer( gossip->active_set, new_ci_idx );

  /* Also remove the new identity from the ping tracker (we don't
     track ourselves). */
  fd_ping_tracker_remove( gossip->ping_tracker, identity_pubkey, now );

  fd_memcpy( gossip->identity_pubkey, identity_pubkey, 32UL );
  gossip->identity_stake = get_stake( gossip, identity_pubkey );
  fd_gossip_wsample_set_identity( gossip->wsample, new_ci_idx );
  fd_gossip_wsample_self_stake( gossip->wsample, gossip->identity_stake );
  fd_active_set_set_identity( gossip->active_set, gossip->identity_pubkey, gossip->identity_stake );
  fd_prune_finder_set_identity( gossip->prune_finder, gossip->identity_pubkey, gossip->identity_stake );

  /* For identity swaps, refresh the contact info outset so this
     instance can override older contact info for the same identity. */
  gossip->my_contact_info.ci->contact_info->outset = identity_outset;
  refresh_contact_info( gossip );
}

void
fd_gossip_set_shred_version( fd_gossip_t * gossip,
                             ushort        shred_version ) {
  gossip->my_contact_info.ci->contact_info->shred_version = shred_version;
  refresh_contact_info( gossip );
}

void
fd_gossip_stakes_update( fd_gossip_t *             gossip,
                         fd_stake_weight_t const * stake_weights,
                         ulong                     stake_weights_cnt ) {
  for( ulong i=0UL; i<stake_weights_cnt; i++ ) {
    if( FD_LIKELY( stake_weights[ i ].stake<FD_GOSSIP_STAKED_THRESHOLD ) ) continue;
    if( FD_UNLIKELY( get_stake( gossip, stake_weights[ i ].key.uc )<FD_GOSSIP_STAKED_THRESHOLD ) )
      fd_gossip_purged_drain_no_contact_info( gossip->purged, stake_weights[ i ].key.uc );
  }

  stake_map_reset( gossip->stake.map );
  stake_pool_reset( gossip->stake.pool );

  for( ulong i=0UL; i<stake_weights_cnt; i++ ) {
    stake_t * entry = stake_pool_ele_acquire( gossip->stake.pool );
    entry->pubkey = stake_weights[i].key;
    entry->stake  = stake_weights[i].stake;
    stake_map_ele_insert( gossip->stake.map, entry, gossip->stake.pool );
  }

  gossip->identity_stake = get_stake( gossip, gossip->identity_pubkey );
  fd_gossip_wsample_self_stake( gossip->wsample, gossip->identity_stake );
  fd_active_set_set_identity( gossip->active_set, gossip->identity_pubkey, gossip->identity_stake );
  fd_prune_finder_set_identity( gossip->prune_finder, gossip->identity_pubkey, gossip->identity_stake );
  gossip->stake.count = stake_pool_used( gossip->stake.pool );
}

/* Outbound data budget constants (matching Agave's DataBudget for gossip).
   Budget is replenished every BUDGET_REPLENISH_INTERVAL_NS with
   num_staked * BUDGET_BYTES_PER_INTERVAL bytes, capped at
   BUDGET_MAX_MULTIPLE * num_staked * BUDGET_BYTES_PER_INTERVAL. */

#define BUDGET_REPLENISH_INTERVAL_NS (100L*1000L*1000L) /* 100 ms */
#define BUDGET_BYTES_PER_INTERVAL    (1024UL)           /* per staked validator */
#define BUDGET_MAX_MULTIPLE          (5UL)              /* max accumulation */
#define BUDGET_MIN_STAKED            (2UL)              /* floor for num_staked */

/* Lazily replenish the outbound pull-response budget if at least
   BUDGET_REPLENISH_INTERVAL_NS have elapsed since last replenish.
   Returns current remaining budget in bytes. */

static inline ulong
outbound_budget_replenish( fd_gossip_t * gossip,
                           long          now ) {
  long elapsed = now-gossip->outbound_budget.last_replenish_nanos;

  if( FD_LIKELY( elapsed>=BUDGET_REPLENISH_INTERVAL_NS ) ) {
    ulong num_staked = fd_ulong_max( gossip->stake.count, BUDGET_MIN_STAKED );
    ulong increment  = num_staked * BUDGET_BYTES_PER_INTERVAL;
    ulong cap        = BUDGET_MAX_MULTIPLE * increment;
    ulong remaining  = gossip->outbound_budget.remaining + increment;
    gossip->outbound_budget.remaining            = fd_ulong_min( remaining, cap );
    gossip->outbound_budget.last_replenish_nanos = now;
  }
  return gossip->outbound_budget.remaining;
}

static inline void
txbuild_flush( fd_gossip_t *         gossip,
               fd_gossip_txbuild_t * txbuild,
               fd_stem_context_t *   stem,
               fd_ip4_port_t         dest_addr,
               long                  now ) {
  if( FD_UNLIKELY( !txbuild->crds_len ) ) return;

  /* Debit the outbound data budget (gossip payload bytes only, not
     including IP/UDP headers — matching Agave's DataBudget which
     operates on serialized gossip-layer packet sizes). */
  gossip->outbound_budget.remaining -= fd_ulong_min( txbuild->bytes_len, gossip->outbound_budget.remaining );

  gossip->send_fn( gossip->send_ctx, stem, txbuild->bytes, txbuild->bytes_len, &dest_addr, (ulong)now );

  gossip->metrics->message_tx[ txbuild->tag ]++;
  gossip->metrics->message_tx_bytes[ txbuild->tag ] += txbuild->bytes_len+42UL; /* 42 = sizeof(fd_ip4_udp_hdrs_t) */
  for( ulong i=0UL; i<txbuild->crds_len; i++ ) {
    gossip->metrics->crds_tx_pull_response[ txbuild->crds[ i ].tag ]++;
    gossip->metrics->crds_tx_pull_response_bytes[ txbuild->crds[ i ].tag ] += txbuild->crds[ i ].sz;
  }

  fd_gossip_txbuild_init( txbuild, gossip->identity_pubkey, txbuild->tag );
}

/* pull_scan_range iterates CRDS entries in [start_hash, end_hash] and
   appends values the caller is missing to pull_resp.  Returns 1 if a
   budget was exhausted (iteration or outbound data), 0 if the range was
   fully scanned. */

static int
pull_scan_range( fd_gossip_t *         gossip,
                 ulong                 start_hash,
                 ulong                 end_hash,
                 fd_bloom_t *          filter,
                 ulong                 adjusted_wallclock_ms,
                 fd_gossip_txbuild_t * pull_resp,
                 fd_stem_context_t *   stem,
                 fd_ip4_port_t         peer_addr,
                 long                  now ) {
  /* The hset holds the value hashes densely, so the bloom filter is
     checked from the scan itself and the (large, cold) CRDS entry is
     only touched for the values the caller is missing.  Entries come
     out in bucket order rather than sorted by prefix; the protocol
     does not fix the order of a pull response, and a range covers a
     few buckets at most. */
  fd_gossip_hset_t const * hset = fd_crds_hset( gossip->crds );
  fd_gossip_hset_iter_t it[1];
  for( fd_gossip_hset_iter_init( it, hset, start_hash, end_hash );
       !fd_gossip_hset_iter_done( it );
       fd_gossip_hset_iter_next( it, hset ) ) {
    uchar const * hashes = fd_gossip_hset_iter_hashes( it, hset );
    uint          lanes  = fd_gossip_hset_iter_lanes( it, hset );
    if( FD_UNLIKELY( !lanes ) ) continue;
    /* The chunk is hashed up front; the budget is still charged and
       the lane inspected one at a time, so an exhausted budget returns
       at the same lane as before. */
    uint          hits   = fd_bloom_contains8( filter, hashes );
    for( ; lanes; lanes = fd_uint_pop_lsb( lanes ) ) {
      ulong lane = (ulong)fd_uint_find_lsb( lanes );

      if( FD_UNLIKELY( !gossip->scan_budget.remaining ) ) return 1;
      gossip->scan_budget.remaining--;

      if( FD_LIKELY( (hits>>lane)&1U ) ) continue;

      fd_crds_entry_t const * candidate = fd_crds_entry_at( gossip->crds, fd_gossip_hset_iter_owner( it, hset, lane ) );

      if( FD_UNLIKELY( fd_crds_entry_wallclock( candidate )>adjusted_wallclock_ms ) ) continue;

      uchar const * crds_val;
      ulong         crds_size;
      fd_crds_entry_value( candidate, &crds_val, &crds_size );
      if( FD_UNLIKELY( !fd_gossip_txbuild_can_fit( pull_resp, crds_size ) ) ) txbuild_flush( gossip, pull_resp, stem, peer_addr, now );
      fd_gossip_txbuild_append( pull_resp, crds_size, crds_val );

      if( FD_UNLIKELY( !gossip->outbound_budget.remaining ) ) return 1;
    }
  }
  return 0;
}

static void
rx_pull_request( fd_gossip_t *                    gossip,
                 fd_gossip_pull_request_t const * pr_view,
                 fd_ip4_port_t                    peer_addr,
                 fd_stem_context_t *              stem,
                 long                             now ) {
  fd_gossip_ping_tracker_track( gossip, pr_view->contact_info->origin, peer_addr, now );

  /* Replenish and check outbound data budget.  If the budget is
     exhausted, skip generating pull responses entirely. */
  if( FD_UNLIKELY( !outbound_budget_replenish( gossip, now ) ) ) return;

  /* When responding to a pull request, we skip CRDS entries whose
     wallclock is newer than the caller's wallclock + a random jitter.
     The jitter is drawn uniformly from [0, TIMEOUT/4) ms, matching
     Agave's behavior (CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS = 15000ms).
     This prevents all responders from consistently excluding the same
     set of very-recent CRDS values. */
#define FD_GOSSIP_PULL_JITTER_BOUND_MS  (15000UL/4UL)

  /* Generate a random jitter in [0, 3750) ms, added to the caller's
     wallclock.  CRDS entries newer than this adjusted threshold are
     excluded from the response.  The jitter prevents all responders
     from consistently excluding the same near-boundary entries,
     improving cluster-wide convergence of recent values. */
  ulong caller_wallclock_ms    = pr_view->contact_info->wallclock;
  ulong jitter_ms              = fd_rng_ulong_roll( gossip->rng, FD_GOSSIP_PULL_JITTER_BOUND_MS );
  ulong adjusted_wallclock_ms  = caller_wallclock_ms + jitter_ms;

  ulong keys[ sizeof(pr_view->crds_filter->filter->keys)/sizeof(ulong) ];
  ulong bits[ sizeof(pr_view->crds_filter->filter->bits)/sizeof(ulong) ];
  fd_memcpy( keys, pr_view->crds_filter->filter->keys, sizeof(pr_view->crds_filter->filter->keys) );
  fd_memcpy( bits, pr_view->crds_filter->filter->bits, sizeof(pr_view->crds_filter->filter->bits) );

  fd_bloom_t filter[1];
  filter->keys_len = pr_view->crds_filter->filter->keys_len;
  filter->keys = keys;

  filter->bits_len = pr_view->crds_filter->filter->bits_len;
  filter->bits     = bits;

  fd_gossip_txbuild_t pull_resp[1];
  fd_gossip_txbuild_init( pull_resp, gossip->identity_pubkey, FD_GOSSIP_MESSAGE_PULL_RESPONSE );

  /* CPU budget for the CRDS hash scan.  An honest sender picks

       mask_bits = ceil(log2(num_items / max_items))
       num_items >= MIN_NUM_BLOOM_ITEMS (65536)

     max_items is computed by fd_bloom_max_items as:

       max_items = ceil( max_bits / D(K) )
       D(K)      = -K / ln(1 - exp(ln(p)/K)),  p=0.1

     where K is the number of bloom hash functions.  D(K) is minimized
     at K=3 where D(3)=4.808.  max_bits is bounded by the bloom struct's
     bits[] array which holds at most 151 u64 words = 9664 bits (see
     fd_gossip_message.h). Therefore,

       max_items <= ceil(9664/4.808) = 2010 < 2048.

     The sender's mask_bits partitions the hash space into 2^mask_bits
     partitions, each covering ~max_items of the sender's entries.
     What's the worst case iteration count for the receiver given an
     honest sender?

       2^mask_bits >= MIN_NUM_BLOOM_ITEMS / max_items
       iterations <= crds_len / 2^mask_bits
       iterations <= crds_len * max_items / MIN_NUM_BLOOM_ITEMS
                  <= crds_len * 2048 / 65536
                  <= crds_len / 32

     A floor of 1024 handles small tables where the budget
     would otherwise round to near-zero. */

  gossip->scan_budget.remaining = fd_ulong_max( fd_crds_len( gossip->crds ) / 32UL, 1024UL );

  /* Compute the hash range [start_hash, end_hash] for this mask
     partition, then pick a random starting point within it.
     We iterate [mid_hash, end_hash] then [start_hash, mid_hash)
     so that when the iteration budget truncates the scan, different
     entries are skipped each time rather than always penalizing the
     tail of the partition. */

  ulong start_hash, end_hash;
  fd_gossip_purged_generate_masks( pr_view->crds_filter->mask, pr_view->crds_filter->mask_bits, &start_hash, &end_hash );
  ulong range    = end_hash - start_hash;
  ulong mid_hash = start_hash + ( range==ULONG_MAX ? fd_rng_ulong( gossip->rng ) : fd_rng_ulong( gossip->rng ) % (range + 1UL) );

  int exhausted                                      = pull_scan_range( gossip, mid_hash,   end_hash,     filter, adjusted_wallclock_ms, pull_resp, stem, peer_addr, now );
  if( FD_LIKELY( !exhausted && mid_hash>start_hash ) ) pull_scan_range( gossip, start_hash, mid_hash-1UL, filter, adjusted_wallclock_ms, pull_resp, stem, peer_addr, now );

  txbuild_flush( gossip, pull_resp, stem, peer_addr, now );
}

static void
rx_values( fd_gossip_t *             gossip,
           ulong                     values_len,
           fd_gossip_value_t const * values,
           uchar const *             payload,
           uchar const *             failed,
           fd_stem_context_t *       stem,
           int                       is_push,
           long                      now,
           long                      results[ static 17UL ] ) {
  for( ulong i=0UL; i<values_len; i++ ) {
    fd_gossip_value_t const * value = &values[ i ];

    if( FD_UNLIKELY( failed[ i ] && failed[ i ]!=FD_GOSSIP_FAILED_DUPLICATE ) ) {
      uchar candidate_hash[ 32UL ];
      fd_sha256_hash( payload+value->offset, value->length, candidate_hash );
      if( FD_LIKELY( failed[ i ]==FD_GOSSIP_FAILED_NO_CONTACT_INFO ) ) fd_gossip_purged_insert_no_contact_info( gossip->purged, value->origin, candidate_hash, now );
      else                                                             fd_gossip_purged_insert_failed_insert( gossip->purged, candidate_hash, now );
      continue;
    }

    ulong origin_stake = get_stake( gossip, value->origin );
    int is_me = !memcmp( value->origin, gossip->identity_pubkey, 32UL );

    /* Peers can echo our hashes after we withdraw them. */
    if( FD_UNLIKELY( is_me && value->tag==FD_GOSSIP_VALUE_SNAPSHOT_HASHES && value->wallclock<gossip->snapshot_hashes_wallclock ) ) {
      results[ i ] = -1L;
      continue;
    }

    int origin_ping_tracker_active = 0;
    fd_ip4_port_t origin_addr = { 0 };
    fd_ip4_port_t prev_addr   = { 0 };
    if( FD_UNLIKELY( value->tag==FD_GOSSIP_VALUE_CONTACT_INFO ) ) {
      origin_addr = (fd_ip4_port_t){
        .addr = value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0U : value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4,
        .port = value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port
      };
      origin_ping_tracker_active = fd_ping_tracker_active( gossip->ping_tracker, value->origin, origin_addr );
      ulong prev_ci_idx = fd_crds_ci_idx( gossip->crds, value->origin );
      if( FD_UNLIKELY( prev_ci_idx!=ULONG_MAX ) ) {
        fd_gossip_contact_info_t const * prev = fd_crds_ci( gossip->crds, prev_ci_idx );
        prev_addr.addr = prev->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0U : prev->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4;
        prev_addr.port = prev->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port;
      }
    }

    int relay;
    results[ i ] = fd_crds_insert( gossip->crds, value, payload+value->offset, value->length, origin_stake, origin_ping_tracker_active, is_me, is_push, now, stem, &relay );
    if( FD_UNLIKELY( results[ i ] ) ) continue;

    if( FD_UNLIKELY( value->tag==FD_GOSSIP_VALUE_CONTACT_INFO ) ) {
      if( FD_LIKELY( !is_me ) ) fd_ping_tracker_track( gossip->ping_tracker, value->origin, origin_stake, origin_addr, now );

      /* Moved to a socket that has not ponged: stop pushing to it. */
      if( FD_UNLIKELY( prev_addr.addr && prev_addr.l!=origin_addr.l && !origin_ping_tracker_active && origin_stake<FD_GOSSIP_STAKED_THRESHOLD ) ) {
        fd_active_set_remove_peer( gossip->active_set, fd_crds_ci_idx( gossip->crds, value->origin ) );
      }

      /* We just learned this peer's contact info.  Drain any
         no_contact_info hashes associated with this origin from the
         purged set so peers re-send those CRDS values. */
      if( FD_LIKELY( fd_ping_tracker_active( gossip->ping_tracker, value->origin, origin_addr ) ) ) fd_gossip_purged_drain_no_contact_info( gossip->purged, value->origin );
    }

    if( FD_UNLIKELY( !relay ) ) continue;
    fd_active_set_push( gossip->active_set, payload+value->offset, value->length, value->origin, origin_stake, stem, now, 0 );
  }
}

static void
rx_pull_response( fd_gossip_t *                     gossip,
                  fd_gossip_pull_response_t const * pull_response,
                  uchar const *                     payload,
                  uchar const *                     failed,
                  fd_stem_context_t *               stem,
                  long                              now ) {
  long results[ 17UL ];
  rx_values( gossip, pull_response->values_len, pull_response->values, payload, failed, stem, 0, now, results );
  for( ulong i=0UL; i<pull_response->values_len; i++ ) {
    if( FD_UNLIKELY( failed[ i ] && failed[ i ]!=FD_GOSSIP_FAILED_DUPLICATE ) ) continue;
    if( FD_LIKELY( !results[ i ] ) ) gossip->metrics->crds_rx_count[ FD_METRICS_ENUM_GOSSIP_CRDS_RESULT_V_INSERTED_PULL_RESPONSE_IDX ]++;
    else if( results[ i ]<0L )       gossip->metrics->crds_rx_count[ FD_METRICS_ENUM_GOSSIP_CRDS_RESULT_V_STALE_PULL_RESPONSE_IDX ]++;
    else                             gossip->metrics->crds_rx_count[ FD_METRICS_ENUM_GOSSIP_CRDS_RESULT_V_DUPLICATE_PULL_RESPONSE_IDX ]++;
  }
}

/* tx_prune constructs, signs, and sends a prune message telling
   `relayer` to stop pushing CRDS values originating from `origin`.

   On-wire layout (bincode):
     Protocol tag        4  (FD_GOSSIP_MESSAGE_PRUNE = 3)
     sender pubkey      32  (= identity_pubkey, outer PruneMessage field)
     PruneData.pubkey   32  (= identity_pubkey)
     prunes_len          8
     prunes[1]          32
     signature          64
     destination        32
     wallclock           8

   The signable data (input to Ed25519 sign) is the PruneData fields
   excluding signature:
     prefix[26] + pubkey[32] + prunes_len[8] + prunes[32] + destination[32] + wallclock[8]
   This must match fd_keyguard_payload_matches_prune_data (106 + 32 bytes). */

static void
tx_prune( fd_gossip_t * gossip,
          uchar const * relayer,
          uchar const * origin,
          long          now ) {
  ulong ci_idx = fd_crds_ci_idx( gossip->crds, relayer );
  if( FD_UNLIKELY( ci_idx==ULONG_MAX ) ) return;

  fd_gossip_contact_info_t const * ci = fd_crds_ci( gossip->crds, ci_idx );
  fd_ip4_port_t dest_addr = {
    .addr = ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0U : ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4,
    .port = ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port
  };
  if( FD_UNLIKELY( !dest_addr.addr || !dest_addr.port ) ) return;

  ulong wallclock = (ulong)FD_NANOSEC_TO_MILLI( now );

  /* Build the signable payload:
     prefix[26] + pubkey[32] + prunes_len[8] + prunes[32] + destination[32] + wallclock[8] */
  uchar signable[ 26UL + 32UL + 8UL + 32UL + 32UL + 8UL ];
  uchar * p = signable;
  FD_STORE( ulong, p, 18UL );                    p += 8UL;
  fd_memcpy( p, "\xffSOLANA_PRUNE_DATA", 18UL ); p += 18UL;
  fd_memcpy( p, gossip->identity_pubkey, 32UL ); p += 32UL;
  FD_STORE( ulong, p, 1UL );                     p += 8UL;
  fd_memcpy( p, origin, 32UL );                  p += 32UL;
  fd_memcpy( p, relayer, 32UL );                 p += 32UL;
  FD_STORE( ulong, p, wallclock );               p += 8UL;

  /* Build the on-wire packet, signature filled in on the response:
     tag(4) + sender(32) + pubkey(32) + prunes_len(8) + prunes[32]
     + signature(64) + destination(32) + wallclock(8) */
  uchar pkt[ 4UL + 32UL + 32UL + 8UL + 32UL + 64UL + 32UL + 8UL ];
  uchar * q = pkt;
  FD_STORE( uint, q, FD_GOSSIP_MESSAGE_PRUNE );  q += 4UL;
  fd_memcpy( q, gossip->identity_pubkey, 32UL ); q += 32UL;  /* sender */
  fd_memcpy( q, gossip->identity_pubkey, 32UL ); q += 32UL;  /* PruneData.pubkey */
  FD_STORE( ulong, q, 1UL );                     q += 8UL;
  fd_memcpy( q, origin, 32UL );                  q += 32UL;
  ulong sig_off = (ulong)(q-pkt);                q += 64UL;
  fd_memcpy( q, relayer, 32UL );                 q += 32UL;
  FD_STORE( ulong, q, wallclock );               q += 8UL;

  sign_request( gossip, SIGN_PEND_SEND, &dest_addr, NULL, pkt, sizeof(pkt), sig_off, signable, sizeof(signable), FD_KEYGUARD_SIGN_TYPE_ED25519 );
}

static void
tx_prunes( fd_gossip_t * gossip,
           long          now ) {
  uchar const * relayer;
  uchar const * origin;
  while( fd_prune_finder_pop_prune( gossip->prune_finder, &relayer, &origin ) ) {
    tx_prune( gossip, relayer, origin, now );
  }
}

static void
rx_push( fd_gossip_t *            gossip,
         fd_gossip_push_t const * push,
         uchar const *            payload,
         uchar const *            failed,
         long                     now,
         fd_stem_context_t *      stem ) {
  long results[ 17UL ];
  rx_values( gossip, push->values_len, push->values, payload, failed, stem, 1, now, results );

  for( ulong i=0UL; i<push->values_len; i++ ) {
    if( FD_UNLIKELY( failed[ i ] && failed[ i ]!=FD_GOSSIP_FAILED_DUPLICATE ) ) continue;
    if( FD_LIKELY( !results[ i ] ) ) gossip->metrics->crds_rx_count[ FD_METRICS_ENUM_GOSSIP_CRDS_RESULT_V_INSERTED_PUSH_IDX ]++;
    else if( results[ i ]<0L )       gossip->metrics->crds_rx_count[ FD_METRICS_ENUM_GOSSIP_CRDS_RESULT_V_STALE_PUSH_IDX ]++;
    else                             gossip->metrics->crds_rx_count[ FD_METRICS_ENUM_GOSSIP_CRDS_RESULT_V_DUPLICATE_PUSH_IDX ]++;

    ulong num_dups;
    if( FD_LIKELY( !results[ i ] ) )          num_dups = 0UL;
    else if( FD_UNLIKELY( results[ i ]<0L ) ) num_dups = ULONG_MAX; /* stale => never timely */
    else                                      num_dups = (ulong)results[ i ]-1UL;

    ulong origin_stake = get_stake( gossip, push->values[ i ].origin );
    fd_prune_finder_record( gossip->prune_finder, push->values[ i ].origin, origin_stake, push->from, get_stake( gossip, push->from ), num_dups );
  }

  tx_prunes( gossip, now );
}

static void
rx_prune( fd_gossip_t *             gossip,
          fd_gossip_prune_t const * prune ) {
  for( ulong i=0UL; i<prune->prunes_len; i++ ) {
    fd_active_set_prune( gossip->active_set,
                         prune->pubkey,
                         prune->prunes[ i ],
                         get_stake( gossip, prune->prunes[ i ] ) );
  }
}


static void
rx_ping( fd_gossip_t *            gossip,
         fd_gossip_ping_t const * ping,
         fd_ip4_port_t            peer_address ) {
  uchar out_payload[ sizeof(fd_gossip_pong_t)+4UL];
  FD_STORE( uint, out_payload, FD_GOSSIP_MESSAGE_PONG );

  fd_gossip_pong_t * out_pong = (fd_gossip_pong_t *)(out_payload + 4UL);
  fd_memcpy( out_pong->from, gossip->identity_pubkey, 32UL );

  /* fd_keyguard checks payloads for certain patterns before performing the
     sign. Pattern-matching can't be done on hashed data, so we need
     to supply the pre-hashed image to the sign fn (fd_keyguard will hash when
     supplied with FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519) while also hashing
     the image ourselves onto pong->ping_hash */

  uchar pre_image[ 48UL ];
  fd_memcpy( pre_image, "SOLANA_PING_PONG", 16UL );
  fd_memcpy( pre_image+16UL, ping->token, 32UL );

  fd_sha256_hash( pre_image, 48UL, out_pong->hash );

  sign_request( gossip, SIGN_PEND_SEND, &peer_address, NULL, out_payload, sizeof(out_payload), 4UL+(ulong)((uchar *)out_pong->signature-(uchar *)out_pong), pre_image, 48UL, FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 );
}

static void
rx_pong( fd_gossip_t *            gossip,
         fd_gossip_pong_t const * pong,
         fd_ip4_port_t            peer_address,
         long                     now ) {
  ulong stake = get_stake( gossip, pong->from );
  fd_ping_tracker_register( gossip->ping_tracker, pong->from, stake, peer_address, pong->hash, now );
}

void
fd_gossip_rx( fd_gossip_t *       gossip,
              fd_ip4_port_t       peer,
              uchar const *       data,
              ulong               data_sz,
              long                now,
              fd_stem_context_t * stem ) {
  /* TODO: Implement traffic shaper / bandwidth limiter */
  FD_TEST( data_sz>=offsetof(fd_gossip_message_t, push)+offsetof(fd_gossip_push_t, values) ); /* tag and values_len readable */
  fd_gossip_message_t const * message = (fd_gossip_message_t const *)data;
  ulong                       msg_sz  = fd_gossip_message_used_sz( message );
  FD_TEST( data_sz>=msg_sz+FD_GOSSIP_MESSAGE_MAX_CRDS );
  uchar const *               failed  = data+msg_sz;
  uchar const *               payload = data+msg_sz+FD_GOSSIP_MESSAGE_MAX_CRDS;

  switch( message->tag ) {
    case FD_GOSSIP_MESSAGE_PULL_REQUEST:  rx_pull_request( gossip, message->pull_request, peer, stem, now );              break;
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE: rx_pull_response( gossip, message->pull_response, payload, failed, stem, now ); break;
    case FD_GOSSIP_MESSAGE_PUSH:          rx_push( gossip, message->push, payload, failed, now, stem );                   break;
    case FD_GOSSIP_MESSAGE_PRUNE:         rx_prune( gossip, message->prune );                                             break;
    case FD_GOSSIP_MESSAGE_PING:          rx_ping( gossip, message->ping, peer );                              break;
    case FD_GOSSIP_MESSAGE_PONG:          rx_pong( gossip, message->pong, peer, now );                                    break;
    default:
      FD_LOG_CRIT(( "Unknown gossip message type %u", message->tag ));
      break;
  }
}

static int
fd_gossip_push( fd_gossip_t *             gossip,
                fd_gossip_value_t const * value ) {
  uchar serialized[ FD_GOSSIP_VALUE_MAX_SZ ];
  long serialized_sz = fd_gossip_value_serialize( value, serialized, sizeof(serialized) );
  FD_TEST( serialized_sz!=-1L );

  /* Inserted into the CRDS and pushed on the response */
  return sign_request( gossip, SIGN_PEND_VALUE, NULL, value, serialized, (ulong)serialized_sz, 0UL, serialized+64UL, (ulong)serialized_sz-64UL, FD_KEYGUARD_SIGN_TYPE_ED25519 ) ? 0 : -1;
}

int
fd_gossip_push_vote( fd_gossip_t * gossip,
                     uchar const * txn,
                     ulong         txn_sz,
                     long          now ) {
  fd_gossip_value_t value = {
    .tag = FD_GOSSIP_VALUE_VOTE,
    .wallclock = (ulong)FD_NANOSEC_TO_MILLI( now ),
    .vote = {{
      .index = 0UL, /* TODO */
      .transaction_len = txn_sz,
    }}
  };
  fd_memcpy( value.origin, gossip->identity_pubkey, 32UL );
  FD_TEST( txn_sz<=sizeof(value.vote->transaction) );
  fd_memcpy( value.vote->transaction, txn, txn_sz );

  return fd_gossip_push( gossip, &value );
}

int
fd_gossip_push_duplicate_shred( fd_gossip_t *                       gossip,
                                fd_gossip_duplicate_shred_t const * duplicate_shred,
                                long                                now ) {
  fd_gossip_value_t value = {
    .tag = FD_GOSSIP_VALUE_DUPLICATE_SHRED,
    .wallclock = (ulong)FD_NANOSEC_TO_MILLI( now ),
  };
  fd_memcpy( value.origin, gossip->identity_pubkey, 32UL );
  *value.duplicate_shred = *duplicate_shred;

  return fd_gossip_push( gossip, &value );
}

int
fd_gossip_push_snapshot_hashes( fd_gossip_t *                       gossip,
                                fd_gossip_snapshot_hashes_t const * snapshot_hashes,
                                long                                now ) {
  /* Peers keep the newest wallclock.  Avoid ties within a millisecond. */
  fd_gossip_value_t value = {
    .tag             = FD_GOSSIP_VALUE_SNAPSHOT_HASHES,
    .wallclock       = fd_ulong_max( (ulong)FD_NANOSEC_TO_MILLI( now ), gossip->snapshot_hashes_wallclock+1UL ),
    .snapshot_hashes = {
      *snapshot_hashes
    },
  };
  fd_memcpy( value.origin, gossip->identity_pubkey, 32UL );

  if( FD_UNLIKELY( fd_gossip_push( gossip, &value ) ) ) return -1;
  gossip->snapshot_hashes_wallclock = value.wallclock;
  return 0;
}

void
fd_gossip_clear_snapshot_hashes( fd_gossip_t * gossip,
                                 long          now ) {
  /* A signing request may already be dated ahead of the local clock. */
  gossip->snapshot_hashes_wallclock = fd_ulong_max( gossip->snapshot_hashes_wallclock, (ulong)FD_NANOSEC_TO_MILLI( now ) )+1UL;
  fd_crds_expire_snapshot_hashes( gossip->crds, gossip->identity_pubkey, now );
}

static void
tx_ping( fd_gossip_t * gossip,
         long          now,
         int *         charge_busy ) {
  uchar out_payload[ sizeof(fd_gossip_ping_t) + 4UL ];
  FD_STORE( uint, out_payload, FD_GOSSIP_MESSAGE_PING );

  fd_gossip_ping_t * out_ping = (fd_gossip_ping_t *)( out_payload+4UL );
  fd_memcpy( out_ping->from, gossip->identity_pubkey, 32UL );

  uchar const *         peer_pubkey;
  uchar const *         ping_token;
  fd_ip4_port_t const * peer_address;
  while( fd_ping_tracker_pop_request( gossip->ping_tracker,
                                      now,
                                      &peer_pubkey,
                                      &peer_address,
                                      &ping_token ) ) {
    fd_memcpy( out_ping->token, ping_token, 32UL );

    sign_request( gossip, SIGN_PEND_SEND, peer_address, NULL, out_payload, sizeof(out_payload), 4UL+(ulong)((uchar *)out_ping->signature-(uchar *)out_ping), out_ping->token, 32UL, FD_KEYGUARD_SIGN_TYPE_ED25519 );
    if( charge_busy ) *charge_busy = 1;
  }
}

/* Construct and send a pull request to a random peer.  The pull
   request contains a bloom filter over our known CRDS hashes so that
   the peer can respond with values we are missing.

   NOTE: Divergence from Agave:
    - Agave builds up to 2^mask_bits filters per pull period
      (sampling up to 1024), each covering a distinct partition of
      the hash space.  We build and send exactly one filter per
      pull period, covering 1/2^mask_bits of the space.

   Maximum bloom filter bits in a PullRequest packet:

     PACKET_DATA_SIZE             = 1232   (= 1280 - 40 - 8)

     Bytes consumed by non-bloom fields:
       discriminant(4) + keys_len(8) + keys(8*num_keys) +
       has_bits(1) + bloom_vec_len(8) + bloom_bits_count(8) +
       bloom_num_bits_set(8) + mask(8) + mask_bits(4)
       + contact_info_crds_val(crds_val_sz)
       = 49 + 8*num_keys + crds_val_sz

     The bitvec is serialized as u64 words, so the bitvec storage is
     ceil(num_bits/64)*8 bytes.  The remaining packet bytes must
     accommodate this.

     Agave determines the max_bytes parameter (input to Bloom::random)
     via an empirical cache (get_max_bloom_filter_bytes).  max_bytes*8
     is passed as the max_bits cap to Bloom::random, but actual
     num_bits is only ~83% of max_bits (the E/D ratio for p=0.1).
     We replicate this with a closed-form inversion: the largest
     max_bytes where ceil(num_bits/64)*8 fits in remaining space is
     max_bytes = floor(D * floor(64*W/E) / 8), where W is the max
     number of u64 words, E and D are the bloom filter constants.

     num_keys depends on the bloom sizing, which depends on the
     overhead, which depends on num_keys.  However there is a closed
     form: compute num_keys from the pessimistic KEYS=8 overhead, then
     recompute the tight overhead with the true num_keys.  This always
     converges in one step because the optimal key count is
     E*ln(2) ≈ 3.32 (where E = ln(p)/ln(1/2^ln2)), far from any
     rounding boundary.  For p=0.1 and KEYS=8, num_keys is always 3.

     NB: The has_bits(1) + bloom_vec_len(8) are only written when
     num_bits>=1.  fd_bloom_num_bits clamps to [1, max_bits], so
     num_bits>=1 always holds and this layout is correct. */

static void
tx_pull_request( fd_gossip_t *       gossip,
                 fd_stem_context_t * stem,
                 long                now ) {
  ulong total_crds_vals = fd_crds_len( gossip->crds ) + fd_gossip_purged_len( gossip->purged );
  ulong num_items       = fd_ulong_max( 65536UL, total_crds_vals );
  ulong crds_val_sz     = gossip->my_contact_info.pull_val_sz;

  /* Step 1: Compute num_keys from the pessimistic KEYS=8 overhead
     (same initial estimate Agave uses in CrdsFilterSet::new). */
  ulong  pessimistic_overhead = 49UL + 8UL*(ulong)BLOOM_NUM_KEYS + crds_val_sz;
  FD_TEST( pessimistic_overhead<FD_GOSSIP_MTU );
  double pessimistic_max_bits = (double)( 8UL*( FD_GOSSIP_MTU - pessimistic_overhead ) );
  double pessimistic_items    = fd_bloom_max_items( pessimistic_max_bits, BLOOM_NUM_KEYS, BLOOM_FALSE_POSITIVE_RATE );
  FD_TEST( pessimistic_items>0.0 );
  ulong  pessimistic_num_bits = fd_bloom_num_bits( pessimistic_items, BLOOM_FALSE_POSITIVE_RATE, pessimistic_max_bits );
  ulong  num_keys             = fd_bloom_num_keys( (double)pessimistic_num_bits, pessimistic_items );

  /* Step 2: Recompute with the tight overhead using the true num_keys.
     Find the largest max_bytes parameter (matching Agave's
     get_max_bloom_filter_bytes cache) such that the resulting bitvec
     fits in the remaining packet space.

     Given:
       max_items = ceil(max_bits / D)   where D = -K / ln(1-exp(ln(p)/K))
       num_bits  = ceil(max_items * E)  where E = ln(p) / ln(1/2^ln2)

     We need ceil(num_bits/64)*8 <= remaining, i.e. num_bits <= 64*W
     where W = floor(remaining/8).  Working backwards:
       max_items <= I  where I = floor(64*W / E)
       max_bytes <= D*I / 8

     So max_bytes = floor(D * floor(64*W/E) / 8). */
  ulong  overhead       = 49UL + 8UL*num_keys + crds_val_sz;
  FD_TEST( overhead<FD_GOSSIP_MTU );
  ulong  remaining      = FD_GOSSIP_MTU - overhead;
  ulong  max_words      = remaining / 8UL; /* max u64 words for bitvec */

  double E = log( BLOOM_FALSE_POSITIVE_RATE ) / log( 1.0 / pow( 2.0, log( 2.0 ) ) );
  double D = -BLOOM_NUM_KEYS / log( 1.0 - exp( log( BLOOM_FALSE_POSITIVE_RATE ) / BLOOM_NUM_KEYS ) );
  ulong  I = (ulong)floor( 64.0 * (double)max_words / E );
  ulong  max_bytes = (ulong)floor( D * (double)I / 8.0 );

  double max_bits  = (double)( max_bytes * 8UL );
  double max_items = fd_bloom_max_items( max_bits, BLOOM_NUM_KEYS, BLOOM_FALSE_POSITIVE_RATE );
  FD_TEST( max_items>0.0 );
  ulong  num_bits  = fd_bloom_num_bits( max_items, BLOOM_FALSE_POSITIVE_RATE, max_bits );
  FD_TEST( num_bits>=1UL );
  FD_TEST( (num_bits+63UL)/64UL<=max_words ); /* verify bitvec fits */
  FD_TEST( fd_bloom_num_keys( (double)num_bits, max_items )==num_keys ); /* verify convergence */
  FD_TEST( num_keys<=(ulong)BLOOM_NUM_KEYS );

  double _mask_bits     = ceil( log2( (double)num_items / max_items ) );
  uint   mask_bits      = _mask_bits >= 0.0 ? fd_uint_min( (uint)_mask_bits, 63U ) : 0U;
  ulong  mask           = fd_rng_ulong( gossip->rng ) | (~0UL>>(mask_bits));

  uchar payload[ FD_GOSSIP_MTU ] = {0};

  uchar * keys_ptr, * bits_ptr, * bits_set;
  long payload_sz = fd_gossip_pull_request_init( payload,
                                                 FD_GOSSIP_MTU,
                                                 num_keys,
                                                 num_bits,
                                                 mask,
                                                 mask_bits,
                                                 gossip->my_contact_info.pull_val,
                                                 gossip->my_contact_info.pull_val_sz,
                                                 &keys_ptr,
                                                 &bits_ptr,
                                                 &bits_set );
  FD_TEST( -1L!=payload_sz );

  /* Bloom filter fields are not naturally aligned in the serialized packet.
     Build the filter in aligned storage and copy it into the packet. */
  ulong bloom_keys[ (ulong)BLOOM_NUM_KEYS ];
  ulong bloom_bits[ (FD_GOSSIP_MTU+sizeof(ulong)-1UL)/sizeof(ulong) ] = {0};
  ulong bloom_word_cnt = (num_bits+63UL)/64UL;
  fd_bloom_t filter[1];
  fd_bloom_init_inplace( bloom_keys, bloom_bits, num_keys, num_bits, 0, gossip->rng, BLOOM_FALSE_POSITIVE_RATE, filter );

  ulong start_hash, end_hash;
  fd_gossip_purged_generate_masks( mask, mask_bits, &start_hash, &end_hash );
  fd_gossip_hset_t const * hsets[ 2 ] = { fd_crds_hset( gossip->crds ), fd_gossip_purged_hset( gossip->purged ) };
  /* Chunks are hashed in pairs (fd_bloom_insert16 interleaves the two
     chains); an odd chunk waits for the next one, the hsets are not
     modified while we scan so its hashes stay put. */
  uchar const * pend_hashes = NULL;
  uint          pend_lanes  = 0U;
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_gossip_hset_iter_t it[1];
    for( fd_gossip_hset_iter_init( it, hsets[ i ], start_hash, end_hash );
         !fd_gossip_hset_iter_done( it );
         fd_gossip_hset_iter_next( it, hsets[ i ] ) ) {
      uint lanes = fd_gossip_hset_iter_lanes( it, hsets[ i ] );
      if( FD_UNLIKELY( !lanes ) ) continue;
      uchar const * hashes = fd_gossip_hset_iter_hashes( it, hsets[ i ] );
      if( !pend_lanes ) { pend_hashes = hashes; pend_lanes = lanes; continue; }
      fd_bloom_insert16( filter, pend_hashes, pend_lanes, hashes, lanes );
      pend_lanes = 0U;
    }
  }
  if( pend_lanes ) fd_bloom_insert8( filter, pend_hashes, pend_lanes );

  int num_bits_set = 0;
  for( ulong i=0UL; i<bloom_word_cnt; i++ ) num_bits_set += fd_ulong_popcnt( bloom_bits[ i ] );
  fd_memcpy( keys_ptr, bloom_keys, num_keys*sizeof(ulong) );
  fd_memcpy( bits_ptr, bloom_bits, bloom_word_cnt*sizeof(ulong) );
  FD_STORE( ulong, bits_set, (ulong)num_bits_set );

  /* While no entrypoint's contact info is fresh in the table, send
     every other pull to an entrypoint. */
  ulong idx = fd_gossip_wsample_sample_pull_request( gossip->wsample );
  if( FD_UNLIKELY( gossip->entrypoints_cnt && !fd_crds_entrypoint_fresh_cnt( gossip->crds ) && fd_rng_uint( gossip->rng )&1U ) ) idx = ULONG_MAX;
  fd_ip4_port_t peer_addr;
  if( FD_UNLIKELY( idx==ULONG_MAX ) ) {
    if( FD_UNLIKELY( !gossip->entrypoints_cnt ) ) {
      /* We are the bootstrapping node, and nobody else is present in
         the cluster.  Nowhere to send the pull request. */
      return;
    }
    peer_addr = random_entrypoint( gossip );
  } else {
    fd_gossip_contact_info_t const * peer = fd_crds_ci( gossip->crds, idx );
    peer_addr.addr = peer->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0 : peer->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4;
    peer_addr.port = peer->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port;
  }
  gossip->send_fn( gossip->send_ctx, stem, payload, (ulong)payload_sz, &peer_addr, (ulong)now );

  gossip->metrics->message_tx[ FD_GOSSIP_MESSAGE_PULL_REQUEST ]++;
  gossip->metrics->message_tx_bytes[ FD_GOSSIP_MESSAGE_PULL_REQUEST ] += (ulong)payload_sz + 42UL; /* 42 = sizeof(fd_ip4_udp_hdrs_t) */
}

void
fd_gossip_advance( fd_gossip_t *       gossip,
                   long                now,
                   fd_stem_context_t * stem,
                   int *               charge_busy ) {
  outbound_budget_replenish( gossip, now );

  fd_gossip_purged_expire( gossip->purged, now );
  fd_active_set_advance( gossip->active_set, stem, now, charge_busy );
  fd_crds_advance( gossip->crds, now, stem, charge_busy );

  tx_ping( gossip, now, charge_busy );
  if( FD_UNLIKELY( now>=gossip->timers.next_pull_contact_info && gossip->my_contact_info.crds_val_sz ) ) {
    if( FD_LIKELY( !gossip->my_contact_info.pull_pending ) ) request_pull_contact_info( gossip, now );
    gossip->timers.next_pull_contact_info = now+PULL_CONTACT_INFO_INTERVAL_NANOS;
    if( charge_busy ) *charge_busy = 1;
  }
  if( FD_UNLIKELY( now>=gossip->timers.next_pull_request && gossip->my_contact_info.crds_val_sz ) ) {
    tx_pull_request( gossip, stem, now );
    if( charge_busy ) *charge_busy = 1;
    /* 1.6ms (625/s).  Agave sends min(1024, ceil(2^mask_bits/8))
       filters every 500ms.  For a typical mainnet table (~65k items,
       mask_bits≈7) that is ~16 filters/500ms = one every 31ms.  We
       send a single filter per round, so we fire ~20× more often to
       compensate for sending one filter instead of many per period.

       We considered dynamically matching Agave's exact rate by
       computing 500ms/filters_per_round from mask_bits each round,
       but this caused slow table fill on startup (mask_bits starts
       low -> long intervals -> few pulls -> slow CRDS population).
       Adaptive boosting (counter-based, timestamp-based, and
       threshold-based) all added complexity without clear benefit:
       counter decay lost state between send and response arrival,
       timestamp checks never disarmed because trickle inserts kept
       refreshing the window, and threshold heuristics required
       tuning constants that varied by cluster size.

       A fixed 1.6ms is simpler and robust: the cost of a redundant
       pull request is negligible (a single 1232-byte packet whose
       reply will be empty if we're already caught up), and it
       guarantees fast table fill on startup without any adaptive
       machinery. */
    gossip->timers.next_pull_request = now+1600L*1000L;
  }
  if( FD_UNLIKELY( now>=gossip->timers.next_contact_info_refresh ) ) {
    /* TODO: Frequency of this? More often if observing? */
    gossip->timers.next_contact_info_refresh = now+15L*500L*1000L*1000L; /* TODO: Jitter */
    gossip->my_contact_info.refresh_due = 1;
  }
  if( FD_UNLIKELY( gossip->my_contact_info.refresh_due ) ) {
    gossip->my_contact_info.refresh_due = 0;
    request_contact_info( gossip, now );
    if( charge_busy ) *charge_busy = 1;
  }
}

long
fd_gossip_next_deadline( fd_gossip_t const * gossip ) {
  if( FD_UNLIKELY( gossip->my_contact_info.refresh_due ) ) return 0L;
  long deadline = fd_long_min( gossip->timers.next_contact_info_refresh, fd_active_set_next_deadline( gossip->active_set ) );
  deadline = fd_long_min( deadline, fd_ping_tracker_next_deadline( gossip->ping_tracker ) );
  if( FD_LIKELY( gossip->my_contact_info.crds_val_sz ) ) deadline = fd_long_min( deadline, gossip->timers.next_pull_request );
  return deadline;
}

void
fd_gossip_ping_tracker_track( fd_gossip_t * gossip,
                              uchar const * peer_pubkey,
                              fd_ip4_port_t peer_address,
                              long          now ) {
  /* Don't track ourselves. */
  if( FD_UNLIKELY( !memcmp( peer_pubkey, gossip->identity_pubkey, 32UL ) ) ) return;

  ulong origin_stake = get_stake( gossip, peer_pubkey );
  fd_ping_tracker_track( gossip->ping_tracker, peer_pubkey, origin_stake, peer_address, now );
}
