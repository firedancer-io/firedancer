#include "fd_gossip_tile.h"
#include "../../disco/topo/fd_topo.h"
#include "../../disco/topo/fd_dns_resolve.h"
#include "../../disco/fd_disco_base.h"
#include "../../disco/fd_clock_tile.h"
#include "../../disco/keyguard/fd_keyswitch.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/shred/fd_stake_ci.h"
#include "../../flamenco/gossip/fd_ping_tracker.h"
#include "../../flamenco/leaders/fd_leaders_base.h"
#include "../../ballet/siphash13/fd_siphash13.h"
#include "../../ballet/ed25519/fd_ed25519_verifier.h"
#include "../../util/net/fd_net_headers.h"
#include "../../disco/net/fd_net_tile.h"
#include "../../disco/gui/fd_gui_gossip_bw.h"
#include <linux/futex.h>
#include "generated/fd_gossvf_tile_seccomp.h"

#define DEBUG_PEERS (0)

#define IN_KIND_SHRED_VERSION (0)
#define IN_KIND_NET           (1)
#define IN_KIND_EPOCH         (2)
#define IN_KIND_PINGS         (3)
#define IN_KIND_GOSSIP        (4)

/* Signer (CRDS origin, prune/ping/pong sender) precomputation cache.
   There are a few thousand active origins. */

#define ED25519_CACHE_ENT_CNT (4096UL)

/* Messages are queued so their signatures are verified
   FD_ED25519_VERIFIER_GROUP at a time from a ring of lanes, so a
   message's signatures may span several groups.  Messages settle in
   arrival order.  Only a flush verifies a partial group: when idle,
   after BATCH_MAX_AGE_NS, or when the queue is full.  LANE_CNT is a
   multiple of the group so a group never wraps. */

#define BATCH_MAX_AGE_NS (1000000L)

#define FD_GOSSVF_BATCH_LANE_CNT  FD_ULONG_ALIGN_UP( 2UL*FD_GOSSIP_MESSAGE_MAX_CRDS+FD_ED25519_VERIFIER_GROUP-2UL, FD_ED25519_VERIFIER_GROUP )
#define FD_GOSSVF_BATCH_MSG_MAX   (16UL)
#define FD_GOSSVF_BATCH_LANE_NULL (UCHAR_MAX) /* no lane */

FD_STATIC_ASSERT( FD_GOSSVF_BATCH_LANE_CNT<FD_GOSSVF_BATCH_LANE_NULL, gossvf_batch_lane_null );

struct fd_gossvf_batch_msg {
  fd_gossip_message_t message[1];
  uchar               frame    [ FD_NET_MTU ];
  uchar               sign_data[ FD_NET_MTU ]; /* prune */
  ulong               frame_sz;

  uchar const *       payload;    /* in frame */
  ulong               payload_sz;
  ulong               tsorig;
  fd_ip4_port_t       peer;
  uchar               lane     [ FD_GOSSIP_MESSAGE_MAX_CRDS ]; /* per value, else [0] (prune: [0] and [1]) */
  uchar               failed   [ FD_GOSSIP_MESSAGE_MAX_CRDS ];

  ulong               lane_end;   /* one past its last lane */
  long                enq_tick;
};

typedef struct fd_gossvf_batch_msg fd_gossvf_batch_msg_t;

struct fd_gossvf_batch {
  ulong head;          /* oldest queued slot */
  ulong cnt;           /* queued messages */
  ulong lane_head;     /* oldest live lane */
  ulong lane_done;     /* first unverified lane */
  ulong lane_tail;     /* next lane */

  uchar const * lane_msg   [ FD_GOSSVF_BATCH_LANE_CNT ];
  ulong         lane_msg_sz[ FD_GOSSVF_BATCH_LANE_CNT ];
  uchar const * lane_sig   [ FD_GOSSVF_BATCH_LANE_CNT ];
  uchar const * lane_pubkey[ FD_GOSSVF_BATCH_LANE_CNT ];
  int           lane_result[ FD_GOSSVF_BATCH_LANE_CNT ];

  fd_gossvf_batch_msg_t msg[ FD_GOSSVF_BATCH_MSG_MAX ]; /* ring */
};

typedef struct fd_gossvf_batch fd_gossvf_batch_t;

struct peer {
  fd_pubkey_t pubkey;

  fd_ip4_port_t gossip_addr;
  ushort shred_version;

  struct {
    ulong prev;
    ulong next;
  } map;

  struct {
    ulong next;
  } pool;
};

typedef struct peer peer_t;

struct ping_key {
  fd_pubkey_t   pubkey;
  fd_ip4_port_t addr;
};

typedef struct ping_key ping_key_t;

struct ping {
  ping_key_t key;

  struct {
    ulong prev;
    ulong next;
  } map;

  struct {
    ulong next;
  } pool;
};

typedef struct ping ping_t;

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

#define POOL_NAME  peer_pool
#define POOL_T     peer_t
#define POOL_IDX_T ulong
#define POOL_NEXT  pool.next
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME               peer_map
#define MAP_KEY                pubkey
#define MAP_ELE_T              peer_t
#define MAP_KEY_T              fd_pubkey_t
#define MAP_PREV               map.prev
#define MAP_NEXT               map.next
#define MAP_KEY_EQ(k0,k1)      fd_pubkey_eq( k0, k1 )
#define MAP_KEY_HASH(key,seed) fd_hash32( (key)->uc, (seed) )
#include "../../util/tmpl/fd_map_chain.c"

#define POOL_NAME  ping_pool
#define POOL_T     ping_t
#define POOL_IDX_T ulong
#define POOL_NEXT  pool.next
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME               ping_map
#define MAP_KEY                key
#define MAP_ELE_T              ping_t
#define MAP_KEY_T              ping_key_t
#define MAP_PREV               map.prev
#define MAP_NEXT               map.next
#define MAP_KEY_EQ(k0,k1)      ( fd_pubkey_eq( &(k0)->pubkey, &(k1)->pubkey ) && (k0)->addr.l==(k1)->addr.l )
#define MAP_KEY_HASH(key,seed) fd_hash32( (key)->pubkey.uc, (seed)^(ulong)(key)->addr.l )
#include "../../util/tmpl/fd_map_chain.c"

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

struct fd_gossvf_tile_ctx {
  long instance_creation_wallclock_nanos;
  ushort shred_version;

  int allow_private_address;

  fd_ip4_port_t gossip_addr;
  fd_ip4_port_t src_addr;

  fd_keyswitch_t * keyswitch;
  fd_pubkey_t identity_pubkey[1];

  fd_ip4_port_t entrypoints[ 16UL ];
  ulong         entrypoints_cnt;

#if DEBUG_PEERS
  ulong peer_cnt;
  ulong ping_cnt;
#endif

  peer_t * peers;
  peer_map_t * peer_map;

  ping_t * pings;
  ping_map_t * ping_map;

  struct {
    ulong         count;
    stake_t *     pool;
    stake_map_t * map;
    uchar         msg_buf[ FD_EPOCH_INFO_MAX_MSG_SZ ];
  } stake;

  fd_gossip_ping_update_t _ping_update[1];
  fd_gossip_update_message_t _gossip_update[1];

  fd_gossvf_batch_t batch[1];
  long              batch_max_age_ticks;

  fd_clock_tile_t clock[1];

  ulong seed;
  ulong dedup_key[ 2 ];

  ulong round_robin_idx;
  ulong round_robin_cnt;

  fd_ed25519_verifier_t * verifier;

  struct {
    ulong   depth;
    ulong   map_cnt;
    ulong * sync;
    ulong * ring;
    uint *  map;
  } tcache;

  struct {
    int         kind;
    ulong       chunk0;
    ulong       wmark;
    fd_wksp_t * mem;
    ulong       mtu;
  } in[ 64UL ];

  fd_net_rx_bounds_t net_in_bounds[ 64UL ];

  struct {
    ulong       chunk0;
    ulong       chunk;
    ulong       wmark;
    fd_wksp_t * mem;
  } out[ 1 ];

  int has_gui;
  ulong gui_bw_seed;
  fd_gui_gossip_bw_t * gui_bw;

  struct {
    ulong       idx;
    ulong       chunk0;
    ulong       chunk;
    ulong       wmark;
    fd_wksp_t * mem;
  } gui_out[ 1 ];

  struct {
    ulong message_rx[ FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_CNT ];
    ulong message_rx_bytes[ FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_CNT ];
    ulong crds_rx[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_CNT ];
    ulong crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_CNT ];
  } metrics;
};

typedef struct fd_gossvf_tile_ctx fd_gossvf_tile_ctx_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_gossvf_tile_ctx_t ), sizeof( fd_gossvf_tile_ctx_t )                                    );
  l = FD_LAYOUT_APPEND( l, peer_pool_align(),               peer_pool_footprint( FD_CONTACT_INFO_TABLE_SIZE )                 );
  l = FD_LAYOUT_APPEND( l, peer_map_align(),                peer_map_footprint( 2UL*FD_CONTACT_INFO_TABLE_SIZE )              );
  l = FD_LAYOUT_APPEND( l, ping_pool_align(),               ping_pool_footprint( FD_PING_TRACKER_MAX )                        );
  l = FD_LAYOUT_APPEND( l, ping_map_align(),                ping_map_footprint( 2UL*FD_PING_TRACKER_MAX )                     );
  l = FD_LAYOUT_APPEND( l, stake_pool_align(),              stake_pool_footprint( MAX_SHRED_DESTS )                           );
  l = FD_LAYOUT_APPEND( l, stake_map_align(),               stake_map_footprint( stake_map_chain_cnt_est( MAX_SHRED_DESTS ) ) );
  l = FD_LAYOUT_APPEND( l, fd_tcache_align(),               fd_tcache_footprint( tile->gossvf.tcache_depth, 0UL )             );
  l = FD_LAYOUT_APPEND( l, fd_gui_gossip_bw_align(),        fd_gui_gossip_bw_footprint()                                      );
  l = FD_LAYOUT_APPEND( l, fd_ed25519_verifier_align(),     fd_ed25519_verifier_footprint( ED25519_CACHE_ENT_CNT )            );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
during_housekeeping( fd_gossvf_tile_ctx_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }
}

static void
gui_bw_flush( fd_gossvf_tile_ctx_t * ctx,
              fd_stem_context_t *    stem ) {
  fd_gui_gossip_bw_rec_t * dst = fd_chunk_to_laddr( ctx->gui_out->mem, ctx->gui_out->chunk );
  ulong cnt = fd_gui_gossip_bw_flush( ctx->gui_bw, dst );
  ulong sz  = cnt*sizeof(fd_gui_gossip_bw_rec_t);
  fd_stem_publish( stem, ctx->gui_out->idx, cnt, ctx->gui_out->chunk, sz, 0UL, 0UL, 0UL );
  ctx->gui_out->chunk = fd_dcache_compact_next( ctx->gui_out->chunk, sz, ctx->gui_out->chunk0, ctx->gui_out->wmark );
}

static inline long
next_deadline( fd_gossvf_tile_ctx_t const * ctx ) {
  return fd_gui_gossip_bw_next_deadline( ctx->gui_bw );
}

static inline void
metrics_write( fd_gossvf_tile_ctx_t * ctx ) {
  FD_MCNT_ENUM_COPY( GOSSVF, MESSAGE_RX, ctx->metrics.message_rx );
  FD_MCNT_ENUM_COPY( GOSSVF, MESSAGE_RX_BYTES, ctx->metrics.message_rx_bytes );
  FD_MCNT_ENUM_COPY( GOSSVF, CRDS_RX, ctx->metrics.crds_rx );
  FD_MCNT_ENUM_COPY( GOSSVF, CRDS_RX_BYTES, ctx->metrics.crds_rx_bytes );
}

static int
before_frag( fd_gossvf_tile_ctx_t * ctx,
             ulong                  in_idx,
             ulong                  seq,
             ulong                  sig ) {
  if( FD_UNLIKELY( !ctx->shred_version && ctx->in[ in_idx ].kind!=IN_KIND_SHRED_VERSION ) ) return -1;

  switch( ctx->in[ in_idx ].kind ) {
    case IN_KIND_SHRED_VERSION: return 0;
    case IN_KIND_NET: return (seq % ctx->round_robin_cnt) != ctx->round_robin_idx;
    case IN_KIND_EPOCH: return 0;
    case IN_KIND_PINGS: return 0;
    case IN_KIND_GOSSIP: return sig!=FD_GOSSIP_UPDATE_TAG_CONTACT_INFO &&
                                sig!=FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE;
    default: FD_LOG_ERR(( "unexpected in_kind %d", ctx->in[ in_idx ].kind )); return -1;
  }
}

static inline fd_gossvf_batch_msg_t *
batch_next( fd_gossvf_batch_t * batch ) {
  return batch->msg + (batch->head+batch->cnt)%FD_GOSSVF_BATCH_MSG_MAX;
}

static inline uchar
batch_add_lane( fd_gossvf_batch_t * batch,
                uchar const *       msg,
                ulong               msg_sz,
                uchar const *       sig,
                uchar const *       pubkey ) {
  FD_CHECK_CRIT( batch->lane_tail-batch->lane_head<FD_GOSSVF_BATCH_LANE_CNT, "gossvf batch lane overflow" );

  ulong lane = (batch->lane_tail++)%FD_GOSSVF_BATCH_LANE_CNT;
  batch->lane_msg   [ lane ] = msg;
  batch->lane_msg_sz[ lane ] = msg_sz;
  batch->lane_sig   [ lane ] = sig;
  batch->lane_pubkey[ lane ] = pubkey;
  return (uchar)lane;
}

static inline void
during_frag( fd_gossvf_tile_ctx_t * ctx,
             ulong                  in_idx,
             ulong                  seq FD_PARAM_UNUSED,
             ulong                  sig,
             ulong                  chunk,
             ulong                  sz,
             ulong                  ctl ) {
  if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) )
    FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark, ctx->in[ in_idx ].mtu ));

  switch( ctx->in[ in_idx ].kind ) {
    case IN_KIND_SHRED_VERSION: {
      ctx->shred_version = (ushort)sig;
      FD_TEST( ctx->shred_version );
      break;
    }
    case IN_KIND_NET: {
      uchar const * src = fd_net_rx_translate_frag( &ctx->net_in_bounds[ in_idx ], chunk, ctl, sz );
      fd_memcpy( batch_next( ctx->batch )->frame, src, sz );
      break;
    }
    case IN_KIND_EPOCH: {
      fd_epoch_info_msg_t const * msg = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
      if( FD_UNLIKELY( msg->staked_vote_cnt>MAX_STAKE_WEIGHTS ) )
        FD_LOG_ERR(( "epoch stakes exceed MAX_STAKE_WEIGHTS=%lu", MAX_STAKE_WEIGHTS ));
      if( FD_UNLIKELY( msg->staked_id_cnt>MAX_STAKE_WEIGHTS ) )
        FD_LOG_ERR(( "epoch id weights exceed MAX_STAKE_WEIGHTS=%lu", MAX_STAKE_WEIGHTS ));

      ulong msg_sz = fd_epoch_info_msg_sz( msg->staked_vote_cnt, msg->staked_id_cnt );
      fd_memcpy( ctx->stake.msg_buf, msg, msg_sz );
      break;
    }
    case IN_KIND_PINGS: {
      fd_memcpy( ctx->_ping_update, fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk ), sz );
      break;
    }
    case IN_KIND_GOSSIP:
      FD_TEST( sz==FD_GOSSIP_UPDATE_SZ_CONTACT_INFO || sz==FD_GOSSIP_UPDATE_SZ_CONTACT_INFO_REMOVE );
      fd_memcpy( ctx->_gossip_update, fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk ), sz );
      break;
    default:
      FD_LOG_ERR(( "unexpected in_kind %d", ctx->in[ in_idx ].kind ));
  }
}

static inline void
handle_epoch( fd_gossvf_tile_ctx_t *      ctx,
              fd_epoch_info_msg_t const * msg ) {
  stake_map_reset( ctx->stake.map );
  stake_pool_reset( ctx->stake.pool );

  fd_stake_weight_t const * id_weights = fd_epoch_info_msg_id_weights( msg );

  for( ulong i=0UL; i<msg->staked_id_cnt; i++ ) {
    stake_t * entry = stake_pool_ele_acquire( ctx->stake.pool );
    entry->pubkey = id_weights[i].key;
    entry->stake  = id_weights[i].stake;
    stake_map_ele_insert( ctx->stake.map, entry, ctx->stake.pool );
  }
  ctx->stake.count = stake_pool_used( ctx->stake.pool );
}

static ulong
prune_sign_data( fd_gossip_prune_t const * view,
                 uchar *                   sign_data ) {
  /* Agave serializes the prefix as a bincode length-prefixed &[u8]:
     8-byte LE u64 length (=18) followed by the 18 raw prefix bytes,
     totaling 26 bytes for the prefix portion. */
  FD_STORE( ulong, sign_data,                             18UL );
  fd_memcpy(       sign_data+8UL,                         "\xffSOLANA_PRUNE_DATA",       18UL );
  fd_memcpy(       sign_data+26UL,                        view->pubkey,                  32UL );
  FD_STORE( ulong, sign_data+58UL,                        view->prunes_len );
  fd_memcpy(       sign_data+66UL,                        view->prunes,                  view->prunes_len*32UL );
  fd_memcpy(       sign_data+66UL+view->prunes_len*32UL,  view->destination, 32UL );
  FD_STORE( ulong, sign_data+98UL+view->prunes_len*32UL,  view->wallclock );
  return 106UL+view->prunes_len*32UL;
}

static int
verify_crds( fd_gossvf_tile_ctx_t *  ctx,
             fd_gossvf_batch_msg_t * slot,
             fd_gossip_value_t *     values,
             ulong *                 _values_len,
             ulong                   sig_idx,
             int                     drop_idx ) {
  uchar * failed     = slot->failed;
  ulong   values_len = *_values_len;
  ulong   i          = 0UL;
  while( i<values_len ) {
    ulong dedup_tag = fd_siphash13_hash( slot->payload+values[ i ].offset, values[ i ].length, ctx->dedup_key[ 0 ], ctx->dedup_key[ 1 ] );
    dedup_tag = fd_ulong_if( dedup_tag==FD_TCACHE_TAG_NULL, 1UL, dedup_tag );
    int ha_dup = 0;
    FD_FN_UNUSED ulong tcache_map_idx = 0; /* ignored */
    FD_TCACHE_QUERY( ha_dup, tcache_map_idx, ctx->tcache.ring, ctx->tcache.depth, ctx->tcache.map, ctx->tcache.map_cnt, dedup_tag );
    if( ha_dup || slot->lane[ i ]==FD_GOSSVF_BATCH_LANE_NULL ) { /* no lane: a duplicate when queued */
      if( FD_LIKELY( !failed[ i ] ) ) failed[ i ] = FD_GOSSIP_FAILED_DUPLICATE;
      i++;
      continue;
    }

    if( FD_UNLIKELY( ctx->batch->lane_result[ slot->lane[ i ] ]!=FD_ED25519_SUCCESS ) ) {
      if( FD_LIKELY( !failed[ i ] ) ) {
        ctx->metrics.crds_rx[ sig_idx ]++;
        ctx->metrics.crds_rx_bytes[ sig_idx ] += values[ i ].length;
      }
      values_len--;
      values[ i ]     = values[ values_len ];
      failed[ i ]     = failed[ values_len ];
      slot->lane[ i ] = slot->lane[ values_len ];
      continue;
    }

    i++;
  }
  *_values_len = values_len;
  return values_len ? 0 : drop_idx;
}

static int
verify_signatures( fd_gossvf_tile_ctx_t *  ctx,
                   fd_gossvf_batch_msg_t * slot ) {
  fd_gossip_message_t * view = slot->message;
  int drop_idx;
  switch( view->tag ) {
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE: return verify_crds( ctx, slot, view->pull_response->values, &view->pull_response->values_len,
                                                              FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_SIGNATURE_IDX,
                                                              FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_RESPONSE_NO_VALID_CRDS_IDX );
    case FD_GOSSIP_MESSAGE_PUSH:          return verify_crds( ctx, slot, view->push->values, &view->push->values_len,
                                                              FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_SIGNATURE_IDX,
                                                              FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PUSH_NO_VALID_CRDS_IDX );
    case FD_GOSSIP_MESSAGE_PULL_REQUEST: drop_idx = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_SIGNATURE_IDX; break;
    case FD_GOSSIP_MESSAGE_PRUNE:        drop_idx = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PRUNE_SIGNATURE_IDX;        break;
    case FD_GOSSIP_MESSAGE_PING:         drop_idx = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PING_SIGNATURE_IDX;         break;
    case FD_GOSSIP_MESSAGE_PONG:         drop_idx = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PONG_SIGNATURE_IDX;         break;
    default: FD_LOG_CRIT(( "unexpected message tag %u", view->tag ));
  }

  /* A prune is signed with or without the 26 byte prefix */
  int const * res = ctx->batch->lane_result;
  if( FD_UNLIKELY( res[ slot->lane[ 0 ] ]!=FD_ED25519_SUCCESS &&
                   ( view->tag!=FD_GOSSIP_MESSAGE_PRUNE || res[ slot->lane[ 1 ] ]!=FD_ED25519_SUCCESS ) ) ) return drop_idx;
  return 0;
}

static void
filter_shred_version_crds( fd_gossvf_tile_ctx_t * ctx,
                           uint                   tag,
                           fd_gossip_value_t *    values,
                           ulong                  values_len,
                           uchar *                failed ) {
  for( ulong i=0UL; i<values_len; i++ ) {
    if( FD_UNLIKELY( failed[ i ] ) ) continue;

    int keep      = 0;
    int no_origin = 0;
    if( values[ i ].tag==FD_GOSSIP_VALUE_CONTACT_INFO ) {
      keep = values[ i ].contact_info->shred_version==ctx->shred_version;
    } else {
      peer_t const * origin = peer_map_ele_query_const( ctx->peer_map, (fd_pubkey_t*)(values[ i ].origin), NULL, ctx->peers );
      no_origin = !origin;
      keep = origin && origin->shred_version==ctx->shred_version;
    }

    if( FD_UNLIKELY( !keep ) ) {
      if( FD_UNLIKELY( tag==FD_GOSSIP_MESSAGE_PULL_RESPONSE ) ) {
        if( FD_LIKELY( no_origin ) ) {
          ctx->metrics.crds_rx[       FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_NO_CONTACT_INFO_IDX ]++;
          ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_NO_CONTACT_INFO_IDX ] += values[ i ].length;
        } else {
          ctx->metrics.crds_rx[       FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_SHRED_VERSION_IDX ]++;
          ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_SHRED_VERSION_IDX ] += values[ i ].length;
        }
      } else {
        if( FD_LIKELY( no_origin ) ) {
          ctx->metrics.crds_rx[       FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_NO_CONTACT_INFO_IDX ]++;
          ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_NO_CONTACT_INFO_IDX ] += values[ i ].length;
        } else {
          ctx->metrics.crds_rx[       FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_SHRED_VERSION_IDX ]++;
          ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_SHRED_VERSION_IDX ] += values[ i ].length;
        }
      }
      failed[ i ] = FD_GOSSIP_FAILED_NO_CONTACT_INFO;
    }
  }
}

static int
filter_shred_version( fd_gossvf_tile_ctx_t * ctx,
                      fd_gossip_message_t *  view,
                      uchar *                failed ) {
  switch( view->tag ) {
    case FD_GOSSIP_MESSAGE_PING:
    case FD_GOSSIP_MESSAGE_PONG:
    case FD_GOSSIP_MESSAGE_PRUNE:
      return 0;
    case FD_GOSSIP_MESSAGE_PUSH: {
      filter_shred_version_crds( ctx, view->tag, view->push->values, view->push->values_len, failed );
      if( FD_UNLIKELY( !view->push->values_len ) ) {
        return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PUSH_NO_VALID_CRDS_IDX;
      } else {
        return 0;
      }
    }
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE: {
      filter_shred_version_crds( ctx, view->tag, view->pull_response->values, view->pull_response->values_len, failed );
      if( FD_UNLIKELY( !view->pull_response->values_len ) ) {
        return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_RESPONSE_NO_VALID_CRDS_IDX;
      } else {
        return 0;
      }
    }
    case FD_GOSSIP_MESSAGE_PULL_REQUEST:
      FD_TEST( view->pull_request->contact_info->tag==FD_GOSSIP_VALUE_CONTACT_INFO );
      if( FD_UNLIKELY( view->pull_request->contact_info->contact_info->shred_version!=ctx->shred_version ) ) {
        return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_SHRED_VERSION_IDX;
      } else {
        return 0;
      }
    default:
      FD_LOG_CRIT(( "unexpected message tag %u", view->tag ));
  }
}

static void
check_duplicate_instance( fd_gossvf_tile_ctx_t *      ctx,
                          fd_gossip_message_t const * view ) {
  ulong values_len;
  fd_gossip_value_t const * values;
  switch( view->tag ) {
    case FD_GOSSIP_MESSAGE_PING:
    case FD_GOSSIP_MESSAGE_PONG:
    case FD_GOSSIP_MESSAGE_PRUNE:
    case FD_GOSSIP_MESSAGE_PULL_REQUEST:
      return;
    case FD_GOSSIP_MESSAGE_PUSH:
      values = view->push->values;
      values_len = view->push->values_len;
      break;
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE:
      values = view->pull_response->values;
      values_len = view->pull_response->values_len;
      break;
    default:
      FD_LOG_CRIT(( "unexpected message tag %u", view->tag ));
  }

  ulong our_creation_micros = (ulong)FD_NANOSEC_TO_MICRO( ctx->instance_creation_wallclock_nanos );
  for( ulong i=0UL; i<values_len; i++ ) {
    fd_gossip_value_t const * value = &values[ i ];
    if( FD_UNLIKELY( value->tag!=FD_GOSSIP_VALUE_CONTACT_INFO ) ) continue;

    ulong their_creation_micros = value->contact_info->outset;
    if( FD_UNLIKELY( their_creation_micros>our_creation_micros &&
                     !memcmp( ctx->identity_pubkey->uc, value->origin, 32UL ) ) ) {
      fd_gossip_socket_t const * socket = &value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ];
      FD_LOG_ERR(( "duplicate running instances of the same validator node, our timestamp: %luus their timestamp: %luus. "
                   "Another validator advertises this identity from gossip address " FD_IP4_ADDR_FMT ":%hu with a newer start time, so it keeps the "
                   "identity and this validator exits.  If using failover, restart using  "
                   "[failover.boot_to_standby] set or a junk [paths.identity_key], then use `firedancer failover promote`.  "
                   "Check `firedancer get-identity` on both machines.",
                   our_creation_micros, their_creation_micros,
                   FD_IP4_ADDR_FMT_ARGS( socket->is_ipv6 ? 0U : socket->ip4 ), fd_ushort_bswap( socket->port ) ));
    }
  }
}

static inline int
is_ping_active( fd_gossvf_tile_ctx_t *  ctx,
                fd_ip4_port_t           addr,
                fd_pubkey_t const *     pubkey ) {
  /* 1. If the node has at least FD_GOSSIP_STAKED_THRESHOLD lamports
        staked, it is active */
  stake_t const * stake = stake_map_ele_query_const( ctx->stake.map, pubkey, NULL, ctx->stake.pool );
  if( FD_LIKELY( stake && stake->stake>=FD_GOSSIP_STAKED_THRESHOLD ) ) return 1;

  /* 2. If the node has actively ponged a ping, it is active */
  ping_key_t key = { .pubkey = *pubkey, .addr = { .l = addr.l } };
  return !!ping_map_ele_query_const( ctx->ping_map, &key, NULL, ctx->pings );
}

static int
ping_if_unponged( fd_gossvf_tile_ctx_t * ctx,
                  fd_ip4_port_t          addr,
                  uchar const *          origin,
                  fd_stem_context_t *    stem ) {
  if( FD_UNLIKELY( !is_ping_active( ctx, addr, fd_type_pun_const( origin ) ) ) ) {
    fd_gossip_pingreq_t * pingreq = (fd_gossip_pingreq_t*)fd_chunk_to_laddr( ctx->out->mem, ctx->out->chunk );
    fd_memcpy( pingreq->pubkey.uc, origin, 32UL );
    fd_stem_publish( stem, 0UL, fd_gossvf_sig( addr.addr, addr.port, 1 ), ctx->out->chunk, sizeof(fd_gossip_pingreq_t), 0UL, 0UL, 0UL );
    ctx->out->chunk = fd_dcache_compact_next( ctx->out->chunk, sizeof(fd_gossip_pingreq_t), ctx->out->chunk0, ctx->out->wmark );

#if DEBUG_PEERS
    char base58[ FD_BASE58_ENCODED_32_SZ ];
    fd_base58_encode_32( origin, NULL, base58 );
    FD_LOG_NOTICE(( "pinging %s (" FD_IP4_ADDR_FMT ":%hu) (%lu)", base58, FD_IP4_ADDR_FMT_ARGS( addr.addr ), addr.port, ctx->ping_cnt ));
#endif
    return 1;
  }
  return 0;
}

static int
check_addr( fd_ip4_port_t addr,
            int           allow_private_address ) {
  if( FD_UNLIKELY( !addr.port || !addr.addr || fd_ip4_addr_is_mcast( addr.addr ) ) ) return 0;
  if( FD_UNLIKELY( !allow_private_address && !fd_ip4_addr_is_public( addr.addr ) ) ) return 0;
  return 1;
}

static int
verify_addresses( fd_gossvf_tile_ctx_t * ctx,
                  fd_gossip_message_t *  view,
                  fd_ip4_port_t          peer,
                  uchar *                failed,
                  fd_stem_context_t *    stem ) {
  int is_loopback_peer = (peer.addr==ctx->src_addr.addr && peer.port==ctx->src_addr.port) ||
                         (peer.addr==ctx->gossip_addr.addr && peer.port==ctx->gossip_addr.port) ||
                         (fd_ip4_addr_is_loopback( peer.addr ) && peer.port==ctx->src_addr.port);

  ulong values_len;
  fd_gossip_value_t * values;
  switch( view->tag ) {
    case FD_GOSSIP_MESSAGE_PING:
    case FD_GOSSIP_MESSAGE_PONG:
    case FD_GOSSIP_MESSAGE_PRUNE:
      return 0;
    case FD_GOSSIP_MESSAGE_PULL_REQUEST:
      if( FD_UNLIKELY( !check_addr( peer, ctx->allow_private_address ) ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_INACTIVE_IDX;
      if( FD_UNLIKELY( is_loopback_peer ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_LOOPBACK_IDX;
      if( FD_UNLIKELY( ping_if_unponged( ctx, peer, view->pull_request->contact_info->origin, stem ) ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_INACTIVE_IDX;
      return 0;
    case FD_GOSSIP_MESSAGE_PUSH:
      if( FD_UNLIKELY( is_loopback_peer ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PUSH_LOOPBACK_IDX;
      values_len = view->push->values_len;
      values = view->push->values;
      break;
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE:
      if( FD_UNLIKELY( is_loopback_peer ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_RESPONSE_LOOPBACK_IDX;
      values_len = view->pull_response->values_len;
      values = view->pull_response->values;
      break;
    default:
      FD_LOG_ERR(( "unexpected view tag %u", view->tag ));
  }

  for( ulong i=0UL; i<values_len; i++ ) {
    fd_gossip_value_t const * value = &values[ i ];
    if( FD_UNLIKELY( failed[ i ] || value->tag!=FD_GOSSIP_VALUE_CONTACT_INFO ) ) continue;

    /* We currently don't handle IPv6, so setting the address to 0 will
       cause it to be always dropped. */
    fd_ip4_port_t addr = {
      .addr = value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0U : value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4,
      .port = value->contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port
    };

    /* Sanitize sockets: zero out unspecified or multicast addresses.
       Matches Agave, which omits bad sockets from the cache but
       still accepts the ContactInfo into CRDS. */
    for( ulong j=0UL; j<FD_GOSSIP_CONTACT_INFO_SOCKET_CNT; j++ ) {
      fd_gossip_socket_t * sock = &values[ i ].contact_info->sockets[ j ];
      if( !sock->port || sock->is_ipv6 ) continue;
      if( FD_UNLIKELY( !sock->ip4 || fd_ip4_addr_is_mcast( sock->ip4 ) ) ) {
        sock->ip4  = 0U;
        sock->port = 0;
      }
    }

    /* Prevent ping loopback */
    if( FD_UNLIKELY( !memcmp( value->origin, ctx->identity_pubkey, 32UL ) ) ) continue;

    int is_self_addr = (addr.addr==ctx->gossip_addr.addr && addr.port==ctx->gossip_addr.port) ||
                       (addr.addr==ctx->src_addr.addr && addr.port==ctx->src_addr.port);
    int is_loopback  = fd_ip4_addr_is_loopback( addr.addr ) && addr.port==ctx->gossip_addr.port;
    int drop         = (is_self_addr | is_loopback) || !check_addr( addr, ctx->allow_private_address ) || ping_if_unponged( ctx, addr, value->origin, stem );

    if( FD_UNLIKELY( drop ) ) {
      if( FD_LIKELY( view->tag==FD_GOSSIP_MESSAGE_PUSH ) ) {
        ctx->metrics.crds_rx[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_INACTIVE_IDX ]++;
        ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_INACTIVE_IDX ] += value->length;
      } else {
        ctx->metrics.crds_rx[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_INACTIVE_IDX ]++;
        ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_INACTIVE_IDX ] += value->length;
      }
      /* Mark as failed instead of removing so gossip tile can
         track the hash in the purged set. */
      failed[ i ] = FD_GOSSIP_FAILED_NO_CONTACT_INFO;
    }
  }

  return 0;
}

static void
handle_ping_update( fd_gossvf_tile_ctx_t *    ctx,
                    fd_gossip_ping_update_t * ping_update ) {
#if DEBUG_PEERS
    char base58[ FD_BASE58_ENCODED_32_SZ ];
    fd_base58_encode_32( ping_update->pubkey.uc, NULL, base58 );
#endif

  if( FD_UNLIKELY( ping_update->remove ) ) {
#if DEBUG_PEERS
    ctx->ping_cnt--;
    FD_LOG_NOTICE(( "removing ping for %s (" FD_IP4_ADDR_FMT ":%hu) (%lu)", base58, FD_IP4_ADDR_FMT_ARGS( ping_update->gossip_addr.addr ), fd_ushort_bswap( ping_update->gossip_addr.port ), ctx->ping_cnt ));
#endif

    ping_key_t key = { .pubkey = ping_update->pubkey, .addr = { .l = ping_update->gossip_addr.l } };
    ping_t * ping = ping_map_ele_remove( ctx->ping_map, &key, NULL, ctx->pings );
    FD_TEST( ping );
    ping_pool_ele_release( ctx->pings, ping );
  } else {
#if DEBUG_PEERS
    ctx->ping_cnt++;
    FD_LOG_NOTICE(( "adding ping for %s (" FD_IP4_ADDR_FMT ":%hu) (%lu)", base58, FD_IP4_ADDR_FMT_ARGS( ping_update->gossip_addr.addr ), fd_ushort_bswap( ping_update->gossip_addr.port ), ctx->ping_cnt ));
#endif

    ping_key_t key = { .pubkey = ping_update->pubkey, .addr = { .l = ping_update->gossip_addr.l } };
    FD_TEST( ping_pool_free( ctx->pings ) );
    FD_TEST( !ping_map_ele_query( ctx->ping_map, &key, NULL, ctx->pings ) );
    ping_t * ping = ping_pool_ele_acquire( ctx->pings );
    ping->key = key;
    ping_map_ele_insert( ctx->ping_map, ping, ctx->pings );
  }
}

static void
handle_peer_update( fd_gossvf_tile_ctx_t *       ctx,
                    fd_gossip_update_message_t * gossip_update ) {
#if DEBUG_PEERS
    char base58[ FD_BASE58_ENCODED_32_SZ ];
    fd_base58_encode_32( gossip_update->origin, NULL, base58 );
#endif

  switch( gossip_update->tag ) {
    case FD_GOSSIP_UPDATE_TAG_CONTACT_INFO: {
      peer_t * peer = peer_map_ele_query( ctx->peer_map, fd_type_pun_const( gossip_update->origin ), NULL, ctx->peers );
      if( FD_LIKELY( peer ) ) {
#if DEBUG_PEERS
        FD_LOG_NOTICE(( "updating peer %s (" FD_IP4_ADDR_FMT ":%hu) (%lu)", base58, FD_IP4_ADDR_FMT_ARGS( gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4 ), fd_ushort_bswap( gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port ), ctx->peer_cnt ));
#endif

        peer->shred_version = gossip_update->contact_info->value->shred_version;
        peer->gossip_addr.addr = gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0U : gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4;
        peer->gossip_addr.port = gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port;
      } else {
#if DEBUG_PEERS
        ctx->peer_cnt++;
        FD_LOG_NOTICE(( "adding peer %s (" FD_IP4_ADDR_FMT ":%hu) (%lu)", base58, FD_IP4_ADDR_FMT_ARGS( gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4 ), fd_ushort_bswap( gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port ), ctx->peer_cnt ));
#endif

        FD_TEST( peer_pool_free( ctx->peers ) );
        peer = peer_pool_ele_acquire( ctx->peers );
        peer->shred_version = gossip_update->contact_info->value->shred_version;
        peer->gossip_addr.addr = gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].is_ipv6 ? 0U : gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4;
        peer->gossip_addr.port = gossip_update->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].port;
        fd_memcpy( peer->pubkey.uc, gossip_update->origin, 32UL );
        peer_map_ele_insert( ctx->peer_map, peer, ctx->peers );
      }
      break;
    }
    case FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE: {
#if DEBUG_PEERS
      ctx->peer_cnt--;
      FD_LOG_NOTICE(( "removing peer %s (%lu)", base58, ctx->peer_cnt ));
#endif

      peer_t * peer = peer_map_ele_remove( ctx->peer_map, fd_type_pun_const( gossip_update->origin ), NULL, ctx->peers );
      FD_TEST( peer );
      peer_pool_ele_release( ctx->peers, peer );
      break;
    }
    default: FD_LOG_ERR(( "unexpected gossip_update tag %d", gossip_update->tag ));
  }
}

static int
handle_net( fd_gossvf_tile_ctx_t * ctx,
            ulong                  sz,
            ulong                  tsorig,
            fd_stem_context_t *    stem ) {
  fd_gossvf_batch_msg_t * slot = batch_next( ctx->batch );

  uchar * payload;
  ulong payload_sz;
  fd_ip4_hdr_t * ip4_hdr;
  fd_udp_hdr_t * udp_hdr;
  FD_TEST( fd_ip4_udp_hdr_strip( slot->frame, sz, &payload, &payload_sz, NULL, &ip4_hdr, &udp_hdr ) );
  slot->peer.addr = ip4_hdr->saddr;
  slot->peer.port = udp_hdr->net_sport;

  if( FD_LIKELY( ctx->has_gui ) ) {
    if( FD_UNLIKELY( fd_gui_gossip_bw_add( ctx->gui_bw, slot->peer.addr, slot->peer.port, payload, payload_sz, stem->now ) ) ) gui_bw_flush( ctx, stem );
  }

  long now = fd_clock_tile_now( ctx->clock );

  fd_gossip_message_t * message = slot->message;
  int decoded = fd_gossip_message_deserialize( message, payload, payload_sz );
  if( FD_UNLIKELY( !decoded ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_UNPARSEABLE_IDX;

  if( FD_UNLIKELY( message->tag==FD_GOSSIP_MESSAGE_PULL_REQUEST ) ) {
    if( FD_UNLIKELY( message->pull_request->contact_info->tag!=FD_GOSSIP_VALUE_CONTACT_INFO ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_NOT_CONTACT_INFO_IDX;
    /* Best-effort: identity_pubkey may momentarily be stale during a
       keyswitch, but letting a loopback pull request through is
       harmless (we just waste some CPU answering our own request). */
    if( FD_UNLIKELY( !memcmp( message->pull_request->contact_info->origin, ctx->identity_pubkey, 32UL ) ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_LOOPBACK_IDX;
    if( FD_UNLIKELY( message->pull_request->crds_filter->mask_bits>=64U ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_MASK_BITS_IDX;

    ulong clamp_wallclock_lower_millis = (ulong)(FD_NANOSEC_TO_MILLI( now )-15L*1000L);
    ulong clamp_wallclock_upper_millis = (ulong)(FD_NANOSEC_TO_MILLI( now )+15L*1000L);
    if( FD_UNLIKELY( message->pull_request->contact_info->wallclock<clamp_wallclock_lower_millis ||
                     message->pull_request->contact_info->wallclock>clamp_wallclock_upper_millis ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PULL_REQUEST_WALLCLOCK_IDX;
  }

  if( FD_UNLIKELY( message->tag==FD_GOSSIP_MESSAGE_PRUNE ) ) {
    /* Best-effort: identity_pubkey may momentarily be stale during a
       keyswitch, so we may drop a prune correctly addressed to our new
       key.  This just delays pruning until the peer re-prunes or we
       detect the redundancy via the prune finder. */
    if( FD_UNLIKELY( !!memcmp( message->prune->destination, ctx->identity_pubkey, 32UL ) ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PRUNE_DESTINATION_IDX;
    /* Agave uses a window of 500ms here, rather than 1s, but it's too
       narrow in production and causes us to throw away a lot of prunes
       that are actually valid and useful. */
    if( FD_UNLIKELY( (ulong)(FD_NANOSEC_TO_MILLI( now )-1000L)>message->prune->wallclock ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PRUNE_WALLCLOCK_IDX;
  }

  if( FD_LIKELY( message->tag==FD_GOSSIP_MESSAGE_PUSH ) ) {
    ulong i = 0UL;
    while( i<message->push->values_len ) {
      fd_gossip_value_t const * value = &message->push->values[ i ];
      if( FD_UNLIKELY( value->wallclock<(ulong)(FD_NANOSEC_TO_MILLI( now )-15L*1000L) ||
                       value->wallclock>(ulong)(FD_NANOSEC_TO_MILLI( now )+15L*1000L) ) ) {
        ctx->metrics.crds_rx[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_WALLCLOCK_IDX ]++;
        ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PUSH_WALLCLOCK_IDX ] += value->length;
        message->push->values[ i ] = message->push->values[ message->push->values_len-1UL ];
        message->push->values_len--;
        continue;
      }
      i++;
    }

    if( FD_UNLIKELY( !message->push->values_len ) ) return FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_DROPPED_PUSH_NO_VALID_CRDS_IDX;
  }

  uchar * failed = slot->failed;
  memset( failed, 0, FD_GOSSIP_MESSAGE_MAX_CRDS );

  if( FD_UNLIKELY( message->tag==FD_GOSSIP_MESSAGE_PULL_RESPONSE ) ) {
    int has_staked_node = ctx->stake.count>0UL;
    for( ulong i=0UL; i<message->pull_response->values_len; i++ ) {
      fd_gossip_value_t const * value = &message->pull_response->values[ i ];

      /* Best-effort: identity_pubkey may momentarily be stale during a
         keyswitch, but the only effect is that our own values fall back
         to the normal staleness window instead of being unconditionally
         accepted. */
      uchar is_me = !memcmp( value->origin, ctx->identity_pubkey, 32UL );
      long accept_after_nanos;
      if( FD_UNLIKELY( is_me ) ) {
        accept_after_nanos = 0L;
      } else {
        stake_t const * entry = stake_map_ele_query_const( ctx->stake.map, (fd_pubkey_t const *)value->origin, NULL, ctx->stake.pool );
        ulong origin_stake = entry ? entry->stake : 0UL;
        if( !origin_stake && has_staked_node ) accept_after_nanos = now-15L*1000L*1000L*1000L;
        else                                   accept_after_nanos = now-432000L*400L*1000L*1000L;
      }

      if( FD_UNLIKELY( (ulong)(FD_NANOSEC_TO_MILLI( accept_after_nanos ))>value->wallclock ) ) {
        peer_t const * origin_peer = peer_map_ele_query_const( ctx->peer_map, (fd_pubkey_t const *)value->origin, NULL, ctx->peers );
        if( FD_UNLIKELY( !origin_peer ) ) {
          ctx->metrics.crds_rx[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_WALLCLOCK_IDX ]++;
          ctx->metrics.crds_rx_bytes[ FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DROPPED_PULL_RESPONSE_WALLCLOCK_IDX ] += value->length;
          failed[ i ] = FD_GOSSIP_FAILED_WALLCLOCK;
        }
      }
    }
  }

  int result = filter_shred_version( ctx, message, failed );
  if( FD_UNLIKELY( result ) ) return result;

  slot->payload    = payload;
  slot->payload_sz = payload_sz;
  slot->frame_sz   = sz;
  slot->tsorig     = tsorig;
  return -1;
}

static int
settle_message( fd_gossvf_tile_ctx_t *  ctx,
                fd_gossvf_batch_msg_t * slot,
                fd_stem_context_t *     stem ) {
  fd_gossip_message_t * message = slot->message;
  uchar *               failed  = slot->failed;

  int result = verify_signatures( ctx, slot );
  if( FD_UNLIKELY( result ) ) return result;

  /* verify_addresses includes validation checks against origin pubkey,
     so it must come after verify_signatures. */
  result = verify_addresses( ctx, message, slot->peer, failed, stem );
  if( FD_UNLIKELY( result ) ) return result;

  check_duplicate_instance( ctx, message );

  switch( message->tag ) {
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE: {
      for( ulong i=0UL; i<message->pull_response->values_len; i++ ) {
        if( FD_UNLIKELY( failed[ i ] ) ) continue; /* NCI: re-receive after learning contact info; duplicate: already in the tcache */
        ulong dedup_tag = fd_siphash13_hash( slot->payload+message->pull_response->values[ i ].offset, message->pull_response->values[ i ].length, ctx->dedup_key[ 0 ], ctx->dedup_key[ 1 ] );
        dedup_tag = fd_ulong_if( dedup_tag==FD_TCACHE_TAG_NULL, 1UL, dedup_tag );
        int ha_dup = 0;
        FD_TCACHE_INSERT( ha_dup, *ctx->tcache.sync, ctx->tcache.ring, ctx->tcache.depth, ctx->tcache.map, ctx->tcache.map_cnt, dedup_tag );
        (void)ha_dup; /* unused */
      }
      break;
    }
    case FD_GOSSIP_MESSAGE_PUSH: {
      for( ulong i=0UL; i<message->push->values_len; i++ ) {
        if( FD_UNLIKELY( failed[ i ] ) ) continue; /* NCI: re-receive after learning contact info; duplicate: already in the tcache */
        ulong dedup_tag = fd_siphash13_hash( slot->payload+message->push->values[ i ].offset, message->push->values[ i ].length, ctx->dedup_key[ 0 ], ctx->dedup_key[ 1 ] );
        dedup_tag = fd_ulong_if( dedup_tag==FD_TCACHE_TAG_NULL, 1UL, dedup_tag );
        int ha_dup = 0;
        FD_TCACHE_INSERT( ha_dup, *ctx->tcache.sync, ctx->tcache.ring, ctx->tcache.depth, ctx->tcache.map, ctx->tcache.map_cnt, dedup_tag );
        (void)ha_dup; /* unused */
      }
      break;
    }
    default:
      break;
  }

  switch( message->tag ) {
    case FD_GOSSIP_MESSAGE_PULL_REQUEST:  result = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_SUCCESS_PULL_REQUEST_IDX; break;
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE: result = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_SUCCESS_PULL_RESPONSE_IDX; break;
    case FD_GOSSIP_MESSAGE_PUSH:          result = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_SUCCESS_PUSH_IDX; break;
    case FD_GOSSIP_MESSAGE_PRUNE:         result = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_SUCCESS_PRUNE_IDX; break;
    case FD_GOSSIP_MESSAGE_PING:          result = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_SUCCESS_PING_IDX; break;
    case FD_GOSSIP_MESSAGE_PONG:          result = FD_METRICS_ENUM_GOSSVF_MESSAGE_RESULT_V_SUCCESS_PONG_IDX; break;
    default: FD_LOG_ERR(( "unexpected message tag %u", message->tag ));
  }

  switch( message->tag ) {
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE:
      for( ulong i=0UL; i<message->pull_response->values_len; i++ ) {
        if( FD_UNLIKELY( failed[ i ] && failed[ i ]!=FD_GOSSIP_FAILED_DUPLICATE ) ) continue;
        ulong metric_idx = failed[ i ] ? FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DUPLICATE_PULL_RESPONSE_IDX
                                       : FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_VERIFIED_PULL_RESPONSE_IDX;
        ctx->metrics.crds_rx[ metric_idx ]++;
        ctx->metrics.crds_rx_bytes[ metric_idx ] += message->pull_response->values[ i ].length;
      }
      break;
    case FD_GOSSIP_MESSAGE_PUSH:
      for( ulong i=0UL; i<message->push->values_len; i++ ) {
        if( FD_UNLIKELY( failed[ i ] && failed[ i ]!=FD_GOSSIP_FAILED_DUPLICATE ) ) continue;
        ulong metric_idx = failed[ i ] ? FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_DUPLICATE_PUSH_IDX
                                       : FD_METRICS_ENUM_GOSSVF_CRDS_RESULT_V_VERIFIED_PUSH_IDX;
        ctx->metrics.crds_rx[ metric_idx ]++;
        ctx->metrics.crds_rx_bytes[ metric_idx ] += message->push->values[ i ].length;
      }
      break;
    default:
      break;
  }

  uchar * dst = fd_chunk_to_laddr( ctx->out->mem, ctx->out->chunk );

  ulong copy_sz = fd_gossip_message_used_sz( message );
  fd_memcpy( dst, message, copy_sz );
  fd_memcpy( dst+copy_sz, failed, FD_GOSSIP_MESSAGE_MAX_CRDS );
  fd_memcpy( dst+copy_sz+FD_GOSSIP_MESSAGE_MAX_CRDS, slot->payload, slot->payload_sz );

  ulong tspub = (ulong)fd_frag_meta_ts_comp( fd_tickcount() );
  ulong out_sz = copy_sz+FD_GOSSIP_MESSAGE_MAX_CRDS+slot->payload_sz;
  fd_stem_publish( stem, 0UL, fd_gossvf_sig( slot->peer.addr, slot->peer.port, 0 ), ctx->out->chunk, out_sz, 0UL, slot->tsorig, tspub );
  ctx->out->chunk = fd_dcache_compact_next( ctx->out->chunk, out_sz, ctx->out->chunk0, ctx->out->wmark );

  return result;
}

static void
batch_settle( fd_gossvf_tile_ctx_t * ctx,
              fd_stem_context_t *    stem ) {
  fd_gossvf_batch_t * batch = ctx->batch;
  while( batch->cnt ) {
    fd_gossvf_batch_msg_t * slot = batch->msg + batch->head;
    if( FD_UNLIKELY( slot->lane_end>batch->lane_done ) ) break;

    int result = settle_message( ctx, slot, stem );
    ctx->metrics.message_rx[ result ]++;
    ctx->metrics.message_rx_bytes[ result ] += slot->frame_sz;

    batch->lane_head = slot->lane_end;
    batch->head      = (batch->head+1UL)%FD_GOSSVF_BATCH_MSG_MAX;
    batch->cnt--;
    if( FD_UNLIKELY( !batch->cnt ) ) {
      /* Empty: realign groups */
      batch->lane_head = 0UL;
      batch->lane_done = 0UL;
      batch->lane_tail = 0UL;
    }
  }
}

/* Verify the full groups of queued signatures, and the partial one if
   partial, then settle */
static void
batch_flush( fd_gossvf_tile_ctx_t * ctx,
             fd_stem_context_t *    stem,
             int                    partial ) {
  fd_gossvf_batch_t * batch = ctx->batch;
  for(;;) {
    ulong cnt = fd_ulong_min( batch->lane_tail-batch->lane_done, FD_ED25519_VERIFIER_GROUP );
    if( FD_UNLIKELY( !cnt || ( cnt<FD_ED25519_VERIFIER_GROUP && !partial ) ) ) break;

    ulong j = batch->lane_done%FD_GOSSVF_BATCH_LANE_CNT;
    fd_ed25519_verifier_verify_sigs( ctx->verifier, batch->lane_msg+j, batch->lane_msg_sz+j, batch->lane_sig+j, batch->lane_pubkey+j, batch->lane_result+j, cnt );
    batch->lane_done += cnt;
  }
  batch_settle( ctx, stem );
}

static inline void
before_credit( fd_gossvf_tile_ctx_t * ctx,
               fd_stem_context_t *    stem,
               int *                  charge_busy ) {
  if( FD_UNLIKELY( fd_gui_gossip_bw_due( ctx->gui_bw, stem->now ) ) ) {
    gui_bw_flush( ctx, stem );
    *charge_busy = 1;
  }

  /* Messages queued under the old identity settle before the switch */
  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    batch_flush( ctx, stem, 1 );
    memcpy( ctx->identity_pubkey->uc, ctx->keyswitch->bytes, 32UL );
    ctx->instance_creation_wallclock_nanos = (long)ctx->keyswitch->param;
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
    *charge_busy = 1;
  }
}

static void
net_frag( fd_gossvf_tile_ctx_t * ctx,
          ulong                  sz,
          ulong                  tsorig,
          fd_stem_context_t *    stem ) {
  int result = handle_net( ctx, sz, tsorig, stem );
  if( FD_UNLIKELY( result>=0 ) ) {
    ctx->metrics.message_rx[ result ]++;
    ctx->metrics.message_rx_bytes[ result ] += sz;
    return;
  }

  fd_gossvf_batch_t *     batch   = ctx->batch;
  fd_gossvf_batch_msg_t * slot    = batch_next( batch );
  fd_gossip_message_t *   view    = slot->message;
  uchar const *           payload = slot->payload;

  fd_gossip_value_t const * values     = NULL;
  ulong                     values_len = 0UL;
  switch( view->tag ) {
    case FD_GOSSIP_MESSAGE_PULL_REQUEST: {
      fd_gossip_value_t const * value = view->pull_request->contact_info;
      slot->lane[ 0 ] = batch_add_lane( batch, payload+value->offset+64UL, value->length-64UL, value->signature, value->origin );
      break;
    }
    case FD_GOSSIP_MESSAGE_PULL_RESPONSE:
      values     = view->pull_response->values;
      values_len = view->pull_response->values_len;
      break;
    case FD_GOSSIP_MESSAGE_PUSH:
      values     = view->push->values;
      values_len = view->push->values_len;
      break;
    case FD_GOSSIP_MESSAGE_PRUNE: {
      ulong sign_data_sz = prune_sign_data( view->prune, slot->sign_data );
      slot->lane[ 0 ] = batch_add_lane( batch, slot->sign_data,      sign_data_sz,      view->prune->signature, view->prune->pubkey );
      slot->lane[ 1 ] = batch_add_lane( batch, slot->sign_data+26UL, sign_data_sz-26UL, view->prune->signature, view->prune->pubkey );
      break;
    }
    case FD_GOSSIP_MESSAGE_PING:
      slot->lane[ 0 ] = batch_add_lane( batch, view->ping->token, 32UL, view->ping->signature, view->ping->from );
      break;
    case FD_GOSSIP_MESSAGE_PONG:
      slot->lane[ 0 ] = batch_add_lane( batch, view->pong->hash, 32UL, view->pong->signature, view->pong->from );
      break;
    default: FD_LOG_CRIT(( "unexpected message tag %u", view->tag ));
  }

  for( ulong i=0UL; i<values_len; i++ ) {
    ulong dedup_tag = fd_siphash13_hash( payload+values[ i ].offset, values[ i ].length, ctx->dedup_key[ 0 ], ctx->dedup_key[ 1 ] );
    dedup_tag = fd_ulong_if( dedup_tag==FD_TCACHE_TAG_NULL, 1UL, dedup_tag );
    int ha_dup = 0;
    FD_FN_UNUSED ulong tcache_map_idx = 0; /* ignored */
    FD_TCACHE_QUERY( ha_dup, tcache_map_idx, ctx->tcache.ring, ctx->tcache.depth, ctx->tcache.map, ctx->tcache.map_cnt, dedup_tag );
    slot->lane[ i ] = ha_dup ? FD_GOSSVF_BATCH_LANE_NULL :
                      batch_add_lane( batch, payload+values[ i ].offset+64UL, values[ i ].length-64UL, values[ i ].signature, values[ i ].origin );
  }

  slot->lane_end = batch->lane_tail;
  slot->enq_tick = stem->now;
  batch->cnt++;
  batch_flush( ctx, stem, 0 );
  if( FD_UNLIKELY( batch->cnt>=FD_GOSSVF_BATCH_MSG_MAX ) ) batch_flush( ctx, stem, 1 );
}

static inline void
after_credit( fd_gossvf_tile_ctx_t * ctx,
              fd_stem_context_t *    stem,
              int *                  opt_poll_in FD_PARAM_UNUSED,
              int *                  charge_busy ) {
  if( FD_LIKELY( !ctx->batch->cnt ) ) return;
  if( FD_LIKELY( stem->now-ctx->batch->msg[ ctx->batch->head ].enq_tick<ctx->batch_max_age_ticks && !stem->caught_up ) ) return;

  batch_flush( ctx, stem, 1 );
  *charge_busy = 1;
}

static inline void
after_frag( fd_gossvf_tile_ctx_t * ctx,
            ulong                  in_idx,
            ulong                  seq,
            ulong                  sig,
            ulong                  sz,
            ulong                  tsorig,
            ulong                  _tspub,
            fd_stem_context_t *    stem ) {
  (void)seq;
  (void)sig;
  (void)_tspub;

  switch( ctx->in[ in_idx ].kind ) {
    case IN_KIND_SHRED_VERSION: break;
    case IN_KIND_PINGS:  batch_flush( ctx, stem, 1 ); handle_ping_update( ctx, ctx->_ping_update ); break;
    case IN_KIND_GOSSIP: handle_peer_update( ctx, ctx->_gossip_update ); break;
    case IN_KIND_EPOCH:  batch_flush( ctx, stem, 1 ); handle_epoch( ctx, (fd_epoch_info_msg_t const *) ctx->stake.msg_buf ); break;
    case IN_KIND_NET:    net_frag( ctx, sz, tsorig, stem ); break;
    default: FD_LOG_ERR(( "unexpected in_kind %d", ctx->in[ in_idx ].kind ));
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gossvf_tile_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_gossvf_tile_ctx_t ), sizeof( fd_gossvf_tile_ctx_t ) );
  FD_TEST( fd_rng_secure( &ctx->seed, 8U ) );
  FD_TEST( fd_rng_secure( ctx->dedup_key, 16U ) );
  FD_TEST( fd_rng_secure( &ctx->gui_bw_seed, 8U ) );

  if( FD_UNLIKELY( !strcmp( tile->gossvf.identity_key_path, "" ) ) ) FD_LOG_ERR(( "identity_key_path not set" ));

  ctx->identity_pubkey[ 0 ] = *(fd_pubkey_t const *)fd_type_pun_const( fd_keyload_load( tile->gossvf.identity_key_path, /* pubkey only: */ 1 ) );

  ctx->entrypoints_cnt = tile->gossvf.entrypoints_cnt;
  fd_dns_resolve_peers( tile->gossvf.entrypoints[ 0 ], sizeof(tile->gossvf.entrypoints[ 0 ]), tile->gossvf.entrypoints_cnt, "gossip.entrypoints", ctx->entrypoints );

  ctx->gossip_addr = tile->gossvf.gossip_addr;
  if( tile->gossvf.gossip_host[ 0 ]!='\0' ) {
    if( FD_UNLIKELY( !fd_dns_resolve_address( tile->gossvf.gossip_host, &ctx->gossip_addr.addr ) ) ) {
      FD_LOG_ERR(( "could not resolve [gossip.host] %s", tile->gossvf.gossip_host ));
    }
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gossvf_tile_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_gossvf_tile_ctx_t ), sizeof( fd_gossvf_tile_ctx_t ) );
  void * _peer_pool          = FD_SCRATCH_ALLOC_APPEND( l, peer_pool_align(),               peer_pool_footprint( FD_CONTACT_INFO_TABLE_SIZE )                 );
  void * _peer_map           = FD_SCRATCH_ALLOC_APPEND( l, peer_map_align(),                peer_map_footprint( 2UL*FD_CONTACT_INFO_TABLE_SIZE )              );
  void * _ping_pool          = FD_SCRATCH_ALLOC_APPEND( l, ping_pool_align(),               ping_pool_footprint( FD_PING_TRACKER_MAX )                        );
  void * _ping_map           = FD_SCRATCH_ALLOC_APPEND( l, ping_map_align(),                ping_map_footprint( 2UL*FD_PING_TRACKER_MAX )                     );
  void * _stake_pool         = FD_SCRATCH_ALLOC_APPEND( l, stake_pool_align(),              stake_pool_footprint( MAX_SHRED_DESTS )                           );
  void * _stake_map          = FD_SCRATCH_ALLOC_APPEND( l, stake_map_align(),               stake_map_footprint( stake_map_chain_cnt_est( MAX_SHRED_DESTS ) ) );
  void * _tcache             = FD_SCRATCH_ALLOC_APPEND( l, fd_tcache_align(),               fd_tcache_footprint( tile->gossvf.tcache_depth, 0UL )             );
  void * _gui_bw             = FD_SCRATCH_ALLOC_APPEND( l, fd_gui_gossip_bw_align(),        fd_gui_gossip_bw_footprint()                                      );
  void * _verifier           = FD_SCRATCH_ALLOC_APPEND( l, fd_ed25519_verifier_align(),     fd_ed25519_verifier_footprint( ED25519_CACHE_ENT_CNT )            );

  ctx->peers = peer_pool_join( peer_pool_new( _peer_pool, FD_CONTACT_INFO_TABLE_SIZE ) );
  FD_TEST( ctx->peers );

  ctx->peer_map = peer_map_join( peer_map_new( _peer_map, 2UL*FD_CONTACT_INFO_TABLE_SIZE, ctx->seed ) );
  FD_TEST( ctx->peer_map );

  ctx->pings = ping_pool_join( ping_pool_new( _ping_pool, FD_PING_TRACKER_MAX ) );
  FD_TEST( ctx->pings );

  ctx->ping_map = ping_map_join( ping_map_new( _ping_map, 2UL*FD_PING_TRACKER_MAX, ctx->seed ) );
  FD_TEST( ctx->ping_map );

  ctx->stake.count = 0UL;
  ctx->stake.pool  = stake_pool_join( stake_pool_new( _stake_pool, MAX_SHRED_DESTS ) );
  FD_TEST( ctx->stake.pool );

  ctx->stake.map = stake_map_join( stake_map_new( _stake_map, stake_map_chain_cnt_est( MAX_SHRED_DESTS ), ctx->seed ) );
  FD_TEST( ctx->stake.map );

  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, tile->name );
  ctx->round_robin_idx = tile->kind_id;

  ctx->allow_private_address = tile->gossvf.allow_private_address;
  ctx->src_addr              = tile->gossvf.src_addr;

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );

  ctx->shred_version = tile->gossvf.shred_version;

  fd_clock_tile_init( ctx->clock );

  ctx->verifier = fd_ed25519_verifier_join( fd_ed25519_verifier_new( _verifier, ED25519_CACHE_ENT_CNT, ctx->seed ) );
  FD_TEST( ctx->verifier );
  ctx->batch->head = ctx->batch->cnt = ctx->batch->lane_head = ctx->batch->lane_done = ctx->batch->lane_tail = 0UL;
  ctx->batch_max_age_ticks = (long)( fd_tempo_tick_per_ns( NULL )*(double)BATCH_MAX_AGE_NS );

  fd_tcache_t * tcache = fd_tcache_join( fd_tcache_new( _tcache, tile->gossvf.tcache_depth, 0UL ) );
  FD_TEST( tcache );

  ctx->tcache.depth   = fd_tcache_depth       ( tcache );
  ctx->tcache.map_cnt = fd_tcache_map_cnt     ( tcache );
  ctx->tcache.sync    = fd_tcache_oldest_laddr( tcache );
  ctx->tcache.ring    = fd_tcache_ring_laddr  ( tcache );
  ctx->tcache.map     = fd_tcache_map_laddr   ( tcache );

#if DEBUG_PEERS
  for( ulong i=0UL; i<ctx->entrypoints_cnt; i++ ) {
    FD_LOG_NOTICE(( "entrypoint " FD_IP4_ADDR_FMT ":%hu", FD_IP4_ADDR_FMT_ARGS( ctx->entrypoints[ i ].addr ), fd_ushort_bswap( ctx->entrypoints[ i ].port ) ));
  }
#endif

  /* Conversion to MICROs ensures we are comparing apples to apples in
     check_duplicate_instance  */
  ctx->instance_creation_wallclock_nanos = FD_MICRO_TO_NANOSEC( FD_NANOSEC_TO_MICRO( tile->gossvf.boot_timestamp_nanos ) );

#if DEBUG_PEERS
  ctx->peer_cnt = 0UL;
  ctx->ping_cnt = 0UL;
#endif

  memset( &ctx->metrics, 0, sizeof( ctx->metrics ) );

  FD_TEST( tile->in_cnt<=sizeof(ctx->in)/sizeof(ctx->in[0]) );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    ctx->in[ i ].mem    = link_wksp->wksp;
    if( FD_LIKELY( link->mtu ) ) {
      ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, link->dcache );
      ctx->in[ i ].wmark  = fd_dcache_compact_wmark ( ctx->in[ i ].mem, link->dcache, link->mtu );
    } else {
      ctx->in[ i ].chunk0 = 0UL;
      ctx->in[ i ].wmark  = 0UL;
    }
    ctx->in[ i ].mtu    = link->mtu;

    if(      !strcmp( link->name, "gossip_gossvf" ) ) ctx->in[ i ].kind = IN_KIND_PINGS;
    else if( !strcmp( link->name, "ipecho_out"    ) ) ctx->in[ i ].kind = IN_KIND_SHRED_VERSION;
    else if( !strcmp( link->name, "gossip_ciaddr" ) ) ctx->in[ i ].kind = IN_KIND_GOSSIP;
    else if( !strcmp( link->name, "net_gossvf"    ) ) {
      ctx->in[ i ].kind = IN_KIND_NET;
      fd_net_rx_bounds_init( &ctx->net_in_bounds[ i ], link->dcache );
    }
    else if( !strcmp( link->name, "replay_epoch" ) ) ctx->in[ i ].kind = IN_KIND_EPOCH;
    else FD_LOG_ERR(( "unexpected input link name %s", link->name ));
  }

  ulong gui_out_idx = fd_topo_find_tile_out_link( topo, tile, "gossvf_gui", tile->kind_id );
  FD_TEST( tile->out_cnt==1UL+(gui_out_idx!=ULONG_MAX) );
  FD_TEST( !strcmp( topo->links[ tile->out_link_id[ 0UL ] ].name, "gossvf_gossip" ) );
  ctx->has_gui = gui_out_idx!=ULONG_MAX;
  if( FD_LIKELY( ctx->has_gui ) ) {
    fd_topo_link_t const * gui_out = &topo->links[ tile->out_link_id[ gui_out_idx ] ];
    ctx->gui_out->idx    = gui_out_idx;
    ctx->gui_out->mem    = topo->workspaces[ topo->objs[ gui_out->dcache_obj_id ].wksp_id ].wksp;
    ctx->gui_out->chunk0 = fd_dcache_compact_chunk0( ctx->gui_out->mem, gui_out->dcache );
    ctx->gui_out->wmark  = fd_dcache_compact_wmark ( ctx->gui_out->mem, gui_out->dcache, gui_out->mtu );
    ctx->gui_out->chunk  = ctx->gui_out->chunk0;
  }
  ctx->gui_bw = fd_gui_gossip_bw_join( fd_gui_gossip_bw_new( _gui_bw, ctx->gui_bw_seed ) );
  FD_TEST( ctx->gui_bw );

  fd_topo_link_t const * gossvf_out = &topo->links[ tile->out_link_id[ 0UL ] ];
  ctx->out->mem    = topo->workspaces[ topo->objs[ gossvf_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->out->chunk0 = fd_dcache_compact_chunk0( ctx->out->mem, gossvf_out->dcache );
  ctx->out->wmark  = fd_dcache_compact_wmark ( ctx->out->mem, gossvf_out->dcache, gossvf_out->mtu );
  ctx->out->chunk  = ctx->out->chunk0;

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  (void)tile;

  populate_sock_filter_policy_fd_gossvf_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_gossvf_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  (void)tile;

  if( FD_UNLIKELY( out_fds_cnt<2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  return out_cnt;
}

/* A stem iteration settles at most FD_GOSSVF_BATCH_MSG_MAX messages */
#define STEM_BURST (FD_GOSSVF_BATCH_MSG_MAX*(FD_GOSSIP_MESSAGE_MAX_CRDS+1UL))

#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_gossvf_tile_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_gossvf_tile_ctx_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_gossvf = {
  .name                     = "gossvf",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
