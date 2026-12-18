#include "fd_repair_sched.h"
#include "../metrics/generated/fd_metrics_repair.h"
#include "../../ballet/sha256/fd_sha256.h"

static inline int
timer_after( fd_repair_timer_t const * a,
             fd_repair_timer_t const * b ) {
  if( a->timeout != b->timeout ) return a->timeout > b->timeout;
  if( a->blk_idx != b->blk_idx ) return a->blk_idx > b->blk_idx;
  if( a->blk_gen != b->blk_gen ) return a->blk_gen > b->blk_gen;
  if( a->kind    != b->kind    ) return a->kind    > b->kind;
  return a->fec_idx > b->fec_idx;
}

#define PRQ_NAME             timeout_prq
#define PRQ_T                fd_repair_timer_t
#define PRQ_EXPLICIT_TIMEOUT 0
#define PRQ_AFTER(x,y)       timer_after( &(x), &(y) )
#include "../../util/tmpl/fd_prq.c"

#define POOL_NAME  pend_pool
#define POOL_T     fd_repair_pending_t
#define POOL_NEXT  pool_next
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME                           pend_map
#define MAP_ELE_T                          fd_repair_pending_t
#define MAP_KEY_T                          ulong
#define MAP_KEY                            key
#define MAP_IDX_T                          uint
#define MAP_NEXT                           map_next
#define MAP_PREV                           map_prev
#define MAP_MULTI                          1
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_MEMOIZE                        0
#define MAP_MOVE_TO_FRONT                  0
#define MAP_KEY_EQ(k0,k1)                  (*(k0) == *(k1))
#define MAP_KEY_HASH(key,seed)             fd_ulong_hash( (*(key)) ^ (seed) )
#include "../../util/tmpl/fd_map_chain.c"

#define DLIST_NAME  pend_dlist
#define DLIST_ELE_T fd_repair_pending_t
#define DLIST_IDX_T uint
#define DLIST_PREV  dlist_prev
#define DLIST_NEXT  dlist_next
#include "../../util/tmpl/fd_dlist.c"

#define FD_REPAIR_SCHED_MAGIC (0xF17EDA2C5C4ED002UL)

/* Key namespaces in pend_map (top 2 bits of 64-bit key):
   0 = normal shred FEC burst (WINDOW_INDEX / WINDOW_INDEX_FOR_BLOCK_ID)
   1 = metadata request (PARENT_AND_FEC_SET_COUNT / FEC_SET_ROOT)
   2 = non-normal shred request (HIGHEST_WINDOW_INDEX / ORPHAN) */
#define PEND_KEY_NS_SHRED   (0UL << 62)
#define PEND_KEY_NS_META    (1UL << 62)
#define PEND_KEY_NS_SPECIAL (2UL << 62)

struct fd_repair_sign_req {
  uint   req_id;          /* (gen << 16) | idx */
  uint   src_ip4;         /* network byte order */
  uint   dst_ip4;         /* network byte order */
  ushort dst_port_net;    /* network byte order */
  ushort gen;
  ushort msg_sz;
  uchar  sign_tile_idx;
  uchar  in_use;
  uchar  in_disp_q;
  uchar  is_pong;
  uchar  req_type_metric;
  long   queued_ns;
  uint   pool_next;
  uint   disp_prev;
  uint   disp_next;
  uchar  pong_token[ sizeof(fd_hash_t) ];
  uchar  wire_buf[ FD_REPAIR_SER_MAX ];
};
typedef struct fd_repair_sign_req fd_repair_sign_req_t;

#define POOL_NAME  sign_pool
#define POOL_T     fd_repair_sign_req_t
#define POOL_NEXT  pool_next
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

#define DLIST_NAME  sign_disp_dlist
#define DLIST_ELE_T fd_repair_sign_req_t
#define DLIST_IDX_T uint
#define DLIST_PREV  disp_prev
#define DLIST_NEXT  disp_next
#include "../../util/tmpl/fd_dlist.c"

FD_STATIC_ASSERT( FD_REPAIR_SIGN_RESERVE > FD_REPAIR_SIGN_PONG_RESERVE,          sign_reserve_gt_pong_reserve );
FD_STATIC_ASSERT( FD_REPAIR_SIGN_RESERVE - FD_REPAIR_SIGN_PONG_RESERVE >= 32UL,  sign_reserve_fits_32_shreds  );
FD_STATIC_ASSERT( FD_REPAIR_SIGN_PREIMAGE_MAX_SZ == 124UL,                       sign_preimage_max_sz         );
FD_STATIC_ASSERT( FD_REPAIR_PONG_SER_SZ == 132UL,                                sign_pong_ser_sz             );
FD_STATIC_ASSERT( FD_REPAIR_PING_DE_SZ == 132UL,                                 sign_ping_de_sz              );
FD_STATIC_ASSERT( sizeof(fd_ip4_udp_hdrs_t) == 42UL,                             sign_ip4_udp_hdrs_sz         );

struct __attribute__((aligned(FD_REPAIR_SCHED_ALIGN))) fd_repair_sched {
  ulong                     magic;
  ulong                     seed;
  ulong                     timer_per_role;
  ulong                     pend_max;
  ulong                     pend_chain_cnt;
  ulong                     sign_tile_cnt;
  ulong                     sign_tile_depth;
  ulong                     sign_max;
  ulong                     pong_reserve;
  ulong                     sign_free[ FD_REPAIR_SIGN_TILE_MAX ];

  int                       halt_signing;
  int                       report_events;
  ushort                    net_id;
  fd_pubkey_t               identity_pubkey;
  fd_ip4_udp_hdrs_t         tx_hdr;

  ulong                     ev_head;
  ulong                     ev_tail;

  long                      no_peer_until_ns;
  long                      no_staked_peer_until_ns;

  fd_repair_timer_t *       timeout_prq[ FD_REPAIR_SCHED_ROLE_CNT ];
  fd_repair_pending_t *     pend_pool;
  pend_map_t *              pend_map;
  pend_dlist_t *            pend_dlist;
  fd_repair_sign_req_t *    sign_pool;
  sign_disp_dlist_t *       sign_disp_q;
  fd_event_repair_request_t events[ FD_REPAIR_SCHED_EVENT_MAX ];

  fd_repair_sched_metrics_t metrics;
};

static inline long
safe_add_ns( long a,
             long b ) {
  if( b > 0L && a > LONG_MAX - b ) return LONG_MAX;
  if( b < 0L && a < LONG_MIN - b ) return LONG_MIN;
  return a + b;
}

static inline void
clear_no_peer_cooldown( fd_repair_sched_t * sched ) {
  sched->no_peer_until_ns        = 0L;
  sched->no_staked_peer_until_ns = 0L;
}

static inline ulong
make_pend_key_shred( ulong slot,
                     uint  fec_idx ) {
  return PEND_KEY_NS_SHRED | ((slot & 0xFFFFFFFFUL) << 16) | ((ulong)fec_idx & 0xFFFFUL);
}

static inline ulong
make_pend_key_meta( uchar kind,
                    uint  nonce ) {
  return PEND_KEY_NS_META | ((ulong)kind << 32) | (ulong)nonce;
}

static inline ulong
make_pend_key_special( uint rnonce ) {
  return PEND_KEY_NS_SPECIAL | (ulong)rnonce;
}

static inline uint
highest_next_shred_idx( uint  rcvd_fec_cnt,
                        ulong fec_blk_max ) {
  ulong max_shreds = fec_blk_max * FD_FEC_SHRED_CNT;
  if( FD_UNLIKELY( !max_shreds ) ) return 0U;
  ulong next_idx = (ulong)rcvd_fec_cnt * FD_FEC_SHRED_CNT;
  if( next_idx >= max_shreds ) next_idx = max_shreds - 1UL;
  return (uint)next_idx;
}

static inline uchar
timer_kind_to_metric_idx( uchar kind ) {
  static uchar const map[ 7 ] = {
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_IDX,
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_IDX,
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX,
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_ORPHAN_IDX,
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PARENT_FEC_SET_COUNT_IDX,
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_FEC_SET_ROOT_IDX,
    FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX,
  };
  return (kind < 7U) ? map[ kind ] : map[ 0 ];
}

static inline ushort
sign_gen_next( ushort gen ) {
  ushort next = (ushort)(gen + 1U);
  return next ? next : (ushort)1U;
}

static inline ulong
sign_frag_sig( uint req_id,
               int  sign_type ) {
  return ((ulong)req_id << 32) | (ulong)(uint)sign_type;
}

static inline ulong
pick_best_sign_tile( fd_repair_sched_t const * sched ) {
  ulong best_s = 0UL;
  for( ulong s=1UL; s<sched->sign_tile_cnt; s++ ) {
    if( sched->sign_free[ s ] > sched->sign_free[ best_s ] ) {
      best_s = s;
    }
  }
  return best_s;
}

static inline void
fill_sign_dispatch( fd_repair_sign_req_t const * req,
                    fd_repair_sign_dispatch_t *  out ) {
  out->sign_tile_idx = (ulong)req->sign_tile_idx;
  out->req_id        = req->req_id;
  if( req->is_pong ) {
    out->sign_type   = FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519;
    out->frag_sig    = sign_frag_sig( req->req_id, FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 );
    out->preimage_sz = FD_REPAIR_SIGN_PONG_PREIMAGE_SZ;
    fd_memcpy( out->preimage,        "SOLANA_PING_PONG", 16UL );
    fd_memcpy( out->preimage + 16UL, req->pong_token,    sizeof(fd_hash_t) );
  } else {
    out->sign_type   = FD_KEYGUARD_SIGN_TYPE_ED25519;
    out->frag_sig    = sign_frag_sig( req->req_id, FD_KEYGUARD_SIGN_TYPE_ED25519 );
    out->preimage_sz = fd_repair_req_sig_ser( req->wire_buf, (ulong)req->msg_sz, out->preimage );
  }
}

static inline fd_repair_sign_req_t *
sign_slot_acquire( fd_repair_sched_t * sched,
                   ulong               sign_tile_idx ) {
  if( FD_UNLIKELY( !sign_pool_free( sched->sign_pool ) || !sched->sign_free[ sign_tile_idx ] ) ) return NULL;

  uint                   idx = (uint)sign_pool_idx_acquire( sched->sign_pool );
  fd_repair_sign_req_t * req = &sched->sign_pool[ idx ];
  req->in_use        = 1U;
  req->in_disp_q     = 0U;
  req->sign_tile_idx = (uchar)sign_tile_idx;
  req->gen           = sign_gen_next( req->gen );
  req->req_id        = ((uint)req->gen << 16) | (idx & 0xFFFFU);
  sched->sign_free[ sign_tile_idx ]--;
  return req;
}

static inline void
sign_slot_release( fd_repair_sched_t * sched,
                   uint                idx ) {
  fd_repair_sign_req_t * req = &sched->sign_pool[ idx ];
  if( req->in_disp_q ) {
    sign_disp_dlist_idx_remove( sched->sign_disp_q, (ulong)idx, sched->sign_pool );
    req->in_disp_q = 0U;
  }
  ulong tile_idx = (ulong)req->sign_tile_idx;
  if( FD_LIKELY( tile_idx < sched->sign_tile_cnt && sched->sign_free[ tile_idx ] < sched->sign_tile_depth ) ) {
    sched->sign_free[ tile_idx ]++;
  }
  req->in_use = 0U;
  req->gen    = sign_gen_next( req->gen );
  req->req_id = 0U;
  sign_pool_idx_release( sched->sign_pool, (ulong)idx );
}

static inline void
push_request_event( fd_repair_sched_t *         sched,
                    fd_repair_strat_t const *   strat,
                    fd_repair_pending_t const * pend,
                    uint                        ev_shred_idx,
                    int                         outcome,
                    int                         ev_ban,
                    long                        res_ns ) {
  if( FD_LIKELY( !sched->report_events ) ) return;

  /* Drop oldest if caller has not drained the ring yet. */
  if( FD_UNLIKELY( sched->ev_tail - sched->ev_head >= FD_REPAIR_SCHED_EVENT_MAX ) ) {
    sched->ev_head++;
  }

  fd_event_repair_request_t * ev = &sched->events[ sched->ev_tail & (FD_REPAIR_SCHED_EVENT_MAX - 1UL) ];
  sched->ev_tail++;

  fd_memset( ev, 0, sizeof(*ev) );
  fd_memcpy( ev->peer_identity, pend->peer_pubkey.uc, 32UL );
  if( FD_LIKELY( pend->peer_ip4 ) ) {
    ev->peer_ip[ 10 ] = 0xFFU;
    ev->peer_ip[ 11 ] = 0xFFU;
    fd_memcpy( ev->peer_ip + 12UL, &pend->peer_ip4, 4UL );
  }
  ev->peer_port = fd_ushort_bswap( pend->peer_port_net );
  ev->peer_rank = strat ? fd_repair_strat_peer_rank( strat, &pend->peer_pubkey ) : FD_REPAIR_STRAT_RANK_UNSTAKED;
  ev->type      = (int)pend->kind;
  ev->slot      = pend->slot;
  fd_memcpy( ev->block_id, pend->block_id.uc, 32UL );
  ev->shred_idx = ev_shred_idx;
  ev->req_time  = (pend->req_ts > 0L) ? (ulong)pend->req_ts : 0UL;
  ev->res_time  = (res_ns > 0L) ? (ulong)res_ns : 0UL;
  ev->outcome   = outcome;
  ev->ban       = ev_ban;
  ev->attempt   = pend->attempt;
  ev->pick      = (int)pend->pick_mode;
  ev->role      = (int)pend->role + 1; /* FD_EVENT_REPAIR_REQUEST_ROLE_* is 1..3 */
}

static inline void
emit_mask_events( fd_repair_sched_t *         sched,
                  fd_repair_strat_t const *   strat,
                  fd_repair_pending_t const * pend,
                  int                         outcome,
                  int                         ev_ban,
                  long                        res_ns ) {
  if( FD_LIKELY( !sched->report_events ) ) return;
  int is_window = (pend->kind == FD_REPAIR_TIMER_WINDOW_INDEX ||
                   pend->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);
  uint m = pend->mask;
  while( m ) {
    uint bit          = (uint)__builtin_ctz( m );
    uint ev_shred_idx = is_window ? (pend->fec_idx * (uint)FD_FEC_SHRED_CNT + bit) : pend->shred_idx;
    push_request_event( sched, strat, pend, ev_shred_idx, outcome, ev_ban, res_ns );
    m &= (m - 1U);
  }
}

static void
release_pending_entry( fd_repair_sched_t * sched,
                       uint                pend_idx ) {
  fd_repair_pending_t * pend = &sched->pend_pool[ pend_idx ];
  pend_map_idx_remove_fast( sched->pend_map, (ulong)pend_idx, sched->pend_pool );
  pend_dlist_idx_remove( sched->pend_dlist, (ulong)pend_idx, sched->pend_pool );
  pend->in_use = 0U;
  pend_pool_idx_release( sched->pend_pool, (ulong)pend_idx );
}

static void
evict_oldest_pending( fd_repair_sched_t * sched,
                      fd_repair_strat_t * strat ) {
  if( FD_UNLIKELY( pend_dlist_is_empty( sched->pend_dlist, sched->pend_pool ) ) ) return;
  uint                  head_idx = (uint)pend_dlist_idx_peek_head( sched->pend_dlist, sched->pend_pool );
  fd_repair_pending_t * head     = &sched->pend_pool[ head_idx ];
  if( !head->answered ) {
    if( strat ) (void)fd_repair_strat_request_failed( strat, &head->peer_pubkey, 0L );
    clear_no_peer_cooldown( sched );
  }
  emit_mask_events( sched, strat, head, FD_EVENT_REPAIR_REQUEST_OUTCOME_EVICTED, FD_EVENT_REPAIR_REQUEST_BAN_NONE, 0L );
  release_pending_entry( sched, head_idx );
}

static inline void
clear_timer_enq_flag( fd_repair_t const * repair,
                      fd_repair_blk_t *   blk,
                      uchar               kind,
                      uint                fec_idx ) {
  switch( kind ) {
  case FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT:
    blk->meta_req = 0U;
    break;
  case FD_REPAIR_TIMER_ORPHAN:
    blk->orphan_req = 0U;
    break;
  case FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX:
    blk->highest_req = 0U;
    break;
  case FD_REPAIR_TIMER_FEC_SET_ROOT:
    if( fec_idx < (uint)repair->fec_blk_max ) fd_repair_blk_root_req_clear( blk, fec_idx );
    break;
  case FD_REPAIR_TIMER_WINDOW_INDEX:
  case FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID:
    if( fec_idx < (uint)repair->fec_blk_max ) fd_repair_blk_shred_req_clear( blk, fec_idx );
    break;
  default:
    break;
  }
}

static inline int
is_timer_enq_flag_set( fd_repair_t const *     repair,
                       fd_repair_blk_t const * blk,
                       uchar                   kind,
                       uint                    fec_idx ) {
  switch( kind ) {
  case FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT:
    return (int)blk->meta_req;
  case FD_REPAIR_TIMER_ORPHAN:
    return (int)blk->orphan_req;
  case FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX:
    return (int)blk->highest_req;
  case FD_REPAIR_TIMER_FEC_SET_ROOT:
    return (fec_idx < (uint)repair->fec_blk_max) ? fd_repair_blk_root_req_test( blk, fec_idx ) : 0;
  case FD_REPAIR_TIMER_WINDOW_INDEX:
  case FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID:
    return (fec_idx < (uint)repair->fec_blk_max) ? fd_repair_blk_shred_req_test( blk, fec_idx ) : 0;
  default:
    return 0;
  }
}

static int
try_enqueue_timer( fd_repair_sched_t * sched,
                   uchar               role,
                   uchar               kind,
                   uint                blk_idx,
                   uint                blk_gen,
                   uint                fec_idx,
                   long                due_ns ) {
  if( FD_UNLIKELY( role >= FD_REPAIR_SCHED_ROLE_CNT ) ) return 0;
  fd_repair_timer_t * prq = sched->timeout_prq[ role ];
  if( FD_UNLIKELY( timeout_prq_cnt( prq ) >= sched->timer_per_role ) ) return 0;

  fd_repair_timer_t ev = {
    .timeout        = due_ns,
    .blk_idx        = blk_idx,
    .blk_gen        = blk_gen,
    .fec_idx        = fec_idx,
    .last_rcvd_mask = 0U,
    .last_peer      = FD_REPAIR_SCHED_PEER_NULL,
    .kind           = kind,
    .role           = role,
    .attempt        = 0U,
    .stuck_cnt      = 0U,
    ._pad           = 0U,
  };
  timeout_prq_insert( prq, &ev );
  return 1;
}

static void
repush_or_drop_timer( fd_repair_sched_t *       sched,
                      fd_repair_t *             repair,
                      fd_repair_blk_t *         blk,
                      fd_repair_timer_t const * t ) {
  if( FD_LIKELY( t->role < FD_REPAIR_SCHED_ROLE_CNT &&
                 timeout_prq_cnt( sched->timeout_prq[ t->role ] ) < sched->timer_per_role ) ) {
    timeout_prq_insert( sched->timeout_prq[ t->role ], t );
    return;
  }
  sched->metrics.timeout_queue_full_dropped++;
  clear_timer_enq_flag( repair, blk, t->kind, t->fec_idx );
  if( t->kind == FD_REPAIR_TIMER_FEC_SET_ROOT ||
      t->kind == FD_REPAIR_TIMER_WINDOW_INDEX ||
      t->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID ) {
    blk->wait_fec_cnt = fd_uint_min( blk->wait_fec_cnt, t->fec_idx );
  }
  (void)fd_repair_blk_treap_insert( repair, blk );
}

static inline int
is_zero32( uchar const b[ static 32 ] ) {
  static uchar const z[ 32 ] = {0};
  return fd_memeq( b, z, 32UL );
}

static inline int
blk_is_orphan_root( fd_repair_t const *     repair,
                    fd_repair_blk_t const * blk ) {
  uint null_blk = (uint)fd_repair_blk_pool_idx_null( repair->blk_pool );
  if( blk->parent == null_blk ) return 1;
  fd_repair_blk_t const * parent = &repair->blk_pool[ blk->parent ];
  return parent != repair->root_blk && parent->parent_slot == ULONG_MAX;
}

static inline long
sample_rtt_ns( long rx_ns,
               long req_ts ) {
  if( rx_ns <= 0L || req_ts <= 0L ) return -1L;
  return fd_long_max( fd_repair_strat_dt_ns( rx_ns, req_ts ), 1L );
}

static inline long
slot_eager_ns( fd_repair_strat_t const *        strat,
               fd_multi_epoch_leaders_t const * opt_mleaders,
               ulong                            slot ) {
  if( FD_UNLIKELY( !strat ) ) return FD_REPAIR_STRAT_EAGER_MAX_NS;
  fd_pubkey_t const * leader = opt_mleaders ? fd_multi_epoch_leaders_get_leader_for_slot( opt_mleaders, slot ) : NULL;
  return fd_repair_strat_eager_ns( strat, leader );
}

/* Lifecycle **********************************************************/

FD_FN_CONST ulong
fd_repair_sched_align( void ) {
  return FD_REPAIR_SCHED_ALIGN;
}

FD_FN_PURE ulong
fd_repair_sched_footprint( ulong timer_per_role,
                           ulong pend_max,
                           ulong sign_tile_cnt,
                           ulong sign_tile_depth ) {
  if( FD_UNLIKELY( !timer_per_role || timer_per_role >= (ulong)UINT_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !pend_max || pend_max >= (ulong)UINT_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !sign_tile_cnt || sign_tile_cnt > FD_REPAIR_SIGN_TILE_MAX || !sign_tile_depth ) ) return 0UL;
  if( FD_UNLIKELY( sign_tile_depth > FD_REPAIR_SIGN_MAX_CAP / sign_tile_cnt ) ) return 0UL;

  ulong sign_max       = sign_tile_cnt * sign_tile_depth;
  ulong pend_chain_cnt = pend_map_chain_cnt_est( pend_max );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_repair_sched_t),    sizeof(fd_repair_sched_t) );
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    l = FD_LAYOUT_APPEND( l, timeout_prq_align(), timeout_prq_footprint( timer_per_role ) );
  }
  l = FD_LAYOUT_APPEND( l, pend_pool_align(),       pend_pool_footprint( pend_max ) );
  l = FD_LAYOUT_APPEND( l, pend_map_align(),        pend_map_footprint( pend_chain_cnt ) );
  l = FD_LAYOUT_APPEND( l, pend_dlist_align(),      pend_dlist_footprint() );
  l = FD_LAYOUT_APPEND( l, sign_pool_align(),       sign_pool_footprint( sign_max ) );
  l = FD_LAYOUT_APPEND( l, sign_disp_dlist_align(), sign_disp_dlist_footprint() );
  return FD_LAYOUT_FINI( l, fd_repair_sched_align() );
}

void *
fd_repair_sched_new( void *              shmem,
                     ulong               timer_per_role,
                     ulong               pend_max,
                     ulong               sign_tile_cnt,
                     ulong               sign_tile_depth,
                     fd_pubkey_t const * identity_pubkey,
                     ushort              src_port_host,
                     ulong               seed ) {
  if( FD_UNLIKELY( !shmem || !fd_ulong_is_aligned( (ulong)shmem, fd_repair_sched_align() ) ) ) {
    FD_LOG_WARNING(( "invalid shmem" ));
    return NULL;
  }
  if( FD_UNLIKELY( !identity_pubkey ) ) {
    FD_LOG_WARNING(( "NULL identity_pubkey" ));
    return NULL;
  }
  ulong footprint = fd_repair_sched_footprint( timer_per_role, pend_max, sign_tile_cnt, sign_tile_depth );
  if( FD_UNLIKELY( !footprint ) ) {
    FD_LOG_WARNING(( "invalid footprint args (timer=%lu pend=%lu tiles=%lu depth=%lu)",
                     timer_per_role, pend_max, sign_tile_cnt, sign_tile_depth ));
    return NULL;
  }

  fd_memset( shmem, 0, footprint );

  ulong sign_max       = sign_tile_cnt * sign_tile_depth;
  ulong pend_chain_cnt = pend_map_chain_cnt_est( pend_max );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_repair_sched_t * sched = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_sched_t), sizeof(fd_repair_sched_t) );
  void * prq_mem[ FD_REPAIR_SCHED_ROLE_CNT ];
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    prq_mem[ r ] = FD_SCRATCH_ALLOC_APPEND( l, timeout_prq_align(), timeout_prq_footprint( timer_per_role ) );
  }
  void * pend_pool_mem  = FD_SCRATCH_ALLOC_APPEND( l, pend_pool_align(),       pend_pool_footprint( pend_max ) );
  void * pend_map_mem   = FD_SCRATCH_ALLOC_APPEND( l, pend_map_align(),        pend_map_footprint( pend_chain_cnt ) );
  void * pend_dlist_mem = FD_SCRATCH_ALLOC_APPEND( l, pend_dlist_align(),      pend_dlist_footprint() );
  void * sign_pool_mem  = FD_SCRATCH_ALLOC_APPEND( l, sign_pool_align(),       sign_pool_footprint( sign_max ) );
  void * sign_disp_mem  = FD_SCRATCH_ALLOC_APPEND( l, sign_disp_dlist_align(), sign_disp_dlist_footprint() );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( l, fd_repair_sched_align() ) == (ulong)shmem + footprint );

  sched->seed            = seed;
  sched->timer_per_role  = timer_per_role;
  sched->pend_max        = pend_max;
  sched->pend_chain_cnt  = pend_chain_cnt;
  sched->sign_tile_cnt   = sign_tile_cnt;
  sched->sign_tile_depth = sign_tile_depth;
  sched->sign_max        = sign_max;
  sched->pong_reserve    = (sign_max >= FD_REPAIR_SIGN_RESERVE) ? FD_REPAIR_SIGN_PONG_RESERVE : 0UL;
  for( ulong s=0UL; s<sign_tile_cnt; s++ ) {
    sched->sign_free[ s ] = sign_tile_depth;
  }
  sched->identity_pubkey         = *identity_pubkey;
  sched->no_peer_until_ns        = 0L;
  sched->no_staked_peer_until_ns = 0L;
  fd_ip4_udp_hdr_init( &sched->tx_hdr, FD_REPAIR_SER_MAX, 0U, src_port_host );

  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    if( FD_UNLIKELY( !timeout_prq_new( prq_mem[ r ], timer_per_role ) ) ) return NULL;
  }
  if( FD_UNLIKELY( !pend_pool_new      ( pend_pool_mem,  pend_max       ) ) ) return NULL;
  if( FD_UNLIKELY( !pend_map_new       ( pend_map_mem,   pend_chain_cnt, seed ) ) ) return NULL;
  if( FD_UNLIKELY( !pend_dlist_new     ( pend_dlist_mem                 ) ) ) return NULL;
  if( FD_UNLIKELY( !sign_pool_new      ( sign_pool_mem,  sign_max       ) ) ) return NULL;
  if( FD_UNLIKELY( !sign_disp_dlist_new( sign_disp_mem                  ) ) ) return NULL;

  if( FD_UNLIKELY( !fd_histf_new( &sched->metrics.response_latency_nanos,
                                  FD_METRICS_HISTOGRAM_REPAIR_RESPONSE_LATENCY_NANOS_MIN,
                                  FD_METRICS_HISTOGRAM_REPAIR_RESPONSE_LATENCY_NANOS_MAX ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_histf_new( &sched->metrics.retry_delay_nanos,
                                  FD_METRICS_HISTOGRAM_REPAIR_RETRY_DELAY_NANOS_MIN,
                                  FD_METRICS_HISTOGRAM_REPAIR_RETRY_DELAY_NANOS_MAX ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_histf_new( &sched->metrics.escape_peer_hedge_delay_nanos,
                                  FD_METRICS_HISTOGRAM_REPAIR_ESCAPE_PEER_HEDGE_DELAY_NANOS_MIN,
                                  FD_METRICS_HISTOGRAM_REPAIR_ESCAPE_PEER_HEDGE_DELAY_NANOS_MAX ) ) ) return NULL;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( sched->magic ) = FD_REPAIR_SCHED_MAGIC;
  FD_COMPILER_MFENCE();
  return shmem;
}

fd_repair_sched_t *
fd_repair_sched_join( void * shsched ) {
  if( FD_UNLIKELY( !shsched || !fd_ulong_is_aligned( (ulong)shsched, fd_repair_sched_align() ) ) ) {
    FD_LOG_WARNING(( "invalid shsched" ));
    return NULL;
  }
  fd_repair_sched_t * sched = (fd_repair_sched_t *)shsched;
  if( FD_UNLIKELY( sched->magic != FD_REPAIR_SCHED_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  FD_SCRATCH_ALLOC_INIT( l, shsched );
  (void)FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_sched_t), sizeof(fd_repair_sched_t) );
  void * prq_mem[ FD_REPAIR_SCHED_ROLE_CNT ];
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    prq_mem[ r ] = FD_SCRATCH_ALLOC_APPEND( l, timeout_prq_align(), timeout_prq_footprint( sched->timer_per_role ) );
  }
  void * pend_pool_mem  = FD_SCRATCH_ALLOC_APPEND( l, pend_pool_align(),       pend_pool_footprint( sched->pend_max ) );
  void * pend_map_mem   = FD_SCRATCH_ALLOC_APPEND( l, pend_map_align(),        pend_map_footprint( sched->pend_chain_cnt ) );
  void * pend_dlist_mem = FD_SCRATCH_ALLOC_APPEND( l, pend_dlist_align(),      pend_dlist_footprint() );
  void * sign_pool_mem  = FD_SCRATCH_ALLOC_APPEND( l, sign_pool_align(),       sign_pool_footprint( sched->sign_max ) );
  void * sign_disp_mem  = FD_SCRATCH_ALLOC_APPEND( l, sign_disp_dlist_align(), sign_disp_dlist_footprint() );
  FD_SCRATCH_ALLOC_FINI( l, fd_repair_sched_align() );

  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    sched->timeout_prq[ r ] = timeout_prq_join( prq_mem[ r ] );
    if( FD_UNLIKELY( !sched->timeout_prq[ r ] ) ) return NULL;
  }
  sched->pend_pool   = pend_pool_join      ( pend_pool_mem  );
  sched->pend_map    = pend_map_join       ( pend_map_mem   );
  sched->pend_dlist  = pend_dlist_join     ( pend_dlist_mem );
  sched->sign_pool   = sign_pool_join      ( sign_pool_mem  );
  sched->sign_disp_q = sign_disp_dlist_join( sign_disp_mem  );
  if( FD_UNLIKELY( !sched->pend_pool || !sched->pend_map || !sched->pend_dlist ||
                   !sched->sign_pool || !sched->sign_disp_q ) ) return NULL;

  return sched;
}

void *
fd_repair_sched_leave( fd_repair_sched_t * sched ) {
  if( FD_UNLIKELY( !sched ) ) return NULL;
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    if( sched->timeout_prq[ r ] ) timeout_prq_leave( sched->timeout_prq[ r ] );
  }
  if( sched->pend_pool   ) pend_pool_leave      ( sched->pend_pool   );
  if( sched->pend_map    ) pend_map_leave       ( sched->pend_map    );
  if( sched->pend_dlist  ) pend_dlist_leave     ( sched->pend_dlist  );
  if( sched->sign_pool   ) sign_pool_leave      ( sched->sign_pool   );
  if( sched->sign_disp_q ) sign_disp_dlist_leave( sched->sign_disp_q );
  return (void *)sched;
}

void *
fd_repair_sched_delete( void * shsched ) {
  if( FD_UNLIKELY( !shsched || !fd_ulong_is_aligned( (ulong)shsched, fd_repair_sched_align() ) ) ) return NULL;
  fd_repair_sched_t * sched = (fd_repair_sched_t *)shsched;
  if( FD_UNLIKELY( sched->magic != FD_REPAIR_SCHED_MAGIC ) ) return NULL;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( sched->magic ) = 0UL;
  FD_COMPILER_MFENCE();
  return shsched;
}

void
fd_repair_sched_set_report_events( fd_repair_sched_t * sched,
                                   int                 report_events ) {
  sched->report_events = report_events ? 1 : 0;
}

/* Output queues & Sign / Keyguard Choke Point ************************/

int
fd_repair_sched_pop_sign( fd_repair_sched_t *         sched,
                          fd_repair_sign_dispatch_t * out_disp ) {
  if( sign_disp_dlist_is_empty( sched->sign_disp_q, sched->sign_pool ) ) return 0;
  uint                   head = (uint)sign_disp_dlist_idx_pop_head( sched->sign_disp_q, sched->sign_pool );
  fd_repair_sign_req_t * req  = &sched->sign_pool[ head ];
  req->in_disp_q = 0U;
  fill_sign_dispatch( req, out_disp );
  return 1;
}

int
fd_repair_sched_pop_event( fd_repair_sched_t *         sched,
                           fd_event_repair_request_t * out_ev ) {
  if( sched->ev_head == sched->ev_tail ) return 0;
  *out_ev = sched->events[ sched->ev_head & (FD_REPAIR_SCHED_EVENT_MAX - 1UL) ];
  sched->ev_head++;
  return 1;
}

FD_FN_CONST uint
fd_repair_sched_tag_to_metric_idx( uint tag ) {
  switch( tag ) {
  case FD_REPAIR_SERDE_TAG_PONG:                      return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX;
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX:              return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_IDX;
  case FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX:      return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX;
  case FD_REPAIR_SERDE_TAG_ORPHAN:                    return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_ORPHAN_IDX;
  case FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT:  return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PARENT_FEC_SET_COUNT_IDX;
  case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT:              return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_FEC_SET_ROOT_IDX;
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID: return FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX;
  default:                                            return UINT_MAX;
  }
}

FD_FN_CONST ulong
fd_repair_sched_req_expected_wire_sz( uint tag ) {
  switch( tag ) {
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX:              return FD_REPAIR_WINDOW_INDEX_SER_SZ;
  case FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX:      return FD_REPAIR_HIGHEST_WINDOW_INDEX_SER_SZ;
  case FD_REPAIR_SERDE_TAG_ORPHAN:                    return FD_REPAIR_ORPHAN_SER_SZ;
  case FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT:  return FD_REPAIR_PARENT_AND_FEC_SET_COUNT_SER_SZ;
  case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT:              return FD_REPAIR_FEC_SET_ROOT_SER_SZ;
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID: return FD_REPAIR_WINDOW_INDEX_FOR_BLOCK_ID_SER_SZ;
  default:                                            return 0UL;
  }
}

int
fd_repair_sched_submit_req( fd_repair_sched_t *         sched,
                            uchar const *               wire_buf,
                            ulong                       wire_sz,
                            uint                        dst_ip4,
                            ushort                      dst_port_net,
                            long                        now_ns,
                            fd_repair_sign_dispatch_t * opt_out_disp ) {
  if( FD_UNLIKELY( !sched || !wire_buf ) ) return FD_REPAIR_SIGN_ERR_INVALID;
  if( FD_UNLIKELY( sched->halt_signing ) ) return FD_REPAIR_SIGN_ERR_HALTED;
  if( FD_UNLIKELY( wire_sz < sizeof(uint) ) ) return FD_REPAIR_SIGN_ERR_INVALID;

  uint  tag         = FD_LOAD( uint, wire_buf );
  ulong expected_sz = fd_repair_sched_req_expected_wire_sz( tag );
  uint  metric_idx  = fd_repair_sched_tag_to_metric_idx( tag );
  if( FD_UNLIKELY( !expected_sz || wire_sz != expected_sz || metric_idx == UINT_MAX ) ) {
    return FD_REPAIR_SIGN_ERR_INVALID;
  }

  /* Strict keyguard choke point mirroring fd_keyguard_authorize_repair. */
  uchar preimage[ FD_REPAIR_SIGN_PREIMAGE_MAX_SZ ];
  ulong preimage_sz = fd_repair_req_sig_ser( wire_buf, wire_sz, preimage );
  if( FD_UNLIKELY( preimage_sz < FD_REPAIR_SIGN_PREIMAGE_MIN_SZ ||
                   preimage_sz > FD_REPAIR_SIGN_PREIMAGE_MAX_SZ ||
                   FD_LOAD( uint, preimage ) != tag ||
                   !fd_memeq( preimage + sizeof(uint), sched->identity_pubkey.uc, sizeof(fd_pubkey_t) ) ) ) {
    return FD_REPAIR_SIGN_ERR_INVALID;
  }

  if( FD_UNLIKELY( fd_repair_sched_sign_free( sched ) <= sched->pong_reserve ) ) {
    return FD_REPAIR_SIGN_ERR_FULL;
  }

  ulong                  best_s = pick_best_sign_tile( sched );
  fd_repair_sign_req_t * req    = sign_slot_acquire( sched, best_s );
  if( FD_UNLIKELY( !req ) ) return FD_REPAIR_SIGN_ERR_FULL;

  req->src_ip4         = 0U;
  req->dst_ip4         = dst_ip4;
  req->dst_port_net    = dst_port_net;
  req->msg_sz          = (ushort)wire_sz;
  req->is_pong         = 0U;
  req->req_type_metric = (uchar)metric_idx;
  req->queued_ns       = now_ns;
  fd_memcpy( req->wire_buf, wire_buf, wire_sz );
  fd_memset( req->wire_buf + FD_REPAIR_SIGN_REQ_SIG_OFF, 0, FD_ED25519_SIG_SZ );

  if( opt_out_disp ) {
    opt_out_disp->sign_tile_idx = best_s;
    opt_out_disp->sign_type     = FD_KEYGUARD_SIGN_TYPE_ED25519;
    opt_out_disp->req_id        = req->req_id;
    opt_out_disp->frag_sig      = sign_frag_sig( req->req_id, FD_KEYGUARD_SIGN_TYPE_ED25519 );
    opt_out_disp->preimage_sz   = preimage_sz;
    fd_memcpy( opt_out_disp->preimage, preimage, preimage_sz );
  } else {
    req->in_disp_q = 1U;
    sign_disp_dlist_idx_push_tail( sched->sign_disp_q, (ulong)(req->req_id & 0xFFFFU), sched->sign_pool );
  }
  return FD_REPAIR_SIGN_OK;
}

int
fd_repair_sched_submit_pong( fd_repair_sched_t *         sched,
                             fd_hash_t const *           token,
                             uint                        src_ip4,
                             uint                        dst_ip4,
                             ushort                      dst_port_net,
                             long                        now_ns,
                             fd_repair_sign_dispatch_t * opt_out_disp ) {
  if( FD_UNLIKELY( !sched || !token ) ) return FD_REPAIR_SIGN_ERR_INVALID;
  if( FD_UNLIKELY( sched->halt_signing ) ) return FD_REPAIR_SIGN_ERR_HALTED;
  if( FD_UNLIKELY( !fd_repair_sched_sign_free( sched ) ) ) return FD_REPAIR_SIGN_ERR_FULL;

  ulong                  best_s = pick_best_sign_tile( sched );
  fd_repair_sign_req_t * req    = sign_slot_acquire( sched, best_s );
  if( FD_UNLIKELY( !req ) ) return FD_REPAIR_SIGN_ERR_FULL;

  uchar preimage[ FD_REPAIR_SIGN_PONG_PREIMAGE_SZ ];
  fd_memcpy( preimage,        "SOLANA_PING_PONG", 16UL );
  fd_memcpy( preimage + 16UL, token->uc,          sizeof(fd_hash_t) );
  fd_memcpy( req->pong_token, token->uc,          sizeof(fd_hash_t) );

  fd_repair_pong_t pong;
  fd_sha256_hash( preimage, FD_REPAIR_SIGN_PONG_PREIMAGE_SZ, pong.hash.uc );

  fd_ed25519_sig_t zero_sig = {0};
  ulong wire_sz = fd_repair_pong_ser( &pong, zero_sig, &sched->identity_pubkey, req->wire_buf );
  FD_TEST( wire_sz == FD_REPAIR_PONG_SER_SZ );

  req->src_ip4         = src_ip4;
  req->dst_ip4         = dst_ip4;
  req->dst_port_net    = dst_port_net;
  req->msg_sz          = (ushort)wire_sz;
  req->is_pong         = 1U;
  req->req_type_metric = (uchar)FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX;
  req->queued_ns       = now_ns;

  sched->metrics.request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX ]++;

  if( opt_out_disp ) {
    opt_out_disp->sign_tile_idx = best_s;
    opt_out_disp->sign_type     = FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519;
    opt_out_disp->req_id        = req->req_id;
    opt_out_disp->frag_sig      = sign_frag_sig( req->req_id, FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 );
    opt_out_disp->preimage_sz   = FD_REPAIR_SIGN_PONG_PREIMAGE_SZ;
    fd_memcpy( opt_out_disp->preimage, preimage, FD_REPAIR_SIGN_PONG_PREIMAGE_SZ );
  } else {
    req->in_disp_q = 1U;
    sign_disp_dlist_idx_push_tail( sched->sign_disp_q, (ulong)(req->req_id & 0xFFFFU), sched->sign_pool );
  }
  return FD_REPAIR_SIGN_OK;
}

ulong
fd_repair_sched_frame_tx( fd_repair_sched_t * sched,
                          uint                src_ip4,
                          uint                dst_ip4,
                          ushort              dst_port_net,
                          uchar const *       payload,
                          ulong               payload_sz,
                          uchar *             pkt_out,
                          ulong               pkt_out_max,
                          ulong *             opt_out_netmux_sig ) {
  if( FD_UNLIKELY( !sched || !payload || !pkt_out || !payload_sz || payload_sz > FD_REPAIR_SER_MAX ) ) {
    return 0UL;
  }

  ulong pkt_sz = sizeof(fd_ip4_udp_hdrs_t) + payload_sz;
  if( FD_UNLIKELY( pkt_out_max < pkt_sz ) ) return 0UL;

  fd_ip4_udp_hdrs_t hdr = sched->tx_hdr;
  hdr.ip4->saddr       = src_ip4;
  hdr.ip4->daddr       = dst_ip4;
  hdr.ip4->net_id      = fd_ushort_bswap( sched->net_id++ );
  hdr.ip4->net_tot_len = fd_ushort_bswap( (ushort)(payload_sz + sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t)) );
  hdr.ip4->check       = 0U;
  hdr.ip4->check       = fd_ip4_hdr_check_fast( hdr.ip4 );

  hdr.udp->net_dport   = dst_port_net;
  hdr.udp->net_len     = fd_ushort_bswap( (ushort)(payload_sz + sizeof(fd_udp_hdr_t)) );
  hdr.udp->check       = 0U;

  fd_memcpy( pkt_out,                             &hdr,    sizeof(fd_ip4_udp_hdrs_t) );
  fd_memcpy( pkt_out + sizeof(fd_ip4_udp_hdrs_t), payload, payload_sz );

  if( opt_out_netmux_sig ) {
    *opt_out_netmux_sig = fd_disco_netmux_sig( dst_ip4, dst_port_net, dst_ip4, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) );
  }
  return pkt_sz;
}

int
fd_repair_sched_complete_sign( fd_repair_sched_t *   sched,
                               ulong                 sign_tile_idx,
                               ulong                 frag_sig,
                               uchar const *         ed25519_sig,
                               ulong                 ed25519_sig_sz,
                               uchar *               pkt_out,
                               ulong                 pkt_out_max,
                               fd_repair_sign_tx_t * out_tx ) {
  if( FD_UNLIKELY( !sched || !ed25519_sig || !pkt_out || !out_tx ) ) return FD_REPAIR_SIGN_ERR_INVALID;
  if( FD_UNLIKELY( ed25519_sig_sz != FD_ED25519_SIG_SZ ) ) {
    sched->metrics.stale_sign_resp++;
    return FD_REPAIR_SIGN_ERR_INVALID;
  }

  uint   req_id    = (uint)(frag_sig >> 32);
  int    sign_type = (int)(uint)(frag_sig & 0xFFFFFFFFUL);
  uint   idx       = req_id & 0xFFFFU;
  ushort gen       = (ushort)(req_id >> 16);

  if( FD_UNLIKELY( (ulong)idx >= sched->sign_max ) ) {
    sched->metrics.stale_sign_resp++;
    return FD_REPAIR_SIGN_ERR_STALE;
  }

  fd_repair_sign_req_t * req = &sched->sign_pool[ idx ];
  int expected_type = req->is_pong ? FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 : FD_KEYGUARD_SIGN_TYPE_ED25519;
  if( FD_UNLIKELY( !req->in_use ||
                   req->in_disp_q ||
                   req->gen != gen ||
                   req->req_id != req_id ||
                   sign_type != expected_type ||
                   (sign_tile_idx != ULONG_MAX && (ulong)req->sign_tile_idx != sign_tile_idx) ) ) {
    sched->metrics.stale_sign_resp++;
    return FD_REPAIR_SIGN_ERR_STALE;
  }

  ulong wire_sz = (ulong)req->msg_sz;
  if( FD_UNLIKELY( wire_sz > FD_REPAIR_SER_MAX || pkt_out_max < sizeof(fd_ip4_udp_hdrs_t) + wire_sz ) ) {
    return FD_REPAIR_SIGN_ERR_INVALID;
  }

  ulong sig_off = req->is_pong ? FD_REPAIR_SIGN_PONG_SIG_OFF : FD_REPAIR_SIGN_REQ_SIG_OFF;
  fd_memcpy( req->wire_buf + sig_off, ed25519_sig, FD_ED25519_SIG_SZ );

  ulong netmux_sig = 0UL;
  ulong pkt_sz     = fd_repair_sched_frame_tx( sched, req->src_ip4, req->dst_ip4, req->dst_port_net,
                                               req->wire_buf, wire_sz, pkt_out, pkt_out_max, &netmux_sig );
  if( FD_UNLIKELY( !pkt_sz ) ) return FD_REPAIR_SIGN_ERR_INVALID;

  out_tx->pkt_sz          = pkt_sz;
  out_tx->payload_sz      = wire_sz;
  out_tx->netmux_sig      = netmux_sig;
  out_tx->src_ip4         = req->src_ip4;
  out_tx->dst_ip4         = req->dst_ip4;
  out_tx->dst_port_net    = req->dst_port_net;
  out_tx->is_pong         = req->is_pong;
  out_tx->req_type_metric = req->req_type_metric;
  out_tx->queued_ns       = req->queued_ns;

  sign_slot_release( sched, idx );
  sched->metrics.pkt_tx++;
  return FD_REPAIR_SIGN_OK;
}

int
fd_repair_sched_poll_keyswitch( fd_repair_sched_t * sched,
                                fd_keyswitch_t *    ks,
                                fd_repair_strat_t * opt_strat ) {
  if( FD_UNLIKELY( !sched || !ks ) ) return FD_REPAIR_KEYSWITCH_NONE;

  ulong state = fd_keyswitch_state_query( ks );
  if( FD_UNLIKELY( state == FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_TEST( sched->halt_signing );
    fd_memcpy( sched->identity_pubkey.uc, ks->bytes, sizeof(fd_pubkey_t) );
    sched->halt_signing = 0;
    if( opt_strat ) {
      fd_repair_strat_set_identity( opt_strat, &sched->identity_pubkey );
      fd_repair_strat_rewarm_pings( opt_strat );
    }
    fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_COMPLETED );
    return FD_REPAIR_KEYSWITCH_UNHALTED;
  }

  if( FD_UNLIKELY( state == FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    if( !sched->halt_signing ) {
      sched->halt_signing = 1;
      sched->metrics.signing_halted++;
    }
    if( FD_LIKELY( !sign_pool_used( sched->sign_pool ) ) ) {
      fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_COMPLETED );
      return FD_REPAIR_KEYSWITCH_HALT_COMPLETED;
    }
    return FD_REPAIR_KEYSWITCH_HALTED;
  }

  return FD_REPAIR_KEYSWITCH_NONE;
}

/* RX Wire Parsing & Tag-0 132B Disambiguation ************************/

int
fd_repair_rx_parse_payload( uchar const *        payload,
                            ulong                payload_sz,
                            fd_repair_rx_msg_t * out ) {
  if( FD_UNLIKELY( !payload || !out || payload_sz < sizeof(uint) ) ) {
    return FD_REPAIR_RX_ERR_MALFORMED_META;
  }

  out->payload_sz = payload_sz;
  uint tag = FD_LOAD( uint, payload );

  /* Tag-0 disambiguation: PING is always 132B, whereas PARENT_FEC_SET_COUNT_RES
     is 60 + 20*k bytes (never 132B).  Every decoder must consume payload_sz. */
  if( tag == FD_REPAIR_SERDE_TAG_PING && payload_sz == FD_REPAIR_PING_DE_SZ ) {
    if( FD_UNLIKELY( fd_repair_ping_de( payload, payload_sz, &out->ping.from, &out->ping.token, out->ping.signature ) != payload_sz ) ) {
      return FD_REPAIR_RX_ERR_MALFORMED_PING;
    }
    out->kind = FD_REPAIR_RX_KIND_PING;
    return FD_REPAIR_RX_OK;
  }

  if( tag == FD_REPAIR_SERDE_TAG_BLOCK_ID_PING ) {
    if( FD_UNLIKELY( fd_repair_block_id_ping_de( payload, payload_sz, &out->ping.from, &out->ping.token, out->ping.signature ) != payload_sz ) ) {
      return FD_REPAIR_RX_ERR_MALFORMED_PING;
    }
    out->kind = FD_REPAIR_RX_KIND_BLOCK_ID_PING;
    return FD_REPAIR_RX_OK;
  }

  if( tag == FD_REPAIR_SERDE_TAG_PARENT_FEC_SET_COUNT_RES ) {
    ulong de_sz = fd_repair_res_parent_fec_set_count_de( payload, payload_sz,
                                                         &out->parent_fec.fec_set_cnt,
                                                         &out->parent_fec.parent_slot,
                                                         &out->parent_fec.parent_block_id,
                                                         out->parent_fec.proof,
                                                         &out->parent_fec.proof_sz,
                                                         &out->parent_fec.nonce );
    if( FD_UNLIKELY( de_sz != payload_sz ) ) return FD_REPAIR_RX_ERR_MALFORMED_META;
    out->kind = FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT;
    return FD_REPAIR_RX_OK;
  }

  if( tag == FD_REPAIR_SERDE_TAG_FEC_SET_ROOT_RES ) {
    ulong de_sz = fd_repair_res_fec_set_root_de( payload, payload_sz,
                                                 out->fec_root.fec_set_root,
                                                 out->fec_root.proof,
                                                 &out->fec_root.proof_sz,
                                                 &out->fec_root.nonce );
    if( FD_UNLIKELY( de_sz != payload_sz ) ) return FD_REPAIR_RX_ERR_MALFORMED_META;
    out->kind = FD_REPAIR_RX_KIND_FEC_SET_ROOT;
    return FD_REPAIR_RX_OK;
  }

  return FD_REPAIR_RX_ERR_MALFORMED_META;
}

int
fd_repair_rx_parse( uchar const *        frame,
                    ulong                frame_sz,
                    fd_repair_rx_msg_t * out ) {
  if( FD_UNLIKELY( !frame || !out || !frame_sz || frame_sz > FD_REPAIR_NET_FRAME_MAX ) ) {
    return FD_REPAIR_RX_ERR_MALFORMED_FRAME;
  }

  /* Copy headers to aligned stack scratch if caller passed an odd-aligned pointer. */
  uchar const *  aligned_frame = frame;
  uchar          stack_copy[ FD_REPAIR_NET_FRAME_MAX ] __attribute__((aligned(8)));
  if( FD_UNLIKELY( (ulong)frame & 1UL ) ) {
    fd_memcpy( stack_copy, frame, frame_sz );
    aligned_frame = stack_copy;
  }

  uchar *        payload    = NULL;
  ulong          payload_sz = 0UL;
  fd_ip4_hdr_t * ip4        = NULL;
  fd_udp_hdr_t * udp        = NULL;
  if( FD_UNLIKELY( !fd_ip4_udp_hdr_strip( aligned_frame, frame_sz, &payload, &payload_sz, NULL, &ip4, &udp ) ) ) {
    return FD_REPAIR_RX_ERR_MALFORMED_FRAME;
  }

  out->src_ip4      = FD_LOAD( uint,   ip4->saddr_c    );
  out->dst_ip4      = FD_LOAD( uint,   ip4->daddr_c    );
  out->src_port_net = FD_LOAD( ushort, &udp->net_sport );
  out->dst_port_net = FD_LOAD( ushort, &udp->net_dport );
  return fd_repair_rx_parse_payload( payload, payload_sz, out );
}

/* Expiry, Discovery, Probes & Timer Firing ***************************/

ulong
fd_repair_sched_expire_pending( fd_repair_sched_t * sched,
                                fd_repair_t const * repair,
                                fd_repair_strat_t * strat,
                                long                now_ns,
                                ulong               max_expire ) {
  if( FD_UNLIKELY( !max_expire ) ) return 0UL;

  int   has_root     = (repair != NULL && repair->root != ULONG_MAX);
  ulong root_slot    = has_root ? repair->root : 0UL;
  ulong expired_cnt  = 0UL;

  while( expired_cnt < max_expire && !pend_dlist_is_empty( sched->pend_dlist, sched->pend_pool ) ) {
    uint                  head_idx = (uint)pend_dlist_idx_peek_head( sched->pend_dlist, sched->pend_pool );
    fd_repair_pending_t * pend     = &sched->pend_pool[ head_idx ];
    if( now_ns < pend->req_ts || ((ulong)now_ns - (ulong)pend->req_ts) < (ulong)FD_REPAIR_SCHED_PENDING_TTL_NS ) {
      break;
    }

    int answerable = 0;
    int outcome    = FD_EVENT_REPAIR_REQUEST_OUTCOME_UNANSWERABLE;
    if( pend->kind == FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX || pend->kind == FD_REPAIR_TIMER_ORPHAN ) {
      int superseded = 0;
      if( has_root && pend->slot > root_slot &&
          pend->blk_idx != FD_REPAIR_SCHED_IDX_NULL && (ulong)pend->blk_idx < repair->blk_max ) {
        fd_repair_blk_t const * blk = &repair->blk_pool[ pend->blk_idx ];
        if( blk->gen == pend->blk_gen ) {
          if( pend->kind == FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX ) {
            superseded = (blk->cmpl_fec_cnt > 0U);
          } else {
            superseded = !blk_is_orphan_root( repair, blk ) ||
                         (blk->parent_slot != ULONG_MAX && blk->parent_slot <= root_slot);
          }
        }
      }
      outcome = superseded ? FD_EVENT_REPAIR_REQUEST_OUTCOME_SUPERSEDED
                           : FD_EVENT_REPAIR_REQUEST_OUTCOME_UNANSWERABLE;
    } else if( has_root && pend->slot <= root_slot ) {
      outcome = FD_EVENT_REPAIR_REQUEST_OUTCOME_UNANSWERABLE;
    } else {
      answerable = 1;
      outcome    = FD_EVENT_REPAIR_REQUEST_OUTCOME_EXPIRED;
    }

    int ev_ban = FD_EVENT_REPAIR_REQUEST_BAN_NONE;
    if( !pend->answered ) {
      if( answerable ) {
        int is_by_id = (pend->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);
        sched->metrics.request_expired++;
        if( is_by_id ) sched->metrics.request_by_id_expired++;
        if( strat ) {
          int sban = fd_repair_strat_request_expired( strat, &pend->peer_pubkey,
                                                      fd_repair_strat_ban_until( now_ns ), is_by_id );
          if( sban == FD_REPAIR_STRAT_BAN_BY_ID ) {
            ev_ban = FD_EVENT_REPAIR_REQUEST_BAN_BY_ID;
            sched->metrics.peer_by_id_banned++;
          } else if( sban == FD_REPAIR_STRAT_BAN_STREAK ) {
            ev_ban = FD_EVENT_REPAIR_REQUEST_BAN_STREAK;
          }
        }
      } else if( strat ) {
        (void)fd_repair_strat_request_failed( strat, &pend->peer_pubkey, 0L );
      }
    }

    emit_mask_events( sched, strat, pend, outcome, ev_ban, 0L );
    release_pending_entry( sched, head_idx );
    expired_cnt++;
  }

  if( expired_cnt ) clear_no_peer_cooldown( sched );
  return expired_cnt;
}

static int
discover_single_block( fd_repair_sched_t *              sched,
                       fd_repair_t *                    repair,
                       fd_repair_strat_t const *        strat,
                       fd_multi_epoch_leaders_t const * opt_mleaders,
                       fd_repair_blk_t *                blk,
                       uint                             blk_idx,
                       uchar                            role,
                       long                             now_ns ) {
  long eager_ns    = slot_eager_ns( strat, opt_mleaders, blk->slot );
  long eager_delay = (role == FD_REPAIR_ROLE_EAGER) ? eager_ns : 0L;
  uint null_fec    = (uint)fd_repair_fec_pool_idx_null( repair->fec_pool );

  if( blk->is_by_id ) {
    long due_ns = safe_add_ns( now_ns, eager_delay );
    if( blk->parent_slot == ULONG_MAX || !blk->cmpl_fec_cnt ) {
      if( !blk->meta_req ) {
        if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT, blk_idx, blk->gen, 0U, due_ns ) ) {
          sched->metrics.timeout_queue_full_paused++;
          (void)fd_repair_blk_treap_insert( repair, blk );
          return 1;
        }
        blk->meta_req = 1U;
      }
      return 0;
    }

    int need_orphan = !blk->orphan_req &&
                      blk_is_orphan_root( repair, blk ) &&
                      blk->parent_slot > repair->root &&
                      !is_zero32( blk->parent_dmr.uc );
    if( need_orphan ) {
      if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_ORPHAN, blk_idx, blk->gen, 0U, due_ns ) ) {
        sched->metrics.timeout_queue_full_paused++;
        (void)fd_repair_blk_treap_insert( repair, blk );
        return 1;
      }
      blk->orphan_req = 1U;
    }

    uint fec_cnt = fd_uint_min( blk->cmpl_fec_cnt, (uint)repair->fec_blk_max );
    if( blk->wait_fec_cnt > fec_cnt ) blk->wait_fec_cnt = 0U;

    for( uint k = blk->wait_fec_cnt; k < fec_cnt; k++ ) {
      uint fidx = blk->fecs[ k ];
      if( fidx == null_fec ) {
        if( !fd_repair_blk_root_req_test( blk, k ) ) {
          if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_FEC_SET_ROOT, blk_idx, blk->gen, k, due_ns ) ) {
            blk->wait_fec_cnt = k;
            sched->metrics.timeout_queue_full_paused++;
            (void)fd_repair_blk_treap_insert( repair, blk );
            return 1;
          }
          fd_repair_blk_root_req_set( blk, k );
        }
      } else {
        fd_repair_fec_t const * fec = &repair->fec_pool[ fidx ];
        if( !fec->fec_complete && !fd_repair_blk_shred_req_test( blk, k ) ) {
          if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID, blk_idx, blk->gen, k, due_ns ) ) {
            blk->wait_fec_cnt = k;
            sched->metrics.timeout_queue_full_paused++;
            (void)fd_repair_blk_treap_insert( repair, blk );
            return 1;
          }
          fd_repair_blk_shred_req_set( blk, k );
        }
      }
    }

    blk->wait_fec_cnt = 0U;
    return 0;
  }

  /* Positional Turbine / eager block (!blk->is_by_id).
     Catchup blocks (is_catchup || eager_ts == 0) pay 0ms Turbine grace. */
  int  no_grace = (blk->is_catchup || blk->eager_ts == 0L);
  long base_ts  = (blk->eager_ts > 0L) ? blk->eager_ts : now_ns;
  long base_due = (!no_grace && role == FD_REPAIR_ROLE_EAGER) ? safe_add_ns( base_ts, eager_ns ) : now_ns;

  int need_orphan = !blk->orphan_req &&
                    blk_is_orphan_root( repair, blk ) &&
                    (blk->parent_slot == ULONG_MAX || blk->parent_slot > repair->root);
  if( need_orphan ) {
    if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_ORPHAN, blk_idx, blk->gen, 0U, base_due ) ) {
      sched->metrics.timeout_queue_full_paused++;
      (void)fd_repair_blk_treap_insert( repair, blk );
      return 1;
    }
    blk->orphan_req = 1U;
  }

  if( !blk->cmpl_fec_cnt && !blk->highest_req ) {
    if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX, blk_idx, blk->gen, 0U, base_due ) ) {
      sched->metrics.timeout_queue_full_paused++;
      (void)fd_repair_blk_treap_insert( repair, blk );
      return 1;
    }
    blk->highest_req = 1U;
  }

  uint target_fecs = blk->cmpl_fec_cnt > 0U
                   ? fd_uint_min( blk->cmpl_fec_cnt, (uint)repair->fec_blk_max )
                   : (blk->rcvd_fec_cnt > 0U
                      ? fd_uint_min( blk->rcvd_fec_cnt, (uint)repair->fec_blk_max )
                      : 1U);
  if( blk->wait_fec_cnt > target_fecs ) blk->wait_fec_cnt = 0U;

  for( uint k = blk->wait_fec_cnt; k < target_fecs; k++ ) {
    uint                    fidx = blk->fecs[ k ];
    fd_repair_fec_t const * fec  = (fidx != null_fec) ? &repair->fec_pool[ fidx ] : NULL;
    if( (fec && fec->fec_complete) || fd_repair_blk_shred_req_test( blk, k ) ) continue;

    long due_ns = now_ns;
    if( !no_grace && role == FD_REPAIR_ROLE_EAGER ) {
      long fec_ts = (fec && fec->first_ts > 0L) ? fec->first_ts : base_ts;
      due_ns = safe_add_ns( fec_ts, eager_ns );
    }
    if( !try_enqueue_timer( sched, role, FD_REPAIR_TIMER_WINDOW_INDEX, blk_idx, blk->gen, k, due_ns ) ) {
      blk->wait_fec_cnt = k;
      sched->metrics.timeout_queue_full_paused++;
      (void)fd_repair_blk_treap_insert( repair, blk );
      return 1;
    }
    fd_repair_blk_shred_req_set( blk, k );
  }

  blk->wait_fec_cnt = 0U;
  return 0;
}

ulong
fd_repair_sched_discover( fd_repair_sched_t *              sched,
                          fd_repair_t *                    repair,
                          fd_repair_strat_t const *        strat,
                          fd_multi_epoch_leaders_t const * opt_mleaders,
                          long                             now_ns,
                          ulong                            max_blocks ) {
  if( FD_UNLIKELY( repair->root == ULONG_MAX || !max_blocks ) ) return 0UL;

  ulong blocks_done = 0UL;
  for( int ri = (int)FD_REPAIR_ROLE_FINAL; ri >= (int)FD_REPAIR_ROLE_EAGER && blocks_done < max_blocks; ri-- ) {
    uchar role = (uchar)ri;
    if( timeout_prq_cnt( sched->timeout_prq[ role ] ) >= sched->timer_per_role ) continue;
    while( blocks_done < max_blocks ) {
      if( timeout_prq_cnt( sched->timeout_prq[ role ] ) >= sched->timer_per_role ) break;
      fd_repair_blk_t * blk = fd_repair_blk_treap_pop( repair, (uint)role );
      if( !blk ) break;

      if( !fd_repair_blk_needs_repair( repair, blk ) ) {
        blocks_done++;
        continue;
      }
      if( FD_UNLIKELY( blk->role != role ) ) {
        (void)fd_repair_blk_treap_insert( repair, blk );
        blocks_done++;
        continue;
      }

      uint blk_idx = (uint)(blk - repair->blk_pool);
      int  paused  = discover_single_block( sched, repair, strat, opt_mleaders, blk, blk_idx, role, now_ns );
      blocks_done++;
      if( paused ) break;
    }
  }
  return blocks_done;
}

static ulong
serialize_unsigned_req( uchar               kind,
                        ulong               slot,
                        fd_hash_t const *   block_id,
                        uint                shred_idx,
                        fd_pubkey_t const * sender,
                        fd_pubkey_t const * recipient,
                        ulong               ts_ms,
                        uint                nonce,
                        uchar               wire_buf[ static FD_REPAIR_SER_MAX ] ) {
  fd_ed25519_sig_t zero_sig = {0};
  switch( kind ) {
  case FD_REPAIR_TIMER_WINDOW_INDEX: {
    fd_repair_shred_t req = { .slot = slot, .shred_idx = (ulong)shred_idx };
    return fd_repair_req_window_index_ser( &req, zero_sig, sender, recipient, ts_ms, nonce, wire_buf );
  }
  case FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX: {
    fd_repair_highest_shred_t req = { .slot = slot, .shred_idx = (ulong)shred_idx };
    return fd_repair_req_highest_window_index_ser( &req, zero_sig, sender, recipient, ts_ms, nonce, wire_buf );
  }
  case FD_REPAIR_TIMER_ORPHAN: {
    fd_repair_orphan_t req = { .slot = slot };
    return fd_repair_req_orphan_ser( &req, zero_sig, sender, recipient, ts_ms, nonce, wire_buf );
  }
  case FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT: {
    fd_repair_parent_fec_set_count_t req = { .slot = slot, .block_id = *block_id };
    return fd_repair_req_parent_and_fec_set_count_ser( &req, zero_sig, sender, recipient, ts_ms, nonce, wire_buf );
  }
  case FD_REPAIR_TIMER_FEC_SET_ROOT: {
    fd_repair_fec_set_root_t req = { .slot = slot, .block_id = *block_id, .fec_set_idx = shred_idx };
    return fd_repair_req_fec_set_root_ser( &req, zero_sig, sender, recipient, ts_ms, nonce, wire_buf );
  }
  case FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID: {
    fd_repair_shred_for_block_id_t req = { .slot = slot, .shred_idx = shred_idx, .block_id = *block_id };
    return fd_repair_req_window_index_for_block_id_ser( &req, zero_sig, sender, recipient, ts_ms, nonce, wire_buf );
  }
  default:
    return 0UL;
  }
}

int
fd_repair_sched_send_ping_probe( fd_repair_sched_t *      sched,
                                 fd_repair_strat_peer_t * peer,
                                 fd_rng_t *               rng,
                                 long                     now_ns ) {
  if( FD_UNLIKELY( !peer || !peer->ip4 ) ) return 0;
  if( FD_UNLIKELY( sched->halt_signing || fd_repair_sched_sign_free( sched ) <= sched->pong_reserve ) ) return 0;

  /* Slot 0 with null block_id bypasses rserve's disk probe so unverified
     clients always receive a BlockIdPing challenge even on an empty store. */
  fd_hash_t zero_bid = {0};
  uint      nonce    = fd_rng_uint( rng );
  ulong     ts_ms    = (now_ns > 0L) ? ((ulong)now_ns / 1000000UL) : 0UL;
  uchar     wire_buf[ FD_REPAIR_SER_MAX ];
  ulong     wire_sz  = serialize_unsigned_req( FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT, 0UL, &zero_bid, 0U,
                                               &sched->identity_pubkey, &peer->id_key, ts_ms, nonce, wire_buf );
  if( FD_UNLIKELY( !wire_sz ) ) return 0;
  if( FD_UNLIKELY( fd_repair_sched_submit_req( sched, wire_buf, wire_sz, peer->ip4, peer->port_net, now_ns, NULL ) != FD_REPAIR_SIGN_OK ) ) {
    return 0;
  }

  fd_repair_strat_arm_ping( peer, now_ns );
  sched->metrics.ping_probe_tx++;
  return 1;
}

ulong
fd_repair_sched_drain_pings( fd_repair_sched_t * sched,
                             fd_repair_strat_t * strat,
                             fd_rng_t *          rng,
                             long                now_ns,
                             ulong               max_pings ) {
  if( FD_UNLIKELY( !max_pings ) ) return 0UL;
  ulong sent = 0UL;
  while( sent < max_pings && !sched->halt_signing && fd_repair_sched_sign_free( sched ) > sched->pong_reserve ) {
    fd_repair_strat_peer_t * peer = fd_repair_strat_ping_pop( strat, now_ns );
    if( !peer ) break;
    if( fd_repair_sched_send_ping_probe( sched, peer, rng, now_ns ) ) {
      sent++;
    }
  }
  return sent;
}

static int
send_standalone_probe( fd_repair_sched_t *            sched,
                       fd_repair_strat_t *            strat,
                       fd_rnonce_ss_t const *         rnonce_ss,
                       fd_repair_strat_peer_t const * peer,
                       uchar                          kind,
                       ulong                          slot,
                       uint                           shred_idx,
                       uchar                          attempt,
                       long                           now_ns ) {
  uint      rnonce   = fd_rnonce_ss_compute( rnonce_ss, 0, slot, 0U, now_ns );
  ulong     ts_ms    = (now_ns > 0L) ? ((ulong)now_ns / 1000000UL) : 0UL;
  fd_hash_t zero_bid = {0};
  uint      wire_idx = (kind == FD_REPAIR_TIMER_ORPHAN) ? 0U : shred_idx;
  uchar     wire_buf[ FD_REPAIR_SER_MAX ];
  ulong     wire_sz  = serialize_unsigned_req( kind, slot, &zero_bid, wire_idx,
                                               &sched->identity_pubkey, &peer->id_key, ts_ms, rnonce, wire_buf );
  if( FD_UNLIKELY( !wire_sz ||
                   fd_repair_sched_submit_req( sched, wire_buf, wire_sz, peer->ip4, peer->port_net, now_ns, NULL ) != FD_REPAIR_SIGN_OK ) ) {
    (void)fd_repair_strat_request_failed( strat, &peer->id_key, 0L );
    return 0;
  }

  ulong peer_slot = fd_repair_strat_peer_slot( strat, peer );
  if( FD_UNLIKELY( !pend_pool_free( sched->pend_pool ) ) ) evict_oldest_pending( sched, strat );

  uint                  pend_idx = (uint)pend_pool_idx_acquire( sched->pend_pool );
  fd_repair_pending_t * pend     = &sched->pend_pool[ pend_idx ];
  pend->key           = make_pend_key_special( rnonce );
  pend->slot          = slot;
  pend->req_ts        = now_ns;
  fd_memset( &pend->block_id, 0, sizeof(pend->block_id) );
  pend->peer_pubkey   = peer->id_key;
  pend->nonce         = rnonce;
  pend->shred_idx     = wire_idx;
  pend->fec_idx       = 0U;
  pend->fec_set_cnt   = 0U;
  pend->blk_idx       = FD_REPAIR_SCHED_IDX_NULL;
  pend->blk_gen       = 0U;
  pend->mask          = 1U;
  pend->peer_ip4      = peer->ip4;
  pend->peer_port_net = peer->port_net;
  pend->peer_slot     = (peer_slot < FD_REPAIR_STRAT_PEER_MAX) ? (ushort)peer_slot : FD_REPAIR_SCHED_PEER_NULL;
  pend->kind          = kind;
  pend->attempt       = attempt;
  pend->pick_mode     = FD_REPAIR_STRAT_PICK_FIRST;
  pend->role          = FD_REPAIR_ROLE_EAGER;
  pend->answered      = 0U;
  pend->has_root20    = 0U;
  pend->in_use        = 1U;

  pend_map_idx_insert( sched->pend_map, (ulong)pend_idx, sched->pend_pool );
  pend_dlist_idx_push_tail( sched->pend_dlist, (ulong)pend_idx, sched->pend_pool );

  sched->metrics.request_tx[ timer_kind_to_metric_idx( kind ) ]++;
  return 1;
}

int
fd_repair_sched_send_catchup_probe( fd_repair_sched_t *    sched,
                                    fd_repair_strat_t *    strat,
                                    fd_rnonce_ss_t const * rnonce_ss,
                                    uchar                  kind,
                                    ulong                  slot,
                                    uint                   shred_idx,
                                    long                   now_ns ) {
  if( FD_UNLIKELY( kind != FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX && kind != FD_REPAIR_TIMER_ORPHAN ) ) return 0;
  if( FD_UNLIKELY( !fd_repair_sched_has_sign_reserve( sched ) ) ) return 0;

  fd_repair_strat_peer_t const * peer = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, now_ns, ULONG_MAX, 0UL );
  if( !peer ) return 0;

  return send_standalone_probe( sched, strat, rnonce_ss, peer, kind, slot, shred_idx, 0U, now_ns );
}

int
fd_repair_sched_send_silent_probe( fd_repair_sched_t *              sched,
                                   fd_repair_strat_t *              strat,
                                   fd_multi_epoch_leaders_t const * opt_mleaders,
                                   fd_rnonce_ss_t const *           rnonce_ss,
                                   ulong                            slot,
                                   uchar                            attempt,
                                   long                             now_ns ) {
  if( FD_UNLIKELY( !sched || !strat || !rnonce_ss ) ) return 0;
  if( FD_UNLIKELY( !fd_repair_sched_has_sign_reserve( sched ) ) ) return 0;

  fd_repair_strat_peer_t const * peer = NULL;
  if( opt_mleaders ) {
    fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( opt_mleaders, slot );
    if( leader ) {
      uint leader_slot = fd_repair_strat_find_peer( strat, leader );
      if( leader_slot != UINT_MAX ) {
        uint picked_slot = UINT_MAX;
        peer = fd_repair_strat_pick_leader_hint( strat, now_ns, leader_slot, &picked_slot );
      }
    }
  }
  if( !peer ) {
    peer = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, now_ns, ULONG_MAX, 0UL );
  }
  if( !peer ) return 0;

  return send_standalone_probe( sched, strat, rnonce_ss, peer,
                                FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX, slot, 0U, attempt, now_ns );
}

static int
timer_work_is_done( fd_repair_t const *       repair,
                    fd_repair_blk_t const *   blk,
                    fd_repair_timer_t const * t ) {
  uint k        = t->fec_idx;
  uint null_fec = (uint)fd_repair_fec_pool_idx_null( repair->fec_pool );
  switch( t->kind ) {
  case FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT:
    return !blk->is_by_id || !blk->has_dmr || (blk->parent_slot != ULONG_MAX && blk->cmpl_fec_cnt > 0U);
  case FD_REPAIR_TIMER_FEC_SET_ROOT:
    if( !blk->is_by_id || !blk->has_dmr || !blk->cmpl_fec_cnt || k >= blk->cmpl_fec_cnt || k >= (uint)repair->fec_blk_max ) {
      return 1;
    }
    return blk->fecs[ k ] != null_fec;
  case FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID: {
    if( !blk->is_by_id || !blk->has_dmr || !blk->cmpl_fec_cnt || k >= blk->cmpl_fec_cnt || k >= (uint)repair->fec_blk_max ) {
      return 1;
    }
    uint fidx = blk->fecs[ k ];
    if( fidx == null_fec ) return 1;
    return repair->fec_pool[ fidx ].fec_complete != 0U;
  }
  case FD_REPAIR_TIMER_WINDOW_INDEX: {
    if( blk->is_by_id || k >= (uint)repair->fec_blk_max ) return 1;
    if( blk->cmpl_fec_cnt > 0U && k >= blk->cmpl_fec_cnt ) return 1;
    uint fidx = blk->fecs[ k ];
    return fidx != null_fec && repair->fec_pool[ fidx ].fec_complete != 0U;
  }
  case FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX:
    return blk->is_by_id || blk->cmpl_fec_cnt > 0U;
  case FD_REPAIR_TIMER_ORPHAN:
    if( !blk_is_orphan_root( repair, blk ) ) return 1;
    return blk->parent_slot != ULONG_MAX && blk->parent_slot <= repair->root;
  default:
    return 1;
  }
}

static inline int
timer_needs_staked_peer( fd_repair_t const *       repair,
                         fd_repair_timer_t const * t ) {
  if( t->attempt == 0U ) return 0;
  if( t->role != FD_REPAIR_ROLE_EAGER ) return 1;
  if( FD_UNLIKELY( (ulong)t->blk_idx >= repair->blk_max ) ) return 0;
  fd_repair_blk_t const * blk = &repair->blk_pool[ t->blk_idx ];
  return (blk->gen == t->blk_gen && blk->is_by_id) ? 1 : 0;
}

static int
pop_next_due_timer( fd_repair_sched_t * sched,
                    fd_repair_t const * repair,
                    long                now_ns,
                    fd_repair_timer_t * out_t ) {
  int staked_paused = (now_ns < sched->no_staked_peer_until_ns);
  for( int ri = (int)FD_REPAIR_ROLE_FINAL; ri >= (int)FD_REPAIR_ROLE_EAGER; ri-- ) {
    fd_repair_timer_t * prq = sched->timeout_prq[ ri ];
    if( timeout_prq_cnt( prq ) > 0UL && prq[ 0 ].timeout <= now_ns ) {
      if( FD_UNLIKELY( staked_paused && timer_needs_staked_peer( repair, &prq[ 0 ] ) ) ) {
        continue;
      }
      *out_t = prq[ 0 ];
      timeout_prq_remove_min( prq );
      return 1;
    }
  }
  return 0;
}

static inline void
bump_blk_req_telemetry( fd_repair_blk_t * blk,
                        uchar             kind,
                        uint              sent_cnt,
                        long              now_ns ) {
  switch( kind ) {
  case FD_REPAIR_TIMER_WINDOW_INDEX:
    blk->telemetry.req_window_cnt += sent_cnt;
    if( !blk->telemetry.first_req_ts ) blk->telemetry.first_req_ts = now_ns;
    break;
  case FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX:
    blk->telemetry.req_highest_cnt += sent_cnt;
    break;
  case FD_REPAIR_TIMER_ORPHAN:
    blk->telemetry.req_orphan_cnt += sent_cnt;
    break;
  case FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT:
    blk->telemetry.req_parent_cnt += sent_cnt;
    break;
  case FD_REPAIR_TIMER_FEC_SET_ROOT:
    blk->telemetry.req_fec_root_cnt += sent_cnt;
    break;
  case FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID:
    blk->telemetry.req_shred_bid_cnt += sent_cnt;
    if( !blk->telemetry.first_req_ts ) blk->telemetry.first_req_ts = now_ns;
    break;
  default:
    break;
  }
}

static uint
generate_unique_meta_nonce( fd_repair_sched_t const * sched,
                            uchar                     kind,
                            fd_rng_t *                rng ) {
  uint nonce = fd_rng_uint( rng );
  for( ulong guard=0UL; guard<64UL; guard++ ) {
    ulong key = make_pend_key_meta( kind, nonce );
    if( pend_map_idx_query_const( sched->pend_map, &key, (ulong)FD_REPAIR_SCHED_IDX_NULL, sched->pend_pool ) == (ulong)FD_REPAIR_SCHED_IDX_NULL ) {
      break;
    }
    nonce = fd_rng_uint( rng );
  }
  return nonce;
}

static int
fire_due_gate( fd_repair_sched_t *              sched,
               fd_repair_t *                    repair,
               fd_repair_strat_t const *        strat,
               fd_multi_epoch_leaders_t const * opt_mleaders,
               fd_repair_timer_t *              t,
               long                             now_ns,
               fd_repair_blk_t **               out_blk,
               fd_repair_fec_t const **         out_fec,
               uint *                           out_missing_mask ) {
  if( FD_UNLIKELY( (ulong)t->blk_idx >= repair->blk_max ) ) {
    sched->metrics.timeout_cancelled++;
    return 0;
  }
  fd_repair_blk_t * blk = &repair->blk_pool[ t->blk_idx ];

  /* Ghost timer from prior block generation or pre-upgrade role:
     discard without touching blk's current enqueue flags. */
  if( blk->gen != t->blk_gen || blk->role != t->role ) {
    sched->metrics.timeout_cancelled++;
    return 0;
  }

  if( !fd_repair_blk_needs_repair( repair, blk ) || timer_work_is_done( repair, blk, t ) ) {
    clear_timer_enq_flag( repair, blk, t->kind, t->fec_idx );
    sched->metrics.timeout_cancelled++;
    return 0;
  }

  int                     is_window    = (t->kind == FD_REPAIR_TIMER_WINDOW_INDEX ||
                                          t->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);
  uint                    null_fec     = (uint)fd_repair_fec_pool_idx_null( repair->fec_pool );
  uint                    fidx         = (t->fec_idx < (uint)repair->fec_blk_max) ? blk->fecs[ t->fec_idx ] : null_fec;
  fd_repair_fec_t const * fec          = (is_window && fidx != null_fec) ? &repair->fec_pool[ fidx ] : NULL;
  uint                    missing_mask = is_window ? (fec ? ~fec->data_rcvd : UINT_MAX) : 1U;

  if( is_window && missing_mask == 0U ) {
    sched->metrics.timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_ALL_RECEIVED_IDX ]++;
    t->timeout = safe_add_ns( now_ns, FD_REPAIR_STRAT_HEDGE_MIN_NS );
    repush_or_drop_timer( sched, repair, blk, t );
    return 0;
  }

  /* Defer positional EAGER blocks while Turbine is still active, never catchup or repair-only blocks. */
  if( t->attempt == 0U && blk->role == FD_REPAIR_ROLE_EAGER && !blk->is_by_id && !blk->is_catchup && blk->eager_ts > 0L ) {
    long eager_ns = slot_eager_ns( strat, opt_mleaders, blk->slot );
    long ref_ts   = 0L;
    if( t->kind == FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX && blk->eager_ts > 0L ) {
      ref_ts = blk->eager_ts;
    } else if( t->kind == FD_REPAIR_TIMER_WINDOW_INDEX ) {
      ref_ts = (fec && fec->first_ts > 0L) ? fec->first_ts : blk->eager_ts;
    }
    if( ref_ts > 0L ) {
      long active_until = safe_add_ns( ref_ts, eager_ns );
      if( now_ns < active_until ) {
        sched->metrics.timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_TURBINE_ACTIVE_IDX ]++;
        t->timeout = active_until;
        repush_or_drop_timer( sched, repair, blk, t );
        return 0;
      }
    }
  }

  *out_blk          = blk;
  *out_fec          = fec;
  *out_missing_mask = missing_mask;
  return 1;
}

static fd_repair_strat_peer_t const *
try_pick_leader_hint( fd_repair_strat_t *              strat,
                      fd_multi_epoch_leaders_t const * opt_mleaders,
                      fd_repair_blk_t const *          blk,
                      long                             now_ns ) {
  if( !opt_mleaders || blk->is_by_id || blk->role != FD_REPAIR_ROLE_EAGER ) return NULL;
  if( blk->is_catchup || (blk->eager_ts <= 0L && !blk->rcvd_fec_cnt) ) return NULL;

  fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( opt_mleaders, blk->slot );
  if( !leader ) return NULL;

  uint leader_slot = fd_repair_strat_find_peer( strat, leader );
  if( leader_slot == UINT_MAX ) return NULL;

  uint picked_slot = UINT_MAX;
  return fd_repair_strat_pick_leader_hint( strat, now_ns, leader_slot, &picked_slot );
}

static fd_repair_strat_peer_t const *
try_pick_by_id_hint( fd_repair_strat_t *     strat,
                     fd_repair_blk_t const * blk,
                     uint                    attempt,
                     uint                    fec_idx,
                     ulong                   avoid,
                     long                    now_ns ) {
  if( !blk->is_by_id || !blk->hint_cnt ) return NULL;
  if( blk->hint_epoch != (ulong)fd_repair_strat_epoch_gen( strat ) ) return NULL;

  uint hcnt = fd_uint_min( (uint)blk->hint_cnt, (uint)FD_REPAIR_HINT_MAX );
  uint cand = blk->hint_peers[ ((ulong)attempt + (ulong)fec_idx) % (ulong)hcnt ];
  if( (ulong)cand == avoid ) return NULL;

  uint picked_slot = UINT_MAX;
  return fd_repair_strat_pick_hint( strat, now_ns, cand, &picked_slot );
}

static fd_repair_strat_peer_t const *
fire_due_pick( fd_repair_sched_t *              sched,
               fd_repair_t *                    repair,
               fd_repair_strat_t *              strat,
               fd_multi_epoch_leaders_t const * opt_mleaders,
               fd_rng_t *                       rng,
               fd_repair_blk_t *                blk,
               fd_repair_fec_t const *          fec,
               fd_repair_timer_t *              t,
               long                             now_ns,
               int *                            out_pick_mode,
               uchar *                          out_next_stuck,
               uint *                           out_cur_rcvd ) {
  int   is_window  = (t->kind == FD_REPAIR_TIMER_WINDOW_INDEX ||
                      t->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);
  uint  cur_rcvd   = fec ? fec->data_rcvd : 0U;
  uchar next_stuck = 0U;
  if( is_window && t->attempt > 0U ) {
    int made_progress = ((cur_rcvd & (~t->last_rcvd_mask)) != 0U);
    next_stuck = made_progress ? 0U : (uchar)fd_uint_min( (uint)t->stuck_cnt + 1U, 255U );
  }

  int                            staked_retry = (blk->is_by_id || blk->role != FD_REPAIR_ROLE_EAGER) ? 1 : 0;
  ulong                          avoid        = (t->last_peer != FD_REPAIR_SCHED_PEER_NULL) ? (ulong)t->last_peer : ULONG_MAX;
  int                            pick_mode    = FD_REPAIR_STRAT_PICK_FIRST;
  fd_repair_strat_peer_t const * peer         = NULL;

  if( t->attempt == 0U ) {
    pick_mode = FD_REPAIR_STRAT_PICK_FIRST;
    peer      = try_pick_leader_hint( strat, opt_mleaders, blk, now_ns );
    if( !peer ) peer = try_pick_by_id_hint( strat, blk, (uint)t->attempt, t->fec_idx, avoid, now_ns );
    if( !peer ) peer = fd_repair_strat_pick_mode( strat, pick_mode, now_ns, ULONG_MAX, 0UL );
  } else if( is_window && next_stuck >= FD_REPAIR_SCHED_ESCAPE_THRESHOLD ) {
    pick_mode = FD_REPAIR_STRAT_PICK_ESCAPE;
    peer      = fd_repair_strat_pick_mode( strat, pick_mode, now_ns, avoid, fd_rng_ulong( rng ) );
    if( !peer && !staked_retry ) {
      pick_mode = FD_REPAIR_STRAT_PICK_HEDGE;
      peer      = fd_repair_strat_pick_mode( strat, pick_mode, now_ns, avoid, 0UL );
    }
  } else {
    pick_mode = staked_retry ? FD_REPAIR_STRAT_PICK_STAKED_HEDGE : FD_REPAIR_STRAT_PICK_HEDGE;
    if( t->attempt < 2U ) {
      peer = try_pick_by_id_hint( strat, blk, (uint)t->attempt, t->fec_idx, avoid, now_ns );
    }
    if( !peer ) peer = fd_repair_strat_pick_mode( strat, pick_mode, now_ns, avoid, 0UL );
  }

  if( !peer ) {
    int staked_only = (t->attempt > 0U && staked_retry);
    sched->metrics.timeout_no_peer_deferred++;
    if( staked_only ) {
      sched->metrics.timeout_no_staked_peer_deferred++;
      sched->no_staked_peer_until_ns = safe_add_ns( now_ns, FD_REPAIR_SCHED_NO_PEER_COOLDOWN_NS );
    } else {
      sched->no_peer_until_ns = safe_add_ns( now_ns, FD_REPAIR_SCHED_NO_PEER_COOLDOWN_NS );
    }
    t->timeout = safe_add_ns( now_ns, FD_REPAIR_SCHED_NO_PEER_DELAY_NS );
    repush_or_drop_timer( sched, repair, blk, t );
    return NULL;
  }

  *out_pick_mode  = pick_mode;
  *out_next_stuck = next_stuck;
  *out_cur_rcvd   = cur_rcvd;
  return peer;
}

static uint
fire_due_emit( fd_repair_sched_t *            sched,
               fd_repair_t *                  repair,
               fd_repair_strat_t *            strat,
               fd_rnonce_ss_t const *         rnonce_ss,
               fd_rng_t *                     rng,
               fd_repair_blk_t *              blk,
               fd_repair_fec_t const *        fec,
               fd_repair_timer_t *            t,
               fd_repair_strat_peer_t const * peer,
               ulong                          peer_slot,
               int                            pick_mode,
               uint                           missing_mask,
               long                           now_ns,
               ulong                          ts_ms ) {
  int         is_window     = (t->kind == FD_REPAIR_TIMER_WINDOW_INDEX ||
                               t->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);
  int         is_meta       = (t->kind == FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT ||
                               t->kind == FD_REPAIR_TIMER_FEC_SET_ROOT);
  fd_pubkey_t peer_pubkey   = peer->id_key;
  uint        peer_ip4      = peer->ip4;
  ushort      peer_port_net = peer->port_net;

  uint      one_nonce = 0U;
  uint      base_idx  = 0U;
  fd_hash_t blk_id;
  if( blk->has_dmr ) fd_memcpy( blk_id.uc, blk->dmr.uc, 32UL );
  else               fd_memset( blk_id.uc, 0,           32UL );

  if( is_meta ) {
    one_nonce = generate_unique_meta_nonce( sched, t->kind, rng );
    base_idx  = (t->kind == FD_REPAIR_TIMER_FEC_SET_ROOT) ? (t->fec_idx * (uint)FD_FEC_SHRED_CNT) : 0U;
  } else if( t->kind == FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX ) {
    one_nonce = fd_rnonce_ss_compute( rnonce_ss, 0, blk->slot, 0U, now_ns );
    base_idx  = highest_next_shred_idx( blk->rcvd_fec_cnt, repair->fec_blk_max );
  } else if( t->kind == FD_REPAIR_TIMER_ORPHAN ) {
    one_nonce = fd_rnonce_ss_compute( rnonce_ss, 0, blk->slot, 0U, now_ns );
    base_idx  = 0U;
  } else {
    base_idx  = t->fec_idx * (uint)FD_FEC_SHRED_CNT;
  }

  uint sent_mask = 0U;
  uint sent_cnt  = 0U;
  uint iter_mask = missing_mask;
  while( iter_mask ) {
    uint bit       = (uint)__builtin_ctz( iter_mask );
    uint shred_idx = is_window ? (base_idx + bit) : base_idx;
    uint nonce     = is_window ? fd_rnonce_ss_compute( rnonce_ss, 1, blk->slot, shred_idx, now_ns ) : one_nonce;

    uchar wire_buf[ FD_REPAIR_SER_MAX ];
    ulong wire_sz = serialize_unsigned_req( t->kind, blk->slot, &blk_id, shred_idx,
                                            &sched->identity_pubkey, &peer_pubkey, ts_ms, nonce, wire_buf );
    if( FD_UNLIKELY( !wire_sz ||
                     fd_repair_sched_submit_req( sched, wire_buf, wire_sz, peer_ip4, peer_port_net, now_ns, NULL ) != FD_REPAIR_SIGN_OK ) ) {
      break;
    }
    sent_mask |= (1U << bit);
    sent_cnt++;
    iter_mask &= (iter_mask - 1U);
  }

  if( FD_UNLIKELY( !sent_cnt ) ) {
    (void)fd_repair_strat_request_failed( strat, &peer_pubkey, 0L );
    t->timeout = safe_add_ns( now_ns, FD_REPAIR_STRAT_HEDGE_MIN_NS );
    repush_or_drop_timer( sched, repair, blk, t );
    return 0U;
  }

  /* Track the entire burst in ONE bitmasked fd_repair_pending_t. */
  if( FD_UNLIKELY( !pend_pool_free( sched->pend_pool ) ) ) evict_oldest_pending( sched, strat );

  uint                  pend_idx = (uint)pend_pool_idx_acquire( sched->pend_pool );
  fd_repair_pending_t * pend     = &sched->pend_pool[ pend_idx ];
  if( is_window )    pend->key = make_pend_key_shred( blk->slot, t->fec_idx );
  else if( is_meta ) pend->key = make_pend_key_meta( t->kind, one_nonce );
  else               pend->key = make_pend_key_special( one_nonce );

  pend->slot          = blk->slot;
  pend->req_ts        = now_ns;
  pend->block_id      = blk_id;
  pend->peer_pubkey   = peer_pubkey;
  pend->nonce         = one_nonce;
  pend->shred_idx     = base_idx;
  pend->fec_idx       = t->fec_idx;
  pend->fec_set_cnt   = blk->cmpl_fec_cnt;
  pend->blk_idx       = t->blk_idx;
  pend->blk_gen       = t->blk_gen;
  pend->mask          = sent_mask;
  pend->peer_ip4      = peer_ip4;
  pend->peer_port_net = peer_port_net;
  pend->peer_slot     = (peer_slot < FD_REPAIR_STRAT_PEER_MAX) ? (ushort)peer_slot : FD_REPAIR_SCHED_PEER_NULL;
  pend->kind          = t->kind;
  pend->attempt       = t->attempt;
  pend->pick_mode     = (uchar)pick_mode;
  pend->role          = t->role;
  pend->answered      = 0U;
  pend->in_use        = 1U;
  if( t->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID && fec ) {
    pend->has_root20 = 1U;
    fd_memcpy( pend->expected_root20, fec->mr.mr20.uc, FD_SHRED_MERKLE_NODE_SZ );
  } else {
    pend->has_root20 = 0U;
  }

  pend_map_idx_insert( sched->pend_map, (ulong)pend_idx, sched->pend_pool );
  pend_dlist_idx_push_tail( sched->pend_dlist, (ulong)pend_idx, sched->pend_pool );

  uchar metric_idx = timer_kind_to_metric_idx( t->kind );
  sched->metrics.request_tx[ metric_idx ] += (ulong)sent_cnt;
  bump_blk_req_telemetry( blk, t->kind, sent_cnt, now_ns );
  return sent_cnt;
}

static void
fire_due_reschedule( fd_repair_sched_t * sched,
                     fd_repair_t *       repair,
                     fd_repair_blk_t *   blk,
                     fd_repair_timer_t * t,
                     ulong               peer_slot,
                     long                peer_hedge_ns,
                     long                peer_uncap_ns,
                     int                 pick_mode,
                     uchar               next_stuck,
                     uint                cur_rcvd,
                     long                now_ns ) {
  int is_window = (t->kind == FD_REPAIR_TIMER_WINDOW_INDEX ||
                   t->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);

  if( t->attempt > 0U ) sched->metrics.request_hedged++;
  if( t->attempt >= FD_REPAIR_SCHED_LATE_RETRY_ATTEMPT ) sched->metrics.request_late_retried++;
  if( pick_mode == FD_REPAIR_STRAT_PICK_ESCAPE ) {
    sched->metrics.request_stuck_escaped++;
    fd_histf_sample( &sched->metrics.escape_peer_hedge_delay_nanos, (ulong)fd_long_max( peer_uncap_ns, 0L ) );
  }

  long delay_ns = (pick_mode == FD_REPAIR_STRAT_PICK_ESCAPE) ? FD_REPAIR_STRAT_HEDGE_MIN_NS : peer_hedge_ns;
  if( delay_ns < FD_REPAIR_STRAT_HEDGE_MIN_NS ) delay_ns = FD_REPAIR_STRAT_HEDGE_MIN_NS;
  fd_histf_sample( &sched->metrics.retry_delay_nanos, (ulong)delay_ns );

  t->timeout   = safe_add_ns( now_ns, delay_ns );
  t->last_peer = (peer_slot < FD_REPAIR_STRAT_PEER_MAX) ? (ushort)peer_slot : FD_REPAIR_SCHED_PEER_NULL;
  t->stuck_cnt = next_stuck;
  if( is_window ) t->last_rcvd_mask = cur_rcvd;
  t->attempt   = (uchar)fd_uint_min( (uint)t->attempt + 1U, 255U );

  repush_or_drop_timer( sched, repair, blk, t );
}

ulong
fd_repair_sched_fire_due( fd_repair_sched_t *              sched,
                          fd_repair_t *                    repair,
                          fd_repair_strat_t *              strat,
                          fd_multi_epoch_leaders_t const * opt_mleaders,
                          fd_rnonce_ss_t const *           rnonce_ss,
                          fd_rng_t *                       rng,
                          long                             now_ns,
                          ulong                            max_timers ) {
  if( FD_UNLIKELY( !max_timers || repair->root == ULONG_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !fd_repair_sched_has_sign_reserve( sched ) ) ) return 0UL;
  if( FD_UNLIKELY( now_ns < sched->no_peer_until_ns ) ) return 0UL;
  if( FD_UNLIKELY( sched->no_peer_until_ns ) ) sched->no_peer_until_ns = 0L;
  if( FD_UNLIKELY( sched->no_staked_peer_until_ns && now_ns >= sched->no_staked_peer_until_ns ) ) {
    sched->no_staked_peer_until_ns = 0L;
  }

  ulong total_emitted    = 0UL;
  ulong timers_processed = 0UL;
  ulong ts_ms            = (now_ns > 0L) ? ((ulong)now_ns / 1000000UL) : 0UL;

  while( timers_processed < max_timers ) {
    if( FD_UNLIKELY( !fd_repair_sched_has_sign_reserve( sched ) ) ) break;

    fd_repair_timer_t t;
    if( !pop_next_due_timer( sched, repair, now_ns, &t ) ) break;
    timers_processed++;

    fd_repair_blk_t *       blk          = NULL;
    fd_repair_fec_t const * fec          = NULL;
    uint                    missing_mask = 0U;
    if( !fire_due_gate( sched, repair, strat, opt_mleaders, &t, now_ns, &blk, &fec, &missing_mask ) ) continue;

    int                            pick_mode  = FD_REPAIR_STRAT_PICK_FIRST;
    uchar                          next_stuck = 0U;
    uint                           cur_rcvd   = 0U;
    fd_repair_strat_peer_t const * peer       = fire_due_pick( sched, repair, strat, opt_mleaders, rng,
                                                               blk, fec, &t, now_ns,
                                                               &pick_mode, &next_stuck, &cur_rcvd );
    if( !peer ) break;

    ulong peer_slot     = fd_repair_strat_peer_slot( strat, peer );
    long  peer_hedge_ns = fd_repair_strat_hedge_ns( peer );
    long  peer_uncap_ns = fd_repair_strat_uncapped_hedge_ns( peer );

    uint sent_cnt = fire_due_emit( sched, repair, strat, rnonce_ss, rng,
                                   blk, fec, &t, peer, peer_slot, pick_mode,
                                   missing_mask, now_ns, ts_ms );
    if( FD_UNLIKELY( !sent_cnt ) ) break;

    total_emitted += (ulong)sent_cnt;
    fire_due_reschedule( sched, repair, blk, &t, peer_slot, peer_hedge_ns, peer_uncap_ns,
                         pick_mode, next_stuck, cur_rcvd, now_ns );
  }

  return total_emitted;
}

void
fd_repair_sched_on_epoch_advanced( fd_repair_sched_t *       sched,
                                   fd_repair_strat_t const * strat ) {

  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    fd_repair_timer_t * prq = sched->timeout_prq[ r ];
    ulong               cnt = timeout_prq_cnt( prq );
    for( ulong i=0UL; i<cnt; i++ ) {
      if( prq[ i ].last_peer != FD_REPAIR_SCHED_PEER_NULL ) {
        ulong mapped = fd_repair_strat_slot_remap( strat, (ulong)prq[ i ].last_peer );
        prq[ i ].last_peer = (mapped < FD_REPAIR_STRAT_PEER_MAX) ? (ushort)mapped : FD_REPAIR_SCHED_PEER_NULL;
      }
    }
  }

  for( pend_dlist_iter_t it = pend_dlist_iter_fwd_init( sched->pend_dlist, sched->pend_pool );
       !pend_dlist_iter_done( it, sched->pend_dlist, sched->pend_pool );
       it = pend_dlist_iter_fwd_next( it, sched->pend_dlist, sched->pend_pool ) ) {
    fd_repair_pending_t * pend = pend_dlist_iter_ele( it, sched->pend_dlist, sched->pend_pool );
    if( pend->peer_slot != FD_REPAIR_SCHED_PEER_NULL ) {
      ulong mapped = fd_repair_strat_slot_remap( strat, (ulong)pend->peer_slot );
      pend->peer_slot = (mapped < FD_REPAIR_STRAT_PEER_MAX) ? (ushort)mapped : FD_REPAIR_SCHED_PEER_NULL;
    }
  }
  clear_no_peer_cooldown( sched );
}

/* RX Shred & Metadata Settlement *************************************/

int
fd_repair_sched_on_shred_res( fd_repair_sched_t *    sched,
                              fd_repair_t *          repair,
                              fd_repair_strat_t *    strat,
                              fd_rnonce_ss_t const * rnonce_ss,
                              ulong                  slot,
                              uint                   shred_idx,
                              uint                   rnonce,
                              uchar const *          opt_mr20,
                              long                   rx_ns ) {
  if( FD_UNLIKELY( !sched || !rnonce_ss ) ) {
    return FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX;
  }

  int   normal         = fd_rnonce_ss_normal_repair( rnonce );
  uint  fec_idx        = shred_idx / (uint)FD_FEC_SHRED_CNT;
  uint  bit            = normal ? (1U << (shred_idx % (uint)FD_FEC_SHRED_CNT)) : 1U;
  ulong key            = normal ? make_pend_key_shred( slot, fec_idx ) : make_pend_key_special( rnonce );

  uint  matched_idx    = FD_REPAIR_SCHED_IDX_NULL;
  int   matched_result = FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX;
  int   saw_eqvoc      = 0;

  uint cur = (uint)pend_map_idx_query_const( sched->pend_map, &key, (ulong)FD_REPAIR_SCHED_IDX_NULL, sched->pend_pool );
  while( cur != FD_REPAIR_SCHED_IDX_NULL ) {
    fd_repair_pending_t const * p = &sched->pend_pool[ cur ];
    if( normal ) {
      if( p->slot == slot && p->fec_idx == fec_idx && (p->mask & bit) != 0U &&
          fd_rnonce_ss_compute( rnonce_ss, 1, slot, shred_idx, p->req_ts ) == rnonce ) {
        if( p->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID ) {
          if( p->has_root20 && opt_mr20 && !fd_memeq( opt_mr20, p->expected_root20, FD_SHRED_MERKLE_NODE_SZ ) ) {
            saw_eqvoc = 1;
          } else {
            matched_idx    = cur;
            matched_result = FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_FOR_BLOCK_ID_IDX;
            break;
          }
        } else if( matched_idx == FD_REPAIR_SCHED_IDX_NULL && p->kind == FD_REPAIR_TIMER_WINDOW_INDEX ) {
          matched_idx    = cur;
          matched_result = FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_SLOT_INDEX_IDX;
        }
      }
    } else {
      int slot_ok = (p->kind == FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX && p->slot == slot) ||
                    (p->kind == FD_REPAIR_TIMER_ORPHAN && slot <= p->slot && (p->slot - slot) <= 128UL);
      if( slot_ok && (p->mask & 1U) != 0U &&
          fd_rnonce_ss_compute( rnonce_ss, 0, p->slot, 0U, p->req_ts ) == rnonce ) {
        matched_idx    = cur;
        matched_result = FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_SLOT_INDEX_IDX;
        break;
      }
    }
    cur = (uint)pend_map_idx_next_const( (ulong)cur, (ulong)FD_REPAIR_SCHED_IDX_NULL, sched->pend_pool );
  }

  if( matched_idx == FD_REPAIR_SCHED_IDX_NULL ) {
    int res = saw_eqvoc ? FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_EQVOC_IDX
                        : FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX;
    sched->metrics.shred_rx[ res ]++;
    return res;
  }

  fd_repair_pending_t * pend     = &sched->pend_pool[ matched_idx ];
  int                   is_by_id = (pend->kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID);
  sched->metrics.shred_rx[ matched_result ]++;

  /* Settle RTT and strat out_cnt/ban streaks ONCE on the first answered shred of the burst. */
  if( !pend->answered ) {
    long rtt_ns = sample_rtt_ns( rx_ns, pend->req_ts );
    if( rtt_ns >= 0L ) {
      fd_histf_sample( &sched->metrics.response_latency_nanos, (ulong)rtt_ns );
    }
    if( strat ) {
      fd_repair_strat_request_done( strat, &pend->peer_pubkey, rtt_ns, is_by_id );
    }
    clear_no_peer_cooldown( sched );
    pend->answered = 1U;
  }

  if( repair && (pend->kind == FD_REPAIR_TIMER_WINDOW_INDEX || is_by_id) ) {
    fd_repair_blk_t * blk = NULL;
    if( is_by_id ) {
      fd_mr32_t dmr;
      fd_memcpy( dmr.uc, pend->block_id.uc, 32UL );
      blk = fd_repair_blk_query( repair, pend->slot, &dmr );
    } else {
      blk = fd_repair_blk_query_eager( repair, pend->slot );
      if( !blk && pend->blk_idx < (uint)repair->blk_max && repair->blk_pool[ pend->blk_idx ].gen == pend->blk_gen ) {
        blk = &repair->blk_pool[ pend->blk_idx ];
      }
    }
    if( blk ) {
      blk->telemetry.shred_res_cnt++;
      blk->telemetry.last_shred_res_ts = rx_ns;
    }
  }

  uint ev_shred_idx = normal ? shred_idx : pend->shred_idx;
  pend->mask &= ~bit;
  push_request_event( sched, strat, pend, ev_shred_idx,
                      FD_EVENT_REPAIR_REQUEST_OUTCOME_ANSWERED, FD_EVENT_REPAIR_REQUEST_BAN_NONE, rx_ns );

  if( pend->mask == 0U ) {
    release_pending_entry( sched, matched_idx );
  }
  return matched_result;
}

void
fd_repair_sched_record_eqvoc_shred( fd_repair_sched_t * sched ) {
  sched->metrics.shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_EQVOC_IDX ]++;
}

void
fd_repair_sched_record_malformed_meta( fd_repair_sched_t * sched ) {
  sched->metrics.meta_malformed_rejected++;
}

int
fd_repair_sched_on_parent_fec_res( fd_repair_sched_t *        sched,
                                   fd_repair_t *              repair,
                                   fd_repair_strat_t *        strat,
                                   fd_repair_rx_msg_t const * rx,
                                   long                       rx_ns,
                                   long                       now_ns ) {
  if( FD_UNLIKELY( !sched || !rx || rx->kind != FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT ) ) {
    return FD_REPAIR_SCHED_META_UNSOLICITED;
  }
  sched->metrics.meta_rx++;

  uint              fec_set_cnt     = rx->parent_fec.fec_set_cnt;
  ulong             parent_slot     = rx->parent_fec.parent_slot;
  fd_hash_t const * parent_block_id = &rx->parent_fec.parent_block_id;
  uchar const *     proof           = rx->parent_fec.proof;
  ulong             proof_sz        = rx->parent_fec.proof_sz;
  uint              nonce           = rx->parent_fec.nonce;

  ulong key      = make_pend_key_meta( FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT, nonce );
  ulong pend_idx = pend_map_idx_query_const( sched->pend_map, &key, (ulong)FD_REPAIR_SCHED_IDX_NULL, sched->pend_pool );
  if( pend_idx == (ulong)FD_REPAIR_SCHED_IDX_NULL ) {
    sched->metrics.meta_unsolicited_rejected++;
    return FD_REPAIR_SCHED_META_UNSOLICITED;
  }

  fd_repair_pending_t * pend      = &sched->pend_pool[ pend_idx ];
  ulong                 slot      = pend->slot;
  fd_hash_t             block_id  = pend->block_id;
  int                   from_peer = (rx->src_ip4 == pend->peer_ip4 && rx->src_port_net == pend->peer_port_net);

  int valid = (proof_sz <= FD_REPAIR_PROOF_MAX &&
               fd_repair_res_parent_fec_set_count_verify( fec_set_cnt, parent_slot, parent_block_id,
                                                          proof, proof_sz, &block_id ) == 0);

  if( !valid ) {
    sched->metrics.parent_fec_set_count_failed++;
    /* Ignore off-path spoofed bad proofs so the real peer's request stays live and unbanned. */
    if( !from_peer ) return FD_REPAIR_SCHED_META_FAILED;

    if( strat ) {
      (void)fd_repair_strat_request_failed( strat, &pend->peer_pubkey, fd_repair_strat_ban_until( now_ns ) );
    }
    push_request_event( sched, strat, pend, 0U,
                        FD_EVENT_REPAIR_REQUEST_OUTCOME_BAD, FD_EVENT_REPAIR_REQUEST_BAN_BAD_PROOF, rx_ns );
    release_pending_entry( sched, (uint)pend_idx );
    return FD_REPAIR_SCHED_META_FAILED;
  }

  /* Valid cryptographic proof against block_id: accept even across multi-homed peer IPs. */
  sched->metrics.parent_fec_set_count_accepted++;
  long rtt_ns = sample_rtt_ns( rx_ns, pend->req_ts );
  if( rtt_ns >= 0L ) {
    fd_histf_sample( &sched->metrics.response_latency_nanos, (ulong)rtt_ns );
  }
  if( strat ) {
    fd_repair_strat_request_done( strat, &pend->peer_pubkey, rtt_ns, 0 );
  }
  clear_no_peer_cooldown( sched );
  pend->answered = 1U;
  push_request_event( sched, strat, pend, 0U,
                      FD_EVENT_REPAIR_REQUEST_OUTCOME_ANSWERED, FD_EVENT_REPAIR_REQUEST_BAN_NONE, rx_ns );
  release_pending_entry( sched, (uint)pend_idx );

  if( repair && parent_slot < slot ) {
    fd_mr32_t blk_mr;
    fd_mr32_t parent_mr;
    fd_memcpy( blk_mr.uc,    block_id.uc,         32UL );
    fd_memcpy( parent_mr.uc, parent_block_id->uc, 32UL );
    (void)fd_repair_blk_parented( repair, slot, &blk_mr, parent_slot, &parent_mr, fec_set_cnt,
                                  (rx_ns > 0L) ? rx_ns : now_ns );
  }

  return FD_REPAIR_SCHED_META_ACCEPTED;
}

int
fd_repair_sched_on_fec_root_res( fd_repair_sched_t *        sched,
                                 fd_repair_t *              repair,
                                 fd_repair_strat_t *        strat,
                                 fd_repair_rx_msg_t const * rx,
                                 long                       rx_ns,
                                 long                       now_ns ) {
  if( FD_UNLIKELY( !sched || !rx || rx->kind != FD_REPAIR_RX_KIND_FEC_SET_ROOT ) ) {
    return FD_REPAIR_SCHED_META_UNSOLICITED;
  }
  sched->metrics.meta_rx++;

  uchar const * fec_set_root = rx->fec_root.fec_set_root;
  uchar const * proof        = rx->fec_root.proof;
  ulong         proof_sz     = rx->fec_root.proof_sz;
  uint          nonce        = rx->fec_root.nonce;

  ulong key      = make_pend_key_meta( FD_REPAIR_TIMER_FEC_SET_ROOT, nonce );
  ulong pend_idx = pend_map_idx_query_const( sched->pend_map, &key, (ulong)FD_REPAIR_SCHED_IDX_NULL, sched->pend_pool );
  if( pend_idx == (ulong)FD_REPAIR_SCHED_IDX_NULL ) {
    sched->metrics.meta_unsolicited_rejected++;
    return FD_REPAIR_SCHED_META_UNSOLICITED;
  }

  fd_repair_pending_t * pend        = &sched->pend_pool[ pend_idx ];
  ulong                 slot        = pend->slot;
  fd_hash_t             block_id    = pend->block_id;
  uint                  fec_set_idx = pend->shred_idx;
  uint                  fec_idx     = pend->fec_idx;
  int                   from_peer   = (rx->src_ip4 == pend->peer_ip4 && rx->src_port_net == pend->peer_port_net);

  int valid = (proof_sz <= FD_REPAIR_PROOF_MAX &&
               fd_repair_res_fec_set_root_verify( fec_set_root, proof, proof_sz,
                                                  &block_id, fec_set_idx, pend->fec_set_cnt ) == 0);

  if( !valid ) {
    sched->metrics.fec_set_root_failed++;
    if( !from_peer ) return FD_REPAIR_SCHED_META_FAILED;

    if( strat ) {
      (void)fd_repair_strat_request_failed( strat, &pend->peer_pubkey, fd_repair_strat_ban_until( now_ns ) );
    }
    push_request_event( sched, strat, pend, fec_set_idx,
                        FD_EVENT_REPAIR_REQUEST_OUTCOME_BAD, FD_EVENT_REPAIR_REQUEST_BAN_BAD_PROOF, rx_ns );
    release_pending_entry( sched, (uint)pend_idx );
    return FD_REPAIR_SCHED_META_FAILED;
  }

  sched->metrics.fec_set_root_accepted++;
  long rtt_ns = sample_rtt_ns( rx_ns, pend->req_ts );
  if( rtt_ns >= 0L ) {
    fd_histf_sample( &sched->metrics.response_latency_nanos, (ulong)rtt_ns );
  }
  if( strat ) {
    fd_repair_strat_request_done( strat, &pend->peer_pubkey, rtt_ns, 0 );
  }
  clear_no_peer_cooldown( sched );
  pend->answered = 1U;
  push_request_event( sched, strat, pend, fec_set_idx,
                      FD_EVENT_REPAIR_REQUEST_OUTCOME_ANSWERED, FD_EVENT_REPAIR_REQUEST_BAN_NONE, rx_ns );
  release_pending_entry( sched, (uint)pend_idx );

  if( repair ) {
    fd_mr32_t blk_mr;
    fd_mr_t   fec_mr = {{{0}}};
    fd_memcpy( blk_mr.uc,      block_id.uc,  32UL );
    fd_memcpy( fec_mr.mr20.uc, fec_set_root, FD_SHRED_MERKLE_NODE_SZ );

    fd_repair_fec_t * fec = fd_repair_fec_notarized( repair, slot, &blk_mr, fec_set_idx, &fec_mr,
                                                     (rx_ns > 0L) ? rx_ns : now_ns );
    fd_repair_blk_t * blk = fd_repair_blk_query( repair, slot, &blk_mr );

    /* Immediately enqueue WINDOW_INDEX_FOR_BLOCK_ID at due_ns = now_ns
       with attempt = 0 and last_peer = PEER_NULL (0ms stall). */
    if( fec && !fec->fec_complete && blk &&
        fd_repair_blk_needs_repair( repair, blk ) &&
        fec_idx < (uint)repair->fec_blk_max &&
        !fd_repair_blk_shred_req_test( blk, fec_idx ) ) {
      uint blk_idx = (uint)(blk - repair->blk_pool);
      if( try_enqueue_timer( sched, blk->role, FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID,
                             blk_idx, blk->gen, fec_idx, now_ns ) ) {
        fd_repair_blk_shred_req_set( blk, fec_idx );
      } else {
        blk->wait_fec_cnt = fd_uint_min( blk->wait_fec_cnt, fec_idx );
        sched->metrics.timeout_queue_full_paused++;
        (void)fd_repair_blk_treap_insert( repair, blk );
      }
    }
  }

  return FD_REPAIR_SCHED_META_ACCEPTED;
}

/* NEXT_DEADLINE, Observability & 1-to-1 Invariant Verifiers **********/

FD_FN_PURE long
fd_repair_sched_next_deadline( fd_repair_sched_t const * sched ) {
  long due = LONG_MAX;
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    fd_repair_timer_t const * prq = sched->timeout_prq[ r ];
    if( timeout_prq_cnt( prq ) > 0UL ) {
      long t_due = prq[ 0 ].timeout;
      if( sched->no_peer_until_ns > 0L && sched->no_peer_until_ns > t_due ) {
        t_due = sched->no_peer_until_ns;
      }
      if( sched->no_staked_peer_until_ns > 0L &&
          prq[ 0 ].attempt > 0U &&
          (r != (ulong)FD_REPAIR_ROLE_EAGER ||
           prq[ 0 ].kind == FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT ||
           prq[ 0 ].kind == FD_REPAIR_TIMER_FEC_SET_ROOT ||
           prq[ 0 ].kind == FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID) &&
          sched->no_staked_peer_until_ns > t_due ) {
        t_due = sched->no_staked_peer_until_ns;
      }
      if( t_due < due ) due = t_due;
    }
  }
  if( !pend_dlist_is_empty( sched->pend_dlist, sched->pend_pool ) ) {
    uint                        head_idx = (uint)pend_dlist_idx_peek_head( sched->pend_dlist, sched->pend_pool );
    fd_repair_pending_t const * head     = &sched->pend_pool[ head_idx ];
    long                        exp_ns   = safe_add_ns( head->req_ts, FD_REPAIR_SCHED_PENDING_TTL_NS );
    if( exp_ns < due ) due = exp_ns;
  }
  return due;
}

FD_FN_PURE long
fd_repair_sched_no_peer_until( fd_repair_sched_t const * sched ) {
  return sched->no_peer_until_ns;
}

FD_FN_PURE fd_repair_sched_metrics_t const *
fd_repair_sched_metrics( fd_repair_sched_t const * sched ) {
  return &sched->metrics;
}

FD_FN_PURE fd_pubkey_t const *
fd_repair_sched_identity_pubkey( fd_repair_sched_t const * sched ) {
  return &sched->identity_pubkey;
}

FD_FN_PURE ulong
fd_repair_sched_sign_max( fd_repair_sched_t const * sched ) {
  return sched->sign_max;
}

FD_FN_PURE ulong
fd_repair_sched_sign_used( fd_repair_sched_t const * sched ) {
  return sign_pool_used( sched->sign_pool );
}

FD_FN_PURE ulong
fd_repair_sched_sign_free( fd_repair_sched_t const * sched ) {
  return sign_pool_free( sched->sign_pool );
}

FD_FN_PURE ulong
fd_repair_sched_sign_free_tile( fd_repair_sched_t const * sched,
                                ulong                     sign_tile_idx ) {
  if( FD_UNLIKELY( sign_tile_idx >= sched->sign_tile_cnt ) ) return 0UL;
  return sched->sign_free[ sign_tile_idx ];
}

FD_FN_PURE int
fd_repair_sched_is_halted( fd_repair_sched_t const * sched ) {
  return sched->halt_signing;
}

FD_FN_PURE int
fd_repair_sched_has_sign_reserve( fd_repair_sched_t const * sched ) {
  return !sched->halt_signing && sign_pool_free( sched->sign_pool ) >= FD_REPAIR_SIGN_RESERVE;
}

FD_FN_PURE ulong
fd_repair_sched_timeout_pending_role( fd_repair_sched_t const * sched,
                                      uint                      role ) {
  if( FD_UNLIKELY( role >= FD_REPAIR_SCHED_ROLE_CNT ) ) return 0UL;
  return timeout_prq_cnt( sched->timeout_prq[ role ] );
}

FD_FN_PURE ulong
fd_repair_sched_timeout_pending( fd_repair_sched_t const * sched ) {
  ulong tot = 0UL;
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    tot += timeout_prq_cnt( sched->timeout_prq[ r ] );
  }
  return tot;
}

FD_FN_PURE ulong
fd_repair_sched_request_in_flight( fd_repair_sched_t const * sched ) {
  return pend_pool_used( sched->pend_pool );
}

FD_FN_PURE ulong
fd_repair_sched_timeout_overdue_nanos( fd_repair_sched_t const * sched,
                                       long                      now_ns ) {
  long earliest_due = LONG_MAX;
  int  has_any      = 0;
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    fd_repair_timer_t const * prq = sched->timeout_prq[ r ];
    if( timeout_prq_cnt( prq ) > 0UL ) {
      long due = prq[ 0 ].timeout;
      if( !has_any || due < earliest_due ) {
        earliest_due = due;
        has_any      = 1;
      }
    }
  }
  if( !has_any || now_ns <= earliest_due ) return 0UL;
  return (ulong)now_ns - (ulong)earliest_due;
}

int
fd_repair_sched_verify_blk_timers( fd_repair_sched_t const * sched,
                                   fd_repair_t const *       repair,
                                   fd_repair_blk_t const *   blk ) {
  if( FD_UNLIKELY( !sched || !repair || !blk ) ) return -1;
  if( blk == repair->root_blk ) return 0;
  if( FD_UNLIKELY( blk->role >= FD_REPAIR_SCHED_ROLE_CNT ) ) return -2;

  ulong blk_idx = (ulong)(blk - repair->blk_pool);
  if( FD_UNLIKELY( blk_idx >= repair->blk_max ) ) return -3;
  if( FD_UNLIKELY( repair->fec_blk_max > 1024UL ) ) return -4;

  uint  meta_cnt    = 0U;
  uint  orphan_cnt  = 0U;
  uint  highest_cnt = 0U;
  uchar root_cnt [ 1024 ];
  uchar shred_cnt[ 1024 ];
  fd_memset( root_cnt,  0, repair->fec_blk_max );
  fd_memset( shred_cnt, 0, repair->fec_blk_max );

  fd_repair_timer_t const * prq = sched->timeout_prq[ blk->role ];
  ulong                     cnt = timeout_prq_cnt( prq );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_repair_timer_t const * t = &prq[ i ];
    if( t->role != blk->role ) return -5;
    if( t->blk_idx != (uint)blk_idx || t->blk_gen != blk->gen ) continue;

    switch( t->kind ) {
    case FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT:
      if( !blk->is_by_id ) return -6;
      meta_cnt++;
      break;
    case FD_REPAIR_TIMER_ORPHAN:
      orphan_cnt++;
      break;
    case FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX:
      if( blk->is_by_id ) return -8;
      highest_cnt++;
      break;
    case FD_REPAIR_TIMER_FEC_SET_ROOT:
      if( !blk->is_by_id || (ulong)t->fec_idx >= repair->fec_blk_max ) return -9;
      if( root_cnt[ t->fec_idx ] < 255U ) root_cnt[ t->fec_idx ]++;
      break;
    case FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID:
      if( !blk->is_by_id || (ulong)t->fec_idx >= repair->fec_blk_max ) return -10;
      if( shred_cnt[ t->fec_idx ] < 255U ) shred_cnt[ t->fec_idx ]++;
      break;
    case FD_REPAIR_TIMER_WINDOW_INDEX:
      if( blk->is_by_id || (ulong)t->fec_idx >= repair->fec_blk_max ) return -11;
      if( shred_cnt[ t->fec_idx ] < 255U ) shred_cnt[ t->fec_idx ]++;
      break;
    default:
      return -12;
    }
  }

  if( meta_cnt    != (uint)blk->meta_req    ) return -13;
  if( orphan_cnt  != (uint)blk->orphan_req  ) return -14;
  if( highest_cnt != (uint)blk->highest_req ) return -15;
  for( uint k=0U; k<(uint)repair->fec_blk_max; k++ ) {
    if( root_cnt[ k ]  != (uchar)fd_repair_blk_root_req_test ( blk, k ) ) return -16;
    if( shred_cnt[ k ] != (uchar)fd_repair_blk_shred_req_test( blk, k ) ) return -17;
  }
  return 0;
}

int
fd_repair_sched_verify( fd_repair_sched_t const * sched,
                        fd_repair_t const *       repair ) {
  if( FD_UNLIKELY( !sched || !repair ) ) return -1;

  /* Verify per-sign-tile free credits never exceed depth and sum to sign_max - sign_used. */
  ulong free_sum = 0UL;
  for( ulong s=0UL; s<sched->sign_tile_cnt; s++ ) {
    if( sched->sign_free[ s ] > sched->sign_tile_depth ) return -2;
    free_sum += sched->sign_free[ s ];
  }
  if( free_sum + sign_pool_used( sched->sign_pool ) != sched->sign_max ) return -3;
  if( sign_disp_dlist_verify( sched->sign_disp_q, sched->sign_max, sched->sign_pool ) != 0 ) return -18;

  /* Verify min-heap order and timer -> flag direction across all 3 role queues. */
  for( ulong r=0UL; r<(ulong)FD_REPAIR_SCHED_ROLE_CNT; r++ ) {
    fd_repair_timer_t const * prq = sched->timeout_prq[ r ];
    ulong                     cnt = timeout_prq_cnt( prq );
    if( cnt > sched->timer_per_role ) return -4;

    for( ulong i=0UL; i<cnt; i++ ) {
      if( i > 0UL && timer_after( &prq[ (i - 1UL) >> 1 ], &prq[ i ] ) ) return -5;
      fd_repair_timer_t const * t = &prq[ i ];
      if( (ulong)t->role != r ) return -6;
      if( (ulong)t->blk_idx >= repair->blk_max ) return -7;

      if( repair->root != ULONG_MAX ) {
        fd_repair_blk_t const * blk = &repair->blk_pool[ t->blk_idx ];
        if( blk->gen == t->blk_gen && (ulong)blk->role == r && blk != repair->root_blk ) {
          if( !is_timer_enq_flag_set( repair, blk, t->kind, t->fec_idx ) ) return -8;
        }
      }
    }
  }

  /* Verify flag -> timer bijection on every live block in repair->blk_map. */
  if( repair->root != ULONG_MAX ) {
    for( fd_repair_blk_map_iter_t it = fd_repair_blk_map_iter_init( repair->blk_map, repair->blk_pool );
         !fd_repair_blk_map_iter_done( it, repair->blk_map, repair->blk_pool );
         it = fd_repair_blk_map_iter_next( it, repair->blk_map, repair->blk_pool ) ) {
      fd_repair_blk_t const * blk = fd_repair_blk_map_iter_ele_const( it, repair->blk_map, repair->blk_pool );
      int rc = fd_repair_sched_verify_blk_timers( sched, repair, blk );
      if( rc != 0 ) return rc;
    }
  }

  return 0;
}
