#include "fd_repair_strat.h"
#include "fd_repair_serde.h"
#include "../../util/net/fd_ip4.h"

#define LRU_NONE   (0U)
#define LRU_UNMEAS (1U)
#define LRU_MEAS   (2U)

#define DLIST_NAME  lru_dlist
#define DLIST_ELE_T fd_repair_strat_peer_t
#define DLIST_IDX_T uint
#define DLIST_PREV  lru_prev
#define DLIST_NEXT  lru_next
#include "../../util/tmpl/fd_dlist.c"

#define DLIST_NAME  ping_dlist
#define DLIST_ELE_T fd_repair_strat_peer_t
#define DLIST_IDX_T uint
#define DLIST_PREV  ping_prev
#define DLIST_NEXT  ping_next
#include "../../util/tmpl/fd_dlist.c"

#define PEER_STAKE_BEFORE(a,b) ((a).stake > (b).stake ? 1 : ((a).stake < (b).stake ? 0 : (memcmp( (a).id_key.uc, (b).id_key.uc, 32UL ) > 0)))
#define SORT_NAME              peer_stake_sort
#define SORT_KEY_T             fd_repair_strat_peer_t
#define SORT_BEFORE(a,b)       PEER_STAKE_BEFORE((a),(b))
#include "../../util/tmpl/fd_sort.c"

struct strat_layout {
  fd_repair_strat_t * strat;
  void *              peers0;
  void *              peers1;
  void *              map0;
  void *              map1;
  uint *              free_stk;
  void *              lru_unmeas;
  void *              lru_meas;
  void *              ping_q;
  void *              buckets[ FD_REPAIR_STRAT_BUCKET_CNT ];
  ulong               chain_cnt;
  ulong               footprint;
};
typedef struct strat_layout strat_layout_t;

static int
compute_layout( void *           shmem,
                ulong            peer_max,
                strat_layout_t * out ) {
  if( FD_UNLIKELY( !peer_max || peer_max > FD_REPAIR_STRAT_PEER_MAX ) ) return 0;
  ulong chain_cnt = fd_repair_strat_peer_map_chain_cnt_est( peer_max );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  out->strat      = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_strat_align(),          sizeof(fd_repair_strat_t)              );
  out->peers0     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_strat_peer_t),  sizeof(fd_repair_strat_peer_t)*peer_max );
  out->peers1     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_strat_peer_t),  sizeof(fd_repair_strat_peer_t)*peer_max );
  out->map0       = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_strat_peer_map_align(), fd_repair_strat_peer_map_footprint( chain_cnt ) );
  out->map1       = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_strat_peer_map_align(), fd_repair_strat_peer_map_footprint( chain_cnt ) );
  out->free_stk   = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    sizeof(uint)*peer_max                  );
  out->lru_unmeas = FD_SCRATCH_ALLOC_APPEND( l, lru_dlist_align(),                lru_dlist_footprint()                  );
  out->lru_meas   = FD_SCRATCH_ALLOC_APPEND( l, lru_dlist_align(),                lru_dlist_footprint()                  );
  out->ping_q     = FD_SCRATCH_ALLOC_APPEND( l, ping_dlist_align(),               ping_dlist_footprint()                 );
  for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
    out->buckets[ b ] = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_strat_set_align(), fd_repair_strat_set_footprint() );
  }
  out->chain_cnt = chain_cnt;
  out->footprint = FD_SCRATCH_ALLOC_FINI( l, fd_repair_strat_align() ) - (ulong)shmem;
  return 1;
}

static inline ulong
peer_bucket( fd_repair_strat_peer_t const * peer ) {
  if( FD_UNLIKELY( !peer->srtt_ns ) ) return FD_REPAIR_STRAT_BUCKET_UNMEASURED;
  long score = peer->srtt_ns + ( peer->rttvar_ns >> 2 );
  if( FD_LIKELY( score <  25L*1000000L ) ) return FD_REPAIR_STRAT_BUCKET_25MS;
  if( FD_LIKELY( score <  50L*1000000L ) ) return FD_REPAIR_STRAT_BUCKET_50MS;
  if( FD_LIKELY( score < 100L*1000000L ) ) return FD_REPAIR_STRAT_BUCKET_100MS;
  if( FD_LIKELY( score < 200L*1000000L ) ) return FD_REPAIR_STRAT_BUCKET_200MS;
  return FD_REPAIR_STRAT_BUCKET_SLOW;
}

static inline int
addr_is_valid( uint   ip4,
               ushort port_net,
               int    allow_private ) {
  if( FD_UNLIKELY( !ip4 || !port_net ) ) return 0;
  if( FD_UNLIKELY( fd_ip4_addr_is_mcast( ip4 ) || fd_ip4_addr_is_bcast( ip4 ) ) ) return 0;
  return allow_private || fd_ip4_addr_is_public( ip4 );
}

static inline lru_dlist_t *
lru_ptr( fd_repair_strat_t * self,
         uchar               kind ) {
  if( kind == LRU_UNMEAS ) return (lru_dlist_t *)self->lru_unmeas;
  if( kind == LRU_MEAS   ) return (lru_dlist_t *)self->lru_meas;
  return NULL;
}

static inline void
lru_unlink( fd_repair_strat_t * self,
            ulong               idx ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  lru_dlist_t * dl = lru_ptr( self, peer->lru_kind );
  if( !dl ) return;
  lru_dlist_idx_remove( dl, (uint)idx, self->cur.peers );
  peer->lru_kind = LRU_NONE;
}

static inline void
lru_touch( fd_repair_strat_t * self,
           ulong               idx ) {
  lru_dlist_t * dl = lru_ptr( self, self->cur.peers[ idx ].lru_kind );
  if( !dl ) return;
  lru_dlist_idx_remove   ( dl, (uint)idx, self->cur.peers );
  lru_dlist_idx_push_tail( dl, (uint)idx, self->cur.peers );
}

static inline void
ping_q_push( fd_repair_strat_t * self,
             ulong               idx ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  if( peer->in_ping_q || !peer->ip4 ) return;
  ping_dlist_idx_push_tail( (ping_dlist_t *)self->ping_q, (uint)idx, self->cur.peers );
  peer->in_ping_q = 1U;
}

static inline void
ping_q_unlink( fd_repair_strat_t * self,
               ulong               idx ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  if( !peer->in_ping_q ) return;
  ping_dlist_idx_remove( (ping_dlist_t *)self->ping_q, (uint)idx, self->cur.peers );
  peer->in_ping_q = 0U;
}

static void
sync_peer( fd_repair_strat_t * self,
           ulong               idx ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  fd_repair_strat_set_remove( self->buckets[ peer->bucket ], idx );
  peer->bucket = (uchar)peer_bucket( peer );
  if( FD_LIKELY( peer->in_use && peer->ip4 && peer->out_cnt < FD_REPAIR_STRAT_INFLIGHT_MAX ) ) {
    fd_repair_strat_set_insert( self->buckets[ peer->bucket ], idx );
  }

  uchar want_lru = LRU_NONE;
  if( peer->in_use && idx >= self->staked_cnt && peer->out_cnt == 0U && peer->ip4 ) {
    want_lru = peer->srtt_ns ? LRU_MEAS : LRU_UNMEAS;
  }
  if( peer->lru_kind != want_lru ) {
    lru_unlink( self, idx );
    lru_dlist_t * dl = lru_ptr( self, want_lru );
    if( dl ) {
      lru_dlist_idx_push_tail( dl, (uint)idx, self->cur.peers );
      peer->lru_kind = want_lru;
    }
  }
}

static void
deactivate_staked_addr( fd_repair_strat_t * self,
                        ulong               idx ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  peer->ip4         = 0U;
  peer->port_net    = 0U;
  peer->ping_armed  = 0U;
  peer->ping_probed = 0U;
  ping_q_unlink( self, idx );
  sync_peer( self, idx );
}

static void
release_unstaked( fd_repair_strat_t * self,
                  ulong               idx ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  peer->ip4         = 0U;
  peer->port_net    = 0U;
  peer->out_cnt     = 0U;
  peer->ping_armed  = 0U;
  peer->ping_probed = 0U;
  ping_q_unlink( self, idx );
  lru_unlink( self, idx );
  fd_repair_strat_set_remove( self->buckets[ peer->bucket ], idx );
  fd_repair_strat_peer_map_ele_remove_fast( self->cur.map, peer, self->cur.peers );
  peer->in_use = 0U;
  self->free[ self->free_cnt++ ] = (uint)idx;
}

static inline fd_repair_strat_peer_t *
commit_pick( fd_repair_strat_t * self,
             ulong               idx,
             long                now ) {
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  peer->out_cnt++;
  fd_repair_strat_arm_ping( peer, now );
  sync_peer( self, idx );
  return peer;
}

static inline void
ewma_sample( long * srtt,
             long * rttvar,
             long   sample ) {
  long s = fd_long_min( fd_long_max( sample, 1L ), FD_REPAIR_STRAT_RTT_MAX_NS );
  if( FD_UNLIKELY( !*srtt ) ) {
    *srtt   = s;
    *rttvar = s / 2L;
    return;
  }
  long diff = *srtt >= s ? ( *srtt - s ) : ( s - *srtt );
  *rttvar   = ( 3L * (*rttvar) + diff ) / 4L;
  *srtt     = ( 7L * (*srtt)   + s    ) / 8L;
}

FD_FN_CONST ulong
fd_repair_strat_align( void ) {
  return 128UL;
}

FD_FN_CONST ulong
fd_repair_strat_footprint( ulong peer_max ) {
  strat_layout_t lay;
  return compute_layout( NULL, peer_max, &lay ) ? lay.footprint : 0UL;
}

void *
fd_repair_strat_new( void *              shmem,
                     ulong               peer_max,
                     ulong               seed,
                     fd_pubkey_t const * identity_key,
                     int                 allow_private_address ) {
  if( FD_UNLIKELY( !shmem || !fd_ulong_is_aligned( (ulong)shmem, fd_repair_strat_align() ) ) ) return NULL;
  strat_layout_t lay;
  if( FD_UNLIKELY( !compute_layout( shmem, peer_max, &lay ) ) ) return NULL;

  fd_memset( lay.strat,  0, sizeof(fd_repair_strat_t)               );
  fd_memset( lay.peers0, 0, sizeof(fd_repair_strat_peer_t)*peer_max );
  fd_memset( lay.peers1, 0, sizeof(fd_repair_strat_peer_t)*peer_max );

  if( FD_UNLIKELY( !fd_repair_strat_peer_map_new( lay.map0, lay.chain_cnt, seed ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_repair_strat_peer_map_new( lay.map1, lay.chain_cnt, seed ) ) ) return NULL;
  if( FD_UNLIKELY( !lru_dlist_new ( lay.lru_unmeas ) ) ) return NULL;
  if( FD_UNLIKELY( !lru_dlist_new ( lay.lru_meas   ) ) ) return NULL;
  if( FD_UNLIKELY( !ping_dlist_new( lay.ping_q     ) ) ) return NULL;

  for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
    if( FD_UNLIKELY( !fd_repair_strat_set_new( lay.buckets[ b ] ) ) ) return NULL;
    lay.strat->cursor[ b ] = fd_ulong_hash( seed ^ b ) % peer_max;
  }
  for( ulong i=0UL; i<peer_max; i++ ) lay.free_stk[ i ] = (uint)( peer_max - 1UL - i );

  lay.strat->peer_max              = peer_max;
  lay.strat->free_cnt              = peer_max;
  lay.strat->seed                  = seed;
  lay.strat->allow_private_address = !!allow_private_address;
  lay.strat->self_staked_slot      = UINT_MAX;
  if( identity_key ) lay.strat->identity_key = *identity_key;
  return shmem;
}

fd_repair_strat_t *
fd_repair_strat_join( void * shstrat ) {
  if( FD_UNLIKELY( !shstrat || !fd_ulong_is_aligned( (ulong)shstrat, fd_repair_strat_align() ) ) ) return NULL;
  strat_layout_t lay;
  if( FD_UNLIKELY( !compute_layout( shstrat, ((fd_repair_strat_t const *)shstrat)->peer_max, &lay ) ) ) return NULL;

  int swapped = (int)( lay.strat->epoch_cnt & 1UL );
  lay.strat->cur.peers  = (fd_repair_strat_peer_t *)( swapped ? lay.peers1 : lay.peers0 );
  lay.strat->old.peers  = (fd_repair_strat_peer_t *)( swapped ? lay.peers0 : lay.peers1 );
  lay.strat->cur.map    = fd_repair_strat_peer_map_join( swapped ? lay.map1 : lay.map0 );
  lay.strat->old.map    = fd_repair_strat_peer_map_join( swapped ? lay.map0 : lay.map1 );
  lay.strat->free       = lay.free_stk;
  lay.strat->lru_unmeas = lru_dlist_join ( lay.lru_unmeas );
  lay.strat->lru_meas   = lru_dlist_join ( lay.lru_meas   );
  lay.strat->ping_q     = ping_dlist_join( lay.ping_q     );
  for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
    lay.strat->buckets[ b ] = fd_repair_strat_set_join( lay.buckets[ b ] );
  }
  if( FD_UNLIKELY( !lay.strat->cur.map || !lay.strat->old.map ||
                   !lay.strat->lru_unmeas || !lay.strat->lru_meas || !lay.strat->ping_q ) ) return NULL;
  return lay.strat;
}

void *
fd_repair_strat_leave( fd_repair_strat_t * self ) {
  if( FD_UNLIKELY( !self ) ) return NULL;
  for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
    if( self->buckets[ b ] ) fd_repair_strat_set_leave( self->buckets[ b ] );
  }
  if( self->ping_q     ) ping_dlist_leave( (ping_dlist_t *)self->ping_q   );
  if( self->lru_meas   ) lru_dlist_leave ( (lru_dlist_t *)self->lru_meas   );
  if( self->lru_unmeas ) lru_dlist_leave ( (lru_dlist_t *)self->lru_unmeas );
  if( self->old.map    ) fd_repair_strat_peer_map_leave( self->old.map     );
  if( self->cur.map    ) fd_repair_strat_peer_map_leave( self->cur.map     );
  return (void *)self;
}

void *
fd_repair_strat_delete( void * shstrat ) {
  if( FD_UNLIKELY( !shstrat || !fd_ulong_is_aligned( (ulong)shstrat, fd_repair_strat_align() ) ) ) return NULL;
  strat_layout_t lay;
  if( FD_UNLIKELY( !compute_layout( shstrat, ((fd_repair_strat_t const *)shstrat)->peer_max, &lay ) ) ) return NULL;

  for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) fd_repair_strat_set_delete( lay.buckets[ b ] );
  ping_dlist_delete( lay.ping_q     );
  lru_dlist_delete ( lay.lru_meas   );
  lru_dlist_delete ( lay.lru_unmeas );
  fd_repair_strat_peer_map_delete( lay.map1 );
  fd_repair_strat_peer_map_delete( lay.map0 );
  return shstrat;
}

void
fd_repair_strat_set_identity( fd_repair_strat_t * self,
                              fd_pubkey_t const * identity_key ) {
  if( FD_UNLIKELY( !self || !identity_key || fd_pubkey_eq( &self->identity_key, identity_key ) ) ) return;

  if( self->self_staked_slot != UINT_MAX ) {
    ulong                    prev_idx  = (ulong)self->self_staked_slot;
    fd_repair_strat_peer_t * prev_self = &self->cur.peers[ prev_idx ];
    prev_self->ip4         = 0U;
    prev_self->port_net    = 0U;
    prev_self->out_cnt     = 0U;
    prev_self->lru_kind    = LRU_NONE;
    prev_self->in_ping_q   = 0U;
    prev_self->ping_armed  = 0U;
    prev_self->ping_probed = 0U;
    prev_self->in_use      = 1U;
    fd_repair_strat_peer_map_ele_insert( self->cur.map, prev_self, self->cur.peers );
    sync_peer( self, prev_idx );
    self->self_staked_slot = UINT_MAX;
  }

  self->identity_key = *identity_key;

  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, identity_key );
  if( !peer ) return;

  ulong idx = (ulong)( peer - self->cur.peers );
  if( idx >= self->staked_cnt ) {
    release_unstaked( self, idx );
    return;
  }
  self->self_staked_slot = (uint)idx;
  peer->out_cnt          = 0U;
  deactivate_staked_addr( self, idx );
  fd_repair_strat_peer_map_ele_remove_fast( self->cur.map, peer, self->cur.peers );
  peer->in_use           = 0U;
}

void
fd_repair_strat_set_shred_version( fd_repair_strat_t * self,
                                   ushort              expected_shred_version ) {
  if( FD_UNLIKELY( !self ) ) return;
  self->expected_shred_version = expected_shred_version;
  if( !expected_shred_version ) return;

  for( ulong idx=0UL; idx<self->peer_max; idx++ ) {
    fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
    if( !peer->in_use || !peer->ip4 || peer->shred_version == expected_shred_version ) continue;
    if( idx >= self->staked_cnt ) release_unstaked( self, idx );
    else                          deactivate_staked_addr( self, idx );
  }
}

void
fd_repair_strat_epoch_advanced( fd_repair_strat_t *       self,
                                fd_stake_weight_t const * ids,
                                ulong                     id_cnt ) {
  if( FD_UNLIKELY( !self ) ) return;

  fd_repair_strat_order_t prev_cur = self->cur;
  self->cur = self->old;
  self->old = prev_cur;

  fd_repair_strat_peer_map_reset( self->cur.map );
  lru_dlist_remove_all ( (lru_dlist_t *)self->lru_unmeas, self->cur.peers );
  lru_dlist_remove_all ( (lru_dlist_t *)self->lru_meas,   self->cur.peers );
  ping_dlist_remove_all( (ping_dlist_t *)self->ping_q,    self->cur.peers );

  uint old_self_slot     = self->self_staked_slot;
  self->epoch_cnt++;
  self->self_staked_slot = UINT_MAX;
  for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
    fd_repair_strat_set_null( self->buckets[ b ] );
    self->cursor[ b ] = fd_ulong_hash( self->seed ^ ( self->epoch_cnt << 8 ) ^ b ) % self->peer_max;
  }

  ulong cnt    = 0UL;
  int   sorted = 1;
  for( ulong i=0UL; ids && i<id_cnt; i++ ) {
    ulong stake = ids[ i ].stake;
    if( !stake ) continue;

    fd_repair_strat_peer_t * dup = fd_repair_strat_peer_map_ele_query( self->cur.map, &ids[ i ].key, NULL, self->cur.peers );
    if( FD_UNLIKELY( dup ) ) {
      dup->stake = fd_ulong_sat_add( dup->stake, stake );
      sorted     = 0;
      continue;
    }

    if( FD_LIKELY( cnt < self->peer_max ) ) {
      fd_repair_strat_peer_t * dst = &self->cur.peers[ cnt ];
      dst->id_key = ids[ i ].key;
      dst->stake  = stake;
      if( cnt > 0UL && PEER_STAKE_BEFORE( *dst, self->cur.peers[ cnt - 1UL ] ) ) sorted = 0;
      fd_repair_strat_peer_map_ele_insert( self->cur.map, dst, self->cur.peers );
      cnt++;
    } else {
      ulong min_j = 0UL;
      for( ulong j=1UL; j<cnt; j++ ) {
        if( PEER_STAKE_BEFORE( self->cur.peers[ min_j ], self->cur.peers[ j ] ) ) min_j = j;
      }
      fd_repair_strat_peer_t cand = { .id_key = ids[ i ].key, .stake = stake };
      if( PEER_STAKE_BEFORE( cand, self->cur.peers[ min_j ] ) ) {
        fd_repair_strat_peer_map_ele_remove_fast( self->cur.map, &self->cur.peers[ min_j ], self->cur.peers );
        self->cur.peers[ min_j ].id_key = cand.id_key;
        self->cur.peers[ min_j ].stake  = cand.stake;
        fd_repair_strat_peer_map_ele_insert( self->cur.map, &self->cur.peers[ min_j ], self->cur.peers );
        sorted = 0;
      }
    }
  }

  fd_repair_strat_peer_map_reset( self->cur.map );
  if( FD_UNLIKELY( !sorted && cnt > 1UL ) ) peer_stake_sort_inplace( self->cur.peers, cnt );

  self->staked_cnt = cnt;
  for( ulong rank=0UL; rank<cnt; rank++ ) {
    fd_repair_strat_peer_t *       peer  = &self->cur.peers[ rank ];
    fd_pubkey_t                    key   = peer->id_key;
    ulong                          stake = peer->stake;
    fd_repair_strat_peer_t const * prev  = fd_repair_strat_peer_map_ele_query_const( self->old.map, &key, NULL, self->old.peers );
    if( !prev && old_self_slot < self->peer_max && fd_pubkey_eq( &self->old.peers[ old_self_slot ].id_key, &key ) ) {
      prev = &self->old.peers[ old_self_slot ];
    }
    if( prev ) {
      *peer           = *prev;
      peer->stake     = stake;
      peer->lru_kind  = LRU_NONE;
      peer->in_ping_q = 0U;
    } else {
      fd_memset( peer, 0, sizeof(fd_repair_strat_peer_t) );
      peer->id_key = key;
      peer->stake  = stake;
      peer->bucket = FD_REPAIR_STRAT_BUCKET_UNMEASURED;
    }
    if( FD_UNLIKELY( fd_pubkey_eq( &key, &self->identity_key ) ) ) {
      self->self_staked_slot = (uint)rank;
      peer->ip4              = 0U;
      peer->port_net         = 0U;
      peer->out_cnt          = 0U;
      peer->ping_armed       = 0U;
      peer->ping_probed      = 0U;
      peer->in_use           = 0U;
      continue;
    }
    peer->in_use = 1U;
    fd_repair_strat_peer_map_ele_insert( self->cur.map, peer, self->cur.peers );
    sync_peer( self, rank );
    if( peer->ip4 && ( !peer->ping_probed || ( prev && prev->in_ping_q ) ) ) ping_q_push( self, rank );
  }

  for( ulong idx=cnt; idx<self->peer_max; idx++ ) {
    self->cur.peers[ idx ].in_use    = 0U;
    self->cur.peers[ idx ].lru_kind  = LRU_NONE;
    self->cur.peers[ idx ].in_ping_q = 0U;
  }
  self->free_cnt = 0UL;
  for( ulong i=self->peer_max; i>cnt; i-- ) self->free[ self->free_cnt++ ] = (uint)( i - 1UL );

  /* Carry active unstaked peers: in-flight first, then measured, then unmeasured. */
  for( int tier=0; tier<3; tier++ ) {
    for( ulong i=0UL; i<self->peer_max && self->free_cnt > 0UL; i++ ) {
      fd_repair_strat_peer_t const * prev = &self->old.peers[ i ];
      if( !prev->in_use || !prev->ip4 || fd_pubkey_eq( &prev->id_key, &self->identity_key ) ) continue;
      if( fd_repair_strat_peer_map_ele_query_const( self->cur.map, &prev->id_key, NULL, self->cur.peers ) ) continue;
      int prev_tier = prev->out_cnt ? 0 : ( prev->srtt_ns ? 1 : 2 );
      if( prev_tier != tier ) continue;

      ulong                    idx  = self->free[ --self->free_cnt ];
      fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
      *peer           = *prev;
      peer->stake     = 0UL;
      peer->lru_kind  = LRU_NONE;
      peer->in_ping_q = 0U;
      fd_repair_strat_peer_map_ele_insert( self->cur.map, peer, self->cur.peers );
      sync_peer( self, idx );
      if( prev->in_ping_q ) ping_q_push( self, idx );
    }
  }
}

ulong
fd_repair_strat_slot_remap( fd_repair_strat_t const * self,
                            ulong                     idx ) {
  if( FD_UNLIKELY( !self || !self->epoch_cnt || idx >= self->peer_max || !self->old.peers[ idx ].in_use ) ) return ULONG_MAX;
  fd_repair_strat_peer_t const * peer = fd_repair_strat_query_const( self, &self->old.peers[ idx ].id_key );
  return peer ? (ulong)( peer - self->cur.peers ) : ULONG_MAX;
}

static fd_repair_strat_peer_t *
acquire_unstaked( fd_repair_strat_t * self,
                  fd_pubkey_t const * id_key ) {
  if( FD_UNLIKELY( !self->free_cnt ) ) {
    lru_dlist_t * unmeas = (lru_dlist_t *)self->lru_unmeas;
    lru_dlist_t * meas   = (lru_dlist_t *)self->lru_meas;
    if( !lru_dlist_is_empty( unmeas, self->cur.peers ) ) {
      release_unstaked( self, lru_dlist_idx_peek_head( unmeas, self->cur.peers ) );
    } else if( !lru_dlist_is_empty( meas, self->cur.peers ) ) {
      release_unstaked( self, lru_dlist_idx_peek_head( meas, self->cur.peers ) );
    } else {
      return NULL;
    }
  }

  ulong                    idx  = self->free[ --self->free_cnt ];
  fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
  fd_memset( peer, 0, sizeof(fd_repair_strat_peer_t) );
  peer->id_key = *id_key;
  peer->in_use = 1U;
  peer->bucket = FD_REPAIR_STRAT_BUCKET_UNMEASURED;
  fd_repair_strat_peer_map_ele_insert( self->cur.map, peer, self->cur.peers );
  return peer;
}

fd_repair_strat_peer_t *
fd_repair_strat_contact_info_set( fd_repair_strat_t * self,
                                  fd_pubkey_t const * id_key,
                                  uint                ip4,
                                  ushort              port_net,
                                  ushort              shred_version ) {
  if( FD_UNLIKELY( !self || !id_key || fd_pubkey_eq( id_key, &self->identity_key ) ) ) return NULL;

  int valid = addr_is_valid( ip4, port_net, self->allow_private_address ) &&
              ( self->expected_shred_version == 0U || shred_version == self->expected_shred_version );
  if( FD_UNLIKELY( !valid ) ) {
    fd_repair_strat_contact_info_removed( self, id_key );
    return NULL;
  }

  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, id_key );
  if( !peer ) {
    peer = acquire_unstaked( self, id_key );
    if( FD_UNLIKELY( !peer ) ) return NULL;
  }

  ulong idx           = (ulong)( peer - self->cur.peers );
  int   addr_changed  = ( peer->ip4 != ip4 || peer->port_net != port_net );
  peer->shred_version = shred_version;
  if( addr_changed ) {
    peer->ip4         = ip4;
    peer->port_net    = port_net;
    peer->srtt_ns     = 0L;
    peer->rttvar_ns   = 0L;
    peer->ping_ts     = 0L;
    peer->ping_armed  = 0U;
    peer->ping_probed = 0U;
    if( idx < self->staked_cnt ) ping_q_push( self, idx );
  }
  sync_peer( self, idx );
  return peer;
}

fd_repair_strat_peer_t *
fd_repair_strat_contact_info( fd_repair_strat_t *              self,
                              fd_pubkey_t const *              id_key,
                              fd_gossip_contact_info_t const * ci ) {
  if( FD_UNLIKELY( !self || !id_key || !ci ) ) return NULL;
  fd_gossip_socket_t const * sock = &ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_SERVE_REPAIR ];
  if( FD_UNLIKELY( sock->is_ipv6 ) ) {
    fd_repair_strat_contact_info_removed( self, id_key );
    return NULL;
  }
  return fd_repair_strat_contact_info_set( self, id_key, sock->ip4, sock->port, ci->shred_version );
}

void
fd_repair_strat_contact_info_removed( fd_repair_strat_t * self,
                                      fd_pubkey_t const * id_key ) {
  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, id_key );
  if( !peer ) return;
  ulong idx = (ulong)( peer - self->cur.peers );
  if( idx >= self->staked_cnt ) release_unstaked( self, idx );
  else                          deactivate_staked_addr( self, idx );
}

fd_repair_strat_peer_t *
fd_repair_strat_handle_gossip( fd_repair_strat_t *                self,
                               fd_gossip_update_message_t const * msg ) {
  if( FD_UNLIKELY( !self || !msg ) ) return NULL;
  fd_pubkey_t origin;
  fd_memcpy( origin.uc, msg->origin, sizeof(fd_pubkey_t) );
  if( msg->tag == FD_GOSSIP_UPDATE_TAG_CONTACT_INFO ) return fd_repair_strat_contact_info( self, &origin, msg->contact_info->value );
  if( msg->tag == FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE ) fd_repair_strat_contact_info_removed( self, &origin );
  return NULL;
}

static inline int
peer_is_bad_proof_banned( fd_repair_strat_peer_t const * peer,
                          long                           now ) {
  return peer->bad_proof_ban_ts > 0L && peer->bad_proof_ban_ts > now;
}

static inline int
banned_better( fd_repair_strat_peer_t const * cand,
               ulong                          cand_idx,
               fd_repair_strat_peer_t const * best,
               ulong                          best_idx,
               long                           now,
               ulong                          avoid ) {
  int cand_bp = peer_is_bad_proof_banned( cand, now );
  int best_bp = peer_is_bad_proof_banned( best, now );
  if( cand_bp != best_bp ) return cand_bp < best_bp;

  int cand_av = ( cand_idx == avoid );
  int best_av = ( best_idx == avoid );
  if( cand_av != best_av ) return cand_av < best_av;

  if( cand->ban_ts != best->ban_ts ) return cand->ban_ts < best->ban_ts;
  return cand->out_cnt < best->out_cnt;
}

static fd_repair_strat_peer_t *
pick_from_buckets( fd_repair_strat_t * self,
                   long                now,
                   int                 staked,
                   int                 explore,
                   ulong               avoid ) {
  ulong end = staked ? self->staked_cnt : self->peer_max;
  if( FD_UNLIKELY( !end ) ) return NULL;

  int   fallback    = 0;
  ulong banned_best = ULONG_MAX;
  for( ulong i=0UL; i<FD_REPAIR_STRAT_BUCKET_CNT; i++ ) {
    ulong b = explore ? ( ( i + FD_REPAIR_STRAT_BUCKET_UNMEASURED ) % FD_REPAIR_STRAT_BUCKET_CNT ) : i;
    fd_repair_strat_set_t const * set   = self->buckets[ b ];
    ulong                         start = self->cursor[ b ];

    ulong cand[ 2 ];
    ulong cand_cnt = 0UL;
    ulong first    = ULONG_MAX;
    int   wrap     = 0;
    ulong idx      = fd_repair_strat_set_const_iter_next( set, start );
    while( cand_cnt < 2UL ) {
      if( FD_UNLIKELY( fd_repair_strat_set_const_iter_done( idx ) || idx >= end ) ) {
        if( wrap ) break;
        wrap = 1;
        idx  = fd_repair_strat_set_const_iter_init( set );
        continue;
      }
      if( FD_UNLIKELY( wrap && idx > start ) ) break;
      if( FD_LIKELY( self->cur.peers[ idx ].ban_ts <= now ) ) {
        if( first == ULONG_MAX ) first = idx;
        if( FD_LIKELY( idx != avoid ) ) cand[ cand_cnt++ ] = idx;
        else                            fallback = 1;
      } else if( banned_best == ULONG_MAX ||
                 banned_better( &self->cur.peers[ idx ], idx,
                                &self->cur.peers[ banned_best ], banned_best,
                                now, avoid ) ) {
        banned_best = idx;
      }
      idx = fd_repair_strat_set_const_iter_next( set, idx );
    }
    if( FD_UNLIKELY( !cand_cnt ) ) continue;

    fd_repair_strat_peer_t const * c0  = &self->cur.peers[ cand[ 0 ] ];
    fd_repair_strat_peer_t const * c1  = &self->cur.peers[ cand[ cand_cnt - 1UL ] ];
    ulong                          s0  = (ulong)( c0->srtt_ns + 1L ) * (ulong)( c0->out_cnt + 1U );
    ulong                          s1  = (ulong)( c1->srtt_ns + 1L ) * (ulong)( c1->out_cnt + 1U );
    ulong                          won = ( s1 < s0 ) ? cand[ cand_cnt - 1UL ] : cand[ 0 ];

    self->cursor[ b ] = first;
    return commit_pick( self, won, now );
  }

  if( fallback )                 return commit_pick( self, avoid,       now );
  if( banned_best != ULONG_MAX ) return commit_pick( self, banned_best, now );
  return NULL;
}

fd_repair_strat_peer_t *
fd_repair_strat_pick( fd_repair_strat_t * self,
                      long                now,
                      int                 staked,
                      ulong               avoid ) {
  if( FD_UNLIKELY( !self ) ) return NULL;
  int explore = ( avoid == ULONG_MAX ) && !( ++self->pick_cnt % FD_REPAIR_STRAT_EXPLORE );
  return pick_from_buckets( self, now, staked, explore, avoid );
}

static inline int
peer_is_eligible( fd_repair_strat_t const *      self,
                  fd_repair_strat_peer_t const * peer ) {
  if( FD_UNLIKELY( !peer->in_use || !peer->ip4 || !peer->port_net ) ) return 0;
  if( FD_UNLIKELY( peer->out_cnt >= FD_REPAIR_STRAT_INFLIGHT_MAX ) ) return 0;
  if( FD_UNLIKELY( self->expected_shred_version != 0U &&
                   peer->shred_version != self->expected_shred_version ) ) return 0;
  if( FD_UNLIKELY( fd_pubkey_eq( &peer->id_key, &self->identity_key ) ) ) return 0;
  return addr_is_valid( peer->ip4, peer->port_net, self->allow_private_address );
}

static inline int
peer_can_pick( fd_repair_strat_t const *      self,
               fd_repair_strat_peer_t const * peer,
               long                           now ) {
  return peer_is_eligible( self, peer ) && peer->ban_ts <= now;
}

static fd_repair_strat_peer_t *
pick_staked_range( fd_repair_strat_t * self,
                   ulong               lo,
                   ulong               hi,
                   long                now,
                   ulong               avoid,
                   ulong               r,
                   int                 rank_bias ) {
  ulong m = 0UL;
  for( ulong idx=lo; idx<hi; idx++ ) {
    if( idx != avoid && peer_can_pick( self, &self->cur.peers[ idx ], now ) ) m++;
  }
  if( !m ) return NULL;
  ulong k = rank_bias ? fd_ulong_min( ( r & UINT_MAX ) % m, ( r >> 32 ) % m ) : ( r % m );
  for( ulong idx=lo; idx<hi; idx++ ) {
    if( idx == avoid || !peer_can_pick( self, &self->cur.peers[ idx ], now ) ) continue;
    if( k-- ) continue;
    return commit_pick( self, idx, now );
  }
  return NULL;
}

fd_repair_strat_peer_t *
fd_repair_strat_pick_staked( fd_repair_strat_t * self,
                             long                now,
                             ulong               avoid,
                             ulong               r ) {
  if( FD_UNLIKELY( !self || !self->staked_cnt ) ) return NULL;
  ulong top_n = fd_ulong_min( self->staked_cnt, FD_REPAIR_STRAT_ESCAPE_TOP );
  fd_repair_strat_peer_t * p = pick_staked_range( self, 0UL, top_n, now, avoid, r, 1 );
  if( p ) return p;
  p = pick_staked_range( self, top_n, self->staked_cnt, now, avoid, r, 0 );
  if( p ) return p;
  if( avoid < self->staked_cnt && peer_can_pick( self, &self->cur.peers[ avoid ], now ) ) {
    return commit_pick( self, avoid, now );
  }

  ulong banned_best = ULONG_MAX;
  for( ulong idx=0UL; idx<self->staked_cnt; idx++ ) {
    fd_repair_strat_peer_t const * cand = &self->cur.peers[ idx ];
    if( !peer_is_eligible( self, cand ) ) continue;
    if( banned_best == ULONG_MAX ||
        banned_better( cand, idx, &self->cur.peers[ banned_best ], banned_best, now, avoid ) ) {
      banned_best = idx;
    }
  }
  return banned_best != ULONG_MAX ? commit_pick( self, banned_best, now ) : NULL;
}

fd_repair_strat_peer_t *
fd_repair_strat_pick_mode( fd_repair_strat_t * self,
                           int                 mode,
                           long                now,
                           ulong               avoid,
                           ulong               r ) {
  if( FD_UNLIKELY( !self ) ) return NULL;
  if( mode == FD_REPAIR_STRAT_PICK_ESCAPE ) {
    return fd_repair_strat_pick_staked( self, now, avoid, r );
  }
  if( FD_UNLIKELY( mode != FD_REPAIR_STRAT_PICK_FIRST &&
                   mode != FD_REPAIR_STRAT_PICK_HEDGE &&
                   mode != FD_REPAIR_STRAT_PICK_STAKED_HEDGE ) ) {
    return NULL;
  }
  int   is_first = ( mode == FD_REPAIR_STRAT_PICK_FIRST );
  int   staked   = ( mode == FD_REPAIR_STRAT_PICK_STAKED_HEDGE );
  int   explore  = is_first && !( ++self->pick_cnt % FD_REPAIR_STRAT_EXPLORE );
  ulong skip     = is_first ? ULONG_MAX : avoid;
  return pick_from_buckets( self, now, staked, explore, skip );
}

fd_repair_strat_peer_t const *
fd_repair_strat_pick_hint( fd_repair_strat_t * self,
                           long                now,
                           uint                peer_slot,
                           uint *              opt_peer_slot ) {
  if( FD_UNLIKELY( !self || (ulong)peer_slot >= self->peer_max ) ) return NULL;
  if( FD_UNLIKELY( !peer_can_pick( self, &self->cur.peers[ peer_slot ], now ) ) ) return NULL;
  if( opt_peer_slot ) *opt_peer_slot = peer_slot;
  return commit_pick( self, (ulong)peer_slot, now );
}

fd_repair_strat_peer_t const *
fd_repair_strat_pick_leader_hint( fd_repair_strat_t * self,
                                  long                now,
                                  uint                peer_slot,
                                  uint *              opt_peer_slot ) {
  if( FD_UNLIKELY( !self || (ulong)peer_slot >= self->peer_max ) ) return NULL;
  fd_repair_strat_peer_t const * peer = &self->cur.peers[ peer_slot ];
  if( FD_UNLIKELY( !peer_is_eligible( self, peer ) || peer->bad_proof_ban_ts > now ) ) return NULL;
  if( opt_peer_slot ) *opt_peer_slot = peer_slot;
  return commit_pick( self, (ulong)peer_slot, now );
}

void
fd_repair_strat_request_done( fd_repair_strat_t * self,
                              fd_pubkey_t const * id_key,
                              long                rtt_ns,
                              int                 byid ) {
  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, id_key );
  if( FD_UNLIKELY( !peer ) ) return;

  ulong idx = (ulong)( peer - self->cur.peers );
  if( peer->out_cnt ) peer->out_cnt--;
  peer->expired_cnt = 0U;
  if( byid ) peer->byid_expired_cnt = 0U;
  if( FD_LIKELY( rtt_ns >= 0L ) ) ewma_sample( &peer->srtt_ns, &peer->rttvar_ns, rtt_ns );
  sync_peer( self, idx );
  lru_touch( self, idx );
}

int
fd_repair_strat_request_expired( fd_repair_strat_t * self,
                                 fd_pubkey_t const * id_key,
                                 long                ban_ts,
                                 int                 byid ) {
  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, id_key );
  if( FD_UNLIKELY( !peer ) ) return FD_REPAIR_STRAT_BAN_NONE;

  ulong idx = (ulong)( peer - self->cur.peers );
  if( peer->out_cnt ) peer->out_cnt--;
  if( peer->expired_cnt < UINT_MAX ) peer->expired_cnt++;
  if( byid && peer->byid_expired_cnt < UINT_MAX ) peer->byid_expired_cnt++;

  int ban = FD_REPAIR_STRAT_BAN_NONE;
  if( byid && peer->byid_expired_cnt >= FD_REPAIR_STRAT_BYID_MAX ) ban = FD_REPAIR_STRAT_BAN_BY_ID;
  else if( peer->expired_cnt >= FD_REPAIR_STRAT_EXPIRED_MAX     ) ban = FD_REPAIR_STRAT_BAN_STREAK;

  if( FD_UNLIKELY( ban != FD_REPAIR_STRAT_BAN_NONE ) ) {
    peer->ban_ts           = fd_long_max( peer->ban_ts, ban_ts );
    peer->expired_cnt      = 0U;
    peer->byid_expired_cnt = 0U;
  }
  sync_peer( self, idx );
  return ban;
}

int
fd_repair_strat_request_failed( fd_repair_strat_t * self,
                                fd_pubkey_t const * id_key,
                                long                ban_ts ) {
  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, id_key );
  if( FD_UNLIKELY( !peer ) ) return FD_REPAIR_STRAT_BAN_NONE;

  ulong idx = (ulong)( peer - self->cur.peers );
  if( peer->out_cnt ) peer->out_cnt--;
  int ban = FD_REPAIR_STRAT_BAN_NONE;
  if( ban_ts > 0L ) {
    peer->ban_ts           = fd_long_max( peer->ban_ts,           ban_ts );
    peer->bad_proof_ban_ts = fd_long_max( peer->bad_proof_ban_ts, ban_ts );
    ban                    = FD_REPAIR_STRAT_BAN_BAD_PROOF;
  }
  sync_peer( self, idx );
  return ban;
}

void
fd_repair_strat_turbine_done( fd_repair_strat_t * self,
                              fd_pubkey_t const * id_key,
                              long                dt_ns ) {
  if( FD_UNLIKELY( !self ) ) return;
  long clamped = fd_long_max( dt_ns, 0L );
  ewma_sample( &self->turbine_srtt, &self->turbine_rttvar, clamped );

  fd_repair_strat_peer_t * peer = id_key ? fd_repair_strat_query( self, id_key ) : NULL;
  if( !peer ) return;
  ewma_sample( &peer->turbine_srtt, &peer->turbine_rttvar, clamped );
  peer->turbine_cnt++;
}

long
fd_repair_strat_eager_ns( fd_repair_strat_t const * self,
                          fd_pubkey_t const *       id_key ) {
  if( FD_UNLIKELY( !self ) ) return FD_REPAIR_STRAT_EAGER_MAX_NS;
  fd_repair_strat_peer_t const * peer   = id_key ? fd_repair_strat_query_const( self, id_key ) : NULL;
  int                            own    = peer && peer->turbine_cnt >= FD_REPAIR_STRAT_TURBINE_MIN;
  long                           srtt   = own ? peer->turbine_srtt   : self->turbine_srtt;
  long                           rttvar = own ? peer->turbine_rttvar : self->turbine_rttvar;
  if( FD_UNLIKELY( !srtt ) ) return FD_REPAIR_STRAT_EAGER_MAX_NS;
  long raw = srtt + 4L*rttvar;
  return fd_long_min( fd_long_max( raw, FD_REPAIR_STRAT_EAGER_MIN_NS ), FD_REPAIR_STRAT_EAGER_MAX_NS );
}

void
fd_repair_strat_rewarm_pings( fd_repair_strat_t * self ) {
  if( FD_UNLIKELY( !self ) ) return;
  ping_dlist_remove_all( (ping_dlist_t *)self->ping_q, self->cur.peers );
  for( ulong idx=0UL; idx<self->peer_max; idx++ ) {
    fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
    peer->in_ping_q = 0U;
    if( !peer->in_use || !peer->ip4 ) continue;
    peer->ping_ts     = 0L;
    peer->ping_armed  = 0U;
    peer->ping_probed = 0U;
    ping_q_push( self, idx );
  }
}

fd_repair_strat_peer_t *
fd_repair_strat_ping_pop( fd_repair_strat_t * self,
                          long                now ) {
  if( FD_UNLIKELY( !self ) ) return NULL;
  ping_dlist_t * pq = (ping_dlist_t *)self->ping_q;
  while( !ping_dlist_is_empty( pq, self->cur.peers ) ) {
    ulong                    idx  = ping_dlist_idx_pop_head( pq, self->cur.peers );
    fd_repair_strat_peer_t * peer = &self->cur.peers[ idx ];
    peer->in_ping_q = 0U;
    if( !peer->in_use || !peer->ip4 || peer->ping_probed ) continue;
    fd_repair_strat_arm_ping( peer, now );
    return peer;
  }
  return NULL;
}

int
fd_repair_strat_validate_ping( fd_repair_strat_t * self,
                               uchar const *       payload,
                               ulong               payload_sz,
                               uint                src_ip4,
                               ushort              src_port_net,
                               long                now,
                               int                 sign_available,
                               fd_sha512_t *       sha512,
                               fd_hash_t *         opt_out_token ) {
  if( FD_UNLIKELY( !self || !payload || payload_sz != FD_REPAIR_PING_DE_SZ ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX;
  }

  fd_pubkey_t      from;
  fd_hash_t        token;
  fd_ed25519_sig_t sig;
  ulong de_sz = fd_repair_ping_de( payload, payload_sz, &from, &token, sig );
  if( !de_sz ) de_sz = fd_repair_block_id_ping_de( payload, payload_sz, &from, &token, sig );
  if( FD_UNLIKELY( de_sz != FD_REPAIR_PING_DE_SZ ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX;
  }

  if( FD_UNLIKELY( fd_pubkey_eq( &from, &self->identity_key ) ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_UNKNOWN_PEER_IDX;
  }
  fd_repair_strat_peer_t * peer = fd_repair_strat_query( self, &from );
  if( FD_UNLIKELY( !peer || !peer->ip4 ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_UNKNOWN_PEER_IDX;
  }
  if( FD_UNLIKELY( self->expected_shred_version != 0U &&
                   peer->shred_version != self->expected_shred_version ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_UNKNOWN_PEER_IDX;
  }
  if( FD_UNLIKELY( peer->ip4 != src_ip4 || peer->port_net != src_port_net ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_ADDRESS_MISMATCH_IDX;
  }
  if( FD_UNLIKELY( !peer->ping_armed ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX;
  }
  if( FD_UNLIKELY( fd_repair_strat_dt_ns( now, peer->ping_ts ) > FD_REPAIR_STRAT_PING_TTL_NS ) ) {
    peer->ping_armed = 0U;
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX;
  }
  if( FD_UNLIKELY( !sign_available ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_SIGN_UNAVAILABLE_IDX;
  }

  peer->ping_armed = 0U;
  if( FD_UNLIKELY( !sha512 ||
                   fd_ed25519_verify( token.uc, sizeof(fd_hash_t), sig, from.uc, sha512 ) != FD_ED25519_SUCCESS ) ) {
    return FD_METRICS_ENUM_PING_REJECT_REASON_V_SIGNATURE_FAILED_IDX;
  }

  if( opt_out_token ) *opt_out_token = token;
  return FD_REPAIR_STRAT_PING_OK;
}
