#include "fd_slow_ip_guard.h"
#include "../../ballet/siphash13/fd_siphash13.h"

#define IDX_NULL FD_SLOW_IP_GUARD_IDX_NULL

/* age_at_least returns 1 if ts is min_age or more before now, without
   overflowing for any input. */

static inline int
age_at_least( long now,
              long ts,
              long min_age ) {
  return min_age<=0L || ( now>=ts && (ulong)now-(ulong)ts>=(ulong)min_age );
}

/* Lifecycle **********************************************************/

/* Every slot can need its own IP entry and its own /24 entry */

static inline ulong
entry_max( uint max_hs ) {
  return 2UL*(ulong)max_hs;
}

/* Two or more chains per entry keep chains short in a full table */

static inline ulong
chain_cnt( uint max_hs ) {
  return fd_ulong_pow2_up( 2UL*entry_max( max_hs ) );
}

ulong
fd_slow_ip_guard_align( void ) {
  return FD_SLOW_IP_GUARD_ALIGN;
}

ulong
fd_slow_ip_guard_footprint( uint max_hs ) {
  if( FD_UNLIKELY( max_hs == 0U || max_hs > FD_SLOW_IP_GUARD_MAX_HS_LIMIT ) ) return 0UL;

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_ip_guard_t),         sizeof(fd_slow_ip_guard_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_slot_pool_align(),  fd_slow_ip_guard_slot_pool_footprint( max_hs ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_entry_pool_align(), fd_slow_ip_guard_entry_pool_footprint( entry_max( max_hs ) ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_map_align(),        fd_slow_ip_guard_map_footprint( chain_cnt( max_hs ) ) );
  return FD_LAYOUT_FINI( l, FD_SLOW_IP_GUARD_ALIGN );
}

fd_slow_ip_guard_t *
fd_slow_ip_guard_new( void *                         shmem,
                      fd_slow_ip_guard_cfg_t const * cfg,
                      ulong                          sip_k0,
                      ulong                          sip_k1 ) {
  if( FD_UNLIKELY( !shmem || !cfg ) ) return NULL;
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, FD_SLOW_IP_GUARD_ALIGN ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_slow_ip_guard_footprint( cfg->max_hs ) ) ) return NULL;

  ulong max_hs  = cfg->max_hs;
  ulong ele_max = entry_max( cfg->max_hs );
  ulong chains  = chain_cnt( cfg->max_hs );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_slow_ip_guard_t * g = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_t),         sizeof(fd_slow_ip_guard_t) );
  void * slots_mem       = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_slot_pool_align(),  fd_slow_ip_guard_slot_pool_footprint( max_hs ) );
  void * entries_mem     = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_entry_pool_align(), fd_slow_ip_guard_entry_pool_footprint( ele_max ) );
  void * map_mem         = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_map_align(),        fd_slow_ip_guard_map_footprint( chains ) );

  fd_memset( g, 0, sizeof(fd_slow_ip_guard_t) );
  g->sip_k0 = sip_k0;
  g->sip_k1 = sip_k1;
  g->cfg    = *cfg;
  if( !g->cfg.max_hs_per_ip      ) g->cfg.max_hs_per_ip      = FD_SLOW_IP_GUARD_DEFAULT_PER_IP;
  if( !g->cfg.max_hs_per_slash24 ) g->cfg.max_hs_per_slash24 = UINT_MAX;

  for( ulong i=0UL; i<2UL; i++ ) fd_slow_ip_guard_fifo_join( fd_slow_ip_guard_fifo_new( &g->fifo[ i ] ) );
  g->slots   = fd_slow_ip_guard_slot_pool_join ( fd_slow_ip_guard_slot_pool_new ( slots_mem,   max_hs  ) );
  g->entries = fd_slow_ip_guard_entry_pool_join( fd_slow_ip_guard_entry_pool_new( entries_mem, ele_max ) );
  g->map     = fd_slow_ip_guard_map_join       ( fd_slow_ip_guard_map_new       ( map_mem,     chains, 0UL ) );
  for( ulong i=0UL; i<max_hs; i++ ) g->slots[ i ].active = 0;
  return g;
}

void *
fd_slow_ip_guard_delete( fd_slow_ip_guard_t * guard ) {
  if( FD_UNLIKELY( !guard ) ) return NULL;
  fd_memzero_explicit( &guard->sip_k0, sizeof(guard->sip_k0) );
  fd_memzero_explicit( &guard->sip_k1, sizeof(guard->sip_k1) );
  return (void *)guard;
}

/* Source entries *****************************************************/

static inline fd_slow_ip_guard_key_t
entry_key( fd_slow_ip_guard_t const * g,
           ulong                      src ) {
  return (fd_slow_ip_guard_key_t){ .src = src, .hash = fd_siphash13_hash( &src, sizeof(ulong), g->sip_k0, g->sip_k1 ) };
}

static inline fd_slow_ip_guard_entry_t const *
entry_query( fd_slow_ip_guard_t const * g,
             ulong                      src ) {
  fd_slow_ip_guard_key_t key = entry_key( g, src );
  return fd_slow_ip_guard_map_ele_query_const( g->map, &key, NULL, g->entries );
}

/* entry_ref counts a new slot against src, creating the entry if needed.
   Returns the entry. */

static fd_slow_ip_guard_entry_t *
entry_ref( fd_slow_ip_guard_t * g,
           ulong                src ) {
  fd_slow_ip_guard_key_t     key = entry_key( g, src );
  fd_slow_ip_guard_entry_t * e   = fd_slow_ip_guard_map_ele_query( g->map, &key, NULL, g->entries );
  if( !e ) {
    e      = fd_slow_ip_guard_entry_pool_ele_acquire( g->entries );
    e->key = key;
    e->cnt = 0U;
    fd_slow_ip_guard_ip_fifo_join( fd_slow_ip_guard_ip_fifo_new( e->hs ) );
    fd_slow_ip_guard_map_ele_insert( g->map, e, g->entries );
  }
  e->cnt++;
  return e;
}

/* entry_unref undoes entry_ref, freeing the entry with its last slot. */

static void
entry_unref( fd_slow_ip_guard_t *       g,
             fd_slow_ip_guard_entry_t * e ) {
  if( --e->cnt ) return;
  fd_slow_ip_guard_map_ele_remove_fast( g->map, e, g->entries );
  fd_slow_ip_guard_entry_pool_ele_release( g->entries, e );
}

/* Core Operations ****************************************************/

int
fd_slow_ip_guard_evict_victim( fd_slow_ip_guard_t const * g,
                               uint                       ip4,
                               int                        verified,
                               long                       now,
                               uint *                     out_victim_idx ) {
  fd_slow_ip_guard_slot_t const * slots = g->slots;
  *out_victim_idx = IDX_NULL;

  /* An IP at its cap can only replace its own oldest slot */
  fd_slow_ip_guard_entry_t const * ip = entry_query( g, ip4 );
  if( ip && ip->cnt >= g->cfg.max_hs_per_ip ) {
    ulong victim = fd_slow_ip_guard_ip_fifo_idx_peek_head( ip->hs, slots );
    if( !verified && slots[ victim ].verified ) return FD_SLOW_IP_GUARD_ERR_IP_LIMIT;
    if( !age_at_least( now, slots[ victim ].birth_ts, g->cfg.per_ip_evict_min_age_ns ) ) return FD_SLOW_IP_GUARD_ERR_IP_LIMIT;
    *out_victim_idx = (uint)victim;
    return FD_SLOW_IP_GUARD_EVICT_SAME_IP;
  }

  if( fd_slow_ip_guard_slash24_cnt( g, ip4 ) >= g->cfg.max_hs_per_slash24 ) return FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT;
  if( FD_LIKELY( fd_slow_ip_guard_slot_pool_free( g->slots ) ) ) return FD_SLOW_IP_GUARD_OK;

  /* Table full.  A verified Initial replaces the oldest unverified slot
     at any age, else the oldest verified slot past its TTL.  An
     unverified Initial only replaces an unverified slot past its TTL. */
  long const min_age[ 2 ] = { verified ? 0L : g->cfg.unverified_ttl_ns, g->cfg.hs_ttl_ns };
  for( int v=0; v<=!!verified; v++ ) {
    if( fd_slow_ip_guard_fifo_is_empty( &g->fifo[ v ], slots ) ) continue;
    ulong victim = fd_slow_ip_guard_fifo_idx_peek_head( &g->fifo[ v ], slots );
    if( age_at_least( now, slots[ victim ].fifo_ts, min_age[ v ] ) ) {
      *out_victim_idx = (uint)victim;
      return FD_SLOW_IP_GUARD_EVICT_GLOBAL;
    }
  }
  return FD_SLOW_IP_GUARD_ERR_POOL_FULL;
}

int
fd_slow_ip_guard_release( fd_slow_ip_guard_t * g,
                          uint                 hs_idx ) {
  if( FD_UNLIKELY( hs_idx >= g->cfg.max_hs || !g->slots[ hs_idx ].active ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;

  fd_slow_ip_guard_slot_t *  s  = &g->slots[ hs_idx ];
  fd_slow_ip_guard_entry_t * ip = &g->entries[ s->ip_entry ];
  fd_slow_ip_guard_ip_fifo_ele_remove( ip->hs, s, g->slots );
  entry_unref( g, ip );
  entry_unref( g, &g->entries[ s->s24_entry ] );

  fd_slow_ip_guard_fifo_ele_remove( &g->fifo[ s->verified ], s, g->slots );
  s->active = 0;
  fd_slow_ip_guard_slot_pool_ele_release( g->slots, s );
  return FD_SLOW_IP_GUARD_OK;
}

int
fd_slow_ip_guard_admit( fd_slow_ip_guard_t * g,
                        uint                 ip4,
                        int                  verified,
                        long                 now,
                        uint *               out_hs_idx,
                        uint *               out_evicted_idx ) {
  *out_hs_idx = IDX_NULL;
  uint victim;
  int  rc = fd_slow_ip_guard_evict_victim( g, ip4, verified, now, &victim );
  if( out_evicted_idx ) *out_evicted_idx = victim;
  if( rc < 0 ) return rc;
  if( victim != IDX_NULL ) fd_slow_ip_guard_release( g, victim );

  fd_slow_ip_guard_slot_t *  s   = fd_slow_ip_guard_slot_pool_ele_acquire( g->slots );
  fd_slow_ip_guard_entry_t * ip  = entry_ref( g, ip4 );
  fd_slow_ip_guard_entry_t * s24 = entry_ref( g, fd_slow_ip_guard_s24_src( ip4 ) );
  s->ip_entry  = (uint)( ip  - g->entries );
  s->s24_entry = (uint)( s24 - g->entries );
  s->birth_ts  = now;
  s->fifo_ts   = now;
  s->active    = 1;
  s->verified  = !!verified;
  fd_slow_ip_guard_ip_fifo_ele_push_tail( ip->hs, s, g->slots );
  fd_slow_ip_guard_fifo_ele_push_tail( &g->fifo[ s->verified ], s, g->slots );

  *out_hs_idx = (uint)( s - g->slots );
  return FD_SLOW_IP_GUARD_OK;
}

int
fd_slow_ip_guard_mark_verified( fd_slow_ip_guard_t * g,
                                uint                 hs_idx,
                                long                 now ) {
  if( FD_UNLIKELY( hs_idx >= g->cfg.max_hs || !g->slots[ hs_idx ].active ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;
  fd_slow_ip_guard_slot_t * s = &g->slots[ hs_idx ];
  if( s->verified ) return FD_SLOW_IP_GUARD_OK;

  fd_slow_ip_guard_fifo_ele_remove   ( &g->fifo[ 0 ], s, g->slots );
  fd_slow_ip_guard_fifo_ele_push_tail( &g->fifo[ 1 ], s, g->slots );
  s->verified = 1;
  s->fifo_ts  = now;
  return FD_SLOW_IP_GUARD_OK;
}

/* Queries & Diagnostics **********************************************/

uint
fd_slow_ip_guard_ip_cnt( fd_slow_ip_guard_t const * g,
                         uint                       ip4 ) {
  fd_slow_ip_guard_entry_t const * e = entry_query( g, ip4 );
  return e ? e->cnt : 0U;
}

uint
fd_slow_ip_guard_slash24_cnt( fd_slow_ip_guard_t const * g,
                              uint                       ip4 ) {
  fd_slow_ip_guard_entry_t const * e = entry_query( g, fd_slow_ip_guard_s24_src( ip4 ) );
  return e ? e->cnt : 0U;
}

#define TEST(c) do {                                                           \
    if( FD_UNLIKELY( !(c) ) ) { FD_LOG_WARNING(( "FAIL: %s", #c )); return -1; } \
  } while(0)

/* verify_entry checks the slots counted by the entry at idx. */

static int
verify_entry( fd_slow_ip_guard_t const * g,
              ulong                      idx ) {
  fd_slow_ip_guard_slot_t  const * slots = g->slots;
  fd_slow_ip_guard_entry_t const * e     = &g->entries[ idx ];

  TEST( entry_query( g, e->key.src )==e );
  if( e->key.src>>32 ) { /* /24 */
    ulong cnt = 0UL;
    for( ulong i=0UL; i<g->cfg.max_hs; i++ ) cnt += slots[ i ].active && slots[ i ].s24_entry==idx;
    TEST( cnt && cnt==e->cnt && cnt<=g->cfg.max_hs_per_slash24 );
    return 0;
  }

  ulong cnt = 0UL;
  TEST( !fd_slow_ip_guard_ip_fifo_verify( e->hs, g->cfg.max_hs, slots ) );
  for( fd_slow_ip_guard_ip_fifo_iter_t iter = fd_slow_ip_guard_ip_fifo_iter_fwd_init( e->hs, slots );
       !fd_slow_ip_guard_ip_fifo_iter_done( iter, e->hs, slots );
       iter = fd_slow_ip_guard_ip_fifo_iter_fwd_next( iter, e->hs, slots ) ) {
    fd_slow_ip_guard_slot_t const * s = fd_slow_ip_guard_ip_fifo_iter_ele_const( iter, e->hs, slots );
    TEST( s->active && s->ip_entry==idx );
    TEST( entry_query( g, fd_slow_ip_guard_s24_src( (uint)e->key.src ) )==&g->entries[ s->s24_entry ] );
    cnt++;
  }
  TEST( cnt && cnt==e->cnt && cnt<=g->cfg.max_hs_per_ip );
  return 0;
}

int
fd_slow_ip_guard_verify( fd_slow_ip_guard_t const * g ) {
  TEST( g );
  fd_slow_ip_guard_slot_t const * slots = g->slots;

  ulong fifo_cnt = 0UL;
  for( ulong v=0UL; v<2UL; v++ ) {
    fd_slow_ip_guard_fifo_t const * fifo = &g->fifo[ v ];
    TEST( !fd_slow_ip_guard_fifo_verify( fifo, g->cfg.max_hs, slots ) );
    for( fd_slow_ip_guard_fifo_iter_t iter = fd_slow_ip_guard_fifo_iter_fwd_init( fifo, slots );
         !fd_slow_ip_guard_fifo_iter_done( iter, fifo, slots );
         iter = fd_slow_ip_guard_fifo_iter_fwd_next( iter, fifo, slots ) ) {
      fd_slow_ip_guard_slot_t const * s = fd_slow_ip_guard_fifo_iter_ele_const( iter, fifo, slots );
      TEST( s->active && s->verified==v );
      fifo_cnt++;
    }
  }
  TEST( fifo_cnt==fd_slow_ip_guard_slot_pool_used( slots ) );

  TEST( !fd_slow_ip_guard_map_verify( g->map, entry_max( g->cfg.max_hs ), g->entries ) );
  ulong entry_cnt    = 0UL;
  ulong ref_cnt[ 2 ] = {0}; /* slots counted by IP entries, by /24 entries */
  for( fd_slow_ip_guard_map_iter_t iter = fd_slow_ip_guard_map_iter_init( g->map, g->entries );
       !fd_slow_ip_guard_map_iter_done( iter, g->map, g->entries );
       iter = fd_slow_ip_guard_map_iter_next( iter, g->map, g->entries ) ) {
    ulong idx = fd_slow_ip_guard_map_iter_idx( iter, g->map, g->entries );
    TEST( !verify_entry( g, idx ) );
    ref_cnt[ g->entries[ idx ].key.src>>32 ] += g->entries[ idx ].cnt;
    entry_cnt++;
  }
  TEST( ref_cnt[ 0 ]==fifo_cnt && ref_cnt[ 1 ]==fifo_cnt );
  TEST( fd_slow_ip_guard_entry_pool_used( g->entries )==entry_cnt );
  return 0;
}

#undef TEST
