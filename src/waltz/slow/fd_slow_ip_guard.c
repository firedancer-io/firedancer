#include "fd_slow_ip_guard.h"
#include "../../ballet/siphash13/fd_siphash13.h"
#include "../../util/log/fd_log.h"

#define IDX_NULL FD_SLOW_IP_GUARD_IDX_NULL

/* Internal accessors *************************************************/

static inline fd_slow_ip_guard_slot_t *
guard_slots( fd_slow_ip_guard_t * g ) {
  return (fd_slow_ip_guard_slot_t *)( (uchar *)g + g->slots_off );
}

static inline fd_slow_ip_guard_slot_t const *
guard_slots_const( fd_slow_ip_guard_t const * g ) {
  return (fd_slow_ip_guard_slot_t const *)( (uchar const *)g + g->slots_off );
}

static inline fd_slow_ip_guard_entry_t *
guard_ip_entries( fd_slow_ip_guard_t * g ) {
  return (fd_slow_ip_guard_entry_t *)( (uchar *)g + g->ip_entries_off );
}

static inline fd_slow_ip_guard_entry_t const *
guard_ip_entries_const( fd_slow_ip_guard_t const * g ) {
  return (fd_slow_ip_guard_entry_t const *)( (uchar const *)g + g->ip_entries_off );
}

static inline uint *
guard_ip_buckets( fd_slow_ip_guard_t * g ) {
  return (uint *)( (uchar *)g + g->ip_buckets_off );
}

static inline uint const *
guard_ip_buckets_const( fd_slow_ip_guard_t const * g ) {
  return (uint const *)( (uchar const *)g + g->ip_buckets_off );
}

static inline fd_slow_ip_guard_entry_t *
guard_s24_entries( fd_slow_ip_guard_t * g ) {
  return (fd_slow_ip_guard_entry_t *)( (uchar *)g + g->s24_entries_off );
}

static inline fd_slow_ip_guard_entry_t const *
guard_s24_entries_const( fd_slow_ip_guard_t const * g ) {
  return (fd_slow_ip_guard_entry_t const *)( (uchar const *)g + g->s24_entries_off );
}

static inline uint *
guard_s24_buckets( fd_slow_ip_guard_t * g ) {
  return (uint *)( (uchar *)g + g->s24_buckets_off );
}

static inline uint const *
guard_s24_buckets_const( fd_slow_ip_guard_t const * g ) {
  return (uint const *)( (uchar const *)g + g->s24_buckets_off );
}

/* Overflow-safe age check */

static inline int
age_at_least( long now,
              long birthtime,
              long min_age ) {
  if( min_age <= 0L )   return 1;
  if( now < birthtime ) return 0;
  return ( (ulong)now - (ulong)birthtime ) >= (ulong)min_age;
}

/* 128-bit SipHash-1-3 keyed bucket computation */

static inline uint
calc_chain_cnt( uint max_hs ) {
  ulong want = fd_ulong_max( 2UL * (ulong)max_hs, 16UL );
  return (uint)fd_ulong_pow2_up( want );
}

static inline uint
hash_bucket( fd_slow_ip_guard_t const * g,
             uint                       key,
             uint                       domain ) {
  ulong msg = ( (ulong)domain << 32 ) | (ulong)key;
  ulong h   = fd_siphash13_hash( &msg, sizeof(msg), g->sip_k0, g->sip_k1 );
  return (uint)( h & ( (ulong)g->chain_cnt - 1UL ) );
}

/* Hash-table helpers (doubly-linked chains) **************************/

static uint
table_find( fd_slow_ip_guard_t const *       g,
            fd_slow_ip_guard_entry_t const * entries,
            uint const *                     buckets,
            uint                             key,
            uint                             domain ) {
  uint b   = hash_bucket( g, key, domain );
  uint idx = buckets[ b ];
  while( idx != IDX_NULL ) {
    if( FD_LIKELY( entries[ idx ].key == key ) ) return idx;
    idx = entries[ idx ].chain_next;
  }
  return IDX_NULL;
}

static uint
table_find_or_insert( fd_slow_ip_guard_t *       g,
                      fd_slow_ip_guard_entry_t * entries,
                      uint *                     buckets,
                      uint *                     free_head,
                      uint *                     used_cnt,
                      uint                       key,
                      uint                       domain ) {
  uint b   = hash_bucket( g, key, domain );
  uint idx = buckets[ b ];
  while( idx != IDX_NULL ) {
    if( FD_LIKELY( entries[ idx ].key == key ) ) return idx;
    idx = entries[ idx ].chain_next;
  }

  uint e_idx = *free_head;
  FD_CHECK_CRIT( e_idx != IDX_NULL, "ip_guard entry pool exhausted" );
  fd_slow_ip_guard_entry_t * e = &entries[ e_idx ];
  *free_head = e->free_next;
  (*used_cnt)++;

  uint old_head = buckets[ b ];
  e->key        = key;
  e->bucket     = b;
  e->chain_prev = IDX_NULL;
  e->chain_next = old_head;
  e->hs_head    = IDX_NULL;
  e->hs_tail    = IDX_NULL;
  e->hs_cnt     = 0U;
  e->free_next  = IDX_NULL;

  if( old_head != IDX_NULL ) entries[ old_head ].chain_prev = e_idx;
  buckets[ b ] = e_idx;
  return e_idx;
}

static void
table_remove_entry( fd_slow_ip_guard_entry_t * entries,
                    uint *                     buckets,
                    uint *                     free_head,
                    uint *                     used_cnt,
                    uint                       e_idx ) {
  fd_slow_ip_guard_entry_t * e = &entries[ e_idx ];
  uint prev = e->chain_prev;
  uint next = e->chain_next;

  if( prev != IDX_NULL ) entries[ prev ].chain_next = next;
  else                   buckets[ e->bucket ]       = next;
  if( next != IDX_NULL ) entries[ next ].chain_prev = prev;

  e->key        = 0U;
  e->bucket     = IDX_NULL;
  e->chain_prev = IDX_NULL;
  e->chain_next = IDX_NULL;
  e->hs_head    = IDX_NULL;
  e->hs_tail    = IDX_NULL;
  e->hs_cnt     = 0U;
  e->free_next  = *free_head;
  *free_head    = e_idx;
  (*used_cnt)--;
}

/* Global FIFO list helpers *******************************************/

static inline void
glob_push_tail( fd_slow_ip_guard_slot_t * slots,
                uint *                    head,
                uint *                    tail,
                uint *                    cnt,
                uint                      hs_idx ) {
  fd_slow_ip_guard_slot_t * s = &slots[ hs_idx ];
  uint old_tail = *tail;
  s->glob_prev  = old_tail;
  s->glob_next  = IDX_NULL;
  if( old_tail != IDX_NULL ) slots[ old_tail ].glob_next = hs_idx;
  else                       *head                       = hs_idx;
  *tail = hs_idx;
  (*cnt)++;
}

static inline void
glob_unlink( fd_slow_ip_guard_slot_t * slots,
             uint *                    head,
             uint *                    tail,
             uint *                    cnt,
             uint                      hs_idx ) {
  fd_slow_ip_guard_slot_t * s = &slots[ hs_idx ];
  uint prev = s->glob_prev;
  uint next = s->glob_next;
  if( prev != IDX_NULL ) slots[ prev ].glob_next = next;
  else                   *head                   = next;
  if( next != IDX_NULL ) slots[ next ].glob_prev = prev;
  else                   *tail                   = prev;
  s->glob_prev = IDX_NULL;
  s->glob_next = IDX_NULL;
  (*cnt)--;
}

/* Lifecycle **********************************************************/

ulong
fd_slow_ip_guard_align( void ) {
  return FD_SLOW_IP_GUARD_ALIGN;
}

ulong
fd_slow_ip_guard_footprint( uint max_hs ) {
  if( FD_UNLIKELY( max_hs == 0U || max_hs > FD_SLOW_IP_GUARD_MAX_HS_LIMIT ) ) return 0UL;
  uint chain_cnt = calc_chain_cnt( max_hs );

  FD_SCRATCH_ALLOC_INIT( l, 0UL );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_t),       sizeof(fd_slow_ip_guard_t) );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_slot_t),  sizeof(fd_slow_ip_guard_slot_t)  * (ulong)max_hs    );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_entry_t), sizeof(fd_slow_ip_guard_entry_t) * (ulong)max_hs    );
  FD_SCRATCH_ALLOC_APPEND( l, 64UL,                              sizeof(uint)                     * (ulong)chain_cnt );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_entry_t), sizeof(fd_slow_ip_guard_entry_t) * (ulong)max_hs    );
  FD_SCRATCH_ALLOC_APPEND( l, 64UL,                              sizeof(uint)                     * (ulong)chain_cnt );
  return FD_SCRATCH_ALLOC_FINI( l, fd_slow_ip_guard_align() );
}

fd_slow_ip_guard_t *
fd_slow_ip_guard_new( void *                         shmem,
                      fd_slow_ip_guard_cfg_t const * cfg,
                      ulong                          sip_k0,
                      ulong                          sip_k1 ) {
  if( FD_UNLIKELY( !shmem || !cfg ) ) return NULL;
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_slow_ip_guard_align() ) ) ) return NULL;
  if( FD_UNLIKELY( cfg->max_hs == 0U || cfg->max_hs > FD_SLOW_IP_GUARD_MAX_HS_LIMIT ) ) return NULL;

  uint max_hs    = cfg->max_hs;
  uint chain_cnt = calc_chain_cnt( max_hs );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_slow_ip_guard_t *       g           = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_t),       sizeof(fd_slow_ip_guard_t) );
  fd_slow_ip_guard_slot_t *  slots       = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_slot_t),  sizeof(fd_slow_ip_guard_slot_t)  * (ulong)max_hs    );
  fd_slow_ip_guard_entry_t * ip_entries  = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_entry_t), sizeof(fd_slow_ip_guard_entry_t) * (ulong)max_hs    );
  uint *                     ip_buckets  = FD_SCRATCH_ALLOC_APPEND( l, 64UL,                              sizeof(uint)                     * (ulong)chain_cnt );
  fd_slow_ip_guard_entry_t * s24_entries = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_ip_guard_entry_t), sizeof(fd_slow_ip_guard_entry_t) * (ulong)max_hs    );
  uint *                     s24_buckets = FD_SCRATCH_ALLOC_APPEND( l, 64UL,                              sizeof(uint)                     * (ulong)chain_cnt );
  FD_SCRATCH_ALLOC_FINI( l, fd_slow_ip_guard_align() );

  fd_memset( g, 0, sizeof(fd_slow_ip_guard_t) );

  g->sip_k0                  = sip_k0;
  g->sip_k1                  = sip_k1;
  g->max_hs                  = max_hs;
  g->chain_cnt               = chain_cnt;
  g->max_hs_per_ip           = cfg->max_hs_per_ip ? cfg->max_hs_per_ip : FD_SLOW_IP_GUARD_DEFAULT_PER_IP;
  g->max_hs_per_slash24      = cfg->max_hs_per_slash24;
  g->per_ip_evict_min_age_ns = cfg->per_ip_evict_min_age_ns;
  g->unverified_ttl_ns       = cfg->unverified_ttl_ns;
  g->hs_ttl_ns               = cfg->hs_ttl_ns;

  g->active_cnt      = 0U;
  g->unverified_cnt  = 0U;
  g->verified_cnt    = 0U;
  g->free_head       = 0U;
  g->unverified_head = IDX_NULL;
  g->unverified_tail = IDX_NULL;
  g->verified_head   = IDX_NULL;
  g->verified_tail   = IDX_NULL;
  g->ip_free_head    = 0U;
  g->ip_used_cnt     = 0U;
  g->s24_free_head   = 0U;
  g->s24_used_cnt    = 0U;

  g->slots_off       = (ulong)( (uchar *)slots       - (uchar *)g );
  g->ip_entries_off  = (ulong)( (uchar *)ip_entries  - (uchar *)g );
  g->ip_buckets_off  = (ulong)( (uchar *)ip_buckets  - (uchar *)g );
  g->s24_entries_off = (ulong)( (uchar *)s24_entries - (uchar *)g );
  g->s24_buckets_off = (ulong)( (uchar *)s24_buckets - (uchar *)g );

  for( uint i=0U; i<max_hs; i++ ) {
    fd_memset( &slots[ i ], 0, sizeof(fd_slow_ip_guard_slot_t) );
    slots[ i ].ip_entry_idx  = IDX_NULL;
    slots[ i ].s24_entry_idx = IDX_NULL;
    slots[ i ].ip_prev       = IDX_NULL;
    slots[ i ].ip_next       = IDX_NULL;
    slots[ i ].s24_prev      = IDX_NULL;
    slots[ i ].s24_next      = IDX_NULL;
    slots[ i ].glob_prev     = IDX_NULL;
    slots[ i ].glob_next     = IDX_NULL;
    slots[ i ].free_next     = ( i + 1U < max_hs ) ? ( i + 1U ) : IDX_NULL;

    ip_entries[ i ] = (fd_slow_ip_guard_entry_t) {
      .key = 0U, .bucket = IDX_NULL, .chain_prev = IDX_NULL, .chain_next = IDX_NULL,
      .hs_head = IDX_NULL, .hs_tail = IDX_NULL, .hs_cnt = 0U,
      .free_next = ( i + 1U < max_hs ) ? ( i + 1U ) : IDX_NULL
    };
    s24_entries[ i ] = ip_entries[ i ];
  }

  for( uint b=0U; b<chain_cnt; b++ ) {
    ip_buckets [ b ] = IDX_NULL;
    s24_buckets[ b ] = IDX_NULL;
  }

  return g;
}

void *
fd_slow_ip_guard_delete( fd_slow_ip_guard_t * guard ) {
  if( FD_UNLIKELY( !guard ) ) return NULL;
  fd_memzero_explicit( &guard->sip_k0, sizeof(guard->sip_k0) );
  fd_memzero_explicit( &guard->sip_k1, sizeof(guard->sip_k1) );
  return (void *)guard;
}

/* Core Operations ****************************************************/

int
fd_slow_ip_guard_evict_victim( fd_slow_ip_guard_t const * g,
                               uint                       ip4,
                               int                        verified,
                               long                       now,
                               uint *                     out_victim_idx ) {
  if( out_victim_idx ) *out_victim_idx = IDX_NULL;
  if( FD_UNLIKELY( !g ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;

  fd_slow_ip_guard_slot_t  const * slots      = guard_slots_const( g );
  fd_slow_ip_guard_entry_t const * ip_entries = guard_ip_entries_const( g );
  uint                     const * ip_buckets = guard_ip_buckets_const( g );

  /* 1. Per-IPv4 hard cap check (same-IP self-eviction ONLY) */
  uint ip_e_idx = table_find( g, ip_entries, ip_buckets, ip4, 0U );
  if( ip_e_idx != IDX_NULL && ip_entries[ ip_e_idx ].hs_cnt >= g->max_hs_per_ip ) {
    uint victim = ip_entries[ ip_e_idx ].hs_head;
    FD_DCHECK_CRIT( victim < g->max_hs && slots[ victim ].active, "corrupt per-IP FIFO head" );

    /* Unverified Initial MUST NEVER evict a verified handshake */
    if( !verified && slots[ victim ].verified ) {
      return FD_SLOW_IP_GUARD_ERR_IP_LIMIT;
    }
    if( age_at_least( now, slots[ victim ].birthtime, g->per_ip_evict_min_age_ns ) ) {
      if( out_victim_idx ) *out_victim_idx = victim;
      return FD_SLOW_IP_GUARD_EVICT_SAME_IP;
    }
    return FD_SLOW_IP_GUARD_ERR_IP_LIMIT;
  }

  /* 2. Per-/24 subnet soft cap check */
  if( g->max_hs_per_slash24 > 0U ) {
    fd_slow_ip_guard_entry_t const * s24_entries = guard_s24_entries_const( g );
    uint                     const * s24_buckets = guard_s24_buckets_const( g );
    uint s24_key   = fd_slow_ip4_slash24( ip4 );
    uint s24_e_idx = table_find( g, s24_entries, s24_buckets, s24_key, 1U );
    if( s24_e_idx != IDX_NULL && s24_entries[ s24_e_idx ].hs_cnt >= g->max_hs_per_slash24 ) {
      return FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT;
    }
  }

  /* 3. Free global slot available */
  if( FD_LIKELY( g->active_cnt < g->max_hs ) ) {
    return FD_SLOW_IP_GUARD_OK;
  }

  /* 4. Global pool full: unverified FIFO evicted BEFORE verified FIFO */
  if( g->unverified_head != IDX_NULL ) {
    uint victim = g->unverified_head;
    if( verified || age_at_least( now, slots[ victim ].birthtime, g->unverified_ttl_ns ) ) {
      if( out_victim_idx ) *out_victim_idx = victim;
      return FD_SLOW_IP_GUARD_EVICT_GLOBAL;
    }
  }

  /* Verified slots can ONLY be evicted by a verified Initial after hs_ttl_ns */
  if( verified && g->verified_head != IDX_NULL ) {
    uint victim = g->verified_head;
    if( age_at_least( now, slots[ victim ].verified_ts, g->hs_ttl_ns ) ) {
      if( out_victim_idx ) *out_victim_idx = victim;
      return FD_SLOW_IP_GUARD_EVICT_GLOBAL;
    }
  }

  return FD_SLOW_IP_GUARD_ERR_POOL_FULL;
}

int
fd_slow_ip_guard_release( fd_slow_ip_guard_t * g,
                          uint                 hs_idx ) {
  if( FD_UNLIKELY( !g ) )                  return FD_SLOW_IP_GUARD_ERR_INVAL;
  if( FD_UNLIKELY( hs_idx >= g->max_hs ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;

  fd_slow_ip_guard_slot_t * slots = guard_slots( g );
  fd_slow_ip_guard_slot_t * s     = &slots[ hs_idx ];
  if( FD_UNLIKELY( !s->active ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;

  /* Unlink from per-IPv4 FIFO & free entry if empty */
  fd_slow_ip_guard_entry_t * ip_entries = guard_ip_entries( g );
  uint *                     ip_buckets = guard_ip_buckets( g );
  uint                       ip_e_idx   = s->ip_entry_idx;
  fd_slow_ip_guard_entry_t * ip_e       = &ip_entries[ ip_e_idx ];

  if( s->ip_prev != IDX_NULL ) slots[ s->ip_prev ].ip_next = s->ip_next;
  else                         ip_e->hs_head               = s->ip_next;
  if( s->ip_next != IDX_NULL ) slots[ s->ip_next ].ip_prev = s->ip_prev;
  else                         ip_e->hs_tail               = s->ip_prev;
  ip_e->hs_cnt--;
  if( ip_e->hs_cnt == 0U ) {
    table_remove_entry( ip_entries, ip_buckets, &g->ip_free_head, &g->ip_used_cnt, ip_e_idx );
  }

  /* Unlink from per-/24 FIFO & free entry if empty */
  if( s->s24_entry_idx != IDX_NULL ) {
    fd_slow_ip_guard_entry_t * s24_entries = guard_s24_entries( g );
    uint *                     s24_buckets = guard_s24_buckets( g );
    uint                       s24_e_idx   = s->s24_entry_idx;
    fd_slow_ip_guard_entry_t * s24_e       = &s24_entries[ s24_e_idx ];

    if( s->s24_prev != IDX_NULL ) slots[ s->s24_prev ].s24_next = s->s24_next;
    else                          s24_e->hs_head                = s->s24_next;
    if( s->s24_next != IDX_NULL ) slots[ s->s24_next ].s24_prev = s->s24_prev;
    else                          s24_e->hs_tail                = s->s24_prev;
    s24_e->hs_cnt--;
    if( s24_e->hs_cnt == 0U ) {
      table_remove_entry( s24_entries, s24_buckets, &g->s24_free_head, &g->s24_used_cnt, s24_e_idx );
    }
  }

  /* Unlink from global verified or unverified FIFO */
  if( s->verified ) {
    glob_unlink( slots, &g->verified_head, &g->verified_tail, &g->verified_cnt, hs_idx );
  } else {
    glob_unlink( slots, &g->unverified_head, &g->unverified_tail, &g->unverified_cnt, hs_idx );
  }

  /* Return slot to free stack */
  s->ip4           = 0U;
  s->ip_entry_idx  = IDX_NULL;
  s->s24_entry_idx = IDX_NULL;
  s->ip_prev       = IDX_NULL;
  s->ip_next       = IDX_NULL;
  s->s24_prev      = IDX_NULL;
  s->s24_next      = IDX_NULL;
  s->birthtime     = 0L;
  s->verified_ts   = 0L;
  s->active        = 0U;
  s->verified      = 0U;
  s->free_next     = g->free_head;
  g->free_head     = hs_idx;
  g->active_cnt--;

  return FD_SLOW_IP_GUARD_OK;
}

int
fd_slow_ip_guard_admit( fd_slow_ip_guard_t * g,
                        uint                 ip4,
                        int                  verified,
                        long                 now,
                        uint *               out_hs_idx,
                        uint *               out_evicted_idx ) {
  if( out_hs_idx      ) *out_hs_idx      = IDX_NULL;
  if( out_evicted_idx ) *out_evicted_idx = IDX_NULL;
  if( FD_UNLIKELY( !g || !out_hs_idx ) ) {
    return FD_SLOW_IP_GUARD_ERR_INVAL;
  }

  uint victim = IDX_NULL;
  int  rc     = fd_slow_ip_guard_evict_victim( g, ip4, verified, now, &victim );
  if( rc < 0 ) {
    if( rc == FD_SLOW_IP_GUARD_ERR_IP_LIMIT     ) g->reject_ip_limit_cnt++;
    if( rc == FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT ) g->reject_subnet_limit_cnt++;
    if( rc == FD_SLOW_IP_GUARD_ERR_POOL_FULL    ) g->reject_pool_full_cnt++;
    return rc;
  }

  if( rc == FD_SLOW_IP_GUARD_EVICT_SAME_IP || rc == FD_SLOW_IP_GUARD_EVICT_GLOBAL ) {
    FD_CHECK_CRIT( fd_slow_ip_guard_release( g, victim ) == FD_SLOW_IP_GUARD_OK,
                   "ip_guard failed to evict selected victim" );
    if( out_evicted_idx ) *out_evicted_idx = victim;
    if( rc == FD_SLOW_IP_GUARD_EVICT_SAME_IP ) g->same_ip_evict_cnt++;
    else                                       g->global_evict_cnt++;
  }

  /* Acquire free slot */
  uint hs_idx = g->free_head;
  FD_CHECK_CRIT( hs_idx != IDX_NULL, "ip_guard slot free list unexpectedly empty" );

  fd_slow_ip_guard_slot_t * slots = guard_slots( g );
  fd_slow_ip_guard_slot_t * s     = &slots[ hs_idx ];
  g->free_head = s->free_next;

  /* Insert into per-IPv4 table & FIFO tail */
  fd_slow_ip_guard_entry_t * ip_entries = guard_ip_entries( g );
  uint *                     ip_buckets = guard_ip_buckets( g );
  uint ip_e_idx = table_find_or_insert( g, ip_entries, ip_buckets,
                                        &g->ip_free_head, &g->ip_used_cnt,
                                        ip4, 0U );
  fd_slow_ip_guard_entry_t * ip_e = &ip_entries[ ip_e_idx ];

  s->ip4          = ip4;
  s->ip_entry_idx = ip_e_idx;
  s->ip_prev      = ip_e->hs_tail;
  s->ip_next      = IDX_NULL;
  if( ip_e->hs_tail != IDX_NULL ) slots[ ip_e->hs_tail ].ip_next = hs_idx;
  else                            ip_e->hs_head                  = hs_idx;
  ip_e->hs_tail = hs_idx;
  ip_e->hs_cnt++;

  /* Insert into per-/24 table & FIFO tail if enabled */
  if( g->max_hs_per_slash24 > 0U ) {
    fd_slow_ip_guard_entry_t * s24_entries = guard_s24_entries( g );
    uint *                     s24_buckets = guard_s24_buckets( g );
    uint s24_key   = fd_slow_ip4_slash24( ip4 );
    uint s24_e_idx = table_find_or_insert( g, s24_entries, s24_buckets,
                                           &g->s24_free_head, &g->s24_used_cnt,
                                           s24_key, 1U );
    fd_slow_ip_guard_entry_t * s24_e = &s24_entries[ s24_e_idx ];

    s->s24_entry_idx = s24_e_idx;
    s->s24_prev      = s24_e->hs_tail;
    s->s24_next      = IDX_NULL;
    if( s24_e->hs_tail != IDX_NULL ) slots[ s24_e->hs_tail ].s24_next = hs_idx;
    else                             s24_e->hs_head                   = hs_idx;
    s24_e->hs_tail = hs_idx;
    s24_e->hs_cnt++;
  } else {
    s->s24_entry_idx = IDX_NULL;
    s->s24_prev      = IDX_NULL;
    s->s24_next      = IDX_NULL;
  }

  /* Insert into global verified or unverified FIFO tail */
  s->free_next   = IDX_NULL;
  s->birthtime   = now;
  s->verified_ts = verified ? now : 0L;
  s->active      = 1U;
  s->verified    = verified ? 1U : 0U;

  if( s->verified ) {
    glob_push_tail( slots, &g->verified_head, &g->verified_tail, &g->verified_cnt, hs_idx );
  } else {
    glob_push_tail( slots, &g->unverified_head, &g->unverified_tail, &g->unverified_cnt, hs_idx );
  }

  g->active_cnt++;
  g->admit_ok_cnt++;
  *out_hs_idx = hs_idx;
  return FD_SLOW_IP_GUARD_OK;
}

int
fd_slow_ip_guard_mark_verified( fd_slow_ip_guard_t * g,
                                uint                 hs_idx,
                                long                 now ) {
  if( FD_UNLIKELY( !g ) )                  return FD_SLOW_IP_GUARD_ERR_INVAL;
  if( FD_UNLIKELY( hs_idx >= g->max_hs ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;

  fd_slow_ip_guard_slot_t * slots = guard_slots( g );
  fd_slow_ip_guard_slot_t * s     = &slots[ hs_idx ];
  if( FD_UNLIKELY( !s->active ) ) return FD_SLOW_IP_GUARD_ERR_INVAL;
  if( s->verified )               return FD_SLOW_IP_GUARD_OK;

  glob_unlink   ( slots, &g->unverified_head, &g->unverified_tail, &g->unverified_cnt, hs_idx );
  s->verified    = 1U;
  s->verified_ts = now;
  glob_push_tail( slots, &g->verified_head,   &g->verified_tail,   &g->verified_cnt,   hs_idx );
  return FD_SLOW_IP_GUARD_OK;
}

/* Queries & Diagnostics **********************************************/

uint
fd_slow_ip_guard_ip_cnt( fd_slow_ip_guard_t const * g,
                         uint                       ip4 ) {
  if( FD_UNLIKELY( !g ) ) return 0U;
  fd_slow_ip_guard_entry_t const * entries = guard_ip_entries_const( g );
  uint                     const * buckets = guard_ip_buckets_const( g );
  uint idx = table_find( g, entries, buckets, ip4, 0U );
  return idx != IDX_NULL ? entries[ idx ].hs_cnt : 0U;
}

uint
fd_slow_ip_guard_slash24_cnt( fd_slow_ip_guard_t const * g,
                              uint                       ip4 ) {
  if( FD_UNLIKELY( !g || g->max_hs_per_slash24 == 0U ) ) return 0U;
  fd_slow_ip_guard_entry_t const * entries = guard_s24_entries_const( g );
  uint                     const * buckets = guard_s24_buckets_const( g );
  uint idx = table_find( g, entries, buckets, fd_slow_ip4_slash24( ip4 ), 1U );
  return idx != IDX_NULL ? entries[ idx ].hs_cnt : 0U;
}

/* Full structural invariant verifier *********************************/

static int
verify_table( fd_slow_ip_guard_t const *       g,
              fd_slow_ip_guard_slot_t const *  slots,
              fd_slow_ip_guard_entry_t const * entries,
              uint const *                     buckets,
              uint                             free_head,
              uint                             used_cnt,
              uint                             cap_per_entry,
              uint                             domain,
              int                              is_s24 ) {
  /* Check free list */
  uint free_cnt = 0U;
  uint idx      = free_head;
  while( idx != IDX_NULL ) {
    if( idx >= g->max_hs || free_cnt >= g->max_hs ) return 100;
    if( entries[ idx ].hs_cnt != 0U )               return 101;
    idx = entries[ idx ].free_next;
    free_cnt++;
  }
  if( free_cnt + used_cnt != g->max_hs ) return 102;

  /* Check every hash chain and every entry's intrusive FIFO */
  uint seen_entries = 0U;
  uint seen_slots   = 0U;

  for( uint b=0U; b<g->chain_cnt; b++ ) {
    uint prev  = IDX_NULL;
    uint e_idx = buckets[ b ];
    while( e_idx != IDX_NULL ) {
      if( e_idx >= g->max_hs || seen_entries >= g->max_hs ) return 103;
      fd_slow_ip_guard_entry_t const * e = &entries[ e_idx ];
      if( e->bucket != b )                                  return 104;
      if( e->chain_prev != prev )                           return 105;
      if( hash_bucket( g, e->key, domain ) != b )           return 106;
      if( e->hs_cnt == 0U || e->hs_cnt > cap_per_entry )    return 107;

      /* Ensure no duplicate key in chain */
      for( uint k = buckets[ b ]; k != e_idx; k = entries[ k ].chain_next ) {
        if( entries[ k ].key == e->key ) return 108;
      }

      /* Walk entry FIFO */
      uint sprev = IDX_NULL;
      uint sidx  = e->hs_head;
      uint scnt  = 0U;
      while( sidx != IDX_NULL ) {
        if( sidx >= g->max_hs || scnt >= e->hs_cnt ) return 109;
        fd_slow_ip_guard_slot_t const * s = &slots[ sidx ];
        if( !s->active )                             return 110;
        if( is_s24 ) {
          if( s->s24_entry_idx != e_idx )            return 111;
          if( fd_slow_ip4_slash24( s->ip4 ) != e->key ) return 112;
          if( s->s24_prev != sprev )                 return 113;
          sprev = sidx;
          sidx  = s->s24_next;
        } else {
          if( s->ip_entry_idx != e_idx )             return 114;
          if( s->ip4 != e->key )                     return 115;
          if( s->ip_prev != sprev )                  return 116;
          sprev = sidx;
          sidx  = s->ip_next;
        }
        scnt++;
      }
      if( scnt != e->hs_cnt || sprev != e->hs_tail ) return 117;

      seen_slots += scnt;
      seen_entries++;
      prev  = e_idx;
      e_idx = e->chain_next;
    }
  }

  if( seen_entries != used_cnt )            return 118;
  if( is_s24 && g->max_hs_per_slash24 == 0U ) {
    if( seen_slots != 0U )                  return 119;
  } else {
    if( seen_slots != g->active_cnt )       return 120;
  }
  return 0;
}

int
fd_slow_ip_guard_verify( fd_slow_ip_guard_t const * g ) {
  if( !g )                                                   return 1;
  if( g->max_hs == 0U || g->active_cnt > g->max_hs )         return 2;
  if( g->unverified_cnt + g->verified_cnt != g->active_cnt ) return 3;
  if( !fd_ulong_is_pow2( g->chain_cnt ) )                    return 4;

  fd_slow_ip_guard_slot_t const * slots = guard_slots_const( g );

  /* Verify slot free list */
  uint free_cnt = 0U;
  uint idx      = g->free_head;
  while( idx != IDX_NULL ) {
    if( idx >= g->max_hs || free_cnt >= g->max_hs ) return 10;
    if( slots[ idx ].active )                       return 11;
    idx = slots[ idx ].free_next;
    free_cnt++;
  }
  if( free_cnt + g->active_cnt != g->max_hs ) return 12;

  /* Verify direct scan counts */
  uint scan_active = 0U;
  uint scan_ver    = 0U;
  uint scan_unver  = 0U;
  for( uint i=0U; i<g->max_hs; i++ ) {
    if( slots[ i ].active ) {
      scan_active++;
      if( slots[ i ].verified ) scan_ver++;
      else                      scan_unver++;
    }
  }
  if( scan_active != g->active_cnt || scan_ver != g->verified_cnt || scan_unver != g->unverified_cnt ) {
    return 13;
  }

  /* Verify global unverified FIFO */
  uint prev = IDX_NULL;
  uint cur  = g->unverified_head;
  uint cnt  = 0U;
  while( cur != IDX_NULL ) {
    if( cur >= g->max_hs || cnt >= g->unverified_cnt ) return 20;
    if( !slots[ cur ].active || slots[ cur ].verified ) return 21;
    if( slots[ cur ].glob_prev != prev )                return 22;
    prev = cur;
    cur  = slots[ cur ].glob_next;
    cnt++;
  }
  if( cnt != g->unverified_cnt || prev != g->unverified_tail ) return 23;

  /* Verify global verified FIFO */
  prev = IDX_NULL;
  cur  = g->verified_head;
  cnt  = 0U;
  while( cur != IDX_NULL ) {
    if( cur >= g->max_hs || cnt >= g->verified_cnt )     return 30;
    if( !slots[ cur ].active || !slots[ cur ].verified ) return 31;
    if( slots[ cur ].glob_prev != prev )                 return 32;
    prev = cur;
    cur  = slots[ cur ].glob_next;
    cnt++;
  }
  if( cnt != g->verified_cnt || prev != g->verified_tail ) return 33;

  /* Verify IPv4 hash table */
  int rc = verify_table( g, slots,
                         guard_ip_entries_const( g ), guard_ip_buckets_const( g ),
                         g->ip_free_head, g->ip_used_cnt,
                         g->max_hs_per_ip, 0U, 0 );
  if( rc ) return rc;

  /* Verify /24 hash table */
  uint s24_cap = g->max_hs_per_slash24 ? g->max_hs_per_slash24 : g->max_hs;
  rc = verify_table( g, slots,
                     guard_s24_entries_const( g ), guard_s24_buckets_const( g ),
                     g->s24_free_head, g->s24_used_cnt,
                     s24_cap, 1U, 1 );
  if( rc ) return rc + 200;

  return 0;
}
