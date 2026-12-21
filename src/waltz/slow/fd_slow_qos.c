#include "fd_slow_qos.h"
#include "../../util/log/fd_log.h"

/* Internal accessors *************************************************/

static inline fd_slow_qos_slot_t *
qos_hs_ring( fd_slow_qos_t * q ) {
  return (fd_slow_qos_slot_t *)( (uchar *)q + q->hs_ring_off );
}

static inline fd_slow_qos_slot_t const *
qos_hs_ring_const( fd_slow_qos_t const * q ) {
  return (fd_slow_qos_slot_t const *)( (uchar const *)q + q->hs_ring_off );
}

static inline fd_slow_qos_slot_t *
qos_init_ring( fd_slow_qos_t * q ) {
  return (fd_slow_qos_slot_t *)( (uchar *)q + q->init_ring_off );
}

static inline fd_slow_qos_slot_t const *
qos_init_ring_const( fd_slow_qos_t const * q ) {
  return (fd_slow_qos_slot_t const *)( (uchar const *)q + q->init_ring_off );
}

static inline int
valid_ring_cnt( ulong cnt ) {
  return cnt >= 1UL && cnt <= FD_SLOW_QOS_RING_MAX && fd_ulong_is_pow2( cnt );
}

/* Lifecycle **********************************************************/

ulong
fd_slow_qos_align( void ) {
  return FD_SLOW_QOS_ALIGN;
}

ulong
fd_slow_qos_footprint( ulong hs_ring_cnt,
                       ulong init_ring_cnt ) {
  if( FD_UNLIKELY( !valid_ring_cnt( hs_ring_cnt ) || !valid_ring_cnt( init_ring_cnt ) ) ) {
    return 0UL;
  }

  FD_SCRATCH_ALLOC_INIT( l, 0UL );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_t),      sizeof(fd_slow_qos_t) );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_slot_t), sizeof(fd_slow_qos_slot_t) * hs_ring_cnt   );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_slot_t), sizeof(fd_slow_qos_slot_t) * init_ring_cnt );
  return FD_SCRATCH_ALLOC_FINI( l, fd_slow_qos_align() );
}

fd_slow_qos_t *
fd_slow_qos_new( void * shmem,
                 ulong  hs_ring_cnt,
                 ulong  init_ring_cnt,
                 ulong  max_long_hdr_per_tick,
                 int    is_server ) {
  if( FD_UNLIKELY( !shmem ) ) return NULL;
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_slow_qos_align() ) ) ) return NULL;
  if( FD_UNLIKELY( !valid_ring_cnt( hs_ring_cnt ) || !valid_ring_cnt( init_ring_cnt ) ) ) return NULL;

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_slow_qos_t *      q         = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_t),      sizeof(fd_slow_qos_t) );
  fd_slow_qos_slot_t * hs_ring   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_slot_t), sizeof(fd_slow_qos_slot_t) * hs_ring_cnt   );
  fd_slow_qos_slot_t * init_ring = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_slot_t), sizeof(fd_slow_qos_slot_t) * init_ring_cnt );
  FD_SCRATCH_ALLOC_FINI( l, fd_slow_qos_align() );

  fd_memset( q, 0, sizeof(fd_slow_qos_t) );

  q->hs_cap                = hs_ring_cnt;
  q->hs_mask               = hs_ring_cnt - 1UL;
  q->hs_head               = 0UL;
  q->hs_tail               = 0UL;

  q->init_cap              = init_ring_cnt;
  q->init_mask             = init_ring_cnt - 1UL;
  q->init_head             = 0UL;
  q->init_tail             = 0UL;

  q->max_long_hdr_per_tick = max_long_hdr_per_tick;
  q->is_server             = is_server ? 1U : 0U;

  q->hs_ring_off           = (ulong)( (uchar *)hs_ring   - (uchar *)q );
  q->init_ring_off         = (ulong)( (uchar *)init_ring - (uchar *)q );

  return q;
}

void *
fd_slow_qos_delete( fd_slow_qos_t * qos ) {
  return (void *)qos;
}

/* Enqueue helper *****************************************************/

static inline void
write_slot( fd_slow_qos_slot_t * slot,
            uint                 src_ip4,
            ushort               src_port,
            uint                 dst_ip4,
            ushort               dst_port,
            uchar const *        buf,
            ulong                sz,
            long                 rx_ts,
            uint                 tier ) {
  __CPROVER_assert( sz <= FD_SLOW_QOS_SLOT_MTU, "qos slot sz <= MTU" );
  __CPROVER_assert( tier == FD_SLOW_QOS_TIER_HANDSHAKE || tier == FD_SLOW_QOS_TIER_INITIAL,
                    "qos slot tier is HANDSHAKE or INITIAL" );
  __CPROVER_assert( __CPROVER_w_ok( slot, sizeof(fd_slow_qos_slot_t) ), "qos slot writable" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( buf, sz ), "qos slot buf readable" );
  slot->rx_ts    = rx_ts;
  slot->src_ip4  = src_ip4;
  slot->dst_ip4  = dst_ip4;
  slot->src_port = src_port;
  slot->dst_port = dst_port;
  slot->sz       = (uint)(sz & 0xffffU);
  slot->tier     = tier & 3U;
  fd_memcpy( slot->buf, buf, sz );
}

/* Ingest & Drain API *************************************************/

uint
fd_slow_qos_ingest( fd_slow_qos_t * q,
                    uint            src_ip4,
                    ushort          src_port,
                    uint            dst_ip4,
                    ushort          dst_port,
                    uchar const *   buf,
                    ulong           sz,
                    long            rx_ts ) {
  if( FD_UNLIKELY( !q ) ) return FD_SLOW_QOS_TIER_DROP;

  if( FD_UNLIKELY( sz > FD_SLOW_QOS_SLOT_MTU ) ) {
    q->metrics.oversize_drop_cnt++;
    q->metrics.filter_drop_cnt++;
    return FD_SLOW_QOS_TIER_DROP;
  }

  uint tier = fd_slow_qos_classify( buf, sz, (int)q->is_server );

  if( FD_LIKELY( tier == FD_SLOW_QOS_TIER_1RTT ) ) {
    return FD_SLOW_QOS_TIER_1RTT;
  }

  if( tier == FD_SLOW_QOS_TIER_HANDSHAKE ) {
    if( FD_UNLIKELY( ( q->hs_tail - q->hs_head ) >= q->hs_cap ) ) {
      q->metrics.hs_drop_cnt++;
      return FD_SLOW_QOS_TIER_HANDSHAKE;
    }
    fd_slow_qos_slot_t * slot = &qos_hs_ring( q )[ q->hs_tail & q->hs_mask ];
    write_slot( slot, src_ip4, src_port, dst_ip4, dst_port, buf, sz, rx_ts, FD_SLOW_QOS_TIER_HANDSHAKE );
    q->hs_tail++;
    return FD_SLOW_QOS_TIER_HANDSHAKE;
  }

  if( tier == FD_SLOW_QOS_TIER_INITIAL ) {
    if( FD_UNLIKELY( ( q->init_tail - q->init_head ) >= q->init_cap ) ) {
      q->metrics.init_drop_cnt++;
      return FD_SLOW_QOS_TIER_INITIAL;
    }
    fd_slow_qos_slot_t * slot = &qos_init_ring( q )[ q->init_tail & q->init_mask ];
    write_slot( slot, src_ip4, src_port, dst_ip4, dst_port, buf, sz, rx_ts, FD_SLOW_QOS_TIER_INITIAL );
    q->init_tail++;
    return FD_SLOW_QOS_TIER_INITIAL;
  }

  /* Classify pre-crypto filter drops: unsupported version vs short Initial */
  if( buf && sz >= 5UL && ( buf[ 0 ] & 0x80U ) &&
      ( ( ( buf[ 0 ] & 0x40U ) && FD_LOAD( uint, buf + 1 ) != fd_uint_bswap( 1U ) ) ||
        FD_LOAD( uint, buf + 1 ) == 0U ) ) {
    q->metrics.verneg_drop_cnt++;
  } else if( q->is_server && buf && sz < FD_SLOW_QOS_INITIAL_MIN_SZ &&
      fd_slow_qos_classify( buf, sz, 0 ) == FD_SLOW_QOS_TIER_INITIAL ) {
    q->metrics.initial_short_drop_cnt++;
  }
  q->metrics.filter_drop_cnt++;
  return FD_SLOW_QOS_TIER_DROP;
}

fd_slow_qos_slot_t const *
fd_slow_qos_peek_lh( fd_slow_qos_t const * q ) {
  if( FD_UNLIKELY( !q ) ) return NULL;

  /* Tier 2 (Handshake/Retry) ALWAYS ahead of Tier 3 (Initial) */
  if( q->hs_head != q->hs_tail ) {
    return &qos_hs_ring_const( q )[ q->hs_head & q->hs_mask ];
  }
  if( q->init_head != q->init_tail ) {
    return &qos_init_ring_const( q )[ q->init_head & q->init_mask ];
  }
  return NULL;
}

fd_slow_qos_slot_t const *
fd_slow_qos_peek_tier( fd_slow_qos_t const * q,
                       uint                  tier ) {
  if( FD_UNLIKELY( !q ) ) return NULL;
  if( tier == FD_SLOW_QOS_TIER_HANDSHAKE ) {
    return ( q->hs_head != q->hs_tail )
           ? &qos_hs_ring_const( q )[ q->hs_head & q->hs_mask ]
           : NULL;
  }
  if( tier == FD_SLOW_QOS_TIER_INITIAL ) {
    return ( q->init_head != q->init_tail )
           ? &qos_init_ring_const( q )[ q->init_head & q->init_mask ]
           : NULL;
  }
  return NULL;
}

void
fd_slow_qos_consume_lh( fd_slow_qos_t * q,
                        uint            tier ) {
  if( FD_UNLIKELY( !q ) ) return;
  __CPROVER_assert( tier == FD_SLOW_QOS_TIER_HANDSHAKE || tier == FD_SLOW_QOS_TIER_INITIAL,
                    "consume_lh tier is HANDSHAKE or INITIAL" );

  if( tier == FD_SLOW_QOS_TIER_HANDSHAKE ) {
    __CPROVER_assert( q->hs_head != q->hs_tail, "consume_lh on empty hs_ring" );
    if( FD_LIKELY( q->hs_head != q->hs_tail ) ) {
      q->hs_head++;
    }
  } else if( tier == FD_SLOW_QOS_TIER_INITIAL ) {
    __CPROVER_assert( q->init_head != q->init_tail, "consume_lh on empty init_ring" );
    if( FD_LIKELY( q->init_head != q->init_tail ) ) {
      q->init_head++;
    }
  }
}
