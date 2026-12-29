#include "fd_slow_qos.h"
#include "../../util/log/fd_log.h"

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
                 int    is_server ) {
  if( FD_UNLIKELY( !shmem ) ) return NULL;
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_slow_qos_align() ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_slow_qos_footprint( hs_ring_cnt, init_ring_cnt ) ) ) return NULL;

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_slow_qos_t *      q         = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_t),      sizeof(fd_slow_qos_t) );
  fd_slow_qos_slot_t * hs_ring   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_slot_t), sizeof(fd_slow_qos_slot_t) * hs_ring_cnt   );
  fd_slow_qos_slot_t * init_ring = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_qos_slot_t), sizeof(fd_slow_qos_slot_t) * init_ring_cnt );
  FD_SCRATCH_ALLOC_FINI( l, fd_slow_qos_align() );

  fd_memset( q, 0, sizeof(fd_slow_qos_t) );
  q->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ] = (fd_slow_qos_ring_t){ .slot = hs_ring,   .slot_cnt = hs_ring_cnt   };
  q->ring[ FD_SLOW_QOS_TIER_INITIAL   ] = (fd_slow_qos_ring_t){ .slot = init_ring, .slot_cnt = init_ring_cnt };
  q->is_server = !!is_server;
  return q;
}

void *
fd_slow_qos_delete( fd_slow_qos_t * qos ) {
  return (void *)qos;
}

/* Ingest & Drain API *************************************************/

void
fd_slow_qos_push( fd_slow_qos_t * q,
                  uint            tier,
                  uint            src_ip4,
                  ushort          src_port,
                  uint            dst_ip4,
                  ushort          dst_port,
                  uchar const *   buf,
                  ulong           sz,
                  long            rx_ts ) {
  fd_slow_qos_ring_t * ring = &q->ring[ tier ];
  if( FD_UNLIKELY( fd_slow_qos_cnt( q, tier ) >= ring->slot_cnt ) ) {
    q->metrics.ring_full_cnt[ tier ]++;
    return;
  }
  fd_slow_qos_slot_t * slot = &ring->slot[ ring->tail & ( ring->slot_cnt - 1UL ) ];
  __CPROVER_assert( __CPROVER_w_ok( slot, sizeof(fd_slow_qos_slot_t) ), "qos slot writable" );
  __CPROVER_assert( __CPROVER_r_ok( buf, sz ), "qos slot buf readable" );
  slot->rx_ts    = rx_ts;
  slot->src_ip4  = src_ip4;
  slot->dst_ip4  = dst_ip4;
  slot->src_port = src_port;
  slot->dst_port = dst_port;
  slot->sz       = (ushort)sz;
  slot->tier     = (uchar)tier;
  fd_memcpy( slot->buf, buf, sz );
  ring->tail++;
}

uint
fd_slow_qos_ingest( fd_slow_qos_t * q,
                    uint            src_ip4,
                    ushort          src_port,
                    uint            dst_ip4,
                    ushort          dst_port,
                    uchar const *   buf,
                    ulong           sz,
                    long            rx_ts ) {
  if( FD_UNLIKELY( sz > FD_SLOW_QOS_SLOT_MTU ) ) {
    q->metrics.oversize_drop_cnt++;
    return FD_SLOW_QOS_TIER_DROP;
  }

  uint tier = fd_slow_qos_classify( buf, sz, q->is_server );
  if( FD_LIKELY( tier == FD_SLOW_QOS_TIER_1RTT ) ) return tier;

  if( FD_UNLIKELY( tier == FD_SLOW_QOS_TIER_DROP ) ) {
    int  is_long = buf && sz >= 5UL && ( buf[ 0 ] & 0x80U );
    uint version = is_long ? fd_uint_bswap( FD_LOAD( uint, buf + 1 ) ) : FD_SLOW_QUIC_V1;
    /* Version Negotiation (version 0) may have the Fixed Bit unset */
    if( version == 0U || ( version != FD_SLOW_QUIC_V1 && ( buf[ 0 ] & 0x40U ) ) ) {
      q->metrics.verneg_drop_cnt++;
    } else if( fd_slow_qos_classify( buf, sz, 0 ) == FD_SLOW_QOS_TIER_INITIAL ) {
      q->metrics.initial_short_drop_cnt++;
    } else {
      q->metrics.hdr_invalid_drop_cnt++;
    }
    return tier;
  }

  fd_slow_qos_push( q, tier, src_ip4, src_port, dst_ip4, dst_port, buf, sz, rx_ts );
  return tier;
}

fd_slow_qos_slot_t const *
fd_slow_qos_peek_tier( fd_slow_qos_t const * q,
                       uint                  tier ) {
  fd_slow_qos_ring_t const * ring = &q->ring[ tier ];
  if( ring->head == ring->tail ) return NULL;
  return &ring->slot[ ring->head & ( ring->slot_cnt - 1UL ) ];
}

fd_slow_qos_slot_t const *
fd_slow_qos_peek_lh( fd_slow_qos_t const * q ) {
  fd_slow_qos_slot_t const * slot = fd_slow_qos_peek_tier( q, FD_SLOW_QOS_TIER_HANDSHAKE );
  return slot ? slot : fd_slow_qos_peek_tier( q, FD_SLOW_QOS_TIER_INITIAL );
}

void
fd_slow_qos_consume_lh( fd_slow_qos_t * q,
                        uint            tier ) {
  __CPROVER_assert( tier < FD_SLOW_QOS_RING_CNT, "consume_lh tier has a ring" );
  __CPROVER_assert( fd_slow_qos_cnt( q, tier ) > 0UL, "consume_lh on empty ring" );
  q->ring[ tier ].head++;
}
