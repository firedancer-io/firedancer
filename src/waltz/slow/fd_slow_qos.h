#ifndef HEADER_fd_src_waltz_slow_fd_slow_qos_h
#define HEADER_fd_src_waltz_slow_fd_slow_qos_h

/* fd_slow_qos.h -- Three-tier RX QoS scheduler for QUIC tiles

   Classifies incoming UDP datagrams before decryption so established
   1-RTT traffic is processed inline ahead of Handshake and Initial
   packets, which are parked in bounded drop-tail rings inside
   caller-supplied workspace memory. */

#include "fd_slow_base.h"

/* Constants **********************************************************/

/* Queued tiers come first and index fd_slow_qos_t ring */
#define FD_SLOW_QOS_TIER_HANDSHAKE     (0U)
#define FD_SLOW_QOS_TIER_INITIAL       (1U)
#define FD_SLOW_QOS_RING_CNT           (2UL)
#define FD_SLOW_QOS_TIER_1RTT          (2U)
#define FD_SLOW_QOS_TIER_DROP          (3U)

#define FD_SLOW_QOS_SLOT_MTU           (FD_SLOW_UDP_PAYLOAD_MAX)
#define FD_SLOW_QOS_1RTT_MIN_SZ        (1UL + FD_SLOW_CID_SZ + 20UL) /* 29 B min 1-RTT */
#define FD_SLOW_QOS_RING_MAX           (1UL << 20)

#define FD_SLOW_QOS_ALIGN              (64UL)

/* Structures *********************************************************/

struct __attribute__((aligned(64))) fd_slow_qos_slot {
  long   rx_ts;       /* receive timestamp (clock chosen by caller) */
  uint   src_ip4;     /* peer IPv4 (network byte order) */
  uint   dst_ip4;     /* local IPv4 (network byte order) */
  ushort src_port;    /* peer UDP port (host byte order) */
  ushort dst_port;    /* local UDP port (host byte order) */
  ushort sz;          /* payload length in bytes */
  uchar  tier;        /* Handshake or Initial tier */
  uchar  buf[ FD_SLOW_QOS_SLOT_MTU ];
};

typedef struct fd_slow_qos_slot fd_slow_qos_slot_t;

FD_STATIC_ASSERT( sizeof(fd_slow_qos_slot_t) == 1536UL, fengshui );

/* Each dropped datagram counts towards exactly one of these */

struct fd_slow_qos_metrics {
  ulong ring_full_cnt[ FD_SLOW_QOS_RING_CNT ];
  ulong initial_short_drop_cnt;
  ulong oversize_drop_cnt;
  ulong verneg_drop_cnt;
  ulong hdr_invalid_drop_cnt;
};

typedef struct fd_slow_qos_metrics fd_slow_qos_metrics_t;

struct fd_slow_qos_ring {
  fd_slow_qos_slot_t * slot;
  ulong                slot_cnt;  /* power of 2 */
  ulong                head;      /* monotonic dequeue cursor */
  ulong                tail;      /* monotonic enqueue cursor */
};

typedef struct fd_slow_qos_ring fd_slow_qos_ring_t;

struct __attribute__((aligned(64))) fd_slow_qos {
  fd_slow_qos_ring_t    ring[ FD_SLOW_QOS_RING_CNT ];  /* indexed by tier */
  int                   is_server;                     /* 1 enforces FD_SLOW_MTU_MIN on Initials */
  fd_slow_qos_metrics_t metrics;
};

typedef struct fd_slow_qos fd_slow_qos_t;

FD_STATIC_ASSERT( alignof(fd_slow_qos_t) == FD_SLOW_QOS_ALIGN, fengshui );

FD_PROTOTYPES_BEGIN

/* Pre-Crypto Packet Classifier ***************************************/

/* fd_slow_qos_classify classifies an incoming UDP datagram before
   decryption by Fixed Bit, QUIC v1 version, and Initial floor. */

FD_FN_PURE static inline uint
fd_slow_qos_classify( uchar const * buf,
                      ulong         sz,
                      int           is_server ) {
  if( FD_UNLIKELY( !buf || sz < FD_SLOW_QOS_1RTT_MIN_SZ ) )           return FD_SLOW_QOS_TIER_DROP;
  __CPROVER_assert( __CPROVER_r_ok( buf, 5UL ), "qos_classify buf readable" );
  uchar h0 = buf[ 0 ];
  if( FD_LIKELY( ( h0 & 0xC0U ) == 0x40U ) )                          return FD_SLOW_QOS_TIER_1RTT;
  if( FD_UNLIKELY( ( h0 & 0xC0U ) != 0xC0U ) )                        return FD_SLOW_QOS_TIER_DROP;
  if( FD_UNLIKELY( FD_LOAD( uint, buf + 1 ) != fd_uint_bswap( FD_SLOW_QUIC_V1 ) ) ) return FD_SLOW_QOS_TIER_DROP;

  /* Indexed by [is_server][long packet type].  Only clients accept Retry. */
  static uchar const lut[ 2 ][ 4 ] = {
    { [ FD_SLOW_PKT_INITIAL   ] = FD_SLOW_QOS_TIER_INITIAL,
      [ FD_SLOW_PKT_ZERO_RTT  ] = FD_SLOW_QOS_TIER_DROP,
      [ FD_SLOW_PKT_HANDSHAKE ] = FD_SLOW_QOS_TIER_HANDSHAKE,
      [ FD_SLOW_PKT_RETRY     ] = FD_SLOW_QOS_TIER_HANDSHAKE },
    { [ FD_SLOW_PKT_INITIAL   ] = FD_SLOW_QOS_TIER_INITIAL,
      [ FD_SLOW_PKT_ZERO_RTT  ] = FD_SLOW_QOS_TIER_DROP,
      [ FD_SLOW_PKT_HANDSHAKE ] = FD_SLOW_QOS_TIER_HANDSHAKE,
      [ FD_SLOW_PKT_RETRY     ] = FD_SLOW_QOS_TIER_DROP },
  };
  uint tier = (uint)lut[ !!is_server ][ ( h0 >> 4 ) & 0x03U ];
  if( FD_UNLIKELY( is_server && tier == FD_SLOW_QOS_TIER_INITIAL && sz < FD_SLOW_MTU_MIN ) ) {
    return FD_SLOW_QOS_TIER_DROP;
  }
  return tier;
}

/* Lifecycle **********************************************************/

/* fd_slow_qos_align returns the required memory alignment in bytes for
   an fd_slow_qos_t workspace. */

FD_FN_CONST ulong
fd_slow_qos_align( void );

/* fd_slow_qos_footprint returns the workspace size in bytes for
   power-of-2 ring capacities, or 0 if either is invalid. */

FD_FN_CONST ulong
fd_slow_qos_footprint( ulong hs_ring_cnt,
                       ulong init_ring_cnt );

/* fd_slow_qos_new formats shmem as an fd_slow_qos_t with the given ring
   capacities.  Returns a qos that is ready to use without a join, or
   NULL on error. */

fd_slow_qos_t *
fd_slow_qos_new( void * shmem,
                 ulong  hs_ring_cnt,
                 ulong  init_ring_cnt,
                 int    is_server );

/* fd_slow_qos_delete unformats qos and returns the underlying memory
   pointer. */

void *
fd_slow_qos_delete( fd_slow_qos_t * qos );

/* Ring Occupancy *****************************************************/

/* fd_slow_qos_cnt returns the number of queued slots of a Long Header
   tier. */

FD_FN_PURE static inline ulong
fd_slow_qos_cnt( fd_slow_qos_t const * qos,
                 uint                  tier ) {
  fd_slow_qos_ring_t const * ring = &qos->ring[ tier ];
  __CPROVER_assert( ring->tail - ring->head <= ring->slot_cnt, "qos ring occupancy <= slot_cnt" );
  return ring->tail - ring->head;
}

/* fd_slow_qos_has_pending_lh returns 1 if either Long Header ring is
   non-empty, 0 otherwise. */

FD_FN_PURE static inline int
fd_slow_qos_has_pending_lh( fd_slow_qos_t const * qos ) {
  return fd_slow_qos_cnt( qos, FD_SLOW_QOS_TIER_HANDSHAKE ) || fd_slow_qos_cnt( qos, FD_SLOW_QOS_TIER_INITIAL );
}

/* Ingest & Drain API *************************************************/

/* fd_slow_qos_push copies a datagram of up to FD_SLOW_QOS_SLOT_MTU bytes
   to the ring of a Long Header tier, or drops it if the ring is full. */

void
fd_slow_qos_push( fd_slow_qos_t * qos,
                  uint            tier,
                  uint            src_ip4,
                  ushort          src_port,
                  uint            dst_ip4,
                  ushort          dst_port,
                  uchar const *   buf,
                  ulong           sz,
                  long            rx_ts );

/* fd_slow_qos_ingest classifies an incoming UDP datagram and returns
   its tier.  Long Headers are copied to the ring of their tier, or
   dropped if it is full.  1-RTT is left to the caller to process. */

uint
fd_slow_qos_ingest( fd_slow_qos_t * qos,
                    uint            src_ip4,
                    ushort          src_port,
                    uint            dst_ip4,
                    ushort          dst_port,
                    uchar const *   buf,
                    ulong           sz,
                    long            rx_ts );

/* fd_slow_qos_peek_lh returns the highest-priority queued Long Header
   slot (Handshake before Initial), or NULL if both rings are empty. */

fd_slow_qos_slot_t const *
fd_slow_qos_peek_lh( fd_slow_qos_t const * qos );

/* fd_slow_qos_peek_tier returns the head slot of the requested Long
   Header tier ring, or NULL if empty. */

fd_slow_qos_slot_t const *
fd_slow_qos_peek_tier( fd_slow_qos_t const * qos,
                       uint                  tier );

/* fd_slow_qos_consume_lh pops the head slot from the specified Long
   Header tier ring.  The ring must be non-empty. */

void
fd_slow_qos_consume_lh( fd_slow_qos_t * qos,
                        uint            tier );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_qos_h */
