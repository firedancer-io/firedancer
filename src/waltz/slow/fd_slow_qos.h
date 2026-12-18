#ifndef HEADER_fd_src_waltz_slow_fd_slow_qos_h
#define HEADER_fd_src_waltz_slow_fd_slow_qos_h

/* fd_slow_qos.h -- Three-tier RX QoS scheduler for QUIC tiles

   Classifies incoming UDP datagrams before decryption so established
   1-RTT traffic is processed inline ahead of Handshake and Initial
   packets, which are parked in bounded drop-tail rings inside
   caller-supplied workspace memory. */

#include "fd_slow_base.h"
#include "../../util/bits/fd_bits.h"

/* Constants **********************************************************/

#define FD_SLOW_QOS_TIER_DROP          (0U)
#define FD_SLOW_QOS_TIER_1RTT          (1U)
#define FD_SLOW_QOS_TIER_HANDSHAKE     (2U)
#define FD_SLOW_QOS_TIER_INITIAL       (3U)

#define FD_SLOW_QOS_SLOT_MTU           (1500UL)
#define FD_SLOW_QOS_1RTT_MIN_SZ        (1UL + FD_SLOW_CID_SZ + 20UL) /* 29 B min 1-RTT */
#define FD_SLOW_QOS_INITIAL_MIN_SZ     (1200UL) /* RFC 9000 Section 14.1 */
#define FD_SLOW_QOS_RING_MAX           (1UL << 20)

#define FD_SLOW_QOS_ALIGN              (64UL)

/* Structures *********************************************************/

struct __attribute__((aligned(64))) fd_slow_qos_slot {
  long   rx_ts;       /* receive timestamp (ns) */
  uint   src_ip4;     /* peer IPv4 (network byte order) */
  uint   dst_ip4;     /* local IPv4 (network byte order) */
  ushort src_port;    /* peer UDP port (host byte order) */
  ushort dst_port;    /* local UDP port (host byte order) */
  uint   sz   : 16;   /* payload byte length (<= FD_SLOW_QOS_SLOT_MTU) */
  uint   tier :  2;   /* FD_SLOW_QOS_TIER_{HANDSHAKE,INITIAL} */
  uchar  buf[ FD_SLOW_QOS_SLOT_MTU ];
};

typedef struct fd_slow_qos_slot fd_slow_qos_slot_t;

FD_STATIC_ASSERT( sizeof(fd_slow_qos_slot_t) == 1536UL, fengshui );

struct fd_slow_qos_metrics {
  ulong rx_1rtt_cnt;
  ulong hs_enq_cnt;
  ulong hs_deq_cnt;
  ulong hs_drop_cnt;
  ulong init_enq_cnt;
  ulong init_deq_cnt;
  ulong init_drop_cnt;
  ulong initial_short_drop_cnt;
  ulong oversize_drop_cnt;
  ulong filter_drop_cnt;
};

typedef struct fd_slow_qos_metrics fd_slow_qos_metrics_t;

struct __attribute__((aligned(64))) fd_slow_qos {
  ulong hs_cap;                   /* power-of-2 Tier 2 ring capacity */
  ulong hs_mask;                  /* hs_cap - 1 */
  ulong hs_head;                  /* monotonic dequeue cursor */
  ulong hs_tail;                  /* monotonic enqueue cursor */

  ulong init_cap;                 /* power-of-2 Tier 3 ring capacity */
  ulong init_mask;                /* init_cap - 1 */
  ulong init_head;                /* monotonic dequeue cursor */
  ulong init_tail;                /* monotonic enqueue cursor */

  ulong max_long_hdr_per_tick;    /* per-tick CPU budget for Tier 2+3 draining */
  uint  is_server : 1;            /* 1 => enforce 1200B min Initial datagram size */

  /* Position-independent offsets from (uchar *)qos */
  ulong hs_ring_off;
  ulong init_ring_off;

  fd_slow_qos_metrics_t metrics;
};

typedef struct fd_slow_qos fd_slow_qos_t;

FD_STATIC_ASSERT( alignof(fd_slow_qos_t) == FD_SLOW_QOS_ALIGN, fengshui );

FD_PROTOTYPES_BEGIN

/* Pre-Crypto Packet Classifier ***************************************/

/* fd_slow_qos_classify classifies an incoming UDP datagram before
   decryption, enforcing the QUIC Fixed Bit, QUIC v1 version for Long
   Headers, and the 1200-byte server Initial floor.  Returns
   FD_SLOW_QOS_TIER_*. */

FD_FN_PURE static inline uint
fd_slow_qos_classify( uchar const * buf,
                      ulong         sz,
                      int           is_server ) {
  if( FD_UNLIKELY( !buf || sz < FD_SLOW_QOS_1RTT_MIN_SZ ) )           return FD_SLOW_QOS_TIER_DROP;
  __CPROVER_assert( __CPROVER_r_ok( buf, 5UL ), "qos_classify buf readable" );
  uchar h0 = buf[ 0 ];
  if( FD_LIKELY( ( h0 & 0xC0U ) == 0x40U ) )                          return FD_SLOW_QOS_TIER_1RTT;
  if( FD_UNLIKELY( ( h0 & 0xC0U ) != 0xC0U ) )                        return FD_SLOW_QOS_TIER_DROP;
  if( FD_UNLIKELY( FD_LOAD( uint, buf + 1 ) != fd_uint_bswap( 1U ) ) ) return FD_SLOW_QOS_TIER_DROP;

  static uchar const lut[ 2 ][ 4 ] = {
    { FD_SLOW_QOS_TIER_INITIAL, FD_SLOW_QOS_TIER_DROP,
      FD_SLOW_QOS_TIER_HANDSHAKE, FD_SLOW_QOS_TIER_HANDSHAKE },
    { FD_SLOW_QOS_TIER_INITIAL, FD_SLOW_QOS_TIER_DROP,
      FD_SLOW_QOS_TIER_HANDSHAKE, FD_SLOW_QOS_TIER_DROP },
  };
  uint tier = (uint)lut[ !!is_server ][ ( h0 >> 4 ) & 0x03U ];
  if( FD_UNLIKELY( is_server && tier == FD_SLOW_QOS_TIER_INITIAL && sz < FD_SLOW_QOS_INITIAL_MIN_SZ ) ) {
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
   power-of-2 hs_ring_cnt and init_ring_cnt, or 0UL if invalid. */

FD_FN_CONST ulong
fd_slow_qos_footprint( ulong hs_ring_cnt,
                       ulong init_ring_cnt );

/* fd_slow_qos_new formats shmem as an fd_slow_qos_t with the given ring
   capacities and per-tick Long Header budget.  Returns qos or NULL. */

fd_slow_qos_t *
fd_slow_qos_new( void * shmem,
                 ulong  hs_ring_cnt,
                 ulong  init_ring_cnt,
                 ulong  max_long_hdr_per_tick,
                 int    is_server );

/* fd_slow_qos_delete unformats qos and returns the underlying memory
   pointer. */

void *
fd_slow_qos_delete( fd_slow_qos_t * qos );

/* Ring Occupancy Helpers *********************************************/

/* fd_slow_qos_hs_cnt returns the number of queued Tier 2 Handshake
   slots. */

FD_FN_PURE static inline ulong
fd_slow_qos_hs_cnt( fd_slow_qos_t const * qos ) {
  __CPROVER_assert( qos->hs_tail - qos->hs_head <= qos->hs_cap, "hs ring occupancy <= cap" );
  return qos->hs_tail - qos->hs_head;
}

/* fd_slow_qos_init_cnt returns the number of queued Tier 3 Initial
   slots. */

FD_FN_PURE static inline ulong
fd_slow_qos_init_cnt( fd_slow_qos_t const * qos ) {
  __CPROVER_assert( qos->init_tail - qos->init_head <= qos->init_cap, "init ring occupancy <= cap" );
  return qos->init_tail - qos->init_head;
}

/* fd_slow_qos_has_pending_lh returns 1 if either Long Header ring is
   non-empty, 0 otherwise. */

FD_FN_PURE static inline int
fd_slow_qos_has_pending_lh( fd_slow_qos_t const * qos ) {
  return ( qos->hs_tail != qos->hs_head ) || ( qos->init_tail != qos->init_head );
}

/* Ingest & Drain API *************************************************/

/* fd_slow_qos_ingest classifies one incoming UDP datagram, returning
   FD_SLOW_QOS_TIER_1RTT immediately without queueing for 1-RTT packets,
   enqueueing Tier 2/3 packets into their drop-tail rings, or dropping
   invalid/oversized packets.  Returns the classified FD_SLOW_QOS_TIER_*. */

uint
fd_slow_qos_ingest( fd_slow_qos_t * qos,
                    uint            src_ip4,
                    ushort          src_port,
                    uint            dst_ip4,
                    ushort          dst_port,
                    uchar const *   buf,
                    ulong           sz,
                    long            rx_ts );

/* fd_slow_qos_peek_lh returns a pointer to the highest-priority queued
   Long Header slot (Tier 2 hs_ring head if non-empty, else Tier 3
   init_ring head if non-empty, else NULL).  Pass slot->tier to
   fd_slow_qos_consume_lh when finished so the exact peeked ring is
   consumed even if a higher-tier packet is ingested in between. */

fd_slow_qos_slot_t const *
fd_slow_qos_peek_lh( fd_slow_qos_t const * qos );

/* fd_slow_qos_peek_tier peeks the head of a specific Long Header ring
   (FD_SLOW_QOS_TIER_HANDSHAKE or FD_SLOW_QOS_TIER_INITIAL), or NULL if
   empty.  Useful for clients draining Initial before Handshake. */

fd_slow_qos_slot_t const *
fd_slow_qos_peek_tier( fd_slow_qos_t const * qos,
                       uint                  tier );

/* fd_slow_qos_consume_lh advances the head of the Long Header ring
   identified by tier (FD_SLOW_QOS_TIER_HANDSHAKE or
   FD_SLOW_QOS_TIER_INITIAL, enforced non-empty under CBMC). */

void
fd_slow_qos_consume_lh( fd_slow_qos_t * qos,
                        uint            tier );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_qos_h */
