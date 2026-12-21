#include "fd_quic_tile.h"
#include "../metrics/fd_metrics.h"
#include "../stem/fd_stem.h"
#include "../topo/fd_topo.h"
#include "fd_tpu.h"
#include "../../waltz/slow/fd_slow_frame.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/sha512/fd_sha512.h"
#include "../../util/io/fd_io.h"
#include "../../util/net/fd_eth.h"
#include "../../util/net/fd_ip4.h"
#include "../../util/net/fd_udp.h"
#include "../../util/rng/fd_rng.h"
#include <linux/futex.h>
#include "generated/quic_seccomp.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

#define OUT_IDX_VERIFY 0
#define OUT_IDX_NET    1

#define FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS ((long)100e6)

/* Eth (14) + IPv4 (20) + UDP (8) = 42 bytes written directly in front
   of the zero-copy encrypted QUIC packet inside the net_out dcache chunk. */
#define FD_QUIC_TX_HDR_SZ (sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t))

/* Per-tick Long Header CPU budget when RX is caught up. */
#define FD_QUIC_LH_MAX_PER_TICK (1UL)

/* Default per-tick expired timer wheel budget. */
#define FD_QUIC_TIMER_BUDGET_PER_TICK (64U)

/* Bounded drop-tail ring sizes for deferred Long Header packets.
   Handshake packets are processed inline on TPU (no client certs), so
   hs_ring uses the minimum power-of-2 placeholder size (1). */
#define FD_QUIC_RX_HS_RING_CNT   (1UL)
#define FD_QUIC_RX_INIT_RING_CNT (4096UL)

/* Retry token TTL (30 s) and secret rotation period (60 s). */
#define FD_QUIC_RETRY_TTL_NS    (30000000000L)
#define FD_QUIC_RETRY_ROTATE_NS (60000000000L)

/* Server TPU QUIC transport parameters.  Static maximum connection data
   and unidirectional stream limits eliminate MAX_DATA / MAX_STREAMS_UNI
   transmission and 1-RTT inflight pages on established connections. */
#define FD_QUIC_INIT_MAX_DATA            (FD_SLOW_VARINT_MAX) /* (1UL << 62) - 1UL */
#define FD_QUIC_INIT_MAX_STREAM_DATA_UNI (FD_TXN_MTU)
#define FD_QUIC_INIT_MAX_STREAMS_UNI     (FD_SLOW_STATIC_STREAMS_MAX)

/* Inflight page quota per handshake packet number space.  Established
   connections use no pages, so 2*FD_QUIC_HS_INFLIGHT_PAGES pages per
   handshake slot ensure that peers cannot exhaust the pool. */
#define FD_QUIC_HS_INFLIGHT_PAGES        (2U)

/* fd_quic_tile provides a TPU server tile over waltz/slow QUIC.

   This tile handles incoming transactions that clients request to be
   included in blocks.  Supported protocols currently include TPU/UDP
   and TPU/QUIC.

   The fd_quic tile acts as a plain old Tango producer.  The tile will
   defragment multi-packet TPU streams coming in from QUIC using the
   app-owned fd_tpu_reasm_t structure, such that each frag_meta refers
   to a complete txn.  This requires the dcache mtu to be at least that
   of the largest allowed serialized txn size.

   QUIC tiles don't service network devices directly, but rely on net
   tiles to send and receive packets.  An arbitrary number of QUIC tiles
   can be run.  Each UDP flow must stick to one QUIC tile. */

struct quic_tile_limits {
  uint  conn_cnt;
  uint  hs_cnt;
  uint  inflight_page_cnt;
  uint  max_inflight_pages_per_conn;
  uint  cid_tbl_cnt;
  ulong odcid_ele_max;
};

FD_FN_CONST static inline uint
quic_pow2_u32( uint v ) {
  uint p = 8U;
  while( p < v && p < (1U << 28) ) p <<= 1;
  return p;
}

static inline struct quic_tile_limits
quic_limits( fd_topo_tile_t const * tile ) {
  ulong conn_cnt_ul = tile->quic.max_concurrent_connections;
  ulong hs_cnt_ul   = tile->quic.max_concurrent_handshakes;
  if( FD_UNLIKELY( !conn_cnt_ul || conn_cnt_ul > (1UL << 20) || !hs_cnt_ul ) ) {
    FD_LOG_ERR(( "Invalid QUIC limits in config (conn_cnt=%lu, handshake_cnt=%lu)", conn_cnt_ul, hs_cnt_ul ));
  }
  if( hs_cnt_ul > conn_cnt_ul ) hs_cnt_ul = conn_cnt_ul;

  uint conn_cnt  = (uint)conn_cnt_ul;
  uint hs_cnt    = (uint)hs_cnt_ul;
  uint inf_pages = 2U * FD_QUIC_HS_INFLIGHT_PAGES * hs_cnt;

  struct quic_tile_limits lim = {
    .conn_cnt                    = conn_cnt,
    .hs_cnt                      = hs_cnt,
    .inflight_page_cnt           = inf_pages,
    .max_inflight_pages_per_conn = FD_QUIC_HS_INFLIGHT_PAGES,
    .cid_tbl_cnt                 = quic_pow2_u32( conn_cnt * 2U ),
    .odcid_ele_max               = fd_slow_odcid_map_ele_max_est( hs_cnt ),
  };
  if( FD_UNLIKELY( !fd_slow_inflight_pool_footprint( lim.inflight_page_cnt ) ||
                   !fd_slow_odcid_map_footprint( lim.odcid_ele_max ) ||
                   !fd_slow_ip_guard_footprint( lim.hs_cnt ) ||
                   !fd_slow_qos_footprint( FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT ) ) ) {
    FD_LOG_ERR(( "Invalid QUIC limits in config" ));
  }
  return lim;
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = alignof(fd_quic_ctx_t);
  a = fd_ulong_max( a, alignof(fd_tpu_conn_t) );
  a = fd_ulong_max( a, alignof(fd_slow_hs_t) );
  a = fd_ulong_max( a, fd_slow_inflight_pool_align() );
  a = fd_ulong_max( a, fd_slow_odcid_map_align() );
  a = fd_ulong_max( a, fd_slow_ip_guard_align() );
  a = fd_ulong_max( a, fd_slow_qos_align() );
  a = fd_ulong_max( a, fd_tpu_reasm_align() );
  return a;
}

static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong out_depth = tile->quic.out_depth;
  ulong reasm_max = tile->quic.reasm_cnt;

  struct quic_tile_limits lim = quic_limits( tile ); /* May FD_LOG_ERR */
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_quic_ctx_t),        sizeof(fd_quic_ctx_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_tpu_conn_t),        (ulong)lim.conn_cnt * sizeof(fd_tpu_conn_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),         (ulong)lim.hs_cnt   * sizeof(fd_slow_hs_t)  );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( lim.inflight_page_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t),     (ulong)lim.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t),  (ulong)lim.cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(),     fd_slow_odcid_map_footprint( lim.odcid_ele_max ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(),      fd_slow_ip_guard_footprint( lim.hs_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(),           fd_slow_qos_footprint( FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT ) );
  l = FD_LAYOUT_APPEND( l, fd_tpu_reasm_align(),          fd_tpu_reasm_footprint( out_depth, reasm_max ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

/* Direct-mapped DCID table lookup over fd_tpu_conn_t */

static inline fd_tpu_conn_t *
tpu_cid_map_query( fd_slow_cid_map_t const * map,
                   fd_tpu_conn_t *           pool,
                   ulong                     dcid ) {
  uint idx = fd_slow_cid_map_query_idx( map, dcid );
  if( FD_UNLIKELY( idx == FD_SLOW_IDX_NULL ) ) return NULL;
  fd_tpu_conn_t * tc = &pool[ idx ];
  return FD_LIKELY( tc->conn->our_cid == dcid ) ? tc : NULL;
}

/* TX directly into Tango net_out dcache chunks ***********************/

static inline uchar *
quic_tx_buf( fd_quic_ctx_t * ctx,
             ulong *         out_max ) {
  *out_max = FD_NET_MTU - FD_QUIC_TX_HDR_SZ;
  uchar * packet_l2 = (uchar *)fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk );
  return packet_l2 + FD_QUIC_TX_HDR_SZ;
}

static inline void
quic_tx_publish( fd_quic_ctx_t * ctx,
                 uint            peer_ip4,
                 ushort          peer_port,
                 uint            self_ip4,
                 ushort          self_port,
                 uchar *         buf,
                 ulong           pkt_sz ) {
  if( FD_UNLIKELY( !pkt_sz || pkt_sz > FD_NET_MTU - FD_QUIC_TX_HDR_SZ ) ) return;

  uchar * packet_l2 = buf - FD_QUIC_TX_HDR_SZ;

  /* Ethernet header: net tile resolves dst/src MAC via fib4/neigh */
  fd_memset( packet_l2, 0, 12UL );
  FD_STORE( ushort, packet_l2 + offsetof( fd_eth_hdr_t, net_type ), fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );

  /* IPv4 header */
  fd_ip4_hdr_t ip4 = {
    .verihl       = FD_IP4_VERIHL( 4, 5 ),
    .tos          = 0U,
    .net_tot_len  = fd_ushort_bswap( (ushort)( sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t) + pkt_sz ) ),
    .net_id       = fd_ushort_bswap( ctx->tx_ip4_id++ ),
    .net_frag_off = fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_DF ),
    .ttl          = 64U,
    .protocol     = FD_IP4_HDR_PROTOCOL_UDP,
    .check        = 0U,
    .saddr        = self_ip4,
    .daddr        = peer_ip4,
  };
  ip4.check = fd_ip4_hdr_check_fast( &ip4 );
  fd_memcpy( packet_l2 + sizeof(fd_eth_hdr_t), &ip4, sizeof(fd_ip4_hdr_t) );

  /* UDP header */
  fd_udp_hdr_t udp = {
    .net_sport = fd_ushort_bswap( self_port ),
    .net_dport = fd_ushort_bswap( peer_port ),
    .net_len   = fd_ushort_bswap( (ushort)( sizeof(fd_udp_hdr_t) + pkt_sz ) ),
    .check     = 0U,
  };
  fd_memcpy( packet_l2 + sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t), &udp, sizeof(fd_udp_hdr_t) );

  ulong sz_l2 = FD_QUIC_TX_HDR_SZ + pkt_sz;

  /* Send packets are round-robined by sequence number; mark DST_PROTO_OUTGOING
     so net tiles route them out and they do not bounce back. */
  ulong sig   = fd_disco_netmux_sig( peer_ip4, 0U, peer_ip4, DST_PROTO_OUTGOING, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong chunk = ctx->net_out_chunk;
  ulong ctl   = fd_frag_meta_ctl( 0UL, 1, 1, 0 );
  fd_stem_publish( ctx->stem, OUT_IDX_NET, sig, chunk, sz_l2, ctl, 0L, 0L );

  ctx->net_out_chunk = fd_dcache_compact_next( chunk, FD_NET_MTU, ctx->net_out_chunk0, ctx->net_out_wmark );
  ctx->metrics.net_tx_pkt_cnt++;
  ctx->metrics.net_tx_byte_cnt += sz_l2;
}

/* O(1) intrusive eviction lists: Closing -> Probation FIFO -> Main LRU */

static inline void
quic_evict_remove( fd_quic_ctx_t * ctx,
                   uint            idx ) {
  fd_tpu_conn_t * tc      = &ctx->conn_pool[ idx ];
  uchar           list_id = tc->evict_list;
  if( list_id >= FD_QUIC_EVICT_CNT ) return;

  uint prev = tc->lru_prev;
  uint next = tc->lru_next;
  if( prev != FD_SLOW_IDX_NULL ) ctx->conn_pool[ prev ].lru_next = next;
  else                           ctx->evict[ list_id ].head = next;
  if( next != FD_SLOW_IDX_NULL ) ctx->conn_pool[ next ].lru_prev = prev;
  else                           ctx->evict[ list_id ].tail = prev;
  tc->lru_prev   = FD_SLOW_IDX_NULL;
  tc->lru_next   = FD_SLOW_IDX_NULL;
  tc->evict_list = FD_QUIC_EVICT_NONE;
  ctx->evict[ list_id ].cnt--;
}

static inline void
quic_evict_push_head( fd_quic_ctx_t * ctx,
                      uint            idx,
                      uchar           list_id ) {
  fd_tpu_conn_t * tc       = &ctx->conn_pool[ idx ];
  uint            old_head = ctx->evict[ list_id ].head;
  tc->lru_prev = FD_SLOW_IDX_NULL;
  tc->lru_next = old_head;
  if( old_head != FD_SLOW_IDX_NULL ) ctx->conn_pool[ old_head ].lru_prev = idx;
  else                               ctx->evict[ list_id ].tail = idx;
  ctx->evict[ list_id ].head = idx;
  tc->evict_list             = list_id;
  ctx->evict[ list_id ].cnt++;
}

static inline void
quic_evict_enter_prob( fd_quic_ctx_t * ctx,
                       fd_tpu_conn_t * tpu_conn ) {
  fd_slow_conn_t const * conn = tpu_conn->conn;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ||
                   conn->hs_idx != FD_SLOW_IDX_NULL ||
                   tpu_conn->evict_list != FD_QUIC_EVICT_NONE ) ) {
    return;
  }
  quic_evict_push_head( ctx, conn->conn_idx, FD_QUIC_EVICT_PROB );
}

#define FD_QUIC_MAIN_LRU_TOUCH_INTERVAL_NS (50000000L) /* 50 ms Main LRU relink throttle */

static inline void
quic_evict_touch_main( fd_quic_ctx_t * ctx,
                       fd_tpu_conn_t * tpu_conn,
                       long            now ) {
  fd_slow_conn_t const * conn = tpu_conn->conn;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ||
                   conn->hs_idx != FD_SLOW_IDX_NULL ) ) {
    return;
  }
  uint idx = conn->conn_idx;
  if( FD_LIKELY( tpu_conn->evict_list == FD_QUIC_EVICT_MAIN ) ) {
    if( ctx->evict[ FD_QUIC_EVICT_MAIN ].head == idx ) return;
    if( now >= tpu_conn->lru_touch_ts &&
        now - tpu_conn->lru_touch_ts < FD_QUIC_MAIN_LRU_TOUCH_INTERVAL_NS ) {
      return;
    }
  }
  quic_evict_remove( ctx, idx );
  quic_evict_push_head( ctx, idx, FD_QUIC_EVICT_MAIN );
  tpu_conn->lru_touch_ts = now;
}

static inline void
quic_evict_enter_closing( fd_quic_ctx_t * ctx,
                          fd_tpu_conn_t * tpu_conn ) {
  uint idx = tpu_conn->conn->conn_idx;
  if( tpu_conn->evict_list == FD_QUIC_EVICT_CLOSING ) return;
  quic_evict_remove( ctx, idx );
  quic_evict_push_head( ctx, idx, FD_QUIC_EVICT_CLOSING );
}

static inline uint
quic_evict_pick_victim( fd_quic_ctx_t const * ctx ) {
  if( ctx->evict[ FD_QUIC_EVICT_CLOSING ].tail != FD_SLOW_IDX_NULL ) return ctx->evict[ FD_QUIC_EVICT_CLOSING ].tail;
  if( ctx->evict[ FD_QUIC_EVICT_PROB    ].tail != FD_SLOW_IDX_NULL ) return ctx->evict[ FD_QUIC_EVICT_PROB    ].tail;
  return ctx->evict[ FD_QUIC_EVICT_MAIN ].tail;
}

/* Per-connection bounded FIFO ring of active tpu_reasm slot indices **/

static inline uint
quic_reasm_slot_idx( fd_tpu_reasm_t const *      reasm,
                     fd_tpu_reasm_slot_t const * slot ) {
  return (uint)( slot - fd_tpu_reasm_slots_laddr_const( reasm ) );
}

static inline void
tpu_conn_reasm_push( fd_tpu_conn_t * tc,
                     uint            slot_idx ) {
  uint pos = ( (uint)tc->reasm_head + (uint)tc->reasm_cnt ) & (FD_QUIC_REASM_PER_CONN_MAX - 1U);
  tc->reasm_slots[ pos ] = slot_idx;
  tc->reasm_cnt++;
}

static inline uint
tpu_conn_reasm_pop_oldest( fd_tpu_conn_t * tc ) {
  uint slot_idx  = tc->reasm_slots[ tc->reasm_head ];
  tc->reasm_head = (uchar)( ( (uint)tc->reasm_head + 1U ) & (FD_QUIC_REASM_PER_CONN_MAX - 1U) );
  tc->reasm_cnt--;
  if( !tc->reasm_cnt ) tc->reasm_head = 0U;
  return slot_idx;
}

static inline int
tpu_conn_reasm_remove( fd_tpu_conn_t * tc,
                       uint            slot_idx ) {
  for( uint k=0U; k<(uint)tc->reasm_cnt; k++ ) {
    uint pos = ( (uint)tc->reasm_head + k ) & (FD_QUIC_REASM_PER_CONN_MAX - 1U);
    if( tc->reasm_slots[ pos ] == slot_idx ) {
      if( k == 0U ) {
        tc->reasm_head = (uchar)( ( (uint)tc->reasm_head + 1U ) & (FD_QUIC_REASM_PER_CONN_MAX - 1U) );
      } else {
        for( uint j=k; j+1U<(uint)tc->reasm_cnt; j++ ) {
          uint dst = ( (uint)tc->reasm_head + j )      & (FD_QUIC_REASM_PER_CONN_MAX - 1U);
          uint src = ( (uint)tc->reasm_head + j + 1U ) & (FD_QUIC_REASM_PER_CONN_MAX - 1U);
          tc->reasm_slots[ dst ] = tc->reasm_slots[ src ];
        }
      }
      tc->reasm_cnt--;
      if( !tc->reasm_cnt ) tc->reasm_head = 0U;
      return 1;
    }
  }
  return 0;
}

/* Timer wheel management *********************************************/

static inline fd_wheel_timer_t *
quic_timer_slot( fd_quic_ctx_t * ctx,
                 uint            conn_idx,
                 uint            kind ) {
  return &ctx->timer_pool[ (ulong)conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
}

static inline void
quic_arm_timer( fd_quic_ctx_t *  ctx,
                fd_slow_conn_t * conn,
                uint             kind,
                long             deadline ) {
  uint armed = (kind == FD_SLOW_TIMER_PTO_LOSS) ? conn->timer_pto_armed :
               (kind == FD_SLOW_TIMER_ACK)      ? conn->timer_ack_armed :
                                                  conn->timer_idle_armed;
  if( FD_LIKELY( !armed && deadline == LONG_MAX ) ) return;
  fd_wheel_timer_t * t = quic_timer_slot( ctx, conn->conn_idx, kind );
  if( armed && deadline != LONG_MAX &&
      (t->deadline == deadline || (kind == FD_SLOW_TIMER_IDLE && t->deadline <= deadline)) ) {
    return;
  }
  if( armed ) fd_wheel_remove( ctx->wheel, t );
  if( deadline == LONG_MAX ) {
    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;
    return;
  }
  t->deadline = deadline;
  fd_wheel_insert( ctx->wheel, t );
  if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 1U;
  else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 1U;
  else                                      conn->timer_idle_armed = 1U;
}

static inline void
quic_disarm_all_timers( fd_quic_ctx_t *  ctx,
                        fd_slow_conn_t * conn ) {
  quic_arm_timer( ctx, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
  quic_arm_timer( ctx, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
  quic_arm_timer( ctx, conn, FD_SLOW_TIMER_IDLE,     LONG_MAX );
}

static inline void
quic_sync_timers( fd_quic_ctx_t *  ctx,
                  fd_slow_conn_t * conn,
                  long             now ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID || conn->state == FD_SLOW_CONN_STATE_DEAD ) {
    quic_disarm_all_timers( ctx, conn );
    return;
  }
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    quic_arm_timer( ctx, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
    quic_arm_timer( ctx, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
    quic_arm_timer( ctx, conn, FD_SLOW_TIMER_IDLE,     conn->drain_deadline );
    return;
  }

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ctx->hs_pool[ conn->hs_idx ] : NULL;

  /* IDLE / HS TTL deadline (disarmed for established server conns; idle_timeout_ns is always 0) */
  long idl = fd_slow_conn_next_idle_deadline( conn, hs, FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS );
  quic_arm_timer( ctx, conn, FD_SLOW_TIMER_IDLE, idl );

  /* Delayed ACK timer (1-RTT only) */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
    long adl = (conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE) ? now : conn->ack_rx.ack_deadline;
    quic_arm_timer( ctx, conn, FD_SLOW_TIMER_ACK, adl );
  } else {
    quic_arm_timer( ctx, conn, FD_SLOW_TIMER_ACK, LONG_MAX );
  }

  /* PTO / time-loss / rx_prev discard timer */
  long pdl = fd_slow_conn_next_pto_deadline( conn, hs, ctx->inflight_pool, now );
  quic_arm_timer( ctx, conn, FD_SLOW_TIMER_PTO_LOSS, pdl );
}

/* Handshake & connection lifecycle ***********************************/

static inline void
quic_release_hs( fd_quic_ctx_t *  ctx,
                 fd_slow_conn_t * conn,
                 int              skip_ip_guard_release ) {
  if( conn->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint           hs_idx = conn->hs_idx;
  fd_slow_hs_t * hs     = &ctx->hs_pool[ hs_idx ];

  fd_slow_odcid_map_remove_hs( ctx->odcid_map, conn, hs );
  fd_slow_hs_fini( hs, ctx->inflight_pool, &conn->cc );
  conn->hs_idx = FD_SLOW_IDX_NULL;

  if( !skip_ip_guard_release ) {
    fd_slow_ip_guard_release( ctx->ip_guard, hs_idx );
  }
}

static inline void
quic_finalize_conn( fd_quic_ctx_t * ctx,
                    fd_tpu_conn_t * tpu_conn,
                    int             skip_ip_guard_release ) {
  fd_slow_conn_t * conn = tpu_conn->conn;
  if( conn->state == FD_SLOW_CONN_STATE_INVALID ) return;
  uint  idx      = conn->conn_idx;
  ulong err_code = conn->close_err_code;

  quic_evict_remove( ctx, idx );
  quic_disarm_all_timers( ctx, conn );
  quic_release_hs( ctx, conn, skip_ip_guard_release );
  if( conn->in_cid_map ) {
    fd_slow_cid_map_remove( ctx->cid_map, conn->conn_idx, conn->our_cid );
    conn->in_cid_map = 0U;
  }

  /* Cancel and abandon any incomplete fragmented TPU reassemblies on this conn */
  ulong conn_uid = fd_slow_conn_uid( conn );
  while( tpu_conn->reasm_cnt ) {
    uint                  sidx = tpu_conn_reasm_pop_oldest( tpu_conn );
    fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_slots_laddr( ctx->reasm ) + sidx;
    if( FD_LIKELY( slot->k.state == FD_TPU_REASM_STATE_BUSY &&
                   slot->k.conn_uid == conn_uid ) ) {
      fd_tpu_reasm_cancel( ctx->reasm, slot );
      ctx->metrics.reasm_active--;
      ctx->metrics.reasm_abandoned++;
    }
  }
  tpu_conn->reasm_head = 0U;

  if( err_code != 0UL ) ctx->metrics.conn_aborted_cnt++;
  else                  ctx->metrics.conn_closed_cnt++;

  fd_slow_conn_fini( conn, ctx->inflight_pool );
  tpu_conn->lru_touch_ts = 0L;
  tpu_conn->next_free = ctx->conn_free_head;
  ctx->conn_free_head = idx;
  ctx->conn_free_cnt++;
}

static inline void
quic_close_conn( fd_quic_ctx_t * ctx,
                 fd_tpu_conn_t * tpu_conn,
                 ulong           err_code,
                 ulong           frame_type,
                 int             is_app,
                 long            now ) {
  fd_slow_conn_t * conn = tpu_conn->conn;
  if( conn->state == FD_SLOW_CONN_STATE_INVALID  ||
      conn->state == FD_SLOW_CONN_STATE_CLOSING  ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD ) return;

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ctx->hs_pool[ conn->hs_idx ] : NULL;
  ulong   tx_max      = 0UL;
  uchar * tx_buf      = quic_tx_buf( ctx, &tx_max );
  int     amp_blocked = 0;
  ulong   sz          = fd_slow_tx_conn_close( conn, hs, tx_buf, tx_max, err_code, frame_type, is_app, &amp_blocked );
  if( amp_blocked ) ctx->metrics.amplification_blocked_cnt++;
  if( sz ) {
    quic_tx_publish( ctx, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz );
  }
  fd_slow_conn_enter_closing( conn, err_code, is_app, now );
  quic_evict_enter_closing( ctx, tpu_conn );
  quic_sync_timers( ctx, conn, now );
}

static inline void
quic_evict_victim( fd_quic_ctx_t * ctx,
                   uint            victim_idx ) {
  fd_tpu_conn_t *  v_tpu = &ctx->conn_pool[ victim_idx ];
  fd_slow_conn_t * v_c   = v_tpu->conn;
  if( v_c->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    fd_slow_hs_t * v_hs        = (v_c->hs_idx != FD_SLOW_IDX_NULL) ? &ctx->hs_pool[ v_c->hs_idx ] : NULL;
    ulong          tx_max      = 0UL;
    uchar *        tx_buf      = quic_tx_buf( ctx, &tx_max );
    int            amp_blocked = 0;
    ulong          sz          = fd_slow_tx_conn_close( v_c, v_hs, tx_buf, tx_max,
                                                        FD_SLOW_ERR_NO_ERROR, 0UL, 0, &amp_blocked );
    if( amp_blocked ) ctx->metrics.amplification_blocked_cnt++;
    if( sz ) {
      quic_tx_publish( ctx, v_c->peer_ip4, v_c->peer_port, v_c->self_ip4, v_c->self_port, tx_buf, sz );
    }
  }
  quic_finalize_conn( ctx, v_tpu, 0 );
  ctx->metrics.conn_lru_evicted_cnt++;
}

static inline void
quic_tx_1rtt_ctrl( fd_quic_ctx_t *  ctx,
                   fd_slow_conn_t * conn,
                   long             now ) {
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  ulong   tx_max  = 0UL;
  uchar * tx_buf  = quic_tx_buf( ctx, &tx_max );
  ulong   sz      = fd_slow_tx_1rtt_ctrl( conn, tx_buf, tx_max, ctx->inflight_pool,
                                          ctx->max_inflight_pages_per_conn, now );
  if( sz ) {
    quic_tx_publish( ctx, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz );
  }
}

static inline void
quic_flush_hs_tx( fd_quic_ctx_t * ctx,
                  fd_tpu_conn_t * tpu_conn,
                  long            now ) {
  fd_slow_conn_t * conn = tpu_conn->conn;

  if( conn->hs_idx != FD_SLOW_IDX_NULL &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ctx->hs_pool[ conn->hs_idx ];
    for( uint iter=0U; iter<16U; iter++ ) {
      ulong   tx_max      = 0UL;
      uchar * tx_buf      = quic_tx_buf( ctx, &tx_max );
      int     amp_blocked = 0;
      ulong   sz          = fd_slow_hs_tx_pkt( conn, hs, tx_buf, tx_max,
                                               ctx->inflight_pool, ctx->max_inflight_pages_per_conn,
                                               now, &amp_blocked );
      if( amp_blocked ) ctx->metrics.amplification_blocked_cnt++;
      if( !sz ) break;
      quic_tx_publish( ctx, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz );
    }
  }

  /* Release HS immediately once confirmed and all HS TX is flushed */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    fd_slow_hs_t * hs = &ctx->hs_pool[ conn->hs_idx ];
    if( !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      quic_release_hs( ctx, conn, 0 );
      quic_evict_enter_prob( ctx, tpu_conn );
    }
  }

  /* Flush HANDSHAKE_DONE or any pending 1-RTT control frames */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_ctrl_pending( conn ) ) {
    quic_tx_1rtt_ctrl( ctx, conn, now );
  }

  quic_sync_timers( ctx, conn, now );
}

/* TPU reassembly helpers *********************************************/

/* reasm_evict_tail updates metrics for the reassembly about to be
   evicted by the next fd_tpu_reasm_{prepare,publish_fast}.  Must be
   called before every such call. */

static inline void
reasm_evict_tail( fd_quic_ctx_t * ctx ) {
  /* Was the reasm buffer we evicted busy? */
  fd_tpu_reasm_slot_t * victim      = fd_tpu_reasm_peek_tail( ctx->reasm );
  int                   victim_busy = victim->k.state == FD_TPU_REASM_STATE_BUSY;
  if( FD_LIKELY( !victim_busy ) ) return;

  /* If so, does the connection it refers to still exist? */
  uint            victim_cidx   = fd_slow_conn_uid_idx( victim->k.conn_uid );
  uint            victim_gen    = fd_slow_conn_uid_gen( victim->k.conn_uid );
  fd_tpu_conn_t * victim_tpu    = (victim_cidx < ctx->conn_cnt) ? &ctx->conn_pool[ victim_cidx ] : NULL;
  uint            victim_exists = (victim_tpu != NULL) &&
                                  (victim_tpu->conn->conn_gen == victim_gen) &&
                                  (victim_tpu->conn->state != FD_SLOW_CONN_STATE_INVALID);
  if( FD_UNLIKELY( victim_exists ) ) {
    uint victim_sidx = quic_reasm_slot_idx( ctx->reasm, victim );
    tpu_conn_reasm_remove( victim_tpu, victim_sidx );
    ctx->metrics.reasm_overrun++;
    ctx->metrics.reasm_active--;
  }
}

/* legacy_stream_notify is called for transactions sent via TPU/UDP. For
   now both QUIC and non-QUIC transactions are accepted, with traffic
   type determined by port.

   UDP transactions must fit in one packet and cannot be fragmented, and
   notify here means the entire packet was received. */

static void
legacy_stream_notify( fd_quic_ctx_t * ctx,
                      uchar *         packet,
                      ulong           packet_sz,
                      uint            ipv4 ) {
  long                tspub  = ctx->now;
  fd_tpu_reasm_t *    reasm  = ctx->reasm;
  fd_stem_context_t * stem   = ctx->stem;
  fd_frag_meta_t *    mcache = stem->mcaches[ 0 ];
  void *              base   = ctx->verify_out_mem;
  ulong               seq    = stem->seqs[ 0 ];

  reasm_evict_tail( ctx );
  int err = fd_tpu_reasm_publish_fast( reasm, packet, packet_sz, mcache, base, seq, tspub, ipv4, FD_TXN_M_TPU_SOURCE_UDP );
  if( FD_LIKELY( err==FD_TPU_REASM_SUCCESS ) ) {
    fd_stem_advance( stem, 0UL );
    ctx->metrics.txns_received_udp++;
  }
}

static inline void
tpu_stream_rx( fd_quic_ctx_t * ctx,
               fd_tpu_conn_t * tpu_conn,
               ulong           stream_id,
               ulong           offset,
               uchar const *   data,
               ulong           data_sz,
               int             fin ) {
  fd_slow_conn_t *    conn     = tpu_conn->conn;
  long                tspub    = ctx->now;
  fd_tpu_reasm_t *    reasm    = ctx->reasm;
  ulong               conn_uid = fd_slow_conn_uid( conn );
  fd_stem_context_t * stem     = ctx->stem;
  fd_frag_meta_t *    mcache   = stem->mcaches[ 0 ];
  void *              base     = ctx->verify_out_mem;
  ulong               seq      = stem->seqs[ 0 ];

  int oversz = (offset > FD_TPU_MTU) || (data_sz > FD_TPU_MTU - offset);

  if( offset==0UL && fin &&
      ( !tpu_conn->reasm_cnt || !fd_tpu_reasm_query( reasm, conn_uid, stream_id ) ) ) {
    /* Fast path: single-packet complete transaction */
    if( FD_UNLIKELY( data_sz<FD_TXN_MIN_SERIALIZED_SZ ) ) {
      ctx->metrics.quic_txn_too_small++;
      return;
    }
    if( FD_UNLIKELY( oversz ) ) {
      ctx->metrics.quic_txn_too_large++;
      return;
    }
    reasm_evict_tail( ctx );
    int err = fd_tpu_reasm_publish_fast( reasm, data, data_sz, mcache, base, seq, tspub, conn->peer_ip4, FD_TXN_M_TPU_SOURCE_QUIC );
    if( FD_LIKELY( err==FD_TPU_REASM_SUCCESS ) ) {
      fd_stem_advance( stem, 0UL );
      ctx->metrics.txns_received_quic_fast++;
      quic_evict_touch_main( ctx, tpu_conn, tspub );
    }
    return;
  }

  if( data_sz==0UL && !fin ) return; /* noop */

  fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_query( reasm, conn_uid, stream_id );

  if( !slot ) { /* start a new reassembly */
    if( offset>0UL ) {
      ctx->metrics.frag_gap_cnt++;
      return;
    }
    if( data_sz==0UL ) return; /* ignore empty */
    if( FD_UNLIKELY( oversz ) ) {
      ctx->metrics.quic_txn_too_large++;
      return;
    }

    if( FD_UNLIKELY( tpu_conn->reasm_cnt >= FD_QUIC_REASM_PER_CONN_MAX ) ) {
      uint                  old_idx  = tpu_conn_reasm_pop_oldest( tpu_conn );
      fd_tpu_reasm_slot_t * old_slot = fd_tpu_reasm_slots_laddr( reasm ) + old_idx;
      if( FD_LIKELY( old_slot->k.state == FD_TPU_REASM_STATE_BUSY &&
                     old_slot->k.conn_uid == conn_uid ) ) {
        fd_tpu_reasm_cancel( reasm, old_slot );
        ctx->metrics.reasm_overrun++;
        ctx->metrics.reasm_active--;
      }
    }

    reasm_evict_tail( ctx );
    slot = fd_tpu_reasm_prepare( reasm, conn_uid, stream_id, tspub ); /* infallible */
    tpu_conn_reasm_push( tpu_conn, quic_reasm_slot_idx( reasm, slot ) );
    ctx->metrics.reasm_started++;
    ctx->metrics.reasm_active++;
  } else if( slot->k.state != FD_TPU_REASM_STATE_BUSY ) {
    ctx->metrics.frag_dup_cnt++;
    return;
  }

  int reasm_res = fd_tpu_reasm_frag( reasm, slot, data, data_sz, offset );
  if( FD_UNLIKELY( reasm_res != FD_TPU_REASM_SUCCESS ) ) {
    int is_gap    = reasm_res==FD_TPU_REASM_ERR_SKIP;
    int is_oversz = reasm_res==FD_TPU_REASM_ERR_SZ;
    ctx->metrics.frag_gap_cnt       += (ulong)is_gap;
    ctx->metrics.quic_txn_too_large += (ulong)is_oversz;
    if( is_oversz ) {
      tpu_conn_reasm_remove( tpu_conn, quic_reasm_slot_idx( reasm, slot ) );
      ctx->metrics.reasm_active--;
    }
    return;
  }
  ctx->metrics.frag_ok_cnt++;

  if( fin ) {
    uint sidx = quic_reasm_slot_idx( reasm, slot );
    if( FD_UNLIKELY( slot->k.sz < FD_TXN_MIN_SERIALIZED_SZ ) ) {
      ctx->metrics.quic_txn_too_small++;
      fd_tpu_reasm_cancel( reasm, slot );
      tpu_conn_reasm_remove( tpu_conn, sidx );
      ctx->metrics.reasm_active--;
      return;
    }
    int pub_err = fd_tpu_reasm_publish( reasm, slot, mcache, base, seq, tspub, conn->peer_ip4, FD_TXN_M_TPU_SOURCE_QUIC );
    if( FD_UNLIKELY( pub_err!=FD_TPU_REASM_SUCCESS ) ) return; /* unreachable */
    ulong * rcv_cnt = (offset==0UL && fin) ? &ctx->metrics.txns_received_quic_fast : &ctx->metrics.txns_received_quic_frag;
    (*rcv_cnt)++;
    tpu_conn_reasm_remove( tpu_conn, sidx );
    ctx->metrics.reasm_active--;
    quic_evict_touch_main( ctx, tpu_conn, tspub );

    fd_stem_advance( stem, 0UL );
  }
}

/* 1-RTT RX ***********************************************************/

/* buf[0..sz) must provide at least FD_SLOW_BUF_PAD readable tail slack
   bytes past buf + sz (satisfied by ctx->buffer and LH work buffers)
   for fd_slow_frame_iter_next_padded. */

static inline void
quic_rx_1rtt( fd_quic_ctx_t * ctx,
              uint            src_ip4,
              ushort          src_port,
              uchar *         buf,
              ulong           sz,
              long            now ) {
  if( FD_UNLIKELY( sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) ) {
    ctx->metrics.pkt_undersz_cnt++;
    return;
  }
  ulong           dcid     = FD_LOAD( ulong, buf + 1UL );
  fd_tpu_conn_t * tpu_conn = tpu_cid_map_query( ctx->cid_map, ctx->conn_pool, dcid );
  if( FD_UNLIKELY( !tpu_conn ) ) {
    ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_APP ]++;
    return;
  }

  fd_slow_conn_t * conn = tpu_conn->conn;

  /* 4-tuple pinning (RFC 9000 disable_active_migration) */
  if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) {
    ctx->metrics.pkt_wrong_src_cnt++;
    return;
  }

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, buf, sz, now, &pn, &payload, &payload_sz );
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK && rc != FD_SLOW_RX_OK_KEY_UPDATE ) ) {
    if( rc == FD_SLOW_RX_DROP_STATE ) {
      if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_DROP_HDR ) {
      ctx->metrics.pkt_quic_hdr_err_cnt++;
    } else if( rc == FD_SLOW_RX_DROP_DUP ) {
      ctx->metrics.pkt_dup_cnt++;
    } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
      ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0UL, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP ]++;
      quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL, 0, now );
    }
    return;
  }

  /* Decode 1-RTT frames in-place */
  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int fr            = 0;
  int ack_eliciting = 0;
  int skip_ack      = 0;

  while( (fr = fd_slow_frame_iter_next_padded( &it, &f )) > 0 ) {
    if( FD_LIKELY( f.type < 64U ) ) ctx->metrics.frame_rx_cnt[ f.type ]++;
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;

    switch( f.type ) {
    case FD_SLOW_FRAME_STREAM: {
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off, f.stream.sz );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        quic_close_conn( ctx, tpu_conn, err, (ulong)f.type, 0, now );
        return;
      }
      ctx->metrics.stream_rx_event_cnt++;
      ctx->metrics.stream_rx_byte_cnt += f.stream.sz;
      tpu_stream_rx( ctx, tpu_conn, f.stream.stream_id, f.stream.off, f.stream.data, f.stream.sz, (int)f.stream.fin );
      break;
    }

    case FD_SLOW_FRAME_DATAGRAM: {
      /* TPU server advertises max_dgram_frame_sz == 0 */
      quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, (ulong)f.type, 0, now );
      return;
    }

    case FD_SLOW_FRAME_RESET_STREAM: {
      uint err = fd_slow_conn_rx_ctrl_frame( conn, &f, now, NULL );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        quic_close_conn( ctx, tpu_conn, err, (ulong)f.type, 0, now );
        return;
      }
      if( tpu_conn->reasm_cnt ) {
        ulong                 conn_uid = fd_slow_conn_uid( conn );
        fd_tpu_reasm_slot_t * slot     = fd_tpu_reasm_query( ctx->reasm, conn_uid, f.reset_stream.stream_id );
        if( slot && slot->k.state == FD_TPU_REASM_STATE_BUSY ) {
          uint sidx = quic_reasm_slot_idx( ctx->reasm, slot );
          fd_tpu_reasm_cancel( ctx->reasm, slot );
          tpu_conn_reasm_remove( tpu_conn, sidx );
          ctx->metrics.reasm_active--;
          ctx->metrics.reasm_abandoned++;
        }
      }
      break;
    }

    case FD_SLOW_FRAME_ACK: {
      if( FD_UNLIKELY( fd_slow_conn_on_ack( conn, &f.ack, ctx->inflight_pool, now, NULL ) < 0 ) ) {
        quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, (ulong)f.type, 0, now );
        return;
      }
      (void)fd_slow_conn_detect_loss( conn, ctx->inflight_pool, now, NULL );
      break;
    }

    default: {
      int  frame_skip = 0;
      uint err        = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        quic_close_conn( ctx, tpu_conn, err, (ulong)f.type, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      if( conn->state == FD_SLOW_CONN_STATE_DRAINING ) break;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    ctx->metrics.frame_rx_err_cnt++;
    quic_close_conn( ctx, tpu_conn, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL, 0, now );
    return;
  }

  if( conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    quic_evict_enter_closing( ctx, tpu_conn );
    quic_sync_timers( ctx, conn, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, ctx->ack_delay_ns );
  }

  /* Flush immediate ACK or pending control frames directly into net_out dcache */
  if( fd_slow_conn_ctrl_pending( conn ) ) {
    quic_tx_1rtt_ctrl( ctx, conn, now );
  }

  quic_sync_timers( ctx, conn, now );
}

/* Long-Header datagram processing ************************************/

static inline void
quic_coalesce_flush( fd_quic_ctx_t *  ctx,
                     fd_tpu_conn_t ** flush_conn,
                     int *            want_tx,
                     long             now ) {
  if( !*flush_conn ) return;
  if( *want_tx ) quic_flush_hs_tx( ctx, *flush_conn, now );
  else           quic_sync_timers( ctx, (*flush_conn)->conn, now );
  *flush_conn = NULL;
  *want_tx    = 0;
}

static inline void
quic_coalesce_mark( fd_quic_ctx_t *  ctx,
                    fd_tpu_conn_t ** flush_conn,
                    int *            want_tx,
                    fd_tpu_conn_t *  tpu_conn,
                    int              tx,
                    long             now ) {
  if( *flush_conn && *flush_conn != tpu_conn ) {
    quic_coalesce_flush( ctx, flush_conn, want_tx, now );
  }
  *flush_conn = tpu_conn;
  *want_tx    = tx;
}

static void
quic_keylog_drain( fd_quic_ctx_t *        ctx,
                   fd_slow_conn_t const * conn,
                   fd_slow_hs_t *         hs ) {
  char  tmp[ FD_SLOW_KEYLOG_FMT_MAX ];
  ulong sz = fd_slow_hs_keylog_drain( conn, hs, tmp, sizeof(tmp) );
  if( FD_UNLIKELY( !sz || !ctx->keylog_stream.wbuf ) ) {
    fd_memzero_explicit( tmp, sizeof(tmp) );
    return;
  }

  fd_io_buffered_ostream_t * os      = &ctx->keylog_stream;
  ulong                      peek_sz = fd_io_buffered_ostream_peek_sz( os );
  if( FD_UNLIKELY( peek_sz < sz ) ) {
    int err = fd_io_buffered_ostream_flush( os );
    if( FD_UNLIKELY( err ) ) {
      FD_LOG_WARNING(( "fd_io_buffered_ostream_flush(keylog) failed (%i-%s)", err, fd_io_strerror( err ) ));
      fd_memzero_explicit( tmp, sizeof(tmp) );
      return;
    }
    peek_sz = fd_io_buffered_ostream_peek_sz( os );
  }
  if( FD_LIKELY( peek_sz >= sz ) ) {
    fd_memcpy( fd_io_buffered_ostream_peek( os ), tmp, sz );
    fd_io_buffered_ostream_seek( os, sz );
  }
  fd_memzero_explicit( tmp, sizeof(tmp) );
}

static inline void
quic_rx_hs_pkt( fd_quic_ctx_t *  ctx,
                uint             src_ip4,
                ushort           src_port,
                uchar const *    pkt,
                ulong            pkt_sz,
                long             now,
                fd_tpu_conn_t ** flush_conn,
                int *            want_tx ) {
  fd_slow_handshake_pkt_t hpkt;
  if( FD_UNLIKELY( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) ) {
    ctx->metrics.pkt_quic_hdr_err_cnt++;
    return;
  }
  if( FD_UNLIKELY( hpkt.dcid_len != FD_SLOW_CID_SZ ) ) {
    ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
    return;
  }
  fd_tpu_conn_t * tpu_conn = tpu_cid_map_query( ctx->cid_map, ctx->conn_pool, FD_LOAD( ulong, hpkt.dcid ) );
  if( FD_UNLIKELY( !tpu_conn ) ) {
    ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
    return;
  }
  fd_slow_conn_t * conn = tpu_conn->conn;
  if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) {
    ctx->metrics.pkt_wrong_src_cnt++;
    return;
  }
  if( conn->hs_idx == FD_SLOW_IDX_NULL ) {
    ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
    return;
  }
  fd_slow_hs_t * hs      = &ctx->hs_pool[ conn->hs_idx ];
  int            was_val = (int)hs->addr_validated;

  uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
  if( FD_UNLIKELY( pkt_sz > sizeof(work) ) ) {
    ctx->metrics.pkt_oversz_cnt++;
    return;
  }
  fd_memcpy( work, pkt, pkt_sz );
  ulong err_code  = 0UL;
  ulong err_ftype = 0UL;
  int rc = fd_slow_hs_rx_handshake( conn, hs, &hpkt, work, pkt_sz,
                                    ctx->inflight_pool, now, &err_code, &err_ftype );
  if( FD_UNLIKELY( ctx->keylog_fd >= 0 && (hs->keylog_hs_ready | hs->keylog_app_ready) ) ) {
    quic_keylog_drain( ctx, conn, hs );
  }
  if( !was_val && hs->addr_validated ) {
    fd_slow_ip_guard_mark_verified( ctx->ip_guard, conn->hs_idx, now );
  }
  if( rc == FD_SLOW_RX_OK ) {
    quic_coalesce_mark( ctx, flush_conn, want_tx, tpu_conn, 1, now );
  } else if( rc == FD_SLOW_RX_CLOSED ) {
    quic_evict_enter_closing( ctx, tpu_conn );
    quic_coalesce_mark( ctx, flush_conn, want_tx, tpu_conn, 0, now );
  } else if( rc == FD_SLOW_RX_DROP_STATE ) {
    ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
  } else if( rc == FD_SLOW_RX_DROP_DUP ) {
    ctx->metrics.pkt_dup_cnt++;
  } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
    ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
  } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
    ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
    if( *flush_conn == tpu_conn ) {
      *flush_conn = NULL;
      *want_tx    = 0;
    }
    quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
  } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
    if( *flush_conn == tpu_conn ) {
      *flush_conn = NULL;
      *want_tx    = 0;
    }
    quic_close_conn( ctx, tpu_conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, err_ftype, 0, now );
  }
}

/* Inline Handshake datagram processing on TPU (req_client_cert == 0,
   zero asymmetric crypto).  Never admits Initial packets so the Initial
   QoS ring budget cannot be bypassed by prepending a Handshake header. */

static inline void
quic_rx_hs_dgram( fd_quic_ctx_t * ctx,
                  uint            src_ip4,
                  ushort          src_port,
                  uchar const *   dgram,
                  ulong           dgram_sz,
                  long            now ) {
  fd_tpu_conn_t * flush_conn  = NULL;
  int             want_tx     = 0;
  uchar const *   one_rtt_pkt = NULL;
  ulong           one_rtt_sz  = 0UL;

  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dgram, dgram_sz, FD_SLOW_CID_SZ );
  uchar const * pkt    = NULL;
  ulong         pkt_sz = 0UL;
  uint          ptype  = 0U;
  int           cres   = 0;

  while( (cres = fd_slow_coalesce_next( &cit, &pkt, &pkt_sz, &ptype )) > 0 ) {
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      one_rtt_pkt = pkt;
      one_rtt_sz  = pkt_sz;
      break;
    }
    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      quic_rx_hs_pkt( ctx, src_ip4, src_port, pkt, pkt_sz, now, &flush_conn, &want_tx );
    }
  }

  quic_coalesce_flush( ctx, &flush_conn, &want_tx, now );

  if( one_rtt_pkt ) {
    if( FD_LIKELY( one_rtt_sz <= FD_SLOW_UDP_PAYLOAD_MAX ) ) {
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ];
      fd_memcpy( work, one_rtt_pkt, one_rtt_sz );
      fd_memset( work + one_rtt_sz, 0, FD_SLOW_BUF_PAD );
      quic_rx_1rtt( ctx, src_ip4, src_port, work, one_rtt_sz, now );
    } else {
      ctx->metrics.pkt_oversz_cnt++;
    }
  }

  if( FD_UNLIKELY( cres < 0 ) ) {
    ctx->metrics.pkt_quic_hdr_err_cnt++;
  }
}

static void
quic_process_lh_dgram( fd_quic_ctx_t * ctx,
                       uint            src_ip4,
                       ushort          src_port,
                       uint            dst_ip4,
                       ushort          dst_port,
                       uchar const *   dgram,
                       ulong           dgram_sz,
                       long            now ) {
  int             retry_sent_this_dgram = 0;
  int             counted_dgram_rx      = 0;
  fd_tpu_conn_t * flush_conn            = NULL;
  int             want_tx               = 0;
  uchar const *   one_rtt_pkt           = NULL;
  ulong           one_rtt_sz            = 0UL;

  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dgram, dgram_sz, FD_SLOW_CID_SZ );
  uchar const * pkt    = NULL;
  ulong         pkt_sz = 0UL;
  uint          ptype  = 0U;
  int           cres   = 0;

  while( (cres = fd_slow_coalesce_next( &cit, &pkt, &pkt_sz, &ptype )) > 0 ) {
    /* Coalesced trailing 1-RTT packet */
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      one_rtt_pkt = pkt;
      one_rtt_sz  = pkt_sz;
      break;
    }

    /* Server never accepts Retry or 0-RTT */
    if( ptype == FD_SLOW_PKT_RETRY || ptype == FD_SLOW_PKT_ZERO_RTT ) {
      continue;
    }

    /* Initial packet */
    if( ptype == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ipkt;
      if( FD_UNLIKELY( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) ) {
        ctx->metrics.pkt_quic_hdr_err_cnt++;
        continue;
      }
      if(      ipkt.token_len == 0UL                    ) ctx->metrics.init_pkt_rx_cnt[ 0 ]++;
      else if( ipkt.token_len == FD_SLOW_RETRY_TOKEN_SZ ) ctx->metrics.init_pkt_rx_cnt[ 1 ]++;
      else                                                ctx->metrics.init_pkt_rx_cnt[ 2 ]++;

      /* Match existing conn by cid_map first, then odcid_map (covers pre- and post-Retry retx) */
      fd_tpu_conn_t * tpu_conn = NULL;
      if( ipkt.dcid_len == FD_SLOW_CID_SZ ) {
        tpu_conn = tpu_cid_map_query( ctx->cid_map, ctx->conn_pool, FD_LOAD( ulong, ipkt.dcid ) );
      }
      if( !tpu_conn ) {
        uint cidx = fd_slow_odcid_map_query_idx( ctx->odcid_map, src_ip4, src_port, ipkt.dcid, ipkt.dcid_len );
        if( cidx != FD_SLOW_IDX_NULL ) tpu_conn = &ctx->conn_pool[ cidx ];
      }

      if( tpu_conn ) {
        fd_slow_conn_t * conn = tpu_conn->conn;
        if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) {
          ctx->metrics.pkt_wrong_src_cnt++;
          continue;
        }
        if( conn->hs_idx == FD_SLOW_IDX_NULL ) {
          ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL ]++;
          continue;
        }
        fd_slow_hs_t * hs = &ctx->hs_pool[ conn->hs_idx ];
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        if( FD_UNLIKELY( pkt_sz > sizeof(work) ) ) {
          ctx->metrics.pkt_oversz_cnt++;
          continue;
        }
        fd_memcpy( work, pkt, pkt_sz );
        ulong err_code  = 0UL;
        ulong err_ftype = 0UL;
        int rc = fd_slow_hs_rx_initial( conn, hs, &ipkt, work, pkt_sz, dgram_sz,
                                        &counted_dgram_rx, ctx->inflight_pool, now,
                                        &err_code, &err_ftype );
        if( FD_UNLIKELY( ctx->keylog_fd >= 0 && (hs->keylog_hs_ready | hs->keylog_app_ready) ) ) {
          quic_keylog_drain( ctx, conn, hs );
        }
        if( rc == FD_SLOW_RX_OK ) {
          quic_coalesce_mark( ctx, &flush_conn, &want_tx, tpu_conn, 1, now );
        } else if( rc == FD_SLOW_RX_CLOSED ) {
          quic_evict_enter_closing( ctx, tpu_conn );
          quic_coalesce_mark( ctx, &flush_conn, &want_tx, tpu_conn, 0, now );
        } else if( rc == FD_SLOW_RX_DROP_STATE ) {
          ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL ]++;
        } else if( rc == FD_SLOW_RX_DROP_HDR ) {
          ctx->metrics.pkt_quic_hdr_err_cnt++;
        } else if( rc == FD_SLOW_RX_DROP_DUP ) {
          ctx->metrics.pkt_dup_cnt++;
        } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
          ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
          if( flush_conn == tpu_conn ) {
            flush_conn = NULL;
            want_tx    = 0;
          }
          quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          if( flush_conn == tpu_conn ) {
            flush_conn = NULL;
            want_tx    = 0;
          }
          quic_close_conn( ctx, tpu_conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, err_ftype, 0, now );
        }
        continue;
      }

      /* Brand-new server connection admission */
      if( FD_UNLIKELY( dgram_sz < FD_SLOW_MTU_MIN ) ) {
        ctx->metrics.pkt_undersz_cnt++;
        continue; /* RFC 9000 §14.1 */
      }

      int           addr_validated = 0;
      uchar         tok_odcid[ FD_SLOW_CID_SZ_MAX ];
      ulong         tok_odcid_len  = 0UL;
      ulong         opt_rscid      = 0UL;
      uchar const * retry_tok      = NULL;
      ulong         retry_tok_len  = 0UL;

      if( ipkt.token_len > 0UL ) {
        if( FD_UNLIKELY( ipkt.dcid_len != FD_SLOW_CID_SZ ) ) {
          ctx->metrics.conn_err_retry_fail_cnt++;
          break;
        }
        ulong pkt_dcid = FD_LOAD( ulong, ipkt.dcid );
        int trc = fd_slow_retry_token_check(
            ctx->retry, pkt + ipkt.token_off, ipkt.token_len,
            src_ip4, src_port, pkt_dcid, now, FD_QUIC_RETRY_TTL_NS,
            tok_odcid, &tok_odcid_len, &opt_rscid );
        if( trc == FD_SLOW_RETRY_OK ) {
          addr_validated = 1;
          retry_tok      = pkt + ipkt.token_off;
          retry_tok_len  = ipkt.token_len;
        } else if( trc == FD_SLOW_RETRY_ERR_EXPIRED ) {
          ctx->metrics.conn_err_retry_expired_cnt++;
          break;
        } else if( trc == FD_SLOW_RETRY_ERR_REPLAY ) {
          ctx->metrics.conn_err_retry_replay_cnt++;
          break;
        } else {
          ctx->metrics.conn_err_retry_fail_cnt++;
          break;
        }
      } else if( ctx->retry_enabled ||
                 (ctx->conn_free_head == FD_SLOW_IDX_NULL &&
                  quic_evict_pick_victim( ctx ) != FD_SLOW_IDX_NULL) ) {
        /* Send stateless Retry directly into net_out dcache */
        if( !retry_sent_this_dgram ) {
          ulong rscid = fd_chacha_rng_ulong( ctx->rng );
          if( !rscid ) rscid = 1UL;
          ulong   tx_max = 0UL;
          uchar * tx_buf = quic_tx_buf( ctx, &tx_max );
          ulong   rsz    = fd_slow_retry_pkt_create(
              ctx->retry, tx_buf, tx_max,
              src_ip4, src_port,
              ipkt.scid, ipkt.scid_len,
              ipkt.dcid, ipkt.dcid_len,
              rscid, now, FD_QUIC_RETRY_TTL_NS );
          if( rsz ) {
            quic_tx_publish( ctx, src_ip4, src_port, dst_ip4, dst_port, tx_buf, rsz );
            ctx->metrics.retry_tx_cnt++;
            retry_sent_this_dgram = 1;
          }
        }
        break;
      }

      /* Pre-check ip_guard and connection slots before Initial decryption */
      uint pre_victim = FD_SLOW_IP_GUARD_IDX_NULL;
      int  pre_rc     = fd_slow_ip_guard_evict_victim( ctx->ip_guard, src_ip4, addr_validated, now, &pre_victim );
      if( FD_UNLIKELY( pre_rc < 0 ) ) {
        if( pre_rc == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) ctx->metrics.hs_err_pool_full_cnt++;
        else                                           ctx->metrics.hs_err_peer_limit_cnt++;
        continue;
      }
      if( FD_UNLIKELY( ctx->conn_free_head == FD_SLOW_IDX_NULL &&
                       pre_rc == FD_SLOW_IP_GUARD_OK &&
                       (!addr_validated || quic_evict_pick_victim( ctx ) == FD_SLOW_IDX_NULL) ) ) {
        ctx->metrics.conn_err_no_slots_cnt++;
        continue;
      }

      /* Trial-decrypt before allocating conn/hs, committing Bloom, or evicting any victim */
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( FD_UNLIKELY( pkt_sz > sizeof(work) ) ) {
        ctx->metrics.pkt_oversz_cnt++;
        continue;
      }
      fd_memcpy( work, pkt, pkt_sz );
      ulong         pn         = 0UL;
      uchar const * payload    = NULL;
      ulong         payload_sz = 0UL;
      if( FD_UNLIKELY( !fd_slow_hs_server_trial_initial( &ipkt, work, pkt_sz, &pn, &payload, &payload_sz ) ) ) {
        ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
        continue;
      }

      if( FD_UNLIKELY( flush_conn ) ) quic_coalesce_flush( ctx, &flush_conn, &want_tx, now );

      /* Admit handshake slot via ip_guard */
      uint hs_idx      = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evicted_idx = FD_SLOW_IP_GUARD_IDX_NULL;
      int  admit       = fd_slow_ip_guard_admit( ctx->ip_guard, src_ip4, addr_validated, now, &hs_idx, &evicted_idx );
      if( FD_UNLIKELY( admit != FD_SLOW_IP_GUARD_OK ) ) {
        if( admit == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) ctx->metrics.hs_err_pool_full_cnt++;
        else                                          ctx->metrics.hs_err_peer_limit_cnt++;
        continue;
      }

      if( evicted_idx != FD_SLOW_IP_GUARD_IDX_NULL ) {
        fd_slow_hs_t * vhs = &ctx->hs_pool[ evicted_idx ];
        if( vhs->active && vhs->conn_idx < ctx->conn_cnt ) {
          ctx->metrics.hs_evicted_cnt++;
          /* ip_guard already reused evicted_idx for the new admit */
          quic_finalize_conn( ctx, &ctx->conn_pool[ vhs->conn_idx ], 1 /* skip ip_guard release */ );
        }
      }

      if( FD_UNLIKELY( ctx->conn_free_head == FD_SLOW_IDX_NULL ) ) {
        uint victim_idx = addr_validated ? quic_evict_pick_victim( ctx ) : FD_SLOW_IDX_NULL;
        if( FD_LIKELY( victim_idx != FD_SLOW_IDX_NULL ) ) {
          quic_evict_victim( ctx, victim_idx );
        }
        if( FD_UNLIKELY( ctx->conn_free_head == FD_SLOW_IDX_NULL ) ) {
          fd_slow_ip_guard_release( ctx->ip_guard, hs_idx );
          ctx->metrics.conn_err_no_slots_cnt++;
          continue;
        }
      }

      /* Allocate TPU connection and rejection-sample local CID */
      uint cidx = ctx->conn_free_head;
      tpu_conn  = &ctx->conn_pool[ cidx ];
      ctx->conn_free_head  = tpu_conn->next_free;
      ctx->conn_free_cnt--;
      tpu_conn->next_free  = FD_SLOW_IDX_NULL;
      tpu_conn->lru_prev   = FD_SLOW_IDX_NULL;
      tpu_conn->lru_next   = FD_SLOW_IDX_NULL;
      tpu_conn->evict_list = FD_QUIC_EVICT_NONE;
      tpu_conn->reasm_cnt  = 0U;
      tpu_conn->reasm_head = 0U;

      fd_slow_conn_t * conn    = tpu_conn->conn;
      ulong            our_cid = 0UL;
      if( FD_UNLIKELY( fd_slow_cid_map_alloc( ctx->cid_map, ctx->rng, cidx, &our_cid ) < 0 ) ) {
        tpu_conn->next_free = ctx->conn_free_head;
        ctx->conn_free_head = cidx;
        ctx->conn_free_cnt++;
        fd_slow_ip_guard_release( ctx->ip_guard, hs_idx );
        ctx->metrics.conn_err_no_slots_cnt++;
        continue;
      }

      fd_slow_conn_init(
          conn, cidx, our_cid, src_ip4, src_port, dst_ip4, dst_port, 1 /* is_server */,
          FD_QUIC_INIT_MAX_DATA, FD_QUIC_INIT_MAX_STREAM_DATA_UNI,
          FD_QUIC_INIT_MAX_STREAMS_UNI, 0UL /* max_dgram_frame_sz */,
          0L /* idle_timeout_ns */, now );
      conn->in_cid_map = 1U;

      fd_slow_hs_t * hs       = &ctx->hs_pool[ hs_idx ];
      uchar const *  odcid_p  = addr_validated ? tok_odcid     : ipkt.dcid;
      ulong          odcid_sz = addr_validated ? tok_odcid_len : ipkt.dcid_len;
      if( FD_UNLIKELY( fd_slow_hs_server_init(
              conn, hs, ctx->tls, hs_idx, &ipkt, odcid_p, odcid_sz,
              opt_rscid, addr_validated, dgram_sz, ctx->ack_delay_ns, now ) < 0 ) ) {
        fd_slow_cid_map_remove( ctx->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        fd_slow_conn_fini( conn, ctx->inflight_pool );
        tpu_conn->next_free = ctx->conn_free_head;
        ctx->conn_free_head = cidx;
        ctx->conn_free_cnt++;
        fd_slow_ip_guard_release( ctx->ip_guard, hs_idx );
        continue;
      }
      if( FD_UNLIKELY( fd_slow_odcid_map_insert_hs( ctx->odcid_map, conn, hs ) < 0 ) ) {
        fd_slow_hs_fini( hs, ctx->inflight_pool, &conn->cc );
        conn->hs_idx = FD_SLOW_IDX_NULL;
        fd_slow_cid_map_remove( ctx->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        fd_slow_conn_fini( conn, ctx->inflight_pool );
        tpu_conn->next_free = ctx->conn_free_head;
        ctx->conn_free_head = cidx;
        ctx->conn_free_cnt++;
        fd_slow_ip_guard_release( ctx->ip_guard, hs_idx );
        ctx->metrics.hs_err_pool_full_cnt++;
        continue;
      }
      /* Commit Retry token anti-replay Bloom bits only after cid_map,
         hs_server_init, and odcid_map admission all succeeded. */
      ctx->metrics.conn_created_cnt++;
      if( retry_tok ) {
        fd_slow_retry_token_commit( ctx->retry, retry_tok, retry_tok_len );
        ctx->metrics.conn_retry_cnt++;
      }
      counted_dgram_rx = 1;

      ulong err_code  = 0UL;
      ulong err_ftype = 0UL;
      int rc = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, pn, payload, payload_sz,
                                     ctx->inflight_pool, now, &err_code, &err_ftype );
      if( FD_UNLIKELY( ctx->keylog_fd >= 0 && (hs->keylog_hs_ready | hs->keylog_app_ready) ) ) {
        quic_keylog_drain( ctx, conn, hs );
      }
      if( rc == FD_SLOW_RX_OK ) {
        quic_coalesce_mark( ctx, &flush_conn, &want_tx, tpu_conn, 1, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        quic_evict_enter_closing( ctx, tpu_conn );
        quic_coalesce_mark( ctx, &flush_conn, &want_tx, tpu_conn, 0, now );
      } else {
        if( flush_conn == tpu_conn ) {
          flush_conn = NULL;
          want_tx    = 0;
        }
        quic_close_conn( ctx, tpu_conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, err_ftype, 0, now );
      }
      continue;
    }

    /* Handshake packet coalesced after Initial */
    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      quic_rx_hs_pkt( ctx, src_ip4, src_port, pkt, pkt_sz, now, &flush_conn, &want_tx );
      continue;
    }
  }

  quic_coalesce_flush( ctx, &flush_conn, &want_tx, now );

  if( one_rtt_pkt ) {
    if( FD_LIKELY( one_rtt_sz <= FD_SLOW_UDP_PAYLOAD_MAX ) ) {
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ];
      fd_memcpy( work, one_rtt_pkt, one_rtt_sz );
      fd_memset( work + one_rtt_sz, 0, FD_SLOW_BUF_PAD );
      quic_rx_1rtt( ctx, src_ip4, src_port, work, one_rtt_sz, now );
    } else {
      ctx->metrics.pkt_oversz_cnt++;
    }
  }

  if( FD_UNLIKELY( cres < 0 ) ) {
    ctx->metrics.pkt_quic_hdr_err_cnt++;
  }
}

static inline ulong
quic_service_lh( fd_quic_ctx_t * ctx,
                 ulong           max_pkts,
                 long            now ) {
  ulong done = 0UL;
  while( done < max_pkts ) {
    fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( ctx->qos );
    if( !sl ) break;

    uint   tier = (uint)sl->tier;
    uint   sip  = sl->src_ip4;
    ushort sp   = sl->src_port;
    uint   dip  = sl->dst_ip4;
    ushort dp   = sl->dst_port;
    ulong  sz   = (ulong)sl->sz;
    uchar  tmp[ FD_SLOW_UDP_PAYLOAD_MAX ];
    if( FD_UNLIKELY( sz > sizeof(tmp) ) ) {
      fd_slow_qos_consume_lh( ctx->qos, tier );
      ctx->metrics.pkt_oversz_cnt++;
      done++;
      continue;
    }
    fd_memcpy( tmp, sl->buf, sz );
    fd_slow_qos_consume_lh( ctx->qos, tier );

    quic_process_lh_dgram( ctx, sip, sp, dip, dp, tmp, sz, now );
    done++;
  }
  return done;
}

static inline uint
quic_service_timers( fd_quic_ctx_t * ctx,
                     long            now ) {
  /* Rotate Retry token key on periodic schedule or Bloom/counter threshold */
  if( FD_UNLIKELY( now >= ctx->last_retry_rotate_ts + FD_QUIC_RETRY_ROTATE_NS ||
                   fd_slow_retry_needs_rotate_at( ctx->retry, now ) ) ) {
    uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ];
    uchar riv[ FD_SLOW_RETRY_IV_SZ ];
    for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ctx->rng );
    for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ctx->rng );
    fd_slow_retry_rotate_at( ctx->retry, rsec, riv, (uint)fd_chacha_rng_ulong( ctx->rng ),
                             fd_chacha_rng_ulong( ctx->rng ), fd_chacha_rng_ulong( ctx->rng ), now );
    fd_memzero_explicit( rsec, sizeof(rsec) );
    fd_memzero_explicit( riv,  sizeof(riv)  );
    ctx->last_retry_rotate_ts = now;
  }

  /* Drain expired wheel timers up to per-tick budget */
  uint               fired = 0U;
  fd_wheel_timer_t * t;
  while( fired < FD_QUIC_TIMER_BUDGET_PER_TICK && (t = fd_wheel_pop_expired( ctx->wheel, now )) != NULL ) {
    fired++;
    uint slot_idx = (uint)( t - ctx->timer_pool );
    uint cidx     = slot_idx / FD_SLOW_TIMER_PER_CONN;
    uint kind     = slot_idx % FD_SLOW_TIMER_PER_CONN;
    if( FD_UNLIKELY( cidx >= ctx->conn_cnt ) ) continue;
    fd_tpu_conn_t *  tpu_conn = &ctx->conn_pool[ cidx ];
    fd_slow_conn_t * conn     = tpu_conn->conn;

    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;

    if( conn->state == FD_SLOW_CONN_STATE_INVALID ) continue;

    if( kind == FD_SLOW_TIMER_IDLE ) {
      if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
        if( now >= conn->drain_deadline ) {
          quic_finalize_conn( ctx, tpu_conn, 0 );
        } else {
          quic_sync_timers( ctx, conn, now );
        }
      } else {
        int expired = (now >= conn->idle_deadline);
        if( !expired && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING &&
            conn->hs_idx != FD_SLOW_IDX_NULL ) {
          fd_slow_hs_t * hs     = &ctx->hs_pool[ conn->hs_idx ];
          long           hs_ttl = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS;
          if( hs->birthtime <= LONG_MAX - hs_ttl && now >= hs->birthtime + hs_ttl ) {
            expired = 1;
          }
        }
        if( expired ) {
          ctx->metrics.conn_timeout_cnt++;
          quic_finalize_conn( ctx, tpu_conn, 0 );
        } else {
          quic_sync_timers( ctx, conn, now );
        }
      }
    } else if( kind == FD_SLOW_TIMER_ACK ) {
      if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        quic_tx_1rtt_ctrl( ctx, conn, now );
      }
      quic_sync_timers( ctx, conn, now );
    } else if( kind == FD_SLOW_TIMER_PTO_LOSS ) {
      fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ctx->hs_pool[ conn->hs_idx ] : NULL;
      ulong          retx_by_lvl[ FD_SLOW_ENC_CNT ];
      fd_slow_conn_on_pto_ex( conn, hs, ctx->inflight_pool, now, retx_by_lvl );
      for( uint lvl=0U; lvl<FD_SLOW_ENC_CNT; lvl++ ) {
        ctx->metrics.pkt_retx_by_lvl_cnt[ lvl ] += retx_by_lvl[ lvl ];
      }
      if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
        ctx->metrics.conn_timeout_cnt++;
        quic_finalize_conn( ctx, tpu_conn, 0 );
      } else {
        quic_flush_hs_tx( ctx, tpu_conn, now );
      }
    }
  }
  return fired;
}

FD_FN_UNUSED static inline void
quic_ctx_fini( fd_quic_ctx_t * ctx ) {
  if( !ctx ) return;
  if( ctx->conn_pool ) {
    for( uint i=0U; i<ctx->conn_cnt; i++ ) {
      if( ctx->conn_pool[ i ].conn->state != FD_SLOW_CONN_STATE_INVALID ) {
        quic_finalize_conn( ctx, &ctx->conn_pool[ i ], 0 );
      }
    }
  }
  fd_wheel_delete( ctx->wheel );
  fd_slow_cid_map_fini( ctx->cid_map );
  fd_slow_odcid_map_fini( ctx->odcid_map );
  fd_slow_retry_fini( ctx->retry );
  fd_slow_tls_fini( ctx->tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( ctx->rng ) );
  if( ctx->inflight_pool ) fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ctx->inflight_pool ) );
  if( ctx->ip_guard )      fd_slow_ip_guard_delete( ctx->ip_guard );
  if( ctx->qos )           fd_slow_qos_delete( ctx->qos );
  if( ctx->keylog_stream.wbuf ) {
    (void)fd_io_buffered_ostream_flush( &ctx->keylog_stream );
    fd_io_buffered_ostream_fini( &ctx->keylog_stream );
    ctx->keylog_stream.wbuf = NULL;
  }
  if( ctx->keylog_fd >= 0 ) {
    close( ctx->keylog_fd );
    ctx->keylog_fd = -1;
  }
  fd_memzero_explicit( ctx->keylog_buf,   sizeof(ctx->keylog_buf)   );
  fd_memzero_explicit( ctx->tls_priv_key, sizeof(ctx->tls_priv_key) );
  fd_memzero_explicit( ctx->slow_seed,    sizeof(ctx->slow_seed)    );
}

/* This tile always publishes messages downstream, even if there are
   no credits available.  It ignores the flow control of the downstream
   verify tile.  This is OK as the verify tile is written to expect
   this behavior, and enables the QUIC tile to publish as fast as it
   can.  It would currently be difficult trying to backpressure further
   up the stack to the network itself. */

static inline void
before_credit( fd_quic_ctx_t *     ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  ctx->stem = stem;

  long now = fd_clock_tile_now( ctx->clock );
  ctx->now = now;

  /* Service due connection timers (1-RTT ACKs, PTO/loss, idle close,
     and Retry key rotation) without draining deferred Long Headers. */
  long t0           = fd_tickcount();
  uint timers_fired = quic_service_timers( ctx, now );
  if( FD_UNLIKELY( timers_fired > 0U ) ) {
    long t1 = fd_tickcount();
    fd_histf_sample( ctx->metrics.service_duration, (ulong)fd_long_max( t1 - t0, 0L ) );
    *charge_busy = 1;
  }
}

static inline void
after_credit( fd_quic_ctx_t *     ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  (void)opt_poll_in;
  ctx->stem = stem;

  /* Strict 1-RTT-first RX scheduling:
     Process zero deferred Initial packets while !stem->caught_up.
     Once caught up, drain at most 1 deferred Initial packet per
     after_credit and yield back to the stem RX poll. */
  if( FD_UNLIKELY( stem->caught_up && fd_slow_qos_has_pending_lh( ctx->qos ) ) ) {
    long t0 = fd_tickcount();
    (void)quic_service_lh( ctx, 1UL, ctx->now );
    (void)quic_service_timers( ctx, ctx->now );
    long t1 = fd_tickcount();
    fd_histf_sample( ctx->metrics.service_duration, (ulong)fd_long_max( t1 - t0, 0L ) );
    *charge_busy = 1;
  }
}

static inline long
next_deadline( fd_quic_ctx_t * ctx ) {
  if( fd_slow_qos_has_pending_lh( ctx->qos ) ) return fd_tickcount(); /* deferred LH pending: stay awake */
  long next = fd_wheel_next_deadline( ctx->wheel );
  if( next==LONG_MAX ) return LONG_MAX;
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, next );
}

static inline void
metrics_write( fd_quic_ctx_t * ctx ) {
  fd_slow_qos_metrics_t const * rsm = &ctx->qos->metrics;

  FD_MCNT_SET  ( QUIC, TXN_RX_UDP,                       ctx->metrics.txns_received_udp );
  FD_MCNT_SET  ( QUIC, TXN_RX_QUIC_FAST,                 ctx->metrics.txns_received_quic_fast );
  FD_MCNT_SET  ( QUIC, TXN_RX_QUIC_FRAG,                 ctx->metrics.txns_received_quic_frag );
  FD_MCNT_SET  ( QUIC, TXN_REASSEMBLY_CHUNK_RX,          ctx->metrics.frag_ok_cnt );
  FD_MCNT_SET  ( QUIC, TXN_REASSEMBLY_GAP_DROPPED,       ctx->metrics.frag_gap_cnt );
  FD_MCNT_SET  ( QUIC, TXN_REASSEMBLY_DUPLICATE_DROPPED, ctx->metrics.frag_dup_cnt );
  FD_MCNT_SET  ( QUIC, TXN_REASSEMBLY_EVICTED,           ctx->metrics.reasm_overrun );
  FD_MCNT_SET  ( QUIC, TXN_REASSEMBLY_ABANDONED,         ctx->metrics.reasm_abandoned );
  FD_MCNT_SET  ( QUIC, TXN_REASSEMBLY_STARTED,           ctx->metrics.reasm_started );
  FD_MGAUGE_SET( QUIC, TXN_REASSEMBLY_PENDING,           (ulong)fd_long_max( ctx->metrics.reasm_active, 0L ) );

  FD_MCNT_SET( QUIC, UDP_TXN_UNDERSIZE_DROPPED, ctx->metrics.udp_pkt_too_small );
  FD_MCNT_SET( QUIC, UDP_TXN_OVERSIZE_DROPPED,  ctx->metrics.udp_pkt_too_large );
  FD_MCNT_SET( QUIC, TXN_UNDERSIZE_DROPPED,     ctx->metrics.quic_txn_too_small );
  FD_MCNT_SET( QUIC, TXN_OVERSIZE_DROPPED,      ctx->metrics.quic_txn_too_large );

  FD_MCNT_SET( QUIC, PKT_RX,       ctx->metrics.net_rx_pkt_cnt  );
  FD_MCNT_SET( QUIC, PKT_RX_BYTES, ctx->metrics.net_rx_byte_cnt );
  FD_MCNT_SET( QUIC, PKT_TX,       ctx->metrics.net_tx_pkt_cnt  );
  FD_MCNT_SET( QUIC, PKT_TX_BYTES, ctx->metrics.net_tx_byte_cnt );
  FD_MCNT_SET( QUIC, RETRY_PKT_TX, ctx->metrics.retry_tx_cnt    );

  ulong used       = (ulong)( ctx->conn_cnt - ctx->conn_free_cnt );
  ulong close_cnt  = fd_ulong_min( (ulong)ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt, used );
  ulong active_cnt = fd_ulong_min( (ulong)ctx->evict[ FD_QUIC_EVICT_PROB ].cnt +
                                   (ulong)ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt,
                                   used - close_cnt );
  ulong hs_cnt     = used - close_cnt - active_cnt;
  ulong conn_used[ FD_METRICS_ENUM_QUIC_CONN_STATE_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_HANDSHAKE_IDX ] = hs_cnt,
    [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_ACTIVE_IDX    ] = active_cnt,
    [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_CLOSING_IDX   ] = close_cnt,
  };
  FD_MGAUGE_ENUM_COPY( QUIC, CONN_USED,     conn_used );
  FD_MGAUGE_SET      ( QUIC, CONN_FREE,     (ulong)ctx->conn_free_cnt );
  FD_MGAUGE_SET      ( QUIC, CONN_CAPACITY, (ulong)ctx->conn_cnt );
  FD_MCNT_SET        ( QUIC, CONN_CREATED,  ctx->metrics.conn_created_cnt     );
  FD_MCNT_SET        ( QUIC, CONN_CLOSED,   ctx->metrics.conn_closed_cnt      );
  FD_MCNT_SET        ( QUIC, CONN_ABORTED,  ctx->metrics.conn_aborted_cnt     );
  FD_MCNT_SET        ( QUIC, CONN_TIMED_OUT, ctx->metrics.conn_timeout_cnt    );
  FD_MCNT_SET        ( QUIC, CONN_RETRIED,  ctx->metrics.conn_retry_cnt       );
  FD_MCNT_SET        ( QUIC, CONN_EVICTED,  ctx->metrics.conn_lru_evicted_cnt );

  ulong retry_rejected = ctx->metrics.conn_err_retry_fail_cnt +
                         ctx->metrics.conn_err_retry_expired_cnt +
                         ctx->metrics.conn_err_retry_replay_cnt;
  FD_MCNT_SET( QUIC, CONN_NO_SLOT_REJECTED,       ctx->metrics.conn_err_no_slots_cnt      );
  FD_MCNT_SET( QUIC, CONN_RETRY_REJECTED,         retry_rejected                          );
  FD_MCNT_SET( QUIC, CONN_RETRY_EXPIRED_REJECTED, ctx->metrics.conn_err_retry_expired_cnt );
  FD_MCNT_SET( QUIC, PKT_AMPLIFICATION_BLOCKED,   ctx->metrics.amplification_blocked_cnt  );

  ulong decrypt_fail[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL   ],
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_EARLY_IDX     ] = 0UL,
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ],
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP       ],
  };
  FD_MCNT_ENUM_COPY( QUIC, PKT_DECRYPT_FAILED, decrypt_fail );

  ulong no_key[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL   ],
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_EARLY_IDX     ] = 0UL,
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ],
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = ctx->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP       ],
  };
  FD_MCNT_ENUM_COPY( QUIC, PKT_NO_KEY_DROPPED, no_key );

  ulong no_conn[ FD_METRICS_ENUM_QUIC_PKT_TYPE_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_INITIAL_IDX   ] = ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_INITIAL   ],
    [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_RETRY_IDX     ] = 0UL,
    [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_HANDSHAKE_IDX ] = ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ],
    [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_ONE_RTT_IDX   ] = ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_APP       ],
  };
  FD_MCNT_ENUM_COPY( QUIC, PKT_NO_CONN_DROPPED, no_conn );

  ulong rx_sub_drops    = rsm->initial_short_drop_cnt + rsm->oversize_drop_cnt + rsm->verneg_drop_cnt;
  ulong rx_other_filter = fd_ulong_sat_sub( rsm->filter_drop_cnt, rx_sub_drops );
  ulong pkt_drop[ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_UNDERSIZE_IDX           ] = ctx->metrics.pkt_undersz_cnt + rsm->initial_short_drop_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_OVERSIZE_IDX            ] = ctx->metrics.pkt_oversz_cnt  + rsm->oversize_drop_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_SRC_IP_MISMATCH_IDX     ] = ctx->metrics.pkt_wrong_src_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HEADER_INVALID_IDX      ] = ctx->metrics.pkt_quic_hdr_err_cnt + rx_other_filter,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_NET_HEADER_INVALID_IDX  ] = ctx->metrics.pkt_net_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_VERSION_UNSUPPORTED_IDX ] = ctx->metrics.pkt_verneg_cnt + rsm->verneg_drop_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_DUPLICATE_IDX           ] = ctx->metrics.pkt_dup_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_INITIAL_QUEUE_FULL_IDX   ] = rsm->init_drop_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HANDSHAKE_QUEUE_FULL_IDX ] = rsm->hs_drop_cnt,
  };
  FD_MCNT_ENUM_COPY( QUIC, PKT_DROPPED, pkt_drop );

  ulong retx[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = ctx->metrics.pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_INITIAL   ],
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_EARLY_IDX     ] = 0UL,
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = ctx->metrics.pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_HANDSHAKE ],
    [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = ctx->metrics.pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_APP       ],
  };
  FD_MCNT_ENUM_COPY( QUIC, PKT_RETRANSMITTED, retx );

  ulong init_rx[ FD_METRICS_ENUM_INITIAL_TOKEN_TYPE_CNT ] = {
    [ FD_METRICS_ENUM_INITIAL_TOKEN_TYPE_V_NONE_IDX        ] = ctx->metrics.init_pkt_rx_cnt[ 0 ],
    [ FD_METRICS_ENUM_INITIAL_TOKEN_TYPE_V_RETRY_TOKEN_IDX ] = ctx->metrics.init_pkt_rx_cnt[ 1 ],
    [ FD_METRICS_ENUM_INITIAL_TOKEN_TYPE_V_OTHER_IDX       ] = ctx->metrics.init_pkt_rx_cnt[ 2 ],
  };
  FD_MCNT_ENUM_COPY( QUIC, INITIAL_PKT_RX, init_rx );

  ulong hs_drop[ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_POOL_FULL_IDX  ] = ctx->metrics.hs_err_pool_full_cnt,
    [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_PEER_LIMIT_IDX ] = ctx->metrics.hs_err_peer_limit_cnt,
    [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_EVICTED_IDX    ] = ctx->metrics.hs_evicted_cnt,
  };
  FD_MCNT_ENUM_COPY( QUIC, HANDSHAKE_DROPPED,            hs_drop                           );

  FD_MCNT_SET( QUIC, STREAM_RX,       ctx->metrics.stream_rx_event_cnt );
  FD_MCNT_SET( QUIC, STREAM_RX_BYTES, ctx->metrics.stream_rx_byte_cnt  );

  ulong frame_rx[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_UNKNOWN_IDX             ] = 0UL,
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_ACK_IDX                 ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_ACK ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_RESET_STREAM_IDX        ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_RESET_STREAM ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STOP_SENDING_IDX        ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_STOP_SENDING ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_CRYPTO_IDX              ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_CRYPTO ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_NEW_TOKEN_IDX           ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_NEW_TOKEN ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STREAM_IDX              ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_STREAM ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_MAX_DATA_IDX            ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_MAX_DATA ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_MAX_STREAM_DATA_IDX     ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_MAX_STREAM_DATA ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_MAX_STREAMS_IDX         ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_MAX_STREAMS_BIDI ] +
                                                                    ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_MAX_STREAMS_UNI  ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_DATA_BLOCKED_IDX        ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_DATA_BLOCKED ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STREAM_DATA_BLOCKED_IDX ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_STREAM_DATA_BLOCKED ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STREAMS_BLOCKED_IDX     ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI ] +
                                                                    ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_STREAMS_BLOCKED_UNI  ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_NEW_CONN_ID_IDX         ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_NEW_CID ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_RETIRE_CONN_ID_IDX      ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_RETIRE_CID ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PATH_CHALLENGE_IDX      ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_PATH_CHALLENGE ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PATH_RESPONSE_IDX       ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_PATH_RESPONSE ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_CONN_CLOSE_QUIC_IDX     ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_CONN_CLOSE_QUIC ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_CONN_CLOSE_APP_IDX      ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_CONN_CLOSE_APP ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_HANDSHAKE_DONE_IDX      ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_HANDSHAKE_DONE ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PING_IDX                ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_PING ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PADDING_IDX             ] = ctx->metrics.frame_rx_cnt[ FD_SLOW_FRAME_PADDING ],
    [ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_DATAGRAM_IDX            ] = ctx->metrics.dgram_rx_cnt,
  };
  FD_MCNT_ENUM_COPY( QUIC, FRAME_RX,           frame_rx                      );
  FD_MCNT_SET      ( QUIC, FRAME_PARSE_FAILED, ctx->metrics.frame_rx_err_cnt );

  FD_MHIST_COPY( QUIC, SERVICE_DURATION_NANOS, ctx->metrics.service_duration );
  FD_MHIST_COPY( QUIC, PKT_RX_DURATION_NANOS,  ctx->metrics.receive_duration );
}

static int
before_frag( fd_quic_ctx_t * ctx,
             ulong           in_idx,
             ulong           seq,
             ulong           sig ) {
  (void)in_idx;
  (void)seq;

  ulong proto = fd_disco_netmux_sig_proto( sig );
  if( FD_UNLIKELY( proto!=DST_PROTO_TPU_UDP && proto!=DST_PROTO_TPU_QUIC ) ) return 1;

  ulong hash = fd_disco_netmux_sig_hash( sig );
  if( FD_UNLIKELY( (hash % ctx->round_robin_cnt) != ctx->round_robin_id ) ) return 1;

  return 0;
}

static void
during_frag( fd_quic_ctx_t * ctx,
             ulong           in_idx,
             ulong           seq    FD_PARAM_UNUSED,
             ulong           sig    FD_PARAM_UNUSED,
             ulong           chunk,
             ulong           sz,
             ulong           ctl ) {
  void const * src = fd_net_rx_translate_frag( &ctx->net_in_bounds[ in_idx ], chunk, ctl, sz );

  /* FIXME this copy could be eliminated by combining it with the decrypt operation */
  fd_memcpy( ctx->buffer, src, sz );
}

static void
after_frag( fd_quic_ctx_t *     ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)in_idx;
  (void)seq;
  (void)tsorig;
  (void)tspub;

  ctx->stem = stem;

  ulong proto = fd_disco_netmux_sig_proto( sig );

  if( FD_LIKELY( proto==DST_PROTO_TPU_QUIC ) ) {
    ctx->metrics.net_rx_pkt_cnt++;
    ctx->metrics.net_rx_byte_cnt += sz;

    if( FD_UNLIKELY( sz < FD_QUIC_TX_HDR_SZ + FD_SLOW_QOS_1RTT_MIN_SZ ) ) {
      ctx->metrics.pkt_net_hdr_err_cnt++;
      return;
    }

    ushort eth_type = fd_ushort_bswap( FD_LOAD( ushort, ctx->buffer + offsetof( fd_eth_hdr_t, net_type ) ) );
    if( FD_UNLIKELY( eth_type != FD_ETH_HDR_TYPE_IP ) ) {
      ctx->metrics.pkt_net_hdr_err_cnt++;
      return;
    }

    uchar * ip_pkt = ctx->buffer + sizeof(fd_eth_hdr_t);
    ulong   ip_sz  = sz - sizeof(fd_eth_hdr_t);

    fd_ip4_hdr_t ip4;
    fd_memcpy( &ip4, ip_pkt, sizeof(fd_ip4_hdr_t) );
    uint  ip4_ver = FD_IP4_GET_VERSION( ip4 );
    ulong ip4_hl  = (ulong)FD_IP4_GET_LEN( ip4 );
    ulong ip4_tot = (ulong)fd_ushort_bswap( ip4.net_tot_len );
    if( FD_UNLIKELY( ip4_ver != 4U ||
                     ip4_hl  <  sizeof(fd_ip4_hdr_t) ||
                     ip4_hl  >  ip_sz ||
                     ip4_tot <  ip4_hl ||
                     ip4_tot >  ip_sz ||
                     ip4.protocol != FD_IP4_HDR_PROTOCOL_UDP ||
                     !fd_ip4_hdr_net_frag_off_is_unfragmented( ip4.net_frag_off ) ||
                     ip4.daddr == 0U ) ) {
      ctx->metrics.pkt_net_hdr_err_cnt++;
      return;
    }

    /* Drop bogon source IPv4s: 0.0.0.0/8 and 224.0.0.0/3 (multicast /
       reserved / broadcast).  127.0.0.0/8 and saddr == daddr are
       permitted so local sock_lo / fd_benchs / txn self-TX works. */
    uchar src_hi = ip4.saddr_c[ 0 ];
    if( FD_UNLIKELY( src_hi == 0U || (src_hi & 0xe0U) == 0xe0U ) ) {
      ctx->metrics.pkt_net_hdr_err_cnt++;
      return;
    }

    uchar * udp_pkt = ip_pkt + ip4_hl;
    ulong   udp_rem = ip4_tot - ip4_hl;
    if( FD_UNLIKELY( udp_rem < sizeof(fd_udp_hdr_t) ) ) {
      ctx->metrics.pkt_net_hdr_err_cnt++;
      return;
    }

    fd_udp_hdr_t udp;
    fd_memcpy( &udp, udp_pkt, sizeof(fd_udp_hdr_t) );
    ulong  udp_len  = (ulong)fd_ushort_bswap( udp.net_len );
    ushort src_port = fd_ushort_bswap( udp.net_sport );
    ushort dst_port = fd_ushort_bswap( udp.net_dport );
    if( FD_UNLIKELY( udp_len < sizeof(fd_udp_hdr_t) ||
                     udp_len > udp_rem ||
                     src_port == 0U ||
                     dst_port == 0U ) ) {
      ctx->metrics.pkt_net_hdr_err_cnt++;
      return;
    }

    uchar * quic_buf = udp_pkt + sizeof(fd_udp_hdr_t);
    ulong   quic_sz  = udp_len - sizeof(fd_udp_hdr_t);

    /* Process 1-RTT and Handshake inline on ctx->buffer; only Initial
       datagrams defer into qos->init_ring for draining in after_credit. */
    long t0   = fd_tickcount();
    uint tier = (quic_sz <= FD_SLOW_QOS_SLOT_MTU)
                ? fd_slow_qos_classify( quic_buf, quic_sz, 1 )
                : FD_SLOW_QOS_TIER_DROP;
    if( FD_LIKELY( tier == FD_SLOW_QOS_TIER_1RTT ) ) {
      quic_rx_1rtt( ctx, ip4.saddr, src_port, quic_buf, quic_sz, ctx->now );
    } else if( tier == FD_SLOW_QOS_TIER_HANDSHAKE ) {
      quic_rx_hs_dgram( ctx, ip4.saddr, src_port, quic_buf, quic_sz, ctx->now );
    } else {
      (void)fd_slow_qos_ingest( ctx->qos, ip4.saddr, src_port, ip4.daddr, dst_port,
                                quic_buf, quic_sz, ctx->now );
    }
    long t1 = fd_tickcount();
    fd_histf_sample( ctx->metrics.receive_duration, (ulong)fd_long_max( t1 - t0, 0L ) );

  } else if( FD_LIKELY( proto==DST_PROTO_TPU_UDP ) ) {
    ulong network_hdr_sz = fd_disco_netmux_sig_hdr_sz( sig );
    if( FD_UNLIKELY( sz<=network_hdr_sz ) ) {
      /* Transaction not valid if the packet isn't large enough for the network
         headers. */
      ctx->metrics.udp_pkt_too_small++;
      return;
    }

    ulong data_sz = sz - network_hdr_sz;
    if( FD_UNLIKELY( data_sz<FD_TXN_MIN_SERIALIZED_SZ ) ) {
      /* Smaller than the smallest possible transaction */
      ctx->metrics.udp_pkt_too_small++;
      return;
    }

    if( FD_UNLIKELY( data_sz>FD_TPU_MTU ) ) {
      /* Transaction couldn't possibly be valid if it's longer than transaction
         MTU so drop it. This is not required, as the txn will fail to parse,
         but it's a nice short circuit. */
      ctx->metrics.udp_pkt_too_large++;
      return;
    }

    legacy_stream_notify( ctx, ctx->buffer+network_hdr_sz, data_sz, fd_disco_netmux_sig_ip( sig ) );
  }
}

static void
during_housekeeping( fd_quic_ctx_t * ctx ) {
  long now = ctx->now = fd_clock_tile_now( ctx->clock );
  if( FD_UNLIKELY( now >= fd_clock_tile_recal_next( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  if( FD_UNLIKELY( ctx->keylog_stream.wbuf ) ) {
    if( FD_UNLIKELY( now > ctx->keylog_next_flush ) ) {
      int err = fd_io_buffered_ostream_flush( &ctx->keylog_stream );
      if( FD_UNLIKELY( err ) ) {
        FD_LOG_ERR(( "fd_io_buffered_ostream_flush(keylog) failed (%i-%s)", err, fd_io_strerror( err ) ));
      }
      ctx->keylog_next_flush = now + FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS;
    }
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  fd_quic_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  if( FD_UNLIKELY( topo->objs[ tile->tile_obj_id ].footprint < scratch_footprint( tile ) ) ) {
    FD_LOG_ERR(( "insufficient tile scratch space" ));
  }
  fd_memset( ctx, 0, sizeof(fd_quic_ctx_t) );
  FD_TEST( fd_rng_secure( &ctx->reasm_seed, sizeof(ctx->reasm_seed) ) );
  FD_TEST( fd_rng_secure( ctx->slow_seed,   sizeof(ctx->slow_seed)  ) );
  ctx->keylog_fd = -1;

  if( 0!=strcmp( tile->quic.key_log_path, "" ) ) {
    ctx->keylog_fd = open( tile->quic.key_log_path, O_WRONLY|O_CREAT|O_APPEND, 0600 );
    if( FD_UNLIKELY( ctx->keylog_fd<0 ) ) {
      FD_LOG_ERR(( "open(%s, O_WRONLY|O_CREAT|O_APPEND, 0600) failed (%i-%s)",
                   tile->quic.key_log_path, errno, fd_io_strerror( errno ) ));
    }
    fd_io_buffered_ostream_init( &ctx->keylog_stream, ctx->keylog_fd, ctx->keylog_buf, sizeof(ctx->keylog_buf) );
    FD_LOG_WARNING(( "Logging QUIC encryption keys to %s", tile->quic.key_log_path ));
  }

  /* Ensure vDSO clock_gettime initialization happens before seccomp
     sandbox activation. */
  fd_log_wallclock();
}

static void
quic_tls_cv_sign( void *      signer_ctx,
                  uchar       signature[ FD_ED25519_SIG_SZ ],
                  uchar const payload[ FD_TLS_CV_SIGN_SZ ] ) {
  fd_quic_ctx_t * ctx    = (fd_quic_ctx_t *)signer_ctx;
  fd_sha512_t *   sha512 = fd_sha512_join( ctx->sha512 );
  fd_ed25519_sign( signature, payload, FD_TLS_CV_SIGN_SZ, ctx->tls_pub_key, ctx->tls_priv_key, sha512 );
  fd_sha512_leave( sha512 );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( tile->in_cnt==0 ) ) {
    FD_LOG_ERR(( "quic tile has no input links" ));
  }

  if( FD_UNLIKELY( tile->out_cnt!=2UL ||
                   strcmp( topo->links[ tile->out_link_id[ OUT_IDX_VERIFY ] ].name, "quic_verify" ) ||
                   strcmp( topo->links[ tile->out_link_id[ OUT_IDX_NET    ] ].name, "quic_net" ) ) )
    FD_LOG_ERR(( "quic tile has none or unexpected output links %lu %s %s",
                 tile->out_cnt, topo->links[ tile->out_link_id[ 0 ] ].name, topo->links[ tile->out_link_id[ 1 ] ].name ));

  ulong out_depth = topo->links[ tile->out_link_id[ 0 ] ].depth;
  if( FD_UNLIKELY( tile->quic.out_depth != out_depth ) )
    FD_LOG_ERR(( "tile->quic.out_depth (%u) does not match quic_verify link depth (%lu)",
                 tile->quic.out_depth, out_depth ));

  void * txn_dcache = topo->links[ tile->out_link_id[ 0UL ] ].dcache;
  if( FD_UNLIKELY( !txn_dcache ) ) FD_LOG_ERR(( "Missing output dcache" ));

  if( FD_UNLIKELY( tile->quic.ack_delay_millis == 0 ) ) {
    FD_LOG_ERR(( "Invalid `ack_delay_millis`: must be greater than zero" ));
  }

  struct quic_tile_limits lim = quic_limits( tile );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_quic_ctx_t * ctx     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_quic_ctx_t),        sizeof(fd_quic_ctx_t) );
  ctx->conn_pool          = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_tpu_conn_t),        (ulong)lim.conn_cnt * sizeof(fd_tpu_conn_t) );
  ctx->hs_pool            = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_hs_t),         (ulong)lim.hs_cnt   * sizeof(fd_slow_hs_t)  );
  void * inf_mem          = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( lim.inflight_page_cnt ) );
  ctx->timer_pool         = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_wheel_timer_t),     (ulong)lim.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  fd_slow_cid_entry_t * cid_tbl = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_cid_entry_t), (ulong)lim.cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  void * odcid_mem        = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_odcid_map_align(),     fd_slow_odcid_map_footprint( lim.odcid_ele_max ) );
  void * ipg_mem          = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_align(),      fd_slow_ip_guard_footprint( lim.hs_cnt ) );
  void * qos_mem          = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_qos_align(),           fd_slow_qos_footprint( FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT ) );
  ulong  reasm_max        = tile->quic.reasm_cnt;
  void * reasm_mem        = FD_SCRATCH_ALLOC_APPEND( l, fd_tpu_reasm_align(),          fd_tpu_reasm_footprint( out_depth, reasm_max ) );
  FD_TEST( (ulong)ctx == (ulong)scratch );

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    if( FD_UNLIKELY( 0!=strcmp( link->name, "net_quic" ) ) ) {
      FD_LOG_ERR(( "unexpected input link %s", link->name ));
    }
    fd_net_rx_bounds_init( &ctx->net_in_bounds[ i ], link->dcache );
  }

  fd_clock_tile_t * clock = ctx->clock;
  fd_clock_tile_init( clock );
  ctx->now = fd_clock_tile_now( clock );

  if( FD_UNLIKELY( getrandom( ctx->tls_priv_key, ED25519_PRIV_KEY_SZ, 0 )!=ED25519_PRIV_KEY_SZ ) ) {
    FD_LOG_ERR(( "getrandom failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  fd_sha512_t * sha512 = fd_sha512_join( fd_sha512_new( ctx->sha512 ) );
  fd_ed25519_public_from_private( ctx->tls_pub_key, ctx->tls_priv_key, sha512 );
  fd_sha512_leave( sha512 );

  ctx->conn_cnt                    = lim.conn_cnt;
  ctx->hs_cnt                      = lim.hs_cnt;
  ctx->inflight_page_cnt           = lim.inflight_page_cnt;
  ctx->max_inflight_pages_per_conn = lim.max_inflight_pages_per_conn;
  ctx->ack_delay_ns                = tile->quic.ack_delay_millis    * (long)1e6;
  ctx->retry_enabled               = tile->quic.retry ? 1U : 0U;

  /* Seed ChaCha20 CSPRNG and explicitly wipe slow_seed */
  if( FD_UNLIKELY( fd_chacha_rng_join( fd_chacha_rng_new( ctx->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) != ctx->rng ) ) {
    FD_LOG_ERR(( "fd_chacha_rng_new failed" ));
  }
  fd_chacha_rng_init( ctx->rng, ctx->slow_seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( ctx->slow_seed, sizeof(ctx->slow_seed) );

  /* Initialize TLS 1.3 server config */
  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "solana-tpu" );
  if( FD_UNLIKELY( !alpn_sz ) ) FD_LOG_ERR(( "fd_slow_alpn_from_cstr failed" ));

  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng             = ctx->rng;
  tcfg.signer          = (fd_tls_sign_t){ .ctx = ctx, .sign_fn = quic_tls_cv_sign };
  fd_memcpy( tcfg.cert_public_key, ctx->tls_pub_key, ED25519_PUB_KEY_SZ );
  tcfg.alpn            = alpn;
  tcfg.alpn_sz         = alpn_sz;
  tcfg.has_cert        = 1U;
  tcfg.req_client_cert = 0U;
  tcfg.keylog_enabled  = (ctx->keylog_fd >= 0) ? 1U : 0U;
  if( FD_UNLIKELY( fd_slow_tls_init( ctx->tls, &tcfg ) != ctx->tls ) ) {
    FD_LOG_ERR(( "fd_slow_tls_init failed" ));
  }

  /* Initialize Retry token engine */
  uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ];
  uchar riv[ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ctx->rng );
  for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ctx->rng );
  uint  r_nonce = (uint)fd_chacha_rng_ulong( ctx->rng );
  ulong r_bk0   = fd_chacha_rng_ulong( ctx->rng );
  ulong r_bk1   = fd_chacha_rng_ulong( ctx->rng );
  if( FD_UNLIKELY( fd_slow_retry_init( ctx->retry, rsec, riv, r_nonce, r_bk0, r_bk1 ) != ctx->retry ) ) {
    FD_LOG_ERR(( "fd_slow_retry_init failed" ));
  }
  fd_memzero_explicit( rsec, sizeof(rsec) );
  fd_memzero_explicit( riv,  sizeof(riv)  );
  ctx->last_retry_rotate_ts = ctx->now;

  /* Initialize timer wheel, inflight page pool, keyed maps, ip_guard, qos */
  fd_memset( ctx->timer_pool, 0, (ulong)lim.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  if( FD_UNLIKELY( fd_wheel_new( ctx->wheel, ctx->timer_pool, ctx->now ) != ctx->wheel ) ) {
    FD_LOG_ERR(( "fd_wheel_new failed" ));
  }

  ctx->inflight_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_mem, lim.inflight_page_cnt ) );
  if( FD_UNLIKELY( !ctx->inflight_pool ) ) FD_LOG_ERR(( "fd_slow_inflight_pool_new failed" ));

  fd_slow_cid_map_init( ctx->cid_map, cid_tbl, lim.cid_tbl_cnt, ctx->rng );
  ulong od_seed = fd_chacha_rng_ulong( ctx->rng );
  if( FD_UNLIKELY( !fd_slow_odcid_map_init( ctx->odcid_map, odcid_mem, lim.odcid_ele_max,
                                            fd_slow_odcid_map_probe_max_default( lim.odcid_ele_max ),
                                            od_seed ) ) ) {
    FD_LOG_ERR(( "fd_slow_odcid_map_init failed" ));
  }

  fd_slow_ip_guard_cfg_t ipg_cfg = fd_slow_ip_guard_cfg_default( lim.hs_cnt );
  ulong ipg_k0 = fd_chacha_rng_ulong( ctx->rng ), ipg_k1 = fd_chacha_rng_ulong( ctx->rng );
  ctx->ip_guard = fd_slow_ip_guard_new( ipg_mem, &ipg_cfg, ipg_k0, ipg_k1 );
  if( FD_UNLIKELY( !ctx->ip_guard ) ) FD_LOG_ERR(( "fd_slow_ip_guard_new failed" ));

  ctx->qos = fd_slow_qos_new( qos_mem, FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT,
                              FD_QUIC_LH_MAX_PER_TICK, 1 /* is_server */ );
  if( FD_UNLIKELY( !ctx->qos ) ) FD_LOG_ERR(( "fd_slow_qos_new failed" ));

  /* Populate fd_tpu_conn_t and fd_slow_hs_t pools */
  fd_memset( ctx->conn_pool, 0, (ulong)lim.conn_cnt * sizeof(fd_tpu_conn_t) );
  ctx->conn_free_head = 0U;
  ctx->conn_free_cnt  = lim.conn_cnt;
  for( uint l=0U; l<FD_QUIC_EVICT_CNT; l++ ) {
    ctx->evict[ l ].head = FD_SLOW_IDX_NULL;
    ctx->evict[ l ].tail = FD_SLOW_IDX_NULL;
    ctx->evict[ l ].cnt  = 0U;
  }
  for( uint i=0U; i<lim.conn_cnt; i++ ) {
    ctx->conn_pool[ i ].conn->conn_idx = i;
    ctx->conn_pool[ i ].conn->hs_idx   = FD_SLOW_IDX_NULL;
    ctx->conn_pool[ i ].conn->state    = FD_SLOW_CONN_STATE_INVALID;
    ctx->conn_pool[ i ].next_free      = (i + 1U < lim.conn_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
    ctx->conn_pool[ i ].lru_prev       = FD_SLOW_IDX_NULL;
    ctx->conn_pool[ i ].lru_next       = FD_SLOW_IDX_NULL;
    ctx->conn_pool[ i ].reasm_cnt      = 0U;
    ctx->conn_pool[ i ].reasm_head     = 0U;
    ctx->conn_pool[ i ].evict_list     = FD_QUIC_EVICT_NONE;
  }

  fd_memset( ctx->hs_pool, 0, (ulong)lim.hs_cnt * sizeof(fd_slow_hs_t) );
  for( uint i=0U; i<lim.hs_cnt; i++ ) {
    ctx->hs_pool[ i ].hs_idx    = i;
    ctx->hs_pool[ i ].conn_idx  = FD_SLOW_IDX_NULL;
    ctx->hs_pool[ i ].active    = 0U;
    ctx->hs_pool[ i ].free_next = (i + 1U < lim.hs_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }

  ulong orig = 0UL; /* fd_tango origin ID */
  ctx->reasm = fd_tpu_reasm_join( fd_tpu_reasm_new( reasm_mem, out_depth, reasm_max, ctx->reasm_seed, orig, txn_dcache ) );
  if( FD_UNLIKELY( !ctx->reasm ) ) FD_LOG_ERR(( "fd_tpu_reasm_new failed" ));

  if( ctx->keylog_fd>=0 ) {
    ctx->keylog_next_flush = ctx->now + FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS;
  }

  fd_topo_link_t const * net_out = &topo->links[ tile->out_link_id[ 1 ] ];
  if( FD_UNLIKELY( !net_out->dcache ) ) FD_LOG_ERR(( "Missing net_out dcache" ));
  if( FD_UNLIKELY( net_out->mtu < FD_NET_MTU ) ) {
    FD_LOG_ERR(( "net_out mtu (%lu) smaller than FD_NET_MTU (%lu)", net_out->mtu, FD_NET_MTU ));
  }

  ctx->net_out_mem    = topo->workspaces[ topo->objs[ net_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->net_out_chunk0 = fd_dcache_compact_chunk0( ctx->net_out_mem, net_out->dcache );
  ctx->net_out_wmark  = fd_dcache_compact_wmark ( ctx->net_out_mem, net_out->dcache, net_out->mtu );
  ctx->net_out_chunk  = ctx->net_out_chunk0;

  fd_topo_link_t const * verify_out = &topo->links[ tile->out_link_id[ 0 ] ];
  ctx->verify_out_mem = topo->workspaces[ topo->objs[ verify_out->dcache_obj_id ].wksp_id ].wksp;

  ctx->tx_ip4_id   = 0U;

  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, tile->name );
  ctx->round_robin_id  = tile->kind_id;
  if( FD_UNLIKELY( ctx->round_robin_id >= ctx->round_robin_cnt ) ) {
    FD_LOG_ERR(( "invalid round robin configuration" ));
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.service_duration, FD_MHIST_EDGES_NS( QUIC, SERVICE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.receive_duration, FD_MHIST_EDGES_NS( QUIC, PKT_RX_DURATION_NANOS ) ) );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_quic_ctx_t const * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_quic( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->keylog_fd );
  return sock_filter_policy_quic_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_quic_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( out_fds_cnt<3UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  if( ctx->keylog_fd!=-1 )
    out_fds[ out_cnt++ ] = ctx->keylog_fd;
  return out_cnt;
}

#define STEM_BURST (1UL)
#define STEM_LAZY  ((long)10e6) /* 10ms */

#define STEM_CALLBACK_CONTEXT_TYPE  fd_quic_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_quic_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping

#include "../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_quic = {
  .name                     = "quic",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
