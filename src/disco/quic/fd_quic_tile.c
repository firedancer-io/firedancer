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
   can be run.  Each UDP flow must stick to one QUIC tile.

   1-RTT packets are processed as they arrive:

     after_frag -> quic_rx_quic_frame -> quic_rx_1rtt
       -> quic_rx_1rtt_frame -> quic_tpu_stream_rx
       -> quic_publish_fast or quic_reasm_finish

   quic_rx_quic_frame queues datagrams that start with an Initial or
   Handshake packet.  They are processed once the tile is caught up:

     after_credit -> quic_process_lh_dgram
       -> quic_admit_initial_conn  (first packet of a client)
          or quic_rx_initial_existing or quic_rx_hs_pkt
       -> quic_hs_rx_finish -> quic_conn_flush */

#include "fd_tpu.h"
#include "../stem/fd_stem.h"
#include "../topo/fd_topo.h"
#include "../net/fd_net_tile.h"
#include "../fd_clock_tile.h"
#include "../metrics/fd_metrics.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/sha512/fd_sha512.h"
#include "../../util/net/fd_net_headers.h"
#include "../../util/rng/fd_rng.h"
#include "../../util/hist/fd_histf.h"
#include "../../util/io/fd_io.h"
#include "../../waltz/slow/fd_slow_conn.h"
#include "../../waltz/slow/fd_slow_tx.h"
#include "../../waltz/slow/fd_slow_qos.h"
#include "../../waltz/slow/fd_slow_ip_guard.h"
#include "../../waltz/slow/fd_slow_retry.h"
#include "../../waltz/slow/fd_slow_timer.h"
#include <linux/futex.h>
#include "generated/quic_seccomp.h"

#include <errno.h>
#include <fcntl.h>

#define OUT_IDX_VERIFY 0
#define OUT_IDX_NET    1

#define FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS ((long)100e6)

/* L2/L3/L4 header bytes written ahead of the QUIC payload in net_out chunks. */
#define FD_QUIC_TX_HDR_SZ      (sizeof(fd_ip4_udp_hdrs_t))
#define FD_QUIC_TX_PAYLOAD_MAX (FD_NET_MTU - FD_QUIC_TX_HDR_SZ)

/* Max timers serviced per quic_service_timers call. */
#define FD_QUIC_TIMER_BUDGET_PER_CALL (64U)

/* Deferred Long Header ring sizes. */
#define FD_QUIC_RX_HS_RING_CNT   (4096UL)
#define FD_QUIC_RX_INIT_RING_CNT (4096UL)

/* Retry token TTL (30 s) and secret rotation period (60 s). */
#define FD_QUIC_RETRY_TTL_NS    (30000000000L)
#define FD_QUIC_RETRY_ROTATE_NS (60000000000L)

/* Main LRU relink throttle (50 ms). */
#define FD_QUIC_MAIN_LRU_TOUCH_INTERVAL_NS (50000000L)

/* Max Initial and Handshake packets sent to a conn at once. */
#define FD_QUIC_HS_TX_BURST_MAX (16U)

/* Static flow-control limits eliminate MAX_DATA and MAX_STREAMS_UNI
   frames and 1-RTT inflight pages on established TPU connections. */
#define FD_QUIC_INIT_MAX_DATA            (FD_SLOW_VARINT_MAX)
#define FD_QUIC_INIT_MAX_STREAM_DATA_UNI (FD_TXN_MTU)
#define FD_QUIC_INIT_MAX_STREAMS_UNI     (FD_SLOW_STATIC_STREAMS_MAX)

/* Stream flow control bounds every txn to the reassembly buffer size. */
FD_STATIC_ASSERT( FD_QUIC_INIT_MAX_STREAM_DATA_UNI<=FD_TPU_MTU, layout );

/* Inflight page quota per packet number space.  The pool has room for
   two spaces per handshake slot (Initial and Handshake), so handshakes
   cannot exhaust it. */
#define FD_QUIC_INFLIGHT_PAGES_PER_SPACE (2U)

/* Max incomplete txns per connection. */
#define FD_QUIC_REASM_PER_CONN_MAX (4U)

/* Eviction list membership for fd_tpu_conn_t. */
#define FD_QUIC_EVICT_CLOSING (0U)    /* CLOSING / DRAINING (evict ahead of Probation) */
#define FD_QUIC_EVICT_PROB    (1U)    /* Probation FIFO (ACTIVE, 0 published txns) */
#define FD_QUIC_EVICT_MAIN    (2U)    /* Main LRU (ACTIVE, >=1 published txn) */
#define FD_QUIC_EVICT_CNT     (3U)
#define FD_QUIC_EVICT_NONE    (0xffU)

/* fd_tpu_conn_t holds per-connection TPU state, eviction list links,
   and the reassembly slots of its incomplete txns, oldest first. */

struct __attribute__((aligned(64))) fd_tpu_conn {
  fd_slow_conn_t conn[ 1 ];
  long           lru_touch_ts; /* last Main LRU relink timestamp (ns) */
  uint           lru_prev;
  uint           lru_next;     /* links free slots while in quic_conn_pool */
  uint           reasm_slots[ FD_QUIC_REASM_PER_CONN_MAX ];
  uchar          reasm_cnt;
  uchar          evict_list;   /* FD_QUIC_EVICT_* */
};

typedef struct fd_tpu_conn fd_tpu_conn_t;

FD_STATIC_ASSERT( sizeof(fd_tpu_conn_t) == 896UL, layout );

/* quic_conn_dlist lists connections from newest to oldest. */

#define DLIST_NAME  quic_conn_dlist
#define DLIST_ELE_T fd_tpu_conn_t
#define DLIST_IDX_T uint
#define DLIST_PREV  lru_prev
#define DLIST_NEXT  lru_next
#include "../../util/tmpl/fd_dlist.c"

/* quic_conn_pool holds all conn slots.  A free slot is on no eviction
   list, so both share a link. */

#define POOL_NAME  quic_conn_pool
#define POOL_T     fd_tpu_conn_t
#define POOL_IDX_T uint
#define POOL_NEXT  lru_next
#include "../../util/tmpl/fd_pool.c"

typedef struct {
  fd_stem_context_t *       stem;
  fd_clock_tile_t           clock[ 1 ];
  long                      now;     /* current time in ns */
  long                      rx_tick; /* tickcount when the net tile queued the packet being processed */

  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_slow_retry_t           retry[ 1 ];
  fd_wheel_t                wheel[ 1 ];
  fd_slow_cid_map_t         cid_map[ 1 ];
  fd_slow_odcid_map_t *     odcid_map;

  fd_tpu_conn_t *           conn_pool;
  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inflight_pool;
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_qos_t *           qos;

  struct {
    quic_conn_dlist_t       list[ 1 ];
    uint                    cnt;
  } evict[ FD_QUIC_EVICT_CNT ];

  long                      ack_delay_ns;
  int                       retry_enabled;
  ushort                    tx_ip4_id; /* next outgoing IPv4 identification */

  uchar                     tls_priv_key[ 32 ]; /* Ed25519 identity */
  uchar                     tls_pub_key [ 32 ];
  fd_sha512_t               sha512[ 1 ]; /* used for signing */

  /* Copy of the packet being processed, decrypted in place */
  uchar                     buffer[ FD_NET_MTU ];

  ulong                     round_robin_cnt;
  ulong                     round_robin_id;

  fd_net_rx_bounds_t        net_in_bounds[ FD_TOPO_MAX_TILE_IN_LINKS ];

  fd_wksp_t *               net_out_mem;
  ulong                     net_out_chunk0;
  ulong                     net_out_wmark;
  ulong                     net_out_chunk;

  fd_wksp_t *               verify_out_mem;

  long                      keylog_next_flush;
  int                       keylog_fd; /* -1 if disabled */
  fd_io_buffered_ostream_t  keylog_stream;
  char                      keylog_buf[ 4096 ];

  fd_tpu_reasm_t *          reasm;
  ulong                     reasm_active; /* incomplete txn reassemblies */
  fd_histf_t                ingest_delay[ 1 ];
} fd_quic_ctx_t;

/* quic_tile_limits holds object counts derived from the tile config. */

struct quic_tile_limits {
  uint  conn_cnt;
  uint  hs_cnt;
  uint  inflight_page_cnt;
  uint  cid_tbl_cnt;
  ulong odcid_chain_cnt;
};

static struct quic_tile_limits
quic_limits( fd_topo_tile_t const * tile ) {
  ulong conn_cnt = tile->quic.max_concurrent_connections;
  ulong hs_cnt   = fd_ulong_min( tile->quic.max_concurrent_handshakes, conn_cnt );
  if( FD_UNLIKELY( !hs_cnt || conn_cnt > (1UL << 20) ) ) {
    FD_LOG_ERR(( "Invalid QUIC limits in config (conn_cnt=%lu, handshake_cnt=%lu)", conn_cnt, hs_cnt ));
  }
  return (struct quic_tile_limits) {
    .conn_cnt          = (uint)conn_cnt,
    .hs_cnt            = (uint)hs_cnt,
    .inflight_page_cnt = 2U * FD_QUIC_INFLIGHT_PAGES_PER_SPACE * (uint)hs_cnt,
    .cid_tbl_cnt       = fd_uint_max( fd_uint_pow2_up( (uint)conn_cnt * 2U ), 8U ),
    .odcid_chain_cnt   = fd_slow_odcid_map_chain_cnt_est( hs_cnt ),
  };
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = alignof(fd_quic_ctx_t);
  a = fd_ulong_max( a, quic_conn_pool_align() );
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
  struct quic_tile_limits lim = quic_limits( tile );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_quic_ctx_t),        sizeof(fd_quic_ctx_t) );
  l = FD_LAYOUT_APPEND( l, quic_conn_pool_align(),        quic_conn_pool_footprint( lim.conn_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),         (ulong)lim.hs_cnt   * sizeof(fd_slow_hs_t)  );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( lim.inflight_page_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t),     (ulong)lim.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t),  (ulong)lim.cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(),     fd_slow_odcid_map_footprint( lim.odcid_chain_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(),      fd_slow_ip_guard_footprint( lim.hs_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(),           fd_slow_qos_footprint( FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT ) );
  l = FD_LAYOUT_APPEND( l, fd_tpu_reasm_align(),          fd_tpu_reasm_footprint( tile->quic.out_depth, tile->quic.reasm_cnt ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline int
quic_conn_is_closing( fd_slow_conn_t const * conn ) {
  return conn->state == FD_SLOW_CONN_STATE_CLOSING ||
         conn->state == FD_SLOW_CONN_STATE_DRAINING;
}

static inline fd_slow_hs_t *
quic_conn_hs( fd_quic_ctx_t *        ctx,
              fd_slow_conn_t const * conn ) {
  return (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ctx->hs_pool[ conn->hs_idx ] : NULL;
}

/* quic_conn_query returns the conn with local CID dcid, or NULL. */

static inline fd_tpu_conn_t *
quic_conn_query( fd_quic_ctx_t * ctx,
                 ulong           dcid ) {
  uint idx = fd_slow_cid_map_query_idx( ctx->cid_map, dcid );
  if( FD_UNLIKELY( idx == FD_SLOW_IDX_NULL ) ) return NULL;
  fd_tpu_conn_t * tpu_conn = &ctx->conn_pool[ idx ];
  return FD_LIKELY( tpu_conn->conn->our_cid == dcid ) ? tpu_conn : NULL;
}

/* quic_conn_check_src returns 1 if a packet came from the peer address
   of conn.  Otherwise, counts a drop and returns 0.  (RFC 9000
   disable_active_migration) */

static inline int
quic_conn_check_src( fd_slow_conn_t const * conn,
                     uint                   src_ip4,
                     ushort                 src_port ) {
  if( FD_LIKELY( conn->peer_ip4 == src_ip4 && conn->peer_port == src_port ) ) return 1;
  FD_MCNT_INC( QUIC, PKT_DROPPED_SRC_IP_MISMATCH, 1UL );
  return 0;
}

/* TX directly into Tango net_out dcache chunks ***********************/

static inline uchar *
quic_tx_buf( fd_quic_ctx_t * ctx ) {
  return (uchar *)fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk ) + FD_QUIC_TX_HDR_SZ;
}

/* quic_tx_publish sends the packet of pkt_sz bytes in quic_tx_buf. */

static void
quic_tx_publish( fd_quic_ctx_t * ctx,
                 uint            peer_ip4,
                 ushort          peer_port,
                 uint            self_ip4,
                 ushort          self_port,
                 ulong           pkt_sz ) {
  /* The net tile fills in the MAC addresses */
  fd_ip4_udp_hdrs_t * hdrs = fd_ip4_udp_hdr_init( (fd_ip4_udp_hdrs_t *)( quic_tx_buf( ctx ) - FD_QUIC_TX_HDR_SZ ),
                                                  pkt_sz, self_ip4, self_port );
  hdrs->ip4->net_id    = fd_ushort_bswap( ctx->tx_ip4_id++ );
  hdrs->ip4->daddr     = peer_ip4;
  hdrs->ip4->check     = fd_ip4_hdr_check_fast( hdrs->ip4 );
  hdrs->udp->net_dport = fd_ushort_bswap( peer_port );

  ulong sz_l2 = FD_QUIC_TX_HDR_SZ + pkt_sz;

  /* Mark DST_PROTO_OUTGOING so net tiles transmit instead of looping back. */
  ulong sig   = fd_disco_netmux_sig( peer_ip4, 0U, peer_ip4, DST_PROTO_OUTGOING, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong chunk = ctx->net_out_chunk;
  ulong ctl   = fd_frag_meta_ctl( 0UL, 1, 1, 0 );
  fd_stem_publish( ctx->stem, OUT_IDX_NET, sig, chunk, sz_l2, ctl, 0L, 0L );

  ctx->net_out_chunk = fd_dcache_compact_next( chunk, FD_NET_MTU, ctx->net_out_chunk0, ctx->net_out_wmark );
  FD_MCNT_INC( QUIC, PKT_TX, 1UL );
  FD_MCNT_INC( QUIC, PKT_TX_BYTES, sz_l2 );
}

/* quic_tx_publish_conn sends the packet of pkt_sz bytes in quic_tx_buf
   to the peer of conn.  No-op if pkt_sz is zero. */

static void
quic_tx_publish_conn( fd_quic_ctx_t *        ctx,
                      fd_slow_conn_t const * conn,
                      ulong                  pkt_sz ) {
  if( !pkt_sz ) return;
  quic_tx_publish( ctx, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, pkt_sz );
}

/* Eviction lists, in eviction order: Closing, Probation, Main ********/

/* quic_evict_move moves a conn to the head of list_id, or off all lists
   if list_id is FD_QUIC_EVICT_NONE. */

static void
quic_evict_move( fd_quic_ctx_t * ctx,
                 fd_tpu_conn_t * tpu_conn,
                 uint            list_id ) {
  ulong idx = (ulong)( tpu_conn - ctx->conn_pool );
  uint  old = tpu_conn->evict_list;
  if( old != FD_QUIC_EVICT_NONE ) {
    quic_conn_dlist_idx_remove( ctx->evict[ old ].list, idx, ctx->conn_pool );
    ctx->evict[ old ].cnt--;
  }
  if( list_id != FD_QUIC_EVICT_NONE ) {
    quic_conn_dlist_idx_push_head( ctx->evict[ list_id ].list, idx, ctx->conn_pool );
    ctx->evict[ list_id ].cnt++;
  }
  tpu_conn->evict_list = (uchar)list_id;
}

/* quic_evict_touch_main marks a conn as recently used after it published
   a txn.  Conns still holding handshake state are on no list yet. */

static inline void
quic_evict_touch_main( fd_quic_ctx_t * ctx,
                       fd_tpu_conn_t * tpu_conn ) {
  if( FD_UNLIKELY( tpu_conn->evict_list == FD_QUIC_EVICT_NONE ) ) return;
  if( FD_LIKELY( tpu_conn->evict_list == FD_QUIC_EVICT_MAIN &&
                 ctx->now - tpu_conn->lru_touch_ts < FD_QUIC_MAIN_LRU_TOUCH_INTERVAL_NS ) ) return;
  quic_evict_move( ctx, tpu_conn, FD_QUIC_EVICT_MAIN );
  tpu_conn->lru_touch_ts = ctx->now;
}

/* quic_evict_victim returns the conn to evict next, or NULL if none can
   be evicted. */

static fd_tpu_conn_t *
quic_evict_victim( fd_quic_ctx_t * ctx ) {
  for( uint e=0U; e<FD_QUIC_EVICT_CNT; e++ ) {
    if( ctx->evict[ e ].cnt ) return quic_conn_dlist_ele_peek_tail( ctx->evict[ e ].list, ctx->conn_pool );
  }
  return NULL;
}

/* Per-connection list of incomplete txns, oldest first ***************/

/* quic_reasm_detach removes slot from the list of tpu_conn.  The slot
   itself stays valid in ctx->reasm. */

static void
quic_reasm_detach( fd_quic_ctx_t *             ctx,
                   fd_tpu_conn_t *             tpu_conn,
                   fd_tpu_reasm_slot_t const * slot ) {
  uint slot_idx = (uint)( slot - fd_tpu_reasm_slots_laddr_const( ctx->reasm ) );
  uint cnt      = 0U;
  for( uint i=0U; i<tpu_conn->reasm_cnt; i++ ) {
    uint s = tpu_conn->reasm_slots[ i ];
    if( s != slot_idx ) tpu_conn->reasm_slots[ cnt++ ] = s;
  }
  tpu_conn->reasm_cnt = (uchar)cnt;
  ctx->reasm_active--;
}

static void
quic_reasm_cancel( fd_quic_ctx_t *       ctx,
                   fd_tpu_conn_t *       tpu_conn,
                   fd_tpu_reasm_slot_t * slot ) {
  quic_reasm_detach( ctx, tpu_conn, slot );
  fd_tpu_reasm_cancel( ctx->reasm, slot );
}

static void
quic_reasm_cancel_oldest( fd_quic_ctx_t * ctx,
                          fd_tpu_conn_t * tpu_conn ) {
  quic_reasm_cancel( ctx, tpu_conn, fd_tpu_reasm_slots_laddr( ctx->reasm ) + tpu_conn->reasm_slots[ 0 ] );
}

/* quic_reasm_evict_tail detaches the reassembly about to be evicted by
   the next fd_tpu_reasm_{prepare,publish_fast}.  Must be called before
   every such call. */

static void
quic_reasm_evict_tail( fd_quic_ctx_t * ctx ) {
  fd_tpu_reasm_slot_t * victim = fd_tpu_reasm_peek_tail( ctx->reasm );
  if( FD_LIKELY( victim->k.state != FD_TPU_REASM_STATE_BUSY ) ) return;
  quic_reasm_detach( ctx, &ctx->conn_pool[ fd_slow_conn_uid_idx( victim->k.conn_uid ) ], victim );
  FD_MCNT_INC( QUIC, TXN_REASSEMBLY_EVICTED, 1UL );
}

/* quic_reasm_start begins reassembly of a txn, evicting the oldest one of
   this conn if it has too many. */

static fd_tpu_reasm_slot_t *
quic_reasm_start( fd_quic_ctx_t * ctx,
                  fd_tpu_conn_t * tpu_conn,
                  ulong           stream_id ) {
  if( FD_UNLIKELY( tpu_conn->reasm_cnt >= FD_QUIC_REASM_PER_CONN_MAX ) ) {
    quic_reasm_cancel_oldest( ctx, tpu_conn );
    FD_MCNT_INC( QUIC, TXN_REASSEMBLY_CONN_LIMIT_EVICTED, 1UL );
  }
  quic_reasm_evict_tail( ctx );
  fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_prepare( ctx->reasm, fd_slow_conn_uid( tpu_conn->conn ), stream_id, ctx->now );
  tpu_conn->reasm_slots[ tpu_conn->reasm_cnt++ ] = (uint)( slot - fd_tpu_reasm_slots_laddr_const( ctx->reasm ) );
  ctx->reasm_active++;
  FD_MCNT_INC( QUIC, TXN_REASSEMBLY_STARTED, 1UL );
  return slot;
}

/* Handshake & connection lifecycle ***********************************/

/* quic_sync_timers rearms the timers of a conn after its state changed. */

static void
quic_sync_timers( fd_quic_ctx_t *  ctx,
                  fd_slow_conn_t * conn ) {
  fd_slow_timer_sync( ctx->wheel, conn, quic_conn_hs( ctx, conn ), ctx->inflight_pool );
}

/* quic_release_hs frees the handshake state of a conn, if any. */

static void
quic_release_hs( fd_quic_ctx_t *  ctx,
                 fd_slow_conn_t * conn ) {
  fd_slow_hs_t * hs = quic_conn_hs( ctx, conn );
  if( !hs ) return;

  fd_slow_odcid_map_ele_remove( ctx->odcid_map, &hs->odcid_key, NULL, ctx->hs_pool );
  fd_slow_hs_fini( hs, ctx->inflight_pool, &conn->cc );
  fd_slow_ip_guard_release( ctx->ip_guard, conn->hs_idx );
  conn->hs_idx = FD_SLOW_IDX_NULL;
}

static void
quic_tx_conn_close( fd_quic_ctx_t *  ctx,
                    fd_slow_conn_t * conn,
                    ulong            err_code,
                    ulong            frame_type ) {
  int   amp_blocked = 0;
  ulong sz          = fd_slow_tx_conn_close( conn, quic_conn_hs( ctx, conn ), quic_tx_buf( ctx ), FD_QUIC_TX_PAYLOAD_MAX,
                                             err_code, frame_type, 0 /* is_app */, &amp_blocked );
  if( amp_blocked ) FD_MCNT_INC( QUIC, PKT_AMPLIFICATION_BLOCKED, 1UL );
  quic_tx_publish_conn( ctx, conn, sz );
}

/* quic_conn_free frees a conn and everything it holds, without notifying
   the peer. */

static void
quic_conn_free( fd_quic_ctx_t * ctx,
                fd_tpu_conn_t * tpu_conn ) {
  fd_slow_conn_t * conn = tpu_conn->conn;

  quic_evict_move( ctx, tpu_conn, FD_QUIC_EVICT_NONE );
  fd_slow_timer_disarm_all( ctx->wheel, conn );
  quic_release_hs( ctx, conn );
  fd_slow_cid_map_remove( ctx->cid_map, conn->conn_idx, conn->our_cid );

  while( tpu_conn->reasm_cnt ) {
    quic_reasm_cancel_oldest( ctx, tpu_conn );
    FD_MCNT_INC( QUIC, TXN_REASSEMBLY_ABANDONED, 1UL );
  }

  if( conn->close_err_code != 0UL )       FD_MCNT_INC( QUIC, CONN_ABORTED, 1UL );
  else if( quic_conn_is_closing( conn ) ) FD_MCNT_INC( QUIC, CONN_CLOSED, 1UL );

  fd_slow_conn_fini( conn, ctx->inflight_pool );
  quic_conn_pool_ele_release( ctx->conn_pool, tpu_conn );
}

/* quic_conn_alloc creates a conn for the sender of sl, evicting one if
   the pool is full, in which case an evictable conn must exist.  Returns
   NULL if no local CID is available. */

static fd_tpu_conn_t *
quic_conn_alloc( fd_quic_ctx_t *            ctx,
                 fd_slow_qos_slot_t const * sl ) {
  if( FD_UNLIKELY( !quic_conn_pool_free( ctx->conn_pool ) ) ) {
    fd_tpu_conn_t * victim = quic_evict_victim( ctx );
    if( victim->conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
      quic_tx_conn_close( ctx, victim->conn, FD_SLOW_ERR_NO_ERROR, 0UL );
    }
    quic_conn_free( ctx, victim );
    FD_MCNT_INC( QUIC, CONN_EVICTED, 1UL );
  }

  fd_tpu_conn_t * tpu_conn = quic_conn_pool_ele_acquire( ctx->conn_pool );
  ulong           our_cid  = 0UL;
  if( FD_UNLIKELY( fd_slow_cid_map_alloc( ctx->cid_map, ctx->rng, tpu_conn->conn->conn_idx, &our_cid ) < 0 ) ) {
    quic_conn_pool_ele_release( ctx->conn_pool, tpu_conn );
    FD_MCNT_INC( QUIC, CONN_NO_SLOT_REJECTED, 1UL );
    return NULL;
  }

  static fd_slow_conn_cfg_t const cfg = {
    .is_server              = 1,
    .rx_max_data            = FD_QUIC_INIT_MAX_DATA,
    .rx_max_stream_data_uni = FD_QUIC_INIT_MAX_STREAM_DATA_UNI,
    .rx_max_streams_uni     = FD_QUIC_INIT_MAX_STREAMS_UNI,
    .hs_ttl_ns              = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS,
  };
  fd_slow_conn_init( tpu_conn->conn, our_cid, sl->src_ip4, sl->src_port, sl->dst_ip4, sl->dst_port, &cfg, ctx->now );
  return tpu_conn;
}

/* quic_close_conn closes a conn that is not closing yet. */

static void
quic_close_conn( fd_quic_ctx_t * ctx,
                 fd_tpu_conn_t * tpu_conn,
                 ulong           err_code,
                 ulong           frame_type ) {
  fd_slow_conn_t * conn = tpu_conn->conn;
  quic_tx_conn_close( ctx, conn, err_code, frame_type );
  fd_slow_conn_enter_closing( conn, err_code, ctx->now );
  quic_evict_move( ctx, tpu_conn, FD_QUIC_EVICT_CLOSING );
  quic_sync_timers( ctx, conn );
}

static void
quic_tx_1rtt_ctrl( fd_quic_ctx_t * ctx,
                   fd_tpu_conn_t * tpu_conn ) {
  fd_slow_conn_t * conn = tpu_conn->conn;

  int   is_retx = 0;
  ulong sz      = fd_slow_tx_1rtt_ctrl( conn, quic_tx_buf( ctx ), FD_QUIC_TX_PAYLOAD_MAX, ctx->inflight_pool,
                                        FD_QUIC_INFLIGHT_PAGES_PER_SPACE, ctx->now, &is_retx );
  if( is_retx ) FD_MCNT_INC( QUIC, PKT_RETRANSMITTED_APP, 1UL );
  quic_tx_publish_conn( ctx, conn, sz );

  if( FD_UNLIKELY( fd_slow_conn_tx_exhausted( conn ) ) ) quic_close_conn( ctx, tpu_conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL );
}

/* quic_tx_hs sends the pending Initial and Handshake packets of a conn. */

static void
quic_tx_hs( fd_quic_ctx_t *  ctx,
            fd_slow_conn_t * conn,
            fd_slow_hs_t *   hs ) {
  for( uint iter=0U; iter<FD_QUIC_HS_TX_BURST_MAX; iter++ ) {
    int   flags = 0;
    ulong sz    = fd_slow_hs_tx_pkt( conn, hs, quic_tx_buf( ctx ), FD_QUIC_TX_PAYLOAD_MAX, ctx->inflight_pool,
                                     FD_QUIC_INFLIGHT_PAGES_PER_SPACE, ctx->now, &flags );
    if( flags & FD_SLOW_HS_TX_AMP_BLOCKED    ) FD_MCNT_INC( QUIC, PKT_AMPLIFICATION_BLOCKED,   1UL );
    if( flags & FD_SLOW_HS_TX_RETX_INITIAL   ) FD_MCNT_INC( QUIC, PKT_RETRANSMITTED_INITIAL,   1UL );
    if( flags & FD_SLOW_HS_TX_RETX_HANDSHAKE ) FD_MCNT_INC( QUIC, PKT_RETRANSMITTED_HANDSHAKE, 1UL );
    if( !sz ) return;
    quic_tx_publish_conn( ctx, conn, sz );
  }
}

/* quic_conn_flush sends everything a conn has pending, frees the
   handshake state once it is no longer needed, and rearms the timers. */

static void
quic_conn_flush( fd_quic_ctx_t * ctx,
                 fd_tpu_conn_t * tpu_conn ) {
  fd_slow_conn_t * conn = tpu_conn->conn;
  fd_slow_hs_t *   hs   = quic_conn_hs( ctx, conn );
  if( FD_UNLIKELY( hs ) ) {
    quic_tx_hs( ctx, conn, hs );
    if( fd_slow_hs_is_done( conn, hs ) ) {
      quic_release_hs( ctx, conn );
      quic_evict_move( ctx, tpu_conn, FD_QUIC_EVICT_PROB );
    }
  }
  if( fd_slow_conn_ctrl_pending( conn ) ) quic_tx_1rtt_ctrl( ctx, tpu_conn );
  quic_sync_timers( ctx, conn );
}

/* TPU stream ingest **************************************************/

/* quic_verify_advance finishes publishing a txn to verify. */

static inline void
quic_verify_advance( fd_quic_ctx_t * ctx ) {
  fd_stem_advance( ctx->stem, OUT_IDX_VERIFY );
  fd_histf_sample( ctx->ingest_delay, (ulong)fd_long_max( fd_tickcount() - ctx->rx_tick, 0L ) );
}

/* quic_publish_fast publishes a txn that arrived in one piece.  sz is
   at most FD_TPU_MTU. */

static inline void
quic_publish_fast( fd_quic_ctx_t * ctx,
                   uchar const *   data,
                   ulong           sz,
                   uint            src_ip4,
                   uchar           source_tpu ) {
  fd_stem_context_t * stem = ctx->stem;
  quic_reasm_evict_tail( ctx );
  fd_tpu_reasm_publish_fast( ctx->reasm, data, sz, stem->mcaches[ OUT_IDX_VERIFY ], ctx->verify_out_mem,
                             stem->seqs[ OUT_IDX_VERIFY ], ctx->now, src_ip4, source_tpu );
  quic_verify_advance( ctx );
}

/* quic_reasm_finish publishes a txn whose last fragment arrived.
   single_frag is 1 if that fragment held the whole txn. */

static void
quic_reasm_finish( fd_quic_ctx_t *       ctx,
                   fd_tpu_conn_t *       tpu_conn,
                   fd_tpu_reasm_slot_t * slot,
                   int                   single_frag ) {
  if( FD_UNLIKELY( slot->k.sz < FD_TXN_MIN_SERIALIZED_SZ ) ) {
    FD_MCNT_INC( QUIC, TXN_UNDERSIZE_DROPPED, 1UL );
    quic_reasm_cancel( ctx, tpu_conn, slot );
    return;
  }
  fd_stem_context_t * stem = ctx->stem;
  fd_tpu_reasm_publish( ctx->reasm, slot, stem->mcaches[ OUT_IDX_VERIFY ], ctx->verify_out_mem,
                        stem->seqs[ OUT_IDX_VERIFY ], ctx->now, tpu_conn->conn->peer_ip4, FD_TXN_M_TPU_SOURCE_QUIC );
  quic_verify_advance( ctx );
  if( single_frag ) FD_MCNT_INC( QUIC, TXN_RX_QUIC_FAST, 1UL );
  else              FD_MCNT_INC( QUIC, TXN_RX_QUIC_FRAG, 1UL );
  quic_reasm_detach( ctx, tpu_conn, slot );
  quic_evict_touch_main( ctx, tpu_conn );
}

/* quic_tpu_stream_rx feeds a STREAM frame that passed flow control into
   TPU reassembly.  Returns 1 to suppress ACK on an out-of-order gap, 0
   otherwise. */

static inline int
quic_tpu_stream_rx( fd_quic_ctx_t *         ctx,
                    fd_tpu_conn_t *         tpu_conn,
                    fd_slow_frame_t const * f ) {
  fd_tpu_reasm_t * reasm     = ctx->reasm;
  ulong            conn_uid  = fd_slow_conn_uid( tpu_conn->conn );
  ulong            stream_id = f->stream.stream_id;
  ulong            off       = f->stream.off;
  ulong            sz        = f->stream.sz;
  int              fin       = f->stream.fin;

  if( off==0UL && fin && ( !tpu_conn->reasm_cnt || !fd_tpu_reasm_query( reasm, conn_uid, stream_id ) ) ) {
    if( FD_UNLIKELY( sz<FD_TXN_MIN_SERIALIZED_SZ ) ) {
      FD_MCNT_INC( QUIC, TXN_UNDERSIZE_DROPPED, 1UL );
      return 0;
    }
    quic_publish_fast( ctx, f->stream.data, sz, tpu_conn->conn->peer_ip4, FD_TXN_M_TPU_SOURCE_QUIC );
    FD_MCNT_INC( QUIC, TXN_RX_QUIC_FAST, 1UL );
    quic_evict_touch_main( ctx, tpu_conn );
    return 0;
  }

  if( sz==0UL && !fin ) return 0;

  fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_query( reasm, conn_uid, stream_id );
  if( !slot && off==0UL ) {
    slot = quic_reasm_start( ctx, tpu_conn, stream_id );
  } else if( slot && slot->k.state != FD_TPU_REASM_STATE_BUSY ) {
    FD_MCNT_INC( QUIC, TXN_REASSEMBLY_DUPLICATE_DROPPED, 1UL );
    return 0;
  }

  /* Can only fail if the fragment starts past the bytes received so far */
  if( FD_UNLIKELY( !slot || fd_tpu_reasm_frag( reasm, slot, f->stream.data, sz, off )!=FD_TPU_REASM_SUCCESS ) ) {
    FD_MCNT_INC( QUIC, TXN_REASSEMBLY_GAP_DROPPED, 1UL );
    return 1;
  }
  if( !fin ) return 0;

  quic_reasm_finish( ctx, tpu_conn, slot, off==0UL );
  return 0;
}

/* Shared RX error handling and 1-RTT RX ******************************/

/* quic_rx_err counts a dropped packet, and closes the conn with err if
   rc is a connection error. */

static void
quic_rx_err( fd_quic_ctx_t *          ctx,
             fd_tpu_conn_t *          tpu_conn,
             int                      rc,
             fd_slow_rx_err_t const * err ) {
  switch( rc ) {
  case FD_SLOW_RX_DROP_STATE:   FD_MCNT_INC( QUIC, PKT_DROPPED_NO_KEY,         1UL ); break;
  case FD_SLOW_RX_DROP_HDR:     FD_MCNT_INC( QUIC, PKT_DROPPED_HEADER_INVALID, 1UL ); break;
  case FD_SLOW_RX_DROP_DUP:     FD_MCNT_INC( QUIC, PKT_DROPPED_DUPLICATE,      1UL ); break;
  case FD_SLOW_RX_DROP_DECRYPT: FD_MCNT_INC( QUIC, PKT_DROPPED_DECRYPT_FAILED, 1UL ); break;
  case FD_SLOW_RX_ERR_AEAD_LIMIT:
    FD_MCNT_INC( QUIC, PKT_DROPPED_DECRYPT_FAILED, 1UL );
    __attribute__((fallthrough));
  case FD_SLOW_RX_ERR_KEY_UPDATE:
  case FD_SLOW_RX_ERR_PROTOCOL:
    quic_close_conn( ctx, tpu_conn, err->code, err->frame_type );
    break;
  }
}

/* quic_rx_1rtt_frame processes one decoded 1-RTT frame, returning
   FD_SLOW_ERR_NO_ERROR on success or a QUIC transport error code. */

static inline uint
quic_rx_1rtt_frame( fd_quic_ctx_t *         ctx,
                    fd_tpu_conn_t *         tpu_conn,
                    fd_slow_frame_t const * f,
                    int *                   skip_ack ) {
  fd_slow_conn_t * conn = tpu_conn->conn;
  long             now  = ctx->now;

  switch( f->type ) {
  case FD_SLOW_FRAME_STREAM: {
    uint err = fd_slow_conn_rx_stream_check( conn, f->stream.stream_id, f->stream.off, f->stream.sz );
    if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) return err;
    FD_MCNT_INC( QUIC, STREAM_RX_BYTES, f->stream.sz );
    *skip_ack |= quic_tpu_stream_rx( ctx, tpu_conn, f );
    return FD_SLOW_ERR_NO_ERROR;
  }

  case FD_SLOW_FRAME_DATAGRAM:
    /* RFC 9221: unadvertised DATAGRAM frames require PROTOCOL_VIOLATION. */
    return FD_SLOW_ERR_PROTOCOL_VIOLATION;

  case FD_SLOW_FRAME_ACK:
    if( FD_UNLIKELY( fd_slow_conn_on_ack( conn, &f->ack, ctx->inflight_pool, now ) < 0 ) ) {
      return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    }
    (void)fd_slow_conn_detect_loss( conn, ctx->inflight_pool, now );
    return FD_SLOW_ERR_NO_ERROR;

  default: {
    int  frame_skip = 0;
    uint err        = fd_slow_conn_rx_ctrl_frame( conn, f, now, &frame_skip );
    if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) return err;
    *skip_ack |= frame_skip;
    if( f->type == FD_SLOW_FRAME_RESET_STREAM && tpu_conn->reasm_cnt ) {
      fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_query( ctx->reasm, fd_slow_conn_uid( conn ), f->reset_stream.stream_id );
      if( slot && slot->k.state == FD_TPU_REASM_STATE_BUSY ) {
        quic_reasm_cancel( ctx, tpu_conn, slot );
        FD_MCNT_INC( QUIC, TXN_REASSEMBLY_ABANDONED, 1UL );
      }
    }
    return FD_SLOW_ERR_NO_ERROR;
  }
  }
}

/* quic_rx_1rtt decrypts and processes a 1-RTT packet in place.
   tpu_conn is the conn its DCID belongs to, or NULL if there is none. */

static inline void
quic_rx_1rtt( fd_quic_ctx_t * ctx,
              fd_tpu_conn_t * tpu_conn,
              uint            src_ip4,
              ushort          src_port,
              uchar *         buf,
              ulong           sz ) {
  if( FD_UNLIKELY( !tpu_conn ) ) {
    FD_MCNT_INC( QUIC, PKT_DROPPED_NO_CONN, 1UL );
    return;
  }

  fd_slow_conn_t * conn = tpu_conn->conn;
  if( FD_UNLIKELY( !quic_conn_check_src( conn, src_ip4, src_port ) ) ) return;

  long             now = ctx->now;
  fd_slow_rx_err_t err = {0};
  fd_slow_rx_pkt_t pkt;
  int              rc  = fd_slow_conn_rx_1rtt( conn, buf, sz, now, &pkt, &err );
  if( FD_UNLIKELY( rc < 0 ) ) {
    /* Late 1-RTT packets on a closing conn are expected */
    if( rc == FD_SLOW_RX_DROP_STATE && quic_conn_is_closing( conn ) ) return;
    quic_rx_err( ctx, tpu_conn, rc, &err );
    return;
  }

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, pkt.payload, pkt.payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int             ack_eliciting = 0;
  int             skip_ack      = 0;
  while( fd_slow_frame_iter_next( &it, &f ) > 0 ) {
    ack_eliciting |= fd_slow_frame_is_ack_eliciting( f.type );

    uint err_code = quic_rx_1rtt_frame( ctx, tpu_conn, &f, &skip_ack );
    if( FD_UNLIKELY( err_code != FD_SLOW_ERR_NO_ERROR ) ) {
      quic_close_conn( ctx, tpu_conn, err_code, (ulong)f.type );
      return;
    }
    if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_DRAINING ) ) {
      quic_evict_move( ctx, tpu_conn, FD_QUIC_EVICT_CLOSING );
      quic_sync_timers( ctx, conn );
      return;
    }
  }

  if( FD_UNLIKELY( it.err ) ) {
    FD_MCNT_INC( QUIC, FRAME_PARSE_FAILED, 1UL );
    quic_close_conn( ctx, tpu_conn, it.err, 0UL );
    return;
  }

  if( !skip_ack ) fd_slow_conn_rx_ack_record( conn, pkt.pn, now, ack_eliciting, ctx->ack_delay_ns );
  quic_conn_flush( ctx, tpu_conn );
}

/* Long-Header datagram processing ************************************/

/* quic_keylog_drain writes the TLS secrets that became available to the
   key log. */

static void
quic_keylog_drain( fd_quic_ctx_t * ctx,
                   fd_slow_hs_t *  hs ) {
  char  tmp[ FD_SLOW_KEYLOG_FMT_MAX ];
  ulong sz = fd_slow_hs_keylog_drain( hs, tmp, sizeof(tmp) );

  /* Flush early so that a secret never straddles two writes */
  fd_io_buffered_ostream_t * os  = &ctx->keylog_stream;
  int                        err = 0;
  if( FD_UNLIKELY( fd_io_buffered_ostream_peek_sz( os ) < sz ) ) err = fd_io_buffered_ostream_flush( os );
  if( FD_UNLIKELY( err ) ) {
    FD_LOG_WARNING(( "fd_io_buffered_ostream_flush(keylog) failed (%i-%s)", err, fd_io_strerror( err ) ));
  } else {
    fd_memcpy( fd_io_buffered_ostream_peek( os ), tmp, sz );
    fd_io_buffered_ostream_seek( os, sz );
  }
  fd_memzero_explicit( tmp, sizeof(tmp) );
}

/* quic_hs_rx_finish handles the result rc of processing an Initial or
   Handshake packet, and sends any response. */

static void
quic_hs_rx_finish( fd_quic_ctx_t *          ctx,
                   fd_tpu_conn_t *          tpu_conn,
                   fd_slow_hs_t *           hs,
                   int                      rc,
                   fd_slow_rx_err_t const * err ) {
  if( FD_UNLIKELY( hs->keylog_ready ) ) quic_keylog_drain( ctx, hs );
  if( FD_UNLIKELY( rc == FD_SLOW_RX_CLOSED ) ) {
    quic_evict_move( ctx, tpu_conn, FD_QUIC_EVICT_CLOSING );
  } else if( FD_UNLIKELY( rc != FD_SLOW_RX_OK ) ) {
    quic_rx_err( ctx, tpu_conn, rc, err );
    return;
  }
  quic_conn_flush( ctx, tpu_conn );
}

/* quic_conn_hs_for_src returns the handshake state to process a packet
   with.  Counts a drop and returns NULL if there is none, or if the
   packet did not come from the peer. */

static fd_slow_hs_t *
quic_conn_hs_for_src( fd_quic_ctx_t *            ctx,
                      fd_slow_conn_t const *     conn,
                      fd_slow_qos_slot_t const * sl ) {
  if( FD_UNLIKELY( !quic_conn_check_src( conn, sl->src_ip4, sl->src_port ) ) ) return NULL;
  fd_slow_hs_t * hs = quic_conn_hs( ctx, conn );
  if( FD_UNLIKELY( !hs ) ) FD_MCNT_INC( QUIC, PKT_DROPPED_NO_KEY, 1UL );
  return hs;
}

/* quic_rx_hs_pkt processes a Handshake packet. */

static void
quic_rx_hs_pkt( fd_quic_ctx_t *            ctx,
                fd_slow_qos_slot_t const * sl,
                uchar *                    pkt,
                ulong                      pkt_sz ) {
  fd_slow_long_pkt_t hpkt;
  if( FD_UNLIKELY( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) ) {
    FD_MCNT_INC( QUIC, PKT_DROPPED_HEADER_INVALID, 1UL );
    return;
  }
  fd_tpu_conn_t * tpu_conn = (hpkt.dcid.len == FD_SLOW_CID_SZ)
                             ? quic_conn_query( ctx, FD_LOAD( ulong, hpkt.dcid.buf ) )
                             : NULL;
  if( FD_UNLIKELY( !tpu_conn ) ) {
    FD_MCNT_INC( QUIC, PKT_DROPPED_NO_CONN, 1UL );
    return;
  }
  fd_slow_conn_t * conn = tpu_conn->conn;
  fd_slow_hs_t *   hs   = quic_conn_hs_for_src( ctx, conn, sl );
  if( FD_UNLIKELY( !hs ) ) return;

  int              was_val = (int)hs->addr_validated;
  int              was_hs  = conn->state == FD_SLOW_CONN_STATE_HANDSHAKING;
  fd_slow_rx_err_t err     = {0};
  int              rc      = fd_slow_hs_rx_handshake( conn, hs, &hpkt, pkt, ctx->inflight_pool, ctx->now, &err );
  if( was_hs && conn->hs_confirmed ) FD_MCNT_INC( QUIC, HANDSHAKE_COMPLETED, 1UL );
  if( !was_val && hs->addr_validated ) {
    fd_slow_ip_guard_mark_verified( ctx->ip_guard, conn->hs_idx, ctx->now );
  }
  quic_hs_rx_finish( ctx, tpu_conn, hs, rc, &err );
}

/* quic_rx_initial_existing processes an Initial packet that belongs to
   tpu_conn. */

static void
quic_rx_initial_existing( fd_quic_ctx_t *            ctx,
                          fd_slow_qos_slot_t const * sl,
                          fd_tpu_conn_t *            tpu_conn,
                          fd_slow_long_pkt_t const * ipkt,
                          uchar *                    pkt,
                          ulong *                    dgram_credit ) {
  fd_slow_conn_t * conn = tpu_conn->conn;
  fd_slow_hs_t *   hs   = quic_conn_hs_for_src( ctx, conn, sl );
  if( FD_UNLIKELY( !hs ) ) return;

  fd_slow_rx_err_t err = {0};
  int              rc  = fd_slow_hs_rx_initial( conn, hs, ipkt, pkt, dgram_credit, ctx->inflight_pool, ctx->now, &err );
  quic_hs_rx_finish( ctx, tpu_conn, hs, rc, &err );
}

/* quic_retry_token_check validates the Retry token of an Initial packet.
   Returns 1 and sets *odcid to the DCID that the client chose
   originally, or counts a rejection and returns 0. */

static int
quic_retry_token_check( fd_quic_ctx_t *            ctx,
                        fd_slow_qos_slot_t const * sl,
                        fd_slow_long_pkt_t const * ipkt,
                        uchar const *              pkt,
                        fd_slow_cid_t *            odcid ) {
  int rc = FD_SLOW_RETRY_ERR_INVALID;
  if( FD_LIKELY( ipkt->dcid.len == FD_SLOW_CID_SZ ) ) {
    fd_slow_retry_bind_t bind = { .ip4 = sl->src_ip4, .port = sl->src_port, .rscid = FD_LOAD( ulong, ipkt->dcid.buf ) };
    rc = fd_slow_retry_token_check( ctx->retry, pkt + ipkt->token_off, ipkt->token_len, &bind, ctx->now,
                                    FD_QUIC_RETRY_TTL_NS, odcid );
  }
  if( FD_LIKELY( rc == FD_SLOW_RETRY_OK ) ) return 1;
  FD_MCNT_INC( QUIC, CONN_RETRY_REJECTED, 1UL );
  if( rc == FD_SLOW_RETRY_ERR_EXPIRED ) FD_MCNT_INC( QUIC, CONN_RETRY_EXPIRED_REJECTED, 1UL );
  return 0;
}

/* quic_retry_required returns 1 if new clients must validate their
   address first.  Spoofed packets must not evict conns, so this is
   always the case if admission would evict one. */

static int
quic_retry_required( fd_quic_ctx_t * ctx ) {
  return ctx->retry_enabled || ( !quic_conn_pool_free( ctx->conn_pool ) && quic_evict_victim( ctx ) );
}

/* quic_retry_send answers an Initial packet with a stateless Retry. */

static void
quic_retry_send( fd_quic_ctx_t *            ctx,
                 fd_slow_qos_slot_t const * sl,
                 fd_slow_long_pkt_t const * ipkt ) {
  ulong rscid = fd_chacha_rng_ulong( ctx->rng );
  if( !rscid ) rscid = 1UL;
  fd_slow_retry_bind_t bind = { .ip4 = sl->src_ip4, .port = sl->src_port, .rscid = rscid };
  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  ulong tok_sz = fd_slow_retry_token_mint( ctx->retry, tok, &bind, ipkt->dcid.buf, ipkt->dcid.len, ctx->now,
                                           FD_QUIC_RETRY_TTL_NS );
  ulong sz     = fd_slow_enc_retry_pkt( quic_tx_buf( ctx ), FD_QUIC_TX_PAYLOAD_MAX, ipkt,
                                        (uchar const *)&rscid, sizeof(rscid), tok, tok_sz );
  if( FD_UNLIKELY( !sz ) ) return;
  quic_tx_publish( ctx, sl->src_ip4, sl->src_port, sl->dst_ip4, sl->dst_port, sz );
  FD_MCNT_INC( QUIC, RETRY_PKT_TX, 1UL );
}

/* quic_admit_initial_conn creates a conn for the first Initial packet of
   a client.  odcid is only used if the packet has a valid token. */

static void
quic_admit_initial_conn( fd_quic_ctx_t *            ctx,
                         fd_slow_qos_slot_t const * sl,
                         fd_slow_long_pkt_t const * ipkt,
                         fd_slow_cid_t const *      odcid,
                         uchar *                    pkt,
                         ulong *                    dgram_credit ) {
  long now       = ctx->now;
  int  validated = !!ipkt->token_len;

  /* Check for a handshake slot before decrypting.  There are at least as
     many conns as handshake slots, so if one is free, then a conn is free
     or evictable. */
  uint hs_victim;
  int  guard_rc = fd_slow_ip_guard_evict_victim( ctx->ip_guard, sl->src_ip4, validated, now, &hs_victim );
  if( FD_UNLIKELY( guard_rc < 0 ) ) {
    if( guard_rc == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) FD_MCNT_INC( QUIC, HANDSHAKE_DROPPED_POOL_FULL,  1UL );
    else                                             FD_MCNT_INC( QUIC, HANDSHAKE_DROPPED_PEER_LIMIT, 1UL );
    return;
  }

  /* Trial-decrypt before allocating conn/hs, committing Bloom, or
     evicting any victim. */
  fd_slow_rx_pkt_t hs_pkt;
  if( FD_UNLIKELY( !fd_slow_hs_server_trial_initial( ipkt, pkt, &hs_pkt ) ) ) {
    FD_MCNT_INC( QUIC, PKT_DROPPED_DECRYPT_FAILED, 1UL );
    return;
  }

  if( hs_victim != FD_SLOW_IP_GUARD_IDX_NULL ) {
    FD_MCNT_INC( QUIC, HANDSHAKE_DROPPED_EVICTED, 1UL );
    quic_conn_free( ctx, &ctx->conn_pool[ ctx->hs_pool[ hs_victim ].conn_idx ] );
  }

  /* The guard has room now that the victim is gone */
  uint hs_idx;
  FD_TEST( fd_slow_ip_guard_admit( ctx->ip_guard, sl->src_ip4, validated, now, &hs_idx, NULL )==FD_SLOW_IP_GUARD_OK );

  fd_tpu_conn_t * tpu_conn = quic_conn_alloc( ctx, sl );
  if( FD_UNLIKELY( !tpu_conn ) ) {
    fd_slow_ip_guard_release( ctx->ip_guard, hs_idx );
    return;
  }

  fd_slow_conn_t * conn = tpu_conn->conn;
  fd_slow_hs_t *   hs   = &ctx->hs_pool[ hs_idx ];
  conn->hs_idx = hs_idx;
  if( FD_UNLIKELY( fd_slow_hs_server_init(
          conn, hs, ctx->tls, ipkt, validated ? odcid : NULL,
          (ulong)sl->sz, ctx->ack_delay_ns, now ) < 0 ) ) {
    quic_conn_free( ctx, tpu_conn );
    return;
  }
  fd_slow_odcid_map_ele_insert( ctx->odcid_map, hs, ctx->hs_pool );

  FD_MCNT_INC( QUIC, CONN_CREATED, 1UL );
  if( validated ) {
    /* Spend the token only now, so that the client can retry with it if
       admission fails */
    fd_slow_retry_token_commit( ctx->retry, pkt + ipkt->token_off );
    FD_MCNT_INC( QUIC, CONN_RETRIED, 1UL );
  }
  *dgram_credit = 0UL;

  fd_slow_rx_err_t err = {0};
  int              rc  = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, &hs_pkt, ctx->inflight_pool, now, &err );
  quic_hs_rx_finish( ctx, tpu_conn, hs, rc, &err );
}

/* quic_initial_conn returns the conn that an Initial packet belongs to,
   or NULL.  Clients that did not learn our CID yet are found by their
   original DCID. */

static fd_tpu_conn_t *
quic_initial_conn( fd_quic_ctx_t *            ctx,
                   fd_slow_qos_slot_t const * sl,
                   fd_slow_long_pkt_t const * ipkt ) {
  if( ipkt->dcid.len == FD_SLOW_CID_SZ ) {
    fd_tpu_conn_t * tpu_conn = quic_conn_query( ctx, FD_LOAD( ulong, ipkt->dcid.buf ) );
    if( tpu_conn ) return tpu_conn;
  }
  fd_slow_odcid_key_t  key = fd_slow_odcid_key( sl->src_ip4, sl->src_port, ipkt->dcid.buf, ipkt->dcid.len );
  fd_slow_hs_t const * hs  = fd_slow_odcid_map_ele_query_const( ctx->odcid_map, &key, NULL, ctx->hs_pool );
  return hs ? &ctx->conn_pool[ hs->conn_idx ] : NULL;
}

/* quic_process_lh_dgram processes a queued datagram, decrypting its
   packets in place in ctx->buffer. */

static void
quic_process_lh_dgram( fd_quic_ctx_t *            ctx,
                       fd_slow_qos_slot_t const * sl ) {
  ulong dgram_credit = (ulong)sl->sz; /* 0 once credited to an anti-amplification budget */

  fd_memcpy( ctx->buffer, sl->buf, (ulong)sl->sz );
  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, ctx->buffer, (ulong)sl->sz, FD_SLOW_CID_SZ );
  ulong pkt_off = 0UL;
  ulong pkt_sz  = 0UL;
  uint  ptype   = 0U;
  int   cres    = 0;

  while( (cres = fd_slow_coalesce_next( &cit, &pkt_off, &pkt_sz, &ptype )) > 0 ) {
    uchar * pkt = ctx->buffer + pkt_off;

    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      quic_rx_1rtt( ctx, quic_conn_query( ctx, FD_LOAD( ulong, pkt + 1UL ) ), sl->src_ip4, sl->src_port, pkt, pkt_sz );
      continue;
    }

    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      quic_rx_hs_pkt( ctx, sl, pkt, pkt_sz );
      continue;
    }

    /* Drop Retry, 0-RTT, and Initial packets coalesced behind a Handshake
       packet so they cannot bypass the Initial queue. */
    fd_slow_long_pkt_t ipkt;
    if( FD_UNLIKELY( ptype != FD_SLOW_PKT_INITIAL || sl->tier != FD_SLOW_QOS_TIER_INITIAL ||
                     !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) ) {
      FD_MCNT_INC( QUIC, PKT_DROPPED_HEADER_INVALID, 1UL );
      continue;
    }
    if( ipkt.token_len ) FD_MCNT_INC( QUIC, INITIAL_RX_RETRIED, 1UL );
    else                 FD_MCNT_INC( QUIC, INITIAL_RX_INITIAL, 1UL );

    fd_tpu_conn_t * tpu_conn = quic_initial_conn( ctx, sl, &ipkt );
    if( tpu_conn ) {
      quic_rx_initial_existing( ctx, sl, tpu_conn, &ipkt, pkt, &dgram_credit );
      continue;
    }

    fd_slow_cid_t odcid = {0};
    if( ipkt.token_len ) {
      if( FD_UNLIKELY( !quic_retry_token_check( ctx, sl, &ipkt, pkt, &odcid ) ) ) break;
    } else if( quic_retry_required( ctx ) ) {
      quic_retry_send( ctx, sl, &ipkt );
      break;
    }
    quic_admit_initial_conn( ctx, sl, &ipkt, &odcid, pkt, &dgram_credit );
  }

  if( FD_UNLIKELY( cres < 0 ) ) FD_MCNT_INC( QUIC, PKT_DROPPED_HEADER_INVALID, 1UL );
}

/* Timers *************************************************************/

/* quic_service_timers rotates the Retry secret and handles expired conn
   timers.  Returns the number of timers handled. */

static uint
quic_service_timers( fd_quic_ctx_t * ctx ) {
  long now = ctx->now;
  if( FD_UNLIKELY( now >= ctx->retry->last_rotate_ts + FD_QUIC_RETRY_ROTATE_NS ||
                   fd_slow_retry_needs_rotate( ctx->retry, now ) ) ) {
    fd_slow_retry_secret_t secret;
    fd_slow_retry_secret_gen( &secret, ctx->rng );
    fd_slow_retry_rotate( ctx->retry, &secret, now );
    fd_memzero_explicit( &secret, sizeof(secret) );
  }

  uint               fired = 0U;
  fd_wheel_timer_t * t;
  while( fired < FD_QUIC_TIMER_BUDGET_PER_CALL && (t = fd_wheel_pop_expired( ctx->wheel, now )) != NULL ) {
    fired++;
    fd_tpu_conn_t *  tpu_conn = &ctx->conn_pool[ fd_slow_timer_conn_idx( ctx->wheel, t ) ];
    fd_slow_conn_t * conn     = tpu_conn->conn;

    switch( fd_slow_timer_fired( ctx->wheel, conn, t ) ) {
    case FD_SLOW_TIMER_EXPIRE:
      if( now >= conn->expire_deadline ) {
        if( !quic_conn_is_closing( conn ) ) FD_MCNT_INC( QUIC, CONN_TIMED_OUT, 1UL );
        quic_conn_free( ctx, tpu_conn );
      } else {
        quic_sync_timers( ctx, conn );
      }
      break;
    case FD_SLOW_TIMER_ACK:
      quic_tx_1rtt_ctrl( ctx, tpu_conn );
      quic_sync_timers( ctx, conn );
      break;
    case FD_SLOW_TIMER_PTO_LOSS:
      (void)fd_slow_conn_on_pto( conn, quic_conn_hs( ctx, conn ), ctx->inflight_pool, now );
      if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
        FD_MCNT_INC( QUIC, CONN_TIMED_OUT, 1UL );
        quic_conn_free( ctx, tpu_conn );
      } else {
        quic_conn_flush( ctx, tpu_conn );
      }
      break;
    }
  }
  return fired;
}

/* Stem callbacks *****************************************************/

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
  ctx->now  = fd_clock_tile_now( ctx->clock );
  if( FD_UNLIKELY( quic_service_timers( ctx ) ) ) *charge_busy = 1;
}

static inline void
after_credit( fd_quic_ctx_t *     ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  ctx->stem = stem;

  /* 1-RTT-first scheduling: drain at most one deferred Long Header
     datagram per tick once RX is caught up. */
  if( FD_LIKELY( !stem->caught_up ) ) return;
  fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( ctx->qos );
  if( FD_LIKELY( !sl ) ) return;

  ctx->rx_tick = sl->rx_ts;
  quic_process_lh_dgram( ctx, sl );
  fd_slow_qos_consume_lh( ctx->qos, (uint)sl->tier );
  (void)quic_service_timers( ctx );
  *charge_busy = 1;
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
  ulong closing   = (ulong)ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt;
  ulong active    = (ulong)ctx->evict[ FD_QUIC_EVICT_PROB ].cnt + (ulong)ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt;
  ulong handshake = quic_conn_pool_used( ctx->conn_pool ) - active - closing;
  FD_MGAUGE_SET( QUIC, CONN_USED_HANDSHAKE,     handshake                             );
  FD_MGAUGE_SET( QUIC, CONN_USED_ACTIVE,        active                                );
  FD_MGAUGE_SET( QUIC, CONN_USED_CLOSE_PENDING, closing                               );
  FD_MGAUGE_SET( QUIC, CONN_FREE,               quic_conn_pool_free( ctx->conn_pool ) );
  FD_MGAUGE_SET( QUIC, CONN_CAPACITY,           quic_conn_pool_max ( ctx->conn_pool ) );
  FD_MGAUGE_SET( QUIC, TXN_REASSEMBLY_PENDING,  ctx->reasm_active                     );
  FD_MHIST_COPY( QUIC, INGEST_DELAY_NANOS,      ctx->ingest_delay                     );

  /* Move drop counts out of the QoS queue */
  fd_slow_qos_metrics_t * qos = &ctx->qos->metrics;
  FD_MCNT_INC( QUIC, PKT_DROPPED_UNDERSIZE,           qos->initial_short_drop_cnt           );
  FD_MCNT_INC( QUIC, PKT_DROPPED_OVERSIZE,            qos->oversize_drop_cnt                );
  FD_MCNT_INC( QUIC, PKT_DROPPED_VERSION_UNSUPPORTED, qos->verneg_drop_cnt                  );
  FD_MCNT_INC( QUIC, PKT_DROPPED_HEADER_INVALID,      qos->hdr_invalid_drop_cnt             );
  FD_MCNT_INC( QUIC, PKT_DROPPED_LOAD_SHED,           qos->ring_full_cnt[ 0 ] + qos->ring_full_cnt[ 1 ] );
  *qos = (fd_slow_qos_metrics_t){0};
}

static int
before_frag( fd_quic_ctx_t * ctx,
             ulong           in_idx FD_PARAM_UNUSED,
             ulong           seq    FD_PARAM_UNUSED,
             ulong           sig ) {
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

/* quic_net_hdrs_valid checks the headers of a UDP packet that passed
   fd_ip4_udp_hdr_strip.  ip_sz is the size of the Ethernet payload. */

static inline int
quic_net_hdrs_valid( fd_eth_hdr_t const * eth,
                     fd_ip4_hdr_t const * ip4,
                     fd_udp_hdr_t const * udp,
                     ulong                ip_sz ) {
  ulong tot_len = fd_ushort_bswap( ip4->net_tot_len );
  uchar src_hi  = ip4->saddr_c[ 0 ];
  return eth->net_type == fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) &&
         FD_IP4_GET_VERSION( *ip4 ) == 4U &&
         ip4->protocol == FD_IP4_HDR_PROTOCOL_UDP &&
         fd_ip4_hdr_net_frag_off_is_unfragmented( ip4->net_frag_off ) &&
         tot_len <= ip_sz &&
         tot_len >= (ulong)FD_IP4_GET_LEN( *ip4 ) + (ulong)fd_ushort_bswap( udp->net_len ) &&
         ip4->daddr && udp->net_sport && udp->net_dport &&
         /* Drop bogon source IPs (0.0.0.0/8 and 224.0.0.0/3).  Loopback
            stays allowed for local bench and txn tools. */
         src_hi && (src_hi & 0xe0U) != 0xe0U;
}

/* quic_rx_quic_frame processes the QUIC datagram of a sz byte Ethernet
   frame in ctx->buffer.  1-RTT is processed inline once the
   handshake is done.  Everything else is queued for after_credit. */

static inline void
quic_rx_quic_frame( fd_quic_ctx_t * ctx,
                    ulong           sz ) {
  FD_MCNT_INC( QUIC, PKT_RX, 1UL );
  FD_MCNT_INC( QUIC, PKT_RX_BYTES, sz );

  uchar *        pkt;
  ulong          pkt_sz;
  fd_eth_hdr_t * eth;
  fd_ip4_hdr_t * ip4;
  fd_udp_hdr_t * udp;
  if( FD_UNLIKELY( !fd_ip4_udp_hdr_strip( ctx->buffer, sz, &pkt, &pkt_sz, &eth, &ip4, &udp ) ||
                   !quic_net_hdrs_valid( eth, ip4, udp, sz - sizeof(fd_eth_hdr_t) ) ) ) {
    FD_MCNT_INC( QUIC, PKT_DROPPED_NET_HEADER_INVALID, 1UL );
    return;
  }
  if( FD_UNLIKELY( pkt_sz < FD_SLOW_QOS_1RTT_MIN_SZ ) ) {
    FD_MCNT_INC( QUIC, PKT_DROPPED_UNDERSIZE, 1UL );
    return;
  }

  ushort src_port = fd_ushort_bswap( udp->net_sport );
  uint   tier     = fd_slow_qos_ingest( ctx->qos, ip4->saddr, src_port, ip4->daddr, fd_ushort_bswap( udp->net_dport ),
                                        pkt, pkt_sz, ctx->rx_tick );
  if( FD_UNLIKELY( tier != FD_SLOW_QOS_TIER_1RTT ) ) return;

  /* Clients may send 1-RTT right behind the Handshake packets that
     complete the handshake.  Queue it behind those to keep the order. */
  fd_tpu_conn_t * tpu_conn = quic_conn_query( ctx, FD_LOAD( ulong, pkt + 1UL ) );
  if( FD_UNLIKELY( tpu_conn && tpu_conn->conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) ) {
    fd_slow_qos_push( ctx->qos, FD_SLOW_QOS_TIER_HANDSHAKE, ip4->saddr, src_port, ip4->daddr,
                      fd_ushort_bswap( udp->net_dport ), pkt, pkt_sz, ctx->rx_tick );
    return;
  }
  quic_rx_1rtt( ctx, tpu_conn, ip4->saddr, src_port, pkt, pkt_sz );
}

/* quic_rx_udp_frame publishes the UDP txn of a sz byte Ethernet frame in
   ctx->buffer. */

static inline void
quic_rx_udp_frame( fd_quic_ctx_t * ctx,
                   ulong           sz,
                   ulong           sig ) {
  ulong hdr_sz = fd_disco_netmux_sig_hdr_sz( sig );
  if( FD_UNLIKELY( sz < hdr_sz + FD_TXN_MIN_SERIALIZED_SZ ) ) {
    FD_MCNT_INC( QUIC, UDP_TXN_UNDERSIZE_DROPPED, 1UL );
    return;
  }
  if( FD_UNLIKELY( sz > hdr_sz + FD_TPU_MTU ) ) {
    FD_MCNT_INC( QUIC, UDP_TXN_OVERSIZE_DROPPED, 1UL );
    return;
  }
  quic_publish_fast( ctx, ctx->buffer + hdr_sz, sz - hdr_sz, fd_disco_netmux_sig_ip( sig ), FD_TXN_M_TPU_SOURCE_UDP );
  FD_MCNT_INC( QUIC, TXN_RX_UDP, 1UL );
}

static void
after_frag( fd_quic_ctx_t *     ctx,
            ulong               in_idx FD_PARAM_UNUSED,
            ulong               seq    FD_PARAM_UNUSED,
            ulong               sig,
            ulong               sz,
            ulong               tsorig FD_PARAM_UNUSED,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  ctx->stem    = stem;
  ctx->rx_tick = fd_frag_meta_ts_decomp( tspub, fd_tickcount() );

  /* before_frag only accepts these two */
  if( FD_LIKELY( fd_disco_netmux_sig_proto( sig )==DST_PROTO_TPU_QUIC ) ) quic_rx_quic_frame( ctx, sz );
  else                                                                    quic_rx_udp_frame ( ctx, sz, sig );
}

static void
during_housekeeping( fd_quic_ctx_t * ctx ) {
  long now = ctx->now = fd_clock_tile_now( ctx->clock );
  if( FD_UNLIKELY( now >= fd_clock_tile_recal_next( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  if( FD_UNLIKELY( ctx->keylog_fd >= 0 && now > ctx->keylog_next_flush ) ) {
    int err = fd_io_buffered_ostream_flush( &ctx->keylog_stream );
    if( FD_UNLIKELY( err ) ) {
      FD_LOG_ERR(( "fd_io_buffered_ostream_flush(keylog) failed (%i-%s)", err, fd_io_strerror( err ) ));
    }
    ctx->keylog_next_flush = now + FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS;
  }
}

/* Tile init **********************************************************/

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  fd_quic_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  if( FD_UNLIKELY( topo->objs[ tile->tile_obj_id ].footprint < scratch_footprint( tile ) ) ) {
    FD_LOG_ERR(( "insufficient tile scratch space" ));
  }
  fd_memset( ctx, 0, sizeof(fd_quic_ctx_t) );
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

  /* Warm vDSO clock_gettime before enabling the seccomp sandbox. */
  fd_log_wallclock();
}

static void
quic_tls_cv_sign( void *      signer_ctx,
                  uchar       signature[ FD_ED25519_SIG_SZ ],
                  uchar const payload[ FD_TLS_CV_SIGN_SZ ] ) {
  fd_quic_ctx_t * ctx = signer_ctx;
  fd_ed25519_sign( signature, payload, FD_TLS_CV_SIGN_SZ, ctx->tls_pub_key, ctx->tls_priv_key, ctx->sha512 );
}

/* quic_crypto_init seeds the RNG, creates the first Retry secret, and
   sets up the TLS server with a random identity key. */

static void
quic_crypto_init( fd_quic_ctx_t * ctx ) {
  uchar seed[ FD_CHACHA_KEY_SZ ];
  FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ctx->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) );
  fd_chacha_rng_init( ctx->rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( seed, sizeof(seed) );

  fd_slow_retry_secret_t retry_secret;
  fd_slow_retry_secret_gen( &retry_secret, ctx->rng );
  fd_slow_retry_init( ctx->retry, &retry_secret, ctx->now );
  fd_memzero_explicit( &retry_secret, sizeof(retry_secret) );

  FD_TEST( fd_rng_secure( ctx->tls_priv_key, sizeof(ctx->tls_priv_key) ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ctx->sha512 ) ) );
  fd_ed25519_public_from_private( ctx->tls_pub_key, ctx->tls_priv_key, ctx->sha512 );

  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "solana-tpu" );
  FD_TEST( alpn_sz );

  fd_slow_tls_cfg_t cfg = {
    .rng            = ctx->rng,
    .signer         = { .ctx = ctx, .sign_fn = quic_tls_cv_sign },
    .alpn           = alpn,
    .alpn_sz        = alpn_sz,
    .has_cert       = 1U,
    .keylog_enabled = ctx->keylog_fd >= 0,
  };
  fd_memcpy( cfg.cert_public_key, ctx->tls_pub_key, sizeof(ctx->tls_pub_key) );
  FD_TEST( fd_slow_tls_init( ctx->tls, &cfg ) );
}

/* quic_conns_init creates the conn pool in mem and the eviction lists. */

static void
quic_conns_init( fd_quic_ctx_t * ctx,
                 void *          mem,
                 uint            conn_cnt ) {
  fd_memset( mem, 0, quic_conn_pool_footprint( conn_cnt ) );
  ctx->conn_pool = quic_conn_pool_join( quic_conn_pool_new( mem, conn_cnt ) );
  FD_TEST( ctx->conn_pool );
  for( uint i=0U; i<conn_cnt; i++ ) {
    ctx->conn_pool[ i ].conn->conn_idx = i; /* fixed for the slot's lifetime */
    ctx->conn_pool[ i ].evict_list     = FD_QUIC_EVICT_NONE;
  }
  for( uint e=0U; e<FD_QUIC_EVICT_CNT; e++ ) quic_conn_dlist_join( quic_conn_dlist_new( ctx->evict[ e ].list ) );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( tile->in_cnt==0 ) ) FD_LOG_ERR(( "quic tile has no input links" ));

  if( FD_UNLIKELY( tile->out_cnt!=2UL ||
                   strcmp( topo->links[ tile->out_link_id[ OUT_IDX_VERIFY ] ].name, "quic_verify" ) ||
                   strcmp( topo->links[ tile->out_link_id[ OUT_IDX_NET    ] ].name, "quic_net" ) ) ) {
    FD_LOG_ERR(( "quic tile has none or unexpected output links %lu %s %s",
                 tile->out_cnt, topo->links[ tile->out_link_id[ 0 ] ].name, topo->links[ tile->out_link_id[ 1 ] ].name ));
  }

  fd_topo_link_t const * verify_out = &topo->links[ tile->out_link_id[ OUT_IDX_VERIFY ] ];
  fd_topo_link_t const * net_out    = &topo->links[ tile->out_link_id[ OUT_IDX_NET    ] ];

  ulong out_depth = verify_out->depth;
  FD_TEST( tile->quic.out_depth==out_depth );
  FD_TEST( verify_out->dcache );
  FD_TEST( net_out->dcache );
  FD_TEST( net_out->mtu>=FD_NET_MTU );
  if( FD_UNLIKELY( !tile->quic.ack_delay_millis ) ) FD_LOG_ERR(( "Invalid `ack_delay_millis`: must be greater than zero" ));

  struct quic_tile_limits lim = quic_limits( tile );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_quic_ctx_t *       ctx       = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_quic_ctx_t),        sizeof(fd_quic_ctx_t) );
  void *                conn_mem  = FD_SCRATCH_ALLOC_APPEND( l, quic_conn_pool_align(),        quic_conn_pool_footprint( lim.conn_cnt ) );
  ctx->hs_pool                    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_hs_t),         (ulong)lim.hs_cnt   * sizeof(fd_slow_hs_t)  );
  void *                inf_mem   = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( lim.inflight_page_cnt ) );
  fd_wheel_timer_t *    timers    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_wheel_timer_t),     (ulong)lim.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  fd_slow_cid_entry_t * cid_tbl   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_cid_entry_t),  (ulong)lim.cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  void *                odcid_mem = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_odcid_map_align(),     fd_slow_odcid_map_footprint( lim.odcid_chain_cnt ) );
  void *                ipg_mem   = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_align(),      fd_slow_ip_guard_footprint( lim.hs_cnt ) );
  void *                qos_mem   = FD_SCRATCH_ALLOC_APPEND( l, fd_slow_qos_align(),           fd_slow_qos_footprint( FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT ) );
  void *                reasm_mem = FD_SCRATCH_ALLOC_APPEND( l, fd_tpu_reasm_align(),          fd_tpu_reasm_footprint( out_depth, tile->quic.reasm_cnt ) );
  FD_TEST( (ulong)ctx == (ulong)scratch );

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    if( FD_UNLIKELY( 0!=strcmp( link->name, "net_quic" ) ) ) {
      FD_LOG_ERR(( "unexpected input link %s", link->name ));
    }
    fd_net_rx_bounds_init( &ctx->net_in_bounds[ i ], link->dcache );
  }

  fd_clock_tile_init( ctx->clock );
  ctx->now = fd_clock_tile_now( ctx->clock );

  quic_crypto_init( ctx );
  quic_conns_init( ctx, conn_mem, lim.conn_cnt );
  fd_memset( ctx->hs_pool, 0, (ulong)lim.hs_cnt * sizeof(fd_slow_hs_t) );

  ctx->ack_delay_ns  = tile->quic.ack_delay_millis * (long)1e6;
  ctx->retry_enabled = !!tile->quic.retry;

  fd_memset( timers, 0, (ulong)lim.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  fd_wheel_init( ctx->wheel, timers, ctx->now );

  ctx->inflight_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_mem, lim.inflight_page_cnt ) );
  FD_TEST( ctx->inflight_pool );

  fd_slow_cid_map_init( ctx->cid_map, cid_tbl, lim.cid_tbl_cnt );
  ctx->odcid_map = fd_slow_odcid_map_join( fd_slow_odcid_map_new( odcid_mem, lim.odcid_chain_cnt, fd_chacha_rng_ulong( ctx->rng ) ) );
  FD_TEST( ctx->odcid_map );

  fd_slow_ip_guard_cfg_t ipg_cfg = fd_slow_ip_guard_cfg_default( lim.hs_cnt );
  ulong ipg_k0 = fd_chacha_rng_ulong( ctx->rng );
  ulong ipg_k1 = fd_chacha_rng_ulong( ctx->rng );
  ctx->ip_guard = fd_slow_ip_guard_new( ipg_mem, &ipg_cfg, ipg_k0, ipg_k1 );
  FD_TEST( ctx->ip_guard );

  ctx->qos = fd_slow_qos_new( qos_mem, FD_QUIC_RX_HS_RING_CNT, FD_QUIC_RX_INIT_RING_CNT, 1 /* is_server */ );
  FD_TEST( ctx->qos );

  ctx->reasm = fd_tpu_reasm_join( fd_tpu_reasm_new( reasm_mem, out_depth, tile->quic.reasm_cnt,
                                                    fd_chacha_rng_ulong( ctx->rng ), 0UL /* orig */, verify_out->dcache ) );
  FD_TEST( ctx->reasm );

  ctx->net_out_mem    = topo->workspaces[ topo->objs[ net_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->net_out_chunk0 = fd_dcache_compact_chunk0( ctx->net_out_mem, net_out->dcache );
  ctx->net_out_wmark  = fd_dcache_compact_wmark ( ctx->net_out_mem, net_out->dcache, net_out->mtu );
  ctx->net_out_chunk  = ctx->net_out_chunk0;

  ctx->verify_out_mem = topo->workspaces[ topo->objs[ verify_out->dcache_obj_id ].wksp_id ].wksp;

  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, tile->name );
  ctx->round_robin_id  = tile->kind_id;
  FD_TEST( ctx->round_robin_id<ctx->round_robin_cnt );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  ulong scratch_end = (ulong)scratch + scratch_footprint( tile );
  if( FD_UNLIKELY( scratch_top > scratch_end ) ) {
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - scratch_end, scratch_top, scratch_end ));
  }

  fd_histf_join( fd_metrics_histf_new_ns( ctx->ingest_delay, FD_MHIST_EDGES_NS( QUIC, INGEST_DELAY_NANOS ) ) );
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
  if( ctx->keylog_fd >= 0 )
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
