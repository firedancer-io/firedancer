#include "fd_quic_tile.h"
#include "../metrics/fd_metrics.h"
#include "../stem/fd_stem.h"
#include "../topo/fd_topo.h"
#include "fd_tpu.h"
#include "../../waltz/quic/fd_quic_private.h"
#include <linux/futex.h>
#include "generated/quic_seccomp.h"
#include "../../util/io/fd_io.h"
#include "../../util/net/fd_eth.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>

#define OUT_IDX_NET    0
#define OUT_IDX_VERIFY 1 /* first of verify_cnt quic_verify rings */

#define FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS ((long)100e6)

/* fd_quic_tile provides a TPU server tile.

   This tile handles incoming transactions that clients request to be
   included in blocks.  Supported protocols currently include TPU/UDP
   and TPU/QUIC.

   The fd_quic tile acts as a plain old Tango producer.  The tile will
   defragment multi-packet TPU streams coming in from QUIC, such that
   each frag_meta refers to a complete txn.  This requires the dcache
   mtu to be at least that of the largest allowed serialized txn size.

   Each QUIC tile has one quic_verify ring (mcache) per verify tile, all
   on the one tpu_reasm dcache, and publishes each txn to the next ring
   round robin.  A verify tile reads only its own rings.

   QUIC tiles don't service network devices directly, but rely on net
   tiles to send and receive packets.  An arbitrary number of QUIC tiles
   can be run.  Each UDP flow must stick to one QUIC tile. */

static inline fd_quic_limits_t
quic_limits( fd_topo_tile_t const * tile ) {
  fd_quic_limits_t limits = {
    .conn_cnt      = tile->quic.max_concurrent_connections,
    .handshake_cnt = tile->quic.max_concurrent_handshakes,

    /* fd_quic will not issue nor use any new connection IDs after
       completing a handshake.  Connection migration is not supported
       either. */
    .conn_id_cnt                 = FD_QUIC_MIN_CONN_ID_CNT,
    .inflight_frame_cnt          = 16UL * tile->quic.max_concurrent_connections, /* rx only: handshake/close/ping/flow-control frames */
    .min_inflight_frame_cnt_conn = 8UL
  };
  if( FD_UNLIKELY( !fd_quic_footprint( &limits ) ) ) {
    FD_LOG_ERR(( "Invalid QUIC limits in config" ));
  }
  return limits;
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return fd_ulong_max( alignof(fd_quic_ctx_t), fd_quic_align() );
}

static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong out_depth  = tile->quic.out_depth;
  ulong verify_cnt = tile->out_cnt-OUT_IDX_VERIFY;
  ulong reasm_max  = tile->quic.reasm_cnt;

  fd_quic_limits_t limits = quic_limits( tile ); /* May FD_LOG_ERR */
  ulong            l      = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_quic_ctx_t ), sizeof( fd_quic_ctx_t )                                    );
  l = FD_LAYOUT_APPEND( l, fd_quic_align(),          fd_quic_footprint( &limits )                               );
  l = FD_LAYOUT_APPEND( l, fd_tpu_reasm_align(),     fd_tpu_reasm_footprint( out_depth, verify_cnt, reasm_max ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

/* verify_advance completes a publish to the current verify ring and
   moves on to the next one. */

static inline void
verify_advance( fd_quic_ctx_t * ctx ) {
  fd_stem_advance( ctx->stem, OUT_IDX_VERIFY+ctx->verify_ring );
  ctx->verify_ring = fd_ulong_if( ctx->verify_ring+1UL==ctx->verify_cnt, 0UL, ctx->verify_ring+1UL );
}

/* reasm_evict_tail updates metrics for the reassembly about to be
   evicted by the next fd_tpu_reasm_{prepare,publish_fast}.  Must be
   called before every such call. */

static void
reasm_evict_tail( fd_quic_ctx_t * ctx ) {
  /* Was the reasm buffer we evicted busy? */
  fd_tpu_reasm_slot_t * victim      = fd_tpu_reasm_peek_tail( ctx->reasm );
  int                   victim_busy = victim->k.state == FD_TPU_REASM_STATE_BUSY;
  if( FD_LIKELY( !victim_busy ) ) return;

  /* If so, does the connection it refers to still exist?
     (Or was the buffer previously abandoned by means of conn close) */
  fd_quic_state_t * state         = fd_quic_get_state( ctx->quic );
  uint              victim_cidx   = fd_quic_conn_uid_idx( victim->k.conn_uid );
  uint              victim_gen    = fd_quic_conn_uid_gen( victim->k.conn_uid );
  fd_quic_conn_t *  victim_conn   = fd_quic_conn_at_idx( state, victim_cidx );
  uint victim_exists = (victim_conn->conn_gen == victim_gen) &
                       (victim_conn->state == FD_QUIC_CONN_STATE_ACTIVE); /* in [0,1] */
  victim_conn->srx->rx_streams_active -= victim_exists;
  ctx->metrics.reasm_overrun          += victim_exists;
  ctx->metrics.reasm_active           -= victim_exists;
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

  long                tspub    = ctx->now;
  fd_tpu_reasm_t *    reasm    = ctx->reasm;
  fd_stem_context_t * stem     = ctx->stem;
  ulong               ring     = ctx->verify_ring;
  fd_frag_meta_t *    mcache   = stem->mcaches[ OUT_IDX_VERIFY+ring ];
  void *              base     = ctx->verify_out_mem;
  ulong               seq      = stem->seqs[ OUT_IDX_VERIFY+ring ];

  reasm_evict_tail( ctx );
  int err = fd_tpu_reasm_publish_fast( reasm, packet, packet_sz, ring, mcache, base, seq, tspub, ipv4, FD_TXN_M_TPU_SOURCE_UDP );
  if( FD_LIKELY( err==FD_TPU_REASM_SUCCESS ) ) {
    verify_advance( ctx );
    ctx->metrics.txns_received_udp++;
  }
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

  /* Publishes to mcache via callbacks */
  long now = fd_clock_tile_now( ctx->clock );
  ctx->now = now;
  *charge_busy = fd_quic_service( ctx->quic, now );
}

static inline long
next_deadline( fd_quic_ctx_t * ctx ) {
  long next = fd_quic_get_next_wakeup( ctx->quic );
  return next==LONG_MAX ? LONG_MAX : fd_clock_tile_wallclock_to_tickcount( ctx->clock, next );
}

static inline void
metrics_write( fd_quic_ctx_t * ctx ) {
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

  FD_MCNT_SET(   QUIC, PKT_RX,           ctx->quic->metrics.net_rx_pkt_cnt );
  FD_MCNT_SET(   QUIC, PKT_RX_BYTES,     ctx->quic->metrics.net_rx_byte_cnt+sizeof(fd_eth_hdr_t)*ctx->quic->metrics.net_rx_pkt_cnt );
  FD_MCNT_SET(   QUIC, PKT_TX,           ctx->quic->metrics.net_tx_pkt_cnt );
  FD_MCNT_SET(   QUIC, PKT_TX_BYTES,     ctx->quic->metrics.net_tx_byte_cnt+sizeof(fd_eth_hdr_t)*ctx->quic->metrics.net_tx_pkt_cnt );
  FD_MCNT_SET(   QUIC, RETRY_PKT_TX,     ctx->quic->metrics.retry_tx_cnt );
  FD_MGAUGE_ENUM_COPY( QUIC, CONN_USED, (ctx->quic->metrics.conn_state_cnt+1) ); /* skip FD_QUIC_CONN_STATE_INVALID (free slots) */
  FD_MGAUGE_SET( QUIC, CONN_FREE,     ctx->quic->limits.conn_cnt-ctx->quic->metrics.conn_alloc_cnt );
  FD_MGAUGE_SET( QUIC, CONN_CAPACITY, ctx->quic->limits.conn_cnt );
  FD_MCNT_SET(   QUIC, CONN_CREATED,  ctx->quic->metrics.conn_created_cnt );
  FD_MCNT_SET(   QUIC, CONN_CLOSED,   ctx->quic->metrics.conn_closed_cnt );
  FD_MCNT_SET(   QUIC, CONN_ABORTED,  ctx->quic->metrics.conn_aborted_cnt );
  FD_MCNT_SET(   QUIC, CONN_TIMED_OUT, ctx->quic->metrics.conn_timeout_cnt );
  FD_MCNT_SET(   QUIC, CONN_RETRIED, ctx->quic->metrics.conn_retry_cnt );

  FD_MCNT_SET(   QUIC, CONN_NO_SLOT_REJECTED, ctx->quic->metrics.conn_err_no_slots_cnt );
  FD_MCNT_SET(   QUIC, CONN_RETRY_REJECTED,   ctx->quic->metrics.conn_err_retry_fail_cnt );
  FD_MCNT_SET(   QUIC, CONN_RETRY_EXPIRED_REJECTED, ctx->quic->metrics.conn_err_retry_expired_cnt );

  FD_MCNT_ENUM_COPY( QUIC, PKT_DECRYPT_FAILED,  ctx->quic->metrics.pkt_decrypt_fail_cnt );
  FD_MCNT_ENUM_COPY( QUIC, PKT_NO_KEY_DROPPED,  ctx->quic->metrics.pkt_no_key_cnt );
  FD_MCNT_ENUM_COPY( QUIC, PKT_NO_CONN_DROPPED, ctx->quic->metrics.pkt_no_conn_cnt );
  ulong pkt_drop[ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_UNDERSIZE_IDX            ] = ctx->quic->metrics.pkt_undersz_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_OVERSIZE_IDX             ] = ctx->quic->metrics.pkt_oversz_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_SRC_IP_MISMATCH_IDX      ] = ctx->quic->metrics.pkt_wrong_src_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HEADER_INVALID_IDX       ] = ctx->quic->metrics.pkt_quic_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_NET_HEADER_INVALID_IDX   ] = ctx->quic->metrics.pkt_net_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_VERSION_UNSUPPORTED_IDX  ] = ctx->quic->metrics.pkt_verneg_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_DUPLICATE_IDX            ] = ctx->quic->metrics.pkt_dup_cnt,
  };
  FD_MCNT_ENUM_COPY( QUIC, PKT_DROPPED, pkt_drop );
  FD_MCNT_ENUM_COPY( QUIC, PKT_META_ACQUIRE_ATTEMPTED,        ctx->quic->metrics.frame_tx_alloc_cnt );
  FD_MCNT_ENUM_COPY( QUIC, PKT_RETRANSMITTED,   ctx->quic->metrics.pkt_retransmissions_cnt );
  FD_MCNT_ENUM_COPY( QUIC, INITIAL_PKT_RX, ctx->quic->metrics.initial_token_len_cnt );

  FD_MCNT_SET(   QUIC, HANDSHAKE_CREATED,            ctx->quic->metrics.hs_created_cnt );
  FD_MCNT_SET(   QUIC, HANDSHAKE_POOL_FULL_REJECTED, ctx->quic->metrics.hs_err_alloc_fail_cnt );
  FD_MCNT_SET(   QUIC, HANDSHAKE_EVICTED,            ctx->quic->metrics.hs_evicted_cnt );

  FD_MCNT_SET(  QUIC, STREAM_RX,       ctx->quic->metrics.stream_rx_event_cnt );
  FD_MCNT_SET(  QUIC, STREAM_RX_BYTES, ctx->quic->metrics.stream_rx_byte_cnt );

  FD_MCNT_ENUM_COPY( QUIC, FRAME_RX,  ctx->quic->metrics.frame_rx_cnt );
  FD_MCNT_SET      ( QUIC, FRAME_PARSE_FAILED, ctx->quic->metrics.frame_rx_err_cnt );

  FD_MCNT_ENUM_COPY( QUIC, PKT_ACK_PROCESSED, ctx->quic->metrics.ack_tx );

  FD_MHIST_COPY( QUIC, SERVICE_DURATION_NANOS, ctx->quic->metrics.service_duration );
  FD_MHIST_COPY( QUIC, PKT_RX_DURATION_NANOS, ctx->quic->metrics.receive_duration );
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
  (void)stem;

  ulong proto = fd_disco_netmux_sig_proto( sig );

  if( FD_LIKELY( proto==DST_PROTO_TPU_QUIC ) ) {
    if( FD_UNLIKELY( sz<sizeof(fd_eth_hdr_t) ) ) FD_LOG_ERR(( "QUIC packet too small" ));
    uchar * ip_pkt = ctx->buffer + sizeof(fd_eth_hdr_t);
    ulong   ip_sz  = sz - sizeof(fd_eth_hdr_t);

    fd_quic_t * quic = ctx->quic;
    fd_quic_process_packet( quic, ip_pkt, ip_sz, ctx->now );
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
quic_conn_final( fd_quic_conn_t * conn,
                 void *           quic_ctx ) {
  fd_quic_ctx_t * ctx = quic_ctx;
  long abandon_cnt = fd_long_max( conn->srx->rx_streams_active, 0L );
  ctx->metrics.reasm_active    -= abandon_cnt;
  ctx->metrics.reasm_abandoned += (ulong)abandon_cnt;
}

static int
quic_stream_rx( fd_quic_conn_t * conn,
                ulong            stream_id,
                ulong            offset,
                uchar const *    data,
                ulong            data_sz,
                int              fin ) {

  fd_quic_t *         quic     = conn->quic;
  fd_quic_ctx_t *     ctx      = quic->cb.quic_ctx;
  long                tspub    = ctx->now;
  fd_tpu_reasm_t *    reasm    = ctx->reasm;
  ulong               conn_uid = fd_quic_conn_uid( conn );
  fd_stem_context_t * stem     = ctx->stem;
  ulong               ring     = ctx->verify_ring;
  fd_frag_meta_t *    mcache   = stem->mcaches[ OUT_IDX_VERIFY+ring ];
  void *              base     = ctx->verify_out_mem;
  ulong               seq      = stem->seqs[ OUT_IDX_VERIFY+ring ];

  int oversz = offset+data_sz > FD_TPU_MTU;

  if( offset==0UL && fin && !conn->srx->rx_streams_active ) {
    /* Fast path */
    if( FD_UNLIKELY( data_sz<FD_TXN_MIN_SERIALIZED_SZ ) ) {
      ctx->metrics.quic_txn_too_small++;
      return FD_QUIC_SUCCESS; /* drop */
    }
    if( FD_UNLIKELY( oversz ) ) {
      ctx->metrics.quic_txn_too_large++;
      return FD_QUIC_SUCCESS; /* drop */
    }
    reasm_evict_tail( ctx );
    int err = fd_tpu_reasm_publish_fast( reasm, data, data_sz, ring, mcache, base, seq, tspub, conn->peer->ip_addr, FD_TXN_M_TPU_SOURCE_QUIC );
    if( FD_LIKELY( err==FD_TPU_REASM_SUCCESS ) ) {
      verify_advance( ctx );
      ctx->metrics.txns_received_quic_fast++;
    }
    return FD_QUIC_SUCCESS;
  }

  if( data_sz==0UL && !fin ) return FD_QUIC_SUCCESS; /* noop */

  fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_query( reasm, conn_uid, stream_id );

  if( !slot ) { /* start a new reassembly */
    if( offset>0 ) {
      ctx->metrics.frag_gap_cnt++;
      return FD_QUIC_SUCCESS;
    }
    if( data_sz==0 ) return FD_QUIC_SUCCESS; /* ignore empty */
    if( FD_UNLIKELY( !conn->called_conn_new ) ) return FD_QUIC_FAILED;
    if( FD_UNLIKELY( oversz ) ) {
      ctx->metrics.quic_txn_too_large++;
      return FD_QUIC_SUCCESS; /* drop */
    }

    reasm_evict_tail( ctx );
    slot = fd_tpu_reasm_prepare( reasm, conn_uid, stream_id, tspub ); /* infallible */
    ctx->metrics.reasm_started++;
    ctx->metrics.reasm_active++;
    conn->srx->rx_streams_active++;
  } else if( slot->k.state != FD_TPU_REASM_STATE_BUSY ) {
    ctx->metrics.frag_dup_cnt++;
    return FD_QUIC_SUCCESS;
  }

  int reasm_res = fd_tpu_reasm_frag( reasm, slot, data, data_sz, offset );
  if( FD_UNLIKELY( reasm_res != FD_TPU_REASM_SUCCESS ) ) {
    int is_gap    = reasm_res==FD_TPU_REASM_ERR_SKIP;
    int is_oversz = reasm_res==FD_TPU_REASM_ERR_SZ;
    ctx->metrics.frag_gap_cnt       += (ulong)is_gap;
    ctx->metrics.quic_txn_too_large += (ulong)is_oversz;
    ctx->metrics.reasm_active       -= is_oversz;
    conn->srx->rx_streams_active    -= is_oversz;
    return is_gap ? FD_QUIC_FAILED : FD_QUIC_SUCCESS;
  }
  ctx->metrics.frag_ok_cnt++;

  if( fin ) {
    if( FD_UNLIKELY( slot->k.sz < FD_TXN_MIN_SERIALIZED_SZ ) ) {
      ctx->metrics.quic_txn_too_small++;
      fd_tpu_reasm_cancel( reasm, slot );
      ctx->metrics.reasm_active--;
      conn->srx->rx_streams_active--;
      return FD_QUIC_SUCCESS; /* ignore */
    }
    int pub_err = fd_tpu_reasm_publish( reasm, slot, ring, mcache, base, seq, tspub, conn->peer->ip_addr, FD_TXN_M_TPU_SOURCE_QUIC );
    if( FD_UNLIKELY( pub_err!=FD_TPU_REASM_SUCCESS ) ) return FD_QUIC_SUCCESS; /* unreachable */
    ulong * rcv_cnt = (offset==0UL && fin) ? &ctx->metrics.txns_received_quic_fast : &ctx->metrics.txns_received_quic_frag;
    (*rcv_cnt)++;
    ctx->metrics.reasm_active--;
    conn->srx->rx_streams_active--;

    verify_advance( ctx );
  }

  return FD_QUIC_SUCCESS;
}

/* fd_quic sends only from crypt_scratch. */
FD_STATIC_ASSERT( sizeof(fd_eth_hdr_t)+sizeof(((fd_quic_state_t *)0)->crypt_scratch)<=FD_QUIC_NET_MTU, quic_net_mtu );
FD_STATIC_ASSERT( FD_QUIC_NET_MTU<=FD_NET_MTU,                                                           quic_net_mtu );

static int
quic_tx_aio_send( void *                    _ctx,
                  fd_aio_pkt_info_t const * batch,
                  ulong                     batch_cnt,
                  ulong *                   opt_batch_idx,
                  int                       flush ) {
  (void)flush;

  fd_quic_ctx_t * ctx = _ctx;

  for( ulong i=0; i<batch_cnt; i++ ) {
    if( FD_UNLIKELY( batch[ i ].buf_sz<FD_NETMUX_SIG_MIN_HDR_SZ ) ) continue;

    uint const ip_dst = FD_LOAD( uint, batch[ i ].buf+offsetof( fd_ip4_hdr_t, daddr_c ) );
    uchar * packet_l2 = fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk );
    uchar * packet_l3 = packet_l2 + sizeof(fd_eth_hdr_t);
    memset( packet_l2, 0, 12 );
    FD_STORE( ushort, packet_l2+offsetof( fd_eth_hdr_t, net_type ), fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
    fd_memcpy( packet_l3, batch[ i ].buf, batch[ i ].buf_sz );
    ulong sz_l2 = sizeof(fd_eth_hdr_t) + batch[ i ].buf_sz;

    /* send packets are just round-robined by sequence number, so for now
       just indicate where they came from so they don't bounce back */
    ulong sig = fd_disco_netmux_sig( ip_dst, 0U, ip_dst, DST_PROTO_OUTGOING, FD_NETMUX_SIG_MIN_HDR_SZ );

    ulong chunk = ctx->net_out_chunk;
    ulong ctl   = fd_frag_meta_ctl( 0UL, 1, 1, 0 );
    fd_stem_publish( ctx->stem, OUT_IDX_NET, sig, chunk, sz_l2, ctl, 0L, 0L );

    ctx->net_out_chunk = fd_dcache_compact_next( chunk, FD_QUIC_NET_MTU, ctx->net_out_chunk0, ctx->net_out_wmark );
  }

  if( FD_LIKELY( opt_batch_idx ) ) {
    *opt_batch_idx = batch_cnt;
  }

  return FD_AIO_SUCCESS;
}

static void
quic_tls_keylog( void *       _ctx,
                 char const * line ) {
  fd_quic_ctx_t *            ctx = _ctx;
  fd_io_buffered_ostream_t * os  = &ctx->keylog_stream;

  /* Lazily flush ostream */
  ulong line_sz = strlen( line )+1;
  ulong peek_sz = fd_io_buffered_ostream_peek_sz( os );
  if( FD_UNLIKELY( peek_sz<line_sz ) ) {
    int err = fd_io_buffered_ostream_flush( os );
    if( FD_UNLIKELY( err ) ) {
      FD_LOG_ERR(( "fd_io_buffered_ostream_flush(keylog) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    peek_sz = fd_io_buffered_ostream_peek_sz( os );
  }
  if( FD_UNLIKELY( peek_sz<line_sz ) ) {
    FD_LOG_ERR(( "keylog buffer too small (buf_sz=%lu, line_sz=%lu)", peek_sz, line_sz ));
  }

  /* Append line */
  char * cur = fd_io_buffered_ostream_peek( os );
  cur = fd_cstr_append_text( cur, line, strlen( line ) );
  cur = fd_cstr_append_char( cur, '\n' );
  fd_io_buffered_ostream_seek( os, line_sz );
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
        FD_LOG_ERR(( "fd_io_buffered_ostream_flush(keylog) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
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

  /* The fd_quic implementation calls fd_log_wallclock() internally
     which itself calls clock_gettime() which on most kernels is not a
     real syscall but a virtual one in the process via. the vDSO.

     The first time this virtual call is made to the vDSO it does an
     mmap(2) of some shared memory into userspace, which cannot
     happen while sandboxed so we need to ensure that initialization
     happens here. */

  fd_log_wallclock();
}

static void
quic_tls_cv_sign( void *      signer_ctx,
                  uchar       signature[ static FD_ED25519_SIG_SZ ],
                  uchar const payload[ static FD_TLS_CV_SIGN_SZ ] ) {
  fd_quic_ctx_t * ctx = signer_ctx;
  fd_sha512_t * sha512 = fd_sha512_join( ctx->sha512 );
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

  if( FD_UNLIKELY( tile->out_cnt<=OUT_IDX_VERIFY ||
                   strcmp( topo->links[ tile->out_link_id[ OUT_IDX_NET ] ].name, "quic_net" ) ) )
    FD_LOG_ERR(( "quic tile has none or unexpected output links %lu %s",
                 tile->out_cnt, topo->links[ tile->out_link_id[ 0 ] ].name ));

  /* The verify rings all expose slots of one tpu_reasm dcache */
  ulong                  out_depth  = tile->quic.out_depth;
  ulong                  verify_cnt = tile->out_cnt-OUT_IDX_VERIFY;
  fd_topo_link_t const * verify_out = &topo->links[ tile->out_link_id[ OUT_IDX_VERIFY ] ];
  for( ulong i=OUT_IDX_VERIFY; i<tile->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    if( FD_UNLIKELY( strcmp( link->name, "quic_verify" ) ) ) FD_LOG_ERR(( "unexpected output link %s", link->name ));
    if( FD_UNLIKELY( link->depth!=out_depth ) )
      FD_LOG_ERR(( "tile->quic.out_depth (%lu) does not match quic_verify link depth (%lu)", out_depth, link->depth ));
    if( FD_UNLIKELY( link->dcache_obj_id!=verify_out->dcache_obj_id ) ) FD_LOG_ERR(( "quic_verify links do not share a dcache" ));
  }

  void * txn_dcache = verify_out->dcache;
  if( FD_UNLIKELY( !txn_dcache ) ) FD_LOG_ERR(( "Missing output dcache" ));

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_quic_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_quic_ctx_t ), sizeof( fd_quic_ctx_t ) );
  FD_TEST( (ulong)ctx==(ulong)scratch );

  for( ulong i=0; i<tile->in_cnt; i++ ) {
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

  fd_aio_t * quic_tx_aio = fd_aio_join( fd_aio_new( ctx->quic_tx_aio, ctx, quic_tx_aio_send ) );
  if( FD_UNLIKELY( !quic_tx_aio ) ) FD_LOG_ERR(( "fd_aio_join failed" ));

  fd_quic_limits_t limits = quic_limits( tile );
  fd_quic_t * quic = fd_quic_join( fd_quic_new( FD_SCRATCH_ALLOC_APPEND( l, fd_quic_align(), fd_quic_footprint( &limits ) ), &limits ) );
  if( FD_UNLIKELY( !quic ) ) FD_LOG_ERR(( "fd_quic_new failed" ));

  ulong  orig      = 0UL; /* fd_tango origin ID */
  ulong  reasm_max = tile->quic.reasm_cnt;
  void * reasm_mem = FD_SCRATCH_ALLOC_APPEND( l, fd_tpu_reasm_align(), fd_tpu_reasm_footprint( out_depth, verify_cnt, reasm_max ) );
  ctx->reasm       = fd_tpu_reasm_join( fd_tpu_reasm_new( reasm_mem, out_depth, verify_cnt, reasm_max, ctx->reasm_seed, orig, txn_dcache ) );
  if( FD_UNLIKELY( !ctx->reasm ) ) FD_LOG_ERR(( "fd_tpu_reasm_new failed" ));

  if( FD_UNLIKELY( tile->quic.ack_delay_millis == 0 ) ) {
    FD_LOG_ERR(( "Invalid `ack_delay_millis`: must be greater than zero" ));
  }
  if( FD_UNLIKELY( tile->quic.ack_delay_millis >= tile->quic.idle_timeout_millis ) ) {
    FD_LOG_ERR(( "Invalid `ack_delay_millis`: must be lower than `idle_timeout_millis`" ));
  }

  quic->config.role                       = FD_QUIC_ROLE_SERVER;
  quic->config.idle_timeout               = tile->quic.idle_timeout_millis * (long)1e6;
  quic->config.ack_delay                  = tile->quic.ack_delay_millis    * (long)1e6;
  quic->config.initial_rx_max_stream_data = FD_TXN_MTU;
  quic->config.retry                      = tile->quic.retry;
  fd_memcpy( quic->config.identity_public_key, ctx->tls_pub_key, ED25519_PUB_KEY_SZ );

  quic->config.sign         = quic_tls_cv_sign;
  quic->config.sign_ctx     = ctx;

  quic->cb.conn_final       = quic_conn_final;
  quic->cb.stream_rx        = quic_stream_rx;
  quic->cb.quic_ctx         = ctx;
  if( ctx->keylog_fd>=0 ) {
    quic->cb.tls_keylog = quic_tls_keylog;
    ctx->keylog_next_flush = fd_log_wallclock() + FD_QUIC_KEYLOG_FLUSH_INTERVAL_NS;
  }

  fd_quic_set_aio_net_tx( quic, quic_tx_aio );
  if( FD_UNLIKELY( !fd_quic_init( quic ) ) ) FD_LOG_ERR(( "fd_quic_init failed" ));

  fd_topo_link_t const * net_out = &topo->links[ tile->out_link_id[ OUT_IDX_NET ] ];
  FD_TEST( net_out->mtu>=FD_QUIC_NET_MTU );

  ctx->net_out_mem    = topo->workspaces[ topo->objs[ net_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->net_out_chunk0 = fd_dcache_compact_chunk0( ctx->net_out_mem, net_out->dcache );
  ctx->net_out_wmark  = fd_dcache_compact_wmark ( ctx->net_out_mem, net_out->dcache, net_out->mtu );
  ctx->net_out_chunk  = ctx->net_out_chunk0;

  ctx->verify_out_mem = topo->workspaces[ topo->objs[ verify_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->verify_cnt     = verify_cnt;
  ctx->verify_ring    = 0UL;

  ctx->quic = quic;

  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, tile->name );
  ctx->round_robin_id  = tile->kind_id;
  if( FD_UNLIKELY( ctx->round_robin_id >= ctx->round_robin_cnt ) ) {
    FD_LOG_ERR(( "invalid round robin configuration" ));
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  /* Call new/join here rather than in fd_quic so min/max can differ across uses */
  fd_histf_join( fd_metrics_histf_new_ns( ctx->quic->metrics.service_duration, FD_MHIST_EDGES_NS( QUIC, SERVICE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->quic->metrics.receive_duration, FD_MHIST_EDGES_NS( QUIC, PKT_RX_DURATION_NANOS ) ) );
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
