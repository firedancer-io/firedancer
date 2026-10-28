#define _GNU_SOURCE
#include "fd_circq.h"
#include "fd_event_client.h"
#include "fd_boot_report.h"

#include "../fd_txn_m.h"
#include "../fd_clock_tile.h"
#include "../metrics/fd_metrics.h"
#include "../metrics/fd_metrics_sample.h"
#include "../net/fd_net_tile.h"
#include "../../discof/genesis/fd_genesi_tile.h"
#include "../repair/fd_repair_serde.h"
#include "generated/fd_event_gen.h"
#include "../keyguard/fd_keyload.h"
#include "../keyguard/fd_keyswitch.h"
#include "../topo/fd_topo.h"
#include "../../util/pod/fd_pod_format.h"
#include "../waker/fd_waker.h"
#include "../../waltz/resolv/fd_netdb.h"
#include "../../waltz/http/fd_url.h"
#include "../../ballet/pb/fd_pb_encode.h"

#include "../../ballet/x509/fd_x509_ca_store.h"

#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <linux/futex.h>
#include "generated/fd_event_tile_seccomp.h"

#define GRPC_BUF_MAX (6UL<<20UL) /* 6 MiB */

/* The largest event, compressed in the worst case, has to fit the
   gRPC send buffer. */
FD_STATIC_ASSERT( FD_EVENT_CLIENT_FITS( FD_EVENT_BLOCK_COMPLETED_BUF_MAX, GRPC_BUF_MAX ), event_fits_grpc_tx_buf );

/* Raw state values exported by the metrics (states= enums) */
FD_STATIC_ASSERT( FD_EVENT_CLIENT_STATE_DISCONNECTED==FD_METRICS_ENUM_EVENT_CONN_STATE_V_DISCONNECTED_IDX, metrics_state );
FD_STATIC_ASSERT( FD_EVENT_CLIENT_STATE_CONNECTING==FD_METRICS_ENUM_EVENT_CONN_STATE_V_CONNECTING_IDX, metrics_state );
FD_STATIC_ASSERT( FD_EVENT_CLIENT_STATE_AUTHENTICATING==FD_METRICS_ENUM_EVENT_CONN_STATE_V_AUTHENTICATING_IDX, metrics_state );
FD_STATIC_ASSERT( FD_EVENT_CLIENT_STATE_CONNECTED==FD_METRICS_ENUM_EVENT_CONN_STATE_V_CONNECTED_IDX, metrics_state );
FD_STATIC_ASSERT( FD_EVENT_CLIENT_FITS( FD_EVENT_BOOT_BUF_MAX, GRPC_BUF_MAX ), boot_event_fits_grpc_tx_buf );

/* Event retry queue.  A locked 64 MiB window spills its oldest events
   to the FD_EVENT_SPOOL_FD file (pread/pwritev), dropping oldest only
   once that is full too, so window+spool only bounds how long a
   collector outage is bridged.  A healthy collector keeps the depth far
   below the window, so the file is untouched.  EVENT_MSG_MAX is the
   largest push footprint and sizes the spool read bounce buffer. */
#define EVENT_CIRCQ_SZ (64UL<<20UL)
#define EVENT_MSG_MAX  (FD_EVENT_BLOCK_COMPLETED_BUF_MAX)

#define METRICS_SAMPLE_INTERVAL_SECS (10L)

/* While inputs are busy, the client is still polled this often */
#define EVENT_POLL_INTERVAL_NS (1000000L)

/* The worst-case size of a Txn event:
   - Fixed overhead:
     - nonce                                    15
     - event_id                                 15
     - link_seq                                 15
     - timestamp                                15
     - Event protobuf submessage opener         10
     - Txn protobuf submessage opener           10
     - source_ip                                14
     - source_port                              10
     - protocol                                 10
     - bundle_id                                15
     - bundle_txn_count                         10
     - bundle_commission                        10
     - bundle_commission_pubkey                 42
     - payload tag                               5
     - payload length prefix                     5
     - PB_ENCODER_SLACK                         32
    Total:                                     233

   So the worst-case size is 233 + FD_TPU_MTU.

   TODO: this needs to be auto-generated as this is fragile,
   have the schema generator spit out max sizes for messages. */
#define EVENT_TXN_BUF_MAX (FD_TPU_MTU+233UL)

FD_STATIC_ASSERT( EVENT_TXN_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_BOOT_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( 4096UL<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_SIGNED_VOTE_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_SLOT_CONFIRMED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_ACCDB_COMPACTION_COMPLETED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_ACCDB_PARTITION_ADDED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_BLOCK_EQUIVOCATED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_TXN_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_SNAPSHOT_CREATED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_ADMIN_COMMAND_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_BLOCK_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_REWARD_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_STAKE_DELEGATION_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_ROOTED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_EPOCH_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_VOTE_ACCOUNT_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_ALPENGLOW_VOTE_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_ALPENGLOW_CERT_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_BLOCK_RECEIVED_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( FD_EVENT_REPAIR_REQUEST_BUF_MAX<=EVENT_MSG_MAX, event_msg_max );
FD_STATIC_ASSERT( 2UL*EVENT_MSG_MAX+(1UL<<20)<=EVENT_CIRCQ_SZ, event_window );

#define IN_KIND_SHRED  (0)
#define IN_KIND_DEDUP  (1)
#define IN_KIND_SIGN   (2)
#define IN_KIND_GENESI (3)
#define IN_KIND_IPECHO (4)
#define IN_KIND_EVENT  (5)

union fd_event_tile_in {
  struct {
    fd_wksp_t * mem;
    ulong       mtu;
    ulong       chunk0;
    ulong       wmark;
  };
  fd_net_rx_bounds_t net_rx;
};

typedef union fd_event_tile_in fd_event_tile_in_t;

/* Per event link reassembly state */
struct fd_event_tile_reasm {
  uchar * buf;      /* max_sz bytes, FD_EVENT_GEN_STRUCT_ALIGN aligned */
  ulong   max_sz;
  ulong   sig;      /* sig of the event being assembled */
  ulong   off;      /* bytes assembled so far */
  ulong   next_seq; /* expected seq of the next frag */
  ulong   ev_seq;   /* last event number (extended from tsorig) */
  int     active;
};

typedef struct fd_event_tile_reasm fd_event_tile_reasm_t;

struct fd_event_tile {
  fd_circq_t * circq;
  fd_event_client_t * client;

  fd_topo_t const * topo;

  int tile_shutdown_rendered[ FD_TOPO_MAX_TILES ];

  fd_keyswitch_t * keyswitch;

  ulong   waker_client_idx;
  ulong * waker_fseq;
  long    next_poll_deadline;
  long    next_poll_min;

  ulong boot_id;
  ulong machine_id;
  ulong instance_id;
  ulong seed;

  ulong chunk;

  ushort shred_source_port;
  int    shred_skip; /* repair ping or metadata response, not a shred */
  ulong shred_buf_sz;
  uchar shred_buf[ FD_NET_MTU ];

  int   event_frag_ok;
  ulong event_frag_sz;
  ulong event_frag_ctl;

  uchar identity_pubkey[ 32UL ];

  int use_tls;

  /* CA trust store, loaded in privileged_init and referenced by the
     event client for certificate chain verification. */
  fd_x509_ca_store_t ca_store[1];

  fd_keyguard_client_t keyguard_client[1];
  fd_rng_t rng[1];

  fd_netdb_fds_t netdb_fds[1];

  fd_clock_tile_t clock[1];

  fd_boot_report_t boot_report[1];

  long   metrics_sample_next_nanos;
  ulong  metrics_sample_id;
  ulong  metrics_sample_tile_cnt;

  fd_metrics_sample_schema_t const * sample_schema[ FD_TOPO_MAX_TILES ]; /* NULL: tile not sampled */

  double ns_per_tick;

  int in_kind[ FD_TOPO_MAX_TILE_IN_LINKS ];
  fd_event_tile_in_t in[ FD_TOPO_MAX_TILE_IN_LINKS ];
  fd_event_tile_reasm_t reasm[ FD_TOPO_MAX_TILE_IN_LINKS ];
};

typedef struct fd_event_tile fd_event_tile_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = alignof( fd_event_tile_t );
  a = fd_ulong_max( a, fd_event_client_align() );
  a = fd_ulong_max( a, fd_circq_align() );
  a = fd_ulong_max( a, FD_EVENT_GEN_STRUCT_ALIGN );
  return a;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_event_tile_t), sizeof(fd_event_tile_t)                   );
  l = FD_LAYOUT_APPEND( l, fd_event_client_align(),  fd_event_client_footprint( GRPC_BUF_MAX ) );
  l = FD_LAYOUT_APPEND( l, fd_circq_align(),         fd_circq_spool_footprint( EVENT_CIRCQ_SZ, EVENT_MSG_MAX ) );
  l = FD_LAYOUT_APPEND( l, FD_EVENT_GEN_STRUCT_ALIGN,  tile->event.reasm_sz                      );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
metrics_write( fd_event_tile_t * ctx ) {
  FD_MGAUGE_SET( EVENT, QUEUE_USED, ctx->circq->cnt+ctx->circq->spool_cnt );
  FD_MGAUGE_SET( EVENT, QUEUE_UNSENT_COUNT, fd_circq_unsent_cnt( ctx->circq ) );
  FD_MCNT_SET( EVENT, QUEUE_EVICTED, ctx->circq->metrics.drop_cnt );
  FD_MGAUGE_SET( EVENT, QUEUE_USED_BYTES, fd_circq_bytes_used( ctx->circq ) );
  FD_MGAUGE_SET( EVENT, QUEUE_CAPACITY_BYTES, ctx->circq->size+ctx->circq->spool_cap );

  fd_event_client_metrics_t const * metrics = fd_event_client_metrics( ctx->client );
  FD_MCNT_SET( EVENT, EVENT_TX,      metrics->events_sent );
  FD_MCNT_SET( EVENT, ACK_RX,        metrics->events_acked );
  FD_MGAUGE_SET( EVENT, LAST_ACKED_NONCE, metrics->last_acked_id );
  FD_MCNT_SET( EVENT, STREAM_TX_BYTES,               metrics->bytes_written );
  FD_MCNT_SET( EVENT, STREAM_RX_BYTES,               metrics->bytes_read );
  FD_MCNT_SET( EVENT, AUTH_FAILED,                   metrics->auth_fail_cnt );
  FD_MCNT_SET( EVENT, RESPONSE_MALFORMED_REJECTED,   metrics->invalid_msg_cnt );
  FD_MCNT_SET( EVENT, CONN_ATTEMPTED,                metrics->connect_attempt_cnt );
  FD_MCNT_SET( EVENT, HANDSHAKE_TIMED_OUT,           metrics->handshake_timeout_cnt );
  FD_MCNT_SET( EVENT, CREDIT_STALLED,                metrics->credit_stall_cnt );

  FD_MGAUGE_SET( EVENT, CONN_STATE,        fd_event_client_state( ctx->client ) );
}

static void
metrics_sample_push( fd_event_tile_t *                  ctx,
                     fd_metrics_sample_schema_t const * schema,
                     fd_topo_tile_t const *             tile,
                     ulong                              link_idx,
                     fd_topo_link_t const *             link,
                     ulong const volatile *             area,
                     uint                               reason,
                     ulong                              slot,
                     ulong                              snapct_state,
                     int                                caught_up,
                     long                               now ) {
  ulong   buf_max = schema->buf_max;
  uchar * buffer  = fd_circq_push_back( ctx->circq, 1UL, buf_max );
  FD_TEST( buffer );

  fd_pb_encoder_t encoder[1];
  fd_pb_encoder_init( encoder, buffer, buf_max );

  int ok = 1;
  FD_TEST( ctx->circq->cursor_push_seq );
  ok &= !!fd_pb_push_uint64( encoder, 1U, ctx->circq->cursor_push_seq-1UL );
  ok &= !!fd_pb_push_uint64( encoder, 2U, fd_event_client_id_reserve( ctx->client ) );
  ok &= !!fd_pb_push_uint64( encoder, 3U, 0UL ); /* link_seq */
  ok &= !!fd_pb_push_uint64( encoder, 4U, (ulong)now );

  ok &= !!fd_pb_submsg_open( encoder, 5U ); /* Event */
  ok &= !!fd_pb_submsg_open( encoder, schema->id );
  ok &= !!fd_pb_push_uint64( encoder, FD_METRICS_SAMPLE_F_SAMPLE_ID, ctx->metrics_sample_id );
  ok &= !!fd_pb_push_int32 ( encoder, FD_METRICS_SAMPLE_F_SAMPLE_REASON, (int)reason );
  if( slot ) ok &= !!fd_pb_push_uint64( encoder, FD_METRICS_SAMPLE_F_SAMPLE_SLOT, slot );
  if( snapct_state<FD_METRICS_SAMPLE_SNAPCT_STATE_CNT ) {
    ok &= !!fd_pb_push_int32( encoder, FD_METRICS_SAMPLE_F_SAMPLE_SNAPCT_STATE, (int)fd_metrics_sample_snapct_state[ snapct_state ] );
  }
  if( caught_up ) ok &= !!fd_pb_push_bool( encoder, FD_METRICS_SAMPLE_F_SAMPLE_CAUGHT_UP, 1 );
  ok &= !!fd_pb_push_uint64( encoder, FD_METRICS_SAMPLE_F_SAMPLE_TILE_CNT, ctx->metrics_sample_tile_cnt );
  if( tile->kind_id ) ok &= !!fd_pb_push_uint64( encoder, FD_METRICS_SAMPLE_F_KIND_ID, tile->kind_id );
  if( link_idx!=ULONG_MAX ) {
    ok &= !!fd_pb_push_cstr  ( encoder, FD_METRICS_SAMPLE_F_TILE, tile->name );
    ok &= !!fd_pb_push_cstr  ( encoder, FD_METRICS_SAMPLE_F_LINK, link->name );
    if( link_idx ) ok &= !!fd_pb_push_uint64( encoder, FD_METRICS_SAMPLE_F_LINK_IDX, link_idx );
  }
  ok &= !fd_metrics_sample_encode( encoder, schema, area, ctx->ns_per_tick );
  ok &= !!fd_pb_submsg_close( encoder );
  ok &= !!fd_pb_submsg_close( encoder );
  FD_TEST( ok );
  fd_circq_resize_back( ctx->circq, fd_pb_encoder_out_sz( encoder ) );
}

static void
metrics_sample_sweep( fd_event_tile_t * ctx,
                      uint              reason,
                      ulong             slot,
                      ulong             snapct_state ) {
  fd_topo_t const * topo = ctx->topo;
  long now = fd_clock_tile_now( ctx->clock );

  int caught_up = 0;
  ulong replay_idx = fd_topo_find_tile( topo, "replay", 0UL );
  if( FD_LIKELY( replay_idx!=ULONG_MAX ) ) {
    caught_up = !!FD_VOLATILE_CONST( fd_metrics_tile( topo->tiles[ replay_idx ].metrics )[ MIDX( GAUGE, REPLAY, IS_CAUGHT_UP ) ] );
  }

  ctx->metrics_sample_tile_cnt = 0UL;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) ctx->metrics_sample_tile_cnt += ctx->sample_schema[ i ] && !ctx->tile_shutdown_rendered[ i ];

  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_metrics_sample_schema_t const * schema = ctx->sample_schema[ i ];

    fd_topo_tile_t const * tile = &topo->tiles[ i ];
    ulong state = FD_VOLATILE_CONST( fd_metrics_tile( tile->metrics )[ MIDX( GAUGE, TILE, STATE ) ] );
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( ctx->tile_shutdown_rendered[ i ] ) ) continue;
    if( FD_LIKELY( schema ) ) metrics_sample_push( ctx, schema, tile, ULONG_MAX, NULL, fd_metrics_tile( tile->metrics ), reason, slot, snapct_state, caught_up, now );

    ulong polled_in_idx = 0UL;
    for( ulong k=0UL; k<tile->in_cnt; k++ ) {
      if( FD_UNLIKELY( !tile->in_link_poll[ k ] ) ) continue;
      fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ k ] ];
      metrics_sample_push( ctx, &fd_metrics_sample_link, tile, polled_in_idx, link, fd_metrics_link_in( tile->metrics, polled_in_idx ), reason, slot, snapct_state, caught_up, now );
      polled_in_idx++;
    }

    if( FD_UNLIKELY( state==FD_METRICS_ENUM_TILE_STATE_V_SHUTDOWN_IDX ) ) ctx->tile_shutdown_rendered[ i ] = 1;
  }

  ctx->metrics_sample_id++;
  ctx->next_poll_deadline = 0L;
}

static long
next_deadline( fd_event_tile_t * ctx ) {
  long due = fd_long_min( fd_long_max( ctx->next_poll_deadline, ctx->next_poll_min ), ctx->metrics_sample_next_nanos );
  if( FD_UNLIKELY( due==LONG_MAX ) ) return LONG_MAX;
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, due );
}

static void
before_credit( fd_event_tile_t *   ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  long now = fd_clock_tile_tickcount_to_wallclock( ctx->clock, stem->now );

  if( FD_UNLIKELY( now>=ctx->metrics_sample_next_nanos ) ) {
    ctx->metrics_sample_next_nanos = now + METRICS_SAMPLE_INTERVAL_SECS*(long)1e9;
    metrics_sample_sweep( ctx, FD_METRICS_SAMPLE_REASON_PERIODIC, 0UL, ULONG_MAX );
  }

  if( FD_LIKELY( !stem->caught_up && now<ctx->next_poll_min ) ) return;
  ctx->next_poll_min = now + EVENT_POLL_INTERVAL_NS;

  int fired = fd_fseq_query( ctx->waker_fseq )==1UL;

  if( FD_UNLIKELY( fired | ( now>=ctx->next_poll_deadline ) ) ) {
    if( FD_LIKELY( fired ) ) fd_fseq_update( ctx->waker_fseq, 0UL );
    int busy = 0;
    fd_event_client_poll( ctx->client, now, &busy );
    if( FD_LIKELY( fired ) ) fd_waker_client_rearm( ctx->waker_client_idx );
    *charge_busy = busy;
    ctx->next_poll_deadline = busy ? 0L : fd_event_client_next_deadline( ctx->client, now );
  }
}

static void
during_frag( fd_event_tile_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig,
             ulong             chunk,
             ulong             sz,
             ulong             ctl ) {
  fd_event_tile_in_t const * in = &ctx->in[ in_idx ];
  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_SHRED: {
      uchar const * dcache_entry = fd_net_rx_translate_frag( &ctx->in[ in_idx ].net_rx, chunk, ctl, sz );
      ulong hdr_sz = fd_disco_netmux_sig_hdr_sz( sig );
      FD_TEST( hdr_sz <= sz ); /* Should be ensured by the net tile */
      fd_udp_hdr_t const * udp_hdr = (fd_udp_hdr_t const *)( dcache_entry + hdr_sz - sizeof(fd_udp_hdr_t) );
      ulong dgram_sz = fd_ulong_min( fd_ulong_sat_sub( fd_ushort_bswap( udp_hdr->net_len ), sizeof(fd_udp_hdr_t) ), sz-hdr_sz );
      ctx->shred_skip = fd_disco_netmux_sig_proto( sig )==DST_PROTO_REPAIR && dgram_sz<=FD_REPAIR_RES_DE_MAX;
      if( FD_UNLIKELY( ctx->shred_skip ) ) break;
      ctx->shred_source_port = fd_ushort_bswap( udp_hdr->net_sport );
      // TODO: SHOULD BE RELIABLE. MAKE XDP TILE RELIABLE FIRST.
      fd_memcpy( ctx->shred_buf, dcache_entry+hdr_sz, sz-hdr_sz );
      ctx->shred_buf_sz = sz-hdr_sz;
      break;
    }
    case IN_KIND_DEDUP:
    case IN_KIND_GENESI:
    case IN_KIND_IPECHO:
      if( FD_UNLIKELY( chunk<in->chunk0 || chunk>in->wmark || sz>in->mtu ) )
        FD_LOG_CRIT(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, in->chunk0, in->wmark ));
      ctx->chunk = chunk;
      break;
    case IN_KIND_EVENT: {
      if( FD_UNLIKELY( chunk<in->chunk0 || chunk>in->wmark || sz>in->mtu ) )
        FD_LOG_CRIT(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, in->chunk0, in->wmark ));
      fd_event_tile_reasm_t const * r = &ctx->reasm[ in_idx ];
      ulong event_sz = FD_EVENT_SIG_SZ( sig );
      int   som      = fd_frag_meta_ctl_som( ctl );
      ulong off      = som ? 0UL : r->off;
      /* A non-SOM frag must directly follow the previous one of the same event */
      int ok = event_sz<=r->max_sz && off+sz<=event_sz &&
               ( som || ( r->active && seq==r->next_seq && sig==r->sig ) );
      if( FD_LIKELY( ok ) ) fd_memcpy( r->buf+off, fd_chunk_to_laddr_const( in->mem, chunk ), sz );
      ctx->event_frag_ok  = ok;
      ctx->event_frag_sz  = sz;
      ctx->event_frag_ctl = ctl;
      break;
    }
    default:
      FD_LOG_CRIT(( "unexpected in_kind %d %lu", ctx->in_kind[ in_idx ], in_idx ));
  }
}

static void
after_frag( fd_event_tile_t *   ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)sz; (void)stem;

  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_SHRED: {
      if( FD_UNLIKELY( ctx->shred_skip ) ) break;
      FD_TEST( ctx->shred_buf_sz<=FD_NET_MTU );
      /* TODO: Currently no way to find a tight bound for the buffer
         size here, but 4096 is guaranteed to fit since sz<=FD_NET_MTU.
         Need to have the schema generator spit out max sizes for
         messages. */
      uchar * buffer = fd_circq_push_back( ctx->circq, 1UL, 4096UL );
      FD_TEST( buffer );

      uint ip_addr = fd_disco_netmux_sig_ip( sig );
      uint source_port = ctx->shred_source_port;
      int protocol;
      switch( fd_disco_netmux_sig_proto( sig ) ) {
        case DST_PROTO_SHRED:
          protocol = 1;
          break;
        case DST_PROTO_REPAIR:
          protocol = 2;
          break;
        default:
          // TODO: Leader shreds?
          FD_LOG_ERR(( "unexpected proto %lu in sig %lu", fd_disco_netmux_sig_proto( sig ), sig ));
      }

      ulong event_id = fd_event_client_id_reserve( ctx->client );
      long timestamp_nanos = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub );

      fd_pb_encoder_t encoder[1];
      fd_pb_encoder_init( encoder, buffer, 4096UL );

      FD_TEST( ctx->circq->cursor_push_seq );
      fd_pb_push_uint64( encoder, 1U, ctx->circq->cursor_push_seq-1UL );
      fd_pb_push_uint64( encoder, 2U, event_id );
      fd_pb_push_uint64( encoder, 3U, seq ); /* link_seq */
      fd_pb_push_uint64( encoder, 4U, (ulong)timestamp_nanos );

      fd_pb_submsg_open( encoder, 5U ); /* Event */
      fd_pb_submsg_open( encoder, 2U ); /* Shred */
      fd_pb_push_bytes( encoder, 1U, &ip_addr, 4UL );
      fd_pb_push_uint32( encoder, 2U, source_port );
      fd_pb_push_int32( encoder, 3U, protocol );
      fd_pb_push_bytes( encoder, 4U, ctx->shred_buf, ctx->shred_buf_sz );
      fd_pb_submsg_close( encoder );
      fd_pb_submsg_close( encoder );
      fd_circq_resize_back( ctx->circq, fd_pb_encoder_out_sz( encoder ) );
      break;
    }
    case IN_KIND_DEDUP:
      FD_TEST( sz<=FD_TPU_PARSED_MTU );
      uchar * buffer = fd_circq_push_back( ctx->circq, 1UL, EVENT_TXN_BUF_MAX );
      FD_TEST( buffer );

      fd_txn_m_t * txnm = (fd_txn_m_t *)fd_chunk_to_laddr( ctx->in[ in_idx ].mem, ctx->chunk );
      FD_TEST( txnm->payload_sz<=FD_TPU_MTU );

      int protocol = (int)txnm->source_tpu;
      switch( txnm->source_tpu ) {
        case FD_TXN_M_TPU_SOURCE_QUIC:
        case FD_TXN_M_TPU_SOURCE_UDP:
        case FD_TXN_M_TPU_SOURCE_GOSSIP:
        case FD_TXN_M_TPU_SOURCE_BUNDLE:
          break;
        default:
          FD_LOG_ERR(( "unexpected source_tpu %u", txnm->source_tpu ));
      }

      ulong event_id = fd_event_client_id_reserve( ctx->client );
      long timestamp_nanos = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub );

      fd_pb_encoder_t encoder[1];
      fd_pb_encoder_init( encoder, buffer, EVENT_TXN_BUF_MAX );

      FD_TEST( ctx->circq->cursor_push_seq );
      fd_pb_push_uint64( encoder, 1U, ctx->circq->cursor_push_seq-1UL );
      fd_pb_push_uint64( encoder, 2U, event_id );
      fd_pb_push_uint64( encoder, 3U, seq ); /* link_seq */
      fd_pb_push_uint64( encoder, 4U, (ulong)timestamp_nanos );

      fd_pb_submsg_open( encoder, 5U ); /* Event */
      fd_pb_submsg_open( encoder, 1U ); /* Txn */
      fd_pb_push_bytes( encoder, 1U, &txnm->source_ipv4, 4UL );
      fd_pb_push_uint32( encoder, 2U, 0U ); /* TODO: source port .. */
      fd_pb_push_int32( encoder, 3U, protocol );
      fd_pb_push_uint64( encoder, 4U, txnm->block_engine.bundle_id );
      if( FD_UNLIKELY( txnm->block_engine.bundle_id ) ) {
        fd_pb_push_uint32( encoder, 5U, (uint)txnm->block_engine.bundle_txn_cnt );
        fd_pb_push_uint32( encoder, 6U, txnm->block_engine.commission );
        fd_pb_push_bytes( encoder, 7U, txnm->block_engine.commission_pubkey, 32UL );
      } else {
        fd_pb_push_uint32( encoder, 5U, 0U );
        fd_pb_push_uint32( encoder, 6U, 0U );
        uchar zero_pubkey[32UL] = {0};
        fd_pb_push_bytes( encoder, 7U, zero_pubkey, 32UL );
      }
      fd_pb_push_bytes( encoder, 8U, fd_txn_m_payload( txnm ), txnm->payload_sz );

      fd_pb_submsg_close( encoder );
      fd_pb_submsg_close( encoder );
      fd_circq_resize_back( ctx->circq, fd_pb_encoder_out_sz( encoder ) );

      break;
    case IN_KIND_GENESI: {
      fd_genesis_meta_t const * genesis_meta = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, ctx->chunk );
      fd_event_client_init_genesis( ctx->client, genesis_meta );
      break;
    }
    case IN_KIND_IPECHO:
      FD_TEST( sig && sig<=USHORT_MAX );
      fd_event_client_init_shred_version( ctx->client, (ushort)sig );
      break;
    case IN_KIND_EVENT: {
      fd_event_tile_reasm_t * r = &ctx->reasm[ in_idx ];
      if( FD_UNLIKELY( !ctx->event_frag_ok ) ) { r->active = 0; break; } /* partial event lost */
      if( fd_frag_meta_ctl_som( ctx->event_frag_ctl ) ) { r->active = 1; r->sig = sig; r->off = 0UL; }
      r->off     += ctx->event_frag_sz;
      r->next_seq = fd_seq_inc( seq, 1UL );
      if( !fd_frag_meta_ctl_eom( ctx->event_frag_ctl ) ) break;
      r->active = 0;
      ulong event_sz = FD_EVENT_SIG_SZ( sig );
      if( FD_UNLIKELY( r->off!=event_sz ) ) break;

      ulong ev_seq = ( r->ev_seq & ~(ulong)UINT_MAX ) | (ulong)(uint)tsorig;
      if( FD_UNLIKELY( ev_seq<r->ev_seq ) ) ev_seq += 1UL<<32;
      r->ev_seq = ev_seq;

      ulong event_type = FD_EVENT_SIG_TYPE( sig );
      if( FD_UNLIKELY( event_type==FD_EVENT_TYPE_METRICS_TRIGGER ) ) {
        FD_TEST( event_sz==sizeof(fd_event_metrics_trigger_t) );
        fd_event_metrics_trigger_t const * t = (fd_event_metrics_trigger_t const *)r->buf;
        metrics_sample_sweep( ctx, t->reason, t->slot, t->snapct_state );
        break;
      }
      long timestamp_nanos = fd_clock_tile_tickcomp_to_wallclock( ctx->clock, tspub );
      fd_event_serialize_by_type( event_type, ctx->circq, ctx->client, timestamp_nanos, ev_seq, r->buf, event_sz );
      break;
    }
    default:
      FD_LOG_ERR(( "unexpected in_kind %d", ctx->in_kind[ in_idx ] ));
  }

  ctx->next_poll_deadline = 0L;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_event_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_tile_t),  sizeof(fd_event_tile_t) );
  FD_SCRATCH_ALLOC_APPEND( l, fd_event_client_align(),  fd_event_client_footprint( GRPC_BUF_MAX ) );
  FD_SCRATCH_ALLOC_APPEND( l, fd_circq_align(),         fd_circq_spool_footprint( EVENT_CIRCQ_SZ, EVENT_MSG_MAX ) );
  FD_SCRATCH_ALLOC_APPEND( l, FD_EVENT_GEN_STRUCT_ALIGN,  tile->event.reasm_sz                      );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  if( FD_UNLIKELY( !strcmp( tile->event.identity_key_path, "" ) ) ) FD_LOG_ERR(( "identity_key_path not set" ));
  const uchar * identity_key = fd_keyload_load( tile->event.identity_key_path, /* pubkey only: */ 1 );
  fd_memcpy( ctx->identity_pubkey, identity_key, 32UL );

  FD_TEST( fd_rng_secure( &ctx->seed, 8UL ) );
  FD_TEST( fd_rng_secure( &ctx->instance_id, 8UL ) );

  FD_LOG_INFO(( "event instance_id=%lu", ctx->instance_id ));

#define FD_EVENT_ID_SEED 0x812CAFEBABEFEEE0UL

  char _boot_id[ 36 ];
  int boot_id_fd = open( "/proc/sys/kernel/random/boot_id", O_RDONLY );
  if( FD_UNLIKELY( -1==boot_id_fd ) ) FD_LOG_ERR(( "open(/proc/sys/kernel/random/boot_id) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( 36UL!=read( boot_id_fd, _boot_id, 36UL ) ) ) FD_LOG_ERR(( "read(/proc/sys/kernel/random/boot_id) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( -1==close( boot_id_fd ) ) ) FD_LOG_ERR(( "close(/proc/sys/kernel/random/boot_id) failed (%d-%s)", errno, fd_io_strerror( errno ) ));

  ctx->boot_id = fd_hash( FD_EVENT_ID_SEED, _boot_id, 36UL );

  char _machine_id[ 32 ];
  int machine_id_fd = open( "/etc/machine-id", O_RDONLY );
  if( FD_UNLIKELY( -1==machine_id_fd ) ) FD_LOG_ERR(( "open(/etc/machine-id) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( 32UL!=read( machine_id_fd, _machine_id, 32UL ) ) ) FD_LOG_ERR(( "read(/etc/machine-id) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( -1==close( machine_id_fd ) ) ) FD_LOG_ERR(( "close(/etc/machine-id) failed (%d-%s)", errno, fd_io_strerror( errno ) ));

  ctx->machine_id = fd_hash( FD_EVENT_ID_SEED, _machine_id, 32UL );

  if( FD_UNLIKELY( !fd_netdb_open_fds( ctx->netdb_fds ) ) ) {
    FD_LOG_ERR(( "fd_netdb_open_fds failed" ));
  }

  fd_boot_report_collect( ctx->boot_report, topo, tile );

  /* Detect TLS from the URL scheme */
  fd_url_t url[ 1UL ];
  ushort   port;
  _Bool    is_ssl = 0;
  if( FD_UNLIKELY( fd_url_parse_endpoint( url, tile->event.url, strlen( tile->event.url ), &port, &is_ssl, "[tiles.event.url]" ) ) ) {
    FD_LOG_ERR(( "Could not parse [tiles.event.url]" ));
  }
  ctx->use_tls = is_ssl;

  if( ctx->use_tls ) {
    /* Load system CA certificates.  Must happen here, while the tile can
       still open files.  The TLS config itself lives in the event
       client. */
    long ca_cnt = fd_x509_ca_store_load_system( ctx->ca_store );
    if( FD_UNLIKELY( ca_cnt<0L ) ) FD_LOG_ERR(( "No CA certificate bundle found, cannot verify the event server certificate" ));
  }
}

static int
link_is_event_report( fd_topo_t const * topo,
                      ulong             link_id ) {
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    if( FD_UNLIKELY( topo->tiles[ i ].event_link_id==link_id ) ) return 1;
  }
  return !strcmp( topo->links[ link_id ].name, "replay_diff" );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_event_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_tile_t), sizeof(fd_event_tile_t)                   );
  void * _event_client  = FD_SCRATCH_ALLOC_APPEND( l, fd_event_client_align(),  fd_event_client_footprint( GRPC_BUF_MAX ) );
  void * _circq         = FD_SCRATCH_ALLOC_APPEND( l, fd_circq_align(),         fd_circq_spool_footprint( EVENT_CIRCQ_SZ, EVENT_MSG_MAX ) );
  uchar * reasm_mem     = FD_SCRATCH_ALLOC_APPEND( l, FD_EVENT_GEN_STRUCT_ALIGN, tile->event.reasm_sz                     );
  ulong   reasm_off     = 0UL;

  ulong sign_in_idx  = fd_topo_find_tile_in_link ( topo, tile, "sign_event", tile->kind_id );
  ulong sign_out_idx = fd_topo_find_tile_out_link( topo, tile, "event_sign", tile->kind_id );
  FD_TEST( sign_in_idx!=ULONG_MAX );
  fd_topo_link_t const * sign_in = &topo->links[ tile->in_link_id[ sign_in_idx ] ];
  fd_topo_link_t const * sign_out = &topo->links[ tile->out_link_id[ sign_out_idx ] ];

  fd_sleep_t * sleep = NULL;
  if( FD_UNLIKELY( topo->sleep_obj_id!=ULONG_MAX ) ) {
    sleep = fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) );
    FD_TEST( sleep );
  }

  if( FD_UNLIKELY( !fd_keyguard_client_join( fd_keyguard_client_new( ctx->keyguard_client,
          sign_out->mcache,
          sign_out->dcache,
          sign_in->mcache,
          sign_in->dcache,
          sign_out->mtu,
          sign_in->mtu,
          sleep,
          sign_out->id,
          fd_topo_find_link_consumer( topo, sign_out ) ) ) ) ) {
    FD_LOG_ERR(( "failed to construct keyguard" ));
  }

  FD_TEST( fd_rng_join( fd_rng_new( ctx->rng, 0U, ctx->seed ) ) );

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );

  ctx->circq = fd_circq_join( fd_circq_new( _circq, EVENT_CIRCQ_SZ ) );
  FD_TEST( ctx->circq );
  fd_circq_spool_init( ctx->circq, FD_EVENT_SPOOL_FD, FD_EVENT_SPOOL_SZ, EVENT_MSG_MAX );

  ctx->waker_client_idx = tile->waker_client_idx;
  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  ctx->waker_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->waker_fseq_obj_id ) );
  FD_TEST( ctx->waker_fseq );

  ctx->client = fd_event_client_join( fd_event_client_new( _event_client,
                                                           ctx->keyguard_client,
                                                           ctx->rng,
                                                           ctx->circq,
                                                           FD_WAKER_INNER_FD( ctx->waker_client_idx ),
                                                           2*(1UL<<20UL) /* 2 MiB */,
                                                           tile->event.url,
                                                           ctx->identity_pubkey,
                                                           fd_version_cstr,
                                                           fd_commit_ref_cstr,
                                                           tile->event.action,
                                                           ctx->instance_id,
                                                           ctx->boot_id,
                                                           ctx->machine_id,
                                                           GRPC_BUF_MAX,
                                                           ctx->use_tls,
                                                           ctx->ca_store,
                                                           tile->event.tx_rate_mbps ) );
  FD_TEST( ctx->client );
  ctx->next_poll_deadline = 0L;
  ctx->next_poll_min      = 0L;

  ctx->topo = topo;
  fd_memset( ctx->tile_shutdown_rendered, 0, sizeof(ctx->tile_shutdown_rendered) );

  ctx->metrics_sample_id = 0UL;
  ctx->ns_per_tick = 1.0/fd_tempo_tick_per_ns( NULL );
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    ctx->sample_schema[ i ] = NULL;
    for( fd_metrics_sample_schema_t const * s=fd_metrics_sample_tiles; s->tile; s++ ) {
      if( !strcmp( s->tile, topo->tiles[ i ].name ) ) {
        ctx->sample_schema[ i ] = s;
        break;
      }
    }
    if( FD_LIKELY( ctx->sample_schema[ i ] ) ) continue;

    int skip = 0;
    for( char const * const * t=fd_metrics_sample_skip; *t; t++ ) skip |= !strcmp( *t, topo->tiles[ i ].name );
    if( FD_UNLIKELY( !skip ) ) FD_LOG_WARNING(( "tile %s has no metrics schema, only its in-links are reported", topo->tiles[ i ].name ));
  }

  FD_TEST( tile->in_cnt<=sizeof(ctx->in_kind)/sizeof(ctx->in_kind[0]) );
  int have_genesi = 0;
  int have_ipecho = 0;
  ulong polled_in_idx = 0UL;
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    if( FD_UNLIKELY( !tile->in_link_poll[ i ] ) ) continue;

    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    if( FD_LIKELY( !strcmp( link->name, "net_shred"         ) ) ) {
      fd_net_rx_bounds_init( &ctx->in[ polled_in_idx ].net_rx, link->dcache );
      ctx->in_kind[ polled_in_idx ] = IN_KIND_SHRED;
      polled_in_idx++;
      continue; /* only net_rx needs to be set in this case. */
    }
    else if( FD_LIKELY( !strcmp( link->name, "dedup_resolv" ) ) ) ctx->in_kind[ polled_in_idx ] = IN_KIND_DEDUP;
    else if( FD_LIKELY( !strcmp( link->name, "genesi_out"   ) ) ) { ctx->in_kind[ polled_in_idx ] = IN_KIND_GENESI; have_genesi = 1; }
    else if( FD_LIKELY( !strcmp( link->name, "ipecho_out"   ) ) ) { ctx->in_kind[ polled_in_idx ] = IN_KIND_IPECHO; have_ipecho = 1; }
    else if( FD_LIKELY( link_is_event_report( topo, link->id ) ) ) {
      ctx->in_kind[ polled_in_idx ] = IN_KIND_EVENT;
      ulong max_sz = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.event_max_sz", link->dcache_obj_id );
      FD_TEST( max_sz!=ULONG_MAX && max_sz<=FD_EVENT_GEN_STRUCT_MAX && link->mtu<=FD_EVENT_FRAG_MTU );
      FD_TEST( reasm_off+max_sz<=tile->event.reasm_sz );
      ctx->reasm[ polled_in_idx ] = (fd_event_tile_reasm_t){ .buf = reasm_mem+reasm_off, .max_sz = max_sz, .ev_seq = 0UL };
      reasm_off += fd_ulong_align_up( max_sz, FD_EVENT_GEN_STRUCT_ALIGN );
    }
    else FD_LOG_ERR(( "event tile has unexpected input link %lu %s", i, link->name ));

    ctx->in[ polled_in_idx ].mem = link_wksp->wksp;
    ctx->in[ polled_in_idx ].mtu = link->mtu;
    if( FD_UNLIKELY( ctx->in[ polled_in_idx ].mtu ) ) {
      ctx->in[ polled_in_idx ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ polled_in_idx ].mem, link->dcache );
      ctx->in[ polled_in_idx ].wmark  = fd_dcache_compact_wmark ( ctx->in[ polled_in_idx ].mem, link->dcache, link->mtu );
    } else {
      ctx->in[ polled_in_idx ].chunk0 = 0UL;
      ctx->in[ polled_in_idx ].wmark  = 0UL;
    }
    polled_in_idx++;
  }

  fd_boot_report_publish( ctx->boot_report, topo, ctx->circq, ctx->client );

  if( FD_UNLIKELY( !have_genesi ) ) {
    fd_genesis_meta_t meta[1]; fd_memset( meta, 0, sizeof(meta) );
    fd_memcpy( meta->genesis_hash.uc, tile->event.genesis_hash, 32UL );
    fd_event_client_init_genesis( ctx->client, meta );
  }
  if( FD_UNLIKELY( !have_ipecho ) ) {
    fd_event_client_init_shred_version( ctx->client, tile->event.shred_version );
  }

  fd_clock_tile_init( ctx->clock );
  ctx->metrics_sample_next_nanos = fd_clock_tile_now( ctx->clock ) + METRICS_SAMPLE_INTERVAL_SECS*(long)1e9;

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_event_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  uint epoll_inner_fd = (uint)FD_WAKER_INNER_FD( tile->waker_client_idx );
  uint epoll_outer_fd = (uint)FD_WAKER_OUTER_FD;

  populate_sock_filter_policy_fd_event_tile(
      out_cnt, out,
      (uint)fd_log_private_logfile_fd(),
      (uint)ctx->netdb_fds->etc_hosts,
      (uint)ctx->netdb_fds->etc_resolv_conf,
      epoll_inner_fd,
      epoll_outer_fd,
      (uint)FD_EVENT_SPOOL_FD );
  return sock_filter_policy_fd_event_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_event_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( out_fds_cnt<7UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  if( FD_LIKELY( ctx->netdb_fds->etc_hosts >= 0 ) )
    out_fds[ out_cnt++ ] = ctx->netdb_fds->etc_hosts;
  out_fds[ out_cnt++ ] = ctx->netdb_fds->etc_resolv_conf;
  out_fds[ out_cnt++ ] = FD_WAKER_OUTER_FD;                           /* waker outer epoll fd (rearm) */
  out_fds[ out_cnt++ ] = FD_WAKER_INNER_FD( tile->waker_client_idx ); /* waker inner epoll fd */
  out_fds[ out_cnt++ ] = FD_EVENT_SPOOL_FD;                           /* retry queue spool */
  return out_cnt;
}

static void
during_housekeeping( fd_event_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    FD_LOG_DEBUG(( "keyswitch: switching identity" ));
    memcpy( ctx->identity_pubkey, ctx->keyswitch->bytes, 32UL );
    fd_event_client_set_identity( ctx->client, ctx->identity_pubkey );
    ctx->next_poll_deadline = 0L;
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

#define STEM_BURST (1UL)
#define STEM_LAZY ((long)10e6) /* 10ms */

#define STEM_CALLBACK_CONTEXT_TYPE  fd_event_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_event_tile_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping

#include "../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_event = {
  .name                     = "event",
  .rlimit_file_cnt          = 5UL, /* stderr, logfile, /etc/hosts, /etc/resolv.conf, and socket to the server */
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
  .keep_host_networking     = 1,
  .allow_connect            = 1,
};
