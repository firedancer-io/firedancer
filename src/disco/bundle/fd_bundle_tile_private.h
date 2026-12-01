#ifndef HEADER_fd_src_disco_bundle_fd_bundle_tile_private_h
#define HEADER_fd_src_disco_bundle_fd_bundle_tile_private_h

#include "fd_bundle_auth.h"
#include "fd_bundle_tile.h"
#include "fd_keepalive.h"
#include "../fd_clock_tile.h"
#include "../tiles.h"
#include "../metrics/generated/fd_metrics_enums.h"
#include "../stem/fd_stem.h"
#include "../keyguard/fd_keyswitch.h"
#include "../keyguard/fd_keyguard_client.h"
#include "../../waltz/grpc/fd_grpc_client.h"
#include "../../waltz/http/fd_url.h"
#include "../../waltz/resolv/fd_netdb.h"
#include "../../waltz/fd_rtt_est.h"
#include "../../ballet/pb/fd_pb_tokenize.h"
#include "../../util/hist/fd_histf.h"

#define FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE (5UL)

#include "../../waltz/tlsrec/fd_tlsrec.h"
#include "../../ballet/x509/fd_x509_ca_store.h"
#include "../../ballet/x509/fd_x509_verify.h"

struct fd_bundle_out_ctx {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
};

typedef struct fd_bundle_out_ctx fd_bundle_out_ctx_t;

/* fd_bundle_metrics_t contains private metric counters.  These get
   published to fd_metrics periodically. */

struct fd_bundle_metrics {
  ulong txn_received_cnt;
  ulong bundle_received_cnt;
  ulong packet_received_cnt;
  ulong proto_received_bytes;
  ulong ping_ack_cnt;

  ulong decode_fail_cnt;
  ulong transport_fail_cnt;
  ulong missing_builder_info_fail_cnt;
  ulong backpressure_drop_cnt;
  ulong result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_CNT ];

  fd_histf_t msg_rx_delay[1];
};

typedef struct fd_bundle_metrics fd_bundle_metrics_t;

typedef struct fd_bundle_tile fd_bundle_tile_t;

/* fd_bundle_builder_t is the block builder whose tips the validator
   cranks for a bundle, and when to next ask the server for it. */

struct fd_bundle_builder {
  uchar pubkey[ 32 ];
  uchar commission; /* in [0,100] (percent) */
  uchar avail;      /* known (potentially stale)? */
  uchar wait;       /* request in flight? */
  long  next;       /* when the next request is due */
};

typedef struct fd_bundle_builder fd_bundle_builder_t;

/* Execution feedback is keyed by the local submission ID, not by a
   transaction signature or a provider's (session-local) request ID. */

#define FD_BUNDLE_RESULT_MAX (4096UL) /* power of 2 */

struct fd_bundle_result {
  union {
    ulong seq; /* BAM batch seq_id */
    struct {
      ulong slot;
      uchar graph_uuid[ 16 ];
      uchar key       [ 32 ]; /* 16B sig prefix or 32B bundle id */
      ulong graph_rx_at;      /* wallclock ns when graph arrived */
      uchar is_bundle;        /* 1 if bundle node, 0 if loose txn */
    } gravity;
  };
  ulong bundle_id;                                      /* 0 if unused */
  uint  cus    [ FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE ]; /* consumed CUs */
  int   txn_err[ FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE ]; /* FD_RUNTIME_TXN_ERR_*, 0 if it succeeded */
  uchar txn_cnt;
  uchar executed;                                       /* bit i set once transaction i executed */
  uchar landed;                                         /* bit i set if transaction i landed in the block */
};

typedef struct fd_bundle_result fd_bundle_result_t;

#define FD_BUNDLE_GRAVITY_RX_BUF_SZ (8UL<<20)
#define FD_BUNDLE_GRAVITY_TX_BUF_SZ (2UL<<20)

#define FD_BUNDLE_GRAVITY_STATE_INIT         (0)
#define FD_BUNDLE_GRAVITY_STATE_AWAIT_HELLO  (1)
#define FD_BUNDLE_GRAVITY_STATE_AWAIT_ACCEPT (2)
#define FD_BUNDLE_GRAVITY_STATE_READY        (3)

/* fd_bundle_sock_t manages one non-blocking TCP connection, its DNS
   resolution, waker epoll registration, and error backoff. */

struct fd_bundle_sock {
  char   server_fqdn[ FD_FQDN_BUF_MAX ]; /* cstr */
  ulong  server_fqdn_len;
  ushort server_tcp_port;
  uint   server_ip4_addr; /* last DNS lookup result */

  int  fd;
  uint connected       : 1;
  uint in_epoll        : 1;
  uint epoll_out_armed : 1;
  long conn_deadline;

  uint backoff_iter;
  long backoff_until;
  long backoff_reset;
};

typedef struct fd_bundle_sock fd_bundle_sock_t;

/* fd_bundle_grpc_t layers native TLS, an fd_grpc_client, and HTTP/2
   PING keepalive/RTT over an fd_bundle_sock_t. */

struct fd_bundle_grpc {
  fd_bundle_tile_t * ctx;
  fd_bundle_sock_t   sock;

  uint   is_ssl      : 1;
  uint   defer_reset : 1;
  char   server_sni[ FD_SNI_BUF_MAX ]; /* cstr */
  ulong  server_sni_len;

  /* Native TLS, configured with this server's SNI */
  fd_tls_t         tls[1];
  fd_tlsrec_conn_t tls_conn[1];

  /* Keepalive via HTTP/2 PINGs (randomized) */
  fd_keepalive_t    keepalive[1];
  fd_rtt_estimate_t rtt[1];

  /* gRPC client */
  void *                   grpc_client_mem;
  fd_grpc_client_t *       grpc_client;
  fd_grpc_client_metrics_t grpc_metrics[1];
};

typedef struct fd_bundle_grpc fd_bundle_grpc_t;

/* fd_bundle_client_t is a single-connection Jito block engine client.
   Its gRPC client's app_ctx is the client itself. */

struct fd_bundle_client {
  fd_bundle_grpc_t    grpc;
  fd_bundle_auther_t  auther;
  fd_bundle_builder_t builder; /* refreshed every 5 minutes */

  uchar packet_subscription_live : 1;
  uchar packet_subscription_wait : 1;
  uchar bundle_subscription_live : 1;
  uchar bundle_subscription_wait : 1;
  uchar pause_subs               : 1; /* skip packet/bundle subs while Gravity is active */
};

typedef struct fd_bundle_client fd_bundle_client_t;

/* fd_harmonic_client_t is a single-connection Harmonic block builder
   client (SubscribePackets, SubscribeBundles2, SubscribeBlocks2,
   SetStrategy, SubmitLeaderWindowInfo, GetBlockEngineEndpoints). */

struct fd_harmonic_client {
  fd_bundle_grpc_t    grpc;
  fd_bundle_auther_t  auther;
  fd_bundle_builder_t builder;

  int   strategy; /* FD_BUNDLE_STRATEGY_*, kept across reconnects */
  uchar packets_live   : 1;
  uchar packets_wait   : 1;
  uchar bundles_live   : 1;
  uchar bundles_wait   : 1;
  uchar blocks_live    : 1;
  uchar blocks_wait    : 1;
  uchar strategy_set   : 1;
  uchar strategy_wait  : 1;
  uchar endpoints_sent : 1;
  uchar leader_pending : 1;
  uchar block_lost     : 1;

  fd_bundle_shred_dests_t shreds; /* kept across reconnects */
};

typedef struct fd_harmonic_client fd_harmonic_client_t;

/* fd_relayer_client_t is a single-connection Harmonic relayer client
   (relayer.Relayer/{SubscribePackets,GetTpuConfigs}). */

struct fd_relayer_client {
  fd_bundle_grpc_t   grpc;
  fd_bundle_auther_t auther;

  uchar packets_live : 1;
  uchar packets_wait : 1;
  uchar tpu_avail    : 1;
  uchar tpu_wait     : 1;
  long  tpu_next;

  fd_bundle_tpu_t tpu; /* kept across reconnects */
};

typedef struct fd_relayer_client fd_relayer_client_t;

#define FD_BUNDLE_BAM_REPORT_MAX (256UL)

struct fd_bam_report {
  uchar msg[ 256 ]; /* serialized multiple_atomic_txn_batch_result */
  ulong msg_sz;
};

typedef struct fd_bam_report fd_bam_report_t;

/* fd_bam_client_t is a single-connection Jito BAM block builder client
   (GetAuthChallenge, InitSchedulerStream, GetBuilderConfig). */

struct fd_bam_client {
  fd_bundle_grpc_t    grpc;
  fd_bundle_builder_t builder;

  fd_grpc_h2_stream_t * stream;              /* InitSchedulerStream, NULL until opened */
  uchar                 challenge_wait  : 1; /* GetAuthChallenge in flight */
  uchar                 stream_accepted : 1; /* the node sent a message on the stream */
  uchar                 pong_pending    : 1;
  uchar                 heartbeat_seen  : 1; /* a BuilderHeartBeat arrived on this stream */
  uchar                 leader_pending  : 1;
  uint                  pong_id;
  long                  heartbeat_next;      /* next ValidatorHeartBeat */
  long                  heartbeat_rx;        /* last BuilderHeartBeat, or stream open */
  char                  challenge[ 128 ];    /* cstr, empty if none */

  fd_bam_report_t reports[ FD_BUNDLE_BAM_REPORT_MAX ]; /* completed reports for this stream */
  ulong           report_head;
  ulong           report_cnt;

  fd_bundle_tpu_t         tpu;    /* kept across reconnects */
  fd_bundle_shred_dests_t shreds; /* kept across reconnects */
};

typedef struct fd_bam_client fd_bam_client_t;

/* fd_gravity_client_t is a single-connection Gattaca/GBX (Gravity) raw
   TCP block builder client.  Uses fd_bundle_sock_t directly (no TLS,
   HTTP/2, gRPC, or Jito auther). */

struct fd_gravity_client {
  fd_bundle_tile_t * ctx;
  fd_bundle_sock_t   sock;
  void *             raw_mem; /* FD_BUNDLE_GRAVITY_RX_BUF_SZ + TX_BUF_SZ */
  uchar              defer_reset    : 1;
  uchar              leader_pending : 1;
  uchar              state;         /* FD_BUNDLE_GRAVITY_STATE_* */
  ulong              rx_used;
  ulong              tx_off;
  ulong              tx_used;
  long               last_rx;       /* last frame received, or connect time */
  long               progress_next; /* next periodic Progress */
  ulong              ready_slot;    /* last slot ReadyForTips was sent for */

  fd_bundle_tpu_t         tpu;    /* kept across reconnects */
  fd_bundle_shred_dests_t shreds; /* kept across reconnects */
};

typedef struct fd_gravity_client fd_gravity_client_t;

/* fd_bundle_tile_t is the context object provided to callbacks from
   stem, and owns shared tile resources and client instances. */

struct fd_bundle_tile {
  /* Key switch */
  fd_keyswitch_t * keyswitch;

  /* Key guard */
  fd_keyguard_client_t keyguard_client[1];

  int keylog_fd;

  /* Native TLS, shared by all clients */
  fd_chacha_rng_t    tls_rng[1];
  fd_x509_ca_store_t ca_store[1];

  /* Resolver */
  fd_netdb_fds_t netdb_fds[1];

  /* Shared transport config */
  int   so_rcvbuf;
  long  keepalive_interval;
  ulong grpc_buf_max;
  ulong map_seed;
  long  cached_ts;

  ulong   waker_client_idx;
  ulong * waker_fseq;
  long    next_step_deadline;

  /* Validator identity, copied into each auther on init and keyswitch */
  uchar identity_pubkey[ 32 ];

  /* Client instances (NULL unless configured) */
  fd_bundle_client_t   * jito;
  fd_harmonic_client_t * harmonic;
  fd_relayer_client_t  * relayer;
  fd_bam_client_t      * bam;
  fd_gravity_client_t  * gravity;

  /* Bundle state */
  ulong bundle_seq;

  fd_rng_t rng[1];

  /* Stem publish */
  fd_stem_context_t *       stem;
  fd_bundle_out_ctx_t       verify_out;
  fd_bundle_out_ctx_t       plugin_out;

  /* In-flight submissions, indexed by bundle_id % FD_BUNDLE_RESULT_MAX.
     NULL for providers that do not report execution results. */
  fd_bundle_result_t * results;

  /* App metrics */
  fd_bundle_metrics_t metrics;

  /* 1 while the block builder client is healthy, 0 otherwise, for pack.
     NULL if the topology has none. */
  ulong * active_fseq;

  /* tpu_advertised is the last TPU published to gossip, from a healthy
     client that offers one (zero for ours), tpu_dirty is set until it is. */
  fd_bundle_tpu_t     tpu_advertised;
  uchar               tpu_dirty;
  fd_bundle_out_ctx_t tpu_out;

  /* shreds_forwarded is the last shred receivers published to the shred
     tiles, from a healthy conn that offers any (empty for none),
     shred_dirty is set until published.  shred_out.mem is non-NULL if
     the topology has the bundle_shred link. */
  fd_bundle_shred_dests_t shreds_forwarded;
  uchar                   shred_dirty;
  fd_bundle_out_ctx_t     shred_out;

  /* Check engine light */
  uchar bundle_status_check;  /* recheck the named engine on the next output credit */
  uchar bundle_status_plugin; /* last state published for that engine, UCHAR_MAX if none */
  uchar bundle_status_logged;
  long  last_bundle_status_log_nanos;

  ulong next_leader_slot; /* from replay became leader and next leader messages, or ULONG_MAX */
  ulong reset_slot;       /* from replay became leader and next leader messages, or ULONG_MAX */
  int   sleep_mode;       /* 1 means sleeping, 0 means connecting/connected */
  long  sleep_check_ns;   /* next wallclock time to re-evaluate sleeping */

  /* Leader state from pack, slot==ULONG_MAX until the first leader slot */
  fd_pack_leader_state_t leader_state[1];
  fd_pack_leader_state_t leader_state_staged[1];

  fd_clock_tile_t clock[1]; /* fast wallclock-ns source for fd_bundle_now */
  int   halt_signing;     /* 1 means signing is halted, 0 means signing is not halted */

  /* Staged values from during_frag, committed in after_frag */
  ulong next_leader_slot_staged;
  ulong reset_slot_staged;
  struct {
    ulong bundle_id;
    uint  txn_idx;
    uint  flags;
    uint  cus;
  } execle_txn_staged;

  int has_replay_in;
  struct {
    int         kind;
    fd_wksp_t * mem;
    ulong       chunk0;
    ulong       wmark;
  } in[ 64 ];
};

/* Define 'request_ctx' IDs to identify different types of gRPC calls */

#define FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets            4
#define FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles            5
#define FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo      6
#define FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints     7
#define FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks             8
#define FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy                 9
#define FD_BUNDLE_CLIENT_REQ_Bundle_SubmitLeaderWindowInfo      10
#define FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets           11
#define FD_BUNDLE_CLIENT_REQ_Relayer_GetTpuConfigs              12
#define FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge               13
#define FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream            14
#define FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig               15

FD_PROTOTYPES_BEGIN

/* fd_bundle_now returns wallclock nanoseconds from the tile's
   fd_clock.  Backed by a weak symbol, allowing tests to override the
   clock source. */

long
fd_bundle_now( fd_bundle_tile_t const * ctx );

/* Shared TCP + epoll transport helpers (fd_bundle_client.c) */

int
fd_bundle_sock_resolve_ip4( char const * host,
                            uint *       out_ip4 );

void
fd_bundle_sock_backoff( fd_bundle_sock_t * sock,
                        fd_bundle_tile_t * ctx,
                        long               now );

FD_FN_PURE static inline int
fd_bundle_sock_should_stall( fd_bundle_sock_t const * sock,
                             long                     now ) {
  return now < sock->backoff_until;
}

void
fd_bundle_sock_reset( fd_bundle_sock_t * sock,
                      fd_bundle_tile_t * ctx );

void
fd_bundle_sock_epoll_out( fd_bundle_sock_t * sock,
                          fd_bundle_tile_t * ctx,
                          int                want );

int
fd_bundle_sock_step_connect( fd_bundle_sock_t * sock,
                             fd_bundle_tile_t * ctx,
                             char const *       scheme,
                             char const *       label,
                             ulong              label_len,
                             int *              charge_busy );

/* Shared gRPC + TLS transport helpers (fd_bundle_client.c) */

void
fd_bundle_grpc_reset( fd_bundle_grpc_t * grpc );

int
fd_bundle_grpc_io( fd_bundle_grpc_t * grpc,
                   int *              charge_busy );

int
fd_bundle_grpc_flush( fd_bundle_grpc_t * grpc );

long
fd_bundle_grpc_next_deadline( fd_bundle_grpc_t const * grpc,
                              long                     now,
                              long                     session_deadline );

int
fd_bundle_grpc_status( fd_bundle_grpc_t const * grpc );

FD_FN_PURE static inline int
fd_bundle_grpc_may_request( fd_bundle_grpc_t const * grpc,
                            long                     now ) {
  return !fd_grpc_client_request_is_blocked( grpc->grpc_client ) && !fd_bundle_sock_should_stall( &grpc->sock, now );
}

long
fd_bundle_grpc_ping_deadline( fd_bundle_grpc_t const * grpc );

void
fd_bundle_grpc_send_ping( fd_bundle_grpc_t * grpc );

fd_grpc_h2_stream_t *
fd_bundle_grpc_start_req( fd_bundle_grpc_t * grpc,
                          ulong              id,
                          char const *       path,
                          void const *       msg,
                          ulong              msg_sz,
                          char const *       token,
                          ulong              token_sz,
                          int                is_streaming,
                          int                deadline_kind );

void fd_bundle_grpc_on_conn_dead( fd_bundle_grpc_t * grpc, uint h2_err, int closed_by );
void fd_bundle_grpc_on_ping_ack ( fd_bundle_grpc_t * grpc );

/* Shared Jito/Harmonic/Relayer protobuf decoders (fd_bundle_client.c) */

void fd_bundle_handle_bundle_batch    ( fd_bundle_tile_t * ctx, fd_bundle_builder_t const * builder, uint default_ip4, fd_pb_inbuf_t in, ulong cr_reserve );
void fd_bundle_handle_packet_batch    ( fd_bundle_tile_t * ctx, fd_pb_inbuf_t in, uint batch_field, ulong cr_reserve );
void fd_bundle_handle_builder_fee_info( fd_bundle_tile_t * ctx, fd_bundle_builder_t * builder, fd_pb_inbuf_t in );
int  fd_bundle_pb_varint              ( fd_pb_inbuf_t in, uint field_id, ulong *         out );
int  fd_bundle_pb_submsg              ( fd_pb_inbuf_t in, uint field_id, fd_pb_inbuf_t * out );
int  fd_bundle_pb_cstr                ( fd_pb_inbuf_t in, uint field_id, char * out, ulong out_max );
int  fd_bundle_decode_socket          ( fd_pb_inbuf_t in, uint * ip4, ushort * port );

void
fd_bundle_tile_txn_executed( fd_bundle_tile_t * ctx,
                             ulong              bundle_id,
                             uint               txn_idx,
                             uint               flags,
                             uint               cus );

/* Stack-local bundle accumulator shared across protocol decoders. */

struct fd_bundle_batch {
  ulong txn_cnt;     /* transactions seen, including dropped ones */
  uchar atomic;      /* revert-protected bundle (0 for standalone builder txn) */
  uchar max_slot;    /* 0 = exact slot (Harmonic/Gravity), 1 = upper bound (BAM) */
  uchar invalid : 1; /* dropped on publish */
  struct {
    void const * data; /* in the message being decoded */
    ulong        data_sz;
    uint         source_ipv4;
  } txn[ FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE ];
};

typedef struct fd_bundle_batch fd_bundle_batch_t;

void
fd_bundle_batch_push( fd_bundle_batch_t * batch,
                      void const *        txn,
                      ulong               txn_sz,
                      uint                source_ipv4 );

/* Returns the local submission ID, or zero if the batch was not published. */
ulong
fd_bundle_batch_publish( fd_bundle_tile_t *          ctx,
                         fd_bundle_builder_t const * builder,
                         fd_bundle_batch_t const *   batch,
                         ulong                       slot,
                         ulong                       cr_reserve );

fd_bundle_result_t *
fd_bundle_result_alloc( fd_bundle_tile_t * ctx,
                        ulong              bundle_id,
                        ulong              txn_cnt );

void
fd_bundle_results_reset( fd_bundle_tile_t * ctx );

int
fd_bundle_client_set_builder( fd_bundle_tile_t *    ctx,
                              fd_bundle_builder_t * builder,
                              char const *          pubkey,
                              ulong                 commission );

/* fd_bundle_client_grpc_callbacks provides callbacks for Jito's
   grpc_client (app_ctx = fd_bundle_client_t *). */

extern fd_grpc_client_callbacks_t fd_bundle_client_grpc_callbacks;

/* Single-connection Jito client lifecycle */

void
fd_bundle_client_step( fd_bundle_client_t * client,
                       int *                charge_busy );

long
fd_bundle_client_next_deadline( fd_bundle_client_t const * client,
                                long                       now );

int
fd_bundle_client_status( fd_bundle_client_t const * client );

void
fd_bundle_client_reset( fd_bundle_client_t * client );

/* Harmonic & Relayer client lifecycles (fd_bundle_harmonic.c) */

extern fd_grpc_client_callbacks_t fd_harmonic_client_grpc_callbacks;
extern fd_grpc_client_callbacks_t fd_relayer_client_grpc_callbacks;

void fd_harmonic_client_step         ( fd_harmonic_client_t * client, int * charge_busy );
long fd_harmonic_client_next_deadline( fd_harmonic_client_t const * client, long now );
int  fd_harmonic_client_status       ( fd_harmonic_client_t const * client );
void fd_harmonic_client_reset        ( fd_harmonic_client_t * client );
int  fd_harmonic_client_leader_update( fd_harmonic_client_t * client, int new_slot );

void fd_relayer_client_step          ( fd_relayer_client_t * client, int * charge_busy );
long fd_relayer_client_next_deadline ( fd_relayer_client_t const * client, long now );
int  fd_relayer_client_status        ( fd_relayer_client_t const * client );
void fd_relayer_client_reset         ( fd_relayer_client_t * client );

/* BAM client lifecycle (fd_bundle_bam.c) */

extern fd_grpc_client_callbacks_t fd_bam_client_grpc_callbacks;

void fd_bam_client_step         ( fd_bam_client_t * client, int * charge_busy );
long fd_bam_client_next_deadline( fd_bam_client_t const * client, long now );
int  fd_bam_client_status       ( fd_bam_client_t const * client );
void fd_bam_client_reset        ( fd_bam_client_t * client );
void fd_bam_client_report       ( fd_bam_client_t * client, fd_bundle_result_t const * res );

/* Gravity client lifecycle (fd_bundle_gravity.c) */

void fd_gravity_client_step         ( fd_gravity_client_t * client, int * charge_busy );
long fd_gravity_client_next_deadline( fd_gravity_client_t const * client, long now );
int  fd_gravity_client_status       ( fd_gravity_client_t const * client );
void fd_gravity_client_reset        ( fd_gravity_client_t * client );
void fd_gravity_client_report       ( fd_gravity_client_t * client, fd_bundle_result_t const * res );

static inline int
fd_bundle_tile_builder_active( fd_bundle_tile_t const * ctx ) {
  return ( ctx->harmonic && fd_harmonic_client_status( ctx->harmonic )==FD_BUNDLE_STATE_CONNECTED ) ||
         ( ctx->bam      && fd_bam_client_status     ( ctx->bam      )==FD_BUNDLE_STATE_CONNECTED ) ||
         ( ctx->gravity  && fd_gravity_client_status ( ctx->gravity  )==FD_BUNDLE_STATE_CONNECTED );
}

/* Credits non-builder clients must leave free for the active builder. */

static inline ulong
fd_bundle_tile_cr_reserve( fd_bundle_tile_t const * ctx ) {
  return fd_bundle_tile_builder_active( ctx ) ? ctx->stem->depths[ ctx->verify_out.idx ]/2UL : 0UL;
}

/* fd_bundle_tile_* multiplex all active client instances on the tile. */

void
fd_bundle_tile_step( fd_bundle_tile_t * ctx,
                     int *              charge_busy );

long
fd_bundle_tile_next_deadline( fd_bundle_tile_t const * ctx,
                              long                     now );

int
fd_bundle_tile_status( fd_bundle_tile_t const * ctx );

void
fd_bundle_tile_housekeeping( fd_bundle_tile_t * ctx );

/* Jito gRPC callbacks (exposed for unit tests) */

void
fd_bundle_client_grpc_rx_start( void * app_ctx,
                                ulong  request_ctx );

void
fd_bundle_client_grpc_rx_msg( void *       app_ctx,      /* (fd_bundle_client_t *) */
                              void const * protobuf,
                              ulong        protobuf_sz,
                              ulong        request_ctx   /* FD_BUNDLE_CLIENT_REQ_{...} */ );

void
fd_bundle_client_grpc_rx_end( void *                app_ctx,
                              ulong                 request_ctx,
                              fd_grpc_resp_hdrs_t * res );

void
fd_bundle_client_grpc_rx_timeout( void * app_ctx,
                                  ulong  request_ctx,  /* FD_BUNDLE_CLIENT_REQ_{...} */
                                  int    deadline_kind /* FD_GRPC_DEADLINE_{HEADER|RX_END} */ );

/* fd_bundle_request_ctx_cstr returns the gRPC method name for a
   FD_BUNDLE_CLIENT_REQ_* ID.  Returns "unknown" if not recognized. */

FD_FN_CONST char const *
fd_bundle_request_ctx_cstr( ulong request_ctx );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_bundle_fd_bundle_tile_private_h */
