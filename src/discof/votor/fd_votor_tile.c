#define _GNU_SOURCE /* syscall, pwritev2, RENAME_EXCHANGE */
#include "fd_votor_tile.h"
#include <linux/futex.h>
#include "generated/fd_votor_tile_seccomp.h"

#include "../../choreo/votor/fd_cert_serde.h"
#include "../../choreo/votor/fd_votor_pool.h"
#include "../../choreo/votor/fd_vote_history_serde.h"
#include "../../choreo/votor/fd_vote_serde.h"
#include "../../choreo/votor/fd_votor_loop.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../disco/keyguard/fd_keyguard_client.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../../disco/keyguard/fd_keyswitch.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/net/fd_net_tile.h"
#include "../../disco/stem/fd_stem.h"
#include "../../disco/topo/fd_topo.h"
#include "../../disco/fd_clock_tile.h"
#include "../../flamenco/gossip/fd_gossip_message.h"
#include "../../flamenco/leaders/fd_leaders_base.h"
#include "../../flamenco/leaders/fd_multi_epoch_leaders.h"
#include "../../flamenco/stakes/fd_stake_weight.h"
#include "../../util/net/fd_net_headers.h"
#include "../../util/fd_hash32.h"
#include "../../waltz/quic/fd_quic.h"
#include "../../waltz/quic/fd_quic_conn.h"
#include "../../waltz/quic/fd_quic_private.h"
#include "../replay/fd_replay_tile.h"
#include "../restore/utils/fd_wfs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>

#define IN_KIND_EPOCH  (0)
#define IN_KIND_GOSSIP (1)
#define IN_KIND_IPECHO (2)
#define IN_KIND_NET    (3)
#define IN_KIND_REPLAY (4)
#define IN_KIND_SIGN   (5)
#define IN_KIND_FAILOV (6)
#define IN_KIND_VSIGN  (7) /* vote signatures, bls_votor */

#define OUT_IDX_VOTOR (0UL)
#define OUT_IDX_NET   (1UL)

#define QUIC_CLOSE_CODE_INVALID_IDENTITY     (2U) /* agave_votor_transport::error::close_codes::INVALID_IDENTITY */
#define QUIC_CLOSE_CODE_NOT_ADMITTED         (3U) /* agave_votor_transport::error::close_codes::NOT_ADMITTED */
#define QUIC_CLOSE_CODE_BANNED               (4U) /* agave_votor_transport::error::close_codes::BANNED */
#define QUIC_CLOSE_CODE_TOO_MANY_CONNECTIONS (5U) /* agave_votor_transport::error::close_codes::TOO_MANY_CONNECTIONS */

#define QUIC_BAN_TIMEOUT_NS   (10L*1000L*1000L*1000L) /* agave_bls_sigverify::bls_sigverifier::BAN_TIMEOUT */
#define QUIC_K_GRANULARITY_NS (1000000L)              /* 1 ms, RFC 9002 kGranularity, same as FD_QUIC_K_GRANULARITY_NS */

#define QUIC_CLIENT_CONN_BACKOFF_MIN_NS (1L*1000L*1000L*1000L)       /* 1 s */
#define QUIC_CLIENT_CONN_BACKOFF_MAX_NS (1L*1000L*1000L*1000L)       /* 1 s */
#define QUIC_CLIENT_CONN_AHEAD_NS       (10L*1000L*1000L*1000L)      /* connect to peers this long before our first ranked epoch, spreading the handshakes out (Agave admits next-epoch voters from 30000 slots out) */
#define QUIC_CLIENT_CONN_MAX            (FD_VOTOR_VAT_MAX * (3 + 1)) /* one conn to every validator of the prev, curr and next epochs, plus an epoch of evicted conns still closing */

#define QUIC_SERVER_CONN_PER_PEER_MAX (2UL)                                              /* allow up to 2 per peer, in case of failures (zombies, network partition, etc.) */
#define QUIC_SERVER_CONN_MAX          (FD_VOTOR_VAT_MAX * QUIC_SERVER_CONN_PER_PEER_MAX) /* at most FD_VOTOR_VAT_MAX connections */

#define REWARD_VOTE_MAX        (FD_VOTOR_REWARD_SLOT_DELTA+FD_VOTOR_SLOTS_PER_WINDOW) /* voting slot+REWARD_VOTE_MAX needs ParentReady past slot+8's window, deciding slot's reward */
#define REWARD_VOTE_RTT_MIN_NS (10000000L)                                            /* retry a reward vote no sooner than 10ms */
#define REWARD_VOTE_RTT_MAX_NS (200000000L)                                           /* retry a reward vote no later than 200ms */
#define REWARD_VOTE_TX_MAX     (16UL)                                                 /* sends per reward vote: RTT_MIN doubling to RTT_MAX fits 13 before slot+8's footer seals at 200ms slots */
#define REWARD_REPUBLISH_NS    (50000000L)                                            /* republish a reward cert no sooner than 50ms, each publish verifies its aggregates */

#define STANDSTILL_TX_INTERVAL_NS    (50000000L)   /* 20 standstill messages a second, Agave's STANDSTILL_REFRESH_BATCH_SIZE per STANDSTILL_REFRESH_INTERVAL */
#define STANDSTILL_CYCLE_INTERVAL_NS (1000000000L) /* pause between standstill cycles, Agave's STANDSTILL_REFRESH_INTERVAL */

#define VOTE_TOO_NEW (40UL) /* lookahead at most 40 slots from highest ParentReady, Agave's MAX_VOTE_SLOT_DISTANCE_FROM_PARENT_READY */

#define SER_MAX (FD_VOTE_SER_MAX>FD_CERT_SER_MAX ? FD_VOTE_SER_MAX : FD_CERT_SER_MAX)

/* Votes are signed asynchronously over votor_bls / bls_votor, a link
   pair of their own so the blocking keyguard client on votor_sign /
   sign_votor never sees a vote reply.  The sign tile answers in order,
   so requests wait in a ring, and each request sig carries its ring
   sequence above the bits fd_keyguard_ag_vote_sig uses, which the
   reply echoes and is checked against. */

#define VOTE_SIGN_MAX       (128UL) /* outstanding requests, at most the bls link depths */
#define VOTE_SIGN_TAG_SHIFT (40)    /* request sig bits above fd_keyguard_ag_vote_sig's */

struct vote_sign {
  ulong     req_sig;
  uchar     reason;
  fd_vote_t vote;    /* unsigned until the reply */
};
typedef struct vote_sign vote_sign_t;

static fd_quic_limits_t quic_client_limits = {
  .conn_cnt                    = QUIC_CLIENT_CONN_MAX,
  .handshake_cnt               = 1024UL,
  .conn_id_cnt                 = FD_QUIC_MIN_CONN_ID_CNT,
  .inflight_frame_cnt          = 16UL * QUIC_CLIENT_CONN_MAX,
  .min_inflight_frame_cnt_conn = 8UL,
};

static fd_quic_limits_t quic_server_limits = {
  .conn_cnt                    = QUIC_SERVER_CONN_MAX,
  .handshake_cnt               = 1024UL,
  .conn_id_cnt                 = FD_QUIC_MIN_CONN_ID_CNT,
  .inflight_frame_cnt          = 16UL * QUIC_SERVER_CONN_MAX, /* rx only: handshake/close/ping frames */
  .min_inflight_frame_cnt_conn = 8UL,
};

#define CONTACT_INFOS_LG_SLOT_CNT (16) /* FD_CONTACT_INFO_TABLE_SIZE keys, fill ratio 0.5 */
FD_STATIC_ASSERT( (1UL<<CONTACT_INFOS_LG_SLOT_CNT)==2UL*FD_CONTACT_INFO_TABLE_SIZE, contact_infos );

struct contact_info {
  fd_pubkey_t id_key;
  uint        hash;
  uint        ip4;
  ushort      port;
  uchar       removed; /* gossip removed it, kept until its peer is evicted */
};
typedef struct contact_info contact_info_t;

#define MAP_NAME                contact_infos
#define MAP_T                   contact_info_t
#define MAP_KEY                 id_key
#define MAP_KEY_T               fd_pubkey_t
#define MAP_KEY_NULL            ((fd_pubkey_t){ .ul = {0} }) /* no validator identity is the zero pubkey */
#define MAP_KEY_INVAL(k)        (!((k).ul[0]|(k).ul[1]|(k).ul[2]|(k).ul[3]))
#define MAP_KEY_EQUAL(k0,k1)    (!memcmp(&(k0),&(k1),sizeof(fd_pubkey_t)))
#define MAP_KEY_EQUAL_IS_SLOW   1
#define MAP_KEY_HASH(key,seed)  ((uint)fd_hash32((key).uc,(seed)))
#include "../../util/tmpl/fd_map_dynamic.c"

#define PEERS_LG_SLOT_CNT (13) /* Capacity for four epochs of FD_VOTOR_VAT_MAX identities. */
FD_STATIC_ASSERT( (1UL<<PEERS_LG_SLOT_CNT)>=4UL*FD_VOTOR_VAT_MAX, peers );

struct peer {
  fd_pubkey_t      id_key;
  uint             hash;
  ushort           prev_rank;
  ushort           curr_rank;
  ushort           next_rank;
  fd_quic_conn_t * tx_conn;
  fd_quic_conn_t * rx_conn[ QUIC_SERVER_CONN_PER_PEER_MAX ];
  long             ban_ts;
  long             conn_ts;
  long             conn_backoff;
  int              reconn_pending; /* 1 if the peer has an entry in reconn_prq */
};
typedef struct peer peer_t;

#define MAP_NAME                peers
#define MAP_T                   peer_t
#define MAP_KEY                 id_key
#define MAP_KEY_T               fd_pubkey_t
#define MAP_KEY_NULL            ((fd_pubkey_t){ .ul = {0} }) /* no validator identity is the zero pubkey */
#define MAP_KEY_INVAL(k)        (!((k).ul[0]|(k).ul[1]|(k).ul[2]|(k).ul[3]))
#define MAP_KEY_EQUAL(k0,k1)    (!memcmp(&(k0),&(k1),sizeof(fd_pubkey_t)))
#define MAP_KEY_EQUAL_IS_SLOW   1
#define MAP_KEY_HASH(key,seed)  ((uint)fd_hash32((key).uc,(seed)))
#include "../../util/tmpl/fd_map_dynamic.c"

struct reconn {
  long        timeout;
  fd_pubkey_t id_key;
};
typedef struct reconn reconn_t;

#define PRQ_NAME reconn_prq
#define PRQ_T    reconn_t
#include "../../util/tmpl/fd_prq.c"

#define RECONN_MAX (1UL<<PEERS_LG_SLOT_CNT)

/* reward_vote specially tracks that our vote for slot is ACK'd by the
   leader for the reward slot (slot + 8). */

struct reward_vote {
  ulong            slot; /* ULONG_MAX if free */
  long             retry_ts;
  long             backoff;
  ulong            tx_cnt;
  fd_quic_conn_t * conn; /* conn the pkt_nums were sent on */
  ulong            pkt_num[ REWARD_VOTE_TX_MAX ]; /* every send on conn, an ACK of any acks the vote */
  fd_vote_t        vote;
};
typedef struct reward_vote reward_vote_t;

/* reward_cert tracks whether we've obtained a better reward cert for a
   given slot, marking it dirty to be republished. */

struct reward_cert {
  ulong slot; /* ULONG_MAX if free */
  int   dirty;
  long  publish_ts;
};
typedef struct reward_cert reward_cert_t;

#define AUTH_VTR_LG_SLOT_CNT (5) /* identity plus 16 authorized voters, fill ratio 0.53 */

struct auth_vtr_key {
  uchar uc[ FD_BLS_PUB_COMPRESSED_SZ ];
};
typedef struct auth_vtr_key auth_vtr_key_t;

struct auth_vtr {
  auth_vtr_key_t bls_key;   /* derived from the identity or an authorized voter */
  ulong          paths_idx; /* index in authorized voter paths, ULONG_MAX for the identity */
};
typedef struct auth_vtr auth_vtr_t;

#define MAP_NAME              auth_vtr
#define MAP_T                 auth_vtr_t
#define MAP_LG_SLOT_CNT       AUTH_VTR_LG_SLOT_CNT
#define MAP_KEY               bls_key
#define MAP_KEY_T             auth_vtr_key_t
#define MAP_KEY_NULL          ((auth_vtr_key_t){ .uc = {0} }) /* no compressed BLS public key is all zero */
#define MAP_KEY_EQUAL(k0,k1)  (!memcmp(&(k0),&(k1),sizeof(auth_vtr_key_t)))
#define MAP_KEY_INVAL(k)      (MAP_KEY_EQUAL((k),MAP_KEY_NULL))
#define MAP_KEY_EQUAL_IS_SLOW 1
#define MAP_KEY_HASH(key)     ((uint)fd_hash(0UL,&(key),sizeof(auth_vtr_key_t)))
#define MAP_MEMOIZE           0
#include "../../util/tmpl/fd_map.c"

struct sort_voter {
  uchar const * bls;
  uchar const * id;
  ulong         stake;
  fd_bls_pub_t  pub;
  ulong         idx;
  int           dup;
};
typedef struct sort_voter sort_voter_t;

#define SORT_NAME        sort_voter_bls
#define SORT_KEY_T       sort_voter_t
#define SORT_BEFORE(a,b) (memcmp((a).bls,(b).bls,FD_BLS_PUB_COMPRESSED_SZ)<0)
#include "../../util/tmpl/fd_sort.c"

#define SORT_NAME        sort_voter_id
#define SORT_KEY_T       sort_voter_t
#define SORT_BEFORE(a,b) (memcmp((a).id,(b).id,sizeof(fd_pubkey_t))<0)
#include "../../util/tmpl/fd_sort.c"

/* known_key is a validated point from an earlier epoch's ranking, so
   an unchanged key skips decompression and the subgroup check. */

struct known_key {
  uchar const *        bls;
  fd_bls_pub_t const * pub;
};
typedef struct known_key known_key_t;

#define SORT_NAME        sort_known_key
#define SORT_KEY_T       known_key_t
#define SORT_BEFORE(a,b) (memcmp((a).bls,(b).bls,FD_BLS_PUB_COMPRESSED_SZ)<0)
#include "../../util/tmpl/fd_sort.c"

#define SORT_NAME        sort_voter_stake
#define SORT_KEY_T       sort_voter_t
#define SORT_BEFORE(a,b) ((a).stake>(b).stake||((a).stake==(b).stake&&memcmp((a).bls,(b).bls,FD_BLS_PUB_COMPRESSED_SZ)<0))
#include "../../util/tmpl/fd_sort.c"

struct fd_votor_out_ctx {
  ulong  idx;
  void * mem;
  ulong  chunk0;
  ulong  wmark;
  ulong  chunk;
};
typedef struct fd_votor_out_ctx fd_votor_out_ctx_t;

static fd_votor_out_ctx_t
votor_out_link( fd_topo_t const *      topo,
                fd_topo_tile_t const * tile,
                ulong                  out_idx ) {
  fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ out_idx ] ];
  fd_votor_out_ctx_t out = {0};
  out.idx    = out_idx;
  out.mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
  out.chunk0 = fd_dcache_compact_chunk0( out.mem, link->dcache );
  out.wmark  = fd_dcache_compact_wmark ( out.mem, link->dcache, link->mtu );
  out.chunk  = out.chunk0;
  return out;
}

struct fd_votor_tile {

  /* Signing */

  fd_pubkey_t          id_key;
  fd_pubkey_t          id_key_bak;      /* the identity whose .bak is the vote history spare */
  fd_keyswitch_t *     id_keyswitch;
  ulong                keyswitch_state; /* FD_KEYSWITCH_STATE_{...} */
  ulong                replay_in_seq;   /* seq after the last replay_slot frag consumed */
  auth_vtr_t *         auth_vtr;
  ulong                auth_vtr_path_cnt;
  fd_keyswitch_t *     auth_vtr_keyswitch;
  fd_keyguard_client_t keyguard_client[1];

  /* Asynchronous vote signing, see vote_sign_t */

  ulong       vote_sign_max;  /* ring capacity, 0 disables voting */
  ulong       vote_sign_seq;  /* requests sent */
  ulong       vote_sign_cnt;  /* requests awaiting a reply, the oldest at vote_sign_seq-vote_sign_cnt */
  ulong       vote_sign_halt; /* queued votes decided before the identity switch halt, which still go out */
  vote_sign_t vote_sign[ VOTE_SIGN_MAX ];
  uchar       vote_sign_buf[ FD_BLS_SIG_SZ ];
  ulong       vote_sign_out_idx;
  void *      vote_sign_out_mem;
  ulong       vote_sign_out_chunk0;
  ulong       vote_sign_out_wmark;
  ulong       vote_sign_out_chunk;
  ulong       vote_sign_in_chunk0;
  ulong       vote_sign_in_wmark;

  /* Vote history */

  ulong       vote_history_slot;     /* first slot votor may vote in, from the vote history file, 0 if none */
  int         vote_history_bak_full; /* the spare holds id_key_bak's vote history */
  int         vote_history_fd;
  int         vote_history_fd_swp;   /* swap file, atomic rename */
  int         vote_history_fd_bak;   /* spare, the new identity's at a switch */
  int         vote_history_fd_dir;

  /* Initialization */

  int           init;
  fd_block_id_t boot_block_id;
  ulong         slot_max; /* vote pool capacity */

  /* Wait-for-supermajority (see fd_wfs.h). */

  ulong  wfs_slot;
  int    wfs_hash_is_zero;
  ushort wfs_shred_version;
  int    wfs_signalled;  /* latch: REPLAY_SIG_WFS_DONE seen */

  /* Cluster metadata */

  ushort                     shred_version;
  long                       ns_per_slot;
  ulong                      epoch_slot_cnt;
  fd_epoch_info_t *          prev_epoch_info;
  ulong                      prev_epoch_slot;
  fd_epoch_info_t *          curr_epoch_info;
  ulong                      curr_epoch_slot;
  fd_epoch_info_t *          next_epoch_info;
  ulong                      next_epoch_slot;
  fd_multi_epoch_leaders_t * mleaders;
  ulong                      next_leader_slot;
  ulong                      keyswitch_leader_slot;     /* first slot after the window in progress at the last identity switch, 0 at boot */
  ulong                      highest_vote_or_lead_slot; /* voting can be out of order, so track a hi-watermark of every vote votor decided and window it led */
  ulong                      highest_parent_ready_slot;
  ulong                      optimistic_leader_slot;    /* window an OPTIMISTIC_LEADER was sent for, ULONG_MAX none */
  fd_block_id_t              completed_block;           /* block of the last SLOT_COMPLETED, slot ULONG_MAX if none, for after_frag */
  ulong                      highest_certed_final_slot; /* highest slot whose final cert was published paired with its notar cert */
  ulong                      catchup_slot;              /* highest slot past the pool window with a verified cert, 0 if none */
  ulong                      catchup_final_slot;        /* same, for a final or fast-final cert */
  ulong                      catchup_vote_slot;         /* first slot worth a vote or cert while catching up: slot_max behind catchup_slot, or the first whose reward block follows catchup_final_slot */

  /* Alpenglow data structures */

  fd_votor_pool_t * pool;
  fd_votor_loop_t * votor;

  /* Standstill */

  ulong                           standstill_slot; /* the finalized slot when standstill_ts was last reset */
  long                            standstill_ts;   /* LONG_MAX until votor runs, then FD_VOTOR_DELTA_STANDSTILL_NS after standstill_slot changes, then every STANDSTILL_TX_INTERVAL_NS */
  fd_votor_pool_standstill_iter_t standstill_iter[1];

  /* Networking */

  contact_info_t *   contact_infos;
  peer_t *           peers;
  fd_pubkey_t        client_peer_id_keys[ QUIC_CLIENT_CONN_MAX ];
  fd_pubkey_t        server_peer_id_keys[ QUIC_SERVER_CONN_MAX ];
  fd_net_rx_bounds_t net_in_bounds[ 32 ];
  uchar              net_buf[ FD_NET_MTU ];
  fd_quic_t *        quic_client;
  fd_quic_t *        quic_server;
  fd_clock_tile_t    clock[1];
  fd_aio_t           quic_tx_aio[ 1 ];
  ushort             quic_client_listen_port;
  uint               src_ip_addr;
  fd_ip4_udp_hdrs_t  hdr[ 1 ];
  ushort             net_id;
  reconn_t *         reconn_prq;
  ulong              conn_ahead_slot; /* next_epoch_slot we last queued connects ahead of */
  reward_vote_t      reward_votes[ REWARD_VOTE_MAX ];           /* our reward votes awaiting an ACK from the leader for the reward slot.  circ buf indexed by slot%REWARD_VOTE_MAX */
  reward_cert_t      reward_certs[ FD_VOTOR_SLOTS_PER_WINDOW ]; /* reward certs published for our leader window.  circ buf indexed by slot%FD_VOTOR_SLOTS_PER_WINDOW */

  /* Links */

  int in_kind[32];
  struct {
    fd_wksp_t * mem;
  } in[ 32 ];

  void * net_out_mem;
  ulong  net_out_chunk0;
  ulong  net_out_wmark;
  ulong  net_out_chunk;

  void * votor_out_mem;
  ulong  votor_out_chunk0;
  ulong  votor_out_wmark;
  ulong  votor_out_chunk;

  ulong                                        net_tx_cnt;
  struct { ulong chunk; ulong sz; ulong sig; } net_tx[ FD_VOTOR_NET_BURST ];

  fd_stem_context_t * stem; /* for publishing from the quic callbacks */

  /* votor_gui, optional (NULL gui.out.mem when the GUI is disabled).
     Records are batched in gui.rec and published by gui_publish. */

  struct {
    fd_votor_out_ctx_t out;
    ulong              rec_cnt;
    long               rec_ts;  /* fd_clock_tile_now when rec[0] was buffered */
    fd_votor_gui_rec_t rec[ FD_VOTOR_GUI_REC_MAX ];
  } gui;

  /* Scratch */

  struct {
    union {
      fd_vote_t             vote;
      fd_cert_t             cert;
      fd_votor_pool_event_t pool_event;
      fd_block_id_t         repair_event;
    };
    fd_epoch_info_t prev_epoch_info;
    fd_epoch_info_t curr_epoch_info;
    fd_epoch_info_t next_epoch_info;
    uchar           ser[ SER_MAX ];
    fd_bls_set_t    bad[ fd_bls_set_word_cnt ];
    uchar           vote_history[ FD_VOTE_HISTORY_SER_SZ ];
  } scratch;

  /* Metrics */

  struct {
    ulong datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_CNT ];
    ulong vote_rx    [ FD_METRICS_ENUM_VOTE_RX_RESULT_CNT     ];
    ulong cert_rx    [ FD_METRICS_ENUM_CERT_RX_RESULT_CNT     ];
    ulong bls_verify;
    ulong vote_history_write;
    ulong leader_window_superseded;
    ulong cert_tx_unstaked;
  } metrics;

  /* Failover */

  int         failover_enabled;         /* the topology has the failover links */
  int         installed_by_failover;    /* the identity we run came from a failover switch, not boot or set-identity */
  ulong       highest_unsent_slot;      /* highest vote the tile built but did not send, ULONG_MAX none */
  int         failover_hist_adopted;    /* a history, possibly empty, was adopted since the last switch */
  ulong       adopted_tip;              /* tip of the adopted history, ULONG_MAX for an empty one or none */
  int         vote_authority;           /* our rank may be installed, 0 keeps us unranked */
  int         hist_was_truncated;       /* the last export dropped windows, warned once */
  ulong       last_leader_slot;         /* slot of the last LEADER we published, ULONG_MAX before any */
  ulong       adopted_last_leader_slot; /* window of the adopted last LEADER or vote bound, ULONG_MAX when none */
  ulong       last_vote_slot;           /* highest slot we broadcast a vote for, ULONG_MAX before any */
  fd_pubkey_t last_vote_key;            /* the identity that vote went out as */
  ulong       root_slot;                /* replay's root at the last completed slot, ULONG_MAX before any */
  ulong       highest_completed_slot;   /* highest slot replay completed, 0 before any */

  /* Publish a vote history snapshot (votor_hist) that the failover tile forwards to the peer */

  ulong  hist_out_idx; /* votor_hist, ULONG_MAX without failover */
  void * hist_out_mem;
  ulong  hist_out_chunk0;
  ulong  hist_out_wmark;
  ulong  hist_out_chunk;
  ulong  hist_seq;     /* votor_hist sequence after our last frame */

  /* Receive and respond to an adoption request (failov_votor) */

  ulong  failov_out_idx; /* votor_failov (our adoption response) */
  void * failov_out_mem;
  ulong  failov_out_chunk0;
  ulong  failov_out_wmark;
  ulong  failov_out_chunk;

  uchar  adopt_req[ FD_VOTOR_ADOPT_REQ_HDR_SZ+FD_VOTOR_HIST_SER_MAX ];
  ulong  adopt_req_sz;
};
typedef struct fd_votor_tile fd_votor_tile_t;

#define GUI_MSG_MAX (QUIC_DGRAM_BURST+REWARD_VOTE_MAX+4UL)
FD_STATIC_ASSERT( 2UL*GUI_MSG_MAX<=FD_VOTOR_GUI_REC_MAX, gui_rec_max );

static void
gui_msg( fd_votor_tile_t * ctx,
         uchar             kind,
         uchar             sub,
         ulong             slot,
         ushort            rank,
         long              ts_ns ) {
  if( FD_LIKELY( !ctx->gui.out.mem ) ) return;
  if( FD_UNLIKELY( ctx->gui.rec_cnt==FD_VOTOR_GUI_REC_MAX ) ) return;
  fd_epoch_info_t const * epoch_info = fd_ptr_if( slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
  if( FD_UNLIKELY( !ctx->gui.rec_cnt ) ) ctx->gui.rec_ts = ts_ns;
  ctx->gui.rec[ ctx->gui.rec_cnt++ ] = (fd_votor_gui_rec_t){
    .slot        = slot,
    .ts_ns       = ts_ns,
    .stake       = epoch_info && rank<epoch_info->validator_cnt ? epoch_info->validators[ rank ].stake : 0UL,
    .total_stake = epoch_info ? epoch_info->total_stake : 0UL,
    .rank        = rank,
    .kind        = kind,
    .sub         = sub
  };
}

static void
gui_publish( fd_votor_tile_t *   ctx,
             fd_stem_context_t * stem,
             long                now ) {
  if( FD_LIKELY( !ctx->gui.rec_cnt ) ) return;
  if( FD_LIKELY( ctx->gui.rec_cnt<FD_VOTOR_GUI_REC_MAX/2UL && now<ctx->gui.rec_ts+FD_VOTOR_GUI_FLUSH_NS ) ) return;
  ulong sz = ctx->gui.rec_cnt*sizeof(fd_votor_gui_rec_t);
  fd_memcpy( fd_chunk_to_laddr( ctx->gui.out.mem, ctx->gui.out.chunk ), ctx->gui.rec, sz );
  fd_stem_publish( stem, ctx->gui.out.idx, 0UL, ctx->gui.out.chunk, sz, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->gui.out.chunk = fd_dcache_compact_next( ctx->gui.out.chunk, sz, ctx->gui.out.chunk0, ctx->gui.out.wmark );
  ctx->gui.rec_cnt   = 0UL;
}

static void
report_alpenglow_vote( fd_votor_tile_t * ctx,
                       fd_quic_conn_t *  conn,
                       fd_vote_t const * vote,
                       uchar             tag,
                       int               result,
                       uchar             quorum_reached,
                       int               reason,
                       long              aggregation_start_time,
                       long              broadcast_start_time,
                       peer_t const *    reward_leader ) {
  fd_event_alpenglow_vote_t ev;
  fd_memset( &ev, 0, FD_EVENT_ALPENGLOW_VOTE_PREFIX_SZ );
  ev.kind       = FD_EVENT_ALPENGLOW_VOTE_KIND_NOTAR+tag-FD_VOTE_SERDE_TAG_NOTAR;
  ev.voter_rank = USHORT_MAX;

  if( FD_LIKELY( vote ) ) {
    ev.slot       = fd_vote_slot( vote );
    ev.voter_rank = fd_vote_rank( vote );
    fd_block_hash_t const * block_hash = fd_vote_block_hash( vote );
    if( FD_LIKELY( block_hash ) ) memcpy( ev.block_id, block_hash, sizeof(fd_block_hash_t) );
  }

  fd_pubkey_t const * id_key = conn ? fd_quic_conn_get_context( conn ) : &ctx->id_key;
  FD_STORE( ushort, ev.received_from_ip+10, (ushort)0xffff );
  FD_STORE( uint,   ev.received_from_ip+12, conn ? conn->peer[ 0 ].ip_addr : ctx->src_ip_addr );
  if( FD_LIKELY( id_key ) ) memcpy( ev.received_from_identity, id_key->uc, sizeof(fd_pubkey_t) );

  ev.our_vote                           = !conn;
  ev.reason                             = reason;
  ev.processing_result                  = result;
  ev.quorum_reached_safe_to_notar       = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_SAFE_TO_NOTAR  );
  ev.quorum_reached_safe_to_skip        = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_SAFE_TO_SKIP   );
  ev.quorum_reached_final_cert          = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_FINAL          );
  ev.quorum_reached_fast_final_cert     = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_FAST_FINAL     );
  ev.quorum_reached_notar_cert          = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_NOTAR          );
  ev.quorum_reached_notar_fallback_cert = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_NOTAR_FALLBACK );
  ev.quorum_reached_skip_cert           = fd_uchar_extract_bit( quorum_reached, FD_VOTOR_POOL_QUORUM_REACHED_SKIP           );
  ev.aggregation_start_time             = (ulong)fd_long_if( result==FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_ACCEPTED, aggregation_start_time, 0L );
  ev.broadcast_start_time               = (ulong)broadcast_start_time;

  if( FD_UNLIKELY( reason==FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD_NO_CONNECTION ) ) {
    ulong                   reward_slot = ev.slot+FD_VOTOR_REWARD_SLOT_DELTA;
    fd_epoch_info_t const * reward_info = fd_ptr_if( reward_slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( reward_slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
    ulong                   cnt         = reward_info ? reward_info->validator_cnt : 0UL;
    ushort                  rank        = fd_ushort_if( reward_slot>=ctx->next_epoch_slot, reward_leader->next_rank, fd_ushort_if( reward_slot>=ctx->curr_epoch_slot, reward_leader->curr_rank, reward_leader->prev_rank ) );
    contact_info_t const *  ci          = contact_infos_query( ctx->contact_infos, reward_leader->id_key, NULL );
    fd_memset( ev.broadcast_to, 0, cnt*sizeof(fd_event_alpenglow_vote_broadcast_to_t) );
    if( FD_LIKELY( rank<cnt ) ) memcpy( ev.broadcast_to[ rank ].identity, reward_leader->id_key.uc, sizeof(fd_pubkey_t) );
    if( FD_LIKELY( rank<cnt && ci ) ) {
      FD_STORE( ushort, ev.broadcast_to[ rank ].ip+10, (ushort)0xffff );
      FD_STORE( uint,   ev.broadcast_to[ rank ].ip+12, ci->ip4 );
      ev.broadcast_to[ rank ].port = ci->port;
    }
    ev.broadcast_to_cnt = cnt;
  }

  if( FD_UNLIKELY( !conn && reason!=FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD_ACKED && reason!=FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD_NO_CONNECTION ) ) {
    ulong                   rank_slot = fd_ulong_if( reason==FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD, ev.slot+FD_VOTOR_REWARD_SLOT_DELTA, ev.slot );
    fd_epoch_info_t const * rank_info = fd_ptr_if( rank_slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( rank_slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
    ulong                   cnt       = rank_info ? rank_info->validator_cnt : 0UL;
    fd_memset( ev.broadcast_to, 0, cnt*sizeof(fd_event_alpenglow_vote_broadcast_to_t) );
    for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
      peer_t const * peer = &ctx->peers[ slot ];
      if( FD_LIKELY(    peers_key_inval( peer->id_key )
                     || !peer->tx_conn
                     || peer->tx_conn->state!=FD_QUIC_CONN_STATE_ACTIVE
                     || (peer==reward_leader)!=(reason==FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD) ) ) continue;
      ushort rank = fd_ushort_if( rank_slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( rank_slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
      if( FD_UNLIKELY( rank>=cnt ) ) continue;
      memcpy( ev.broadcast_to[ rank ].identity, peer->id_key.uc, sizeof(fd_pubkey_t) );
      FD_STORE( ushort, ev.broadcast_to[ rank ].ip+10, (ushort)0xffff );
      FD_STORE( uint,   ev.broadcast_to[ rank ].ip+12, peer->tx_conn->peer[ 0 ].ip_addr );
      ev.broadcast_to[ rank ].port = peer->tx_conn->peer[ 0 ].udp_port;
    }
    ev.broadcast_to_cnt = cnt;
  }

  fd_event_report_alpenglow_vote( &ev );
}

static void
report_alpenglow_cert( fd_votor_tile_t * ctx,
                       fd_quic_conn_t *  conn,
                       fd_cert_t const * cert,
                       uchar             tag,
                       int               result,
                       long              verify_start_time,
                       long              broadcast_start_time ) {
  fd_event_alpenglow_cert_t ev;
  fd_memset( &ev, 0, FD_EVENT_ALPENGLOW_CERT_PREFIX_SZ );
  ev.kind = FD_EVENT_ALPENGLOW_CERT_KIND_FINAL+tag-FD_CERT_SERDE_TAG_FINAL;

  if( FD_LIKELY( cert ) ) {
    ev.slot = fd_cert_slot( cert );
    fd_block_hash_t const * block_hash = fd_cert_block_hash( cert );
    if( FD_LIKELY( block_hash ) ) memcpy( ev.block_id, block_hash, sizeof(fd_block_hash_t) );
    fd_bls_agg_t const * agg;
    fd_bls_agg_t const * agg2 = NULL;
    switch( cert->kind ) {
    case FD_CERT_KIND_FINAL:          agg = &cert->final.agg;                                                                 break;
    case FD_CERT_KIND_FAST_FINAL:     agg = &cert->fast_final.agg;                                                            break;
    case FD_CERT_KIND_NOTAR:          agg = &cert->notar.agg;                                                                 break;
    case FD_CERT_KIND_NOTAR_FALLBACK: agg = &cert->notar_fallback.agg_notar; agg2 = &cert->notar_fallback.agg_notar_fallback; break;
    case FD_CERT_KIND_SKIP:           agg = &cert->skip.agg_skip;            agg2 = &cert->skip.agg_skip_fallback;            break;
    default:                          FD_LOG_CRIT(( "unreachable" ));
    }
    for( ulong rank = fd_bls_set_const_iter_init( agg->set );
                     !fd_bls_set_const_iter_done( rank );
               rank = fd_bls_set_const_iter_next( agg->set, rank ) ) {
      ev.voters[ rank>>3 ] = (uchar)( ev.voters[ rank>>3 ] | (1U<<(rank&7UL)) );
      ev.voters_len        = (rank>>3)+1UL;
    }
    if( FD_UNLIKELY( agg2 ) ) {
      for( ulong rank = fd_bls_set_const_iter_init( agg2->set );
                       !fd_bls_set_const_iter_done( rank );
                 rank = fd_bls_set_const_iter_next( agg2->set, rank ) ) {
        ev.fallback_voters[ rank>>3 ] = (uchar)( ev.fallback_voters[ rank>>3 ] | (1U<<(rank&7UL)) );
        ev.fallback_voters_len        = (rank>>3)+1UL;
      }
    }
  }

  fd_pubkey_t const * id_key = conn ? fd_quic_conn_get_context( conn ) : &ctx->id_key;
  FD_STORE( ushort, ev.relayer_ip+10, (ushort)0xffff );
  FD_STORE( uint,   ev.relayer_ip+12, conn ? conn->peer[ 0 ].ip_addr : ctx->src_ip_addr );
  if( FD_LIKELY( id_key ) ) memcpy( ev.relayer_identity, id_key->uc, sizeof(fd_pubkey_t) );

  ev.our_cert             = !conn;
  ev.processing_result    = result;
  ev.verify_start_time    = (ulong)verify_start_time;
  ev.broadcast_start_time = (ulong)broadcast_start_time;

  if( FD_UNLIKELY( !conn ) ) {
    fd_epoch_info_t const * epoch_info = fd_ptr_if( ev.slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( ev.slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
    ulong                   cnt        = epoch_info ? epoch_info->validator_cnt : 0UL;
    fd_memset( ev.broadcast_to, 0, cnt*sizeof(fd_event_alpenglow_cert_broadcast_to_t) );
    for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
      peer_t const * peer = &ctx->peers[ slot ];
      if( FD_LIKELY( peers_key_inval( peer->id_key ) || !peer->tx_conn || peer->tx_conn->state!=FD_QUIC_CONN_STATE_ACTIVE ) ) continue;
      ushort rank = fd_ushort_if( ev.slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( ev.slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
      if( FD_UNLIKELY( rank>=cnt ) ) continue;
      memcpy( ev.broadcast_to[ rank ].identity, peer->id_key.uc, sizeof(fd_pubkey_t) );
      FD_STORE( ushort, ev.broadcast_to[ rank ].ip+10, (ushort)0xffff );
      FD_STORE( uint,   ev.broadcast_to[ rank ].ip+12, peer->tx_conn->peer[ 0 ].ip_addr );
      ev.broadcast_to[ rank ].port = peer->tx_conn->peer[ 0 ].udp_port;
    }
    ev.broadcast_to_cnt = cnt;
  }

  fd_event_report_alpenglow_cert( &ev );
}

static void
ban_peer( fd_votor_tile_t * ctx,
          peer_t *          peer,
          long              now ) {
  FD_BASE58_ENCODE_32_BYTES( peer->id_key.uc, id_key_b58 );
  FD_LOG_WARNING(( "banning peer %s", id_key_b58 ));
  for( ulong i=0UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) {
    if( FD_UNLIKELY( !peer->rx_conn[ i ] ) ) continue;
    fd_quic_conn_set_context( peer->rx_conn[ i ], NULL );
    fd_quic_conn_close( peer->rx_conn[ i ], QUIC_CLOSE_CODE_BANNED );
    peer->rx_conn[ i ] = NULL;
  }
  if( FD_LIKELY( peer->tx_conn ) ) {
    fd_quic_conn_set_context( peer->tx_conn, NULL );
    fd_quic_conn_close( peer->tx_conn, QUIC_CLOSE_CODE_BANNED );
    peer->tx_conn = NULL;
  }
  peer->ban_ts = now;
  if( FD_LIKELY( !peer->reconn_pending ) ) { /* redial outbound when the ban lapses */
    reconn_t reconn = { .timeout = now+QUIC_BAN_TIMEOUT_NS, .id_key = peer->id_key };
    reconn_prq_insert( ctx->reconn_prq, &reconn );
    peer->reconn_pending = 1;
  }
}

static void
ban_bad_ranks( fd_votor_tile_t *    ctx,
               fd_bls_set_t const * bad,
               ulong                slot_as_of ) {
  fd_epoch_info_t const * epoch_info = fd_ptr_if( slot_as_of>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( slot_as_of>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
  if( FD_UNLIKELY( !epoch_info ) ) return;
  long now = fd_clock_tile_now( ctx->clock );
  for( ulong rank = fd_bls_set_const_iter_init( bad );
                   !fd_bls_set_const_iter_done( rank );
             rank = fd_bls_set_const_iter_next( bad, rank ) ) {
    fd_pubkey_t id_key; memcpy( id_key.uc, epoch_info->validators[ rank ].id_key, sizeof(fd_pubkey_t) );
    peer_t * peer = peers_query( ctx->peers, id_key, NULL );
    if( FD_UNLIKELY( !peer || now<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) continue;
    ban_peer( ctx, peer, now );
  }
}

static void
quic_client_connect( fd_votor_tile_t *      ctx,
                     peer_t *               peer,
                     contact_info_t const * ci,
                     long                   now ) {
  if( FD_UNLIKELY( ctx->keyswitch_state ) ) return; /* halted for an identity switch, and the TLS handshake must sign */
  peer_t const * self = peers_query( ctx->peers, ctx->id_key, NULL );
  if( FD_UNLIKELY( !self || peer==self ) ) return;
  if( FD_UNLIKELY( self->curr_rank==USHORT_MAX ) ) { /* not voting yet: only connect ahead, within QUIC_CLIENT_CONN_AHEAD_NS of our first ranked epoch */
    ulong root = fd_votor_pool_finalized_slot( ctx->pool );
    if( FD_UNLIKELY( self->next_rank==USHORT_MAX || root==ULONG_MAX )                                                     ) return;
    if( FD_UNLIKELY( root<ctx->next_epoch_slot && (long)( ctx->next_epoch_slot-root )*ctx->ns_per_slot>QUIC_CLIENT_CONN_AHEAD_NS ) ) return;
  }
  if( FD_UNLIKELY( peer->prev_rank==USHORT_MAX && peer->curr_rank==USHORT_MAX && peer->next_rank==USHORT_MAX ) ) return;
  if( FD_UNLIKELY( peer->tx_conn ) ) return;
  if( FD_UNLIKELY( now<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) { /* redial when the ban lapses, nothing else would */
    if( FD_LIKELY( !peer->reconn_pending ) ) {
      reconn_t reconn = { .timeout = peer->ban_ts+QUIC_BAN_TIMEOUT_NS, .id_key = peer->id_key };
      reconn_prq_insert( ctx->reconn_prq, &reconn );
      peer->reconn_pending = 1;
    }
    return;
  }

  fd_quic_conn_t * conn = fd_quic_connect( ctx->quic_client, ci->ip4, ci->port, ctx->src_ip_addr, ctx->quic_client_listen_port, now );
  if( FD_UNLIKELY( !conn ) ) {
    if( FD_LIKELY( !peer->reconn_pending ) ) {
      reconn_t reconn = { .timeout = now+QUIC_CLIENT_CONN_BACKOFF_MIN_NS, .id_key = peer->id_key };
      reconn_prq_insert( ctx->reconn_prq, &reconn );
      peer->reconn_pending = 1;
    }
    return;
  }

  memcpy( conn->tls_hs->hs.cli.server_pubkey, peer->id_key.uc, sizeof(fd_pubkey_t) ); /* fail the handshake before authenticating to whoever else holds the peer's address */
  conn->tls_hs->hs.cli.server_pubkey_len = sizeof(fd_pubkey_t);
  conn->tls_hs->hs.cli.server_pubkey_pin = 1;

  peer->conn_ts = now;
  ctx->client_peer_id_keys[ conn->conn_idx ] = peer->id_key;
  fd_quic_conn_set_context( conn, &ctx->client_peer_id_keys[ conn->conn_idx ] );
  peer->tx_conn = conn;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) if( ctx->reward_votes[ i ].conn==conn ) ctx->reward_votes[ i ].conn = NULL;
}

static ulong
quic_client_datagram_tx( fd_votor_tile_t *   ctx,
                         fd_stem_context_t * stem,
                         fd_quic_conn_t *    conn,
                         uchar const *       buf,
                         ulong               buf_sz ) {
  uchar * packet_l2 = fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk );
  uchar * payload   = packet_l2 + sizeof(fd_ip4_udp_hdrs_t);

  ulong pkt_num;
  ulong pkt_sz = fd_quic_conn_tx_dgram( conn, payload, FD_VOTOR_NET_MTU-sizeof(fd_ip4_udp_hdrs_t), buf, buf_sz, &pkt_num );
  if( FD_UNLIKELY( !pkt_sz ) ) return ULONG_MAX;

  fd_ip4_udp_hdrs_t * hdr = (fd_ip4_udp_hdrs_t *)fd_type_pun( packet_l2 );
  *hdr = *ctx->hdr;

  hdr->ip4->daddr       = conn->peer[ 0 ].ip_addr;
  hdr->ip4->net_tot_len = fd_ushort_bswap( (ushort)( pkt_sz+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) ) );
  hdr->ip4->net_id      = fd_ushort_bswap( ctx->net_id++ );
  hdr->ip4->check       = 0;
  hdr->ip4->check       = fd_ip4_hdr_check_fast( hdr->ip4 );

  hdr->udp->net_dport = fd_ushort_bswap( conn->peer[ 0 ].udp_port );
  hdr->udp->net_len   = fd_ushort_bswap( (ushort)( pkt_sz+sizeof(fd_udp_hdr_t) ) );
  hdr->udp->check     = (ushort)0;

  uint  ip_dst = hdr->ip4->daddr;
  ulong sig    = fd_disco_netmux_sig( ip_dst, 0U, ip_dst, DST_PROTO_OUTGOING, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong sz_l2  = sizeof(fd_ip4_udp_hdrs_t) + pkt_sz;
  fd_stem_publish( stem, OUT_IDX_NET, sig, ctx->net_out_chunk, sz_l2, fd_frag_meta_ctl( 0UL, 1, 1, 0 ), 0L, 0L );
  ctx->net_out_chunk = fd_dcache_compact_next( ctx->net_out_chunk, FD_VOTOR_NET_MTU, ctx->net_out_chunk0, ctx->net_out_wmark );
  ctx->quic_client->metrics.net_tx_pkt_cnt++; /* bypasses fd_quic's aio send, which counts the rest */
  ctx->quic_client->metrics.net_tx_byte_cnt += sz_l2-sizeof(fd_eth_hdr_t); /* IP bytes, as fd_quic counts */
  return pkt_num;
}

/* QUIC callback */

static void
quic_sign( void *      signer_ctx,
           uchar       sig[ static FD_ED25519_SIG_SZ ],
           uchar const msg[ static FD_TLS_CV_SIGN_SZ ] ) {
  fd_votor_tile_t * ctx = signer_ctx;
  fd_keyguard_client_sign( ctx->keyguard_client, sig, msg, FD_TLS_CV_SIGN_SZ, FD_KEYGUARD_SIGN_TYPE_ED25519 );
}

/* QUIC callback */

FD_STATIC_ASSERT( FD_VOTOR_NET_MTU<=FD_NET_MTU, votor_net_mtu );

static int
quic_aio_tx( void *                    _ctx,
             fd_aio_pkt_info_t const * batch,
             ulong                     batch_cnt,
             ulong *                   opt_batch_idx,
             int                       flush ) {
  (void)flush;

  fd_votor_tile_t * ctx = _ctx;

  for( ulong i=0UL; i<batch_cnt; i++ ) {
    if( FD_UNLIKELY( ctx->net_tx_cnt==FD_VOTOR_NET_BURST ) ) {
      if( FD_LIKELY( opt_batch_idx ) ) *opt_batch_idx = i;
      return FD_AIO_ERR_AGAIN;
    }
    if( FD_UNLIKELY( batch[ i ].buf_sz<FD_NETMUX_SIG_MIN_HDR_SZ ) ) continue;

    ulong const sz_l2 = sizeof(fd_eth_hdr_t) + batch[ i ].buf_sz;
    if( FD_UNLIKELY( sz_l2>FD_VOTOR_NET_MTU ) ) continue;

    uint const ip_dst = FD_LOAD( uint, batch[ i ].buf+offsetof( fd_ip4_hdr_t, daddr_c ) );
    uchar * packet_l2 = fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk );
    uchar * packet_l3 = packet_l2 + sizeof(fd_eth_hdr_t);
    memset( packet_l2, 0, 12 );
    FD_STORE( ushort, packet_l2+offsetof( fd_eth_hdr_t, net_type ), fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
    fd_memcpy( packet_l3, batch[ i ].buf, batch[ i ].buf_sz );

    ctx->net_tx[ ctx->net_tx_cnt ].chunk = ctx->net_out_chunk;
    ctx->net_tx[ ctx->net_tx_cnt ].sz    = sz_l2;
    ctx->net_tx[ ctx->net_tx_cnt ].sig   = fd_disco_netmux_sig( ip_dst, 0U, ip_dst, DST_PROTO_OUTGOING, FD_NETMUX_SIG_MIN_HDR_SZ );
    ctx->net_tx_cnt++;

    ctx->net_out_chunk = fd_dcache_compact_next( ctx->net_out_chunk, FD_VOTOR_NET_MTU, ctx->net_out_chunk0, ctx->net_out_wmark );
  }

  if( FD_LIKELY( opt_batch_idx ) ) *opt_batch_idx = batch_cnt;

  return FD_AIO_SUCCESS;
}

/* QUIC callback */

static void
quic_client_conn_final( fd_quic_conn_t * conn,
                        void *           quic_ctx ) {
  fd_votor_tile_t *   ctx    = quic_ctx;
  fd_pubkey_t const * id_key = fd_quic_conn_get_context( conn ); /* NULL for conns we closed ourselves, which are not reconnected */
  if( FD_UNLIKELY( !id_key ) ) return;
  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_UNLIKELY( !peer ) ) return;

  long now = fd_clock_tile_now( ctx->clock );
  long pto = (long)( conn->rtt->smoothed_rtt + fmaxf( 4.0f*conn->rtt->var_rtt, (float)QUIC_K_GRANULARITY_NS ) + conn->peer_max_ack_delay_ns ); /* RFC 9002 PTO */
  peer->tx_conn      = NULL;
  peer->conn_backoff = fd_long_min( fd_long_max( 2L*peer->conn_backoff, pto ), QUIC_CLIENT_CONN_BACKOFF_MAX_NS );
  peer->conn_ts      = now;
  if( FD_LIKELY( !peer->reconn_pending ) ) {
    reconn_t reconn = { .timeout = now+peer->conn_backoff, .id_key = peer->id_key };
    reconn_prq_insert( ctx->reconn_prq, &reconn );
    peer->reconn_pending = 1;
  }
}

/* QUIC callback */

static void
quic_client_conn_hs_complete( fd_quic_conn_t * conn,
                              void *           quic_ctx ) {
  fd_votor_tile_t *   ctx    = quic_ctx;
  fd_pubkey_t const * id_key = fd_quic_conn_get_context( conn );
  if( FD_UNLIKELY( !id_key ) ) return;

  if( FD_LIKELY( !conn->tls_hs || memcmp( conn->tls_hs->hs.cli.server_pubkey, id_key->uc, sizeof(fd_pubkey_t) ) ) ) {
    fd_quic_conn_close( conn, QUIC_CLOSE_CODE_INVALID_IDENTITY );
    return;
  }

  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_LIKELY( peer ) ) peer->conn_backoff = 0L;
}

/* QUIC callback */

static void
quic_client_ack_range( fd_quic_conn_t * conn,
                       ulong            pkt_num_lo,
                       ulong            pkt_num_hi,
                       void *           quic_ctx ) {
  fd_votor_tile_t * ctx = quic_ctx;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) {
    reward_vote_t * rv = &ctx->reward_votes[ i ];
    if( FD_LIKELY( rv->slot==ULONG_MAX || rv->conn!=conn ) ) continue;
    for( ulong j=0UL; j<fd_ulong_min( rv->tx_cnt, REWARD_VOTE_TX_MAX ); j++ ) {
      if( FD_LIKELY(    rv->pkt_num[ j ]<pkt_num_lo
                     || rv->pkt_num[ j ]>pkt_num_hi ) ) continue;
      report_alpenglow_vote( ctx, NULL, &rv->vote, (uchar)( FD_VOTE_SERDE_TAG_NOTAR+rv->vote.kind ), FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_ACCEPTED, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD_ACKED, 0L, 0L, NULL );
      gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE_ACK, (uchar)rv->vote.kind, rv->slot, fd_vote_rank( &rv->vote ), fd_clock_tile_now( ctx->clock ) );
      rv->slot = ULONG_MAX;
      break;
    }
  }
}

/* QUIC callback */

static void
quic_server_conn_new( fd_quic_conn_t * conn,
                      void *           _ctx ) {
  if( FD_UNLIKELY( !conn->tls_hs ) ) return; /* no authenticated identity, so no votes will be attributed */
  fd_pubkey_t const * id_key = (fd_pubkey_t const *)fd_type_pun_const( conn->tls_hs->hs.srv.client_pubkey );

  fd_votor_tile_t * ctx  = _ctx;
  peer_t *          peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_LIKELY( ctx->curr_epoch_info ) && FD_UNLIKELY( !peer ) ) {
    fd_quic_conn_close( conn, QUIC_CLOSE_CODE_NOT_ADMITTED );
    return;
  }
  if( FD_UNLIKELY( peer && fd_clock_tile_now( ctx->clock )<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) {
    fd_quic_conn_close( conn, QUIC_CLOSE_CODE_BANNED );
    return;
  }
  ulong idx = 0UL;
  while( peer && idx<QUIC_SERVER_CONN_PER_PEER_MAX && peer->rx_conn[ idx ] ) idx++;
  if( FD_UNLIKELY( idx==QUIC_SERVER_CONN_PER_PEER_MAX ) ) { /* never the incumbents: another node's contact info can make the peer dial us */
    fd_quic_conn_close( conn, QUIC_CLOSE_CODE_TOO_MANY_CONNECTIONS );
    return;
  }
  ctx->server_peer_id_keys[ conn->conn_idx ] = *id_key;
  fd_quic_conn_set_context( conn, &ctx->server_peer_id_keys[ conn->conn_idx ] );
  if( FD_LIKELY( peer ) ) peer->rx_conn[ idx ] = conn;
}

/* QUIC callback */

static void
quic_server_conn_final( fd_quic_conn_t * conn,
                        void *           _ctx ) {
  fd_votor_tile_t *   ctx    = _ctx;
  fd_pubkey_t const * id_key = fd_quic_conn_get_context( conn );
  fd_quic_conn_set_context( conn, NULL ); /* a reused conn slot must not carry this peer's key */
  if( FD_UNLIKELY( !id_key ) ) return;
  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_UNLIKELY( !peer ) ) return;
  for( ulong i=0UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) if( FD_UNLIKELY( peer->rx_conn[ i ]==conn ) ) peer->rx_conn[ i ] = NULL;
}

/* cert_rx_check runs the receive checks on a decoded cert from peer,
   ahead of add_cert.  Returns the cert_rx metric idx of the first that
   fails, ULONG_MAX if all pass. */

static ulong
cert_rx_check( fd_votor_tile_t const * ctx,
               peer_t const *          peer,
               ulong                   slot,
               ushort                  shred_version,
               ulong                   bit_cnt ) {
  if( FD_UNLIKELY( shred_version!=ctx->shred_version ) ) return FD_METRICS_ENUM_CERT_RX_RESULT_V_SHRED_VERSION_MISMATCHED_IDX;
  ushort rank = fd_ushort_if( slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
  if( FD_UNLIKELY( rank==USHORT_MAX ) ) return FD_METRICS_ENUM_CERT_RX_RESULT_V_UNRANKED_IDX; /* peer is not ranked in this cert slot's epoch */
  fd_epoch_info_t const * epoch_info = fd_ptr_if( slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
  if( FD_UNLIKELY( epoch_info && bit_cnt>epoch_info->validator_cnt ) ) return FD_METRICS_ENUM_CERT_RX_RESULT_V_BAD_ENCODING_IDX;
  return ULONG_MAX;
}

/* QUIC callback */

static void
quic_server_datagram_rx( fd_quic_conn_t * conn,
                         uchar const *    data,
                         ulong            data_sz,
                         void *           _ctx ) {

  fd_votor_tile_t * ctx = _ctx;
  if( FD_UNLIKELY( !ctx->init  ) ) { ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_NOT_READY_IDX ]++; return; }
  if( FD_UNLIKELY( conn->state!=FD_QUIC_CONN_STATE_ACTIVE ) ) { ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_NOT_ADMITTED_IDX ]++; return; }
  if( FD_UNLIKELY( data_sz<2UL ) ) { ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_TOO_SMALL_IDX ]++; return; }
  uchar kind = data[ 1 ];

  switch( kind ) {
  case FD_VOTE_SERDE_TAG_NOTAR:
  case FD_VOTE_SERDE_TAG_FINAL:
  case FD_VOTE_SERDE_TAG_SKIP:
  case FD_VOTE_SERDE_TAG_NOTAR_FALLBACK:
  case FD_VOTE_SERDE_TAG_SKIP_FALLBACK: {
    ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_VOTE_IDX ]++;
    fd_pubkey_t const * id_key = fd_quic_conn_get_context( conn );
    if( FD_UNLIKELY( !id_key ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_UNKNOWN_SIGNER_IDX ]++; report_alpenglow_vote( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_UNKNOWN_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; }
    peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_NOT_PEER_IDX ]++; report_alpenglow_vote( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_UNKNOWN_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; }
    if( FD_UNLIKELY( fd_clock_tile_now( ctx->clock )<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) {
      ctx->metrics.vote_rx[FD_METRICS_ENUM_VOTE_RX_RESULT_V_BANNED_IDX]++;
      report_alpenglow_vote( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_BANNED_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL );
      fd_quic_conn_close( conn, QUIC_CLOSE_CODE_BANNED );
      return;
    }

    int err = fd_vote_de( &ctx->scratch.vote, data, data_sz );
    switch( err ) {
    case FD_VOTE_DE_SUCCESS:   break;
    case FD_VOTE_DE_ERR_SZ:    ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_BAD_SIZE_IDX         ]++;                                              return;
    case FD_VOTE_DE_ERR_INVAL: ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_BAD_ENCODING_IDX     ]++;                                              return;
    case FD_VOTE_DE_ERR_SIG:   ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SIGNATURE_FAILED_IDX ]++; ban_peer( ctx, peer, fd_clock_tile_now( ctx->clock ) ); return;
    default:                   FD_LOG_CRIT(( "unhandled fd_vote_de err %d", err ));
    }
    fd_vote_t * vote      = &ctx->scratch.vote;
    ulong       vote_slot = fd_vote_slot( vote );
    ushort      rank      = fd_ushort_if( vote_slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( vote_slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
    switch( vote->kind ) {
    case FD_VOTE_KIND_NOTAR:          vote->notar.rank          = rank; break;
    case FD_VOTE_KIND_FINAL:          vote->final.rank          = rank; break;
    case FD_VOTE_KIND_SKIP:           vote->skip.rank           = rank; break;
    case FD_VOTE_KIND_NOTAR_FALLBACK: vote->notar_fallback.rank = rank; break;
    case FD_VOTE_KIND_SKIP_FALLBACK:  vote->skip_fallback.rank  = rank; break;
    default:                          FD_LOG_CRIT(( "unreachable" ));
    }
    if( FD_UNLIKELY( fd_vote_shred_version( vote )!=ctx->shred_version ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SHRED_VERSION_MISMATCHED_IDX ]++; report_alpenglow_vote( ctx, conn, vote, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SHRED_VERSION_MISMATCH, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; }
    fd_block_hash_t const * block_hash = fd_vote_block_hash( vote );
    if( FD_UNLIKELY( block_hash && !memcmp( block_hash, &fd_block_hash_null, sizeof(fd_block_hash_t) ) ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_NULL_BLOCK_HASH_IDX ]++; return; } /* null is never a valid block hash */

    if( FD_UNLIKELY( rank==USHORT_MAX ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_UNRANKED_IDX ]++; report_alpenglow_vote( ctx, conn, vote, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_UNRANKED_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; } /* peer is not ranked in their vote slot's epoch */
    if( FD_UNLIKELY( vote_slot>fd_ulong_max( fd_votor_pool_finalized_slot( ctx->pool ), ctx->highest_parent_ready_slot )+VOTE_TOO_NEW ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SLOT_OUT_OF_RANGE_IDX ]++; report_alpenglow_vote( ctx, conn, vote, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLOT_TOO_NEW, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; }

    long  aggregation_start_time = fd_clock_tile_now( ctx->clock );
    uchar quorum_reached;
    err = fd_votor_pool_add_vote( ctx->pool, &ctx->scratch.vote, 0, ctx->scratch.bad, &quorum_reached );
    int result;
    switch( err ) {
    case FD_VOTOR_POOL_SUCCESS:                ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX           ]++; result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_ACCEPTED;                                                                                                                         break;
    case FD_VOTOR_POOL_ERR_SLOT_TOO_OLD:       ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SLOT_OUT_OF_RANGE_IDX ]++; result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLOT_TOO_OLD;                                                                                                                    break;
    case FD_VOTOR_POOL_ERR_SLOT_TOO_NEW:       ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SLOT_OUT_OF_RANGE_IDX ]++; result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLOT_TOO_NEW;                                                                                                                    break;
    case FD_VOTOR_POOL_ERR_DUPLICATE:          ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_DUPLICATE_IDX         ]++; result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_DUPLICATE;                                                                                                                        break;
    case FD_VOTOR_POOL_ERR_SLASHABLE:          ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SLASHABLE_IDX         ]++; result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLASHABLE;                                                                                                                        break;
    default:
      FD_LOG_CRIT(( "unhandled kind" ));
    }
    report_alpenglow_vote( ctx, conn, vote, kind, result, quorum_reached, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, aggregation_start_time, 0L, NULL );
    if( FD_LIKELY( err==FD_VOTOR_POOL_SUCCESS && !fd_bls_set_test( ctx->scratch.bad, rank ) ) ) gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE, (uchar)ctx->scratch.vote.kind, vote_slot, rank, aggregation_start_time );
    if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, vote_slot );
    reward_cert_t * rc = &ctx->reward_certs[ vote_slot%FD_VOTOR_SLOTS_PER_WINDOW ];
    if( FD_UNLIKELY( err==FD_VOTOR_POOL_SUCCESS && rc->slot==vote_slot && ( vote->kind==FD_VOTE_KIND_NOTAR || vote->kind==FD_VOTE_KIND_SKIP ) ) ) rc->dirty = 1;
    return;
  }
  case FD_CERT_SERDE_TAG_FINAL:
  case FD_CERT_SERDE_TAG_FAST_FINAL:
  case FD_CERT_SERDE_TAG_NOTAR:
  case FD_CERT_SERDE_TAG_NOTAR_FALLBACK:
  case FD_CERT_SERDE_TAG_SKIP: {
    ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_CERT_IDX ]++;
    fd_pubkey_t const * id_key = fd_quic_conn_get_context( conn );
    if( FD_UNLIKELY( !id_key ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_UNKNOWN_SIGNER_IDX ]++; report_alpenglow_cert( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_UNKNOWN_PEER, 0L, 0L ); return; }
    peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_NOT_PEER_IDX ]++; report_alpenglow_cert( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_UNKNOWN_PEER, 0L, 0L ); return; }
    if( FD_UNLIKELY( fd_clock_tile_now( ctx->clock )<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BANNED_IDX ]++; report_alpenglow_cert( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_BANNED_PEER, 0L, 0L ); fd_quic_conn_close( conn, QUIC_CLOSE_CODE_BANNED ); return; }

    /* Most certs are duplicates.  Drop one before the signature decode
       when every check ahead of add_cert's duplicate check passes on
       the undecoded cert; anything else takes the full path below. */
    fd_cert_serde_t hdr;
    ulong           bit_cnt;
    if( FD_LIKELY( !fd_cert_de_peek( &hdr, &bit_cnt, data, data_sz ) &&
                   cert_rx_check( ctx, peer, hdr.slot, hdr.shred_version, bit_cnt )==ULONG_MAX &&
                   fd_votor_pool_cert_is_dup( ctx->pool, (uint)kind-FD_CERT_SERDE_TAG_FINAL, hdr.slot, (fd_block_hash_t const *)hdr.block_id ) ) ) {
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_DUPLICATE_IDX ]++;
      if( FD_LIKELY( kind==FD_CERT_SERDE_TAG_NOTAR ) ) { /* the event wants the signers, not the signature */
        fd_cert_t * cert = &ctx->scratch.cert;
        *cert = (fd_cert_t){ .kind = FD_CERT_KIND_NOTAR, .notar = { .slot = hdr.slot, .shred_version = hdr.shred_version } };
        memcpy( &cert->notar.block_hash, hdr.block_id, sizeof(fd_block_hash_t) );
        FD_TEST( !fd_bls_agg_de( &cert->notar.agg, &bit_cnt, hdr.bitmap, hdr.bitmap_sz ) );
        report_alpenglow_cert( ctx, conn, cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_DUPLICATE, 0L, 0L );
      }
      return;
    }

    int err = fd_cert_de( &ctx->scratch.cert, &bit_cnt, data, data_sz );
    if( FD_UNLIKELY( err ) ) {
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BAD_SIZE_IDX     ] += (ulong)(err==FD_CERT_DE_ERR_SZ   );
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BAD_ENCODING_IDX ] += (ulong)(err==FD_CERT_DE_ERR_INVAL);
      return;
    }
    fd_cert_t * cert      = &ctx->scratch.cert;
    ulong       cert_slot = fd_cert_slot( cert );
    ulong       rx        = cert_rx_check( ctx, peer, cert_slot, fd_cert_shred_version( cert ), bit_cnt );
    if( FD_UNLIKELY( rx!=ULONG_MAX ) ) {
      ctx->metrics.cert_rx[ rx ]++;
      if( rx==FD_METRICS_ENUM_CERT_RX_RESULT_V_SHRED_VERSION_MISMATCHED_IDX ) report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_SHRED_VERSION_MISMATCH, 0L, 0L );
      if( rx==FD_METRICS_ENUM_CERT_RX_RESULT_V_UNRANKED_IDX                 ) report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_UNRANKED_PEER,          0L, 0L );
      return;
    }
    fd_epoch_info_t const * epoch_info = fd_ptr_if( cert_slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( cert_slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );

    int  final             = cert->kind==FD_CERT_KIND_FINAL || cert->kind==FD_CERT_KIND_FAST_FINAL;
    long verify_start_time = fd_clock_tile_now( ctx->clock );
    switch( fd_votor_pool_add_cert( ctx->pool, &ctx->scratch.cert, 0, ctx->scratch.bad ) ) {
    case FD_VOTOR_POOL_SUCCESS:
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_SUCCESS_IDX ]++;
      report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_ACCEPTED, verify_start_time, 0L );
      break;
    case FD_VOTOR_POOL_ERR_SLOT_TOO_OLD: ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_SLOT_OUT_OF_RANGE_IDX ]++; break;
    case FD_VOTOR_POOL_ERR_SLOT_TOO_NEW:
      if( FD_LIKELY( ( cert_slot<=ctx->catchup_slot && ( !final || cert_slot<=ctx->catchup_final_slot ) ) || cert_slot>=ctx->next_epoch_slot+ctx->epoch_slot_cnt ) ) break;
      ctx->metrics.bls_verify++;
      if( FD_UNLIKELY( fd_cert_verify( cert, epoch_info )!=FD_CERT_VERIFY_SUCCESS ) ) {
        ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_SIGNATURE_FAILED_IDX ]++;
        report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_FAILED_BLS_VERIFY, verify_start_time, 0L );
        ban_peer( ctx, peer, fd_clock_tile_now( ctx->clock ) );
        break;
      }
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_SLOT_OUT_OF_RANGE_IDX ]++;
      report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_SLOT_TOO_NEW, verify_start_time, 0L );
      if( FD_UNLIKELY( final ) ) ctx->catchup_final_slot = cert_slot;
      ulong vote_slot = fd_votor_loop_advance_cert_wmark( ctx->votor, cert_slot, final );
      if( FD_UNLIKELY( vote_slot>ctx->catchup_vote_slot ) ) {
        ctx->catchup_vote_slot = vote_slot;
        for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) {
          if( FD_UNLIKELY( ctx->reward_votes[ i ].slot<vote_slot ) ) ctx->reward_votes[ i ].slot = ULONG_MAX;
        }
      }
      if( FD_UNLIKELY( cert_slot<=ctx->catchup_slot ) ) break;
      ctx->catchup_slot = cert_slot;
      fd_votor_msg_t * chunk = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
      chunk->repair = (fd_votor_repair_t){ .slot = cert_slot };
      fd_stem_publish( ctx->stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_REPAIR, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
      break;
    case FD_VOTOR_POOL_ERR_DUPLICATE:
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_DUPLICATE_IDX ]++;
      if( FD_LIKELY( ctx->scratch.cert.kind==FD_CERT_KIND_NOTAR ) ) report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_DUPLICATE, 0L, 0L );
      break;
    case FD_VOTOR_POOL_ERR_CERT_VERIFY:
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_SIGNATURE_FAILED_IDX ]++;
      report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_FAILED_BLS_VERIFY, verify_start_time, 0L );
      ban_peer( ctx, peer, fd_clock_tile_now( ctx->clock ) );
      break;
    default:
      FD_LOG_CRIT(( "unhandled kind" ));
    }
    if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, cert_slot );
    return;
  }
  default:
    ctx->metrics.datagram_rx[FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_UNKNOWN_TAG_IDX]++;
    break;
  }
}

static peer_t const *
reward_leader( fd_votor_tile_t *     ctx,
               reward_vote_t const * rv,
               long                  now ) {
  fd_pubkey_t const * leader_key = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, rv->slot+FD_VOTOR_REWARD_SLOT_DELTA );
  peer_t *            leader     = leader_key ? peers_query( ctx->peers, *leader_key, NULL ) : NULL;
  if( FD_UNLIKELY( !leader ) ) return NULL;
  if( FD_LIKELY( leader->tx_conn && leader->tx_conn->state==FD_QUIC_CONN_STATE_ACTIVE ) ) return leader;
  contact_info_t const * ci = contact_infos_query( ctx->contact_infos, leader->id_key, NULL );
  if( FD_LIKELY( ci && now>=leader->conn_ts+REWARD_VOTE_RTT_MAX_NS ) ) quic_client_connect( ctx, leader, ci, now ); /* skip the reconnect backoff, the reward vote is only useful until we replay slot+8 */
  return NULL;
}

static void
publish_reward_cert( fd_votor_tile_t *   ctx,
                     fd_stem_context_t * stem,
                     ulong               reward_slot ) {
  fd_votor_msg_t *    chunk  = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
  fd_votor_reward_t * reward = &chunk->reward;
  ctx->reward_certs[ reward_slot%FD_VOTOR_SLOTS_PER_WINDOW ] = (reward_cert_t){ .slot = reward_slot, .publish_ts = fd_clock_tile_now( ctx->clock ) };

  reward->slot     = reward_slot;
  reward->block_id = (fd_hash_t){ 0 };

  fd_block_hash_t const * hash = fd_votor_pool_agg_rewards( ctx->pool, reward_slot, &reward->agg_notar, &reward->agg_skip, ctx->scratch.bad );
  ban_bad_ranks( ctx, ctx->scratch.bad, reward_slot );
  if( FD_LIKELY( hash ) ) memcpy( reward->block_id.uc, hash, sizeof(fd_hash_t) );

  fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_REWARD, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
}

/* publish_reward_vote sends rv to peer, its reward leader, recording the
   pkt_num an ACK must match and backing off the next retry. */

static void
publish_reward_vote( fd_votor_tile_t *   ctx,
                     fd_stem_context_t * stem,
                     reward_vote_t *     rv,
                     peer_t const *      peer,
                     long                now ) {
  long  broadcast_start_time = fd_clock_tile_now( ctx->clock );
  ulong ser_sz               = fd_vote_ser( &rv->vote, ctx->scratch.ser );
  ulong pkt_num              = quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz );
  if( FD_UNLIKELY( pkt_num==ULONG_MAX ) ) {
    rv->retry_ts = now+REWARD_VOTE_RTT_MIN_NS;
    return;
  }

  if( FD_UNLIKELY( rv->conn!=peer->tx_conn ) ) {
    rv->conn = peer->tx_conn;
    for( ulong j=0UL; j<REWARD_VOTE_TX_MAX; j++ ) rv->pkt_num[ j ] = ULONG_MAX;
  }
  rv->pkt_num[ rv->tx_cnt ] = pkt_num;
  rv->tx_cnt++;
  report_alpenglow_vote( ctx, NULL, &rv->vote, ctx->scratch.ser[ 1 ], FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_ACCEPTED, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD, 0L, broadcast_start_time, peer );
  long pto     = (long)( peer->tx_conn->rtt->smoothed_rtt + fmaxf( 4.0f*peer->tx_conn->rtt->var_rtt, (float)QUIC_K_GRANULARITY_NS ) + peer->tx_conn->peer_max_ack_delay_ns ); /* RFC 9002 PTO */
  rv->backoff  = fd_long_min( fd_long_max( fd_long_max( 2L*rv->backoff, pto ), REWARD_VOTE_RTT_MIN_NS ), REWARD_VOTE_RTT_MAX_NS ); /* double per unacked send, clamp between RTT_MIN, RTT_MAX */
  rv->retry_ts = now + rv->backoff;
}

static void
load_keys( fd_votor_tile_t * ctx,
           ulong             path_cnt ) {

  /* special case the identity.  We already know the bls pubkey */

  auth_vtr_key_t bls_key;
  fd_keyguard_client_bls_pubkey( ctx->keyguard_client, bls_key.uc, ULONG_MAX );
  auth_vtr_clear( ctx->auth_vtr );
  auth_vtr_insert( ctx->auth_vtr, bls_key )->paths_idx = ULONG_MAX;

  /* For any of the other authorized voters, we need to request the BLS
     pubkey from the sign tile. */

  for( ulong i=0UL; i<path_cnt; i++ ) {
    fd_keyguard_client_bls_pubkey( ctx->keyguard_client, bls_key.uc, i );
    auth_vtr_t const * exists = auth_vtr_query_const( ctx->auth_vtr, bls_key, NULL );
    if( FD_UNLIKELY( exists ) ) {
      if( FD_LIKELY( exists->paths_idx==ULONG_MAX ) ) continue; /* the identity is also an authorized voter */
      FD_LOG_ERR(( "authorized voter key duplicate at index %lu", i ));
    }
    auth_vtr_t * auth_vtr = auth_vtr_insert( ctx->auth_vtr, bls_key );
    auth_vtr->paths_idx = i;
  }
  ctx->auth_vtr_path_cnt = path_cnt;
}

static void
update_own_rank( fd_votor_tile_t * ctx ) {
  fd_epoch_info_t const * epoch_infos[3] = { ctx->prev_epoch_info, ctx->curr_epoch_info, ctx->next_epoch_info };
  ulong                   epoch_slots[3] = { ctx->prev_epoch_slot, ctx->curr_epoch_slot, ctx->next_epoch_slot };
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_epoch_info_t const * epoch_info = epoch_infos[ i ];
    if( FD_UNLIKELY( !epoch_info ) ) continue;
    ushort own_rank = USHORT_MAX;
    for( ulong rank=0UL; rank<epoch_info->validator_cnt; rank++ ) {
      if( FD_UNLIKELY( !memcmp( epoch_info->validators[ rank ].id_key, ctx->id_key.uc, sizeof(fd_pubkey_t) ) ) ) own_rank = (ushort)rank;
    }
    if( FD_UNLIKELY( ctx->failover_enabled && !ctx->vote_authority ) ) own_rank = USHORT_MAX;
    fd_votor_pool_update_own_rank( ctx->pool,  epoch_slots[ i ], own_rank );
    fd_votor_loop_update_own_rank( ctx->votor, epoch_slots[ i ], own_rank );
  }
}

static void
update_own_bls_key( fd_votor_tile_t * ctx ) {
  fd_epoch_info_t const * epoch_infos[3] = { ctx->prev_epoch_info, ctx->curr_epoch_info, ctx->next_epoch_info };
  ulong                   epoch_slots[3] = { ctx->prev_epoch_slot, ctx->curr_epoch_slot, ctx->next_epoch_slot };
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_epoch_info_t const * epoch_info = epoch_infos[ i ];
    if( FD_UNLIKELY( !epoch_info ) ) continue;
    ushort own_rank = USHORT_MAX;
    for( ulong rank=0UL; rank<epoch_info->validator_cnt; rank++ ) {
      if( FD_UNLIKELY( !memcmp( epoch_info->validators[ rank ].id_key, ctx->id_key.uc, sizeof(fd_pubkey_t) ) ) ) own_rank = (ushort)rank;
    }
    if( FD_UNLIKELY( ctx->failover_enabled && !ctx->vote_authority ) ) own_rank = USHORT_MAX; /* with failover we stay unranked while we may not vote */
    uchar const * own_bls_key = NULL; /* NULL if we are not ranked or cannot sign with our key, in which case we do not vote */
    if( FD_LIKELY( own_rank!=USHORT_MAX ) ) {
      fd_validator_info_t const * validator = &epoch_info->validators[ own_rank ];
      FD_BASE58_ENCODE_32_BYTES( validator->vote_key, vote_key_b58 );
      if( FD_LIKELY( auth_vtr_query_const( ctx->auth_vtr, *(auth_vtr_key_t const *)fd_type_pun_const( validator->bls_key ), NULL ) ) ) {
        own_bls_key = validator->bls_key;
        FD_LOG_INFO(( "voting as %s in the epoch starting at slot %lu", vote_key_b58, epoch_slots[ i ] ));
      } else {
        FD_LOG_WARNING(( "no identity or authorized voter keypair matches the BLS key of vote account %s, unable to vote", vote_key_b58 ));
      }
    }
    fd_votor_loop_set_bls_key( ctx->votor, epoch_slots[ i ], own_bls_key );
  }
}

/* write_vote_history writes out an Agave-compatible vote history file.
   Firedancer only writes out a single slot, the wait-to-vote slot.

   Examples:

   vote_history-A.bin          live
   vote_history-A.bin.swp      staging, swapped with live on each write
   vote_history-B.bin.bak      B as of the switch away from it, the spare
                               the next switch reuses */

static void
write_vote_history( fd_votor_tile_t * ctx ) {
  FD_BASE58_ENCODE_32_BYTES( ctx->id_key.uc, id_key_b58 );
  char swp[ PATH_MAX ];
  char bin[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( swp, PATH_MAX, NULL, "vote_history-%s.bin.swp", id_key_b58 ) );
  FD_TEST( fd_cstr_printf_check( bin, PATH_MAX, NULL, "vote_history-%s.bin",     id_key_b58 ) );

  uchar * buf = ctx->scratch.vote_history;
  ulong   sz  = FD_VOTE_HISTORY_SER_SZ;
  fd_vote_history_ser( ctx->id_key.uc, fd_first_slot_in_window( ctx->highest_vote_or_lead_slot )+FD_VOTOR_SLOTS_PER_WINDOW-1UL, buf );
  fd_keyguard_client_sign( ctx->keyguard_client, buf+FD_VOTE_HISTORY_SERDE_SIG_OFF, buf+FD_VOTE_HISTORY_SERDE_DATA_OFF, sz-FD_VOTE_HISTORY_SERDE_DATA_OFF, FD_KEYGUARD_SIGN_TYPE_ED25519 );

  for( ulong off=0UL; off<sz; ) {
    long n = pwritev2( ctx->vote_history_fd_swp, &(struct iovec){ .iov_base=buf+off, .iov_len=sz-off }, 1, (long)off, 0 );
    if( FD_UNLIKELY( -1==n && errno==EINTR ) ) continue;
    if( FD_UNLIKELY( n<=0 ) ) FD_LOG_ERR(( "pwritev2(%s) failed (%i-%s)", swp, errno, fd_io_strerror( errno ) ));
    off += (ulong)n;
  }
  while( FD_UNLIKELY( ftruncate( ctx->vote_history_fd_swp, (long)sz ) ) ) {
    if( FD_UNLIKELY( errno!=EINTR ) ) FD_LOG_ERR(( "ftruncate(%s) failed (%i-%s)", swp, errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( ctx->keyswitch_state==FD_KEYSWITCH_STATE_COMPLETED ) ) {
    FD_BASE58_ENCODE_32_BYTES( ctx->id_key_bak.uc, bak_b58 );
    char bak_swp[ PATH_MAX ];
    FD_TEST( fd_cstr_printf_check( bak_swp, PATH_MAX, NULL, "vote_history-%s.bin.swp", bak_b58 ) );
    if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->vote_history_fd_dir, swp, ctx->vote_history_fd_dir, bin, RENAME_NOREPLACE ) && errno==EEXIST ) )
      FD_LOG_WARNING(( "replacing vote history file %s, which was copied in.  set-identity takes the vote history from --vote-history-file", bin ));
    if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->vote_history_fd_dir, swp, ctx->vote_history_fd_dir, bin, 0 ) && errno!=ENOENT ) )
      FD_LOG_ERR(( "renameat2(%s, %s) failed (%i-%s)", swp, bin, errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->vote_history_fd_dir, bak_swp, ctx->vote_history_fd_dir, swp, 0 ) ) )
      FD_LOG_ERR(( "renameat2(%s, %s) failed (%i-%s)", bak_swp, swp, errno, fd_io_strerror( errno ) ));
  } else if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->vote_history_fd_dir, swp, ctx->vote_history_fd_dir, bin, RENAME_EXCHANGE ) ) ) {
    FD_LOG_ERR(( "renameat2(%s, %s) failed (%i-%s)", swp, bin, errno, fd_io_strerror( errno ) ));
  }
  int fd = ctx->vote_history_fd_swp; ctx->vote_history_fd_swp = ctx->vote_history_fd; ctx->vote_history_fd = fd;

  ctx->metrics.vote_history_write++;
}

/* read_vote_history returns the wait-to-vote slot of an Agave-compatible
   vote history file, 0 if it is missing or empty. */

static ulong
read_vote_history( fd_votor_tile_t * ctx,
                   char const *      path,
                   char const *      name ) {
  int fd = openat( ctx->vote_history_fd_dir, name, O_RDONLY );
  if( FD_UNLIKELY( -1==fd && errno==ENOENT ) ) return 0UL;
  if( FD_UNLIKELY( -1==fd ) ) FD_LOG_ERR(( "open(`%s/%s`) failed (%i-%s)", path, name, errno, fd_io_strerror( errno ) ));
  struct stat st;
  if( FD_UNLIKELY( -1==fstat( fd, &st ) ) ) FD_LOG_ERR(( "fstat(`%s/%s`) failed (%i-%s)", path, name, errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( !st.st_size ) ) { /* never written, the identity never voted from here */
    if( FD_UNLIKELY( close( fd ) ) ) FD_LOG_ERR(( "close(`%s/%s`) failed (%i-%s)", path, name, errno, fd_io_strerror( errno ) ));
    return 0UL;
  }

  ulong         sz   = (ulong)st.st_size;
  uchar const * file = mmap( NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0 );
  if( FD_UNLIKELY( file==MAP_FAILED ) ) FD_LOG_ERR(( "mmap(`%s/%s`) failed (%i-%s)", path, name, errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( close( fd ) ) ) FD_LOG_ERR(( "close(`%s/%s`) failed (%i-%s)", path, name, errno, fd_io_strerror( errno ) ));
  ulong vote_history_slot;
  int   err = fd_vote_history_de( file, sz, ctx->id_key.uc, &vote_history_slot );
  if( FD_UNLIKELY( munmap( (void *)file, sz ) ) ) FD_LOG_ERR(( "munmap(`%s/%s`) failed (%i-%s)", path, name, errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( err ) ) FD_LOG_ERR(( "vote history file `%s/%s` is invalid (%i) or not for this identity. Please copy this identity's latest %s into %s.", path, name, err, name, path ));
  return vote_history_slot;
}

/* wfs_is_ready returns whether WFS permits votor to run.  The
   classifier is a pure function of config, so it takes the configured
   shred version, never the one ipecho observed.  ERROR is replay's
   fatal to report, so just hold here. */

static int
wfs_is_ready( fd_votor_tile_t const * ctx ) {
  int mode = fd_wfs_mode( ctx->wfs_slot, ctx->wfs_hash_is_zero,
                          (ulong)ctx->wfs_shred_version, ctx->boot_block_id.slot );
  switch( mode ) {
    case FD_WFS_MODE_DISABLED:
    case FD_WFS_MODE_NOOP:       return 1;
    case FD_WFS_MODE_MATCH:      return ctx->wfs_signalled;
    case FD_WFS_MODE_UNRESOLVED:
    case FD_WFS_MODE_ERROR:      return 0;
    default: FD_LOG_CRIT(( "unexpected WFS mode %d", mode ));
  }
}

/* Whether the identity this machine runs is ranked in an epoch. */
static int
failover_is_ranked( fd_votor_tile_t const * ctx ) {
  fd_epoch_info_t const * epoch_infos[3] = { ctx->prev_epoch_info, ctx->curr_epoch_info, ctx->next_epoch_info };
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_epoch_info_t const * epoch_info = epoch_infos[ i ];
    if( FD_UNLIKELY( !epoch_info ) ) continue;
    for( ulong rank=0UL; rank<epoch_info->validator_cnt; rank++ ) {
      if( FD_UNLIKELY( !memcmp( epoch_info->validators[ rank ].id_key, ctx->id_key.uc, sizeof(fd_pubkey_t) ) ) ) return 1;
    }
  }
  return 0;
}

/* Returns the highest slot whose window this identity may have led,
   ULONG_MAX when there is none. */
static ulong
failover_leader_floor( fd_votor_tile_t const * ctx ) {
  if( ctx->last_leader_slot==ULONG_MAX ) return ctx->adopted_last_leader_slot;
  if( ctx->adopted_last_leader_slot==ULONG_MAX ) return ctx->last_leader_slot;
  return fd_ulong_max( ctx->last_leader_slot, ctx->adopted_last_leader_slot );
}

/* The vote-history file gives the first eligible slot.  An adopted
   leader floor excludes its entire window. */
static ulong
find_next_leader_slot( fd_votor_tile_t const * ctx,
                       ulong                   start_slot ) {
  start_slot = fd_ulong_max( start_slot, ctx->keyswitch_leader_slot );
  start_slot = fd_ulong_max( start_slot, ctx->vote_history_slot );
  if( FD_UNLIKELY( ctx->failover_enabled && ctx->adopted_last_leader_slot!=ULONG_MAX ) ) {
    ulong window = fd_first_slot_in_window( failover_leader_floor( ctx ) );
    start_slot = fd_ulong_max( start_slot, fd_ulong_sat_add( window, FD_VOTOR_SLOTS_PER_WINDOW ) );
  }
  return fd_multi_epoch_leaders_get_next_slot( ctx->mleaders, start_slot, &ctx->id_key );
}

/* The end of the highest window in which our slot states may record a
   vote that did not go out: under the restart floor, under the catch-up
   floor, or dropped by this tile.  ULONG_MAX when there is none. */
static ulong
failover_unsent_bound( fd_votor_tile_t const * ctx ) {
  ulong slots[ 3 ] = { ctx->vote_history_slot ? ctx->vote_history_slot-1UL : ULONG_MAX,
                       ctx->catchup_vote_slot ? ctx->catchup_vote_slot-1UL : ULONG_MAX,
                       ctx->highest_unsent_slot };
  ulong bound = ULONG_MAX;
  for( ulong i=0UL; i<3UL; i++ ) {
    if( slots[ i ]==ULONG_MAX ) continue;
    ulong end = fd_first_slot_in_window( slots[ i ] )+FD_VOTOR_SLOTS_PER_WINDOW-1UL;
    bound = bound==ULONG_MAX ? end : fd_ulong_max( bound, end );
  }
  return bound;
}

/* Publishes a votor_hist snapshot message to the failover tile, see
   fd_votor_hist_msg. */
static void
failover_publish_hist( fd_votor_tile_t *   ctx,
                       fd_stem_context_t * stem,
                       int                 has_vote ) {
  if( FD_UNLIKELY( ctx->hist_out_idx==ULONG_MAX ) ) return;
  fd_votor_hist_msg_t * msg = fd_chunk_to_laddr( ctx->hist_out_mem, ctx->hist_out_chunk );
  msg->identity    = ctx->id_key;
  msg->replay_slot = ctx->highest_completed_slot ? ctx->highest_completed_slot : ULONG_MAX;
  msg->root_slot   = ctx->root_slot;
  msg->has_vote    = has_vote;
  msg->ranked      = ctx->vote_authority && failover_is_ranked( ctx );
  msg->truncated   = fd_votor_loop_failover_hist_export( ctx->votor, failover_leader_floor( ctx ), &msg->hist );
  if( FD_UNLIKELY( msg->truncated && !ctx->hist_was_truncated ) ) FD_LOG_WARNING(( "vote history export dropped windows below slot %lu, finality is far behind our votes", fd_votor_hist_first_slot( msg->hist.anchor ) ));
  ctx->hist_was_truncated = msg->truncated;
  ulong unsent = failover_unsent_bound( ctx );
  if( FD_UNLIKELY( unsent!=ULONG_MAX && ( msg->hist.vote_bound==ULONG_MAX || msg->hist.vote_bound<unsent ) ) ) msg->hist.vote_bound = unsent;
  msg->vote_slot   = fd_votor_hist_tip( &msg->hist ); /* the failover tile checks the history ends here */
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->hist_out_idx, FD_VOTOR_HIST_SIG, ctx->hist_out_chunk, sizeof(fd_votor_hist_msg_t), 0UL, tspub, tspub );
  ctx->hist_out_chunk = fd_dcache_compact_next( ctx->hist_out_chunk, sizeof(fd_votor_hist_msg_t), ctx->hist_out_chunk0, ctx->hist_out_wmark );
  ctx->hist_seq       = stem->seqs[ ctx->hist_out_idx ];
}

/* Raises the adopted leader floor to the window of slot, so we do not
   lead that window or below it. The floor can only rise. */
static void
failover_raise_leader_floor( fd_votor_tile_t * ctx,
                             ulong             slot ) {
  if( FD_UNLIKELY( slot==ULONG_MAX ) ) return;
  ulong window = fd_first_slot_in_window( slot );
  if( FD_LIKELY( ctx->adopted_last_leader_slot==ULONG_MAX || ctx->adopted_last_leader_slot<window ) ) ctx->adopted_last_leader_slot = window;
}

/* An empty request is shorter than any serialized history */
FD_STATIC_ASSERT( FD_VOTOR_ADOPT_EMPTY_SZ<FD_VOTOR_HIST_HDR_SZ, adopt_empty_sz );

/* Adopts the peer's vote history, or an empty one, for the given target identity. */
static fd_votor_adopt_result_t
failover_adopt_hist( fd_votor_tile_t *   ctx,
                     fd_pubkey_t const * target,
                     uchar const *       req,
                     ulong               req_sz ) {
  fd_votor_adopt_result_t result = {
    .result     = FD_VOTOR_ADOPT_ERR_DECODE,
    .root       = ULONG_MAX,
    .vote_slot  = ULONG_MAX,
    .vote_bound = ULONG_MAX
  };
  fd_votor_hist_t hist[1];
  int             empty = req_sz==FD_VOTOR_ADOPT_EMPTY_SZ;

  /* Decode the request. */
  if( FD_UNLIKELY( !empty && ( req_sz>FD_VOTOR_HIST_SER_MAX || fd_votor_hist_de( req, req_sz, hist ) ) ) ) {
    FD_LOG_WARNING(( "failover: refusing a vote history of %lu bytes that does not decode", req_sz ));
    return result;
  }

  /* Consensus must be up to adopt. */
  result.result = FD_VOTOR_ADOPT_ERR_UNREPLAYED;
  if( FD_UNLIKELY( !ctx->init ) ) {
    FD_LOG_WARNING(( "failover: not adopting the vote history, consensus is not up yet" ));
    return result;
  }
  result.result = FD_VOTOR_ADOPT_ERR_INVALID;

  /* An empty request assigns the vote bound and leader floor to the given slot. */
  if( FD_UNLIKELY( empty ) ) {
    ulong bound = FD_LOAD( ulong, req );
    if( FD_UNLIKELY( bound==ULONG_MAX ) ) {
      FD_LOG_WARNING(( "failover: refusing an empty vote history that has no bound slot" ));
      return result;
    }
    fd_votor_loop_failover_set_vote_bound( ctx->votor, bound );
    failover_raise_leader_floor( ctx, bound );
    ctx->failover_hist_adopted = 1;
    ctx->adopted_tip  = ULONG_MAX;
    result.result     = FD_VOTOR_ADOPT_SUCCESS;
    result.root       = fd_votor_loop_metrics( ctx->votor ).highest_final_slot;
    result.vote_bound = fd_votor_loop_failover_get_vote_bound( ctx->votor );
    FD_LOG_NOTICE(( "failover: starting from an empty vote history on anchor %lu, no vote at or below slot %lu", result.root, result.vote_bound ));
    return result;
  }

  /* A non-empty history must have votes in it. */
  ulong tip = fd_votor_hist_tip( hist );
  if( FD_UNLIKELY( tip==ULONG_MAX ) ) {
    FD_LOG_WARNING(( "failover: refusing a vote history on anchor %lu that has no votes in it", hist->anchor ));
    return result;
  }

  /* Reject a history older than the votes we sent as THIS identity. */
  result.result = FD_VOTOR_ADOPT_ERR_STALE;
  if( FD_UNLIKELY( ctx->last_vote_slot!=ULONG_MAX && tip<ctx->last_vote_slot && fd_pubkey_eq( target, &ctx->last_vote_key ) ) ) {
    FD_LOG_WARNING(( "failover: refusing a vote history through slot %lu, this machine already voted as this identity through slot %lu", tip, ctx->last_vote_slot ));
    return result;
  }

  /* Reject a finality anchor past the blocks we replayed. */
  result.result = FD_VOTOR_ADOPT_ERR_UNREPLAYED_ROOT;
  if( FD_UNLIKELY( ctx->highest_completed_slot && hist->anchor>ctx->highest_completed_slot ) ) {
    FD_LOG_WARNING(( "failover: refusing a vote history on anchor %lu, replay has only reached slot %lu, retry the promotion once replay passes the anchor", hist->anchor, ctx->highest_completed_slot ));
    return result;
  }

  /* Adopt the history, rejecting if it exceeds the slot state capacity. */
  ulong conflicts = fd_votor_loop_failover_hist_adopt( ctx->votor, hist );
  if( FD_UNLIKELY( conflicts==ULONG_MAX ) ) {
    result.result = FD_VOTOR_ADOPT_ERR_CAPACITY;
    FD_LOG_WARNING(( "failover: vote history exceeds the available slot state capacity, retry as consensus prunes old slots" ));
    return result;
  }
  if( FD_UNLIKELY( conflicts ) ) FD_LOG_WARNING(( "adopted vote history disagrees with %lu of our own notar hashes, theirs were the ones sent", conflicts ));
  ctx->failover_hist_adopted = 1;
  ctx->adopted_tip           = tip;
  failover_raise_leader_floor( ctx, hist->last_leader_slot );
  failover_raise_leader_floor( ctx, fd_votor_loop_failover_get_vote_bound( ctx->votor ) );
  result.result     = FD_VOTOR_ADOPT_SUCCESS;
  result.root       = fd_votor_loop_metrics( ctx->votor ).highest_final_slot;
  result.vote_slot  = tip;
  result.vote_bound = fd_votor_loop_failover_get_vote_bound( ctx->votor );
  if( FD_LIKELY( result.vote_bound==ULONG_MAX ) ) FD_LOG_NOTICE(( "failover: adopted a vote history through slot %lu, the anchor is now %lu", tip, result.root ));
  else                                            FD_LOG_NOTICE(( "failover: adopted a vote history through slot %lu, the anchor is now %lu, no vote at or below slot %lu", tip, result.root, result.vote_bound ));
  return result;
}

/* Applies the failover voting rule at the end of an identity switch.
   Runs when the identity key actually changes and updates state. */
static void
failover_switched( fd_votor_tile_t * ctx ) {
  ulong floor = failover_leader_floor( ctx );
  int operator = !FD_VOLATILE_CONST( ctx->id_keyswitch->failover );
  ctx->vote_authority        = ( operator || ctx->failover_hist_adopted );
  ctx->installed_by_failover = !operator;

  if( FD_UNLIKELY( ctx->vote_authority && !operator ) ) {
    ulong slots[ 3 ] = { ctx->adopted_tip, fd_votor_loop_failover_get_vote_bound( ctx->votor ), floor };
    for( ulong i=0UL; i<3UL; i++ ) {
      if( FD_LIKELY( slots[ i ]!=ULONG_MAX ) ) ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, slots[ i ] );
    }
  }
  if( FD_UNLIKELY( !operator ) ) {
    FD_BASE58_ENCODE_32_BYTES( ctx->id_key.uc, id_key_b58 );
    FD_LOG_NOTICE(( "failover: switched to identity `%s`, this machine %s", id_key_b58, ctx->vote_authority ? "votes as it" : "does not vote as it" ));
  }
  ctx->failover_hist_adopted = 0;
  ctx->adopted_tip           = ULONG_MAX;
  ctx->id_keyswitch->result  = ctx->hist_seq;
}

/* Tracks the slot replay completed and its root. */
static void
failover_slot_completed( fd_votor_tile_t *                  ctx,
                         fd_replay_slot_completed_t const * slot_completed ) {
  ctx->highest_completed_slot = fd_ulong_max( ctx->highest_completed_slot, slot_completed->slot );
  if( FD_LIKELY( slot_completed->root_slot!=ULONG_MAX ) ) ctx->root_slot = slot_completed->root_slot;
}

/* Tracks a vote we built, sent or not, and publishes the history. */
static void
failover_after_vote( fd_votor_tile_t *   ctx,
                     fd_stem_context_t * stem,
                     ulong               vote_slot,
                     int                 sent ) {
  if( FD_LIKELY( sent ) ) {
    if( FD_LIKELY( ctx->last_vote_slot==ULONG_MAX || vote_slot>ctx->last_vote_slot ) ) {
      ctx->last_vote_slot = vote_slot;
      ctx->last_vote_key  = ctx->id_key;
    }
  } else if( FD_UNLIKELY( ctx->highest_unsent_slot==ULONG_MAX || vote_slot>ctx->highest_unsent_slot ) ) {
    ctx->highest_unsent_slot = vote_slot;
  }
  failover_publish_hist( ctx, stem, sent );
}

/* Tracks our LEADER and publishes the history. */
static void
failover_after_leader( fd_votor_tile_t *   ctx,
                       fd_stem_context_t * stem ) {
  ctx->last_leader_slot = ctx->next_leader_slot;
  failover_publish_hist( ctx, stem, 0 );
}

/* failover_init initializes failover in the votor tile, all of it off
   unless the topology has the failover links. */
static void
failover_init( fd_votor_tile_t *      ctx,
               fd_topo_t const *      topo,
               fd_topo_tile_t const * tile ) {
  /* Without the failover links failover stays off. */
  ulong failov_in_idx = fd_topo_find_tile_in_link ( topo, tile, "failov_votor", tile->kind_id );
  ctx->hist_out_idx   = fd_topo_find_tile_out_link( topo, tile, "votor_hist",   tile->kind_id );
  ctx->failov_out_idx = fd_topo_find_tile_out_link( topo, tile, "votor_failov", tile->kind_id );
  ctx->failover_enabled = failov_in_idx!=ULONG_MAX;
  if( FD_UNLIKELY( ( ctx->hist_out_idx!=ULONG_MAX )!=ctx->failover_enabled || ( ctx->failov_out_idx!=ULONG_MAX )!=ctx->failover_enabled ) ) {
    FD_LOG_ERR(( "votor tile needs all of the failov_votor, votor_hist and votor_failov links or none of them" ));
  }
  if( FD_UNLIKELY( ctx->failover_enabled ) ) {
    fd_topo_link_t const * hist_out = &topo->links[ tile->out_link_id[ ctx->hist_out_idx ] ];
    ctx->hist_out_mem    = topo->workspaces[ topo->objs[ hist_out->dcache_obj_id ].wksp_id ].wksp;
    ctx->hist_out_chunk0 = fd_dcache_compact_chunk0( ctx->hist_out_mem, hist_out->dcache );
    ctx->hist_out_wmark  = fd_dcache_compact_wmark ( ctx->hist_out_mem, hist_out->dcache, hist_out->mtu );
    ctx->hist_out_chunk  = ctx->hist_out_chunk0;
    fd_topo_link_t const * failov_out = &topo->links[ tile->out_link_id[ ctx->failov_out_idx ] ];
    ctx->failov_out_mem    = topo->workspaces[ topo->objs[ failov_out->dcache_obj_id ].wksp_id ].wksp;
    ctx->failov_out_chunk0 = fd_dcache_compact_chunk0( ctx->failov_out_mem, failov_out->dcache );
    ctx->failov_out_wmark  = fd_dcache_compact_wmark ( ctx->failov_out_mem, failov_out->dcache, failov_out->mtu );
    ctx->failov_out_chunk  = ctx->failov_out_chunk0;
  }

  ctx->installed_by_failover    = 0;
  ctx->vote_authority           = 1;
  ctx->highest_unsent_slot      = ULONG_MAX;
  ctx->failover_hist_adopted    = 0;
  ctx->adopted_tip              = ULONG_MAX;
  ctx->hist_was_truncated       = 0;
  ctx->last_leader_slot         = ULONG_MAX;
  ctx->adopted_last_leader_slot = ULONG_MAX;
  ctx->last_vote_slot           = ULONG_MAX;
  ctx->root_slot                = ULONG_MAX;
  ctx->adopt_req_sz             = 0UL;
  ctx->hist_seq                 = 0UL;
  ctx->highest_completed_slot   = 0UL;
}

/* Copies an adoption request from the failover tile. */
static void
failover_adopt_copy( fd_votor_tile_t * ctx,
                     ulong             in_idx,
                     ulong             chunk,
                     ulong             sz ) {
  ctx->adopt_req_sz = sz;
  if( FD_LIKELY( sz<=sizeof(ctx->adopt_req) ) ) fd_memcpy( ctx->adopt_req, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), sz );
}

/* Responds to an adoption request, echoing its sequence number. */
static void
failover_adopt_response( fd_votor_tile_t *   ctx,
                       ulong               sig,
                       fd_stem_context_t * stem ) {
  fd_votor_adopt_result_t result;
  if( FD_UNLIKELY( ctx->adopt_req_sz<FD_VOTOR_ADOPT_REQ_HDR_SZ || ctx->adopt_req_sz>sizeof(ctx->adopt_req) ) ) {
    FD_LOG_WARNING(( "failover: refusing a vote history adoption of %lu bytes, it has no target identity", ctx->adopt_req_sz ));
    result = (fd_votor_adopt_result_t){
      .result     = FD_VOTOR_ADOPT_ERR_DECODE,
      .root       = ULONG_MAX,
      .vote_slot  = ULONG_MAX,
      .vote_bound = ULONG_MAX
    };
  } else if( FD_UNLIKELY( ctx->keyswitch_state!=FD_KEYSWITCH_STATE_UNLOCKED ||
                          fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ||
                          fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_LOG_WARNING(( "failover: rejecting a vote history adoption, an identity switch is in progress" ));
    result = (fd_votor_adopt_result_t){
      .result     = FD_VOTOR_ADOPT_ERR_INVALID,
      .root       = ULONG_MAX,
      .vote_slot  = ULONG_MAX,
      .vote_bound = ULONG_MAX
    };
  } else if( FD_UNLIKELY( ctx->vote_authority && ( ctx->installed_by_failover || failover_is_ranked( ctx ) ) ) ) {
    FD_LOG_WARNING(( "failover: rejecting a vote history adoption, this machine votes as its identity" ));
    result = (fd_votor_adopt_result_t){
      .result=FD_VOTOR_ADOPT_ERR_INVALID,
      .root=ULONG_MAX,
      .vote_slot=ULONG_MAX,
      .vote_bound=ULONG_MAX
    };
  } else {
    ulong boot_bound = ULONG_MAX;
    fd_votor_hist_t local;
    fd_votor_loop_failover_hist_export( ctx->votor, ULONG_MAX, &local );
    ulong tip = fd_votor_hist_tip( &local );
    if( tip!=ULONG_MAX ) boot_bound = fd_first_slot_in_window( tip )+FD_VOTOR_SLOTS_PER_WINDOW-1UL;
    result = failover_adopt_hist( ctx, (fd_pubkey_t const *)ctx->adopt_req, ctx->adopt_req+FD_VOTOR_ADOPT_REQ_HDR_SZ,
                                  ctx->adopt_req_sz-FD_VOTOR_ADOPT_REQ_HDR_SZ );
    if( FD_LIKELY( result.result==FD_VOTOR_ADOPT_SUCCESS ) ) {
      if( boot_bound!=ULONG_MAX ) {
        fd_votor_loop_failover_set_vote_bound( ctx->votor, boot_bound );
        failover_raise_leader_floor( ctx, boot_bound );
        result.vote_bound = fd_votor_loop_failover_get_vote_bound( ctx->votor );
      }
      ctx->vote_authority = 0;
      update_own_rank( ctx );
      update_own_bls_key( ctx );
    }
  }
  fd_memcpy( fd_chunk_to_laddr( ctx->failov_out_mem, ctx->failov_out_chunk ), &result, sizeof(result) );
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->failov_out_idx, sig, ctx->failov_out_chunk, sizeof(result), 0UL, tspub, tspub );
  ctx->failov_out_chunk = fd_dcache_compact_next( ctx->failov_out_chunk, sizeof(result), ctx->failov_out_chunk0, ctx->failov_out_wmark );
}

static void
handle_epoch( fd_votor_tile_t *           ctx,
              fd_epoch_info_msg_t const * msg ) {

  fd_epoch_info_t * epoch_info;
  if     ( FD_UNLIKELY( !ctx->curr_epoch_info ) ) epoch_info = &ctx->scratch.curr_epoch_info;
  else if( FD_UNLIKELY( !ctx->next_epoch_info ) ) epoch_info = &ctx->scratch.next_epoch_info;
  else if( FD_UNLIKELY( !ctx->prev_epoch_info ) ) epoch_info = &ctx->scratch.prev_epoch_info;
  else                                            epoch_info = ctx->prev_epoch_info;

  /* rank voters */

  fd_vote_stake_weight_t const * stakes    = fd_epoch_info_msg_stake_weights( msg );
  ulong                          stake_cnt = msg->staked_vote_cnt;
  FD_TEST( stake_cnt<=FD_VOTOR_VAT_MAX );

  known_key_t known[ 2UL*FD_VOTOR_VAT_MAX ];
  ulong       known_cnt = 0UL;
  fd_epoch_info_t const * src[2] = { ctx->curr_epoch_info, ctx->next_epoch_info };
  for( ulong j=0UL; j<2UL; j++ ) {
    if( !src[ j ] || src[ j ]==epoch_info ) continue; /* epoch_info is overwritten below */
    for( ulong r=0UL; r<src[ j ]->validator_cnt; r++ ) known[ known_cnt++ ] = (known_key_t){ .bls = src[ j ]->validators[ r ].bls_key, .pub = &src[ j ]->pubkeys[ r ] };
  }
  sort_known_key_inplace( known, known_cnt );

  sort_voter_t voters[FD_VOTOR_VAT_MAX];
  ulong        voter_cnt = 0UL;
  for( ulong i=0UL; i<stake_cnt; i++ ) {
    if( FD_UNLIKELY( !stakes[i].stake ) ) continue;
    ulong k = sort_known_key_split( known, known_cnt, (known_key_t){ .bls = stakes[i].bls_key } );
    if( FD_LIKELY( k<known_cnt && !memcmp( known[ k ].bls, stakes[i].bls_key, FD_BLS_PUB_COMPRESSED_SZ ) ) ) voters[voter_cnt].pub = *known[ k ].pub;
    else if( FD_UNLIKELY( fd_bls_pub_de( &voters[voter_cnt].pub, stakes[i].bls_key, FD_BLS_PUB_COMPRESSED_SZ ) ) ) continue;
    voters[voter_cnt].bls   = stakes[i].bls_key;
    voters[voter_cnt].id    = stakes[i].id_key.uc;
    voters[voter_cnt].stake = stakes[i].stake;
    voters[voter_cnt].idx   = i;
    voters[voter_cnt].dup   = 0;
    voter_cnt++;
  }

  sort_voter_bls_inplace( voters, voter_cnt );
  for( ulong i=1UL; i<voter_cnt; i++ ) if( FD_UNLIKELY( !memcmp( voters[i-1UL].bls, voters[i].bls, FD_BLS_PUB_COMPRESSED_SZ ) ) ) voters[i-1UL].dup = voters[i].dup = 1;
  sort_voter_id_inplace( voters, voter_cnt );
  for( ulong i=1UL; i<voter_cnt; i++ ) if( FD_UNLIKELY( !memcmp( voters[i-1UL].id,  voters[i].id,  sizeof(fd_pubkey_t)      ) ) ) voters[i-1UL].dup = voters[i].dup = 1;
  epoch_info->validator_cnt = 0;
  for( ulong i=0UL; i<voter_cnt; i++ ) if( FD_LIKELY( !voters[i].dup ) ) voters[epoch_info->validator_cnt++] = voters[i];
  sort_voter_stake_inplace( voters, epoch_info->validator_cnt );

  epoch_info->total_stake = 0UL;
  for( ulong i=0UL; i<epoch_info->validator_cnt; i++ ) {
    ulong                 idx            = voters[i].idx;
    fd_validator_info_t * validator_info = epoch_info->validators + i;
    memset( validator_info, 0, sizeof(fd_validator_info_t) );
    validator_info->id    = i;
    validator_info->stake = stakes[idx].stake;
    memcpy( validator_info->id_key,   stakes[idx].id_key.uc,   sizeof(fd_pubkey_t)      );
    memcpy( validator_info->vote_key, stakes[idx].vote_key.uc, sizeof(fd_pubkey_t)      );
    memcpy( validator_info->bls_key,  stakes[idx].bls_key,     FD_BLS_PUB_COMPRESSED_SZ );
    epoch_info->pubkeys[i]   = voters[i].pub;
    epoch_info->total_stake += validator_info->stake;
  }

  /* swap pointers */

  if( FD_UNLIKELY( !ctx->curr_epoch_info ) ) {
    ctx->curr_epoch_info = epoch_info;
    ctx->curr_epoch_slot = msg->start_slot;
  } else {
    if( FD_LIKELY( ctx->next_epoch_info ) ) {
      ctx->prev_epoch_info = ctx->curr_epoch_info;
      ctx->prev_epoch_slot = ctx->curr_epoch_slot;
      ctx->curr_epoch_info = ctx->next_epoch_info;
      ctx->curr_epoch_slot = ctx->next_epoch_slot;
    }
    ctx->next_epoch_info = epoch_info;
    ctx->next_epoch_slot = msg->start_slot;
  }

  /* mark all for deletion */

  for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
    peer_t * peer = &ctx->peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
    peer->prev_rank = USHORT_MAX;
    peer->curr_rank = USHORT_MAX;
    peer->next_rank = USHORT_MAX;
  }

  /* unmark all ranked in prev epoch */

  ulong prev_cnt = ctx->prev_epoch_info ? ctx->prev_epoch_info->validator_cnt : 0UL;
  for( ulong rank=0UL; rank<prev_cnt; rank++ ) {
    fd_pubkey_t id_key;
    memcpy( id_key.uc, ctx->prev_epoch_info->validators[ rank ].id_key, sizeof(fd_pubkey_t) );

    peer_t * peer = peers_query( ctx->peers, id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) {
      peer                 = peers_insert( ctx->peers, id_key );
      peer->curr_rank      = USHORT_MAX;
      peer->next_rank      = USHORT_MAX;
      peer->tx_conn        = NULL;
      memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
      peer->ban_ts         = 0L;
      peer->conn_ts        = 0L;
      peer->conn_backoff   = 0L;
      peer->reconn_pending = 0;
    }
    peer->prev_rank = (ushort)rank;
  }

  /* unmark all ranked in curr epoch */

  ushort own_rank = USHORT_MAX; /* our own rank in the new epoch */
  for( ulong rank=0UL; rank<ctx->curr_epoch_info->validator_cnt; rank++ ) {
    fd_pubkey_t id_key;
    memcpy( id_key.uc, ctx->curr_epoch_info->validators[ rank ].id_key, sizeof(fd_pubkey_t) );
    if( FD_UNLIKELY( ctx->curr_epoch_info==epoch_info && fd_pubkey_eq( &id_key, &ctx->id_key ) ) ) own_rank = (ushort)rank;

    peer_t * peer = peers_query( ctx->peers, id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) {
      peer                 = peers_insert( ctx->peers, id_key );
      peer->prev_rank      = USHORT_MAX;
      peer->next_rank      = USHORT_MAX;
      peer->tx_conn        = NULL;
      memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
      peer->ban_ts         = 0L;
      peer->conn_ts        = 0L;
      peer->conn_backoff   = 0L;
      peer->reconn_pending = 0;
    }
    peer->curr_rank = (ushort)rank;
  }

  /* unmark all ranked in next epoch */

  ulong next_cnt = ctx->next_epoch_info ? ctx->next_epoch_info->validator_cnt : 0UL;
  for( ulong rank=0UL; rank<next_cnt; rank++ ) {
    fd_pubkey_t id_key;
    memcpy( id_key.uc, ctx->next_epoch_info->validators[ rank ].id_key, sizeof(fd_pubkey_t) );
    if( FD_UNLIKELY( ctx->next_epoch_info==epoch_info && fd_pubkey_eq( &id_key, &ctx->id_key ) ) ) own_rank = (ushort)rank;

    peer_t * peer = peers_query( ctx->peers, id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) {
      peer                 = peers_insert( ctx->peers, id_key );
      peer->prev_rank      = USHORT_MAX;
      peer->curr_rank      = USHORT_MAX;
      peer->tx_conn        = NULL;
      memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
      peer->ban_ts         = 0L;
      peer->conn_ts        = 0L;
      peer->conn_backoff   = 0L;
      peer->reconn_pending = 0;
    }
    peer->next_rank = (ushort)rank;
  }

  /* quic_connect new peers */

  for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
    peer_t * peer = &ctx->peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
    contact_info_t const * ci = contact_infos_query( ctx->contact_infos, peer->id_key, NULL );
    if( FD_LIKELY( ci ) ) quic_client_connect( ctx, peer, ci, fd_clock_tile_now( ctx->clock ) );
  }

  /* quic_conn_close evicted peers */

  for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); ) {
    peer_t * peer = &ctx->peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) {
      slot++;
      continue;
    }
    if( FD_LIKELY( peer->prev_rank != USHORT_MAX || peer->curr_rank != USHORT_MAX || peer->next_rank != USHORT_MAX ) ) {
      slot++;
      continue;
    }
    if( FD_LIKELY( peer->tx_conn ) ) {
      fd_quic_conn_set_context( peer->tx_conn, NULL );
      fd_quic_conn_close( peer->tx_conn, QUIC_CLOSE_CODE_NOT_ADMITTED );
      peer->tx_conn = NULL;
    }
    for( ulong i=0UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) {
      if( FD_UNLIKELY( !peer->rx_conn[ i ] ) ) continue;
      fd_quic_conn_set_context( peer->rx_conn[ i ], NULL );
      fd_quic_conn_close( peer->rx_conn[ i ], QUIC_CLOSE_CODE_NOT_ADMITTED );
      peer->rx_conn[ i ] = NULL;
    }
    if( FD_UNLIKELY( peer->reconn_pending ) ) {
      for( ulong i=0UL; i<reconn_prq_cnt( ctx->reconn_prq ); i++ ) {
        if( FD_UNLIKELY( fd_pubkey_eq( &ctx->reconn_prq[i].id_key, &peer->id_key ) ) ) {
          reconn_prq_remove( ctx->reconn_prq, i );
          break;
        }
      }
    }
    contact_info_t * ci = contact_infos_query( ctx->contact_infos, peer->id_key, NULL );
    if( FD_UNLIKELY( ci && ci->removed ) ) contact_infos_remove( ctx->contact_infos, ci );
    peers_remove( ctx->peers, peer ); /* relocates, so reconsider the freed slot */
  }

  /* The latest epoch's slot time, only for the connect-ahead estimate:
     votor times each window's skip deadlines by its own epoch's. */

  ctx->ns_per_slot     = (long)msg->ns_per_slot;
  ctx->epoch_slot_cnt  = msg->slot_cnt;

  if( FD_UNLIKELY( ctx->failover_enabled && !ctx->vote_authority ) ) own_rank = USHORT_MAX;
  fd_votor_pool_advance_epoch( ctx->pool,  epoch_info,       own_rank, msg->start_slot );
  fd_votor_loop_advance_epoch( ctx->votor, ctx->ns_per_slot, own_rank, msg->start_slot, NULL );
  update_own_bls_key( ctx );

  /* update our leader schedule */

  fd_multi_epoch_leaders_epoch_msg_init( ctx->mleaders, msg );
  fd_multi_epoch_leaders_epoch_msg_fini( ctx->mleaders );
  /* Slot 0 is genesis.  Slot 1 is ParentReady on genesis (see
     fd_parent_ready_tracker_mark_root) even though it does not start a
     window. */
  if( FD_UNLIKELY( ctx->next_leader_slot==ULONG_MAX ) ) ctx->next_leader_slot = find_next_leader_slot( ctx, fd_ulong_max( msg->start_slot, 1UL ) );

  ctx->init = !!ctx->next_epoch_info && fd_votor_pool_finalized_slot( ctx->pool )!=ULONG_MAX && !!ctx->shred_version && wfs_is_ready( ctx );
}

static void
handle_gossip( fd_votor_tile_t *                  ctx,
               ulong                              sig,
               fd_gossip_update_message_t const * msg ) {

  fd_pubkey_t id_key;
  memcpy( id_key.uc, msg->origin, sizeof(fd_pubkey_t) );
  if( FD_UNLIKELY( peers_key_inval( id_key ) ) ) return;

  contact_info_t * ci   = contact_infos_query( ctx->contact_infos, id_key, NULL );
  peer_t *         peer = peers_query        ( ctx->peers,         id_key, NULL );

  switch( sig ) {
  case FD_GOSSIP_UPDATE_TAG_CONTACT_INFO: {
    fd_gossip_socket_t const * socket = &msg->contact_info->value->sockets[FD_GOSSIP_CONTACT_INFO_SOCKET_ALPENGLOW];
    uint                       ip4    = fd_uint_if( !socket->is_ipv6, socket->ip4, 0U );
    ushort                     port   = fd_ushort_bswap( socket->port );

    /* ip 0 or port 0 is invalid to connect to, remove them */

    if( FD_UNLIKELY( !ip4 || !port ) ) {
      if( FD_LIKELY( ci ) ) contact_infos_remove( ctx->contact_infos, ci );
      return;
    }

    /* short-circuit ci, if it didn't change (common case) */

    if( FD_LIKELY( ci && ci->ip4==ip4 && ci->port==port ) ) { ci->removed = 0; return; }

    /* upsert the ci */

    if( FD_UNLIKELY( !ci ) ) ci = contact_infos_insert( ctx->contact_infos, id_key );
    ci->ip4     = ip4;
    ci->port    = port;
    ci->removed = 0;
    if( FD_LIKELY( !peer ) ) return;
    if( FD_UNLIKELY( peer->tx_conn ) ) {
      fd_quic_conn_set_context( peer->tx_conn, NULL );
      fd_quic_conn_close( peer->tx_conn, 0U );
      peer->tx_conn = NULL;
    }
    peer->conn_backoff = 0L;
    quic_client_connect( ctx, peer, ci, fd_clock_tile_now( ctx->clock ) );
    break;
  }
  case FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE:
    if( FD_LIKELY  ( ci && !peer ) ) contact_infos_remove( ctx->contact_infos, ci );
    if( FD_UNLIKELY( ci &&  peer ) ) ci->removed = 1; /* a peer's is kept, to redial its last address */
    break;
  default:
    FD_LOG_ERR(( "unexpected gossip sig %lu", sig ));
  }
}

static void
handle_replay( fd_votor_tile_t *           ctx,
               ulong                       sig,
               fd_replay_message_t const * replay ) {

  fd_block_footer_t const * footer = NULL;
  switch( sig ) {
  case REPLAY_SIG_SLOT_COMPLETED: {
    fd_replay_slot_completed_t const * slot_completed  = &replay->slot_completed;
    fd_block_id_t                      block_id        = fd_block_id( slot_completed->slot,        slot_completed->block_id.uc        );
    fd_block_id_t                      parent_block_id = fd_block_id( slot_completed->parent_slot, slot_completed->parent_block_id.uc );
    if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_slot_completed( ctx, slot_completed );
    ctx->completed_block = block_id;
    if( FD_UNLIKELY( fd_votor_pool_finalized_slot( ctx->pool )==ULONG_MAX ) ) {
      ctx->boot_block_id = block_id;

      /* A cluster restart, booting at the wait-for-supermajority slot,
         starts a new fork, so votes before it no longer bind, as in
         Agave's maybe_cluster_restart_with_hard_fork. */

      if( FD_UNLIKELY( fd_wfs_mode( ctx->wfs_slot, ctx->wfs_hash_is_zero, (ulong)ctx->wfs_shred_version, block_id.slot )==FD_WFS_MODE_MATCH && ctx->vote_history_slot ) ) {
        FD_LOG_WARNING(( "cluster restart at slot %lu, discarding the vote history floor %lu", block_id.slot, ctx->vote_history_slot ));
        ctx->vote_history_slot         = 0UL;
        ctx->highest_vote_or_lead_slot = 0UL;
        ctx->keyswitch_leader_slot     = 0UL;
        ctx->next_leader_slot          = fd_multi_epoch_leaders_get_next_slot( ctx->mleaders, fd_ulong_max( ctx->curr_epoch_slot, 1UL ), &ctx->id_key );
      }

      if( block_id.slot==0UL ) fd_votor_pool_from_genesis ( ctx->pool, &block_id );
      else                     fd_votor_pool_from_snapshot( ctx->pool, &block_id );
      int wfs = wfs_is_ready( ctx );
      /* Without ipecho's shred version, init must be deferred. */
      if( FD_LIKELY( ctx->shred_version ) ) {
        long now = fd_clock_tile_now( ctx->clock );
        fd_votor_loop_init( ctx->votor, &block_id, now, ctx->ns_per_slot, ctx->shred_version, NULL, NULL ); /* votes are signed in request_vote_sign */
        ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, block_id.slot );
        if( FD_LIKELY( wfs ) ) fd_votor_loop_arm_skip_timeouts( ctx->votor, now );
      }
      ctx->init = !!ctx->next_epoch_info && !!ctx->shred_version && wfs;
    } else if( FD_UNLIKELY( block_id.slot!=0 ) ) {
      fd_votor_pool_add_block( ctx->pool, &block_id, &parent_block_id, ctx->scratch.bad );
      if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, block_id.slot );
    }
    fd_block_info_t block_info = { .parent = parent_block_id };
    memcpy( &block_info.hash, &block_id.hash, sizeof(fd_block_hash_t) );
    if( FD_LIKELY( ctx->init ) ) fd_votor_loop_process_replay( ctx->votor, block_id.slot, &block_info );

    ulong           reward_slot = block_id.slot-FD_VOTOR_REWARD_SLOT_DELTA;
    reward_vote_t * rv          = &ctx->reward_votes[ reward_slot%REWARD_VOTE_MAX ];
    if( FD_UNLIKELY( block_id.slot>=FD_VOTOR_REWARD_SLOT_DELTA && rv->slot==reward_slot ) ) rv->slot = ULONG_MAX;

    footer = &slot_completed->footer;
    break;
  }
  case REPLAY_SIG_SLOT_DEAD:
    footer = &replay->slot_dead.footer;
    break;
  default:
    FD_LOG_ERR(( "unexpected replay sig %lu", sig ));
  }

  if( FD_UNLIKELY( !ctx->init ) ) return;

  /* Replay verified these certs before publishing the footer (or, as
     leader, built them from ours), so skip re-verifying them. */
  fd_cert_t * cert = &ctx->scratch.cert;
  if( FD_LIKELY( footer->has_fast_final_cert ) ) {
    *cert = (fd_cert_t){ .kind = FD_CERT_KIND_FAST_FINAL, .fast_final = { .slot = footer->fast_final_cert.slot, .shred_version = ctx->shred_version } };
    memcpy( &cert->fast_final.block_hash, footer->fast_final_cert.block_id.uc, sizeof(fd_block_hash_t) );
    fd_bls_set_copy( cert->fast_final.agg.set, footer->fast_final_cert.signer_set );
    FD_TEST( !fd_bls_sig_de_compressed( &cert->fast_final.agg.sig, footer->fast_final_cert.sig ) );
    fd_votor_pool_add_cert( ctx->pool, cert, 1, ctx->scratch.bad );
    if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, cert->fast_final.slot );
  } else if( FD_LIKELY( footer->has_final_cert ) ) {
    *cert = (fd_cert_t){ .kind = FD_CERT_KIND_FINAL, .final = { .slot = footer->final_cert.slot, .shred_version = ctx->shred_version } };
    fd_bls_set_copy( cert->final.agg.set, footer->final_cert.signer_set );
    FD_TEST( !fd_bls_sig_de_compressed( &cert->final.agg.sig, footer->final_cert.sig ) );
    fd_votor_pool_add_cert( ctx->pool, cert, 1, ctx->scratch.bad );
    if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, cert->final.slot );

    *cert = (fd_cert_t){ .kind = FD_CERT_KIND_NOTAR, .notar = { .slot = footer->notar_cert.slot, .shred_version = ctx->shred_version } };
    memcpy( &cert->notar.block_hash, footer->notar_cert.block_id.uc, sizeof(fd_block_hash_t) );
    fd_bls_set_copy( cert->notar.agg.set, footer->notar_cert.signer_set );
    FD_TEST( !fd_bls_sig_de_compressed( &cert->notar.agg.sig, footer->notar_cert.sig ) );
    fd_votor_pool_add_cert( ctx->pool, cert, 1, ctx->scratch.bad );
    if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, cert->notar.slot );
  }
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return fd_ulong_max( alignof(fd_votor_tile_t), fd_quic_align() );
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_votor_tile_t),       sizeof(fd_votor_tile_t)                                                 );
  l = FD_LAYOUT_APPEND( l, auth_vtr_align(),               auth_vtr_footprint()                                                    );
  l = FD_LAYOUT_APPEND( l, fd_quic_align(),                fd_quic_footprint( &quic_client_limits )                                );
  l = FD_LAYOUT_APPEND( l, fd_quic_align(),                fd_quic_footprint( &quic_server_limits )                                );
  l = FD_LAYOUT_APPEND( l, fd_votor_pool_align(),          fd_votor_pool_footprint( tile->votor.slot_max, QUIC_DGRAM_BURST, VOTOR_SIG_PG_PER_SLOT*tile->votor.slot_max ) );
  l = FD_LAYOUT_APPEND( l, fd_votor_loop_align(),          fd_votor_loop_footprint( tile->votor.slot_max )                         );
  l = FD_LAYOUT_APPEND( l, peers_align(),                  peers_footprint( PEERS_LG_SLOT_CNT )                                    );
  l = FD_LAYOUT_APPEND( l, contact_infos_align(),          contact_infos_footprint( CONTACT_INFOS_LG_SLOT_CNT )                    );
  l = FD_LAYOUT_APPEND( l, reconn_prq_align(),             reconn_prq_footprint( RECONN_MAX )                                      );
  l = FD_LAYOUT_APPEND( l, fd_multi_epoch_leaders_align(), fd_multi_epoch_leaders_footprint()                                      );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static void
during_housekeeping( fd_votor_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) fd_clock_tile_recal( ctx->clock );

  /* Spread handshakes to newly ranked peers across 10 seconds. */

  if( FD_UNLIKELY( ctx->conn_ahead_slot!=ctx->next_epoch_slot ) ) {
    peer_t const * self = peers_query( ctx->peers, ctx->id_key, NULL );
    ulong          root = fd_votor_pool_finalized_slot( ctx->pool );
    if( FD_UNLIKELY( !self || self->curr_rank!=USHORT_MAX || self->next_rank==USHORT_MAX ) ) {
      ctx->conn_ahead_slot = ctx->next_epoch_slot;
    } else if( FD_UNLIKELY( root!=ULONG_MAX && ( root>=ctx->next_epoch_slot || (long)( ctx->next_epoch_slot-root )*ctx->ns_per_slot<=QUIC_CLIENT_CONN_AHEAD_NS ) ) ) {
      ctx->conn_ahead_slot = ctx->next_epoch_slot;
      ulong cnt = 0UL;
      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t const * peer = &ctx->peers[ slot ];
        cnt += (ulong)( !peers_key_inval( peer->id_key ) && peer!=self && !peer->tx_conn && !peer->reconn_pending && contact_infos_query( ctx->contact_infos, peer->id_key, NULL ) );
      }
      long  now = fd_clock_tile_now( ctx->clock );
      ulong idx = 0UL;
      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t * peer = &ctx->peers[ slot ];
        if( FD_UNLIKELY( peers_key_inval( peer->id_key ) || peer==self || peer->tx_conn || peer->reconn_pending || !contact_infos_query( ctx->contact_infos, peer->id_key, NULL ) ) ) continue;
        reconn_t reconn = { .timeout = now+(long)idx*(QUIC_CLIENT_CONN_AHEAD_NS/2L)/(long)cnt, .id_key = peer->id_key };
        reconn_prq_insert( ctx->reconn_prq, &reconn );
        peer->reconn_pending = 1;
        idx++;
      }
    }
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->auth_vtr_keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    fd_keyswitch_state( ctx->auth_vtr_keyswitch, FD_KEYSWITCH_STATE_UNLOCKED );
  }

  /* Important invariant is that the sign tile has already been updated
     and that the votor is fully in sync with the sign tile. */

  /* The sign tiles drop the authorized voters' keys once a clear
     completes, so it waits until every vote decided before it has been
     signed. */

  int av_pending = fd_keyswitch_state_query( ctx->auth_vtr_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING;
  int av_drain   = fd_keyswitch_param_query( ctx->auth_vtr_keyswitch )==FD_KEYSWITCH_PARAM_AV_CLEAR && ( fd_votor_loop_metrics( ctx->votor ).vote_events_cnt || ctx->vote_sign_cnt );
  if( FD_UNLIKELY( av_pending && !av_drain ) ) {
    ulong          param = fd_keyswitch_param_query( ctx->auth_vtr_keyswitch );
    auth_vtr_key_t bls_key;
    if( FD_LIKELY( param==FD_KEYSWITCH_PARAM_AV_ADD ) ) {

      /* For a new authorized voter, derive the BLS pubkey from the sign
         tile and add to the auth voter map. */

      if( FD_UNLIKELY( ctx->auth_vtr_path_cnt==FD_KEYGUARD_AUTH_VOTERS_MAX ) ) FD_LOG_CRIT(( "keyswitch: too many authorized voters, keys not synced up with sign tile" ));
      fd_keyguard_client_bls_pubkey( ctx->keyguard_client, bls_key.uc, ctx->auth_vtr_path_cnt );
      auth_vtr_t const * exists = auth_vtr_query_const( ctx->auth_vtr, bls_key, NULL );
      if( FD_UNLIKELY( exists && exists->paths_idx!=ULONG_MAX ) ) FD_LOG_CRIT(( "keyswitch: duplicate authorized voter key, keys not synced up with sign tile" ));
      if( FD_LIKELY( !exists ) ) auth_vtr_insert( ctx->auth_vtr, bls_key )->paths_idx = ctx->auth_vtr_path_cnt;
      ctx->auth_vtr_path_cnt++;

    } else if( FD_LIKELY( param==FD_KEYSWITCH_PARAM_AV_CLEAR ) ) {

      /* Nuke the entire set of auth voters and just rederive the BLS
         pubkey for the identity from the sign tile. */

      load_keys( ctx, 0UL );
    } else {
      FD_LOG_CRIT(( "keyswitch: unexpected authorized voter operation %lu", param ));
    }

    /* The epochs votor holds chose their keys when they advanced, so
       choose them again for each of them. */

    FD_LOG_INFO(( "keyswitch: authorized voter count is now %lu", ctx->auth_vtr_path_cnt ));
    update_own_bls_key( ctx );
    fd_keyswitch_state( ctx->auth_vtr_keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }

  /* Identity key switch.  The admin tile halts votor right after replay
     but there may be frags in flight.  Votor needs to consume up to and
     including the latest recorded replay message.  Votor also needs to
     wait for all outgoing votes to drain as well, signing requests
     included, so no old identity signature arrives after the switch, and
     for queued pool events, which the pool decided with the old
     identity's rank. */

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    if( FD_UNLIKELY( fd_seq_lt( ctx->replay_in_seq, fd_keyswitch_param_query( ctx->id_keyswitch ) ) ) ) return;

    /* Halt signing at first.  The votes already queued were decided as
       the old identity, so they are still signed. */

    if( FD_LIKELY( ctx->keyswitch_state==FD_KEYSWITCH_STATE_UNLOCKED ) ) ctx->vote_sign_halt = fd_votor_loop_metrics( ctx->votor ).vote_events_cnt;
    ctx->keyswitch_state = FD_KEYSWITCH_STATE_SWITCH_PENDING;

    /* If votes and pool events drained close quic conns and update
       leader tracking.  The pool queue drains only under ctx->init,
       so waiting on it while held never completes: a late ipecho
       stalls there, and under WFS the boot ParentReady sits in
       it for the whole wait.  Skipping it is safe because no vote
       built while halted is signed, so none decided under the old
       identity goes out. */

    if( FD_LIKELY( !fd_votor_loop_metrics( ctx->votor ).vote_events_cnt && !ctx->vote_sign_cnt &&
                   ( !ctx->init || !fd_votor_pool_metrics( ctx->pool ).pool_events_cnt ) ) ) {

      /* Save the votes drained since the halt as the old identity.  The
         admin tile switches the sign tile only after this completes. */

      if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) write_vote_history( ctx );
      /* Leaving an identity saves its file as its .bak, and hands the
         spare, the .bak votor holds, to the new identity as its staging
         file.  The new identity's file is named only once it is written
         at unhalt, so a restart before then finds no file and refuses to
         boot rather than reading an empty one as never voted. */

      if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) {
        FD_BASE58_ENCODE_32_BYTES( ctx->id_key.uc,           id_key_b58 );
        FD_BASE58_ENCODE_32_BYTES( ctx->id_keyswitch->bytes, switch_b58 );
        FD_BASE58_ENCODE_32_BYTES( ctx->id_key_bak.uc,       spare_b58  );
        char swp       [ PATH_MAX ];
        char bin       [ PATH_MAX ];
        char bak       [ PATH_MAX ];
        char spare     [ PATH_MAX ];
        char switch_swp[ PATH_MAX ];
        char switch_bin[ PATH_MAX ];
        char switch_bak[ PATH_MAX ];
        FD_TEST( fd_cstr_printf_check( swp,        PATH_MAX, NULL, "vote_history-%s.bin.swp", id_key_b58 ) );
        FD_TEST( fd_cstr_printf_check( bin,        PATH_MAX, NULL, "vote_history-%s.bin",     id_key_b58 ) );
        FD_TEST( fd_cstr_printf_check( bak,        PATH_MAX, NULL, "vote_history-%s.bin.bak", id_key_b58 ) );
        FD_TEST( fd_cstr_printf_check( spare,      PATH_MAX, NULL, "vote_history-%s.bin.bak", spare_b58  ) );
        FD_TEST( fd_cstr_printf_check( switch_swp, PATH_MAX, NULL, "vote_history-%s.bin.swp", switch_b58 ) );
        FD_TEST( fd_cstr_printf_check( switch_bin, PATH_MAX, NULL, "vote_history-%s.bin",     switch_b58 ) );
        FD_TEST( fd_cstr_printf_check( switch_bak, PATH_MAX, NULL, "vote_history-%s.bin.bak", switch_b58 ) );
        int spare_mine   = fd_pubkey_eq( &ctx->id_key_bak, &ctx->id_key );
        int spare_switch = !memcmp( ctx->id_key_bak.uc, ctx->id_keyswitch->bytes, sizeof(fd_pubkey_t) );
        if( FD_UNLIKELY( ctx->vote_history_bak_full && !spare_mine && !spare_switch ) ) {
          FD_LOG_WARNING(( "reusing vote history file %s for %s.  Copy it out first to keep that identity's vote history", spare, switch_bin ));
        }
        FD_LOG_NOTICE(( "vote history file %s saved as %s", bin, bak ));
        if( FD_UNLIKELY( !spare_switch && syscall( SYS_renameat2, ctx->vote_history_fd_dir, switch_bin, ctx->vote_history_fd_dir, switch_bak, 0 ) && errno!=ENOENT ) )
          FD_LOG_ERR(( "renameat2(%s, %s) failed (%i-%s)", switch_bin, switch_bak, errno, fd_io_strerror( errno ) ));
        if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->vote_history_fd_dir, spare, ctx->vote_history_fd_dir, switch_swp, 0 ) ) )
          FD_LOG_ERR(( "renameat2(%s, %s) failed (%i-%s)", spare, switch_swp, errno, fd_io_strerror( errno ) ));
        if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->vote_history_fd_dir, bin, ctx->vote_history_fd_dir, bak, 0 ) ) )
          FD_LOG_ERR(( "renameat2(%s, %s) failed (%i-%s)", bin, bak, errno, fd_io_strerror( errno ) ));
        int fd = ctx->vote_history_fd_bak;
        ctx->vote_history_fd_bak   = ctx->vote_history_fd;
        ctx->vote_history_fd       = ctx->vote_history_fd_swp;
        ctx->vote_history_fd_swp   = fd;
        ctx->id_key_bak            = ctx->id_key;
        ctx->vote_history_bak_full = 1;
      }
      memcpy( ctx->id_key.uc, ctx->id_keyswitch->bytes, sizeof(fd_pubkey_t) );
      ctx->vote_history_slot         = fd_ulong_max( FD_LOAD( ulong, ctx->id_keyswitch->bytes+32UL ), fd_first_slot_in_window( ctx->highest_vote_or_lead_slot )+FD_VOTOR_SLOTS_PER_WINDOW );
      ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, fd_ulong_sat_sub( ctx->vote_history_slot, 1UL ) );
      fd_quic_set_identity_public_key( ctx->quic_client, ctx->id_key.uc );
      fd_quic_set_identity_public_key( ctx->quic_server, ctx->id_key.uc );
      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t * peer = &ctx->peers[ slot ];
        if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
        if( FD_LIKELY( peer->tx_conn ) ) {
          fd_quic_conn_set_context( peer->tx_conn, NULL );
          fd_quic_conn_close( peer->tx_conn, 0U );
          peer->tx_conn = NULL;
        }
      }

      /* Keep established server conns, which identify the peer, not us.
         Close handshakes in progress, which are not yet rx_conns and
         would complete as the old identity. */

      fd_quic_state_t * server_state = fd_quic_get_state( ctx->quic_server );
      for( ulong i=0UL; i<ctx->quic_server->limits.conn_cnt; i++ ) {
        fd_quic_conn_t * conn = fd_quic_conn_at_idx( server_state, i );
        if( FD_LIKELY( conn->state!=FD_QUIC_CONN_STATE_HANDSHAKE && conn->state!=FD_QUIC_CONN_STATE_HANDSHAKE_COMPLETE ) ) continue;
        fd_quic_conn_set_context( conn, NULL );
        fd_quic_conn_close( conn, 0U );
      }
      for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;
      for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx->reward_certs[ i ] = (reward_cert_t){ .slot = ULONG_MAX };

      /* Skip the window in progress, it may already have a leader, and
         those below the floor, which the identity may have voted or led
         in here or on another machine. */

      ctx->keyswitch_leader_slot = fd_ulong_sat_add( fd_first_slot_in_window( ctx->highest_parent_ready_slot ), FD_VOTOR_SLOTS_PER_WINDOW );
      ctx->next_leader_slot      = find_next_leader_slot( ctx, ctx->curr_epoch_slot );
      if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_switched( ctx );
      ctx->keyswitch_state  = FD_KEYSWITCH_STATE_COMPLETED;
      ctx->vote_sign_halt   = 0UL;
      fd_keyswitch_state( ctx->id_keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
    }
  }

  /* Once we can resume signing load auth voters and reconn to peers.
     Votor signs nothing in slots it already voted in. */

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_CHECK_CRIT( ctx->keyswitch_state==FD_KEYSWITCH_STATE_COMPLETED, "state machine corruption" );
    load_keys( ctx, ctx->auth_vtr_path_cnt );
    /* A failover promotion adopted its votes per slot, so it votes on in the adopted window. The file still covers it for a restart. */
    if( FD_LIKELY( !ctx->installed_by_failover ) ) ctx->vote_history_slot = fd_ulong_max( ctx->vote_history_slot, fd_first_slot_in_window( ctx->highest_vote_or_lead_slot )+FD_VOTOR_SLOTS_PER_WINDOW );
    if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) write_vote_history( ctx ); /* the sign tile has the new key, so its floor is on disk before it votes */
    ctx->keyswitch_state = FD_KEYSWITCH_STATE_UNLOCKED;
    update_own_rank( ctx );
    update_own_bls_key( ctx );
    fd_votor_pool_standstill_iter_init( ctx->standstill_iter, ctx->pool ); /* its next vote was copied as the old identity */
    for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
      peer_t * peer = &ctx->peers[ slot ];
      if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
      contact_info_t const * ci = contact_infos_query( ctx->contact_infos, peer->id_key, NULL );
      if( FD_LIKELY( ci ) ) quic_client_connect( ctx, peer, ci, fd_clock_tile_now( ctx->clock ) );
    }
    fd_keyswitch_state( ctx->id_keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

/* active_conn_cnt is the number of ACTIVE client conns.  Every tx_conn
   is a client conn, so with none a broadcast walk would send nothing. */

static inline ulong
active_conn_cnt( fd_votor_tile_t const * ctx ) {
  return ctx->quic_client->metrics.conn_state_cnt[ FD_QUIC_CONN_STATE_ACTIVE ];
}

static inline long
next_deadline( fd_votor_tile_t * ctx ) {
  long reconn = reconn_prq_cnt( ctx->reconn_prq ) ? ctx->reconn_prq[ 0 ].timeout : LONG_MAX;
  long next   = fd_long_min( fd_long_min( fd_quic_get_next_wakeup( ctx->quic_client ), fd_quic_get_next_wakeup( ctx->quic_server ) ), reconn );
  if( FD_LIKELY( ctx->init ) ) {
    next = fd_long_min( next, fd_votor_loop_next_skip_timeout( ctx->votor ) );
    next = fd_long_min( next, ctx->standstill_ts );
    for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) {
      reward_vote_t const * rv = &ctx->reward_votes[ i ];
      if( FD_LIKELY( rv->slot==ULONG_MAX || rv->retry_ts>=next ) ) continue;
      next = rv->retry_ts;
    }
    for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) {
      reward_cert_t const * rc = &ctx->reward_certs[ i ];
      if( FD_LIKELY( rc->dirty ) ) next = fd_long_min( next, rc->publish_ts+REWARD_REPUBLISH_NS );
    }
  }
  if( FD_UNLIKELY( ctx->gui.rec_cnt ) ) next = fd_long_min( next, ctx->gui.rec_ts+FD_VOTOR_GUI_FLUSH_NS );
  return next==LONG_MAX ? LONG_MAX : fd_clock_tile_wallclock_to_tickcount( ctx->clock, next );
}

static void
metrics_write( fd_votor_tile_t * ctx ) {
  FD_MCNT_ENUM_COPY( VOTOR, DATAGRAM_RX, ctx->metrics.datagram_rx );
  FD_MCNT_ENUM_COPY( VOTOR, VOTE_RX,     ctx->metrics.vote_rx     );
  FD_MCNT_ENUM_COPY( VOTOR, CERT_RX,     ctx->metrics.cert_rx     );

  FD_MCNT_SET  ( VOTOR, VOTE_HISTORY_FILE_WRITTEN,    ctx->metrics.vote_history_write     );
  FD_MGAUGE_SET( VOTOR, WAIT_TO_VOTE_SLOT,            ctx->vote_history_slot              );

  fd_votor_loop_metrics_t votor_metrics = fd_votor_loop_metrics( ctx->votor );
  FD_MGAUGE_SET( VOTOR, VOTING_SLOT_USED,        votor_metrics.slot_state_pool_used );
  FD_MGAUGE_SET( VOTOR, VOTING_SLOT_FREE,        votor_metrics.slot_state_pool_free );
  FD_MGAUGE_SET( VOTOR, HIGHEST_FINAL_CERT_SLOT, fd_ulong_if( votor_metrics.highest_final_slot!=ULONG_MAX, votor_metrics.highest_final_slot, 0UL ) );

  fd_votor_pool_metrics_t pool_metrics = fd_votor_pool_metrics( ctx->pool );
  FD_MGAUGE_SET( VOTOR, POOL_SLOT_USED,                    pool_metrics.slot_state_pool_used );
  FD_MGAUGE_SET( VOTOR, POOL_SLOT_FREE,                    pool_metrics.slot_state_pool_free );
  FD_MGAUGE_SET( VOTOR, HIGHEST_POOL_FINALIZED_SLOT,       fd_ulong_if( pool_metrics.finalized_slot!=ULONG_MAX, pool_metrics.finalized_slot, 0UL ) );
  FD_MCNT_SET  ( VOTOR, BLS_SIGNATURE_CHECKED,             pool_metrics.bls_verify_cnt+ctx->metrics.bls_verify );
  FD_MCNT_SET  ( VOTOR, LEADER_WINDOW_SUPERSEDED,          ctx->metrics.leader_window_superseded );
  FD_MCNT_SET  ( VOTOR, CERT_TX_UNSTAKED_SKIPPED,          ctx->metrics.cert_tx_unstaked );

  peer_t const * self = peers_query( ctx->peers, ctx->id_key, NULL );
  ulong rank = self && self->curr_rank!=USHORT_MAX ? self->curr_rank : ULONG_MAX;
  FD_MGAUGE_SET( VOTOR, RANK, rank );


  /* QUIC client (outbound conns) */

  FD_MCNT_SET        ( VOTOR, CLIENT_PKT_RX_BYTES,                 ctx->quic_client->metrics.net_rx_byte_cnt+sizeof(fd_eth_hdr_t)*ctx->quic_client->metrics.net_rx_pkt_cnt );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_FRAME_RX,                     ctx->quic_client->metrics.frame_rx_cnt            );
  FD_MCNT_SET        ( VOTOR, CLIENT_PKT_RX,                       ctx->quic_client->metrics.net_rx_pkt_cnt          );
  FD_MCNT_SET        ( VOTOR, CLIENT_PKT_TX,                       ctx->quic_client->metrics.net_tx_pkt_cnt          );
  FD_MCNT_SET        ( VOTOR, CLIENT_PKT_TX_BYTES,                 ctx->quic_client->metrics.net_tx_byte_cnt+sizeof(fd_eth_hdr_t)*ctx->quic_client->metrics.net_tx_pkt_cnt );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_ACK_PROCESSED,            ctx->quic_client->metrics.ack_tx                  );
  FD_MGAUGE_ENUM_COPY( VOTOR, CLIENT_CONN_USED,                    (ctx->quic_client->metrics.conn_state_cnt+1)      ); /* skip FD_QUIC_CONN_STATE_INVALID (free slots) */
  FD_MGAUGE_SET      ( VOTOR, CLIENT_CONN_FREE,                    ctx->quic_client->limits.conn_cnt-ctx->quic_client->metrics.conn_alloc_cnt );
  FD_MGAUGE_SET      ( VOTOR, CLIENT_CONN_CAPACITY,                ctx->quic_client->limits.conn_cnt                 );
  FD_MCNT_SET        ( VOTOR, CLIENT_CONN_CREATED,                 ctx->quic_client->metrics.conn_created_cnt        );
  FD_MCNT_SET        ( VOTOR, CLIENT_CONN_CLOSED,                  ctx->quic_client->metrics.conn_closed_cnt         );
  FD_MCNT_SET        ( VOTOR, CLIENT_CONN_ABORTED,                 ctx->quic_client->metrics.conn_aborted_cnt        );
  FD_MCNT_SET        ( VOTOR, CLIENT_CONN_TIMED_OUT,               ctx->quic_client->metrics.conn_timeout_cnt        );
  FD_MCNT_SET        ( VOTOR, CLIENT_CONN_NO_SLOT_REJECTED,        ctx->quic_client->metrics.conn_err_no_slots_cnt   );
  FD_MCNT_SET        ( VOTOR, CLIENT_CONN_RETRY_REJECTED,          ctx->quic_client->metrics.conn_err_retry_fail_cnt );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_DECRYPT_FAILED,           ctx->quic_client->metrics.pkt_decrypt_fail_cnt    );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_NO_KEY_DROPPED,           ctx->quic_client->metrics.pkt_no_key_cnt          );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_NO_CONN_DROPPED,          ctx->quic_client->metrics.pkt_no_conn_cnt         );
  ulong pkt_drop_client[ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_UNDERSIZE_IDX           ] = ctx->quic_client->metrics.pkt_undersz_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_OVERSIZE_IDX            ] = ctx->quic_client->metrics.pkt_oversz_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_SRC_IP_MISMATCH_IDX     ] = ctx->quic_client->metrics.pkt_wrong_src_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HEADER_INVALID_IDX      ] = ctx->quic_client->metrics.pkt_quic_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_NET_HEADER_INVALID_IDX  ] = ctx->quic_client->metrics.pkt_net_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_VERSION_UNSUPPORTED_IDX ] = ctx->quic_client->metrics.pkt_verneg_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_DUPLICATE_IDX           ] = ctx->quic_client->metrics.pkt_dup_cnt,
  };
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_DROPPED,                  pkt_drop_client                             );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_META_ACQUIRE_ATTEMPTED,   ctx->quic_client->metrics.frame_tx_alloc_cnt      );
  FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_RETRANSMITTED,            ctx->quic_client->metrics.pkt_retransmissions_cnt );
  FD_MCNT_SET        ( VOTOR, CLIENT_HANDSHAKE_CREATED,            ctx->quic_client->metrics.hs_created_cnt          );
  FD_MCNT_SET        ( VOTOR, CLIENT_HANDSHAKE_POOL_FULL_REJECTED, ctx->quic_client->metrics.hs_err_alloc_fail_cnt   );
  FD_MCNT_SET        ( VOTOR, CLIENT_HANDSHAKE_EVICTED,            ctx->quic_client->metrics.hs_evicted_cnt          );
  FD_MCNT_SET        ( VOTOR, CLIENT_FRAME_PARSE_FAILED,           ctx->quic_client->metrics.frame_rx_err_cnt        );
  FD_MHIST_COPY      ( VOTOR, CLIENT_SERVICE_DURATION_NANOS,       ctx->quic_client->metrics.service_duration        );
  FD_MHIST_COPY      ( VOTOR, CLIENT_PKT_RX_DURATION_NANOS,        ctx->quic_client->metrics.receive_duration        );

  /* QUIC server (inbound conns) */

  FD_MCNT_SET        ( VOTOR, SERVER_PKT_RX_BYTES,                 ctx->quic_server->metrics.net_rx_byte_cnt+sizeof(fd_eth_hdr_t)*ctx->quic_server->metrics.net_rx_pkt_cnt );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_FRAME_RX,                     ctx->quic_server->metrics.frame_rx_cnt            );
  FD_MCNT_SET        ( VOTOR, SERVER_PKT_RX,                       ctx->quic_server->metrics.net_rx_pkt_cnt          );
  FD_MCNT_SET        ( VOTOR, SERVER_PKT_TX,                       ctx->quic_server->metrics.net_tx_pkt_cnt          );
  FD_MCNT_SET        ( VOTOR, SERVER_PKT_TX_BYTES,                 ctx->quic_server->metrics.net_tx_byte_cnt+sizeof(fd_eth_hdr_t)*ctx->quic_server->metrics.net_tx_pkt_cnt );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_ACK_PROCESSED,            ctx->quic_server->metrics.ack_tx                  );
  FD_MGAUGE_ENUM_COPY( VOTOR, SERVER_CONN_USED,                    (ctx->quic_server->metrics.conn_state_cnt+1)      ); /* skip FD_QUIC_CONN_STATE_INVALID (free slots) */
  FD_MGAUGE_SET      ( VOTOR, SERVER_CONN_FREE,                    ctx->quic_server->limits.conn_cnt-ctx->quic_server->metrics.conn_alloc_cnt );
  FD_MGAUGE_SET      ( VOTOR, SERVER_CONN_CAPACITY,                ctx->quic_server->limits.conn_cnt                 );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_CREATED,                 ctx->quic_server->metrics.conn_created_cnt        );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_CLOSED,                  ctx->quic_server->metrics.conn_closed_cnt         );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_ABORTED,                 ctx->quic_server->metrics.conn_aborted_cnt        );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_TIMED_OUT,               ctx->quic_server->metrics.conn_timeout_cnt        );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_NO_SLOT_REJECTED,        ctx->quic_server->metrics.conn_err_no_slots_cnt   );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_RETRY_REJECTED,          ctx->quic_server->metrics.conn_err_retry_fail_cnt );
  FD_MCNT_SET        ( VOTOR, SERVER_CONN_RETRY_EXPIRED_REJECTED,  ctx->quic_server->metrics.conn_err_retry_expired_cnt );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_DECRYPT_FAILED,           ctx->quic_server->metrics.pkt_decrypt_fail_cnt    );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_NO_KEY_DROPPED,           ctx->quic_server->metrics.pkt_no_key_cnt          );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_NO_CONN_DROPPED,          ctx->quic_server->metrics.pkt_no_conn_cnt         );
  ulong pkt_drop_server[ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_CNT ] = {
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_UNDERSIZE_IDX           ] = ctx->quic_server->metrics.pkt_undersz_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_OVERSIZE_IDX            ] = ctx->quic_server->metrics.pkt_oversz_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_SRC_IP_MISMATCH_IDX     ] = ctx->quic_server->metrics.pkt_wrong_src_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HEADER_INVALID_IDX      ] = ctx->quic_server->metrics.pkt_quic_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_NET_HEADER_INVALID_IDX  ] = ctx->quic_server->metrics.pkt_net_hdr_err_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_VERSION_UNSUPPORTED_IDX ] = ctx->quic_server->metrics.pkt_verneg_cnt,
    [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_DUPLICATE_IDX           ] = ctx->quic_server->metrics.pkt_dup_cnt,
  };
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_DROPPED,                  pkt_drop_server                             );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_META_ACQUIRE_ATTEMPTED,   ctx->quic_server->metrics.frame_tx_alloc_cnt      );
  FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_RETRANSMITTED,            ctx->quic_server->metrics.pkt_retransmissions_cnt );
  FD_MCNT_SET        ( VOTOR, SERVER_HANDSHAKE_CREATED,            ctx->quic_server->metrics.hs_created_cnt          );
  FD_MCNT_SET        ( VOTOR, SERVER_HANDSHAKE_POOL_FULL_REJECTED, ctx->quic_server->metrics.hs_err_alloc_fail_cnt   );
  FD_MCNT_SET        ( VOTOR, SERVER_HANDSHAKE_EVICTED,            ctx->quic_server->metrics.hs_evicted_cnt          );
  FD_MCNT_SET        ( VOTOR, SERVER_FRAME_PARSE_FAILED,           ctx->quic_server->metrics.frame_rx_err_cnt        );
  FD_MHIST_COPY      ( VOTOR, SERVER_SERVICE_DURATION_NANOS,       ctx->quic_server->metrics.service_duration        );
  FD_MHIST_COPY      ( VOTOR, SERVER_PKT_RX_DURATION_NANOS,        ctx->quic_server->metrics.receive_duration        );
}

/* vote_sendable returns whether vote, ours, may go out: its epoch is
   known and ranks it, and it is past the vote history and catch-up
   floors.  Finality can prune a queued vote before broadcast, and a
   failover handoff must be able to account for every vote we release,
   so with failover it must also be past the pruned history. */

static int
vote_sendable( fd_votor_tile_t const * ctx,
               fd_vote_t const *       vote ) {
  ulong                   vote_slot  = fd_vote_slot( vote );
  fd_epoch_info_t const * epoch_info = fd_ptr_if( vote_slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( vote_slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
  int sendable = epoch_info && fd_vote_rank( vote )<epoch_info->validator_cnt && vote_slot>=ctx->vote_history_slot && vote_slot>=ctx->catchup_vote_slot;
  if( FD_UNLIKELY( sendable && ctx->failover_enabled ) )
    sendable = vote_slot>=fd_votor_hist_first_slot( fd_votor_loop_metrics( ctx->votor ).highest_final_slot );
  return sendable;
}

/* request_vote_sign asks the sign tile to sign vote, unsigned, with
   bls_key, and returns 1, or returns 0 if the vote may not go out.  The
   vote history is written first, so it covers every vote that leaves.
   The caller ensures the ring has room. */

static int
request_vote_sign( fd_votor_tile_t *   ctx,
                   fd_stem_context_t * stem,
                   fd_vote_t const *   vote,
                   uchar               reason,
                   uchar const *       bls_key ) {
  int halted = ctx->keyswitch_state && !ctx->vote_sign_halt; /* halted for an identity switch, nothing decided since is signed */
  ctx->vote_sign_halt -= (ulong)( ctx->keyswitch_state && ctx->vote_sign_halt );
  if( FD_UNLIKELY( halted || !vote_sendable( ctx, vote ) ) ) return 0;
  auth_vtr_t const * auth_vtr = auth_vtr_query_const( ctx->auth_vtr, *(auth_vtr_key_t const *)fd_type_pun_const( bls_key ), NULL );
  if( FD_UNLIKELY( !auth_vtr ) ) { /* its authorized voter was removed after the vote was decided */
    FD_LOG_WARNING(( "not sending vote in slot %lu, its BLS key is no longer held", fd_vote_slot( vote ) ));
    return 0;
  }
  FD_TEST( ctx->vote_sign_cnt<ctx->vote_sign_max );

  if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) write_vote_history( ctx );

  vote_sign_t * pending = &ctx->vote_sign[ ctx->vote_sign_seq%ctx->vote_sign_max ];
  pending->req_sig = fd_keyguard_ag_vote_sig( auth_vtr->paths_idx ) | ( ctx->vote_sign_seq<<VOTE_SIGN_TAG_SHIFT );
  pending->reason  = reason;
  pending->vote    = *vote;
  ulong sz = fd_vote_signing_ser( vote->kind, fd_vote_slot( vote ), fd_vote_block_hash( vote ), fd_vote_shred_version( vote ), fd_chunk_to_laddr( ctx->vote_sign_out_mem, ctx->vote_sign_out_chunk ) );
  fd_stem_publish( stem, ctx->vote_sign_out_idx, pending->req_sig, ctx->vote_sign_out_chunk, sz, 0UL, 0UL, 0UL );
  ctx->vote_sign_out_chunk = fd_dcache_compact_next( ctx->vote_sign_out_chunk, sz, ctx->vote_sign_out_chunk0, ctx->vote_sign_out_wmark );
  ctx->vote_sign_seq++;
  ctx->vote_sign_cnt++;
  return 1;
}

/* vote_sign_pop matches the signature in vote_sign_buf, sig its frag
   sig, to the oldest request, the sign tile answering in order, and
   copies the request's vote, now signed, to ctx->scratch.vote.  Returns
   the vote's reason. */

static uchar
vote_sign_pop( fd_votor_tile_t * ctx,
               ulong             sig ) {
  if( FD_UNLIKELY( !ctx->vote_sign_cnt ) ) FD_LOG_CRIT(( "unexpected vote signature from the sign tile" ));
  if( FD_UNLIKELY( ctx->keyswitch_state==FD_KEYSWITCH_STATE_COMPLETED ) ) FD_LOG_CRIT(( "vote signature across an identity switch" ));
  vote_sign_t * pending = &ctx->vote_sign[ (ctx->vote_sign_seq-ctx->vote_sign_cnt)%ctx->vote_sign_max ];
  if( FD_UNLIKELY( sig!=pending->req_sig ) ) FD_LOG_CRIT(( "vote signature out of order (sig %lx, expected %lx)", sig, pending->req_sig ));
  ctx->vote_sign_cnt--;

  fd_bls_sig_t bls_sig;
  if( FD_UNLIKELY( fd_bls_sig_de( &bls_sig, ctx->vote_sign_buf ) ) ) FD_LOG_CRIT(( "sign tile returned an invalid BLS signature" ));
  ctx->scratch.vote = pending->vote;
  fd_vote_set_sig( &ctx->scratch.vote, &bls_sig );
  return pending->reason;
}

/* send_vote broadcasts our signed vote in ctx->scratch.vote and adds it
   to the pool. */

static void
send_vote( fd_votor_tile_t *   ctx,
           fd_stem_context_t * stem,
           uchar               reason ) {
  long  now       = fd_clock_tile_now( ctx->clock );
  ulong vote_slot = fd_vote_slot( &ctx->scratch.vote );
  int   sent      = vote_sendable( ctx, &ctx->scratch.vote ) && !fd_bls_sig_is_inf( fd_vote_sig( &ctx->scratch.vote ) );
  if( FD_LIKELY( sent ) ) {
    long  broadcast_start_time = fd_clock_tile_now( ctx->clock );

    uint                kind                 = ctx->scratch.vote.kind;
    fd_pubkey_t const * reward_leader_pubkey = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, vote_slot+FD_VOTOR_REWARD_SLOT_DELTA );
    peer_t const *      leader               = NULL;
    if( FD_LIKELY(    reward_leader_pubkey
                   && !fd_pubkey_eq( reward_leader_pubkey, &ctx->id_key )
                   && (kind==FD_VOTE_KIND_NOTAR || kind==FD_VOTE_KIND_SKIP) ) ) {
      leader = peers_query( ctx->peers, *reward_leader_pubkey, NULL );
    }
    if( FD_LIKELY( leader ) ) {
      reward_vote_t * rv = &ctx->reward_votes[ vote_slot%REWARD_VOTE_MAX ];
      rv->slot     = vote_slot;
      rv->retry_ts = now;
      rv->backoff  = 0L;
      rv->tx_cnt   = 0UL;
      rv->conn     = NULL;
      rv->vote     = ctx->scratch.vote;
      peer_t const * peer = reward_leader( ctx, rv, now );
      if( FD_LIKELY( peer ) ) publish_reward_vote( ctx, stem, rv, peer, now ); /* the reward leader first, tracked so its ACK clears the retry */
    }

    if( FD_LIKELY( active_conn_cnt( ctx ) ) ) {
      ulong ser_sz = fd_vote_ser( &ctx->scratch.vote, ctx->scratch.ser );
      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t const * peer = &ctx->peers[ slot ];
        if( FD_LIKELY(    peers_key_inval( peer->id_key )
                       || !peer->tx_conn
                       || peer->tx_conn->state!=FD_QUIC_CONN_STATE_ACTIVE
                       || peer==leader ) ) continue;
        quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz );
      }
    }

    long  aggregation_start_time = fd_clock_tile_now( ctx->clock );
    uchar quorum_reached;
    int   err = fd_votor_pool_add_vote( ctx->pool, &ctx->scratch.vote, 1, ctx->scratch.bad, &quorum_reached );
    if( FD_UNLIKELY( !fd_bls_set_is_null( ctx->scratch.bad ) ) ) ban_bad_ranks( ctx, ctx->scratch.bad, vote_slot );
    reward_cert_t * rc = &ctx->reward_certs[ vote_slot%FD_VOTOR_SLOTS_PER_WINDOW ];
    if( FD_UNLIKELY( err==FD_VOTOR_POOL_SUCCESS && rc->slot==vote_slot && ( ctx->scratch.vote.kind==FD_VOTE_KIND_NOTAR || ctx->scratch.vote.kind==FD_VOTE_KIND_SKIP ) ) ) rc->dirty = 1;

    int result;
    switch( err ) {
    case FD_VOTOR_POOL_SUCCESS:                result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_ACCEPTED;                                                                                                                         break;
    case FD_VOTOR_POOL_ERR_SLOT_TOO_OLD:       result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLOT_TOO_OLD;                                                                                                                    break;
    case FD_VOTOR_POOL_ERR_SLOT_TOO_NEW:       result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLOT_TOO_NEW;                                                                                                                    break;
    case FD_VOTOR_POOL_ERR_DUPLICATE:          result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_DUPLICATE;                                                                                                                        break;
    case FD_VOTOR_POOL_ERR_SLASHABLE:          result = FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_SLASHABLE;                                                                                                                        break;
    default:
      FD_LOG_CRIT(( "unhandled kind" ));
    }
    report_alpenglow_vote( ctx, NULL, &ctx->scratch.vote, (uchar)( kind+FD_VOTE_SERDE_TAG_NOTAR ), result, quorum_reached, FD_EVENT_ALPENGLOW_VOTE_REASON_BLOCK_REPLAYED+reason, aggregation_start_time, broadcast_start_time, leader );
    ulong rank = fd_vote_rank( &ctx->scratch.vote );
    /**/                                    gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE_CAST, (uchar)kind, vote_slot, (ushort)rank, broadcast_start_time   );
    if( FD_LIKELY( err==FD_VOTOR_POOL_SUCCESS ) ) gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE,      (uchar)kind, vote_slot, (ushort)rank, aggregation_start_time );
    if( FD_UNLIKELY( leader && ( !leader->tx_conn || leader->tx_conn->state!=FD_QUIC_CONN_STATE_ACTIVE ) ) ) report_alpenglow_vote( ctx, NULL, &ctx->scratch.vote, (uchar)( kind+FD_VOTE_SERDE_TAG_NOTAR ), result, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD_NO_CONNECTION, 0L, 0L, leader );
  }

  if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_after_vote( ctx, stem, vote_slot, sent );
}

/* after_credit is the tile's event loop.  Each step handles at most
   one item per pass, at most 9 votor_out frags in all:

   1. notify if we can become leader
   2. retry un-acked reward votes
   3. republish reward certs new votes widened (one per tile loop)
   4. poll pool, repair, timeout events (can result in new votes, one per tile loop)
   5. request a signature for a new vote (one per tile loop), after_frag
      broadcasts it once signed
   6. standstill re-broadcast */

static inline void
after_credit( fd_votor_tile_t *   ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {

  long now = fd_clock_tile_now( ctx->clock );

  /* Reconnect any dropped QUIC conns. */

  while( FD_UNLIKELY( reconn_prq_cnt( ctx->reconn_prq ) && ctx->reconn_prq[ 0 ].timeout<=now ) ) {
    fd_pubkey_t id_key = ctx->reconn_prq[ 0 ].id_key;
    reconn_prq_remove_min( ctx->reconn_prq );
    peer_t * peer = peers_query( ctx->peers, id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) continue;
    peer->reconn_pending = 0;
    contact_info_t const * ci = contact_infos_query( ctx->contact_infos, id_key, NULL );
    if( FD_UNLIKELY( !ci ) ) continue;
    if( FD_UNLIKELY( now<peer->conn_ts+peer->conn_backoff ) ) {
      reconn_t reconn = { .timeout = peer->conn_ts+peer->conn_backoff, .id_key = id_key };
      reconn_prq_insert( ctx->reconn_prq, &reconn );
      peer->reconn_pending = 1;
      continue;
    }
    quic_client_connect( ctx, peer, ci, now );
    *charge_busy = 1;
  }

  /* Service both QUIC client and server. */

  *charge_busy = fd_quic_service( ctx->quic_client, now ) | fd_quic_service( ctx->quic_server, now );
  for( ulong i=0UL; i<ctx->net_tx_cnt; i++ ) fd_stem_publish( stem, OUT_IDX_NET, ctx->net_tx[ i ].sig, ctx->net_tx[ i ].chunk, ctx->net_tx[ i ].sz, fd_frag_meta_ctl( 0UL, 1, 1, 0 ), 0L, 0L );
  ctx->net_tx_cnt = 0UL;

  /* Publish batched votor_gui records */
  gui_publish( ctx, stem, now );

  /* Not initialized. */

  if( FD_UNLIKELY( !ctx->init ) ) return;

  /* 1. Notify if we can become leader. */

  while( FD_UNLIKELY(    ctx->next_leader_slot!=ULONG_MAX
                      && ( ctx->next_leader_slot<=fd_votor_pool_finalized_slot( ctx->pool )
                        || ctx->next_leader_slot+ctx->slot_max<=ctx->catchup_slot
                        || ctx->next_leader_slot<ctx->vote_history_slot
                        || ctx->next_leader_slot<fd_votor_pool_highest_parent_ready( ctx->pool ) ) ) ) {
    ctx->metrics.leader_window_superseded += (ulong)( ctx->next_leader_slot<fd_votor_pool_highest_parent_ready( ctx->pool ) );
    ctx->next_leader_slot = fd_multi_epoch_leaders_get_next_slot( ctx->mleaders, fd_first_slot_in_window( ctx->next_leader_slot )+FD_VOTOR_SLOTS_PER_WINDOW, &ctx->id_key );
  }
  fd_block_id_t parent = { .slot = ULONG_MAX }; /* never will be leader, schedule exhausted, or the pool has not granted parent ready yet */
  if( FD_LIKELY( ctx->next_leader_slot!=ULONG_MAX && ( !ctx->failover_enabled || ctx->vote_authority ) ) )
    parent = fd_votor_pool_wait_for_parent_ready( ctx->pool, ctx->next_leader_slot );
  if( FD_UNLIKELY( parent.slot!=ULONG_MAX && !ctx->keyswitch_state ) ) {
    ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, fd_first_slot_in_window( ctx->next_leader_slot )+FD_VOTOR_SLOTS_PER_WINDOW-1UL );
    if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) write_vote_history( ctx ); /* a restart does not lead the window again */
    fd_votor_msg_t * chunk = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
    chunk->leader = (fd_votor_leader_t){ .slot = ctx->next_leader_slot, .parent_slot = parent.slot, .parent_block_id = FD_LOAD( fd_hash_t, parent.hash.uc ), .parent_ready_ns = now };
    fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_LEADER, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );

    ulong reward_slot = fd_ulong_sat_sub( ctx->next_leader_slot, FD_NUM_SLOTS_FOR_REWARD );
    for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) publish_reward_cert( ctx, stem, reward_slot+i );

    if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_after_leader( ctx, stem );
    ctx->next_leader_slot = fd_multi_epoch_leaders_get_next_slot( ctx->mleaders, fd_first_slot_in_window( ctx->next_leader_slot )+FD_VOTOR_SLOTS_PER_WINDOW, &ctx->id_key );
    *charge_busy = 1;
  }

  /* 2. Retry un-acked reward votes. */

  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) {
    reward_vote_t * rv = &ctx->reward_votes[ i ];
    if( FD_LIKELY( rv->slot==ULONG_MAX || now<rv->retry_ts ) ) continue;
    if( FD_UNLIKELY( rv->tx_cnt==REWARD_VOTE_TX_MAX ) ) { rv->slot = ULONG_MAX; continue; } /* slot+8's footer has sealed */
    peer_t const * peer = reward_leader( ctx, rv, now );
    if( FD_UNLIKELY( !peer ) ) {
      rv->retry_ts = now+REWARD_VOTE_RTT_MIN_NS;
      continue;
    }
    publish_reward_vote( ctx, stem, rv, peer, now );
    *charge_busy = 1;
  }

  /* 3. Republish reward certs new votes widened. */

  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) {
    reward_cert_t * rc = &ctx->reward_certs[ i ];
    if( FD_LIKELY( !rc->dirty || now<rc->publish_ts+REWARD_REPUBLISH_NS ) ) continue;
    if( FD_UNLIKELY( ctx->highest_parent_ready_slot>=fd_first_slot_in_window( rc->slot+FD_VOTOR_REWARD_SLOT_DELTA )+FD_VOTOR_SLOTS_PER_WINDOW ) ) { rc->slot = ULONG_MAX; rc->dirty = 0; continue; } /* our leader window is over */
    publish_reward_cert( ctx, stem, rc->slot );
    *charge_busy = 1;
    break;
  }

  /* 4a. Poll pool events. */

  int pool_event = fd_votor_pool_poll_pool_event( ctx->pool, &ctx->scratch.pool_event );
  if( FD_UNLIKELY( pool_event ) ) {
    fd_votor_pool_event_t const * event = &ctx->scratch.pool_event;
    fd_cert_t const * broadcast = NULL;
    if( FD_LIKELY( event->kind!=FD_VOTOR_POOL_EVENT_IMPLICITLY_FINALIZED && event->kind!=FD_VOTOR_POOL_EVENT_IMPLICITLY_SKIPPED ) ) broadcast = fd_votor_loop_handle_pool_event( ctx->votor, event, now );
    ulong          cert_slot = broadcast ? fd_cert_slot( broadcast ) : 0UL;
    peer_t const * self      = broadcast ? peers_query( ctx->peers, ctx->id_key, NULL ) : NULL;
    int            unstaked  = !self || USHORT_MAX==fd_ushort_if( cert_slot>=ctx->next_epoch_slot, self->next_rank, fd_ushort_if( cert_slot>=ctx->curr_epoch_slot, self->curr_rank, self->prev_rank ) ); /* peers only accept staked conns */
    if( FD_UNLIKELY( broadcast && cert_slot>=ctx->catchup_vote_slot && unstaked ) ) ctx->metrics.cert_tx_unstaked++;
    if( FD_UNLIKELY( broadcast && cert_slot>=ctx->catchup_vote_slot && !unstaked ) ) {
      long broadcast_start_time = fd_clock_tile_now( ctx->clock );
      if( FD_LIKELY( active_conn_cnt( ctx ) ) ) {
        ulong ser_sz = fd_cert_ser( broadcast, ctx->scratch.ser );
        for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
          peer_t const * peer = &ctx->peers[ slot ];
          if( FD_LIKELY( peers_key_inval( peer->id_key ) || !peer->tx_conn || peer->tx_conn->state!=FD_QUIC_CONN_STATE_ACTIVE ) ) continue;
          quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz );
        }
      }

      ulong stake;
      switch( broadcast->kind ) {
      case FD_CERT_KIND_FINAL:          stake = broadcast->final.stake;          break;
      case FD_CERT_KIND_FAST_FINAL:     stake = broadcast->fast_final.stake;     break;
      case FD_CERT_KIND_NOTAR:          stake = broadcast->notar.stake;          break;
      case FD_CERT_KIND_NOTAR_FALLBACK: stake = broadcast->notar_fallback.stake; break;
      case FD_CERT_KIND_SKIP:           stake = broadcast->skip.stake;           break;
      default:                          FD_LOG_CRIT(( "unreachable" ));
      }
      if( FD_UNLIKELY( stake ) ) report_alpenglow_cert( ctx, NULL, broadcast, (uchar)( broadcast->kind+FD_CERT_SERDE_TAG_FINAL ), FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_ACCEPTED, 0L, broadcast_start_time );
    }

    if( FD_UNLIKELY( event->kind==FD_VOTOR_POOL_EVENT_SAFE_TO_NOTAR || event->kind==FD_VOTOR_POOL_EVENT_IMPLICITLY_FINALIZED || event->kind==FD_VOTOR_POOL_EVENT_IMPLICITLY_SKIPPED ) ) {
      fd_votor_quorum_t * quorum = &((fd_votor_msg_t *)fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk ))->quorum;
      *quorum = (fd_votor_quorum_t){0};
      switch( event->kind ) {
      case FD_VOTOR_POOL_EVENT_SAFE_TO_NOTAR:
        quorum->kind     = FD_VOTOR_QUORUM_KIND_SAFE_TO_NOTAR;
        quorum->slot     = event->safe_to_notar.slot;
        quorum->block_id = FD_LOAD( fd_hash_t, event->safe_to_notar.hash.uc );
        break;
      case FD_VOTOR_POOL_EVENT_IMPLICITLY_FINALIZED:
        quorum->kind     = FD_VOTOR_QUORUM_KIND_IMPLICITLY_FINALIZED;
        quorum->slot     = event->implicitly_finalized.slot;
        quorum->block_id = FD_LOAD( fd_hash_t, event->implicitly_finalized.hash.uc );
        break;
      case FD_VOTOR_POOL_EVENT_IMPLICITLY_SKIPPED:
        quorum->kind = FD_VOTOR_QUORUM_KIND_IMPLICITLY_SKIPPED;
        quorum->slot = event->implicitly_skipped;
        break;
      default:
        FD_LOG_CRIT(( "unreachable" ));
      }
      fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_QUORUM, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
    }
    if( FD_UNLIKELY( ctx->scratch.pool_event.kind==FD_VOTOR_POOL_EVENT_PARENT_READY && ctx->scratch.pool_event.parent_ready.slot>ctx->highest_parent_ready_slot ) ) {
      ctx->highest_parent_ready_slot = ctx->scratch.pool_event.parent_ready.slot;
      fd_votor_msg_t * msg = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
      msg->parent_ready = (fd_votor_parent_ready_t){ .slot = ctx->highest_parent_ready_slot }; /* a LEADER already sent may now be stale */
      fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_PARENT_READY, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
    }

    fd_cert_t const * cert = &ctx->scratch.pool_event.cert_created;
    if( FD_UNLIKELY( ctx->scratch.pool_event.kind==FD_VOTOR_POOL_EVENT_CERT_CREATED ) ) {
      ulong               slot   = fd_cert_slot( cert );
      fd_votor_msg_t *    chunk  = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
      fd_votor_certed_t * certed = &chunk->certed;
      switch( cert->kind ) {
      case FD_CERT_KIND_FINAL: {
        fd_cert_final_t   final_cert;
        fd_cert_notar_t   notar_cert;
        fd_cert_final_t * final = fd_votor_pool_final_cert( ctx->pool, slot, &final_cert );
        fd_cert_notar_t * notar = fd_votor_pool_notar_cert( ctx->pool, slot, &notar_cert );
        if( FD_LIKELY( final && notar && slot>ctx->highest_certed_final_slot ) ) {
          *certed = (fd_votor_certed_t){ .kind = cert->kind, .slot = slot, .block_id = FD_LOAD( fd_hash_t, notar->block_hash.uc ), .agg = final->agg, .agg2 = notar->agg };
          fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_CERTED, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
          ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
          ctx->highest_certed_final_slot = slot;
        }
        break;
      }
      case FD_CERT_KIND_FAST_FINAL:
        *certed = (fd_votor_certed_t){ .kind = cert->kind, .slot = slot, .block_id = FD_LOAD( fd_hash_t, cert->fast_final.block_hash.uc ), .agg = cert->fast_final.agg };
        fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_CERTED, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
        ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
        break;
      case FD_CERT_KIND_NOTAR: {
        *certed = (fd_votor_certed_t){ .kind = cert->kind, .slot = slot, .block_id = FD_LOAD( fd_hash_t, cert->notar.block_hash.uc ), .agg = cert->notar.agg };
        fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_CERTED, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
        ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );


        fd_cert_final_t   final_cert;
        fd_cert_final_t * final = fd_votor_pool_final_cert( ctx->pool, slot, &final_cert );
        if( FD_UNLIKELY( final && slot>ctx->highest_certed_final_slot ) ) {
          chunk   = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
          certed  = &chunk->certed;
          *certed = (fd_votor_certed_t){ .kind = FD_CERT_KIND_FINAL, .slot = slot, .block_id = FD_LOAD( fd_hash_t, cert->notar.block_hash.uc ), .agg = final->agg, .agg2 = cert->notar.agg };
          fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_CERTED, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
          ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
          ctx->highest_certed_final_slot = slot;
        }
        break;
      }
      case FD_CERT_KIND_NOTAR_FALLBACK:
        *certed = (fd_votor_certed_t){ .kind = cert->kind, .slot = slot, .block_id = FD_LOAD( fd_hash_t, cert->notar_fallback.block_hash.uc ), .agg = cert->notar_fallback.agg_notar, .agg2 = cert->notar_fallback.agg_notar_fallback };
        fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_CERTED, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
        ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
        break;
      case FD_CERT_KIND_SKIP:
        *certed = (fd_votor_certed_t){ .kind = cert->kind, .slot = slot, .agg = cert->skip.agg_skip, .agg2 = cert->skip.agg_skip_fallback };
        fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_CERTED, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
        ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
        break;
      default:
        FD_LOG_CRIT(( "unreachable" ));
      }
    }
    *opt_poll_in = 0;
    *charge_busy = 1;
  }

  /* 4b. Poll repair events. */

  int repair_event = fd_votor_pool_poll_repair_event( ctx->pool, &ctx->scratch.repair_event );
  if( FD_UNLIKELY( repair_event ) ) {
    fd_votor_msg_t * chunk = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
    chunk->repair = (fd_votor_repair_t){ .slot = ctx->scratch.repair_event.slot, .block_id = FD_LOAD( fd_hash_t, ctx->scratch.repair_event.hash.uc ) };
    fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_REPAIR, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
    *opt_poll_in = 0;
    *charge_busy = 1;
  }


  /* 4c. Poll skip timeouts. */

  ulong timeout_slot;
  if( FD_UNLIKELY( fd_votor_loop_poll_skip_timeout( ctx->votor, now, &timeout_slot ) ) ) { /* a timeout we set on ParentReady */
    fd_votor_loop_handle_skip_timeout( ctx->votor, timeout_slot );
    fd_votor_msg_t * chunk = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
    chunk->skip_timeout = (fd_votor_skip_timeout_t){ .slot = timeout_slot };
    fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_SKIP_TIMEOUT, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
    *opt_poll_in = 0;
    *charge_busy = 1;
  }

  /* 5. Request signatures for new votes.  A full ring leaves them
     queued in the loop until replies free it. */

  uchar reason;
  uchar bls_key[ FD_BLS_PUB_COMPRESSED_SZ ];
  if( FD_UNLIKELY( !pool_event && !repair_event && ctx->vote_sign_cnt<ctx->vote_sign_max &&
                   fd_votor_loop_poll_vote_key( ctx->votor, &ctx->scratch.vote, &reason, bls_key ) ) ) {
    ulong vote_slot = fd_vote_slot( &ctx->scratch.vote );
    ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, vote_slot );
    if( FD_UNLIKELY( !request_vote_sign( ctx, stem, &ctx->scratch.vote, reason, bls_key ) && ctx->failover_enabled ) ) failover_after_vote( ctx, stem, vote_slot, 0 );
    *opt_poll_in = 0;
    *charge_busy = 1;
  }

  /* 6. Standstill re-broadcast, staked only: peers refuse unstaked
     conns.  Unstaked, it stays unarmed. */

  ulong          finalized_slot = fd_votor_pool_finalized_slot( ctx->pool );
  peer_t const * self           = peers_query( ctx->peers, ctx->id_key, NULL );
  if( FD_UNLIKELY( !self || USHORT_MAX==fd_ushort_if( finalized_slot>=ctx->next_epoch_slot, self->next_rank, fd_ushort_if( finalized_slot>=ctx->curr_epoch_slot, self->curr_rank, self->prev_rank ) ) ) ) {
    ctx->standstill_ts = LONG_MAX;
    return;
  }
  if( FD_UNLIKELY( finalized_slot>ctx->standstill_slot || ctx->standstill_ts==LONG_MAX ) ) {
    ctx->standstill_slot = finalized_slot;
    ctx->standstill_ts   = now+FD_VOTOR_DELTA_STANDSTILL_NS;
  }
  if( FD_LIKELY( now<ctx->standstill_ts ) ) return;

  fd_votor_pool_standstill_iter_t * standstill_iter = ctx->standstill_iter;
  if( FD_UNLIKELY( standstill_iter->finalized!=finalized_slot ) ) FD_LOG_WARNING(( "standstill at finalized slot %lu, re-broadcasting", finalized_slot ));
  if( FD_UNLIKELY( fd_votor_pool_standstill_iter_done( standstill_iter ) || standstill_iter->finalized!=finalized_slot ) ) fd_votor_pool_standstill_iter_init( standstill_iter, ctx->pool );
  if( FD_LIKELY( !fd_votor_pool_standstill_iter_done( standstill_iter ) && ( standstill_iter->is_vote ? fd_vote_slot( &standstill_iter->vote ) : fd_cert_slot( &standstill_iter->cert ) )<ctx->catchup_vote_slot ) ) { /* stale while catching up */
    fd_votor_pool_standstill_iter_next( standstill_iter, ctx->pool );
  } else if( FD_LIKELY( !fd_votor_pool_standstill_iter_done( standstill_iter ) ) ) {
    ulong ser_sz = standstill_iter->is_vote ? fd_vote_ser( &standstill_iter->vote, ctx->scratch.ser ) : fd_cert_ser( &standstill_iter->cert, ctx->scratch.ser );
    for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
      peer_t const * peer = &ctx->peers[ slot ];
      if( FD_LIKELY( peers_key_inval( peer->id_key ) || !peer->tx_conn || peer->tx_conn->state!=FD_QUIC_CONN_STATE_ACTIVE ) ) continue;
      quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz );
    }
    fd_votor_pool_standstill_iter_next( standstill_iter, ctx->pool );
    *charge_busy = 1;
  }
  ctx->standstill_ts = now+fd_long_if( fd_votor_pool_standstill_iter_done( standstill_iter ), STANDSTILL_CYCLE_INTERVAL_NS, STANDSTILL_TX_INTERVAL_NS );
}

static int
before_frag( fd_votor_tile_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig ) {
  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_EPOCH:
    return 0;
  case IN_KIND_GOSSIP:
    return sig!=FD_GOSSIP_UPDATE_TAG_CONTACT_INFO && sig!=FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE;
  case IN_KIND_IPECHO:
    return 0;
  case IN_KIND_NET: {
    if( FD_UNLIKELY( !ctx->curr_epoch_info || ctx->keyswitch_state ) ) return 1; /* halted, no TLS handshake may sign */
    ulong proto = fd_disco_netmux_sig_proto( sig );
    return proto!=DST_PROTO_VOTOR_CLIENT && proto!=DST_PROTO_VOTOR_SERVER;
  }
  case IN_KIND_REPLAY:
    if( FD_LIKELY( sig==REPLAY_SIG_SLOT_COMPLETED || sig==REPLAY_SIG_SLOT_DEAD ) ) {
      if( FD_UNLIKELY( !ctx->curr_epoch_info ) ) return -1;
      ctx->replay_in_seq = seq+1UL;
      return 0;
    }
    /* Handled here, not accepted: do not backpressure replay_slot. */
    ctx->replay_in_seq = seq+1UL;
    if( FD_LIKELY( sig!=REPLAY_SIG_WFS_DONE || ctx->wfs_signalled ) ) return 1;
    ctx->wfs_signalled = 1;
    FD_LOG_NOTICE(( "wait for supermajority complete, resuming" ));
    if( FD_LIKELY( wfs_is_ready( ctx ) && fd_votor_pool_finalized_slot( ctx->pool )!=ULONG_MAX && ctx->shred_version ) ) {
      fd_votor_loop_arm_skip_timeouts( ctx->votor, fd_clock_tile_now( ctx->clock ) );
      ctx->init = !!ctx->next_epoch_info;
    }
    return 1;
  case IN_KIND_VSIGN:
    return 0;
  case IN_KIND_FAILOV:
    /* Drain votes and pool events produced under the current identity
       before changing the history or removing its rank. */
    if( FD_UNLIKELY( ctx->init && ( fd_votor_loop_metrics( ctx->votor ).vote_events_cnt || ctx->vote_sign_cnt || fd_votor_pool_metrics( ctx->pool ).pool_events_cnt ) ) ) return -1;
    return 0;
  default:
    FD_LOG_ERR(( "unexpected in_kind %d", ctx->in_kind[ in_idx ] ));
  }
}

static void
during_frag( fd_votor_tile_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig,
             ulong             chunk,
             ulong             sz,
             ulong             ctl ) {
  (void)seq;

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_EPOCH:
    handle_epoch( ctx, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) );
    break;
  case IN_KIND_GOSSIP:
    handle_gossip( ctx, sig, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) );
    break;
  case IN_KIND_IPECHO:
    /* unreliable link, handled in after_frag */
    break;
  case IN_KIND_NET:
    fd_memcpy( ctx->net_buf, fd_net_rx_translate_frag( &ctx->net_in_bounds[ in_idx ], chunk, ctl, sz ), sz );
    break;
  case IN_KIND_REPLAY:
    handle_replay( ctx, sig, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) );
    break;
  case IN_KIND_FAILOV:
    failover_adopt_copy( ctx, in_idx, chunk, sz );
    break;
  case IN_KIND_VSIGN:
    if( FD_UNLIKELY( sz!=FD_BLS_SIG_SZ || chunk<ctx->vote_sign_in_chunk0 || chunk>ctx->vote_sign_in_wmark ) )
      FD_LOG_CRIT(( "bls_votor chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->vote_sign_in_chunk0, ctx->vote_sign_in_wmark ));
    fd_memcpy( ctx->vote_sign_buf, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), FD_BLS_SIG_SZ );
    break;
  default:
    FD_LOG_ERR(( "unexpected in_kind %d", ctx->in_kind[ in_idx ] ));
  }
}

static void
after_frag( fd_votor_tile_t *   ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)seq; (void)tsorig; (void)tspub;

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_EPOCH:
    /* reliable link, handled in during_frag */
    break;
  case IN_KIND_GOSSIP:
    /* reliable link, handled in during_frag */
    break;
  case IN_KIND_IPECHO:
    FD_TEST( sig && sig<=USHORT_MAX );
    int wfs = wfs_is_ready( ctx ); /* config only, so the assignment below cannot change it */
    if( FD_UNLIKELY( !ctx->shred_version && fd_votor_pool_finalized_slot( ctx->pool )!=ULONG_MAX ) ) {
      long now = fd_clock_tile_now( ctx->clock );
      fd_votor_loop_init( ctx->votor, &ctx->boot_block_id, now, ctx->ns_per_slot, (ushort)sig, NULL, NULL );
      ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, ctx->boot_block_id.slot );
      if( FD_LIKELY( wfs ) ) fd_votor_loop_arm_skip_timeouts( ctx->votor, now );
    }
    ctx->shred_version = (ushort)sig;
    ctx->init = !!ctx->next_epoch_info && fd_votor_pool_finalized_slot( ctx->pool )!=ULONG_MAX && wfs;
    break;
  case IN_KIND_NET: {
    if( FD_UNLIKELY( sz<sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) ) ) break;
    fd_quic_t * quic = fd_ptr_if( fd_disco_netmux_sig_proto( sig )==DST_PROTO_VOTOR_CLIENT, ctx->quic_client, ctx->quic_server );
    ulong prev_catchup_vote_slot = ctx->catchup_vote_slot;
    ctx->stem = stem;
    fd_quic_process_packet( quic, ctx->net_buf+sizeof(fd_eth_hdr_t), sz-sizeof(fd_eth_hdr_t), fd_clock_tile_now( ctx->clock ) );
    /* A handoff can start before the next vote or replay slot publishes the new bound. */
    if( FD_UNLIKELY( ctx->failover_enabled && ctx->catchup_vote_slot>prev_catchup_vote_slot ) ) failover_publish_hist( ctx, stem, 0 );
    for( ulong i=0UL; i<ctx->net_tx_cnt; i++ ) fd_stem_publish( stem, OUT_IDX_NET, ctx->net_tx[ i ].sig, ctx->net_tx[ i ].chunk, ctx->net_tx[ i ].sz, fd_frag_meta_ctl( 0UL, 1, 1, 0 ), 0L, 0L );
    ctx->net_tx_cnt = 0UL;
    break;
  }
  case IN_KIND_REPLAY: {
    /* reliable link, handled in during_frag */
    if( FD_UNLIKELY( ctx->failover_enabled && sig==REPLAY_SIG_SLOT_COMPLETED ) ) failover_publish_hist( ctx, stem, 0 ); /* keeps the failover deadlines ticking */
    if( FD_UNLIKELY( sig!=REPLAY_SIG_SLOT_COMPLETED || !ctx->init || ctx->keyswitch_state ) ) break;

    /* FLH: replay completed the last block of the window before our
       next leader window, so replay may start our window on it
       (FD_VOTOR_SIG_OPTIMISTIC_LEADER) before the ParentReady that
       names the real parent. Sent once per window, for the first
       completed block. */

    fd_block_id_t const * block = &ctx->completed_block;
    ulong                 slot  = block->slot+1UL;
    if( FD_LIKELY  ( slot!=ctx->next_leader_slot || !fd_is_start_of_window( slot ) ) ) break;
    if( FD_UNLIKELY( ctx->optimistic_leader_slot==slot ) ) break;
    if( FD_UNLIKELY( ctx->failover_enabled && !ctx->vote_authority ) ) break;
    if( FD_UNLIKELY( slot<=fd_votor_pool_finalized_slot( ctx->pool ) || slot<ctx->vote_history_slot || ctx->next_leader_slot+ctx->slot_max<=ctx->catchup_slot ) ) break;
    if( FD_LIKELY  ( fd_votor_pool_highest_parent_ready( ctx->pool )<fd_first_slot_in_window( block->slot ) || fd_votor_pool_highest_parent_ready( ctx->pool )>=slot ) ) break;

    ctx->optimistic_leader_slot    = slot;
    ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, fd_first_slot_in_window( slot )+FD_VOTOR_SLOTS_PER_WINDOW-1UL );
    if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) write_vote_history( ctx );

    fd_votor_msg_t * chunk = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
    chunk->leader = (fd_votor_leader_t){ .slot = slot, .parent_slot = block->slot, .parent_block_id = FD_LOAD( fd_hash_t, block->hash.uc ), .parent_ready_ns = fd_clock_tile_now( ctx->clock ) };
    fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_OPTIMISTIC_LEADER, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
    if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_after_leader( ctx, stem );
    break;
  }
  case IN_KIND_FAILOV:
    failover_adopt_response( ctx, sig, stem );
    break;
  case IN_KIND_VSIGN: {
    uchar reason = vote_sign_pop( ctx, sig );
    send_vote( ctx, stem, reason );
    break;
  }
  default:
    FD_LOG_ERR(( "unexpected in_kind %d", ctx->in_kind[ in_idx ] ));
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_votor_tile_t * ctx      = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_votor_tile_t), sizeof(fd_votor_tile_t) );
  void *            auth_vtr = FD_SCRATCH_ALLOC_APPEND( l, auth_vtr_align(),         auth_vtr_footprint()    );

  if( FD_UNLIKELY( !strcmp( tile->votor.identity_key_path, "" ) ) )
    FD_LOG_ERR(( "identity_key_path not set" ));

  ctx->auth_vtr = auth_vtr_join( auth_vtr_new( auth_vtr ) );
  ctx->id_key   = *(fd_pubkey_t const *)fd_type_pun_const( fd_keyload_load( tile->votor.identity_key_path, /* pubkey only: */ 1 ) );

  ctx->vote_history_fd_dir       = -1;
  ctx->vote_history_fd           = -1;
  ctx->vote_history_fd_swp       = -1;
  ctx->vote_history_fd_bak       = -1;
  ctx->id_key_bak                = ctx->id_key;
  ctx->vote_history_bak_full     = 0;
  ctx->vote_history_slot         = 0UL;
  ctx->highest_vote_or_lead_slot = 0UL;
  if( FD_LIKELY( tile->votor.vote_history_path[ 0 ] ) ) {
    FD_BASE58_ENCODE_32_BYTES( ctx->id_key.uc, id_key_b58 );
    char bin[ PATH_MAX ];
    char swp[ PATH_MAX ];
    char bak[ PATH_MAX ];
    FD_TEST( fd_cstr_printf_check( bin, PATH_MAX, NULL, "vote_history-%s.bin",     id_key_b58 ) );
    FD_TEST( fd_cstr_printf_check( swp, PATH_MAX, NULL, "vote_history-%s.bin.swp", id_key_b58 ) );
    FD_TEST( fd_cstr_printf_check( bak, PATH_MAX, NULL, "vote_history-%s.bin.bak", id_key_b58 ) );

    ctx->vote_history_fd_dir = open( tile->votor.vote_history_path, O_RDONLY|O_DIRECTORY );
    if( FD_UNLIKELY( -1==ctx->vote_history_fd_dir ) ) FD_LOG_ERR(( "open(`%s`) failed (%i-%s)", tile->votor.vote_history_path, errno, fd_io_strerror( errno ) ));

    /* Without the identity's file, the directory must hold no other
       vote history file, which may hold the identity's votes under
       another name, like the .bak a set-identity away from it saves, or
       the file an earlier version renamed to the new identity. */

    int should_scan = strcmp( tile->votor.identity_key_path, FD_KEYLOAD_FAILOVER_JUNK );
    if( FD_UNLIKELY( -1==faccessat( ctx->vote_history_fd_dir, bin, F_OK, 0 ) ) ) {
      if( FD_UNLIKELY( errno!=ENOENT ) ) FD_LOG_ERR(( "faccessat(`%s/%s`) failed (%i-%s)", tile->votor.vote_history_path, bin, errno, fd_io_strerror( errno ) ));
      DIR * dir = should_scan ? opendir( tile->votor.vote_history_path ) : NULL;
      if( FD_UNLIKELY( should_scan && !dir ) ) FD_LOG_ERR(( "opendir(`%s`) failed (%i-%s)", tile->votor.vote_history_path, errno, fd_io_strerror( errno ) ));
      errno = 0;
      for( struct dirent * ent; dir && (ent = readdir( dir )); ) {
        if( FD_LIKELY( strncmp( ent->d_name, "vote_history-", sizeof("vote_history-")-1UL ) ) ) continue;
        FD_LOG_ERR(( "Booting as %s, but detected %s in %s, which is missing %s. Please either copy %s into %s or remove the vote_history-* files there if you wish to boot without a vote history file.",
                     id_key_b58, ent->d_name, tile->votor.vote_history_path, bin, bin, tile->votor.vote_history_path ));
      }
      if( FD_UNLIKELY( errno ) ) FD_LOG_ERR(( "readdir(`%s`) failed (%i-%s)", tile->votor.vote_history_path, errno, fd_io_strerror( errno ) ));
      if( FD_UNLIKELY( dir && closedir( dir ) ) ) FD_LOG_ERR(( "closedir(`%s`) failed (%i-%s)", tile->votor.vote_history_path, errno, fd_io_strerror( errno ) ));
      FD_LOG_WARNING(( "vote history file `%s/%s` does not exist, creating it.  This identity is assumed to have never voted.", tile->votor.vote_history_path, bin ));
    }
    ctx->vote_history_slot         = read_vote_history( ctx, tile->votor.vote_history_path, bin );
    ctx->highest_vote_or_lead_slot = fd_ulong_sat_sub( ctx->vote_history_slot, 1UL );
    if( FD_LIKELY( ctx->vote_history_slot ) ) FD_LOG_NOTICE(( "vote history file `%s/%s` has votes, waiting to vote until slot %lu", tile->votor.vote_history_path, bin, ctx->vote_history_slot ));

    /* Switch to non-root uid/gid for file creation. */
    struct stat st;
    gid_t gid = getgid();
    uid_t uid = getuid();
    if( FD_LIKELY( !gid && -1==syscall( __NR_setresgid, -1, tile->votor.target_gid, -1 ) ) ) FD_LOG_ERR(( "setresgid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    if( FD_LIKELY( !uid && -1==syscall( __NR_setresuid, -1, tile->votor.target_uid, -1 ) ) ) FD_LOG_ERR(( "setresuid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    ctx->vote_history_fd = openat( ctx->vote_history_fd_dir, bin, O_WRONLY|O_CREAT, 0644 );
    if( FD_UNLIKELY( -1==ctx->vote_history_fd ) ) FD_LOG_ERR(( "open(`%s/%s`) failed (%i-%s), make sure the configured user owns it", tile->votor.vote_history_path, bin, errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( -1==fstat( ctx->vote_history_fd, &st ) ) ) FD_LOG_ERR(( "fstat(`%s/%s`) failed (%i-%s)", tile->votor.vote_history_path, bin, errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( st.st_uid!=tile->votor.target_uid ) ) {
      FD_LOG_ERR(( "vote history file `%s/%s` is owned by uid %u but the configured user is uid %u, chown it to the configured user", tile->votor.vote_history_path, bin, st.st_uid, tile->votor.target_uid ));
    }
    ctx->vote_history_fd_swp = openat( ctx->vote_history_fd_dir, swp, O_WRONLY|O_CREAT, 0644 );
    if( FD_UNLIKELY( -1==ctx->vote_history_fd_swp ) ) FD_LOG_ERR(( "open(`%s/%s`) failed (%i-%s), make sure the configured user owns it", tile->votor.vote_history_path, swp, errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( -1==fstat( ctx->vote_history_fd_swp, &st ) ) ) FD_LOG_ERR(( "fstat(`%s/%s`) failed (%i-%s)", tile->votor.vote_history_path, swp, errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( st.st_uid!=tile->votor.target_uid ) ) {
      FD_LOG_ERR(( "vote history file `%s/%s` is owned by uid %u but the configured user is uid %u, chown it to the configured user", tile->votor.vote_history_path, swp, st.st_uid, tile->votor.target_uid ));
    }
    ctx->vote_history_fd_bak = openat( ctx->vote_history_fd_dir, bak, O_WRONLY|O_CREAT, 0644 );
    if( FD_UNLIKELY( -1==ctx->vote_history_fd_bak ) ) FD_LOG_ERR(( "open(`%s/%s`) failed (%i-%s), make sure the configured user owns it", tile->votor.vote_history_path, bak, errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( -1==fstat( ctx->vote_history_fd_bak, &st ) ) ) FD_LOG_ERR(( "fstat(`%s/%s`) failed (%i-%s)", tile->votor.vote_history_path, bak, errno, fd_io_strerror( errno ) ));
    ctx->vote_history_bak_full = !!st.st_size;
    if( FD_UNLIKELY( st.st_uid!=tile->votor.target_uid ) ) {
      FD_LOG_ERR(( "vote history file `%s/%s` is owned by uid %u but the configured user is uid %u, chown it to the configured user", tile->votor.vote_history_path, bak, st.st_uid, tile->votor.target_uid ));
    }

    if( FD_UNLIKELY( -1==syscall( __NR_setresuid, -1, uid, -1 ) ) ) FD_LOG_ERR(( "setresuid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( -1==syscall( __NR_setresgid, -1, gid, -1 ) ) ) FD_LOG_ERR(( "setresgid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  fd_log_wallclock();
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {

  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_votor_tile_t * ctx           = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_votor_tile_t),       sizeof(fd_votor_tile_t)                                                 );
  void *            auth_vtr      = FD_SCRATCH_ALLOC_APPEND( l, auth_vtr_align(),               auth_vtr_footprint()                                                    );
  void *            quic_client   = FD_SCRATCH_ALLOC_APPEND( l, fd_quic_align(),                fd_quic_footprint( &quic_client_limits )                                );
  void *            quic_server   = FD_SCRATCH_ALLOC_APPEND( l, fd_quic_align(),                fd_quic_footprint( &quic_server_limits )                                );
  void *            pool          = FD_SCRATCH_ALLOC_APPEND( l, fd_votor_pool_align(),          fd_votor_pool_footprint( tile->votor.slot_max, QUIC_DGRAM_BURST, VOTOR_SIG_PG_PER_SLOT*tile->votor.slot_max ) );
  void *            votor         = FD_SCRATCH_ALLOC_APPEND( l, fd_votor_loop_align(),          fd_votor_loop_footprint( tile->votor.slot_max )                         );
  void *            peers         = FD_SCRATCH_ALLOC_APPEND( l, peers_align(),                  peers_footprint( PEERS_LG_SLOT_CNT )                                    );
  void *            contact_infos = FD_SCRATCH_ALLOC_APPEND( l, contact_infos_align(),          contact_infos_footprint( CONTACT_INFOS_LG_SLOT_CNT )                    );
  void *            reconn_prq    = FD_SCRATCH_ALLOC_APPEND( l, reconn_prq_align(),             reconn_prq_footprint( RECONN_MAX )                                      );
  void *            mleaders      = FD_SCRATCH_ALLOC_APPEND( l, fd_multi_epoch_leaders_align(), fd_multi_epoch_leaders_footprint()                                      );
  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) ) {
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
  }

  (void)auth_vtr; /* privileged_init */

  ctx->shred_version = (ushort)0;

  memset( &ctx->metrics, 0, sizeof(ctx->metrics) );

  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof(seed) ) );

  ctx->pool = fd_votor_pool_join( fd_votor_pool_new( pool, tile->votor.slot_max, QUIC_DGRAM_BURST, VOTOR_SIG_PG_PER_SLOT*tile->votor.slot_max, seed, FD_VOTOR_SPILL_FD ) );
  FD_TEST( ctx->pool );

  ctx->votor = fd_votor_loop_join( fd_votor_loop_new( votor, tile->votor.slot_max, seed ) );
  FD_TEST( ctx->votor );

  ctx->prev_epoch_info = NULL;
  ctx->prev_epoch_slot = ULONG_MAX;
  ctx->curr_epoch_info = NULL;
  ctx->curr_epoch_slot = ULONG_MAX;
  ctx->next_epoch_info = NULL;
  ctx->next_epoch_slot = ULONG_MAX;
  ctx->conn_ahead_slot = ULONG_MAX;
  memset( ctx->client_peer_id_keys, 0, sizeof(ctx->client_peer_id_keys) );
  memset( ctx->server_peer_id_keys, 0, sizeof(ctx->server_peer_id_keys) );

  if( FD_UNLIKELY( !tile->votor.quic_client_listen_port ) )
    FD_LOG_ERR(( "[development.votor.quic_client_listen_port] must be non-zero when alpenglow is enabled" ));
  if( FD_UNLIKELY( tile->votor.quic_client_listen_port==tile->votor.quic_server_listen_port ) )
    FD_LOG_ERR(( "[development.votor.quic_client_listen_port] %hu must differ from [development.votor.quic_server_listen_port]",
                 tile->votor.quic_client_listen_port ));

  ctx->quic_client_listen_port = tile->votor.quic_client_listen_port;
  ctx->src_ip_addr             = tile->votor.ip_addr;
  ctx->net_id                  = (ushort)0;
  fd_ip4_udp_hdr_init( ctx->hdr, FD_NET_MTU, ctx->src_ip_addr, ctx->quic_client_listen_port );


  ulong peers_seed;         FD_TEST( fd_rng_secure( &peers_seed,         sizeof(ulong) ) );
  ulong contact_infos_seed; FD_TEST( fd_rng_secure( &contact_infos_seed, sizeof(ulong) ) );

  ctx->peers = peers_join( peers_new( peers, PEERS_LG_SLOT_CNT, peers_seed ) );
  FD_TEST( ctx->peers );

  ctx->contact_infos = contact_infos_join( contact_infos_new( contact_infos, CONTACT_INFOS_LG_SLOT_CNT, contact_infos_seed ) );
  FD_TEST( ctx->contact_infos );

  ctx->reconn_prq = reconn_prq_join( reconn_prq_new( reconn_prq, RECONN_MAX ) );
  FD_TEST( ctx->reconn_prq );

  ctx->mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders ) );
  FD_TEST( ctx->mleaders );

  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;
  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx->reward_certs[ i ] = (reward_cert_t){ .slot = ULONG_MAX };

  ctx->init                      = 0;
  ctx->boot_block_id             = (fd_block_id_t){ .slot = ULONG_MAX };
  ctx->wfs_slot                  = tile->votor.wait_for_supermajority_at_slot;
  ctx->wfs_hash_is_zero          = tile->votor.wait_for_supermajority_hash_is_zero;
  ctx->wfs_shred_version         = tile->votor.expected_shred_version;
  ctx->wfs_signalled             = 0;
  ctx->net_tx_cnt                = 0UL;
  ctx->next_leader_slot          = ULONG_MAX;
  ctx->keyswitch_leader_slot     = 0UL;
  ctx->ns_per_slot               = 400000000L; /* until epoch info */
  ctx->epoch_slot_cnt            = 0UL;
  ctx->highest_parent_ready_slot = 0UL;
  ctx->optimistic_leader_slot    = ULONG_MAX;
  ctx->completed_block.slot      = ULONG_MAX;
  ctx->highest_certed_final_slot = 0UL;
  ctx->catchup_slot              = 0UL;
  ctx->catchup_final_slot        = 0UL;
  ctx->catchup_vote_slot         = 0UL;
  ctx->slot_max                  = tile->votor.slot_max;
  ctx->standstill_slot           = ULONG_MAX;
  ctx->standstill_ts             = LONG_MAX;
  fd_votor_pool_standstill_iter_init( ctx->standstill_iter, ctx->pool );

  FD_TEST( tile->in_cnt<=sizeof(ctx->in_kind)/sizeof(ctx->in_kind[0]) );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];

    if     ( FD_LIKELY( !strcmp( link->name, "replay_epoch"  ) ) ) ctx->in_kind[ i ] = IN_KIND_EPOCH;
    else if( FD_LIKELY( !strcmp( link->name, "gossip_ciaddr" ) ) ) ctx->in_kind[ i ] = IN_KIND_GOSSIP;
    else if( FD_LIKELY( !strcmp( link->name, "ipecho_out"    ) ) ) ctx->in_kind[ i ] = IN_KIND_IPECHO;
    else if( FD_LIKELY( !strcmp( link->name, "net_votor"     ) ) ) {
      ctx->in_kind[ i ] = IN_KIND_NET;
      fd_net_rx_bounds_init( &ctx->net_in_bounds[ i ], link->dcache );
    }
    else if( FD_LIKELY( !strcmp( link->name, "replay_slot"  ) ) ) ctx->in_kind[ i ] = IN_KIND_REPLAY;
    else if( FD_LIKELY( !strcmp( link->name, "sign_votor"   ) ) ) ctx->in_kind[ i ] = IN_KIND_SIGN;
    else if( FD_LIKELY( !strcmp( link->name, "failov_votor" ) ) ) ctx->in_kind[ i ] = IN_KIND_FAILOV;
    else if( FD_LIKELY( !strcmp( link->name, "bls_votor"    ) ) ) ctx->in_kind[ i ] = IN_KIND_VSIGN;
    else FD_LOG_ERR(( "votor tile has unexpected input link %lu %s", i, link->name ));

    if( FD_LIKELY( link->mtu ) ) ctx->in[ i ].mem = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
  }

  FD_TEST( tile->out_cnt>OUT_IDX_NET );
  fd_topo_link_t const * votor_out = &topo->links[ tile->out_link_id[ OUT_IDX_VOTOR ] ];
  FD_TEST( !strcmp( votor_out->name, "votor_out" ) );
  ctx->votor_out_mem    = topo->workspaces[ topo->objs[ votor_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->votor_out_chunk0 = fd_dcache_compact_chunk0( ctx->votor_out_mem, votor_out->dcache );
  ctx->votor_out_wmark  = fd_dcache_compact_wmark ( ctx->votor_out_mem, votor_out->dcache, votor_out->mtu );
  ctx->votor_out_chunk  = ctx->votor_out_chunk0;

  ulong gui_out_idx = fd_topo_find_tile_out_link( topo, tile, "votor_gui", tile->kind_id );
  ctx->gui.out      = (fd_votor_out_ctx_t){ .idx = ULONG_MAX };
  ctx->gui.rec_cnt  = 0UL;
  ctx->gui.rec_ts   = 0L;
  if( FD_LIKELY( gui_out_idx!=ULONG_MAX ) ) {
    FD_TEST( topo->links[ tile->out_link_id[ gui_out_idx ] ].mtu>=FD_VOTOR_GUI_MTU );
    ctx->gui.out = votor_out_link( topo, tile, gui_out_idx );
  }

  fd_topo_link_t const * net_out = &topo->links[ tile->out_link_id[ OUT_IDX_NET ] ];
  FD_TEST( !strcmp( net_out->name, "votor_net" ) );
  FD_TEST( net_out->burst>=FD_VOTOR_NET_BURST );
  FD_TEST( net_out->mtu>=FD_VOTOR_NET_MTU );
  ctx->net_out_mem    = topo->workspaces[ topo->objs[ net_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->net_out_chunk0 = fd_dcache_compact_chunk0( ctx->net_out_mem, net_out->dcache );
  ctx->net_out_wmark  = fd_dcache_compact_wmark ( ctx->net_out_mem, net_out->dcache, net_out->mtu );
  ctx->net_out_chunk  = ctx->net_out_chunk0;

  failover_init( ctx, topo, tile );

  ulong sign_in_idx  = fd_topo_find_tile_in_link ( topo, tile, "sign_votor", tile->kind_id );
  ulong sign_out_idx = fd_topo_find_tile_out_link( topo, tile, "votor_sign", tile->kind_id );
  FD_TEST( sign_in_idx !=ULONG_MAX );
  FD_TEST( sign_out_idx!=ULONG_MAX );
  fd_topo_link_t const * sign_in  = &topo->links[ tile->in_link_id [ sign_in_idx  ] ];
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
    FD_LOG_ERR(( "failed to construct keyguard client" ));
  }
  load_keys( ctx, tile->votor.authorized_voter_paths_cnt );

  /* At most one vote signing request per bls link slot is outstanding,
     so neither side of the unreliable links can be overrun. */

  ulong vsign_in_idx  = fd_topo_find_tile_in_link ( topo, tile, "bls_votor", tile->kind_id );
  ulong vsign_out_idx = fd_topo_find_tile_out_link( topo, tile, "votor_bls", tile->kind_id );
  FD_TEST( vsign_in_idx!=ULONG_MAX && vsign_out_idx!=ULONG_MAX );
  fd_topo_link_t const * vsign_in  = &topo->links[ tile->in_link_id [ vsign_in_idx  ] ];
  fd_topo_link_t const * vsign_out = &topo->links[ tile->out_link_id[ vsign_out_idx ] ];
  FD_TEST( vsign_out->mtu>=FD_VOTE_SIGNING_SER_MAX && vsign_in->mtu>=FD_BLS_SIG_SZ );
  ctx->vote_sign_max        = fd_ulong_min( VOTE_SIGN_MAX, fd_ulong_min( vsign_in->depth, vsign_out->depth ) );
  ctx->vote_sign_seq        = 0UL;
  ctx->vote_sign_cnt        = 0UL;
  ctx->vote_sign_halt       = 0UL;
  ctx->vote_sign_out_idx    = vsign_out_idx;
  ctx->vote_sign_out_mem    = topo->workspaces[ topo->objs[ vsign_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->vote_sign_out_chunk0 = fd_dcache_compact_chunk0( ctx->vote_sign_out_mem, vsign_out->dcache );
  ctx->vote_sign_out_wmark  = fd_dcache_compact_wmark ( ctx->vote_sign_out_mem, vsign_out->dcache, vsign_out->mtu );
  ctx->vote_sign_out_chunk  = ctx->vote_sign_out_chunk0;
  fd_wksp_t * vsign_in_mem  = topo->workspaces[ topo->objs[ vsign_in->dcache_obj_id ].wksp_id ].wksp;
  ctx->vote_sign_in_chunk0  = fd_dcache_compact_chunk0( vsign_in_mem, vsign_in->dcache );
  ctx->vote_sign_in_wmark   = fd_dcache_compact_wmark ( vsign_in_mem, vsign_in->dcache, vsign_in->mtu );

  ctx->auth_vtr_keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->av_keyswitch_obj_id ) );
  FD_TEST( ctx->auth_vtr_keyswitch );
  ctx->id_keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->id_keyswitch );
  ctx->keyswitch_state   = FD_KEYSWITCH_STATE_UNLOCKED;
  ctx->replay_in_seq     = 0UL;

  fd_aio_t * quic_tx_aio = fd_aio_join( fd_aio_new( ctx->quic_tx_aio, ctx, quic_aio_tx ) );
  FD_TEST( quic_tx_aio );

  ctx->quic_client = fd_quic_join( fd_quic_new( quic_client, &quic_client_limits ) );
  FD_TEST( ctx->quic_client );
  fd_quic_set_aio_net_tx( ctx->quic_client, quic_tx_aio );

  ctx->quic_client->config.role                       = FD_QUIC_ROLE_CLIENT;
  ctx->quic_client->config.retry                      = 0;
  ctx->quic_client->config.keep_alive                 = 1;
  ctx->quic_client->config.idle_timeout               = 5L*1000L*1000L*1000L;
  ctx->quic_client->config.ack_delay                  = 2L*1000L*1000L;
  memcpy( ctx->quic_client->config.identity_public_key, ctx->id_key.uc, 32UL );
  ctx->quic_client->config.sign                       = quic_sign;
  ctx->quic_client->config.sign_ctx                   = ctx;
  ctx->quic_client->config.alpn[ 0 ]                  = 0x0c;
  memcpy( ctx->quic_client->config.alpn+1, "alpenglow-v1", 12UL );
  ctx->quic_client->config.alpn_sz                    = 13UL;
  ctx->quic_client->config.initial_rx_max_stream_data = 0UL;

  ctx->quic_client->cb.quic_ctx         = ctx;
  ctx->quic_client->cb.conn_hs_complete = quic_client_conn_hs_complete;
  ctx->quic_client->cb.conn_final       = quic_client_conn_final;
  ctx->quic_client->cb.ack_range        = quic_client_ack_range;

  FD_TEST( fd_quic_init( ctx->quic_client ) );

  ctx->quic_server = fd_quic_join( fd_quic_new( quic_server, &quic_server_limits ) );
  FD_TEST( ctx->quic_server );
  fd_clock_tile_init( ctx->clock );
  fd_quic_set_aio_net_tx( ctx->quic_server, quic_tx_aio );

  ctx->quic_server->config.role                       = FD_QUIC_ROLE_SERVER;
  ctx->quic_server->config.retry                      = 1;
  ctx->quic_server->config.idle_timeout               = 5L*1000L*1000L*1000L;
  ctx->quic_server->config.ack_delay                  = 2L*1000L*1000L;
  memcpy( ctx->quic_server->config.identity_public_key, ctx->id_key.uc, 32UL );
  ctx->quic_server->config.sign                       = quic_sign;
  ctx->quic_server->config.sign_ctx                   = ctx;
  ctx->quic_server->config.req_client_cert            = 1;
  ctx->quic_server->config.alpn[ 0 ]                  = 0x0c;
  memcpy( ctx->quic_server->config.alpn+1, "alpenglow-v1", 12UL );
  ctx->quic_server->config.alpn_sz                    = 13UL;
  ctx->quic_server->config.initial_rx_max_stream_data = 0UL;
  ctx->quic_server->config.max_datagram_frame_size    = 1280UL;

  ctx->quic_server->cb.quic_ctx    = ctx;
  ctx->quic_server->cb.conn_new    = quic_server_conn_new;
  ctx->quic_server->cb.conn_final  = quic_server_conn_final;
  ctx->quic_server->cb.datagram_rx = quic_server_datagram_rx;

  FD_TEST( fd_quic_init( ctx->quic_server ) );

  fd_histf_join( fd_metrics_histf_new_ns( ctx->quic_client->metrics.service_duration, FD_MHIST_EDGES_NS( VOTOR, CLIENT_SERVICE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->quic_client->metrics.receive_duration, FD_MHIST_EDGES_NS( VOTOR, CLIENT_PKT_RX_DURATION_NANOS  ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->quic_server->metrics.service_duration, FD_MHIST_EDGES_NS( VOTOR, SERVER_SERVICE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->quic_server->metrics.receive_duration, FD_MHIST_EDGES_NS( VOTOR, SERVER_PKT_RX_DURATION_NANOS  ) ) );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_votor_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_votor_tile_t), sizeof(fd_votor_tile_t) );

  populate_sock_filter_policy_fd_votor_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->vote_history_fd_dir, (uint)ctx->vote_history_fd_swp, (uint)ctx->vote_history_fd, (uint)ctx->vote_history_fd_bak, (uint)FD_VOTOR_SPILL_FD );
  return sock_filter_policy_fd_votor_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_votor_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_votor_tile_t), sizeof(fd_votor_tile_t) );

  if( FD_UNLIKELY( out_fds_cnt<7UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2;
  out_fds[ out_cnt++ ] = FD_VOTOR_SPILL_FD;
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd();
  if( FD_LIKELY( -1!=ctx->vote_history_fd_dir ) ) {
    out_fds[ out_cnt++ ] = ctx->vote_history_fd_dir;
    out_fds[ out_cnt++ ] = ctx->vote_history_fd_swp;
    out_fds[ out_cnt++ ] = ctx->vote_history_fd;
    out_fds[ out_cnt++ ] = ctx->vote_history_fd_bak;
  }
  return out_cnt;
}

#define STEM_BURST FD_VOTOR_OUT_BURST /* votor_out; covers votor_gui (1 frag per loop, see gui_publish); EXCLUDES VOTOR_NET (has no reliable consumers) */
#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_votor_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_votor_tile_t)
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../../disco/stem/fd_stem.c"

static ulong
max_event_sz( fd_topo_tile_t const * tile FD_PARAM_UNUSED ) {
  return fd_ulong_max( sizeof(fd_event_alpenglow_vote_t), sizeof(fd_event_alpenglow_cert_t) );
}

fd_topo_run_tile_t fd_tile_votor = {
  .name                     = "votor",
  .allow_renameat           = 1, /* write_vote_history */
  .max_event_sz             = max_event_sz,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
