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
#include "../../ballet/siphash13/fd_siphash13.h"
#include "../../waltz/slow/fd_slow_conn.h"
#include "../../waltz/slow/fd_slow_tx.h"
#include "../../waltz/slow/fd_slow_qos.h"
#include "../../waltz/slow/fd_slow_ip_guard.h"
#include "../../waltz/slow/fd_slow_retry.h"
#include "../../waltz/slow/fd_wheel.h"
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

#define OUT_IDX_VOTOR (0UL)
#define OUT_IDX_NET   (1UL)

#define QUIC_CLOSE_CODE_INVALID_IDENTITY     (2U) /* agave_votor_transport::error::close_codes::INVALID_IDENTITY */
#define QUIC_CLOSE_CODE_NOT_ADMITTED         (3U) /* agave_votor_transport::error::close_codes::NOT_ADMITTED */
#define QUIC_CLOSE_CODE_BANNED               (4U) /* agave_votor_transport::error::close_codes::BANNED */
#define QUIC_CLOSE_CODE_TOO_MANY_CONNECTIONS (5U) /* agave_votor_transport::error::close_codes::TOO_MANY_CONNECTIONS */

#define QUIC_BAN_TIMEOUT_NS   (10L*1000L*1000L*1000L) /* agave_bls_sigverify::bls_sigverifier::BAN_TIMEOUT */
#define QUIC_K_GRANULARITY_NS (FD_SLOW_GRANULARITY_NS) /* 1 ms, RFC 9002 kGranularity */

#define QUIC_CLIENT_CONN_BACKOFF_MIN_NS (1L*1000L*1000L*1000L)       /* 1 s */
#define QUIC_CLIENT_CONN_BACKOFF_MAX_NS (1L*1000L*1000L*1000L)       /* 1 s */
#define QUIC_CLIENT_CONN_AHEAD_NS       (10L*1000L*1000L*1000L)      /* connect to peers this long before our first ranked epoch, spreading the handshakes out (Agave admits next-epoch voters from 30000 slots out) */
#define QUIC_CLIENT_CONN_MAX            (FD_VOTOR_VAT_MAX * (3 + 1)) /* one conn to every validator of the prev, curr and next epochs, plus an epoch of evicted conns still closing */
#define QUIC_CLIENT_DIAL_PKT_CNT        (2UL)                        /* Initial packets per ClientHello (hybrid key share exceeds one MTU) */
#define QUIC_CLIENT_RECONN_PER_TICK_MAX (8UL)                        /* pace reconnect waves across ticks */

#define QUIC_IDLE_TIMEOUT_NS          (5L*1000L*1000L*1000L)                             /* 5 s dead-peer detection on mTLS validator mesh */
#define QUIC_CLIENT_KEEPALIVE_NS      (2L*1000L*1000L*1000L)                             /* 2 s client 1-RTT PING keepalive (< idle_timeout / 2) */
#define QUIC_SERVER_CONN_PER_PEER_MAX (2UL)                                              /* allow up to 2 per peer, in case of failures (zombies, network partition, etc.) */
#define QUIC_CLIENT_HANDSHAKE_MAX     (2048UL)
#define QUIC_SERVER_HANDSHAKE_MAX     (1024UL)                                           /* dedicated handshake headroom above staked peer capacity */
#define QUIC_SERVER_OFFLIST_HS_MAX    (8U)                                               /* max concurrent server handshakes from non-gossip IPs (NAT/multi-homed) */
#define QUIC_SERVER_CONN_MAX          (FD_VOTOR_VAT_MAX * QUIC_SERVER_CONN_PER_PEER_MAX + QUIC_SERVER_HANDSHAKE_MAX)

#define REWARD_VOTE_MAX        (FD_VOTOR_REWARD_SLOT_DELTA+FD_VOTOR_SLOTS_PER_WINDOW) /* voting slot+REWARD_VOTE_MAX needs ParentReady past slot+8's window, deciding slot's reward */
#define REWARD_VOTE_RTT_MIN_NS (10000000L)                                            /* retry a reward vote no sooner than 10ms */
#define REWARD_VOTE_RTT_MAX_NS (200000000L)                                           /* retry a reward vote no later than 200ms */
#define REWARD_VOTE_TX_MAX     (16UL)                                                 /* sends per reward vote: RTT_MIN doubling to RTT_MAX fits 13 before slot+8's footer seals at 200ms slots */
#define REWARD_REPUBLISH_NS    (50000000L)                                            /* republish a reward cert no sooner than 50ms, each publish verifies its aggregates */

#define STANDSTILL_TX_INTERVAL_NS    (50000000L)   /* 20 standstill messages a second, Agave's STANDSTILL_REFRESH_BATCH_SIZE per STANDSTILL_REFRESH_INTERVAL */
#define STANDSTILL_CYCLE_INTERVAL_NS (1000000000L) /* pause between standstill cycles, Agave's STANDSTILL_REFRESH_INTERVAL */

#define VOTE_TOO_NEW (40UL) /* lookahead at most 40 slots from highest ParentReady, Agave's MAX_VOTE_SLOT_DISTANCE_FROM_PARENT_READY */

#define SER_MAX (FD_VOTE_SER_MAX>FD_CERT_SER_MAX ? FD_VOTE_SER_MAX : FD_CERT_SER_MAX)

/* Post-AEAD per-peer incoming message rate limits (token bucket).
   Alpenglow produces ~25 consensus msgs/s per validator normally (and
   ~50 msgs/s during catchup/standstill).  500 DATAGRAMs/s (512 burst)
   and 1000 1-RTT pkts/s (512 burst) give headroom for multi-slot
   catchup while bounding a compromised validator's CPU impact across
   all its connections and reconnects. */
#define VOTOR_RX_DGRAM_RL_BURST        (512U)
#define VOTOR_RX_DGRAM_RL_NS_PER_TOKEN (2000000L) /* 500 DATAGRAMs / sec */

#define VOTOR_RX_PKT_RL_BURST          (512U)
#define VOTOR_RX_PKT_RL_NS_PER_TOKEN   (1000000L) /* 1000 1-RTT pkts / sec */

struct votor_quic_limits {
  uint  conn_cnt;
  uint  handshake_cnt;
  uint  max_hs_per_ip;
  uint  max_hs_per_slash24;
  uint  inflight_page_cnt;
  uint  max_inflight_pages_per_conn;
  ulong rx_hs_ring_cnt;
  ulong rx_init_ring_cnt;
};
typedef struct votor_quic_limits votor_quic_limits_t;

struct votor_rx_rl {
  long ts;     /* last refill quantum timestamp (ns) */
  uint tokens; /* remaining burst tokens */
};
typedef struct votor_rx_rl votor_rx_rl_t;

struct votor_conn_meta {
  fd_pubkey_t   peer_id;
  votor_rx_rl_t dgram_rl; /* fallback per-conn DATAGRAM RL when peer == NULL */
  votor_rx_rl_t pkt_rl;   /* fallback per-conn 1-RTT pkt RL when peer == NULL */
  uint          lru_prev;
  uint          lru_next;
  uint          has_peer_id    : 1;
  uint          in_lru         : 1;
  uint          hs_offlist     : 1;
  uint          in_closing     : 1;
  uint          closing_has_hs : 1;
};
typedef struct votor_conn_meta votor_conn_meta_t;

struct votor_quic_metrics {
  ulong conn_created_cnt;
  ulong conn_closing_cnt;
  ulong conn_closing_hs_cnt;
  ulong conn_closed_cnt;
  ulong conn_aborted_cnt;
  ulong conn_timeout_cnt;
  ulong conn_lru_evicted_cnt;
  ulong conn_err_no_slots_cnt;
  ulong conn_retry_cnt;
  ulong conn_err_retry_fail_cnt;
  ulong conn_err_retry_expired_cnt;
  ulong conn_err_retry_replay_cnt;

  ulong hs_active_cnt;
  ulong hs_evicted_cnt;
  ulong hs_err_pool_full_cnt;
  ulong hs_err_peer_limit_cnt;

  ulong pkt_tx_cnt;
  ulong pkt_tx_byte_cnt;
  ulong pkt_dup_cnt;
  ulong pkt_wrong_src_cnt;
  ulong pkt_undersz_cnt;
  ulong pkt_oversz_cnt;
  ulong pkt_quic_hdr_err_cnt;
  ulong pkt_verneg_cnt;
  ulong pkt_decrypt_fail_cnt[ FD_SLOW_ENC_CNT ];
  ulong pkt_no_key_cnt      [ FD_SLOW_ENC_CNT ];
  ulong pkt_no_conn_cnt     [ FD_SLOW_ENC_CNT ];
  ulong pkt_retx_by_lvl_cnt [ FD_SLOW_ENC_CNT ];

  ulong frame_rx_cnt[ 32 ];
  ulong frame_rx_err_cnt;
  ulong dgram_rx_cnt;
  ulong dgram_rx_rl_drop_cnt;
  ulong pkt_rx_rl_drop_cnt;

  ulong amplification_blocked_cnt;
};
typedef struct votor_quic_metrics votor_quic_metrics_t;

struct __attribute__((aligned(64))) votor_quic_ep {
  votor_quic_limits_t       limits;
  votor_quic_metrics_t      metrics;

  uint                      is_server       : 1;
  uint                      retry_enabled   : 1;
  uint                      has_client_cert : 1;
  uint                      req_client_cert : 1;
  uint                      tx_discard      : 1;

  long                      idle_timeout_ns;
  long                      keepalive_ns;
  long                      ack_delay_ns;
  long                      retry_ttl_ns;
  long                      retry_rotate_ns;
  long                      hs_ttl_ns;
  long                      per_ip_evict_min_age_ns;
  long                      unverified_ttl_ns;
  ulong                     max_dgram_frame_sz;
  ulong                     max_long_hdr_per_tick;
  uint                      timer_budget_per_tick;
  long                      last_retry_rotate_ts;

  uchar                     identity_pubkey[ 32 ];

  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_slow_retry_t           retry[ 1 ];
  fd_wheel_t                wheel;

  fd_slow_conn_t *          conn_pool;
  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inflight_pool;
  fd_wheel_timer_t *        timer_pool;
  votor_conn_meta_t *       meta_pool;
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_qos_t *           qos;

  fd_slow_cid_map_t         cid_map;
  fd_slow_odcid_map_t       odcid_map;

  uint                      conn_free_head;
  uint                      conn_free_cnt;
  uint                      lru_head;
  uint                      lru_tail;
  uint                      lru_cnt;
  uint                      hs_free_head;
  uint                      offlist_hs_cnt;
};
typedef struct votor_quic_ep votor_quic_ep_t;

/* max_inflight_pages_per_conn applies to each packet number space.  The
   page pools cover the quota of every handshake (Initial and Handshake
   spaces) and of every client connection (1-RTT datagrams), so peers
   cannot exhaust them.  Server connections use no 1-RTT pages. */
#define QUIC_INFLIGHT_PAGES_PER_SPACE (4UL)

static votor_quic_limits_t const quic_client_limits = {
  .conn_cnt                    = (uint)QUIC_CLIENT_CONN_MAX,
  .handshake_cnt               = (uint)QUIC_CLIENT_HANDSHAKE_MAX,
  .max_hs_per_ip               = FD_SLOW_IP_GUARD_DEFAULT_PER_IP,
  .max_hs_per_slash24          = 0U,
  .inflight_page_cnt           = (uint)( QUIC_INFLIGHT_PAGES_PER_SPACE * ( QUIC_CLIENT_CONN_MAX + 2UL*QUIC_CLIENT_HANDSHAKE_MAX ) ),
  .max_inflight_pages_per_conn = (uint)QUIC_INFLIGHT_PAGES_PER_SPACE,
  .rx_hs_ring_cnt              = 2048UL,
  .rx_init_ring_cnt            = 2048UL,
};

static votor_quic_limits_t const quic_server_limits = {
  .conn_cnt                    = (uint)QUIC_SERVER_CONN_MAX,
  .handshake_cnt               = (uint)QUIC_SERVER_HANDSHAKE_MAX,
  .max_hs_per_ip               = FD_SLOW_IP_GUARD_DEFAULT_PER_IP,
  .max_hs_per_slash24          = FD_SLOW_IP_GUARD_DEFAULT_PER_SLASH24,
  .inflight_page_cnt           = (uint)( QUIC_INFLIGHT_PAGES_PER_SPACE * 2UL*QUIC_SERVER_HANDSHAKE_MAX ),
  .max_inflight_pages_per_conn = (uint)QUIC_INFLIGHT_PAGES_PER_SPACE,
  .rx_hs_ring_cnt              = 2048UL,
  .rx_init_ring_cnt            = 2048UL,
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
#define MAP_KEY_HASH(key,seed)  ((uint)fd_siphash13_hash( (key).uc, sizeof(fd_pubkey_t), (seed), (seed) ^ 0x9e3779b97f4a7c15UL ))
#include "../../util/tmpl/fd_map_dynamic.c"

#define PEERS_LG_SLOT_CNT (13) /* Capacity for four epochs of FD_VOTOR_VAT_MAX identities. */
FD_STATIC_ASSERT( (1UL<<PEERS_LG_SLOT_CNT)>=4UL*FD_VOTOR_VAT_MAX, peers );

struct peer {
  fd_pubkey_t      id_key;
  uint             hash;
  ushort           prev_rank;
  ushort           curr_rank;
  ushort           next_rank;
  uint             allowed_ip4; /* IPv4 currently refcounted in ctx->peer_ips (0 if none) */
  fd_slow_conn_t * tx_conn;
  fd_slow_conn_t * rx_conn[ QUIC_SERVER_CONN_PER_PEER_MAX ];
  votor_rx_rl_t    dgram_rl; /* post-AEAD per-peer 1-RTT DATAGRAM token bucket */
  votor_rx_rl_t    pkt_rl;   /* post-AEAD per-peer 1-RTT packet token bucket */
  int              rl_init;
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
#define MAP_KEY_HASH(key,seed)  ((uint)fd_siphash13_hash( (key).uc, sizeof(fd_pubkey_t), (seed), (seed) ^ 0x9e3779b97f4a7c15UL ))
#include "../../util/tmpl/fd_map_dynamic.c"

/* Flat O(1) IPv4 refcount map of known staked validator gossip IPs. */

#define PEER_IPS_LG_SLOT_CNT (13) /* Capacity for ranked peers across 3 epochs */
FD_STATIC_ASSERT( (1UL<<PEER_IPS_LG_SLOT_CNT)>=4UL*FD_VOTOR_VAT_MAX, peer_ips );

struct peer_ip {
  uint ip4;     /* network byte order; 0 is empty slot */
  uint hash;
  uint ref_cnt;
};
typedef struct peer_ip peer_ip_t;

FD_FN_PURE static inline uint
peer_ip_hash( uint  ip4,
              ulong seed ) {
  return (uint)fd_siphash13_hash( &ip4, sizeof(ip4), seed, seed ^ 0x9e3779b97f4a7c15UL );
}

#define MAP_NAME               peer_ips
#define MAP_T                  peer_ip_t
#define MAP_KEY                ip4
#define MAP_KEY_T              uint
#define MAP_KEY_NULL           (0U)
#define MAP_KEY_INVAL(k)       (!(k))
#define MAP_KEY_EQUAL(k0,k1)   ((k0)==(k1))
#define MAP_KEY_EQUAL_IS_SLOW  0
#define MAP_KEY_HASH(key,seed) peer_ip_hash( (key), (seed) )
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
  fd_slow_conn_t * conn; /* conn the pkt_nums were sent on */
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
  peer_ip_t *        peer_ips;
  fd_net_rx_bounds_t net_in_bounds[ 32 ];
  /* Tail-padded by FD_SLOW_BUF_PAD (64B) for in-place 1-RTT decrypt and
     *_padded frame decoding without a stack copy. */
  uchar              net_buf[ FD_NET_MTU + FD_SLOW_BUF_PAD ];
  votor_quic_ep_t *  quic_client;
  votor_quic_ep_t *  quic_server;
  fd_clock_tile_t    clock[1];
  ushort             client_udp_port;
  ushort             server_udp_port;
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
    ulong      datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_CNT ];
    ulong      vote_rx    [ FD_METRICS_ENUM_VOTE_RX_RESULT_CNT     ];
    ulong      cert_rx    [ FD_METRICS_ENUM_CERT_RX_RESULT_CNT     ];
    ulong      bls_verify;
    ulong      vote_history_write;
    ulong      leader_window_superseded;
    ulong      cert_tx_unstaked;
    ulong      client_net_rx_pkt_cnt;
    ulong      client_net_rx_byte_cnt;
    ulong      client_net_hdr_err_cnt;
    ulong      server_net_rx_pkt_cnt;
    ulong      server_net_rx_byte_cnt;
    ulong      server_net_hdr_err_cnt;
    fd_histf_t client_service_duration[ 1 ];
    fd_histf_t client_receive_duration[ 1 ];
    fd_histf_t server_service_duration[ 1 ];
    fd_histf_t server_receive_duration[ 1 ];
  } metrics;

  /* Failover */

  int         failover_enabled;         /* the topology has the failover links */
  int         installed_by_failover;    /* the identity we run came from a failover switch, not boot or set-identity */
  ulong       highest_unsent_slot;      /* highest vote the tile built but did not send, ULONG_MAX none */
  ulong       failover_epoch;           /* admin epoch at the last identity switch */
  fd_pubkey_t failover_key;             /* identity whose vote and leader bounds survive demotion */
  int         vote_authority;           /* our rank may be installed, 0 keeps us unranked */
  int         hist_was_truncated;       /* the last export dropped windows, warned once */
  ulong       last_leader_slot;         /* slot of the last LEADER we published, ULONG_MAX before any */
  ulong       failover_last_leader_slot; /* window of the adopted last LEADER or vote bound, ULONG_MAX when none */
  ulong       last_vote_slot;           /* highest slot we broadcast a vote for, ULONG_MAX before any */
  fd_pubkey_t last_vote_key;            /* the identity that vote went out as */
  ulong       root_slot;                /* replay's root at the last completed slot, ULONG_MAX before any */
  ulong       highest_completed_slot;   /* highest slot replay completed, 0 before any */

  /* Valid while the loop has a staged history. */
  fd_pubkey_t staged_key;
  ulong       staged_tip;               /* highest peer vote, ULONG_MAX for an empty history */
  ulong       staged_last_leader_slot;  /* leader floor to install with this history */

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
                       fd_slow_conn_t *  conn,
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

  fd_pubkey_t const * id_key = conn ? conn->app_ctx : &ctx->id_key;
  FD_STORE( ushort, ev.received_from_ip+10, (ushort)0xffff );
  FD_STORE( uint,   ev.received_from_ip+12, conn ? conn->peer_ip4 : ctx->src_ip_addr );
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
                     || peer->tx_conn->state!=FD_SLOW_CONN_STATE_ACTIVE
                     || (peer==reward_leader)!=(reason==FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD) ) ) continue;
      ushort rank = fd_ushort_if( rank_slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( rank_slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
      if( FD_UNLIKELY( rank>=cnt ) ) continue;
      memcpy( ev.broadcast_to[ rank ].identity, peer->id_key.uc, sizeof(fd_pubkey_t) );
      FD_STORE( ushort, ev.broadcast_to[ rank ].ip+10, (ushort)0xffff );
      FD_STORE( uint,   ev.broadcast_to[ rank ].ip+12, peer->tx_conn->peer_ip4 );
      ev.broadcast_to[ rank ].port = peer->tx_conn->peer_port;
    }
    ev.broadcast_to_cnt = cnt;
  }

  fd_event_report_alpenglow_vote( &ev );
}

static void
report_alpenglow_cert( fd_votor_tile_t * ctx,
                       fd_slow_conn_t *  conn,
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

  fd_pubkey_t const * id_key = conn ? conn->app_ctx : &ctx->id_key;
  FD_STORE( ushort, ev.relayer_ip+10, (ushort)0xffff );
  FD_STORE( uint,   ev.relayer_ip+12, conn ? conn->peer_ip4 : ctx->src_ip_addr );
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
      if( FD_LIKELY( peers_key_inval( peer->id_key ) || !peer->tx_conn || peer->tx_conn->state!=FD_SLOW_CONN_STATE_ACTIVE ) ) continue;
      ushort rank = fd_ushort_if( ev.slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( ev.slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
      if( FD_UNLIKELY( rank>=cnt ) ) continue;
      memcpy( ev.broadcast_to[ rank ].identity, peer->id_key.uc, sizeof(fd_pubkey_t) );
      FD_STORE( ushort, ev.broadcast_to[ rank ].ip+10, (ushort)0xffff );
      FD_STORE( uint,   ev.broadcast_to[ rank ].ip+12, peer->tx_conn->peer_ip4 );
      ev.broadcast_to[ rank ].port = peer->tx_conn->peer_port;
    }
    ev.broadcast_to_cnt = cnt;
  }

  fd_event_report_alpenglow_cert( &ev );
}

/* Forward declarations for Votor's inline QUIC engine */
static void
votor_quic_ep_close_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          ulong             err_code,
                          int               is_app,
                          long              now );

static fd_slow_conn_t *
votor_quic_ep_connect( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       uchar const *     opt_pin_pubkey,
                       long              now );

static int
votor_quic_ep_send_dgram( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          uchar const *     data,
                          ulong             sz,
                          ulong *           opt_out_pn,
                          long              now );

static void
ban_peer( fd_votor_tile_t * ctx,
          peer_t *          peer,
          long              now ) {
  FD_BASE58_ENCODE_32_BYTES( peer->id_key.uc, id_key_b58 );
  FD_LOG_WARNING(( "banning peer %s", id_key_b58 ));
  for( ulong i=0UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) {
    if( FD_UNLIKELY( !peer->rx_conn[ i ] ) ) continue;
    peer->rx_conn[ i ]->app_ctx = NULL;
    votor_quic_ep_close_conn( ctx, ctx->quic_server, peer->rx_conn[ i ], QUIC_CLOSE_CODE_BANNED, 1, now );
    peer->rx_conn[ i ] = NULL;
  }
  if( FD_LIKELY( peer->tx_conn ) ) {
    peer->tx_conn->app_ctx = NULL;
    votor_quic_ep_close_conn( ctx, ctx->quic_client, peer->tx_conn, QUIC_CLOSE_CODE_BANNED, 1, now );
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

  /* When invoked outside stem (e.g. handle_epoch during_frag or
     keyswitch unhalt during_housekeeping), TX is buffered in net_tx[]
     up to FD_VOTOR_NET_BURST.  Defer excess peers to reconn_prq so
     after_credit (where stem != NULL and there is no burst cap) dials
     them immediately on the next tick instead of silently dropping
     their Initial packets and stalling until hs_ttl_ns. */
  if( FD_UNLIKELY( !ctx->stem && ctx->net_out_mem && ctx->net_tx_cnt+QUIC_CLIENT_DIAL_PKT_CNT>FD_VOTOR_NET_BURST ) ) {
    if( FD_LIKELY( !peer->reconn_pending && ctx->reconn_prq ) ) {
      reconn_t reconn = { .timeout = now, .id_key = peer->id_key };
      reconn_prq_insert( ctx->reconn_prq, &reconn );
      peer->reconn_pending = 1;
    }
    return;
  }

  /* Pin the server's Ed25519 identity pubkey inside the TLS ClientHello
     so the handshake fails before authenticating to whoever else holds
     the peer's address. */
  fd_slow_conn_t * conn = votor_quic_ep_connect( ctx, ctx->quic_client, ci->ip4, ci->port, ctx->src_ip_addr, ctx->client_udp_port, peer->id_key.uc, now );
  if( FD_UNLIKELY( !conn ) ) {
    if( FD_LIKELY( !peer->reconn_pending ) ) {
      reconn_t reconn = { .timeout = now+QUIC_CLIENT_CONN_BACKOFF_MIN_NS, .id_key = peer->id_key };
      reconn_prq_insert( ctx->reconn_prq, &reconn );
      peer->reconn_pending = 1;
    }
    return;
  }

  peer->conn_ts = now;
  votor_conn_meta_t * meta = &ctx->quic_client->meta_pool[ conn->conn_idx ];
  meta->peer_id     = peer->id_key;
  meta->has_peer_id = 1U;
  conn->app_ctx     = &meta->peer_id;
  peer->tx_conn     = conn;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) if( ctx->reward_votes[ i ].conn==conn ) ctx->reward_votes[ i ].conn = NULL;
}

static void
votor_net_tx_flush( fd_votor_tile_t *   ctx,
                    fd_stem_context_t * stem ) {
  if( FD_UNLIKELY( !stem ) ) return;
  for( ulong i=0UL; i<ctx->net_tx_cnt; i++ ) {
    fd_stem_publish( stem, OUT_IDX_NET, ctx->net_tx[ i ].sig, ctx->net_tx[ i ].chunk, ctx->net_tx[ i ].sz, fd_frag_meta_ctl( 0UL, 1, 1, 0 ), 0L, 0L );
  }
  ctx->net_tx_cnt = 0UL;
}

/* Zero-copy TX directly into Tango net_out dcache chunks
   (encrypt-in-place past Eth+IPv4+UDP headers). */

static inline uchar *
votor_net_tx_acquire( fd_votor_tile_t * ctx,
                      ulong *           inout_max ) {
  if( FD_UNLIKELY( !ctx->net_out_mem ) ) return NULL;
  if( FD_UNLIKELY( !ctx->stem && ctx->net_tx_cnt>=FD_VOTOR_NET_BURST ) ) return NULL;
  ulong avail = FD_NET_MTU - sizeof(fd_ip4_udp_hdrs_t);
  if( *inout_max > avail ) *inout_max = avail;
  uchar * packet_l2 = fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk );
  return packet_l2 + sizeof(fd_ip4_udp_hdrs_t);
}

static inline void
votor_net_tx_commit( fd_votor_tile_t * ctx,
                     uint              peer_ip4,
                     ushort            peer_port,
                     uint              self_ip4,
                     ushort            self_port,
                     uchar *           buf,
                     ulong             pkt_sz ) {
  if( FD_UNLIKELY( !pkt_sz || pkt_sz>FD_NET_MTU-sizeof(fd_ip4_udp_hdrs_t) ) ) return;
  if( FD_UNLIKELY( !ctx->stem && ctx->net_tx_cnt>=FD_VOTOR_NET_BURST ) ) return;
  uchar * packet_l2 = buf - sizeof(fd_ip4_udp_hdrs_t);

  fd_ip4_udp_hdrs_t * hdr = (fd_ip4_udp_hdrs_t *)fd_type_pun( packet_l2 );
  *hdr = *ctx->hdr;

  hdr->ip4->saddr       = self_ip4 ? self_ip4 : ctx->src_ip_addr;
  hdr->ip4->daddr       = peer_ip4;
  hdr->ip4->net_tot_len = fd_ushort_bswap( (ushort)( pkt_sz+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) ) );
  hdr->ip4->net_id      = fd_ushort_bswap( ctx->net_id++ );
  hdr->ip4->check       = 0;
  hdr->ip4->check       = fd_ip4_hdr_check_fast( hdr->ip4 );

  hdr->udp->net_sport = fd_ushort_bswap( self_port ? self_port : ctx->client_udp_port );
  hdr->udp->net_dport = fd_ushort_bswap( peer_port );
  hdr->udp->net_len   = fd_ushort_bswap( (ushort)( pkt_sz+sizeof(fd_udp_hdr_t) ) );
  hdr->udp->check     = (ushort)0;

  ulong sig   = fd_disco_netmux_sig( peer_ip4, 0U, peer_ip4, DST_PROTO_OUTGOING, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong sz_l2 = sizeof(fd_ip4_udp_hdrs_t) + pkt_sz;
  ulong chunk = ctx->net_out_chunk;
  ctx->net_out_chunk = fd_dcache_compact_next( ctx->net_out_chunk, FD_NET_MTU, ctx->net_out_chunk0, ctx->net_out_wmark );

  if( FD_LIKELY( ctx->stem ) ) {
    if( FD_UNLIKELY( ctx->net_tx_cnt ) ) votor_net_tx_flush( ctx, ctx->stem );
    fd_stem_publish( ctx->stem, OUT_IDX_NET, sig, chunk, sz_l2, fd_frag_meta_ctl( 0UL, 1, 1, 0 ), 0L, 0L );
  } else {
    ctx->net_tx[ ctx->net_tx_cnt ].chunk = chunk;
    ctx->net_tx[ ctx->net_tx_cnt ].sz    = sz_l2;
    ctx->net_tx[ ctx->net_tx_cnt ].sig   = sig;
    ctx->net_tx_cnt++;
  }
}

static inline uchar *
votor_quic_tx_buf_acquire( fd_votor_tile_t * ctx,
                           votor_quic_ep_t * ep,
                           uchar             fallback[ FD_SLOW_UDP_PAYLOAD_MAX ],
                           ulong *           inout_max,
                           int *             out_is_dcache ) {
  if( FD_UNLIKELY( ep->tx_discard || !ctx || !ctx->net_out_mem ) ) {
    *out_is_dcache = 0;
    if( *inout_max > FD_SLOW_UDP_PAYLOAD_MAX ) *inout_max = FD_SLOW_UDP_PAYLOAD_MAX;
    return fallback;
  }
  uchar * p = votor_net_tx_acquire( ctx, inout_max );
  *out_is_dcache = (p != NULL);
  return p;
}

static inline void
votor_quic_tx_buf_commit( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          uint              peer_ip4,
                          ushort            peer_port,
                          uint              self_ip4,
                          ushort            self_port,
                          uchar *           buf,
                          ulong             pkt_sz,
                          int               is_dcache ) {
  if( FD_UNLIKELY( !pkt_sz ) ) return;
  ep->metrics.pkt_tx_cnt++;
  ep->metrics.pkt_tx_byte_cnt += pkt_sz;
  if( FD_LIKELY( is_dcache ) ) {
    votor_net_tx_commit( ctx, peer_ip4, peer_port, self_ip4, self_port, buf, pkt_sz );
  }
}

static ulong
quic_client_datagram_tx( fd_votor_tile_t *   ctx,
                         fd_stem_context_t * stem,
                         fd_slow_conn_t *    conn,
                         uchar const *       buf,
                         ulong               buf_sz,
                         long                now ) {
  ulong pkt_num = ULONG_MAX;
  fd_stem_context_t * prev_stem = ctx->stem;
  ctx->stem = stem;
  int rc = votor_quic_ep_send_dgram( ctx, ctx->quic_client, conn, buf, buf_sz, &pkt_num, now );
  ctx->stem = prev_stem;
  if( FD_UNLIKELY( rc!=0 ) ) return ULONG_MAX;
  return pkt_num;
}

/* TLS Ed25519 signer (fd_tls_sign_t for keyguard) */

static void
quic_sign( void *      signer_ctx,
           uchar       sig[ static FD_ED25519_SIG_SZ ],
           uchar const msg[ static FD_TLS_CV_SIGN_SZ ] ) {
  fd_votor_tile_t * ctx = signer_ctx;
  fd_keyguard_client_sign( ctx->keyguard_client, sig, msg, FD_TLS_CV_SIGN_SZ, FD_KEYGUARD_SIGN_TYPE_ED25519 );
}

/* QUIC client and server event handlers */

static void
quic_client_conn_final( fd_votor_tile_t * ctx,
                        fd_slow_conn_t *  conn ) {
  fd_pubkey_t const * id_key = conn->app_ctx; /* NULL for conns we closed ourselves, which are not reconnected */
  if( FD_UNLIKELY( !id_key ) ) return;
  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_UNLIKELY( !peer ) ) return;

  long now = fd_clock_tile_now( ctx->clock );
  long pto = fd_slow_pto_ns( &conn->rtt, conn->peer_max_ack_delay_ns, 1, 0U ); /* RFC 9002 PTO */
  peer->tx_conn      = NULL;
  peer->conn_backoff = fd_long_min( fd_long_max( 2L*peer->conn_backoff, pto ), QUIC_CLIENT_CONN_BACKOFF_MAX_NS );
  peer->conn_ts      = now;
  if( FD_LIKELY( !peer->reconn_pending ) ) {
    reconn_t reconn = { .timeout = now+peer->conn_backoff, .id_key = peer->id_key };
    reconn_prq_insert( ctx->reconn_prq, &reconn );
    peer->reconn_pending = 1;
  }
}

/* Post-AEAD per-peer token-bucket rate limiter and staked IP allowlist */

static inline void
votor_rx_rl_init( votor_rx_rl_t * rl,
                  uint            burst,
                  long            now ) {
  rl->ts     = now;
  rl->tokens = burst;
}

/* O(1) integer token bucket advancing rl->ts strictly in whole
   ns_per_token quanta so tight polling preserves sub-quantum elapsed
   time.  Must only be called post-AEAD. */

static inline int
votor_rx_rl_take( votor_rx_rl_t * rl,
                  uint            burst,
                  long            ns_per_token,
                  long            now ) {
  if( FD_LIKELY( now > rl->ts ) ) {
    ulong elapsed = (ulong)now - (ulong)rl->ts;
    ulong add     = elapsed / (ulong)ns_per_token;
    if( add ) {
      ulong avail = (ulong)rl->tokens + add;
      if( avail >= (ulong)burst ) {
        rl->tokens = burst;
        rl->ts     = now;
      } else {
        rl->tokens = (uint)avail;
        rl->ts     = (long)( (ulong)rl->ts + add * (ulong)ns_per_token );
      }
    }
  } else if( FD_UNLIKELY( now < rl->ts ) ) {
    rl->ts = now;
  }
  if( FD_UNLIKELY( !rl->tokens ) ) return 0;
  rl->tokens--;
  return 1;
}

static inline void
peer_rl_ensure_init( peer_t * peer,
                     long     now ) {
  if( FD_UNLIKELY( peer && !peer->rl_init ) ) {
    votor_rx_rl_init( &peer->dgram_rl, VOTOR_RX_DGRAM_RL_BURST, now );
    votor_rx_rl_init( &peer->pkt_rl,   VOTOR_RX_PKT_RL_BURST,   now );
    peer->rl_init = 1;
  }
}

static inline void
peer_ip_allowlist_set( fd_votor_tile_t * ctx,
                       peer_t *          peer,
                       uint              new_ip4 ) {
  if( FD_UNLIKELY( !ctx || !ctx->peer_ips || !peer ) ) return;
  uint old_ip4 = peer->allowed_ip4;
  if( old_ip4 == new_ip4 ) return;
  if( old_ip4 ) {
    peer_ip_t * e = peer_ips_query( ctx->peer_ips, old_ip4, NULL );
    if( FD_LIKELY( e ) ) {
      if( e->ref_cnt > 1U ) e->ref_cnt--;
      else                  peer_ips_remove( ctx->peer_ips, e );
    }
  }
  if( new_ip4 ) {
    peer_ip_t * e = peer_ips_query( ctx->peer_ips, new_ip4, NULL );
    if( e ) {
      e->ref_cnt++;
    } else {
      e = peer_ips_insert( ctx->peer_ips, new_ip4 );
      e->ref_cnt = 1U;
    }
  }
  peer->allowed_ip4 = new_ip4;
}

FD_FN_PURE static inline int
peer_ip_allowlist_contains( fd_votor_tile_t const * ctx,
                            uint                    ip4 ) {
  if( FD_UNLIKELY( !ctx || !ctx->peer_ips || !ip4 ) ) return 0;
  return peer_ips_query( ctx->peer_ips, ip4, NULL ) != NULL;
}

static void
quic_client_conn_hs_complete( fd_votor_tile_t * ctx,
                              fd_slow_conn_t *  conn,
                              uchar const *     peer_pubkey,
                              int               has_peer_pubkey ) {
  fd_pubkey_t const * id_key = conn->app_ctx;
  if( FD_UNLIKELY( !id_key ) ) return;

  long now = fd_clock_tile_now( ctx->clock );
  if( FD_UNLIKELY( !has_peer_pubkey || !peer_pubkey || memcmp( peer_pubkey, id_key->uc, sizeof(fd_pubkey_t) ) ) ) {
    votor_quic_ep_close_conn( ctx, ctx->quic_client, conn, QUIC_CLOSE_CODE_INVALID_IDENTITY, 1, now );
    return;
  }

  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_LIKELY( peer ) ) {
    peer->conn_backoff = 0L;
    peer_rl_ensure_init( peer, now );
  }
}

static void
quic_client_ack_range( fd_votor_tile_t * ctx,
                       fd_slow_conn_t *  conn,
                       ulong             pkt_num_lo,
                       ulong             pkt_num_hi ) {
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

static void
quic_server_conn_hs_complete( fd_votor_tile_t * ctx,
                              fd_slow_conn_t *  conn,
                              uchar const *     peer_pubkey,
                              int               has_peer_pubkey ) {
  long now = fd_clock_tile_now( ctx->clock );
  if( FD_UNLIKELY( !has_peer_pubkey || !peer_pubkey ) ) {
    votor_quic_ep_close_conn( ctx, ctx->quic_server, conn, QUIC_CLOSE_CODE_NOT_ADMITTED, 1, now );
    return;
  }
  fd_pubkey_t const * id_key = (fd_pubkey_t const *)fd_type_pun_const( peer_pubkey );

  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_LIKELY( ctx->curr_epoch_info ) && FD_UNLIKELY( !peer ) ) {
    votor_quic_ep_close_conn( ctx, ctx->quic_server, conn, QUIC_CLOSE_CODE_NOT_ADMITTED, 1, now );
    return;
  }
  if( FD_UNLIKELY( peer && now<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) {
    votor_quic_ep_close_conn( ctx, ctx->quic_server, conn, QUIC_CLOSE_CODE_BANNED, 1, now );
    return;
  }
  ulong idx = 0UL;
  while( peer && idx<QUIC_SERVER_CONN_PER_PEER_MAX && peer->rx_conn[ idx ] ) idx++;
  if( FD_UNLIKELY( peer && idx==QUIC_SERVER_CONN_PER_PEER_MAX ) ) {
    /* Replace this authenticated peer's oldest rx_conn (smallest
       last_rx_ts) so restarts or network switches recover immediately
       instead of blocking on stale slots until idle timeout. */
    ulong oldest_idx = 0UL;
    long  oldest_ts  = peer->rx_conn[ 0 ]->last_rx_ts;
    for( ulong i=1UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) {
      if( peer->rx_conn[ i ]->last_rx_ts < oldest_ts ) {
        oldest_ts  = peer->rx_conn[ i ]->last_rx_ts;
        oldest_idx = i;
      }
    }
    fd_slow_conn_t * victim = peer->rx_conn[ oldest_idx ];
    victim->app_ctx = NULL;
    votor_quic_ep_close_conn( ctx, ctx->quic_server, victim, QUIC_CLOSE_CODE_TOO_MANY_CONNECTIONS, 1, now );
    peer->rx_conn[ oldest_idx ] = NULL;
    idx = oldest_idx;
  }
  votor_conn_meta_t * meta = &ctx->quic_server->meta_pool[ conn->conn_idx ];
  meta->peer_id     = *id_key;
  meta->has_peer_id = 1U;
  conn->app_ctx     = &meta->peer_id;
  if( FD_LIKELY( peer ) ) {
    peer_rl_ensure_init( peer, now );
    peer->rx_conn[ idx ] = conn;
  }
}

static void
quic_server_conn_final( fd_votor_tile_t * ctx,
                        fd_slow_conn_t *  conn ) {
  fd_pubkey_t const * id_key = conn->app_ctx;
  conn->app_ctx = NULL; /* a reused conn slot must not carry this peer's key */
  if( FD_UNLIKELY( !id_key ) ) return;
  peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
  if( FD_UNLIKELY( !peer ) ) return;
  for( ulong i=0UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) if( FD_UNLIKELY( peer->rx_conn[ i ]==conn ) ) peer->rx_conn[ i ] = NULL;
}

static void
quic_server_datagram_rx( fd_votor_tile_t * ctx,
                         fd_slow_conn_t *  conn,
                         uchar const *     data,
                         ulong             data_sz ) {
  if( FD_UNLIKELY( !ctx->init  ) ) { ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_NOT_READY_IDX ]++; return; }
  if( FD_UNLIKELY( conn->state!=FD_SLOW_CONN_STATE_ACTIVE ) ) { ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_NOT_ADMITTED_IDX ]++; return; }
  if( FD_UNLIKELY( data_sz<2UL ) ) { ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_TOO_SMALL_IDX ]++; return; }
  uchar kind = data[ 1 ];

  switch( kind ) {
  case FD_VOTE_SERDE_TAG_NOTAR:
  case FD_VOTE_SERDE_TAG_FINAL:
  case FD_VOTE_SERDE_TAG_SKIP:
  case FD_VOTE_SERDE_TAG_NOTAR_FALLBACK:
  case FD_VOTE_SERDE_TAG_SKIP_FALLBACK: {
    ctx->metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_VOTE_IDX ]++;
    fd_pubkey_t const * id_key = conn->app_ctx;
    if( FD_UNLIKELY( !id_key ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_UNKNOWN_SIGNER_IDX ]++; report_alpenglow_vote( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_UNKNOWN_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; }
    peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) { ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_NOT_PEER_IDX ]++; report_alpenglow_vote( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_UNKNOWN_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL ); return; }
    long now = fd_clock_tile_now( ctx->clock );
    if( FD_UNLIKELY( now<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) {
      ctx->metrics.vote_rx[FD_METRICS_ENUM_VOTE_RX_RESULT_V_BANNED_IDX]++;
      report_alpenglow_vote( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_VOTE_PROCESSING_RESULT_BANNED_PEER, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_NOT_OUR_VOTE, 0L, 0L, NULL );
      votor_quic_ep_close_conn( ctx, ctx->quic_server, conn, QUIC_CLOSE_CODE_BANNED, 1, now );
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
    case FD_VOTOR_POOL_ERR_VOTE_VERIFY:        ctx->metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SIGNATURE_FAILED_IDX  ]++; ban_peer( ctx, peer, fd_clock_tile_now( ctx->clock ) );                                                                                                                       return;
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
    fd_pubkey_t const * id_key = conn->app_ctx;
    if( FD_UNLIKELY( !id_key ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_UNKNOWN_SIGNER_IDX ]++; report_alpenglow_cert( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_UNKNOWN_PEER, 0L, 0L ); return; }
    peer_t * peer = peers_query( ctx->peers, *id_key, NULL );
    if( FD_UNLIKELY( !peer ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_NOT_PEER_IDX ]++; report_alpenglow_cert( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_UNKNOWN_PEER, 0L, 0L ); return; }
    long now = fd_clock_tile_now( ctx->clock );
    if( FD_UNLIKELY( now<peer->ban_ts+QUIC_BAN_TIMEOUT_NS ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BANNED_IDX ]++; report_alpenglow_cert( ctx, conn, NULL, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_BANNED_PEER, 0L, 0L ); votor_quic_ep_close_conn( ctx, ctx->quic_server, conn, QUIC_CLOSE_CODE_BANNED, 1, now ); return; }

    ulong bit_cnt;
    int   err = fd_cert_de( &ctx->scratch.cert, &bit_cnt, data, data_sz );
    if( FD_UNLIKELY( err ) ) {
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BAD_SIZE_IDX     ] += (ulong)(err==FD_CERT_DE_ERR_SZ   );
      ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BAD_ENCODING_IDX ] += (ulong)(err==FD_CERT_DE_ERR_INVAL);
      return;
    }
    fd_cert_t * cert = &ctx->scratch.cert;
    if( FD_UNLIKELY( fd_cert_shred_version( cert )!=ctx->shred_version ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_SHRED_VERSION_MISMATCHED_IDX ]++; report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_SHRED_VERSION_MISMATCH, 0L, 0L ); return; }

    ulong  cert_slot = fd_cert_slot( cert );
    ushort rank      = fd_ushort_if( cert_slot>=ctx->next_epoch_slot, peer->next_rank, fd_ushort_if( cert_slot>=ctx->curr_epoch_slot, peer->curr_rank, peer->prev_rank ) );
    if( FD_UNLIKELY( rank==USHORT_MAX ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_UNRANKED_IDX ]++; report_alpenglow_cert( ctx, conn, &ctx->scratch.cert, kind, FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_UNRANKED_PEER, 0L, 0L ); return; } /* peer is not ranked in this cert slot's epoch */
    fd_epoch_info_t const * epoch_info = fd_ptr_if( cert_slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( cert_slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
    if( FD_UNLIKELY( epoch_info && bit_cnt>epoch_info->validator_cnt ) ) { ctx->metrics.cert_rx[ FD_METRICS_ENUM_CERT_RX_RESULT_V_BAD_ENCODING_IDX ]++; return; }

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

/* Votor QUIC engine */

static inline uint
votor_quic_pow2_u32( uint v ) {
  uint p = 8U;
  while( p < v && p < (1U << 28) ) p <<= 1;
  return p;
}

FD_FN_CONST static inline ulong
votor_quic_ep_align( void ) {
  ulong a = alignof(votor_quic_ep_t);
  if( alignof(fd_slow_conn_t)       > a ) a = alignof(fd_slow_conn_t);
  if( alignof(fd_slow_hs_t)         > a ) a = alignof(fd_slow_hs_t);
  if( fd_slow_inflight_pool_align() > a ) a = fd_slow_inflight_pool_align();
  if( fd_slow_odcid_map_align()     > a ) a = fd_slow_odcid_map_align();
  if( fd_slow_ip_guard_align()      > a ) a = fd_slow_ip_guard_align();
  if( fd_slow_qos_align()           > a ) a = fd_slow_qos_align();
  return a;
}

FD_FN_PURE static inline ulong
votor_quic_ep_footprint( votor_quic_limits_t const * lim,
                         int                         is_server ) {
  uint cid_b = votor_quic_pow2_u32( lim->conn_cnt * 2U );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(votor_quic_ep_t),       sizeof(votor_quic_ep_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_conn_t),        (ulong)lim->conn_cnt * sizeof(fd_slow_conn_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),          (ulong)lim->handshake_cnt * sizeof(fd_slow_hs_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(),  fd_slow_inflight_pool_footprint( lim->inflight_page_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t),      (ulong)lim->conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(votor_conn_meta_t),     (ulong)lim->conn_cnt * sizeof(votor_conn_meta_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t),   (ulong)cid_b * sizeof(fd_slow_cid_entry_t) );
  if( is_server ) {
    ulong odcid_max = fd_slow_odcid_map_ele_max_est( lim->handshake_cnt );
    l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(),    fd_slow_odcid_map_footprint( odcid_max ) );
    l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(),     fd_slow_ip_guard_footprint( lim->handshake_cnt ) );
  }
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(),            fd_slow_qos_footprint( lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt ) );
  return FD_LAYOUT_FINI( l, votor_quic_ep_align() );
}

static votor_quic_ep_t *
votor_quic_ep_init( void *                      mem,
                    votor_quic_limits_t const * lim,
                    int                         is_server,
                    int                         retry_enabled,
                    fd_tls_sign_t               signer,
                    uchar const                 identity_pubkey[ 32 ],
                    uchar const *               opt_seed,
                    int                         tx_discard,
                    long                        now ) {
  ulong fp = votor_quic_ep_footprint( lim, is_server );
  fd_memset( mem, 0, fp );

  uint  cid_b     = votor_quic_pow2_u32( lim->conn_cnt * 2U );
  ulong odcid_max = is_server ? fd_slow_odcid_map_ele_max_est( lim->handshake_cnt ) : 0UL;

  FD_SCRATCH_ALLOC_INIT( l, mem );
  votor_quic_ep_t * ep   = (votor_quic_ep_t *)   FD_SCRATCH_ALLOC_APPEND( l, alignof(votor_quic_ep_t),      sizeof(votor_quic_ep_t) );
  ep->conn_pool          = (fd_slow_conn_t *)    FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_conn_t),       (ulong)lim->conn_cnt * sizeof(fd_slow_conn_t) );
  ep->hs_pool            = (fd_slow_hs_t *)      FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_hs_t),         (ulong)lim->handshake_cnt * sizeof(fd_slow_hs_t) );
  void * inf_mem         =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( lim->inflight_page_cnt ) );
  ep->timer_pool         = (fd_wheel_timer_t *)  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_wheel_timer_t),     (ulong)lim->conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  ep->meta_pool          = (votor_conn_meta_t *)    FD_SCRATCH_ALLOC_APPEND( l, alignof(votor_conn_meta_t),   (ulong)lim->conn_cnt * sizeof(votor_conn_meta_t) );
  fd_slow_cid_entry_t * cid_tbl = (fd_slow_cid_entry_t *)FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_cid_entry_t), (ulong)cid_b * sizeof(fd_slow_cid_entry_t) );
  void * odcid_mem       = NULL;
  void * ipg_mem         = NULL;
  if( is_server ) {
    odcid_mem            =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_odcid_map_align(),     fd_slow_odcid_map_footprint( odcid_max ) );
    ipg_mem              =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_align(),      fd_slow_ip_guard_footprint( lim->handshake_cnt ) );
  }
  void * qos_mem         =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_qos_align(),           fd_slow_qos_footprint( lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt ) );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( l, votor_quic_ep_align() ) <= (ulong)mem + fp );

  ep->limits                  = *lim;
  ep->is_server               = (uint)(!!is_server) & 1U;
  ep->retry_enabled           = (uint)(!!(is_server && retry_enabled)) & 1U;
  ep->has_client_cert         = (uint)(!is_server) & 1U;
  ep->req_client_cert         = (uint)(!!is_server) & 1U;
  ep->tx_discard              = (uint)(!!tx_discard) & 1U;
  ep->idle_timeout_ns         = QUIC_IDLE_TIMEOUT_NS;
  ep->keepalive_ns            = is_server ? 0L : QUIC_CLIENT_KEEPALIVE_NS;
  ep->ack_delay_ns            = 2L*1000L*1000L;
  ep->retry_ttl_ns            = 30L*1000L*1000L*1000L;
  ep->retry_rotate_ns         = 60L*1000L*1000L*1000L;
  ep->hs_ttl_ns               = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS;
  ep->per_ip_evict_min_age_ns = FD_SLOW_IP_GUARD_DEFAULT_IP_EVICT_NS;
  ep->unverified_ttl_ns       = FD_SLOW_IP_GUARD_DEFAULT_UNVAL_TTL_NS;
  ep->max_dgram_frame_sz      = is_server ? 1280UL : 0UL;
  ep->max_long_hdr_per_tick   = 64UL;
  ep->timer_budget_per_tick   = 64U;
  fd_memcpy( ep->identity_pubkey, identity_pubkey, 32UL );

  uchar seed[ 32 ];
  if( opt_seed ) fd_memcpy( seed, opt_seed, 32UL );
  else           FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ep->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == ep->rng );
  fd_chacha_rng_init( ep->rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( seed, sizeof(seed) );

  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "alpenglow-v1" );
  FD_TEST( alpn_sz==13UL );
  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng             = ep->rng;
  tcfg.signer          = signer;
  fd_memcpy( tcfg.cert_public_key, identity_pubkey, 32UL );
  tcfg.alpn            = alpn;
  tcfg.alpn_sz         = alpn_sz;
  tcfg.has_cert        = (ep->is_server || ep->has_client_cert) ? 1U : 0U;
  tcfg.req_client_cert = (ep->is_server && ep->req_client_cert) ? 1U : 0U;
  FD_TEST( fd_slow_tls_init( ep->tls, &tcfg ) == ep->tls );

  if( is_server ) {
    uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ], riv[ FD_SLOW_RETRY_IV_SZ ];
    for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    uint  r_nonce = (uint)fd_chacha_rng_ulong( ep->rng );
    ulong r_bk0   = fd_chacha_rng_ulong( ep->rng );
    ulong r_bk1   = fd_chacha_rng_ulong( ep->rng );
    FD_TEST( fd_slow_retry_init( ep->retry, rsec, riv, r_nonce, r_bk0, r_bk1 ) == ep->retry );
    fd_memzero_explicit( rsec, sizeof(rsec) );
    fd_memzero_explicit( riv,  sizeof(riv)  );
    ep->last_retry_rotate_ts = now;
  }

  FD_TEST( fd_wheel_new( &ep->wheel, ep->timer_pool, now ) == &ep->wheel );
  ep->inflight_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_mem, lim->inflight_page_cnt ) );
  FD_TEST( ep->inflight_pool != NULL );

  fd_slow_cid_map_init( &ep->cid_map, cid_tbl, cid_b, ep->rng );

  if( is_server ) {
    ulong od_seed = fd_chacha_rng_ulong( ep->rng );
    FD_TEST( fd_slow_odcid_map_init( &ep->odcid_map, odcid_mem, odcid_max,
                                     fd_slow_odcid_map_probe_max_default( odcid_max ),
                                     od_seed ) == &ep->odcid_map );

    fd_slow_ip_guard_cfg_t ipg_cfg = {
      .max_hs                  = lim->handshake_cnt,
      .max_hs_per_ip           = lim->max_hs_per_ip,
      .max_hs_per_slash24      = lim->max_hs_per_slash24,
      .per_ip_evict_min_age_ns = ep->per_ip_evict_min_age_ns,
      .unverified_ttl_ns       = ep->unverified_ttl_ns,
      .hs_ttl_ns               = ep->hs_ttl_ns
    };
    ulong ipg_k0 = fd_chacha_rng_ulong( ep->rng ), ipg_k1 = fd_chacha_rng_ulong( ep->rng );
    ep->ip_guard = fd_slow_ip_guard_new( ipg_mem, &ipg_cfg, ipg_k0, ipg_k1 );
    FD_TEST( ep->ip_guard != NULL );
  }

  ep->qos = fd_slow_qos_new( qos_mem, lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt,
                             ep->max_long_hdr_per_tick, is_server );
  FD_TEST( ep->qos != NULL );

  ep->conn_free_head = 0U;
  ep->conn_free_cnt  = lim->conn_cnt;
  ep->lru_head       = FD_SLOW_IDX_NULL;
  ep->lru_tail       = FD_SLOW_IDX_NULL;
  ep->lru_cnt        = 0U;
  for( uint i=0U; i<lim->conn_cnt; i++ ) {
    ep->conn_pool[ i ].conn_idx  = i;
    ep->conn_pool[ i ].hs_idx    = FD_SLOW_IDX_NULL;
    ep->conn_pool[ i ].state     = FD_SLOW_CONN_STATE_INVALID;
    ep->conn_pool[ i ].free_next = (i + 1U < lim->conn_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
    ep->meta_pool[ i ].lru_prev  = FD_SLOW_IDX_NULL;
    ep->meta_pool[ i ].lru_next  = FD_SLOW_IDX_NULL;
    ep->meta_pool[ i ].in_lru    = 0U;
  }

  ep->hs_free_head = 0U;
  for( uint i=0U; i<lim->handshake_cnt; i++ ) {
    ep->hs_pool[ i ].hs_idx    = i;
    ep->hs_pool[ i ].conn_idx  = FD_SLOW_IDX_NULL;
    ep->hs_pool[ i ].active    = 0U;
    ep->hs_pool[ i ].free_next = (i + 1U < lim->handshake_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }

  return ep;
}

/* O(1) intrusive LRU cache list for established connections */

static inline void
votor_quic_lru_remove( votor_quic_ep_t * ep,
                       uint              idx ) {
  votor_conn_meta_t * meta = &ep->meta_pool[ idx ];
  if( !meta->in_lru ) return;
  uint prev = meta->lru_prev;
  uint next = meta->lru_next;
  if( prev != FD_SLOW_IDX_NULL ) ep->meta_pool[ prev ].lru_next = next;
  else                           ep->lru_head = next;
  if( next != FD_SLOW_IDX_NULL ) ep->meta_pool[ next ].lru_prev = prev;
  else                           ep->lru_tail = prev;
  meta->lru_prev = FD_SLOW_IDX_NULL;
  meta->lru_next = FD_SLOW_IDX_NULL;
  meta->in_lru   = 0U;
  ep->lru_cnt--;
}

static inline void
votor_quic_lru_touch( votor_quic_ep_t *      ep,
                      fd_slow_conn_t const * conn ) {
  if( FD_UNLIKELY( !ep->is_server || ep->req_client_cert ||
                   conn->state != FD_SLOW_CONN_STATE_ACTIVE ||
                   conn->hs_idx != FD_SLOW_IDX_NULL ) ) {
    return;
  }
  uint                idx  = conn->conn_idx;
  votor_conn_meta_t * meta = &ep->meta_pool[ idx ];
  if( meta->in_lru ) {
    if( ep->lru_head == idx ) return;
    votor_quic_lru_remove( ep, idx );
  }
  uint old_head  = ep->lru_head;
  meta->lru_prev = FD_SLOW_IDX_NULL;
  meta->lru_next = old_head;
  if( old_head != FD_SLOW_IDX_NULL ) ep->meta_pool[ old_head ].lru_prev = idx;
  else                               ep->lru_tail = idx;
  ep->lru_head = idx;
  meta->in_lru = 1U;
  ep->lru_cnt++;
}

static inline fd_wheel_timer_t *
votor_quic_timer_slot( votor_quic_ep_t * ep,
                       uint              conn_idx,
                       uint              kind ) {
  return &ep->timer_pool[ (ulong)conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
}

static inline void
votor_quic_arm_timer( votor_quic_ep_t * ep,
                      fd_slow_conn_t *  conn,
                      uint              kind,
                      long              deadline ) {
  uint armed = (kind == FD_SLOW_TIMER_PTO_LOSS) ? conn->timer_pto_armed :
               (kind == FD_SLOW_TIMER_ACK)      ? conn->timer_ack_armed :
                                                  conn->timer_idle_armed;
  if( FD_LIKELY( !armed && deadline == LONG_MAX ) ) return;
  fd_wheel_timer_t * t = votor_quic_timer_slot( ep, conn->conn_idx, kind );
  if( armed && deadline != LONG_MAX &&
      (t->deadline == deadline ||
       ((kind == FD_SLOW_TIMER_IDLE || kind == FD_SLOW_TIMER_PTO_LOSS) && t->deadline <= deadline)) ) {
    return;
  }
  if( armed ) fd_wheel_remove( &ep->wheel, t );
  if( deadline == LONG_MAX ) {
    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;
    return;
  }
  t->deadline = deadline;
  fd_wheel_insert( &ep->wheel, t );
  if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 1U;
  else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 1U;
  else                                      conn->timer_idle_armed = 1U;
}

static inline void
votor_quic_disarm_all_timers( votor_quic_ep_t * ep,
                              fd_slow_conn_t *  conn ) {
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     LONG_MAX );
}

static inline void
votor_quic_sync_timers( votor_quic_ep_t * ep,
                        fd_slow_conn_t *  conn,
                        long              now ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID || conn->state == FD_SLOW_CONN_STATE_DEAD ) {
    votor_quic_disarm_all_timers( ep, conn );
    return;
  }
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     conn->drain_deadline );
    return;
  }

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;

  long idl = fd_slow_conn_next_idle_deadline( conn, hs, ep->hs_ttl_ns );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE, idl );

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
    long adl = (conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE) ? now : conn->ack_rx.ack_deadline;
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, adl );
  } else {
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, LONG_MAX );
  }

  long pdl = fd_slow_conn_next_pto_deadline( conn, hs, ep->inflight_pool, now );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, pdl );
}

static inline void
votor_quic_release_hs( votor_quic_ep_t * ep,
                       fd_slow_conn_t *  conn,
                       int               skip_ip_guard_release ) {
  if( conn->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint hs_idx = conn->hs_idx;
  fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];

  if( ep->is_server ) {
    fd_slow_odcid_map_remove_hs( &ep->odcid_map, conn, hs );
  }
  fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
  conn->hs_idx = FD_SLOW_IDX_NULL;
  if( ep->metrics.hs_active_cnt ) ep->metrics.hs_active_cnt--;

  votor_conn_meta_t * meta = &ep->meta_pool[ conn->conn_idx ];
  if( meta->hs_offlist ) {
    meta->hs_offlist = 0U;
    if( ep->offlist_hs_cnt ) ep->offlist_hs_cnt--;
  }
  if( meta->closing_has_hs ) {
    meta->closing_has_hs = 0U;
    if( ep->metrics.conn_closing_hs_cnt ) ep->metrics.conn_closing_hs_cnt--;
  }

  if( ep->is_server ) {
    if( !skip_ip_guard_release && ep->ip_guard ) {
      fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
    }
  } else {
    hs->free_next    = ep->hs_free_head;
    ep->hs_free_head = hs_idx;
  }
}

static inline void
votor_quic_mark_closing( votor_quic_ep_t * ep,
                         fd_slow_conn_t *  conn ) {
  votor_conn_meta_t * meta = &ep->meta_pool[ conn->conn_idx ];
  if( !meta->in_closing ) {
    meta->in_closing = 1U;
    ep->metrics.conn_closing_cnt++;
    if( conn->hs_idx != FD_SLOW_IDX_NULL ) {
      meta->closing_has_hs = 1U;
      ep->metrics.conn_closing_hs_cnt++;
    }
  }
}

static void
votor_quic_finalize_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          int               skip_ip_guard_release ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID ) return;
  uint idx = conn->conn_idx;

  votor_quic_lru_remove( ep, idx );
  votor_quic_disarm_all_timers( ep, conn );
  votor_quic_release_hs( ep, conn, skip_ip_guard_release );
  if( ep->meta_pool[ idx ].in_closing ) {
    ep->meta_pool[ idx ].in_closing = 0U;
    if( ep->metrics.conn_closing_cnt ) ep->metrics.conn_closing_cnt--;
  }
  if( conn->in_cid_map ) {
    fd_slow_cid_map_remove( &ep->cid_map, conn->conn_idx, conn->our_cid );
    conn->in_cid_map = 0U;
  }

  if( FD_LIKELY( ctx ) ) {
    if( ep->is_server ) quic_server_conn_final( ctx, conn );
    else                quic_client_conn_final( ctx, conn );
  }
  fd_memset( &ep->meta_pool[ idx ], 0, sizeof(votor_conn_meta_t) );
  ep->meta_pool[ idx ].lru_prev = FD_SLOW_IDX_NULL;
  ep->meta_pool[ idx ].lru_next = FD_SLOW_IDX_NULL;

  ep->metrics.conn_closed_cnt++;

  fd_slow_conn_fini( conn, ep->inflight_pool );
  conn->free_next    = ep->conn_free_head;
  ep->conn_free_head = idx;
  ep->conn_free_cnt++;
}

static void
votor_quic_ep_close_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          ulong             err_code,
                          int               is_app,
                          long              now ) {
  if( !ep || !conn || conn->state == FD_SLOW_CONN_STATE_INVALID ||
      conn->state == FD_SLOW_CONN_STATE_CLOSING ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD ) return;

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
  uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
  int   is_dcache = 0;
  uchar * tx_buf  = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
  if( FD_LIKELY( tx_buf ) ) {
    int   amp_blocked = 0;
    ulong sz = fd_slow_tx_conn_close( conn, hs, tx_buf, buf_max, err_code, 0UL, is_app, &amp_blocked );
    if( amp_blocked ) ep->metrics.amplification_blocked_cnt++;
    if( sz ) {
      votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz, is_dcache );
    }
  }
  if( err_code != 0UL ) ep->metrics.conn_aborted_cnt++;
  votor_quic_lru_remove( ep, conn->conn_idx );
  fd_slow_conn_enter_closing( conn, err_code, is_app, now );
  votor_quic_mark_closing( ep, conn );
  votor_quic_sync_timers( ep, conn, now );
}

static inline void
votor_quic_tx_1rtt_ctrl( fd_votor_tile_t * ctx,
                         votor_quic_ep_t * ep,
                         fd_slow_conn_t *  conn,
                         long              now ) {
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
  int   is_dcache = 0;
  uchar * tx_buf  = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
  if( FD_UNLIKELY( !tx_buf ) ) return;

  ulong sz = fd_slow_tx_1rtt_ctrl( conn, tx_buf, buf_max, ep->inflight_pool,
                                   ep->limits.max_inflight_pages_per_conn, now );
  if( sz ) {
    votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz, is_dcache );
    votor_quic_lru_touch( ep, conn );
  }
}

static void
votor_quic_flush_hs_tx( fd_votor_tile_t * ctx,
                        votor_quic_ep_t * ep,
                        fd_slow_conn_t *  conn,
                        long              now ) {
  if( conn->hs_idx != FD_SLOW_IDX_NULL &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
    for( uint iter=0U; iter<16U; iter++ ) {
      ulong   buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
      int     is_dcache = 0;
      uchar * tx_buf    = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
      if( FD_UNLIKELY( !tx_buf ) ) break;
      int   amp_blocked = 0;
      ulong sz = fd_slow_hs_tx_pkt( conn, hs, tx_buf, buf_max,
                                    ep->inflight_pool, ep->limits.max_inflight_pages_per_conn,
                                    now, &amp_blocked );
      if( amp_blocked ) ep->metrics.amplification_blocked_cnt++;
      if( !sz ) break;
      votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz, is_dcache );
    }
  }

  /* Notify once on handshake completion */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !conn->established_notified ) {
    conn->established_notified = 1U;
    if( FD_LIKELY( ctx ) ) {
      uchar const * pk = conn->has_peer_pubkey ? conn->peer_pubkey : NULL;
      if( ep->is_server ) quic_server_conn_hs_complete( ctx, conn, pk, (int)conn->has_peer_pubkey );
      else                quic_client_conn_hs_complete( ctx, conn, pk, (int)conn->has_peer_pubkey );
    }
  }

  /* Release HS immediately once confirmed and all HS TX is flushed */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    if( !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      votor_quic_release_hs( ep, conn, 0 );
      votor_quic_lru_touch( ep, conn );
    }
  }

  /* Flush HANDSHAKE_DONE or pending 1-RTT control frames */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_ctrl_pending( conn ) ) {
    votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
  }

  votor_quic_sync_timers( ep, conn, now );
}

/* 1-RTT packet RX directly in-place in caller's tail-padded buffer
   (requires at least FD_SLOW_BUF_PAD readable bytes past buf + sz) with
   post-AEAD per-connection token buckets. */

static void
votor_quic_rx_1rtt( fd_votor_tile_t * ctx,
                    votor_quic_ep_t * ep,
                    uint              src_ip4,
                    ushort            src_port,
                    uchar *           buf,
                    ulong             sz,
                    long              now ) {
  if( FD_UNLIKELY( sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) ) {
    ep->metrics.pkt_undersz_cnt++;
    return;
  }
  if( FD_UNLIKELY( sz > FD_SLOW_UDP_PAYLOAD_MAX ) ) {
    ep->metrics.pkt_oversz_cnt++;
    return;
  }

  ulong dcid = FD_LOAD( ulong, buf + 1UL );
  fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
  if( FD_UNLIKELY( !conn ) ) {
    ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_APP ]++;
    return;
  }

  /* 4-tuple pinning (RFC 9000 disable_active_migration) */
  if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) {
    ep->metrics.pkt_wrong_src_cnt++;
    return;
  }

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, buf, sz, now, &pn, &payload, &payload_sz );
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK && rc != FD_SLOW_RX_OK_KEY_UPDATE ) ) {
    if( rc == FD_SLOW_RX_DROP_STATE ) {
      if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_DROP_HDR ) {
      ep->metrics.pkt_quic_hdr_err_cnt++;
    } else if( rc == FD_SLOW_RX_DROP_DUP ) {
      ep->metrics.pkt_dup_cnt++;
    } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
      ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    }
    return;
  }

  /* Debit per-peer RX rate limits strictly post-AEAD so forged packets
     bearing a validator's 8-byte DCID cannot drain its quota.  Applies
     to both quic_server and quic_client conns; falls back to per-conn
     meta only when peer is unavailable. */
  votor_conn_meta_t * meta = &ep->meta_pool[ conn->conn_idx ];
  peer_t *            peer = NULL;
  if( FD_LIKELY( ctx && ctx->peers && conn->app_ctx ) ) {
    peer = peers_query( ctx->peers, *(fd_pubkey_t const *)conn->app_ctx, NULL );
    peer_rl_ensure_init( peer, now );
  }
  votor_rx_rl_t * pkt_rl   = peer ? &peer->pkt_rl   : &meta->pkt_rl;
  votor_rx_rl_t * dgram_rl = peer ? &peer->dgram_rl : &meta->dgram_rl;
  if( FD_UNLIKELY( !votor_rx_rl_take( pkt_rl, VOTOR_RX_PKT_RL_BURST, VOTOR_RX_PKT_RL_NS_PER_TOKEN, now ) ) ) {
    ep->metrics.pkt_rx_rl_drop_cnt++;
    return;
  }

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int   fr            = 0;
  int   ack_eliciting = 0;
  int   skip_ack      = 0;

  while( (fr = fd_slow_frame_iter_next_padded( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;
    if( FD_LIKELY( f.type < 32U ) ) ep->metrics.frame_rx_cnt[ f.type ]++;

    switch( f.type ) {
    case FD_SLOW_FRAME_DATAGRAM: {
      if( FD_UNLIKELY( conn->rx_max_dgram_sz == 0UL || f.dgram.sz > conn->rx_max_dgram_sz ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      ep->metrics.dgram_rx_cnt++;
      if( FD_LIKELY( ep->is_server && ctx ) ) {
        if( FD_UNLIKELY( !votor_rx_rl_take( dgram_rl, VOTOR_RX_DGRAM_RL_BURST, VOTOR_RX_DGRAM_RL_NS_PER_TOKEN, now ) ) ) {
          ep->metrics.dgram_rx_rl_drop_cnt++;
          break;
        }
        quic_server_datagram_rx( ctx, conn, f.dgram.data, f.dgram.sz );
        if( FD_UNLIKELY( conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) return;
      }
      break;
    }

    case FD_SLOW_FRAME_ACK: {
      if( FD_UNLIKELY( f.ack.largest_acked >= conn->tx_pktnum ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      fd_slow_inflight_ack_res_t ares;
      fd_slow_inflight_ack_res_init( &ares );

      fd_slow_ack_range_iter_t rit;
      fd_slow_ack_range_iter_init( &rit, &f.ack, FD_SLOW_ACK_RANGE_MAX );

      fd_slow_inflight_ack_cursor_t cur;
      fd_slow_inflight_ack_cursor_init( &cur, &conn->inflight );

      ulong lo = 0UL, hi = 0UL;
      while( fd_slow_ack_range_iter_next( &rit, &lo, &hi ) ) {
        if( !ep->is_server && ctx ) {
          quic_client_ack_range( ctx, conn, lo, hi );
        }
        while( fd_slow_inflight_ack_range_pop(
                   &cur, &conn->inflight, ep->inflight_pool,
                   &conn->inflight_page_cnt, lo, hi, &ares, NULL ) ) {}
      }

      fd_slow_conn_ack_finish( conn, &f.ack, &ares, now );
      (void)fd_slow_conn_detect_loss( conn, ep->inflight_pool, now, NULL );
      break;
    }

    case FD_SLOW_FRAME_PADDING:
    case FD_SLOW_FRAME_PING:
      break;

    case FD_SLOW_FRAME_CRYPTO: {
      int  frame_skip = 0;
      uint err = fd_slow_tls_rx_1rtt_crypto( &conn->post_hs, (int)conn->is_server,
                                             f.crypto.off, f.crypto.data, f.crypto.sz, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, err, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      break;
    }

    case FD_SLOW_FRAME_HANDSHAKE_DONE:
      if( FD_UNLIKELY( conn->is_server ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      conn->hs_confirmed = 1U;
      break;

    case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
    case FD_SLOW_FRAME_CONN_CLOSE_APP: {
      int is_app = (f.type == FD_SLOW_FRAME_CONN_CLOSE_APP);
      if( conn->state < FD_SLOW_CONN_STATE_CLOSING ) {
        conn->close_err_code = f.conn_close.err_code;
        conn->close_is_app   = is_app ? 1U : 0U;
        conn->state          = FD_SLOW_CONN_STATE_DRAINING;
        long drain = fd_slow_conn_drain_duration( conn );
        conn->drain_deadline = ( now <= LONG_MAX - drain ) ? ( now + drain ) : LONG_MAX;
        votor_quic_mark_closing( ep, conn );
      }
      votor_quic_lru_remove( ep, conn->conn_idx );
      votor_quic_sync_timers( ep, conn, now );
      return;
    }

    case FD_SLOW_FRAME_STREAM: {
      /* Votor is DATAGRAM-only (rx_max_streams_uni == 0) */
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off, f.stream.sz );
      votor_quic_ep_close_conn( ctx, ep, conn, err ? err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      return;
    }

    default: {
      int  frame_skip = 0;
      uint err = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, err, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    ep->metrics.frame_rx_err_cnt++;
    votor_quic_ep_close_conn( ctx, ep, conn, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    return;
  }

  if( conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    votor_quic_lru_remove( ep, conn->conn_idx );
    votor_quic_sync_timers( ep, conn, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, ep->ack_delay_ns );
  }

  if( !conn->is_server && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    votor_quic_release_hs( ep, conn, 0 );
  }
  votor_quic_lru_touch( ep, conn );

  if( fd_slow_conn_ctrl_pending( conn ) ) {
    votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
  }

  votor_quic_sync_timers( ep, conn, now );
}

/* Long-Header datagram RX */

struct votor_coalesce_flush {
  fd_slow_conn_t * conn;
  int              flush_tx;
  int              sync_timers;
};

static inline void
votor_coalesce_flush_run( fd_votor_tile_t *             ctx,
                          votor_quic_ep_t *             ep,
                          struct votor_coalesce_flush * fl,
                          long                          now ) {
  if( !fl->conn ) return;
  fd_slow_conn_t * conn = fl->conn;
  int              ftx  = fl->flush_tx;
  int              st   = fl->sync_timers;
  fl->conn        = NULL;
  fl->flush_tx    = 0;
  fl->sync_timers = 0;
  if( ftx )     votor_quic_flush_hs_tx( ctx, ep, conn, now );
  else if( st ) votor_quic_sync_timers( ep, conn, now );
}

static inline void
votor_coalesce_flush_mark( fd_votor_tile_t *             ctx,
                           votor_quic_ep_t *             ep,
                           struct votor_coalesce_flush * fl,
                           fd_slow_conn_t *              conn,
                           int                           flush_tx,
                           long                          now ) {
  if( FD_UNLIKELY( fl->conn && fl->conn != conn ) ) {
    votor_coalesce_flush_run( ctx, ep, fl, now );
  }
  fl->conn        = conn;
  fl->sync_timers = 1;
  if( flush_tx ) fl->flush_tx = 1;
}

static void
votor_quic_process_lh_dgram( fd_votor_tile_t * ctx,
                             votor_quic_ep_t * ep,
                             uint              src_ip4,
                             ushort            src_port,
                             uint              dst_ip4,
                             ushort            dst_port,
                             uchar const *     dgram,
                             ulong             dgram_sz,
                             long              now ) {
  int                         retry_sent_this_dgram = 0;
  int                         counted_dgram_rx      = 0;
  struct votor_coalesce_flush fl                    = { 0 };
  uchar const *               one_rtt_pkt           = NULL;
  ulong                       one_rtt_sz            = 0UL;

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

    if( ptype == FD_SLOW_PKT_RETRY ) {
      if( ep->is_server ) continue;
      fd_slow_retry_pkt_t rp;
      if( !fd_slow_parse_retry( &rp, pkt, pkt_sz ) ) continue;
      if( rp.dcid_len != FD_SLOW_CID_SZ ) continue;
      ulong dcid = FD_LOAD( ulong, rp.dcid );
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      if( !conn || conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
        ep->metrics.pkt_wrong_src_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
      int rrc = fd_slow_hs_rx_client_retry( conn, hs, pkt, pkt_sz, ep->inflight_pool );
      if( rrc == 0 ) {
        ep->metrics.conn_retry_cnt++;
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
      } else if( rrc < 0 ) {
        ep->metrics.conn_err_retry_fail_cnt++;
      }
      continue;
    }

    if( ptype == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ipkt;
      if( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) {
        ep->metrics.pkt_quic_hdr_err_cnt++;
        continue;
      }

      fd_slow_conn_t * conn = NULL;
      if( ipkt.dcid_len == FD_SLOW_CID_SZ ) {
        conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, ipkt.dcid ) );
      }
      if( !conn && ep->is_server ) {
        uint cidx = fd_slow_odcid_map_query_idx( &ep->odcid_map, src_ip4, src_port, ipkt.dcid, ipkt.dcid_len );
        if( cidx != FD_SLOW_IDX_NULL ) conn = &ep->conn_pool[ cidx ];
      }

      if( conn ) {
        if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
          ep->metrics.pkt_wrong_src_cnt++;
          continue;
        }
        if( conn->hs_idx == FD_SLOW_IDX_NULL ) {
          ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL ]++;
          continue;
        }
        fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        if( pkt_sz > sizeof(work) ) { ep->metrics.pkt_oversz_cnt++; continue; }
        fd_memcpy( work, pkt, pkt_sz );
        ulong err_code = 0UL, err_ftype = 0UL;
        int rc = fd_slow_hs_rx_initial( conn, hs, &ipkt, work, pkt_sz, dgram_sz,
                                        &counted_dgram_rx, ep->inflight_pool, now,
                                        &err_code, &err_ftype );
        if( rc == FD_SLOW_RX_OK ) {
          votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
        } else if( rc == FD_SLOW_RX_CLOSED ) {
          votor_quic_mark_closing( ep, conn );
          if( fl.conn == conn ) fl.flush_tx = 0;
          votor_coalesce_flush_mark( ctx, ep, &fl, conn, 0, now );
        } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
          ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
        } else if( rc == FD_SLOW_RX_DROP_DUP ) {
          ep->metrics.pkt_dup_cnt++;
        } else if( rc == FD_SLOW_RX_DROP_STATE ) {
          ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL ]++;
        } else if( rc == FD_SLOW_RX_DROP_HDR ) {
          ep->metrics.pkt_quic_hdr_err_cnt++;
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
          votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
          votor_quic_ep_close_conn( ctx, ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        }
        continue;
      }

      if( !ep->is_server ) {
        ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_INITIAL ]++;
        continue;
      }
      if( dgram_sz < FD_SLOW_MTU_MIN ) {
        ep->metrics.pkt_undersz_cnt++;
        continue;
      }

      int           addr_validated = 0;
      uchar         tok_odcid[ FD_SLOW_CID_SZ_MAX ];
      ulong         tok_odcid_len  = 0UL;
      ulong         opt_rscid      = 0UL;
      uchar const * retry_tok      = NULL;
      ulong         retry_tok_len  = 0UL;

      if( ipkt.token_len > 0UL ) {
        if( ipkt.dcid_len != FD_SLOW_CID_SZ ) {
          ep->metrics.conn_err_retry_fail_cnt++;
          break;
        }
        ulong pkt_dcid = FD_LOAD( ulong, ipkt.dcid );
        int trc = fd_slow_retry_token_check(
            ep->retry, pkt + ipkt.token_off, ipkt.token_len,
            src_ip4, src_port, pkt_dcid, now, ep->retry_ttl_ns,
            tok_odcid, &tok_odcid_len, &opt_rscid );
        if( trc == FD_SLOW_RETRY_OK ) {
          addr_validated = 1;
          retry_tok      = pkt + ipkt.token_off;
          retry_tok_len  = ipkt.token_len;
        } else if( trc == FD_SLOW_RETRY_ERR_EXPIRED ) {
          ep->metrics.conn_err_retry_expired_cnt++;
          break;
        } else if( trc == FD_SLOW_RETRY_ERR_REPLAY ) {
          ep->metrics.conn_err_retry_replay_cnt++;
          break;
        } else {
          ep->metrics.conn_err_retry_fail_cnt++;
          break;
        }
      } else if( ep->retry_enabled ||
                 (!ep->req_client_cert && ep->conn_free_head == FD_SLOW_IDX_NULL && ep->lru_tail != FD_SLOW_IDX_NULL) ) {
        if( !retry_sent_this_dgram ) {
          ulong rscid = fd_chacha_rng_ulong( ep->rng );
          if( !rscid ) rscid = 1UL;
          uchar rscid_b[ FD_SLOW_CID_SZ ];
          FD_STORE( ulong, rscid_b, rscid );
          uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
          ulong tsz = fd_slow_retry_token_mint(
              ep->retry, tok, src_ip4, src_port, rscid, ipkt.dcid, ipkt.dcid_len,
              now, ep->retry_ttl_ns );
          if( tsz ) {
            uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
            ulong buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
            int   is_dcache = 0;
            uchar * tx_buf  = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
            if( tx_buf ) {
              ulong rsz = fd_slow_enc_retry_pkt(
                  tx_buf, buf_max, ipkt.dcid, ipkt.dcid_len,
                  ipkt.scid, ipkt.scid_len, rscid_b, FD_SLOW_CID_SZ, tok, tsz );
              if( rsz ) {
                votor_quic_tx_buf_commit( ctx, ep, src_ip4, src_port, dst_ip4, dst_port, tx_buf, rsz, is_dcache );
                ep->metrics.conn_retry_cnt++;
                retry_sent_this_dgram = 1;
              }
            }
          }
        }
        break;
      }

      /* Bound concurrent server handshakes from non-gossip IPs before
         allocating handshake state or invoking quic_sign. */
      int is_offlist = !peer_ip_allowlist_contains( ctx, src_ip4 );
      if( FD_UNLIKELY( is_offlist && ep->offlist_hs_cnt >= QUIC_SERVER_OFFLIST_HS_MAX ) ) {
        ep->metrics.hs_err_peer_limit_cnt++;
        continue;
      }

      /* O(1) read-only admission pre-check before Initial HKDF/AEAD */
      int pre = fd_slow_ip_guard_evict_victim( ep->ip_guard, src_ip4, addr_validated, now, NULL );
      if( FD_UNLIKELY( pre < 0 ) ) {
        if( pre == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) ep->metrics.hs_err_pool_full_cnt++;
        else                                        ep->metrics.hs_err_peer_limit_cnt++;
        continue;
      }
      if( FD_UNLIKELY( ep->conn_free_head == FD_SLOW_IDX_NULL &&
                       pre == FD_SLOW_IP_GUARD_OK &&
                       (ep->req_client_cert || !addr_validated || ep->lru_tail == FD_SLOW_IDX_NULL) ) ) {
        ep->metrics.conn_err_no_slots_cnt++;
        continue;
      }

      /* Trial-decrypt before allocating conn/hs, committing Bloom, or evicting any victim */
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) { ep->metrics.pkt_oversz_cnt++; continue; }
      fd_memcpy( work, pkt, pkt_sz );
      ulong         pn         = 0UL;
      uchar const * payload    = NULL;
      ulong         payload_sz = 0UL;
      if( !fd_slow_hs_server_trial_initial( &ipkt, work, pkt_sz, &pn, &payload, &payload_sz ) ) {
        ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
        continue;
      }

      if( FD_UNLIKELY( fl.conn ) ) votor_coalesce_flush_run( ctx, ep, &fl, now );

      uint hs_idx      = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evicted_idx = FD_SLOW_IP_GUARD_IDX_NULL;
      int  admit = fd_slow_ip_guard_admit( ep->ip_guard, src_ip4, addr_validated, now, &hs_idx, &evicted_idx );
      if( admit != FD_SLOW_IP_GUARD_OK ) {
        if( admit == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) ep->metrics.hs_err_pool_full_cnt++;
        else                                          ep->metrics.hs_err_peer_limit_cnt++;
        continue;
      }

      if( evicted_idx != FD_SLOW_IP_GUARD_IDX_NULL ) {
        fd_slow_hs_t * vhs = &ep->hs_pool[ evicted_idx ];
        if( vhs->active && vhs->conn_idx < ep->limits.conn_cnt ) {
          ep->metrics.hs_evicted_cnt++;
          votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ vhs->conn_idx ], 1 /* skip ip_guard release */ );
        }
      }

      if( ep->conn_free_head == FD_SLOW_IDX_NULL ) {
        if( !ep->req_client_cert && addr_validated && ep->lru_tail != FD_SLOW_IDX_NULL ) {
          uint victim_idx = ep->lru_tail;
          votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ victim_idx ], 0 );
          ep->metrics.conn_lru_evicted_cnt++;
        }
        if( FD_UNLIKELY( ep->conn_free_head == FD_SLOW_IDX_NULL ) ) {
          fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
          ep->metrics.conn_err_no_slots_cnt++;
          continue;
        }
      }

      uint cidx = ep->conn_free_head;
      conn = &ep->conn_pool[ cidx ];
      ep->conn_free_head = conn->free_next;
      ep->conn_free_cnt--;
      conn->free_next = FD_SLOW_IDX_NULL;

      ulong our_cid = 0UL;
      if( FD_UNLIKELY( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) < 0 ) ) {
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        ep->metrics.conn_err_no_slots_cnt++;
        continue;
      }

      fd_slow_conn_init(
          conn, cidx, our_cid, src_ip4, src_port, dst_ip4, dst_port, 1 /* is_server */,
          0UL, 0UL, 0UL, ep->max_dgram_frame_sz, ep->idle_timeout_ns, now );
      conn->in_cid_map = 1U;
      fd_memset( &ep->meta_pool[ cidx ], 0, sizeof(votor_conn_meta_t) );
      ep->meta_pool[ cidx ].lru_prev = FD_SLOW_IDX_NULL;
      ep->meta_pool[ cidx ].lru_next = FD_SLOW_IDX_NULL;
      votor_rx_rl_init( &ep->meta_pool[ cidx ].dgram_rl, VOTOR_RX_DGRAM_RL_BURST, now );
      votor_rx_rl_init( &ep->meta_pool[ cidx ].pkt_rl,   VOTOR_RX_PKT_RL_BURST,   now );

      fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];
      uchar const * odcid_p   = addr_validated ? tok_odcid     : ipkt.dcid;
      ulong         odcid_len = addr_validated ? tok_odcid_len : ipkt.dcid_len;
      if( fd_slow_hs_server_init(
              conn, hs, ep->tls, hs_idx, &ipkt, odcid_p, odcid_len,
              opt_rscid, addr_validated, dgram_sz, ep->ack_delay_ns, now ) < 0 ) {
        fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        fd_slow_conn_fini( conn, ep->inflight_pool );
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        continue;
      }
      if( FD_UNLIKELY( fd_slow_odcid_map_insert_hs( &ep->odcid_map, conn, hs ) < 0 ) ) {
        fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
        conn->hs_idx = FD_SLOW_IDX_NULL;
        fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        fd_slow_conn_fini( conn, ep->inflight_pool );
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        ep->metrics.hs_err_pool_full_cnt++;
        continue;
      }

      /* Commit Retry Bloom bits only after ip_guard, offlist, trial_initial,
         and conn/hs admission all succeeded. */
      ep->metrics.conn_created_cnt++;
      if( retry_tok ) {
        fd_slow_retry_token_commit( ep->retry, retry_tok, retry_tok_len );
      }
      if( is_offlist ) {
        ep->meta_pool[ cidx ].hs_offlist = 1U;
        ep->offlist_hs_cnt++;
      }
      ep->metrics.hs_active_cnt++;
      counted_dgram_rx = 1;

      ulong err_code = 0UL, err_ftype = 0UL;
      int rc = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, pn, payload, payload_sz,
                                     ep->inflight_pool, now, &err_code, &err_ftype );
      if( rc == FD_SLOW_RX_OK ) {
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        votor_quic_mark_closing( ep, conn );
        if( fl.conn == conn ) fl.flush_tx = 0;
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 0, now );
      } else {
        if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
        votor_quic_ep_close_conn( ctx, ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }

    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hpkt;
      if( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) {
        ep->metrics.pkt_quic_hdr_err_cnt++;
        continue;
      }
      if( hpkt.dcid_len != FD_SLOW_CID_SZ ) {
        ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
        continue;
      }
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, hpkt.dcid ) );
      if( !conn ) {
        ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
        continue;
      }
      if( conn->hs_idx == FD_SLOW_IDX_NULL ) {
        ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
        continue;
      }
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
        ep->metrics.pkt_wrong_src_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
      int was_val = (int)hs->addr_validated;

      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) { ep->metrics.pkt_oversz_cnt++; continue; }
      fd_memcpy( work, pkt, pkt_sz );
      ulong err_code = 0UL, err_ftype = 0UL;
      int rc = fd_slow_hs_rx_handshake( conn, hs, &hpkt, work, pkt_sz,
                                        ep->inflight_pool, now, &err_code, &err_ftype );
      if( ep->is_server && !was_val && hs->addr_validated ) {
        fd_slow_ip_guard_mark_verified( ep->ip_guard, conn->hs_idx, now );
      }
      if( rc == FD_SLOW_RX_OK ) {
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        votor_quic_mark_closing( ep, conn );
        if( fl.conn == conn ) fl.flush_tx = 0;
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 0, now );
      } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
        ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
      } else if( rc == FD_SLOW_RX_DROP_DUP ) {
        ep->metrics.pkt_dup_cnt++;
      } else if( rc == FD_SLOW_RX_DROP_STATE ) {
        ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
      } else if( rc == FD_SLOW_RX_DROP_HDR ) {
        ep->metrics.pkt_quic_hdr_err_cnt++;
      } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
        if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
      } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
        if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
        votor_quic_ep_close_conn( ctx, ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }
  }

  votor_coalesce_flush_run( ctx, ep, &fl, now );

  if( one_rtt_pkt ) {
    if( FD_LIKELY( one_rtt_sz <= FD_SLOW_UDP_PAYLOAD_MAX ) ) {
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ];
      fd_memcpy( work, one_rtt_pkt, one_rtt_sz );
      fd_memset( work + one_rtt_sz, 0, FD_SLOW_BUF_PAD );
      votor_quic_rx_1rtt( ctx, ep, src_ip4, src_port, work, one_rtt_sz, now );
    } else {
      ep->metrics.pkt_oversz_cnt++;
    }
  }

  if( FD_UNLIKELY( cres < 0 ) ) {
    ep->metrics.pkt_quic_hdr_err_cnt++;
  }
}

static fd_slow_conn_t *
votor_quic_ep_connect( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       uchar const *     opt_pin_pubkey,
                       long              now ) {
  if( !ep || ep->is_server ) return NULL;
  if( ep->hs_free_head == FD_SLOW_IDX_NULL ) { ep->metrics.hs_err_pool_full_cnt++; return NULL; }
  if( ep->conn_free_head == FD_SLOW_IDX_NULL ) { ep->metrics.conn_err_no_slots_cnt++; return NULL; }

  uint cidx = ep->conn_free_head;
  fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
  ep->conn_free_head = conn->free_next;
  ep->conn_free_cnt--;
  conn->free_next = FD_SLOW_IDX_NULL;

  uint hidx = ep->hs_free_head;
  fd_slow_hs_t * hs = &ep->hs_pool[ hidx ];
  ep->hs_free_head = hs->free_next;
  hs->free_next = FD_SLOW_IDX_NULL;

  ulong our_cid = 0UL;
  if( FD_UNLIKELY( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) < 0 ) ) {
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    ep->conn_free_cnt++;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    ep->metrics.conn_err_no_slots_cnt++;
    return NULL;
  }

  uchar odcid[ FD_SLOW_CID_SZ ];
  for( ulong i=0UL; i<FD_SLOW_CID_SZ; i++ ) odcid[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );

  fd_slow_conn_init(
      conn, cidx, our_cid, peer_ip4, peer_port, self_ip4, self_port, 0 /* is_server */,
      0UL, 0UL, 0UL, ep->max_dgram_frame_sz, ep->idle_timeout_ns, now );
  if( ep->keepalive_ns > 0L ) fd_slow_conn_set_keepalive( conn, ep->keepalive_ns, now );
  conn->in_cid_map = 1U;
  fd_memset( &ep->meta_pool[ cidx ], 0, sizeof(votor_conn_meta_t) );
  ep->meta_pool[ cidx ].lru_prev = FD_SLOW_IDX_NULL;
  ep->meta_pool[ cidx ].lru_next = FD_SLOW_IDX_NULL;
  votor_rx_rl_init( &ep->meta_pool[ cidx ].dgram_rl, VOTOR_RX_DGRAM_RL_BURST, now );
  votor_rx_rl_init( &ep->meta_pool[ cidx ].pkt_rl,   VOTOR_RX_PKT_RL_BURST,   now );

  if( fd_slow_hs_client_init( conn, hs, ep->tls, hidx, odcid, opt_pin_pubkey, ep->ack_delay_ns, now ) < 0 ) {
    fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
    conn->in_cid_map = 0U;
    fd_slow_conn_fini( conn, ep->inflight_pool );
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    ep->conn_free_cnt++;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    return NULL;
  }
  ep->metrics.conn_created_cnt++;
  ep->metrics.hs_active_cnt++;

  votor_quic_flush_hs_tx( ctx, ep, conn, now );
  return conn;
}

static inline void
votor_quic_flush_qos_lh( votor_quic_ep_t * ep ) {
  if( FD_UNLIKELY( !ep || !ep->qos ) ) return;
  ep->qos->hs_head   = ep->qos->hs_tail;
  ep->qos->init_head = ep->qos->init_tail;
}

/* buf[0..sz) must be writable with at least FD_SLOW_BUF_PAD readable
   tail slack bytes past buf + sz for in-place 1-RTT decrypt and
   *_padded frame decoding. */

static inline uint
votor_quic_ep_rx_pkt( fd_votor_tile_t * ctx,
                      votor_quic_ep_t * ep,
                      uint              src_ip4,
                      ushort            src_port,
                      uint              dst_ip4,
                      ushort            dst_port,
                      uchar *           buf,
                      ulong             sz,
                      long              now ) {
  if( FD_LIKELY( sz <= FD_SLOW_QOS_SLOT_MTU &&
                 fd_slow_qos_classify( buf, sz, (int)ep->is_server ) == FD_SLOW_QOS_TIER_1RTT ) ) {
    votor_quic_rx_1rtt( ctx, ep, src_ip4, src_port, buf, sz, now );
    return FD_SLOW_QOS_TIER_1RTT;
  }
  return fd_slow_qos_ingest( ep->qos, src_ip4, src_port, dst_ip4, dst_port, buf, sz, now );
}

static ulong
votor_quic_ep_service_lh( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          ulong             max_pkts,
                          long              now ) {
  ulong done = 0UL;
  while( done < max_pkts ) {
    fd_slow_qos_slot_t const * sl = NULL;
    uint tier = FD_SLOW_QOS_TIER_DROP;
    if( ep->is_server ) {
      sl = fd_slow_qos_peek_lh( ep->qos );
      if( sl ) tier = (uint)sl->tier;
    } else {
      sl = fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_INITIAL );
      if( sl ) {
        tier = FD_SLOW_QOS_TIER_INITIAL;
      } else {
        sl = fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_HANDSHAKE );
        if( sl ) tier = FD_SLOW_QOS_TIER_HANDSHAKE;
      }
    }
    if( !sl ) break;

    uint   sip = sl->src_ip4;
    ushort sp  = sl->src_port;
    uint   dip = sl->dst_ip4;
    ushort dp  = sl->dst_port;
    ulong  sz  = (ulong)sl->sz;
    uchar  tmp[ FD_SLOW_UDP_PAYLOAD_MAX ];
    if( FD_UNLIKELY( sz > sizeof(tmp) ) ) {
      fd_slow_qos_consume_lh( ep->qos, tier );
      ep->metrics.pkt_oversz_cnt++;
      done++;
      continue;
    }
    fd_memcpy( tmp, sl->buf, sz );
    fd_slow_qos_consume_lh( ep->qos, tier );

    votor_quic_process_lh_dgram( ctx, ep, sip, sp, dip, dp, tmp, sz, now );
    done++;
  }
  return done;
}

static uint
votor_quic_ep_service_timers( fd_votor_tile_t * ctx,
                              votor_quic_ep_t * ep,
                              long              now ) {
  if( ep->is_server &&
      ((ep->retry_rotate_ns > 0L && now >= ep->last_retry_rotate_ts + ep->retry_rotate_ns) ||
       fd_slow_retry_needs_rotate_at( ep->retry, now )) ) {
    uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ], riv[ FD_SLOW_RETRY_IV_SZ ];
    for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    fd_slow_retry_rotate_at( ep->retry, rsec, riv, (uint)fd_chacha_rng_ulong( ep->rng ),
                             fd_chacha_rng_ulong( ep->rng ), fd_chacha_rng_ulong( ep->rng ), now );
    fd_memzero_explicit( rsec, sizeof(rsec) );
    fd_memzero_explicit( riv,  sizeof(riv)  );
    ep->last_retry_rotate_ts = now;
  }

  uint budget = ep->timer_budget_per_tick;
  uint fired  = 0U;
  fd_wheel_timer_t * t;
  while( fired < budget && (t = fd_wheel_pop_expired( &ep->wheel, now )) != NULL ) {
    fired++;
    uint slot_idx = (uint)( t - ep->timer_pool );
    uint cidx     = slot_idx / FD_SLOW_TIMER_PER_CONN;
    uint kind     = slot_idx % FD_SLOW_TIMER_PER_CONN;
    if( cidx >= ep->limits.conn_cnt ) continue;
    fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;

    if( conn->state == FD_SLOW_CONN_STATE_INVALID ) continue;

    if( kind == FD_SLOW_TIMER_IDLE ) {
      if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
        if( now >= conn->drain_deadline ) {
          votor_quic_finalize_conn( ctx, ep, conn, 0 );
        } else {
          votor_quic_sync_timers( ep, conn, now );
        }
      } else {
        int expired = (now >= conn->idle_deadline);
        if( !expired && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING &&
            conn->hs_idx != FD_SLOW_IDX_NULL && ep->hs_ttl_ns > 0L ) {
          fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
          if( hs->birthtime <= LONG_MAX - ep->hs_ttl_ns && now >= hs->birthtime + ep->hs_ttl_ns ) {
            expired = 1;
          }
        }
        if( expired ) {
          ep->metrics.conn_timeout_cnt++;
          votor_quic_finalize_conn( ctx, ep, conn, 0 );
        } else {
          if( fd_slow_conn_on_keepalive( conn, now ) ) {
            votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
          }
          votor_quic_sync_timers( ep, conn, now );
        }
      }
    } else if( kind == FD_SLOW_TIMER_ACK ) {
      if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
      }
      votor_quic_sync_timers( ep, conn, now );
    } else if( kind == FD_SLOW_TIMER_PTO_LOSS ) {
      fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
      ulong retx_by_lvl[ FD_SLOW_ENC_CNT ];
      fd_slow_conn_on_pto_ex( conn, hs, ep->inflight_pool, now, retx_by_lvl );
      for( uint lvl=0U; lvl<FD_SLOW_ENC_CNT; lvl++ ) {
        ep->metrics.pkt_retx_by_lvl_cnt[ lvl ] += retx_by_lvl[ lvl ];
      }
      if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
        ep->metrics.conn_timeout_cnt++;
        votor_quic_finalize_conn( ctx, ep, conn, 0 );
      } else {
        votor_quic_flush_hs_tx( ctx, ep, conn, now );
      }
    }
  }
  return fired;
}

static inline long
votor_quic_ep_next_wakeup( votor_quic_ep_t const * ep,
                           int                     lh_ok ) {
  if( lh_ok && fd_slow_qos_has_pending_lh( ep->qos ) ) return 0L;
  return fd_wheel_next_deadline( &ep->wheel );
}

static inline void
votor_quic_ep_set_identity_pubkey( votor_quic_ep_t * ep,
                                   uchar const       pubkey[ 32 ] ) {
  fd_memcpy( ep->identity_pubkey, pubkey, 32UL );
  int regen = (ep->is_server || ep->has_client_cert) ? 1 : 0;
  fd_slow_tls_set_identity_pubkey( ep->tls, pubkey, regen );
}

static int
votor_quic_ep_send_dgram( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          uchar const *     data,
                          ulong             sz,
                          ulong *           opt_out_pn,
                          long              now ) {
  if( FD_UNLIKELY( !ep || !conn || (sz && !data) ) ) return -1;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return -2;
  if( FD_UNLIKELY( sz > FD_SLOW_UDP_PAYLOAD_MAX ) ) return -1;
  if( FD_UNLIKELY( conn->tx_max_dgram_sz == 0UL || sz + 1UL > conn->tx_max_dgram_sz ) ) return -1;

  ulong max_pkt = conn->peer_max_udp_payload < FD_SLOW_UDP_PAYLOAD_MAX
                  ? conn->peer_max_udp_payload : FD_SLOW_UDP_PAYLOAD_MAX;
  if( FD_UNLIKELY( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) ) return -4;

  ulong pn_save = conn->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, ep->inflight_pool,
      &conn->inflight_page_cnt, ep->limits.max_inflight_pages_per_conn,
      pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_DGRAM,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
  if( FD_UNLIKELY( !ele ) ) return -5;

  uchar   fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong   buf_max   = max_pkt;
  int     is_dcache = 0;
  uchar * tx_buf    = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
  if( FD_UNLIKELY( !tx_buf ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -5;
  }

  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, tx_buf, buf_max, conn, now ) ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return fd_slow_key_conf_limit_reached( &conn->tx_key ) ? -6 : -2;
  }

  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL ) {
    if( fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now, 3U, 8U ) > 0UL ) {
      fd_slow_ack_on_ack_sent( &conn->ack_rx );
      if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
    }
  }

  ulong fsz = fd_slow_tx_pkt_dgram( &pkt, data, sz, 0 );
  if( FD_UNLIKELY( !fsz ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -1;
  }

  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( FD_UNLIKELY( !pkt_sz ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -2;
  }

  ele->pkt_bytes = (ushort)pkt_sz;
  fd_slow_cc_on_sent( &conn->cc, pkt_sz );
  fd_slow_conn_on_1rtt_tx( conn, now );
  conn->last_ae_tx_ts = now;
  if( opt_out_pn ) *opt_out_pn = pkt.pktnum;

  votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, pkt_sz, is_dcache );
  votor_quic_lru_touch( ep, conn );
  votor_quic_sync_timers( ep, conn, now );
  return 0;
}

FD_FN_UNUSED static void
votor_quic_ep_fini( fd_votor_tile_t * ctx,
                    votor_quic_ep_t * ep ) {
  if( !ep ) return;
  if( ep->conn_pool ) {
    for( uint i=0U; i<ep->limits.conn_cnt; i++ ) {
      if( ep->conn_pool[ i ].state != FD_SLOW_CONN_STATE_INVALID ) {
        votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ i ], 0 );
      }
    }
  }
  fd_wheel_delete( &ep->wheel );
  fd_slow_cid_map_fini( &ep->cid_map );
  if( ep->is_server ) {
    fd_slow_odcid_map_fini( &ep->odcid_map );
    fd_slow_retry_fini( ep->retry );
  }
  fd_slow_tls_fini( ep->tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( ep->rng ) );
  if( ep->inflight_pool ) fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ep->inflight_pool ) );
  if( ep->ip_guard )      fd_slow_ip_guard_delete( ep->ip_guard );
  if( ep->qos )           fd_slow_qos_delete( ep->qos );
}

static peer_t const *
reward_leader( fd_votor_tile_t *     ctx,
               reward_vote_t const * rv,
               long                  now ) {
  fd_pubkey_t const * leader_key = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, rv->slot+FD_VOTOR_REWARD_SLOT_DELTA );
  peer_t *            leader     = leader_key ? peers_query( ctx->peers, *leader_key, NULL ) : NULL;
  if( FD_UNLIKELY( !leader ) ) return NULL;
  if( FD_LIKELY( leader->tx_conn && leader->tx_conn->state==FD_SLOW_CONN_STATE_ACTIVE ) ) return leader;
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
  ulong pkt_num              = quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz, now );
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
  long pto     = fd_slow_pto_ns( &peer->tx_conn->rtt, peer->tx_conn->peer_max_ack_delay_ns, 1, 0U ); /* RFC 9002 PTO */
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
  /* Keep loop keys disabled once an identity switch completes until
     unhalt loads the new signing keys. */
  fd_epoch_info_t const * epoch_infos[3] = { ctx->prev_epoch_info, ctx->curr_epoch_info, ctx->next_epoch_info };
  ulong                   epoch_slots[3] = { ctx->prev_epoch_slot, ctx->curr_epoch_slot, ctx->next_epoch_slot };
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_epoch_info_t const * epoch_info = epoch_infos[ i ];
    if( FD_UNLIKELY( !epoch_info ) ) continue;
    if( FD_UNLIKELY( ctx->keyswitch_state ) ) {
      fd_votor_loop_set_bls_key( ctx->votor, epoch_slots[ i ], NULL );
      continue;
    }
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

static void
sign_vote( void *         signer_ctx,
           fd_bls_sig_t * sig,
           uchar const *  public_key,
           uchar const *  payload,
           ulong          payload_sz ) {
  fd_votor_tile_t * ctx = signer_ctx;
  if( FD_UNLIKELY( ctx->keyswitch_state ) ) {
    memset( sig, 0, sizeof(fd_bls_sig_t) );
    return;
  }
  auth_vtr_t const * auth_vtr = auth_vtr_query_const( ctx->auth_vtr, *(auth_vtr_key_t const *)fd_type_pun_const( public_key ), NULL );
  if( FD_UNLIKELY( !auth_vtr ) ) FD_LOG_CRIT(( "no key derives the requested BLS public key" ));
  uchar sig_bytes[ FD_BLS_SIG_SZ ];
  fd_keyguard_client_ag_vote_sign( ctx->keyguard_client, sig_bytes, auth_vtr->paths_idx, payload, payload_sz );
  if( FD_UNLIKELY( fd_bls_sig_de( sig, sig_bytes ) ) ) FD_LOG_CRIT(( "sign tile returned an invalid BLS signature" ));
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

/* Returns the greater of two slots.
   In a vote history, ULONG_MAX means no slot, i.e. an absent slot. */
static inline ulong
failover_max_slot( ulong a, ulong b ) {
  if( a==ULONG_MAX ) return b;
  if( b==ULONG_MAX ) return a;
  return fd_ulong_max( a, b );
}

/* Calculates the beginning of the next four-slot leader window. */
static inline ulong
next_window( ulong slot ) {
  return fd_ulong_sat_add( fd_first_slot_in_window( slot ), FD_VOTOR_SLOTS_PER_WINDOW );
}

/* Combines local and previously adopted leadership restrictions. */
static ulong
failover_leader_floor( fd_votor_tile_t const * ctx ) {
  return failover_max_slot( ctx->last_leader_slot, ctx->failover_last_leader_slot );
}

/* The vote-history file gives the first eligible slot.  An adopted
   leader floor excludes its entire window. */
static ulong
find_next_leader_slot( fd_votor_tile_t const * ctx,
                       ulong                   start_slot ) {
  start_slot = fd_ulong_max( start_slot, ctx->keyswitch_leader_slot );
  start_slot = fd_ulong_max( start_slot, ctx->vote_history_slot );
  ulong floor = failover_leader_floor( ctx );
  if( FD_UNLIKELY( ctx->failover_enabled && floor!=ULONG_MAX ) ) {
    start_slot = fd_ulong_max( start_slot, next_window( floor ) );
  }
  return fd_multi_epoch_leaders_get_next_slot( ctx->mleaders, start_slot, &ctx->id_key );
}

/* Calculates the last valid vote slot in a window.
   ULONG_MAX means no bound in a failover history.  The last valid vote slot is ULONG_MAX-1. */
static ulong
failover_window_bound( ulong slot ) {
  return slot==ULONG_MAX ? ULONG_MAX : next_window( slot )-1UL;
}

/* The end of the highest window in which our slot states may record a
   vote that did not go out: under the restart floor, under the catch-up
   floor, or dropped by this tile.  ULONG_MAX when there is none. */
static ulong
failover_unsent_bound( fd_votor_tile_t const * ctx ) {
  ulong first = fd_ulong_max( ctx->vote_history_slot, ctx->catchup_vote_slot );
  return failover_window_bound( failover_max_slot( first ? first-1UL : ULONG_MAX, ctx->highest_unsent_slot ) );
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
  msg->hist.vote_bound = failover_max_slot( msg->hist.vote_bound, failover_unsent_bound( ctx ) );
  msg->vote_slot   = fd_votor_hist_tip( &msg->hist ); /* the failover tile checks the history ends here */
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->hist_out_idx, FD_VOTOR_HIST_SIG, ctx->hist_out_chunk, sizeof(fd_votor_hist_msg_t), 0UL, tspub, tspub );
  ctx->hist_out_chunk = fd_dcache_compact_next( ctx->hist_out_chunk, sizeof(fd_votor_hist_msg_t), ctx->hist_out_chunk0, ctx->hist_out_wmark );
  ctx->hist_seq       = stem->seqs[ ctx->hist_out_idx ];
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

  /* An empty history has a vote bound but no votes. */
  if( FD_UNLIKELY( empty ) ) {
    hist->anchor           = 0UL;
    hist->last_leader_slot = ULONG_MAX;
    hist->vote_bound       = FD_LOAD( ulong, req );
    hist->rec_cnt          = 0UL;
    if( FD_UNLIKELY( hist->vote_bound==ULONG_MAX ) ) {
      FD_LOG_WARNING(( "failover: refusing an empty vote history that has no bound slot" ));
      return result;
    }
  } else if( FD_UNLIKELY( !hist->rec_cnt ) ) {
    FD_LOG_WARNING(( "failover: refusing a vote history on anchor %lu that has no votes in it", hist->anchor ));
    return result;
  }

  /* Reject a history older than the votes we sent as THIS identity. */
  ulong tip = fd_votor_hist_tip( hist );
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

  /* Cover the votes made here before adoption.  Stage the resultant
     bound with the peer's votes so the reply and leader floor are consistent. */
  fd_votor_hist_t local;
  fd_votor_loop_failover_hist_export( ctx->votor, ULONG_MAX, &local );
  int same_failover = fd_pubkey_eq( &ctx->failover_key, target );
  int same_staged   = fd_votor_loop_failover_has_staged_hist( ctx->votor ) && fd_pubkey_eq( &ctx->staged_key, target );
  hist->vote_bound = failover_max_slot( hist->vote_bound, failover_window_bound( fd_votor_hist_tip( &local ) ) );
  if( same_failover ) hist->vote_bound = failover_max_slot( hist->vote_bound, local.vote_bound );
  ulong conflicts = fd_votor_loop_failover_stage_hist( ctx->votor, hist, !same_staged );
  if( FD_UNLIKELY( conflicts==ULONG_MAX ) ) {
    result.result = FD_VOTOR_ADOPT_ERR_CAPACITY;
    FD_LOG_WARNING(( "failover: vote history exceeds the available slot state capacity, retry as consensus prunes old slots" ));
    return result;
  }
  if( FD_UNLIKELY( conflicts ) ) FD_LOG_WARNING(( "adopted vote history disagrees with %lu of our own notar hashes, theirs were the ones sent", conflicts ));
  if( !same_staged ) {
    ctx->staged_key              = *target;
    ctx->staged_last_leader_slot = same_failover ? ctx->failover_last_leader_slot : ULONG_MAX;
    ctx->staged_tip              = ULONG_MAX;
  }
  ctx->staged_tip = failover_max_slot( ctx->staged_tip, tip );

  result.result     = FD_VOTOR_ADOPT_SUCCESS;
  result.root       = fd_votor_loop_metrics( ctx->votor ).highest_final_slot;
  result.vote_slot  = tip;
  result.vote_bound = fd_votor_loop_failover_get_staged_vote_bound( ctx->votor );
  ulong floor = failover_max_slot( hist->last_leader_slot, result.vote_bound );
  if( floor!=ULONG_MAX ) ctx->staged_last_leader_slot = failover_max_slot( ctx->staged_last_leader_slot, fd_first_slot_in_window( floor ) );
  if( FD_UNLIKELY( empty ) )                           FD_LOG_NOTICE(( "failover: adopted an empty vote history, no vote at or below slot %lu", result.vote_bound ));
  else if( FD_LIKELY( result.vote_bound==ULONG_MAX ) ) FD_LOG_NOTICE(( "failover: adopted a vote history through slot %lu, peer anchor %lu", tip, hist->anchor ));
  else                                                 FD_LOG_NOTICE(( "failover: adopted a vote history through slot %lu, peer anchor %lu, no vote at or below slot %lu", tip, hist->anchor, result.vote_bound ));
  return result;
}

/* Applies the failover voting rule at the end of an identity switch.
   Runs when the identity key actually changes and updates state. */
static void
failover_switched( fd_votor_tile_t * ctx ) {
  int operator = !FD_VOLATILE_CONST( ctx->id_keyswitch->failover );
  int staged   = fd_votor_loop_failover_has_staged_hist( ctx->votor );
  int adopted  = staged && fd_pubkey_eq( &ctx->staged_key, &ctx->id_key );
  ctx->vote_authority        = ( operator || adopted );
  ctx->installed_by_failover = !operator;

  /* the leader slot bounds need updated BOTH during failover and when the operator explicitly runs set-identity */
  if( FD_UNLIKELY( adopted ) ) {
    fd_votor_loop_failover_finish_hist( ctx->votor, 1 );
    ctx->failover_key              = ctx->staged_key;
    ctx->failover_last_leader_slot = ctx->staged_last_leader_slot;
    ulong tip = failover_max_slot( ctx->staged_tip, fd_votor_loop_failover_get_vote_bound( ctx->votor ) );
    tip = failover_max_slot( tip, failover_leader_floor( ctx ) );
    if( tip!=ULONG_MAX ) ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, tip );
  } else {
    if( staged ) {
      fd_votor_loop_failover_finish_hist( ctx->votor, 0 );
    }
    if( operator ) {
      fd_votor_loop_failover_clear_vote_bound( ctx->votor );
      fd_memset( &ctx->failover_key, 0, sizeof(fd_pubkey_t) );
      ctx->failover_last_leader_slot = ULONG_MAX;
    }
  }
  if( FD_UNLIKELY( !operator ) ) {
    FD_BASE58_ENCODE_32_BYTES( ctx->id_key.uc, id_key_b58 );
    FD_LOG_NOTICE(( "failover: switched to identity `%s`, this machine %s", id_key_b58, ctx->vote_authority ? "votes as it" : "does not vote as it" ));
  }
  ctx->id_keyswitch->result = ctx->hist_seq;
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

  ctx->failover_epoch           = 0UL;
  fd_memset( &ctx->failover_key, 0, sizeof(fd_pubkey_t) );
  ctx->installed_by_failover    = 0;
  ctx->vote_authority           = 1;
  ctx->highest_unsent_slot      = ULONG_MAX;
  ctx->hist_was_truncated       = 0;
  ctx->last_leader_slot         = ULONG_MAX;
  ctx->failover_last_leader_slot = ULONG_MAX;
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
  fd_votor_adopt_result_t result = {
    .result     = FD_VOTOR_ADOPT_ERR_INVALID,
    .root       = ULONG_MAX,
    .vote_slot  = ULONG_MAX,
    .vote_bound = ULONG_MAX
  };
  if( FD_UNLIKELY( ctx->adopt_req_sz<FD_VOTOR_ADOPT_REQ_HDR_SZ || ctx->adopt_req_sz>sizeof(ctx->adopt_req) ) ) {
    FD_LOG_WARNING(( "failover: invalid vote history request size %lu", ctx->adopt_req_sz ));
    result.result = FD_VOTOR_ADOPT_ERR_DECODE;
  } else if( FD_UNLIKELY( ctx->keyswitch_state!=FD_KEYSWITCH_STATE_UNLOCKED ||
                          fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ||
                          fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_LOG_WARNING(( "failover: rejecting a vote history adoption, an identity switch is in progress" ));
  } else if( FD_UNLIKELY( FD_LOAD( ulong, ctx->adopt_req+sizeof(fd_pubkey_t) )<ctx->failover_epoch ) ) {
    FD_LOG_WARNING(( "failover: rejecting a vote history from before the last identity switch" ));
  } else if( FD_UNLIKELY( ctx->vote_authority && ( ctx->installed_by_failover || failover_is_ranked( ctx ) ) ) ) {
    FD_LOG_WARNING(( "failover: rejecting a vote history adoption, this machine votes as its identity" ));
  } else {
    result = failover_adopt_hist( ctx, (fd_pubkey_t const *)ctx->adopt_req, ctx->adopt_req+FD_VOTOR_ADOPT_REQ_HDR_SZ,
                                  ctx->adopt_req_sz-FD_VOTOR_ADOPT_REQ_HDR_SZ );
    if( FD_LIKELY( result.result==FD_VOTOR_ADOPT_SUCCESS ) ) {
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
      peer->allowed_ip4    = 0U;
      peer->tx_conn        = NULL;
      memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
      peer->rl_init        = 0;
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
      peer->allowed_ip4    = 0U;
      peer->tx_conn        = NULL;
      memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
      peer->rl_init        = 0;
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
      peer->allowed_ip4    = 0U;
      peer->tx_conn        = NULL;
      memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
      peer->rl_init        = 0;
      peer->ban_ts         = 0L;
      peer->conn_ts        = 0L;
      peer->conn_backoff   = 0L;
      peer->reconn_pending = 0;
    }
    peer->next_rank = (ushort)rank;
  }

  /* quic_connect new peers and refresh staked IP allowlist */

  for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
    peer_t * peer = &ctx->peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
    contact_info_t const * ci = contact_infos_query( ctx->contact_infos, peer->id_key, NULL );
    int ranked = peer->prev_rank != USHORT_MAX || peer->curr_rank != USHORT_MAX || peer->next_rank != USHORT_MAX;
    if( FD_LIKELY( ranked ) ) {
      peer_ip_allowlist_set( ctx, peer, ci ? ci->ip4 : 0U );
      if( FD_LIKELY( ci ) ) quic_client_connect( ctx, peer, ci, fd_clock_tile_now( ctx->clock ) );
    }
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
      peer->tx_conn->app_ctx = NULL;
      votor_quic_ep_close_conn( ctx, ctx->quic_client, peer->tx_conn, QUIC_CLOSE_CODE_NOT_ADMITTED, 1, fd_clock_tile_now( ctx->clock ) );
      peer->tx_conn = NULL;
    }
    for( ulong i=0UL; i<QUIC_SERVER_CONN_PER_PEER_MAX; i++ ) {
      if( FD_UNLIKELY( !peer->rx_conn[ i ] ) ) continue;
      peer->rx_conn[ i ]->app_ctx = NULL;
      votor_quic_ep_close_conn( ctx, ctx->quic_server, peer->rx_conn[ i ], QUIC_CLOSE_CODE_NOT_ADMITTED, 1, fd_clock_tile_now( ctx->clock ) );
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
    peer_ip_allowlist_set( ctx, peer, 0U );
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
      if( FD_UNLIKELY( peer ) ) peer_ip_allowlist_set( ctx, peer, 0U );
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
    peer_ip_allowlist_set( ctx, peer, ip4 );
    long now = fd_clock_tile_now( ctx->clock );
    if( FD_UNLIKELY( peer->tx_conn ) ) {
      peer->tx_conn->app_ctx = NULL;
      votor_quic_ep_close_conn( ctx, ctx->quic_client, peer->tx_conn, 0UL, 0, now );
      peer->tx_conn = NULL;
    }
    if( FD_UNLIKELY( peer->conn_ts && now < peer->conn_ts + QUIC_CLIENT_CONN_BACKOFF_MIN_NS ) ) {
      peer->conn_backoff = fd_long_max( peer->conn_backoff, QUIC_CLIENT_CONN_BACKOFF_MIN_NS );
      if( FD_LIKELY( !peer->reconn_pending && ctx->reconn_prq ) ) {
        reconn_t reconn = { .timeout = peer->conn_ts + QUIC_CLIENT_CONN_BACKOFF_MIN_NS, .id_key = peer->id_key };
        reconn_prq_insert( ctx->reconn_prq, &reconn );
        peer->reconn_pending = 1;
      }
      break;
    }
    peer->conn_backoff = 0L;
    quic_client_connect( ctx, peer, ci, now );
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
        fd_votor_loop_init( ctx->votor, &block_id, now, ctx->ns_per_slot, ctx->shred_version, sign_vote, ctx );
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
  return fd_ulong_max( alignof(fd_votor_tile_t), votor_quic_ep_align() );
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_votor_tile_t),       sizeof(fd_votor_tile_t)                                                 );
  l = FD_LAYOUT_APPEND( l, auth_vtr_align(),               auth_vtr_footprint()                                                    );
  l = FD_LAYOUT_APPEND( l, votor_quic_ep_align(),          votor_quic_ep_footprint( &quic_client_limits, 0 )                       );
  l = FD_LAYOUT_APPEND( l, votor_quic_ep_align(),          votor_quic_ep_footprint( &quic_server_limits, 1 )                       );
  l = FD_LAYOUT_APPEND( l, fd_votor_pool_align(),          fd_votor_pool_footprint( tile->votor.slot_max, QUIC_DGRAM_BURST )       );
  l = FD_LAYOUT_APPEND( l, fd_votor_loop_align(),          fd_votor_loop_footprint( tile->votor.slot_max )                         );
  l = FD_LAYOUT_APPEND( l, peers_align(),                  peers_footprint( PEERS_LG_SLOT_CNT )                                    );
  l = FD_LAYOUT_APPEND( l, peer_ips_align(),               peer_ips_footprint( PEER_IPS_LG_SLOT_CNT )                              );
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

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->auth_vtr_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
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
     wait for all outgoing votes to drain as well, and for queued pool
     events, which the pool decided with the old identity's rank. */

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    if( FD_UNLIKELY( fd_seq_lt( ctx->replay_in_seq, fd_keyswitch_param_query( ctx->id_keyswitch ) ) ) ) return;

    /* Halt signing at first and flush parked Long Header packets so
       stale handshakes targeting the old identity cannot drain later. */

    ctx->keyswitch_state = FD_KEYSWITCH_STATE_SWITCH_PENDING;
    if( FD_UNLIKELY( ctx->failover_enabled && FD_VOLATILE_CONST( ctx->id_keyswitch->failover ) ) ) update_own_bls_key( ctx );
    votor_quic_flush_qos_lh( ctx->quic_client );
    votor_quic_flush_qos_lh( ctx->quic_server );

    /* If votes and pool events drained close quic conns and update
       leader tracking.  The pool queue drains only under ctx->init,
       so waiting on it while held never completes: a late ipecho
       stalls there, and under WFS the boot ParentReady sits in
       it for the whole wait.  Skipping it is safe because no vote
       built while halted is signed, so none decided under the old
       identity goes out. */

    if( FD_LIKELY( !fd_votor_loop_metrics( ctx->votor ).vote_events_cnt &&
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
      ctx->failover_epoch            = FD_LOAD( ulong, ctx->id_keyswitch->bytes+40UL );
      ctx->vote_history_slot         = fd_ulong_max( FD_LOAD( ulong, ctx->id_keyswitch->bytes+32UL ), next_window( ctx->highest_vote_or_lead_slot ) );
      ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, fd_ulong_sat_sub( ctx->vote_history_slot, 1UL ) );
      long ks_now = fd_clock_tile_now( ctx->clock );
      votor_quic_ep_set_identity_pubkey( ctx->quic_client, ctx->id_key.uc );
      votor_quic_ep_set_identity_pubkey( ctx->quic_server, ctx->id_key.uc );
      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t * peer = &ctx->peers[ slot ];
        if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
        if( FD_LIKELY( peer->tx_conn ) ) {
          peer->tx_conn->app_ctx = NULL;
          votor_quic_ep_close_conn( ctx, ctx->quic_client, peer->tx_conn, 0UL, 0, ks_now );
          peer->tx_conn = NULL;
        }
      }

      /* Keep established server conns, which identify the peer, not us.
         Close handshakes in progress, which are not yet rx_conns and
         would complete as the old identity. */

      for( uint i=0U; i<ctx->quic_server->limits.conn_cnt; i++ ) {
        fd_slow_conn_t * conn = &ctx->quic_server->conn_pool[ i ];
        if( FD_LIKELY( conn->state!=FD_SLOW_CONN_STATE_HANDSHAKING ) ) continue;
        conn->app_ctx = NULL;
        votor_quic_ep_close_conn( ctx, ctx->quic_server, conn, 0UL, 0, ks_now );
      }
      for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;
      for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx->reward_certs[ i ] = (reward_cert_t){ .slot = ULONG_MAX };

      /* Skip the window in progress, it may already have a leader, and
         those below the floor, which the identity may have voted or led
         in here or on another machine. */

      /* TRICKY! Sensitive to ordering: We have to have leadership restrictions set
         BEFORE determining the next leader slot! */
      ctx->keyswitch_leader_slot = next_window( ctx->highest_parent_ready_slot );
      if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_switched( ctx );
      ctx->next_leader_slot = find_next_leader_slot( ctx, ctx->curr_epoch_slot );
      ctx->keyswitch_state  = FD_KEYSWITCH_STATE_COMPLETED;
      update_own_bls_key( ctx );
      fd_keyswitch_state( ctx->id_keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
    }
  }

  /* Once we can resume signing load auth voters and reconn to peers.
     Votor signs nothing in slots it already voted in. */

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->id_keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_CHECK_CRIT( ctx->keyswitch_state==FD_KEYSWITCH_STATE_COMPLETED, "state machine corruption" );
    load_keys( ctx, ctx->auth_vtr_path_cnt );
    /* A failover promotion adopted its votes per slot, so it votes on in the adopted window. The file still covers it for a restart. */
    if( FD_LIKELY( !ctx->installed_by_failover ) ) ctx->vote_history_slot = fd_ulong_max( ctx->vote_history_slot, next_window( ctx->highest_vote_or_lead_slot ) );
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

static inline long
next_deadline( fd_votor_tile_t * ctx ) {
  long reconn = reconn_prq_cnt( ctx->reconn_prq ) ? ctx->reconn_prq[ 0 ].timeout : LONG_MAX;
  int  lh_ok  = !!ctx->curr_epoch_info && !ctx->keyswitch_state;
  long cli_wk = ctx->quic_client ? votor_quic_ep_next_wakeup( ctx->quic_client, lh_ok ) : LONG_MAX;
  long srv_wk = (ctx->quic_server && ctx->quic_server!=ctx->quic_client) ? votor_quic_ep_next_wakeup( ctx->quic_server, lh_ok ) : LONG_MAX;
  long next   = fd_long_min( fd_long_min( cli_wk, srv_wk ), reconn );
  if( FD_LIKELY( ctx->init ) ) {
    if( FD_LIKELY( !ctx->keyswitch_state ) ) next = fd_long_min( next, fd_votor_loop_next_skip_timeout( ctx->votor ) );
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
  if( FD_UNLIKELY( next==LONG_MAX ) ) return LONG_MAX;
  if( FD_UNLIKELY( next<=0L       ) ) return fd_tickcount(); /* immediate wakeup (e.g. pending LH) */
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, next );
}

static void
votor_map_slow_frame_rx( votor_quic_metrics_t const * m,
                         ulong                        out[ static FD_METRICS_ENUM_QUIC_FRAME_TYPE_CNT ] ) {
  fd_memset( out, 0, FD_METRICS_ENUM_QUIC_FRAME_TYPE_CNT * sizeof(ulong) );
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_ACK_IDX                 ] = m->frame_rx_cnt[ FD_SLOW_FRAME_ACK                 ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_RESET_STREAM_IDX        ] = m->frame_rx_cnt[ FD_SLOW_FRAME_RESET_STREAM        ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STOP_SENDING_IDX        ] = m->frame_rx_cnt[ FD_SLOW_FRAME_STOP_SENDING        ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_CRYPTO_IDX              ] = m->frame_rx_cnt[ FD_SLOW_FRAME_CRYPTO              ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_NEW_TOKEN_IDX           ] = m->frame_rx_cnt[ FD_SLOW_FRAME_NEW_TOKEN           ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STREAM_IDX              ] = m->frame_rx_cnt[ FD_SLOW_FRAME_STREAM              ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_MAX_DATA_IDX            ] = m->frame_rx_cnt[ FD_SLOW_FRAME_MAX_DATA            ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_MAX_STREAM_DATA_IDX     ] = m->frame_rx_cnt[ FD_SLOW_FRAME_MAX_STREAM_DATA     ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_MAX_STREAMS_IDX         ] = m->frame_rx_cnt[ FD_SLOW_FRAME_MAX_STREAMS_BIDI    ]
                                                                   + m->frame_rx_cnt[ FD_SLOW_FRAME_MAX_STREAMS_UNI     ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_DATA_BLOCKED_IDX        ] = m->frame_rx_cnt[ FD_SLOW_FRAME_DATA_BLOCKED        ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STREAM_DATA_BLOCKED_IDX ] = m->frame_rx_cnt[ FD_SLOW_FRAME_STREAM_DATA_BLOCKED ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_STREAMS_BLOCKED_IDX     ] = m->frame_rx_cnt[ FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI ]
                                                                   + m->frame_rx_cnt[ FD_SLOW_FRAME_STREAMS_BLOCKED_UNI  ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_NEW_CONN_ID_IDX         ] = m->frame_rx_cnt[ FD_SLOW_FRAME_NEW_CID             ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_RETIRE_CONN_ID_IDX      ] = m->frame_rx_cnt[ FD_SLOW_FRAME_RETIRE_CID          ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PATH_CHALLENGE_IDX      ] = m->frame_rx_cnt[ FD_SLOW_FRAME_PATH_CHALLENGE      ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PATH_RESPONSE_IDX       ] = m->frame_rx_cnt[ FD_SLOW_FRAME_PATH_RESPONSE       ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_CONN_CLOSE_QUIC_IDX     ] = m->frame_rx_cnt[ FD_SLOW_FRAME_CONN_CLOSE_QUIC     ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_CONN_CLOSE_APP_IDX      ] = m->frame_rx_cnt[ FD_SLOW_FRAME_CONN_CLOSE_APP      ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_HANDSHAKE_DONE_IDX      ] = m->frame_rx_cnt[ FD_SLOW_FRAME_HANDSHAKE_DONE      ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PING_IDX                ] = m->frame_rx_cnt[ FD_SLOW_FRAME_PING                ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PADDING_IDX             ] = m->frame_rx_cnt[ FD_SLOW_FRAME_PADDING             ];
  out[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_DATAGRAM_IDX            ] = m->dgram_rx_cnt;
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
  {
    votor_quic_ep_t *            s = ctx->quic_client;
    votor_quic_metrics_t const * m = &s->metrics;
    fd_slow_qos_metrics_t const * r = &s->qos->metrics;

    ulong frame_rx[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_CNT ];
    votor_map_slow_frame_rx( m, frame_rx );

    ulong used    = (ulong)( s->limits.conn_cnt - s->conn_free_cnt );
    ulong closing = fd_ulong_min( m->conn_closing_cnt, used );
    ulong live_hs = fd_ulong_sat_sub( m->hs_active_cnt, m->conn_closing_hs_cnt );
    ulong hs      = fd_ulong_min( live_hs, used - closing );
    ulong conn_used[ FD_METRICS_ENUM_QUIC_CONN_STATE_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_HANDSHAKE_IDX ] = hs,
      [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_ACTIVE_IDX    ] = used - closing - hs,
      [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_CLOSING_IDX   ] = closing,
    };

    ulong decrypt_fail[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = m->pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = m->pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = m->pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong no_key[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = m->pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = m->pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = m->pkt_no_key_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong no_conn[ FD_METRICS_ENUM_QUIC_PKT_TYPE_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_INITIAL_IDX   ] = m->pkt_no_conn_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_HANDSHAKE_IDX ] = m->pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_ONE_RTT_IDX   ] = m->pkt_no_conn_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong retx[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = m->pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = m->pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = m->pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong other_filter = fd_ulong_sat_sub( r->filter_drop_cnt, r->initial_short_drop_cnt + r->oversize_drop_cnt + r->verneg_drop_cnt );
    ulong pkt_drop[ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_UNDERSIZE_IDX           ] = m->pkt_undersz_cnt + r->initial_short_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_OVERSIZE_IDX            ] = m->pkt_oversz_cnt  + r->oversize_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_SRC_IP_MISMATCH_IDX     ] = m->pkt_wrong_src_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HEADER_INVALID_IDX      ] = m->pkt_quic_hdr_err_cnt + other_filter,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_NET_HEADER_INVALID_IDX  ] = ctx->metrics.client_net_hdr_err_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_VERSION_UNSUPPORTED_IDX ] = m->pkt_verneg_cnt + r->verneg_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_DUPLICATE_IDX           ] = m->pkt_dup_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_INITIAL_QUEUE_FULL_IDX   ] = r->init_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HANDSHAKE_QUEUE_FULL_IDX ] = r->hs_drop_cnt,
    };
    ulong hs_drop[ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_POOL_FULL_IDX  ] = m->hs_err_pool_full_cnt,
      [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_PEER_LIMIT_IDX ] = m->hs_err_peer_limit_cnt,
      [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_EVICTED_IDX    ] = m->hs_evicted_cnt,
    };

    FD_MCNT_SET        ( VOTOR, CLIENT_PKT_RX_BYTES,                 ctx->metrics.client_net_rx_byte_cnt                                    );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_FRAME_RX,                     frame_rx                                                               );
    FD_MCNT_SET        ( VOTOR, CLIENT_PKT_RX,                       ctx->metrics.client_net_rx_pkt_cnt                                     );
    FD_MCNT_SET        ( VOTOR, CLIENT_PKT_TX,                       m->pkt_tx_cnt                                                          );
    FD_MCNT_SET        ( VOTOR, CLIENT_PKT_TX_BYTES,                 m->pkt_tx_byte_cnt + sizeof(fd_ip4_udp_hdrs_t)*m->pkt_tx_cnt           );
    FD_MGAUGE_ENUM_COPY( VOTOR, CLIENT_CONN_USED,                    conn_used                                                              );
    FD_MGAUGE_SET      ( VOTOR, CLIENT_CONN_FREE,                    (ulong)s->conn_free_cnt                                                );
    FD_MGAUGE_SET      ( VOTOR, CLIENT_CONN_CAPACITY,                (ulong)s->limits.conn_cnt                                              );
    FD_MCNT_SET        ( VOTOR, CLIENT_CONN_CREATED,                 m->conn_created_cnt                                                    );
    FD_MCNT_SET        ( VOTOR, CLIENT_CONN_CLOSED,                  m->conn_closed_cnt                                                     );
    FD_MCNT_SET        ( VOTOR, CLIENT_CONN_ABORTED,                 m->conn_aborted_cnt                                                    );
    FD_MCNT_SET        ( VOTOR, CLIENT_CONN_TIMED_OUT,               m->conn_timeout_cnt                                                    );
    FD_MCNT_SET        ( VOTOR, CLIENT_CONN_NO_SLOT_REJECTED,        m->conn_err_no_slots_cnt                                               );
    FD_MCNT_SET        ( VOTOR, CLIENT_CONN_RETRY_REJECTED,          m->conn_err_retry_fail_cnt + m->conn_err_retry_expired_cnt + m->conn_err_retry_replay_cnt );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_DECRYPT_FAILED,           decrypt_fail                                                           );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_NO_KEY_DROPPED,           no_key                                                                 );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_NO_CONN_DROPPED,          no_conn                                                                );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_DROPPED,                  pkt_drop                                                               );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_PKT_RETRANSMITTED,            retx                                                                   );
    FD_MCNT_ENUM_COPY  ( VOTOR, CLIENT_HANDSHAKE_DROPPED,            hs_drop                                                                );
    FD_MCNT_SET        ( VOTOR, CLIENT_PKT_RATE_LIMIT_DROPPED,       m->pkt_rx_rl_drop_cnt                                                  );
    FD_MCNT_SET        ( VOTOR, CLIENT_FRAME_PARSE_FAILED,           m->frame_rx_err_cnt                                                    );
    FD_MHIST_COPY      ( VOTOR, CLIENT_SERVICE_DURATION_NANOS,       ctx->metrics.client_service_duration                                   );
    FD_MHIST_COPY      ( VOTOR, CLIENT_PKT_RX_DURATION_NANOS,        ctx->metrics.client_receive_duration                                   );
  }

  /* QUIC server (inbound conns) */
  {
    votor_quic_ep_t *            s = ctx->quic_server;
    votor_quic_metrics_t const * m = &s->metrics;
    fd_slow_qos_metrics_t const * r = &s->qos->metrics;

    ulong frame_rx[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_CNT ];
    votor_map_slow_frame_rx( m, frame_rx );

    ulong used    = (ulong)( s->limits.conn_cnt - s->conn_free_cnt );
    ulong closing = fd_ulong_min( m->conn_closing_cnt, used );
    ulong live_hs = fd_ulong_sat_sub( m->hs_active_cnt, m->conn_closing_hs_cnt );
    ulong hs      = fd_ulong_min( live_hs, used - closing );
    ulong conn_used[ FD_METRICS_ENUM_QUIC_CONN_STATE_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_HANDSHAKE_IDX ] = hs,
      [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_ACTIVE_IDX    ] = used - closing - hs,
      [ FD_METRICS_ENUM_QUIC_CONN_STATE_V_CLOSING_IDX   ] = closing,
    };

    ulong decrypt_fail[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = m->pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = m->pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = m->pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong no_key[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = m->pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = m->pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = m->pkt_no_key_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong no_conn[ FD_METRICS_ENUM_QUIC_PKT_TYPE_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_INITIAL_IDX   ] = m->pkt_no_conn_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_HANDSHAKE_IDX ] = m->pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_PKT_TYPE_V_ONE_RTT_IDX   ] = m->pkt_no_conn_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong retx[ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_INITIAL_IDX   ] = m->pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_INITIAL   ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_HANDSHAKE_IDX ] = m->pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_HANDSHAKE ],
      [ FD_METRICS_ENUM_QUIC_ENCRYPTION_LEVEL_V_APP_IDX       ] = m->pkt_retx_by_lvl_cnt[ FD_SLOW_ENC_APP       ],
    };
    ulong other_filter = fd_ulong_sat_sub( r->filter_drop_cnt, r->initial_short_drop_cnt + r->oversize_drop_cnt + r->verneg_drop_cnt );
    ulong pkt_drop[ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_UNDERSIZE_IDX           ] = m->pkt_undersz_cnt + r->initial_short_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_OVERSIZE_IDX            ] = m->pkt_oversz_cnt  + r->oversize_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_SRC_IP_MISMATCH_IDX     ] = m->pkt_wrong_src_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HEADER_INVALID_IDX      ] = m->pkt_quic_hdr_err_cnt + other_filter,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_NET_HEADER_INVALID_IDX  ] = ctx->metrics.server_net_hdr_err_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_VERSION_UNSUPPORTED_IDX ] = m->pkt_verneg_cnt + r->verneg_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_DUPLICATE_IDX           ] = m->pkt_dup_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_INITIAL_QUEUE_FULL_IDX   ] = r->init_drop_cnt,
      [ FD_METRICS_ENUM_QUIC_PKT_DROP_REASON_V_HANDSHAKE_QUEUE_FULL_IDX ] = r->hs_drop_cnt,
    };
    ulong hs_drop[ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_CNT ] = {
      [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_POOL_FULL_IDX  ] = m->hs_err_pool_full_cnt,
      [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_PEER_LIMIT_IDX ] = m->hs_err_peer_limit_cnt,
      [ FD_METRICS_ENUM_QUIC_HANDSHAKE_DROP_REASON_V_EVICTED_IDX    ] = m->hs_evicted_cnt,
    };

    FD_MCNT_SET        ( VOTOR, SERVER_PKT_RX_BYTES,                 ctx->metrics.server_net_rx_byte_cnt                                    );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_FRAME_RX,                     frame_rx                                                               );
    FD_MCNT_SET        ( VOTOR, SERVER_PKT_RX,                       ctx->metrics.server_net_rx_pkt_cnt                                     );
    FD_MCNT_SET        ( VOTOR, SERVER_PKT_TX,                       m->pkt_tx_cnt                                                          );
    FD_MCNT_SET        ( VOTOR, SERVER_PKT_TX_BYTES,                 m->pkt_tx_byte_cnt + sizeof(fd_ip4_udp_hdrs_t)*m->pkt_tx_cnt           );
    FD_MGAUGE_ENUM_COPY( VOTOR, SERVER_CONN_USED,                    conn_used                                                              );
    FD_MGAUGE_SET      ( VOTOR, SERVER_CONN_FREE,                    (ulong)s->conn_free_cnt                                                );
    FD_MGAUGE_SET      ( VOTOR, SERVER_CONN_CAPACITY,                (ulong)s->limits.conn_cnt                                              );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_CREATED,                 m->conn_created_cnt                                                    );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_CLOSED,                  m->conn_closed_cnt                                                     );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_ABORTED,                 m->conn_aborted_cnt                                                    );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_TIMED_OUT,               m->conn_timeout_cnt                                                    );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_EVICTED,                 m->conn_lru_evicted_cnt                                                );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_NO_SLOT_REJECTED,        m->conn_err_no_slots_cnt                                               );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_RETRY_REJECTED,          m->conn_err_retry_fail_cnt + m->conn_err_retry_expired_cnt + m->conn_err_retry_replay_cnt );
    FD_MCNT_SET        ( VOTOR, SERVER_CONN_RETRY_EXPIRED_REJECTED,  m->conn_err_retry_expired_cnt                                          );
    FD_MCNT_SET        ( VOTOR, SERVER_PKT_AMPLIFICATION_BLOCKED,    m->amplification_blocked_cnt                                           );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_DECRYPT_FAILED,           decrypt_fail                                                           );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_NO_KEY_DROPPED,           no_key                                                                 );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_NO_CONN_DROPPED,          no_conn                                                                );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_DROPPED,                  pkt_drop                                                               );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_PKT_RETRANSMITTED,            retx                                                                   );
    FD_MCNT_ENUM_COPY  ( VOTOR, SERVER_HANDSHAKE_DROPPED,            hs_drop                                                                );
    FD_MCNT_SET        ( VOTOR, SERVER_PKT_RATE_LIMIT_DROPPED,       m->pkt_rx_rl_drop_cnt                                                  );
    FD_MCNT_SET        ( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED,  m->dgram_rx_rl_drop_cnt                                                );
    FD_MCNT_SET        ( VOTOR, SERVER_FRAME_PARSE_FAILED,           m->frame_rx_err_cnt                                                    );
    FD_MHIST_COPY      ( VOTOR, SERVER_SERVICE_DURATION_NANOS,       ctx->metrics.server_service_duration                                   );
    FD_MHIST_COPY      ( VOTOR, SERVER_PKT_RX_DURATION_NANOS,        ctx->metrics.server_receive_duration                                   );
  }
}

/* after_credit is the tile's event loop.  Each step handles at most
   one item per pass, at most 9 votor_out frags in all:

   1. notify if we can become leader
   2. retry un-acked reward votes
   3. republish reward certs new votes widened (one per tile loop)
   4. poll pool, repair, timeout events (can result in new votes, one per tile loop)
   5. broadcast new votes (one per tile loop)
   6. standstill re-broadcast */

static inline void
after_credit_inner( fd_votor_tile_t *   ctx,
                    fd_stem_context_t * stem,
                    int *               opt_poll_in,
                    int *               charge_busy ) {

  long now = fd_clock_tile_now( ctx->clock );

  /* Reconnect any dropped QUIC conns (paced to <= QUIC_CLIENT_RECONN_PER_TICK_MAX
     dials per tick so large epoch/unhalt waves do not overflow hs_pool). */

  ulong reconn_dials = 0UL;
  while( FD_UNLIKELY( reconn_dials<QUIC_CLIENT_RECONN_PER_TICK_MAX &&
                      reconn_prq_cnt( ctx->reconn_prq ) &&
                      ctx->reconn_prq[ 0 ].timeout<=now ) ) {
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
    reconn_dials++;
    *charge_busy = 1;
  }

  /* Strict 1-RTT-first RX scheduling:
     1-RTT Short Header consensus datagrams were already processed
     inline in after_frag.  Always advance due timers; drain at most 1
     deferred Long Header packet (Tier 2 Handshake before Tier 3
     Initial) per after_credit only when stem->caught_up != 0,
     immediately yielding back to the stem RX poll.  Never drain parked
     Long Headers before epoch info is known or while halted for an
     identity keyswitch (TLS handshakes invoke quic_sign). */

  int drain_lh = ( stem && stem->caught_up ) && ctx->curr_epoch_info && !ctx->keyswitch_state;

  if( FD_LIKELY( ctx->quic_client ) ) {
    long  t0 = fd_tickcount();
    uint  tf = votor_quic_ep_service_timers( ctx, ctx->quic_client, now );
    ulong ld = drain_lh ? votor_quic_ep_service_lh( ctx, ctx->quic_client, 1UL, now ) : 0UL;
    if( FD_UNLIKELY( tf || ld ) ) {
      long dt = fd_tickcount() - t0;
      fd_histf_sample( ctx->metrics.client_service_duration, (ulong)fd_long_max( dt, 0L ) );
      *charge_busy = 1;
    }
  }
  if( FD_LIKELY( ctx->quic_server && ctx->quic_server!=ctx->quic_client ) ) {
    long  t0 = fd_tickcount();
    uint  tf = votor_quic_ep_service_timers( ctx, ctx->quic_server, now );
    ulong ld = drain_lh ? votor_quic_ep_service_lh( ctx, ctx->quic_server, 1UL, now ) : 0UL;
    if( FD_UNLIKELY( tf || ld ) ) {
      long dt = fd_tickcount() - t0;
      fd_histf_sample( ctx->metrics.server_service_duration, (ulong)fd_long_max( dt, 0L ) );
      *charge_busy = 1;
    }
  }
  votor_net_tx_flush( ctx, stem );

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
      ulong ser_sz               = fd_cert_ser( broadcast, ctx->scratch.ser );
      long  broadcast_start_time = fd_clock_tile_now( ctx->clock );
      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t const * peer = &ctx->peers[ slot ];
        if( FD_LIKELY( peers_key_inval( peer->id_key ) || !peer->tx_conn || peer->tx_conn->state!=FD_SLOW_CONN_STATE_ACTIVE ) ) continue;
        quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz, now );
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
      if( FD_UNLIKELY( stake ) ) report_alpenglow_cert( ctx, NULL, broadcast, ctx->scratch.ser[ 1 ], FD_EVENT_ALPENGLOW_CERT_PROCESSING_RESULT_ACCEPTED, 0L, broadcast_start_time );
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
  if( FD_UNLIKELY( !ctx->keyswitch_state && fd_votor_loop_poll_skip_timeout( ctx->votor, now, &timeout_slot ) ) ) { /* a timeout we set on ParentReady */
    fd_votor_loop_handle_skip_timeout( ctx->votor, timeout_slot );
    fd_votor_msg_t * chunk = fd_chunk_to_laddr( ctx->votor_out_mem, ctx->votor_out_chunk );
    chunk->skip_timeout = (fd_votor_skip_timeout_t){ .slot = timeout_slot };
    fd_stem_publish( stem, OUT_IDX_VOTOR, FD_VOTOR_SIG_SKIP_TIMEOUT, ctx->votor_out_chunk, sizeof(fd_votor_msg_t), 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->votor_out_chunk = fd_dcache_compact_next( ctx->votor_out_chunk, sizeof(fd_votor_msg_t), ctx->votor_out_chunk0, ctx->votor_out_wmark );
    *opt_poll_in = 0;
    *charge_busy = 1;
  }

  /* 5. Broadcast new votes. */

  uchar reason;
  if( FD_UNLIKELY( !pool_event && !repair_event && fd_votor_loop_poll_vote( ctx->votor, &ctx->scratch.vote, &reason ) ) ) {
    ulong                   vote_slot  = fd_vote_slot( &ctx->scratch.vote );
    fd_epoch_info_t const * epoch_info = fd_ptr_if( vote_slot>=ctx->next_epoch_slot, ctx->next_epoch_info, fd_ptr_if( vote_slot>=ctx->curr_epoch_slot, ctx->curr_epoch_info, ctx->prev_epoch_info ) );
    ulong                   rank       = fd_vote_rank( &ctx->scratch.vote );
    ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, vote_slot );
    int sent = epoch_info && rank<epoch_info->validator_cnt && vote_slot>=ctx->vote_history_slot && vote_slot>=ctx->catchup_vote_slot && !fd_bls_sig_is_inf( fd_vote_sig( &ctx->scratch.vote ) );
    /* Finality can prune a queued vote before broadcast.  A failover
       handoff must be able to account for every vote we release. */
    if( FD_UNLIKELY( sent && ctx->failover_enabled ) )
      sent = vote_slot>=fd_votor_hist_first_slot( fd_votor_loop_metrics( ctx->votor ).highest_final_slot );
    if( FD_LIKELY( sent ) ) {
      if( FD_LIKELY( ctx->vote_history_fd_dir!=-1 ) ) write_vote_history( ctx );
      ulong ser_sz               = fd_vote_ser( &ctx->scratch.vote, ctx->scratch.ser );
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

      for( ulong slot=0UL; slot<peers_slot_cnt( ctx->peers ); slot++ ) {
        peer_t const * peer = &ctx->peers[ slot ];
        if( FD_LIKELY(    peers_key_inval( peer->id_key )
                       || !peer->tx_conn
                       || peer->tx_conn->state!=FD_SLOW_CONN_STATE_ACTIVE
                       || peer==leader ) ) continue;
        quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz, now );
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
      report_alpenglow_vote( ctx, NULL, &ctx->scratch.vote, ctx->scratch.ser[ 1 ], result, quorum_reached, FD_EVENT_ALPENGLOW_VOTE_REASON_BLOCK_REPLAYED+reason, aggregation_start_time, broadcast_start_time, leader );
      /**/                                    gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE_CAST, (uchar)kind, vote_slot, (ushort)rank, broadcast_start_time   );
      if( FD_LIKELY( err==FD_VOTOR_POOL_SUCCESS ) ) gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE,      (uchar)kind, vote_slot, (ushort)rank, aggregation_start_time );
      if( FD_UNLIKELY( leader && ( !leader->tx_conn || leader->tx_conn->state!=FD_SLOW_CONN_STATE_ACTIVE ) ) ) report_alpenglow_vote( ctx, NULL, &ctx->scratch.vote, ctx->scratch.ser[ 1 ], result, 0, FD_EVENT_ALPENGLOW_VOTE_REASON_REWARD_NO_CONNECTION, 0L, 0L, leader );
    }
    if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_after_vote( ctx, stem, vote_slot, sent );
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
      if( FD_LIKELY( peers_key_inval( peer->id_key ) || !peer->tx_conn || peer->tx_conn->state!=FD_SLOW_CONN_STATE_ACTIVE ) ) continue;
      quic_client_datagram_tx( ctx, stem, peer->tx_conn, ctx->scratch.ser, ser_sz, now );
    }
    fd_votor_pool_standstill_iter_next( standstill_iter, ctx->pool );
    *charge_busy = 1;
  }
  ctx->standstill_ts = now+fd_long_if( fd_votor_pool_standstill_iter_done( standstill_iter ), STANDSTILL_CYCLE_INTERVAL_NS, STANDSTILL_TX_INTERVAL_NS );
}

static inline void
after_credit( fd_votor_tile_t *   ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  ctx->stem = stem;
  votor_net_tx_flush( ctx, stem );
  after_credit_inner( ctx, stem, opt_poll_in, charge_busy );
  votor_net_tx_flush( ctx, stem );
  ctx->stem = NULL;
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
    if( FD_UNLIKELY( !ctx->curr_epoch_info ) ) return 1;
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
  case IN_KIND_FAILOV:
    /* Drain votes and pool events produced under the current identity
       before changing the history or removing its rank. */
    if( FD_UNLIKELY( ctx->init && ( fd_votor_loop_metrics( ctx->votor ).vote_events_cnt || fd_votor_pool_metrics( ctx->pool ).pool_events_cnt ) ) ) return -1;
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
      fd_votor_loop_init( ctx->votor, &ctx->boot_block_id, now, ctx->ns_per_slot, (ushort)sig, sign_vote, ctx );
      ctx->highest_vote_or_lead_slot = fd_ulong_max( ctx->highest_vote_or_lead_slot, ctx->boot_block_id.slot );
      if( FD_LIKELY( wfs ) ) fd_votor_loop_arm_skip_timeouts( ctx->votor, now );
    }
    ctx->shred_version = (ushort)sig;
    ctx->init = !!ctx->next_epoch_info && fd_votor_pool_finalized_slot( ctx->pool )!=ULONG_MAX && wfs;
    break;
  case IN_KIND_NET: {
    int               is_client = fd_disco_netmux_sig_proto( sig )==DST_PROTO_VOTOR_CLIENT;
    votor_quic_ep_t * ep        = is_client ? ctx->quic_client : ctx->quic_server;
    if( is_client ) {
      ctx->metrics.client_net_rx_pkt_cnt++;
      ctx->metrics.client_net_rx_byte_cnt += sz;
    } else {
      ctx->metrics.server_net_rx_pkt_cnt++;
      ctx->metrics.server_net_rx_byte_cnt += sz;
    }
    if( FD_UNLIKELY( sz<sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)+FD_SLOW_QOS_1RTT_MIN_SZ ) ) {
      if( is_client ) ctx->metrics.client_net_hdr_err_cnt++;
      else            ctx->metrics.server_net_hdr_err_cnt++;
      break;
    }

    fd_eth_hdr_t const * eth = (fd_eth_hdr_t const *)fd_type_pun_const( ctx->net_buf );
    if( FD_UNLIKELY( eth->net_type!=fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) ) ) {
      if( is_client ) ctx->metrics.client_net_hdr_err_cnt++;
      else            ctx->metrics.server_net_hdr_err_cnt++;
      break;
    }

    uchar *              l3    = ctx->net_buf + sizeof(fd_eth_hdr_t);
    ulong                l3_sz = sz - sizeof(fd_eth_hdr_t);
    fd_ip4_hdr_t const * ip4   = (fd_ip4_hdr_t const *)fd_type_pun_const( l3 );
    ulong                ihl   = FD_IP4_GET_LEN( *ip4 );
    ulong                ip_len = (ulong)fd_ushort_bswap( ip4->net_tot_len );
    if( FD_UNLIKELY( FD_IP4_GET_VERSION( *ip4 )!=4U ||
                     ihl<sizeof(fd_ip4_hdr_t) ||
                     ihl+sizeof(fd_udp_hdr_t)>l3_sz ||
                     ip_len<ihl+sizeof(fd_udp_hdr_t) ||
                     ip_len>l3_sz ||
                     !fd_ip4_hdr_net_frag_off_is_unfragmented( ip4->net_frag_off ) ||
                     ip4->protocol!=FD_IP4_HDR_PROTOCOL_UDP ) ) {
      if( is_client ) ctx->metrics.client_net_hdr_err_cnt++;
      else            ctx->metrics.server_net_hdr_err_cnt++;
      break;
    }

    fd_udp_hdr_t const * udp      = (fd_udp_hdr_t const *)fd_type_pun_const( l3 + ihl );
    ulong                udp_len  = (ulong)fd_ushort_bswap( udp->net_len );
    uint                 src_ip4  = ip4->saddr;
    uint                 dst_ip4  = ip4->daddr;
    ushort               src_port = fd_ushort_bswap( udp->net_sport );
    ushort               dst_port = fd_ushort_bswap( udp->net_dport );
    if( FD_UNLIKELY( udp_len<sizeof(fd_udp_hdr_t) ||
                     ihl+udp_len>ip_len ||
                     !src_ip4 ||
                     !dst_ip4 ||
                     !src_port ||
                     !dst_port ) ) {
      if( is_client ) ctx->metrics.client_net_hdr_err_cnt++;
      else            ctx->metrics.server_net_hdr_err_cnt++;
      break;
    }

    /* Drop bogon source IPv4s: 0/8, 224/3, 127/8 targeting non-127/8,
       and saddr == daddr (except distinct ports on 127/8 loopback). */
    uchar src_hi = ip4->saddr_c[ 0 ];
    uchar dst_hi = ip4->daddr_c[ 0 ];
    if( FD_UNLIKELY( src_hi==0U ||
                     (src_hi & 0xe0U)==0xe0U ||
                     (src_hi==127U && dst_hi!=127U) ||
                     (src_ip4==dst_ip4 && (dst_hi!=127U || src_port==dst_port)) ) ) {
      if( is_client ) ctx->metrics.client_net_hdr_err_cnt++;
      else            ctx->metrics.server_net_hdr_err_cnt++;
      break;
    }

    uchar *       udp_payload    = l3 + ihl + sizeof(fd_udp_hdr_t);
    ulong         udp_payload_sz = udp_len - sizeof(fd_udp_hdr_t);

    /* During keyswitch, keep 1-RTT Short Header votes/certs/ACKs flowing
       on surviving connections; drop only Long Header packets. */
    if( FD_UNLIKELY( ctx->keyswitch_state &&
                     (!udp_payload_sz || (udp_payload[ 0 ] & 0x80U)) ) ) {
      break;
    }

    ulong prev_catchup_vote_slot = ctx->catchup_vote_slot;
    long  rx_now                 = fd_clock_tile_now( ctx->clock );
    long  rx_t0                  = fd_tickcount();
    ctx->stem = stem;
    votor_net_tx_flush( ctx, stem );
    /* Two-tier 1-RTT-first RX: 1-RTT Short Headers execute inline right
       here; Long Headers enqueue into bounded drop-tail rings and drain
       in after_credit only when stem->caught_up != 0. */
    votor_quic_ep_rx_pkt( ctx, ep, src_ip4, src_port, dst_ip4, dst_port, udp_payload, udp_payload_sz, rx_now );
    long rx_dt = fd_tickcount() - rx_t0;
    fd_histf_sample( is_client ? ctx->metrics.client_receive_duration : ctx->metrics.server_receive_duration,
                     (ulong)fd_long_max( rx_dt, 0L ) );
    /* A handoff can start before the next vote or replay slot publishes the new bound. */
    if( FD_UNLIKELY( ctx->failover_enabled && ctx->catchup_vote_slot>prev_catchup_vote_slot ) ) failover_publish_hist( ctx, stem, 0 );
    votor_net_tx_flush( ctx, stem );
    ctx->stem = NULL;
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

    ulong reward_slot = fd_ulong_sat_sub( ctx->optimistic_leader_slot, FD_NUM_SLOTS_FOR_REWARD );
    publish_reward_cert( ctx, stem, reward_slot ); /* only first slot in window may be created without a parentReady */

    if( FD_UNLIKELY( ctx->failover_enabled ) ) failover_after_leader( ctx, stem );
    break;
  }
  case IN_KIND_FAILOV:
    failover_adopt_response( ctx, sig, stem );
    break;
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
  void *            quic_client   = FD_SCRATCH_ALLOC_APPEND( l, votor_quic_ep_align(),          votor_quic_ep_footprint( &quic_client_limits, 0 )                       );
  void *            quic_server   = FD_SCRATCH_ALLOC_APPEND( l, votor_quic_ep_align(),          votor_quic_ep_footprint( &quic_server_limits, 1 )                       );
  void *            pool          = FD_SCRATCH_ALLOC_APPEND( l, fd_votor_pool_align(),          fd_votor_pool_footprint( tile->votor.slot_max, QUIC_DGRAM_BURST )       );
  void *            votor         = FD_SCRATCH_ALLOC_APPEND( l, fd_votor_loop_align(),          fd_votor_loop_footprint( tile->votor.slot_max )                         );
  void *            peers         = FD_SCRATCH_ALLOC_APPEND( l, peers_align(),                  peers_footprint( PEERS_LG_SLOT_CNT )                                    );
  void *            peer_ips      = FD_SCRATCH_ALLOC_APPEND( l, peer_ips_align(),               peer_ips_footprint( PEER_IPS_LG_SLOT_CNT )                              );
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

  ulong pool_seed, votor_seed;
  FD_TEST( fd_rng_secure( &pool_seed,  sizeof(pool_seed)  ) );
  FD_TEST( fd_rng_secure( &votor_seed, sizeof(votor_seed) ) );

  ctx->pool = fd_votor_pool_join( fd_votor_pool_new( pool, tile->votor.slot_max, QUIC_DGRAM_BURST, pool_seed ) );
  FD_TEST( ctx->pool );

  ctx->votor = fd_votor_loop_join( fd_votor_loop_new( votor, tile->votor.slot_max, votor_seed ) );
  FD_TEST( ctx->votor );

  ctx->prev_epoch_info = NULL;
  ctx->prev_epoch_slot = ULONG_MAX;
  ctx->curr_epoch_info = NULL;
  ctx->curr_epoch_slot = ULONG_MAX;
  ctx->next_epoch_info = NULL;
  ctx->next_epoch_slot = ULONG_MAX;
  ctx->conn_ahead_slot = ULONG_MAX;

  if( FD_UNLIKELY( !tile->votor.client_udp_port ) )
    FD_LOG_ERR(( "[tiles.votor.client_udp_port] must be non-zero when alpenglow is enabled" ));
  if( FD_UNLIKELY( tile->votor.client_udp_port==tile->votor.server_udp_port ) )
    FD_LOG_ERR(( "[tiles.votor.client_udp_port] %hu must differ from [tiles.votor.server_udp_port]",
                 tile->votor.client_udp_port ));

  ctx->client_udp_port = tile->votor.client_udp_port;
  ctx->server_udp_port = tile->votor.server_udp_port;
  ctx->src_ip_addr             = tile->votor.ip_addr;
  ctx->net_id                  = (ushort)0;
  fd_ip4_udp_hdr_init( ctx->hdr, FD_NET_MTU, ctx->src_ip_addr, ctx->client_udp_port );


  ulong peers_seed;         FD_TEST( fd_rng_secure( &peers_seed,         sizeof(ulong) ) );
  ulong peer_ips_seed;      FD_TEST( fd_rng_secure( &peer_ips_seed,      sizeof(ulong) ) );
  ulong contact_infos_seed; FD_TEST( fd_rng_secure( &contact_infos_seed, sizeof(ulong) ) );

  ctx->peers = peers_join( peers_new( peers, PEERS_LG_SLOT_CNT, peers_seed ) );
  FD_TEST( ctx->peers );

  ctx->peer_ips = peer_ips_join( peer_ips_new( peer_ips, PEER_IPS_LG_SLOT_CNT, peer_ips_seed ) );
  FD_TEST( ctx->peer_ips );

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
  FD_TEST( net_out->dcache && net_out->mtu>=FD_NET_MTU );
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

  ctx->auth_vtr_keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->av_keyswitch_obj_id ) );
  FD_TEST( ctx->auth_vtr_keyswitch );
  ctx->id_keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->id_keyswitch );
  ctx->keyswitch_state   = FD_KEYSWITCH_STATE_UNLOCKED;
  ctx->replay_in_seq     = 0UL;

  fd_clock_tile_init( ctx->clock );
  long init_now = fd_clock_tile_now( ctx->clock );

  fd_tls_sign_t signer = { .ctx = ctx, .sign_fn = quic_sign };

  ctx->quic_client = votor_quic_ep_init(
      quic_client, &quic_client_limits, 0 /* is_server */, 0 /* retry_enabled */,
      signer, ctx->id_key.uc, NULL /* secure rng */, 0 /* tx_discard */, init_now );
  FD_TEST( ctx->quic_client );

  ctx->quic_server = votor_quic_ep_init(
      quic_server, &quic_server_limits, 1 /* is_server */, 1 /* retry_enabled */,
      signer, ctx->id_key.uc, NULL /* secure rng */, 0 /* tx_discard */, init_now );
  FD_TEST( ctx->quic_server );

  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.client_service_duration, FD_MHIST_EDGES_NS( VOTOR, CLIENT_SERVICE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.client_receive_duration, FD_MHIST_EDGES_NS( VOTOR, CLIENT_PKT_RX_DURATION_NANOS  ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.server_service_duration, FD_MHIST_EDGES_NS( VOTOR, SERVER_SERVICE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.server_receive_duration, FD_MHIST_EDGES_NS( VOTOR, SERVER_PKT_RX_DURATION_NANOS  ) ) );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_votor_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_votor_tile_t), sizeof(fd_votor_tile_t) );

  populate_sock_filter_policy_fd_votor_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->vote_history_fd_dir, (uint)ctx->vote_history_fd_swp, (uint)ctx->vote_history_fd, (uint)ctx->vote_history_fd_bak );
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

  if( FD_UNLIKELY( out_fds_cnt<6UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2;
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
