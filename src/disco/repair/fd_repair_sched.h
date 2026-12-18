#ifndef HEADER_fd_src_disco_repair_fd_repair_sched_h
#define HEADER_fd_src_disco_repair_fd_repair_sched_h

/* fd_repair_sched.h -- repair request scheduling, signing, and wire IO.

   fd_repair_sched turns missing block work from fd_repair into signed
   repair packets and parses inbound metadata and ping responses.
   Discovery and timeout queues are split into three isolated priority
   tiers (finalized, notarized, eager) so heavy speculative traffic
   cannot crowd out consensus-critical recovery.

   For block-ID repair, FEC-root lookups and shred fetches use separate
   timers and tracking state.  As soon as a verified FEC root arrives,
   shred fetches for that FEC set are queued immediately rather than
   waiting for another poll cycle.  All missing shreds in a single FEC
   burst share one pending entry with a shred bitmask, so RTT and ban
   accounting settle once per burst.

   Metadata replies are verified against the block's Merkle root before
   being applied.  Valid proofs are accepted from any source address to
   accommodate multi-homed peers, but an invalid proof only bans a peer
   when the packet source matches the peer we queried, preventing
   spoofed traffic from banning honest validators.

   Outbound signing is paced by per-sign-tile free credit counts, always
   routing to the least-loaded sign tile and holding back a fixed
   reserve for pongs so repair bursts cannot starve ping replies.  Only
   known repair request and pong formats are submitted for signing, and
   admin keyswitches drain in-flight requests before switching keys. */

#include "fd_repair.h"
#include "fd_repair_strat.h"
#include "fd_repair_serde.h"
#include "../shred/fd_rnonce_ss.h"
#include "../keyguard/fd_keyguard.h"
#include "../keyguard/fd_keyswitch.h"
#include "../events/generated/fd_event_gen.h"
#include "../metrics/generated/fd_metrics_enums.h"
#include "../../flamenco/leaders/fd_multi_epoch_leaders.h"
#include "../../util/hist/fd_histf.h"
#include "../../util/net/fd_net_headers.h"
#include "../../util/rng/fd_rng.h"

#define FD_REPAIR_SCHED_ALIGN                  (128UL)
#define FD_REPAIR_SCHED_ROLE_CNT               FD_REPAIR_ROLE_CNT /* 3U */

#define FD_REPAIR_SCHED_TIMER_PER_ROLE_DEFAULT (16384UL)
#define FD_REPAIR_SCHED_PEND_MAX_DEFAULT       (16384UL)
#define FD_REPAIR_SCHED_EVENT_MAX              (4096UL)

#define FD_REPAIR_SCHED_PENDING_TTL_NS         ((long)FD_RNONCE_SS_DELTA_MAX << 24) /* ~1.007s */
#define FD_REPAIR_SCHED_NO_PEER_DELAY_NS       (10L * 1000000L)
#define FD_REPAIR_SCHED_NO_PEER_COOLDOWN_NS    ( 2L * 1000000L)
#define FD_REPAIR_SCHED_ESCAPE_THRESHOLD       (3U)
#define FD_REPAIR_SCHED_LATE_RETRY_ATTEMPT     (3U)
#define FD_REPAIR_SCHED_PING_BURST_MAX         (4UL)
#define FD_REPAIR_SCHED_IDX_NULL               (UINT_MAX)
#define FD_REPAIR_SCHED_PEER_NULL              (USHORT_MAX)

/* Single source of truth for repair signing reserve: 32-shred FEC burst
   plus 8 slots reserved exclusively for PONGs. */
#define FD_REPAIR_SIGN_RESERVE                 (40UL)
#define FD_REPAIR_SIGN_PONG_RESERVE            ( 8UL)
#define FD_REPAIR_SIGN_TILE_MAX                (64UL)
#define FD_REPAIR_SIGN_MAX_CAP                 (65536UL) /* 16-bit slot idx in req_id */

#define FD_REPAIR_SIGN_PONG_PREIMAGE_SZ        (48UL)    /* "SOLANA_PING_PONG" || 32B token */
#define FD_REPAIR_SIGN_PREIMAGE_MIN_SZ         (80UL)
#define FD_REPAIR_SIGN_PREIMAGE_MAX_SZ         FD_REPAIR_SIG_SER_MAX /* 124UL */

#define FD_REPAIR_SIGN_REQ_SIG_OFF             ( 4UL)
#define FD_REPAIR_SIGN_PONG_SIG_OFF            (68UL)
#define FD_REPAIR_SIGN_TX_PKT_MAX              (sizeof(fd_ip4_udp_hdrs_t) + FD_REPAIR_SER_MAX)

/* Timer kinds (1..6, matching FD_EVENT_REPAIR_REQUEST_TYPE_*). */
#define FD_REPAIR_TIMER_WINDOW_INDEX              (1U)
#define FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX      (2U)
#define FD_REPAIR_TIMER_ORPHAN                    (3U)
#define FD_REPAIR_TIMER_PARENT_AND_FEC_SET_COUNT  (4U)
#define FD_REPAIR_TIMER_FEC_SET_ROOT              (5U)
#define FD_REPAIR_TIMER_WINDOW_INDEX_FOR_BLOCK_ID (6U)

#define FD_REPAIR_SCHED_META_ACCEPTED          ( 0)
#define FD_REPAIR_SCHED_META_FAILED            (-1)
#define FD_REPAIR_SCHED_META_UNSOLICITED       (-2)

#define FD_REPAIR_SIGN_OK                      ( 0)
#define FD_REPAIR_SIGN_ERR_HALTED              (-1)
#define FD_REPAIR_SIGN_ERR_FULL                (-2)
#define FD_REPAIR_SIGN_ERR_INVALID             (-3)
#define FD_REPAIR_SIGN_ERR_STALE               (-4)

#define FD_REPAIR_KEYSWITCH_NONE               (0)
#define FD_REPAIR_KEYSWITCH_HALTED             (1)
#define FD_REPAIR_KEYSWITCH_HALT_COMPLETED     (2)
#define FD_REPAIR_KEYSWITCH_UNHALTED           (3)

#define FD_REPAIR_RX_OK                        ( 0)
#define FD_REPAIR_RX_ERR_MALFORMED_FRAME       (-1)
#define FD_REPAIR_RX_ERR_MALFORMED_PING        (-2)
#define FD_REPAIR_RX_ERR_MALFORMED_META        (-3)

#define FD_REPAIR_RX_KIND_PING                 (0U) /* tag 0, payload_sz == 132 */
#define FD_REPAIR_RX_KIND_BLOCK_ID_PING        (1U) /* tag 2, payload_sz == 132 */
#define FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT (2U) /* tag 0, payload_sz != 132 */
#define FD_REPAIR_RX_KIND_FEC_SET_ROOT         (3U) /* tag 1 */

typedef struct fd_repair_sched fd_repair_sched_t;

struct __attribute__((aligned(32))) fd_repair_timer {
  long   timeout;        /* due timestamp (ns) */
  uint   blk_idx;        /* fd_repair blk_pool idx */
  uint   blk_gen;        /* blk->gen when enqueued */
  uint   fec_idx;        /* FEC index 0..fec_blk_max-1 */
  uint   last_rcvd_mask; /* fec->data_rcvd at previous attempt */
  ushort last_peer;      /* strat peer slot, FD_REPAIR_SCHED_PEER_NULL if none */
  uchar  kind;           /* FD_REPAIR_TIMER_* */
  uchar  role;           /* FD_REPAIR_ROLE_* when enqueued */
  uchar  attempt;        /* earlier picks emitted (0..255) */
  uchar  stuck_cnt;      /* consecutive attempts bringing no new shred */
  ushort _pad;
};
typedef struct fd_repair_timer fd_repair_timer_t;
FD_STATIC_ASSERT( sizeof(fd_repair_timer_t)==32UL, fd_repair_timer_sz );

struct fd_repair_pending {
  ulong       key;            /* pend_map key */
  ulong       slot;
  long        req_ts;         /* send timestamp (ns) */
  fd_hash_t   block_id;       /* target block DMR, zero for positional until known */
  fd_pubkey_t peer_pubkey;    /* identity of peer asked */
  uint        nonce;          /* wire nonce (meta / special rnonce) */
  uint        shred_idx;      /* base shred_idx (fec_idx*32, highest idx, or 0) */
  uint        fec_idx;        /* FEC index 0..fec_blk_max-1 */
  uint        fec_set_cnt;    /* blk->cmpl_fec_cnt when sent */
  uint        blk_idx;        /* blk_pool idx, FD_REPAIR_SCHED_IDX_NULL for standalone probes */
  uint        blk_gen;        /* blk->gen when sent */
  uint        mask;           /* bit b set while shred b (0..31) is unanswered */
  uint        peer_ip4;       /* network byte order */
  ushort      peer_port_net;  /* network byte order */
  ushort      peer_slot;      /* strat peer slot when picked, remapped across epochs */
  uchar       kind;           /* FD_REPAIR_TIMER_* */
  uchar       attempt;
  uchar       pick_mode;      /* FD_REPAIR_STRAT_PICK_* */
  uchar       role;           /* FD_REPAIR_ROLE_* */
  uchar       answered   : 1; /* 1 once >= 1 reply verified (settles strat out_cnt/RTT once) */
  uchar       has_root20 : 1; /* 1 when expected_root20 holds proven 20B FEC Merkle root */
  uchar       in_use     : 1;
  uchar       expected_root20[ FD_SHRED_MERKLE_NODE_SZ ];

  uint        map_next;
  uint        map_prev;
  uint        dlist_prev;
  uint        dlist_next;
  uint        pool_next;
};
typedef struct fd_repair_pending fd_repair_pending_t;

struct fd_repair_sign_dispatch {
  ulong sign_tile_idx;   /* [0, sign_tile_cnt) with highest sign_free */
  ulong frag_sig;        /* ((ulong)req_id << 32) | (uint)sign_type */
  int   sign_type;       /* FD_KEYGUARD_SIGN_TYPE_ED25519 or SHA256_ED25519 */
  uint  req_id;          /* (gen << 16) | idx */
  ulong preimage_sz;     /* [80..124] for requests, 48 for PONG */
  uchar preimage[ FD_REPAIR_SIGN_PREIMAGE_MAX_SZ ];
};
typedef struct fd_repair_sign_dispatch fd_repair_sign_dispatch_t;

struct fd_repair_sign_tx {
  ulong  pkt_sz;
  ulong  payload_sz;
  ulong  netmux_sig;
  uint   src_ip4;         /* network byte order (0 lets net tile pick) */
  uint   dst_ip4;         /* network byte order */
  ushort dst_port_net;    /* network byte order */
  uchar  is_pong;
  uchar  req_type_metric; /* FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_*_IDX */
  long   queued_ns;
};
typedef struct fd_repair_sign_tx fd_repair_sign_tx_t;

struct fd_repair_rx_msg {
  uint   kind;            /* FD_REPAIR_RX_KIND_* */
  uint   src_ip4;         /* network byte order */
  ushort src_port_net;    /* network byte order */
  uint   dst_ip4;         /* network byte order */
  ushort dst_port_net;    /* network byte order */
  ulong  payload_sz;

  union {
    struct {
      fd_pubkey_t      from;
      fd_hash_t        token;
      fd_ed25519_sig_t signature;
    } ping;

    struct {
      uint      fec_set_cnt;
      ulong     parent_slot;
      fd_hash_t parent_block_id;
      ulong     proof_sz;
      uint      nonce;
      uchar     proof[ FD_REPAIR_PROOF_MAX ];
    } parent_fec;

    struct {
      uchar fec_set_root[ FD_SHRED_MERKLE_NODE_SZ ];
      ulong proof_sz;
      uint  nonce;
      uchar proof[ FD_REPAIR_PROOF_MAX ];
    } fec_root;
  };
};
typedef struct fd_repair_rx_msg fd_repair_rx_msg_t;

struct fd_repair_sched_metrics {
  ulong pkt_tx;
  ulong request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_CNT ];
  ulong ping_probe_tx;
  ulong shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_CNT ];
  ulong meta_rx;
  ulong meta_malformed_rejected;
  ulong meta_unsolicited_rejected;
  ulong parent_fec_set_count_accepted;
  ulong parent_fec_set_count_failed;
  ulong fec_set_root_accepted;
  ulong fec_set_root_failed;
  ulong timeout_cancelled;
  ulong timeout_no_peer_deferred;
  ulong timeout_no_staked_peer_deferred;
  ulong timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_CNT ];
  ulong timeout_queue_full_dropped;
  ulong timeout_queue_full_paused;
  ulong signing_halted;
  ulong request_hedged;
  ulong request_expired;
  ulong request_by_id_expired;
  ulong request_stuck_escaped;
  ulong request_late_retried;
  ulong peer_by_id_banned;
  ulong stale_sign_resp;

  fd_histf_t response_latency_nanos;
  fd_histf_t retry_delay_nanos;
  fd_histf_t escape_peer_hedge_delay_nanos;
};
typedef struct fd_repair_sched_metrics fd_repair_sched_metrics_t;

FD_PROTOTYPES_BEGIN

/* fd_repair_sched_align returns the alignment requirement in bytes for
   fd_repair_sched_t. */

FD_FN_CONST ulong
fd_repair_sched_align( void );

/* fd_repair_sched_footprint returns the memory footprint in bytes for
   an fd_repair_sched_t, or 0 if parameters are invalid. */

FD_FN_PURE ulong
fd_repair_sched_footprint( ulong timer_per_role,
                           ulong pend_max,
                           ulong sign_tile_cnt,
                           ulong sign_tile_depth );

/* fd_repair_sched_new formats shmem as an fd_repair_sched_t instance
   and returns shmem, or NULL on invalid arguments. */

void *
fd_repair_sched_new( void *              shmem,
                     ulong               timer_per_role,
                     ulong               pend_max,
                     ulong               sign_tile_cnt,
                     ulong               sign_tile_depth,
                     fd_pubkey_t const * identity_pubkey,
                     ushort              src_port_host,
                     ulong               seed );

/* fd_repair_sched_join joins the caller to an fd_repair_sched_t in
   shsched, returning a local handle or NULL. */

fd_repair_sched_t *
fd_repair_sched_join( void * shsched );

/* fd_repair_sched_leave detaches the caller's local handle from sched
   and returns the underlying shmem pointer. */

void *
fd_repair_sched_leave( fd_repair_sched_t * sched );

/* fd_repair_sched_delete unformats shsched and returns the underlying
   memory region, or NULL on invalid arguments. */

void *
fd_repair_sched_delete( void * shsched );

/* fd_repair_sched_set_report_events enables or disables queuing of
   repair request telemetry events. */

void
fd_repair_sched_set_report_events( fd_repair_sched_t * sched,
                                   int                 report_events );

/* Core request scheduling, expiry, probes & epoch remapping. */

/* fd_repair_sched_expire_pending expires up to max_expire timed-out
   requests, settling peer stats and emitting expiry events. */

ulong
fd_repair_sched_expire_pending( fd_repair_sched_t * sched,
                                fd_repair_t const * repair,
                                fd_repair_strat_t * strat,
                                long                now_ns,
                                ulong               max_expire );

/* fd_repair_sched_discover pops up to max_blocks priority blocks from
   repair treaps and enqueues their missing repair timers. */

ulong
fd_repair_sched_discover( fd_repair_sched_t *              sched,
                          fd_repair_t *                    repair,
                          fd_repair_strat_t const *        strat,
                          fd_multi_epoch_leaders_t const * opt_mleaders,
                          long                             now_ns,
                          ulong                            max_blocks );

/* fd_repair_sched_drain_pings pops up to max_pings unprobed peers from
   strat and sends ping probes. */

ulong
fd_repair_sched_drain_pings( fd_repair_sched_t * sched,
                             fd_repair_strat_t * strat,
                             fd_rng_t *          rng,
                             long                now_ns,
                             ulong               max_pings );

/* fd_repair_sched_send_ping_probe sends a single block-ID ping probe to
   peer and arms its ping window. */

int
fd_repair_sched_send_ping_probe( fd_repair_sched_t *      sched,
                                 fd_repair_strat_peer_t * peer,
                                 fd_rng_t *               rng,
                                 long                     now_ns );

/* fd_repair_sched_send_catchup_probe sends a standalone
   HIGHEST_WINDOW_INDEX or ORPHAN probe and tracks it as pending. */

int
fd_repair_sched_send_catchup_probe( fd_repair_sched_t *    sched,
                                    fd_repair_strat_t *    strat,
                                    fd_rnonce_ss_t const * rnonce_ss,
                                    uchar                  kind,
                                    ulong                  slot,
                                    uint                   shred_idx,
                                    long                   now_ns );

/* fd_repair_sched_send_silent_probe sends a standalone
   HIGHEST_WINDOW_INDEX(slot, 0) probe targeted first to the slot leader
   (falling back to PICK_FIRST if unavailable) without creating a block. */

int
fd_repair_sched_send_silent_probe( fd_repair_sched_t *              sched,
                                   fd_repair_strat_t *              strat,
                                   fd_multi_epoch_leaders_t const * opt_mleaders,
                                   fd_rnonce_ss_t const *           rnonce_ss,
                                   ulong                            slot,
                                   uchar                            attempt,
                                   long                             now_ns );

/* fd_repair_sched_fire_due fires up to max_timers due timers in role
   priority order, submitting bursts and rescheduling retries. */

ulong
fd_repair_sched_fire_due( fd_repair_sched_t *              sched,
                          fd_repair_t *                    repair,
                          fd_repair_strat_t *              strat,
                          fd_multi_epoch_leaders_t const * opt_mleaders,
                          fd_rnonce_ss_t const *           rnonce_ss,
                          fd_rng_t *                       rng,
                          long                             now_ns,
                          ulong                            max_timers );

/* fd_repair_sched_on_epoch_advanced remaps cached peer slot indices in
   live timers and pending requests after a strategy epoch rotation. */

void
fd_repair_sched_on_epoch_advanced( fd_repair_sched_t *       sched,
                                   fd_repair_strat_t const * strat );

/* Inbound shred & metadata response matching and verification. */

/* fd_repair_sched_on_shred_res matches an inbound repair shred by
   rnonce and optional Merkle root, settling RTT and emitting events. */

int
fd_repair_sched_on_shred_res( fd_repair_sched_t *    sched,
                              fd_repair_t *          repair,
                              fd_repair_strat_t *    strat,
                              fd_rnonce_ss_t const * rnonce_ss,
                              ulong                  slot,
                              uint                   shred_idx,
                              uint                   rnonce,
                              uchar const *          opt_mr20,
                              long                   rx_ns );

/* fd_repair_sched_record_eqvoc_shred increments the equivocating repair
   shred response metric counter. */

void
fd_repair_sched_record_eqvoc_shred( fd_repair_sched_t * sched );

/* fd_repair_sched_record_malformed_meta increments the malformed
   metadata response metric counter. */

void
fd_repair_sched_record_malformed_meta( fd_repair_sched_t * sched );

/* fd_repair_sched_on_parent_fec_res verifies a ParentAndFecSetCount
   reply, settles peer stats or bans, and updates fork parentage. */

int
fd_repair_sched_on_parent_fec_res( fd_repair_sched_t *        sched,
                                   fd_repair_t *              repair,
                                   fd_repair_strat_t *        strat,
                                   fd_repair_rx_msg_t const * rx,
                                   long                       rx_ns,
                                   long                       now_ns );

/* fd_repair_sched_on_fec_root_res verifies an FecSetRoot reply,
   registers the FEC root, and immediately queues its shred timer. */

int
fd_repair_sched_on_fec_root_res( fd_repair_sched_t *        sched,
                                 fd_repair_t *              repair,
                                 fd_repair_strat_t *        strat,
                                 fd_repair_rx_msg_t const * rx,
                                 long                       rx_ns,
                                 long                       now_ns );

/* Zero-callback output queues, keyguard choke point, keyswitch & wire I/O. */

/* fd_repair_sched_pop_sign pops the next queued signing dispatch into
   out_disp, returning 1 on success or 0 if empty. */

int
fd_repair_sched_pop_sign( fd_repair_sched_t *         sched,
                          fd_repair_sign_dispatch_t * out_disp );

/* fd_repair_sched_pop_event pops the next queued repair request
   telemetry event into out_ev, returning 1 on success or 0 if empty. */

int
fd_repair_sched_pop_event( fd_repair_sched_t *         sched,
                           fd_event_repair_request_t * out_ev );

/* fd_repair_sched_tag_to_metric_idx maps a repair wire tag to its
   request-type metric index, or UINT_MAX if unknown. */

FD_FN_CONST uint
fd_repair_sched_tag_to_metric_idx( uint tag );

/* fd_repair_sched_req_expected_wire_sz returns the expected serialized
   byte size for a repair request wire tag, or 0 if unknown. */

FD_FN_CONST ulong
fd_repair_sched_req_expected_wire_sz( uint tag );

/* fd_repair_sched_submit_req validates an unsigned repair request and
   queues or returns a signing dispatch on the least-loaded tile. */

int
fd_repair_sched_submit_req( fd_repair_sched_t *         sched,
                            uchar const *               wire_buf,
                            ulong                       wire_sz,
                            uint                        dst_ip4,
                            ushort                      dst_port_net,
                            long                        now_ns,
                            fd_repair_sign_dispatch_t * opt_out_disp );

/* fd_repair_sched_submit_pong builds a pong reply for token and queues
   or returns a signing dispatch using the pong reserve if needed. */

int
fd_repair_sched_submit_pong( fd_repair_sched_t *         sched,
                             fd_hash_t const *           token,
                             uint                        src_ip4,
                             uint                        dst_ip4,
                             ushort                      dst_port_net,
                             long                        now_ns,
                             fd_repair_sign_dispatch_t * opt_out_disp );

/* fd_repair_sched_complete_sign frames a signed request or pong into
   pkt_out and frees its sign slot; ULONG_MAX skips tile affinity. */

int
fd_repair_sched_complete_sign( fd_repair_sched_t *   sched,
                               ulong                 sign_tile_idx,
                               ulong                 frag_sig,
                               uchar const *         ed25519_sig,
                               ulong                 ed25519_sig_sz,
                               uchar *               pkt_out,
                               ulong                 pkt_out_max,
                               fd_repair_sign_tx_t * out_tx );

/* fd_repair_sched_poll_keyswitch advances admin identity keyswitch,
   draining in-flight signs on halt and rewarming pings on unhalt. */

int
fd_repair_sched_poll_keyswitch( fd_repair_sched_t * sched,
                                fd_keyswitch_t *    ks,
                                fd_repair_strat_t * opt_strat );

/* fd_repair_sched_frame_tx wraps a repair payload in Eth/IPv4/UDP
   headers into pkt_out and returns the framed size, or 0 on error. */

ulong
fd_repair_sched_frame_tx( fd_repair_sched_t * sched,
                          uint                src_ip4,
                          uint                dst_ip4,
                          ushort              dst_port_net,
                          uchar const *       payload,
                          ulong               payload_sz,
                          uchar *             pkt_out,
                          ulong               pkt_out_max,
                          ulong *             opt_out_netmux_sig );

/* fd_repair_rx_parse_payload decodes a repair UDP payload into out and
   returns FD_REPAIR_RX_OK or a negative error code. */

int
fd_repair_rx_parse_payload( uchar const *        payload,
                            ulong                payload_sz,
                            fd_repair_rx_msg_t * out );

/* fd_repair_rx_parse decodes an Eth/IPv4/UDP repair frame into out and
   returns FD_REPAIR_RX_OK or a negative error code. */

int
fd_repair_rx_parse( uchar const *        frame,
                    ulong                frame_sz,
                    fd_repair_rx_msg_t * out );

/* NEXT_DEADLINE, observability & 1-to-1 invariant verifiers. */

/* fd_repair_sched_next_deadline returns the earliest timer due time or
   pending-TTL expiry in nanoseconds, or LONG_MAX when idle. */

FD_FN_PURE long
fd_repair_sched_next_deadline( fd_repair_sched_t const * sched );

/* fd_repair_sched_no_peer_until returns the timestamp (ns) until which
   all-peer timer firing is paused due to peer saturation, or 0 if not
   paused. */

FD_FN_PURE long
fd_repair_sched_no_peer_until( fd_repair_sched_t const * sched );

/* fd_repair_sched_metrics returns a read-only pointer to sched's
   metrics counters and latency histograms. */

FD_FN_PURE fd_repair_sched_metrics_t const *
fd_repair_sched_metrics( fd_repair_sched_t const * sched );

/* fd_repair_sched_identity_pubkey returns a read-only pointer to the
   current signing identity public key. */

FD_FN_PURE fd_pubkey_t const *
fd_repair_sched_identity_pubkey( fd_repair_sched_t const * sched );

/* fd_repair_sched_sign_max returns the total capacity of the in-flight
   signing slot pool across all sign tiles. */

FD_FN_PURE ulong
fd_repair_sched_sign_max( fd_repair_sched_t const * sched );

/* fd_repair_sched_sign_used returns the number of signing slots
   currently in flight across all sign tiles. */

FD_FN_PURE ulong
fd_repair_sched_sign_used( fd_repair_sched_t const * sched );

/* fd_repair_sched_sign_free returns the total number of free signing
   slots remaining across all sign tiles. */

FD_FN_PURE ulong
fd_repair_sched_sign_free( fd_repair_sched_t const * sched );

/* fd_repair_sched_sign_free_tile returns the number of free signing
   credits on sign_tile_idx, or 0 if out of range. */

FD_FN_PURE ulong
fd_repair_sched_sign_free_tile( fd_repair_sched_t const * sched,
                                ulong                     sign_tile_idx );

/* fd_repair_sched_is_halted returns 1 if outbound signing is halted for
   an admin keyswitch, else 0. */

FD_FN_PURE int
fd_repair_sched_is_halted( fd_repair_sched_t const * sched );

/* fd_repair_sched_has_sign_reserve returns 1 if signing is unhalted and
   at least FD_REPAIR_SIGN_RESERVE slots are free, else 0. */

FD_FN_PURE int
fd_repair_sched_has_sign_reserve( fd_repair_sched_t const * sched );

/* fd_repair_sched_timeout_pending returns the total number of repair
   timers queued across all priority roles. */

FD_FN_PURE ulong
fd_repair_sched_timeout_pending( fd_repair_sched_t const * sched );

/* fd_repair_sched_timeout_pending_role returns the number of repair
   timers queued for role, or 0 if out of range. */

FD_FN_PURE ulong
fd_repair_sched_timeout_pending_role( fd_repair_sched_t const * sched,
                                      uint                      role );

/* fd_repair_sched_request_in_flight returns the number of unanswered
   repair requests currently tracked as pending. */

FD_FN_PURE ulong
fd_repair_sched_request_in_flight( fd_repair_sched_t const * sched );

/* fd_repair_sched_timeout_overdue_nanos returns how many nanoseconds
   the earliest queued timer is overdue at now_ns, or 0 if none. */

FD_FN_PURE ulong
fd_repair_sched_timeout_overdue_nanos( fd_repair_sched_t const * sched,
                                       long                      now_ns );

/* fd_repair_sched_verify checks signing credit accounting, heap order,
   and timer-to-block invariants, returning 0 on pass. */

int
fd_repair_sched_verify( fd_repair_sched_t const * sched,
                        fd_repair_t const *       repair );

/* fd_repair_sched_verify_blk_timers checks 1-to-1 timer-to-block flag
   invariants for blk, returning 0 on pass. */

int
fd_repair_sched_verify_blk_timers( fd_repair_sched_t const * sched,
                                   fd_repair_t const *       repair,
                                   fd_repair_blk_t const *   blk );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_repair_fd_repair_sched_h */
