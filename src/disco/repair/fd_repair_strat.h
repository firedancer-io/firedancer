#ifndef HEADER_fd_src_disco_repair_fd_repair_strat_h
#define HEADER_fd_src_disco_repair_fd_repair_strat_h

/* fd_repair_strat.h -- repair peer selection, RTT tracking, and bans.

   fd_repair_strat maintains the set of repair peers from gossip and
   epoch stake updates.  Staked validators occupy a fixed stake-ordered
   prefix while unstaked peers share the remainder and are evicted idle
   first, unmeasured before measured, without disturbing staked or
   in-flight peers.  Double-buffering across epoch rotations lets live
   timers remap peer indices in place without losing RTT history.

   Eligible peers are grouped into latency buckets and selected with a
   moving two-choice cursor.  Comparing the next two unbanned peers by
   latency and in-flight load spreads traffic across fast peers instead
   of herding onto one, while periodic probes sample unmeasured peers.

   Unicast repair RTT is tracked separately from per-leader Turbine
   completion spread.  Repair RTT drives hedge timeouts for unanswered
   requests, whereas Turbine spread sets the eager-repair grace period
   so we wait for normal shred delivery before asking peers.  Peers are
   temporarily banned after repeated timeouts or a bad Merkle proof, and
   each outbound request opens a single short window for inbound ping
   verification to bound signature-check work under spoofed traffic. */

#include "../metrics/generated/fd_metrics_enums.h"
#include "../../flamenco/gossip/fd_gossip_message.h"
#include "../../flamenco/stakes/fd_stake_weight.h"
#include "../../ballet/ed25519/fd_ed25519.h"

#define FD_REPAIR_STRAT_PEER_MAX          FD_CONTACT_INFO_TABLE_SIZE
#define FD_REPAIR_STRAT_RANK_UNSTAKED     (USHORT_MAX)
#define FD_REPAIR_STRAT_INFLIGHT_MAX      (64U)
#define FD_REPAIR_STRAT_EXPLORE           (16UL)
#define FD_REPAIR_STRAT_ESCAPE_TOP        (100UL)
#define FD_REPAIR_STRAT_EXPIRED_MAX       (32U)
#define FD_REPAIR_STRAT_BYID_MAX          (4U)

#define FD_REPAIR_STRAT_BAN_NS            (10L*1000000000L)
#define FD_REPAIR_STRAT_PING_TTL_NS       (500L*1000000L)
#define FD_REPAIR_STRAT_RTT_MAX_NS        (10L*1000000000L)
#define FD_REPAIR_STRAT_HEDGE_MIN_NS      (1L<<24) /* >= 1 rnonce_ss tick (~16.8ms) */
#define FD_REPAIR_STRAT_HEDGE_MAX_NS      (100L*1000000L)
#define FD_REPAIR_STRAT_HEDGE_NS          FD_REPAIR_STRAT_HEDGE_MAX_NS
#define FD_REPAIR_STRAT_EAGER_MIN_NS      (20L*1000000L)
#define FD_REPAIR_STRAT_EAGER_MAX_NS      (250L*1000000L)
#define FD_REPAIR_STRAT_TURBINE_MIN       (8UL)

#define FD_REPAIR_STRAT_BUCKET_25MS       (0UL)
#define FD_REPAIR_STRAT_BUCKET_50MS       (1UL)
#define FD_REPAIR_STRAT_BUCKET_100MS      (2UL)
#define FD_REPAIR_STRAT_BUCKET_200MS      (3UL)
#define FD_REPAIR_STRAT_BUCKET_SLOW       (4UL)
#define FD_REPAIR_STRAT_BUCKET_UNMEASURED (5UL)
#define FD_REPAIR_STRAT_BUCKET_CNT        (6UL)

/* Match FD_EVENT_REPAIR_REQUEST_PICK_*. */
#define FD_REPAIR_STRAT_PICK_FIRST        (1)
#define FD_REPAIR_STRAT_PICK_HEDGE        (2)
#define FD_REPAIR_STRAT_PICK_STAKED_HEDGE (3)
#define FD_REPAIR_STRAT_PICK_ESCAPE       (4)

#define FD_REPAIR_STRAT_BAN_NONE          (0)
#define FD_REPAIR_STRAT_BAN_BY_ID         (1)
#define FD_REPAIR_STRAT_BAN_STREAK        (2)
#define FD_REPAIR_STRAT_BAN_BAD_PROOF     (3)

/* Non-negative return from validate_ping is FD_METRICS_ENUM_PING_REJECT_REASON_V_*_IDX. */
#define FD_REPAIR_STRAT_PING_OK           (-1)

FD_STATIC_ASSERT( FD_REPAIR_STRAT_PEER_MAX<USHORT_MAX, peer_max_fits_ushort );

struct fd_repair_strat_peer {
  fd_pubkey_t id_key;
  ulong       stake;
  uint        map_next;
  uint        map_prev;
  uint        lru_next;
  uint        lru_prev;
  uint        ping_next;
  uint        ping_prev;
  uint        ip4;              /* network byte order, 0 when inactive */
  ushort      port_net;         /* network byte order */
  ushort      shred_version;
  uchar       bucket;
  uchar       in_use;
  uchar       lru_kind;
  uchar       in_ping_q;
  uchar       ping_armed;       /* 1 while 1 inbound ping verify is open */
  uchar       ping_probed;      /* 1 once probed at current (ip4, port_net) */
  uint        out_cnt;          /* outstanding picks in flight */
  uint        expired_cnt;      /* consecutive unanswered picks */
  uint        byid_expired_cnt; /* consecutive unanswered by-id picks */
  ulong       turbine_cnt;      /* FEC dispersion samples as slot leader */
  long        ping_ts;          /* timestamp of last outbound tx */
  long        ban_ts;           /* skipped while now < ban_ts (fallback if all banned) */
  long        bad_proof_ban_ts; /* BAD_PROOF ban expiry; deprioritized in all-banned fallback */
  long        srtt_ns;          /* unicast repair RTT EWMA, 0 if unmeasured */
  long        rttvar_ns;        /* unicast repair RTT mean deviation */
  long        turbine_srtt;     /* leader FEC first-to-complete EWMA, 0 if unmeasured */
  long        turbine_rttvar;   /* leader FEC dispersion mean deviation */
};
typedef struct fd_repair_strat_peer fd_repair_strat_peer_t;

#define MAP_NAME                           fd_repair_strat_peer_map
#define MAP_ELE_T                          fd_repair_strat_peer_t
#define MAP_KEY_T                          fd_pubkey_t
#define MAP_KEY                            id_key
#define MAP_IDX_T                          uint
#define MAP_NEXT                           map_next
#define MAP_PREV                           map_prev
#define MAP_KEY_EQ(k0,k1)                  fd_pubkey_eq( (k0), (k1) )
#define MAP_KEY_HASH(key,seed)             fd_hash( (seed), (key)->uc, sizeof(fd_pubkey_t) )
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

#define SET_NAME fd_repair_strat_set
#define SET_MAX  FD_REPAIR_STRAT_PEER_MAX
#include "../../util/tmpl/fd_set.c"

struct fd_repair_strat_order {
  fd_repair_strat_peer_t *     peers;
  fd_repair_strat_peer_map_t * map;
};
typedef struct fd_repair_strat_order fd_repair_strat_order_t;

struct fd_repair_strat_private {
  fd_repair_strat_order_t cur;
  fd_repair_strat_order_t old;
  ulong                   peer_max;
  ulong                   staked_cnt;
  uint *                  free;
  ulong                   free_cnt;
  void *                  lru_unmeas;
  void *                  lru_meas;
  void *                  ping_q;
  fd_repair_strat_set_t * buckets[ FD_REPAIR_STRAT_BUCKET_CNT ];
  ulong                   cursor [ FD_REPAIR_STRAT_BUCKET_CNT ];
  ulong                   pick_cnt;
  ulong                   seed;
  ulong                   epoch_cnt;
  long                    turbine_srtt;
  long                    turbine_rttvar;
  fd_pubkey_t             identity_key;
  ushort                  expected_shred_version;
  int                     allow_private_address;
  uint                    self_staked_slot;
};
typedef struct fd_repair_strat_private fd_repair_strat_t;

FD_PROTOTYPES_BEGIN

/* fd_repair_strat_align returns the alignment requirement in bytes for
   fd_repair_strat_t. */

FD_FN_CONST ulong
fd_repair_strat_align( void );

/* fd_repair_strat_footprint returns the memory footprint in bytes for
   an fd_repair_strat_t with peer_max peers, or 0 if invalid. */

FD_FN_CONST ulong
fd_repair_strat_footprint( ulong peer_max );

/* fd_repair_strat_new formats shmem as an fd_repair_strat_t instance
   and returns shmem, or NULL on invalid arguments. */

void *
fd_repair_strat_new( void *              shmem,
                     ulong               peer_max,
                     ulong               seed,
                     fd_pubkey_t const * identity_key,
                     int                 allow_private_address );

/* fd_repair_strat_join joins the caller to an fd_repair_strat_t in
   shstrat, returning a local handle or NULL. */

fd_repair_strat_t *
fd_repair_strat_join( void * shstrat );

/* fd_repair_strat_leave detaches the caller's local handle from self
   and returns the underlying shmem pointer. */

void *
fd_repair_strat_leave( fd_repair_strat_t * self );

/* fd_repair_strat_delete unformats shstrat and returns the underlying
   memory region, or NULL on invalid arguments. */

void *
fd_repair_strat_delete( void * shstrat );

/* fd_repair_strat_set_identity updates the local validator identity key
   excluded from peer selection. */

void
fd_repair_strat_set_identity( fd_repair_strat_t * self,
                              fd_pubkey_t const * identity_key );

/* fd_repair_strat_set_shred_version updates the expected shred version
   used to filter eligible repair peers. */

void
fd_repair_strat_set_shred_version( fd_repair_strat_t * self,
                                   ushort              expected_shred_version );

/* fd_repair_strat_epoch_advanced rotates the peer table for a new epoch
   stake ranking, preserving RTT history. */

void
fd_repair_strat_epoch_advanced( fd_repair_strat_t *       self,
                                fd_stake_weight_t const * ids,
                                ulong                     id_cnt );

/* fd_repair_strat_slot_remap maps a pre-rotation peer slot index to its
   current slot, or ULONG_MAX if dropped. */

ulong
fd_repair_strat_slot_remap( fd_repair_strat_t const * self,
                            ulong                     idx );

/* fd_repair_strat_contact_info_set inserts or updates a peer repair
   address and shred version, or removes it if invalid. */

fd_repair_strat_peer_t *
fd_repair_strat_contact_info_set( fd_repair_strat_t * self,
                                  fd_pubkey_t const * id_key,
                                  uint                ip4,
                                  ushort              port_net,
                                  ushort              shred_version );

/* fd_repair_strat_contact_info extracts the serve_repair socket from
   gossip contact info and updates the peer table. */

fd_repair_strat_peer_t *
fd_repair_strat_contact_info( fd_repair_strat_t *              self,
                              fd_pubkey_t const *              id_key,
                              fd_gossip_contact_info_t const * ci );

/* fd_repair_strat_contact_info_removed removes an unstaked peer or
   deactivates a staked peer's address. */

void
fd_repair_strat_contact_info_removed( fd_repair_strat_t * self,
                                      fd_pubkey_t const * id_key );

/* fd_repair_strat_handle_gossip dispatches a gossip contact-info upsert
   or removal message to the peer table. */

fd_repair_strat_peer_t *
fd_repair_strat_handle_gossip( fd_repair_strat_t *                self,
                               fd_gossip_update_message_t const * msg );

/* fd_repair_strat_pick selects an eligible peer across latency buckets
   using two-choice load balancing. */

fd_repair_strat_peer_t *
fd_repair_strat_pick( fd_repair_strat_t * self,
                      long                now,
                      int                 staked,
                      ulong               avoid );

/* fd_repair_strat_pick_staked selects an eligible staked peer with rank
   bias toward the top-stake prefix. */

fd_repair_strat_peer_t *
fd_repair_strat_pick_staked( fd_repair_strat_t * self,
                             long                now,
                             ulong               avoid,
                             ulong               r );

/* fd_repair_strat_pick_mode selects an eligible peer according to an
   FD_REPAIR_STRAT_PICK_* strategy mode. */

fd_repair_strat_peer_t *
fd_repair_strat_pick_mode( fd_repair_strat_t * self,
                           int                 mode,
                           long                now,
                           ulong               avoid,
                           ulong               r );

/* fd_repair_strat_pick_hint commits a specific hinted peer slot if
   currently eligible, else returns NULL. */

fd_repair_strat_peer_t const *
fd_repair_strat_pick_hint( fd_repair_strat_t * self,
                           long                now,
                           uint                peer_slot,
                           uint *              opt_peer_slot );

/* fd_repair_strat_pick_leader_hint commits a hinted slot-leader peer if
   eligible and not bad-proof banned, bypassing streak and by-id bans. */

fd_repair_strat_peer_t const *
fd_repair_strat_pick_leader_hint( fd_repair_strat_t * self,
                                  long                now,
                                  uint                peer_slot,
                                  uint *              opt_peer_slot );

/* fd_repair_strat_request_done records a matched repair response,
   updating the peer's RTT EWMA and latency bucket. */

void
fd_repair_strat_request_done( fd_repair_strat_t * self,
                              fd_pubkey_t const * id_key,
                              long                rtt_ns,
                              int                 byid );

/* fd_repair_strat_request_expired records a timed-out request, banning
   on streak threshold and returning FD_REPAIR_STRAT_BAN_*. */

int
fd_repair_strat_request_expired( fd_repair_strat_t * self,
                                 fd_pubkey_t const * id_key,
                                 long                ban_ts,
                                 int                 byid );

/* fd_repair_strat_request_failed records a failed request and applies
   ban_ts if positive, returning FD_REPAIR_STRAT_BAN_*. */

int
fd_repair_strat_request_failed( fd_repair_strat_t * self,
                                fd_pubkey_t const * id_key,
                                long                ban_ts );

/* fd_repair_strat_turbine_done records a leader's Turbine FEC
   completion spread for eager-repair grace sizing. */

void
fd_repair_strat_turbine_done( fd_repair_strat_t * self,
                              fd_pubkey_t const * id_key,
                              long                dt_ns );

/* fd_repair_strat_eager_ns returns the clamped eager-repair grace
   period in ns for the given slot leader. */

long
fd_repair_strat_eager_ns( fd_repair_strat_t const * self,
                          fd_pubkey_t const *       id_key );

/* fd_repair_strat_rewarm_pings re-queues all active peers for a fresh
   outbound ping probe. */

void
fd_repair_strat_rewarm_pings( fd_repair_strat_t * self );

/* fd_repair_strat_ping_pop pops and arms the next unprobed peer for an
   outbound ping, or returns NULL if none. */

fd_repair_strat_peer_t *
fd_repair_strat_ping_pop( fd_repair_strat_t * self,
                          long                now );

/* fd_repair_strat_validate_ping validates an inbound repair ping and
   signature, returning FD_REPAIR_STRAT_PING_OK or a reject reason. */

int
fd_repair_strat_validate_ping( fd_repair_strat_t * self,
                               uchar const *       payload,
                               ulong               payload_sz,
                               uint                src_ip4,
                               ushort              src_port_net,
                               long                now,
                               int                 sign_available,
                               fd_sha512_t *       sha512,
                               fd_hash_t *         opt_out_token );

/* fd_repair_strat_dt_ns returns clamped elapsed ns from then to now. */

static inline long
fd_repair_strat_dt_ns( long now,
                       long then ) {
  if( FD_UNLIKELY( now<=then ) ) return 0L;
  ulong diff = (ulong)now - (ulong)then;
  return diff>(ulong)LONG_MAX ? LONG_MAX : (long)diff;
}

/* fd_repair_strat_ban_until returns the ban expiry timestamp for now. */

static inline long
fd_repair_strat_ban_until( long now ) {
  return now>(LONG_MAX - FD_REPAIR_STRAT_BAN_NS) ? LONG_MAX : now + FD_REPAIR_STRAT_BAN_NS;
}

/* fd_repair_strat_arm_ping opens peer's inbound ping verify window. */

static inline void
fd_repair_strat_arm_ping( fd_repair_strat_peer_t * peer,
                          long                     now ) {
  if( FD_UNLIKELY( !peer ) ) return;
  peer->ping_ts     = now;
  peer->ping_armed  = 1U;
  peer->ping_probed = 1U;
}

/* fd_repair_strat_uncapped_hedge_ns returns peer's uncapped hedge ns. */

static inline long
fd_repair_strat_uncapped_hedge_ns( fd_repair_strat_peer_t const * peer ) {
  return peer && peer->srtt_ns ? peer->srtt_ns + 4L*peer->rttvar_ns : FD_REPAIR_STRAT_HEDGE_MAX_NS;
}

/* fd_repair_strat_hedge_ns returns peer's clamped hedge delay in ns. */

static inline long
fd_repair_strat_hedge_ns( fd_repair_strat_peer_t const * peer ) {
  if( FD_UNLIKELY( !peer || !peer->srtt_ns ) ) return FD_REPAIR_STRAT_HEDGE_MAX_NS;
  long raw = peer->srtt_ns + 4L*peer->rttvar_ns;
  return fd_long_min( fd_long_max( raw, FD_REPAIR_STRAT_HEDGE_MIN_NS ), FD_REPAIR_STRAT_HEDGE_MAX_NS );
}

/* fd_repair_strat_query looks up a peer by identity key, or NULL. */

static inline fd_repair_strat_peer_t *
fd_repair_strat_query( fd_repair_strat_t * self,
                       fd_pubkey_t const * id_key ) {
  if( FD_UNLIKELY( !self || !id_key ) ) return NULL;
  return fd_repair_strat_peer_map_ele_query( self->cur.map, id_key, NULL, self->cur.peers );
}

/* fd_repair_strat_query_const looks up a const peer by key, or NULL. */

static inline fd_repair_strat_peer_t const *
fd_repair_strat_query_const( fd_repair_strat_t const * self,
                             fd_pubkey_t const *       id_key ) {
  if( FD_UNLIKELY( !self || !id_key ) ) return NULL;
  return fd_repair_strat_peer_map_ele_query_const( self->cur.map, id_key, NULL, self->cur.peers );
}

/* fd_repair_strat_peer_slot returns peer's table slot, or ULONG_MAX. */

static inline ulong
fd_repair_strat_peer_slot( fd_repair_strat_t const *      self,
                           fd_repair_strat_peer_t const * peer ) {
  return ( self && peer ) ? (ulong)( peer - self->cur.peers ) : ULONG_MAX;
}

/* fd_repair_strat_peer_rank returns peer's stake rank, or UNSTAKED. */

static inline ushort
fd_repair_strat_peer_rank( fd_repair_strat_t const * self,
                           fd_pubkey_t const *       id_key ) {
  fd_repair_strat_peer_t const * peer = fd_repair_strat_query_const( self, id_key );
  if( !peer ) return FD_REPAIR_STRAT_RANK_UNSTAKED;
  ulong slot = (ulong)( peer - self->cur.peers );
  return slot<self->staked_cnt ? (ushort)slot : FD_REPAIR_STRAT_RANK_UNSTAKED;
}

/* fd_repair_strat_self_staked returns 1 if local node is staked. */

static inline int
fd_repair_strat_self_staked( fd_repair_strat_t const * self ) {
  return self ? ( self->self_staked_slot!=UINT_MAX ) : 0;
}

/* fd_repair_strat_find_peer returns eligible peer slot, or UINT_MAX. */

static inline uint
fd_repair_strat_find_peer( fd_repair_strat_t const * self,
                           fd_pubkey_t const *       pubkey ) {
  if( FD_UNLIKELY( !self || !pubkey ) ) return UINT_MAX;
  if( FD_UNLIKELY( fd_pubkey_eq( pubkey, &self->identity_key ) ) ) return UINT_MAX;
  fd_repair_strat_peer_t const * peer = fd_repair_strat_query_const( self, pubkey );
  if( FD_UNLIKELY( !peer || !peer->in_use || !peer->ip4 || !peer->port_net ) ) return UINT_MAX;
  if( FD_UNLIKELY( self->expected_shred_version!=0U &&
                   peer->shred_version!=self->expected_shred_version ) ) return UINT_MAX;
  return (uint)( peer - self->cur.peers );
}

/* fd_repair_strat_epoch_gen returns the current epoch rotation count. */

static inline uint
fd_repair_strat_epoch_gen( fd_repair_strat_t const * self ) {
  return self ? (uint)self->epoch_cnt : 0U;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_repair_fd_repair_strat_h */
