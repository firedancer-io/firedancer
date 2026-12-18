#ifndef HEADER_fd_src_disco_repair_fd_repair_h
#define HEADER_fd_src_disco_repair_fd_repair_h

/* fd_repair.h: fork graph and delivery queue for block repair.

   fd_repair tracks the finalized root and all in-flight and completed
   blocks in the slot window above it.  Blocks are linked into a fork
   tree so the repair tile can schedule missing ancestors before
   descendants and deliver completed FEC sets to Replay in parent order.

   A slot can hold one positional block discovered from Turbine shreds
   alongside several named blocks identified by their certified block ID
   from Votor.  Both forms coexist until their Merkle roots conflict or
   the positional block completes with the same block ID.  When they
   match, the two entries merge while preserving whichever stream Replay
   already opened, so Replay never sees a slot switch identity mid-way.

   Scheduling priority (finalized, notarized, eager) is distinct from
   consensus finality.  Verified parents inherit scheduling priority and
   notarization from their children so ancestors are repaired with the
   same urgency, but finality only comes from Votor for that specific
   slot.  If Votor finalizes a block after all of its FEC sets were
   already delivered, the final FEC set is emitted once more marked
   finalized.  Blocks we produce as leader skip parent gating and repair
   scheduling and jump to the head of the delivery queue so Replay never
   stalls waiting to freeze a leader bank. */

#include "fd_repair_tile.h"
#include "../../disco/fd_disco_base.h"
#include "../../disco/shred/fd_fec_set.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../choreo/votor/fd_votor_base.h"
#include "../../flamenco/alpenglow/fd_block_marker.h"

#define FD_REPAIR_ALIGN            (128UL)

#define FD_REPAIR_ROLE_EAGER       (0U)
#define FD_REPAIR_ROLE_NOTAR       (1U)
#define FD_REPAIR_ROLE_FINAL       (2U)
#define FD_REPAIR_ROLE_CNT         (3U)

/* Bounded headroom above `store.fec_max` for incomplete FEC sets in
   [root+1, root+slot_max); above-root completed FECs are never evicted. */
#define FD_REPAIR_INC_FEC_PER_SLOT (64UL)

/* Max certificate signer hints (strat peer slots) kept per By-ID block. */
#define FD_REPAIR_HINT_MAX         (8UL)

/* Capacity of the block report queue and max FEC sets per report. */
#define FD_REPAIR_REPORT_MAX       (32UL)
#define FD_REPAIR_REPORT_FEC_MAX   FD_EVENT_BLOCK_RECEIVED_FEC_SETS_MAX

struct fd_mr20 {
  uchar uc[ FD_SHRED_MERKLE_NODE_SZ ];
};
typedef struct fd_mr20 fd_mr20_t;

struct fd_mr32 {
  uchar uc[ 32 ];
};
typedef struct fd_mr32 fd_mr32_t;

union fd_mr {
  fd_mr20_t mr20;
  fd_mr32_t mr32;
};
typedef union fd_mr fd_mr_t;

typedef struct fd_repair     fd_repair_t;
typedef struct fd_repair_blk fd_repair_blk_t;

struct fd_repair_fec {
  fd_mr_t   mr;
  ulong     slot;
  uint      fec_idx;      /* fec_set_idx / FD_FEC_SHRED_CNT */
  uint      next;         /* fec_pool next when free, fec_map next when acquired */
  uint      prev;         /* fec_map prev */
  uint      data_rcvd;    /* in-flight data shred bits until fec_complete, then shred-tile mask */
  uint      parity_rcvd;  /* shred-tile parity mask from first real completion */
  uint      repair_rcvd;  /* shred-tile repair data mask from first real completion */
  uchar     fec_complete     : 1;
  uchar     data_complete    : 1;
  uchar     slot_complete    : 1;
  uchar     is_leader        : 1;
  uchar     is_notar         : 1;
  uchar     is_update_parent : 1;
  uchar     is_block_header  : 1;
  uchar     masks_set        : 1;
  uchar     final_shred_src; /* FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_* */
  ushort    parent_off;
  ushort    dup_shred_cnt;
  uint      marker_idx;   /* marker_pool idx of BlockHeader / UpdateParent payload, UINT_MAX if none */

  long      first_ts;     /* network arrival of first shred (ns), 0 if unknown */
  long      cmpl_ts;      /* network arrival of completing shred (ns), 0 if incomplete */
};
typedef struct fd_repair_fec fd_repair_fec_t;
FD_STATIC_ASSERT( sizeof(fd_repair_fec_t)<=96UL, fd_repair_fec );

#define POOL_NAME  fd_repair_fec_pool
#define POOL_T     fd_repair_fec_t
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME                           fd_repair_fec_map
#define MAP_ELE_T                          fd_repair_fec_t
#define MAP_IDX_T                          uint
#define MAP_KEY_T                          fd_mr_t
#define MAP_KEY                            mr
#define MAP_KEY_EQ(k0,k1)                  (!memcmp( (k0)->mr20.uc, (k1)->mr20.uc, sizeof(fd_mr20_t) ))
#define MAP_KEY_HASH(key,seed)             fd_hash( (seed), (key)->mr20.uc, sizeof(fd_mr20_t) )
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

/* fd_repair_marker_t holds the block marker payload of a completed FEC
   set with is_block_header or is_update_parent set.  Owned by exactly
   one fd_repair_fec_t (fec->marker_idx) and released with it. */

struct fd_repair_marker {
  union {
    fd_block_header_t  block_header;
    fd_update_parent_t update_parent;
  };
  uint next;
};
typedef struct fd_repair_marker fd_repair_marker_t;

#define POOL_NAME  fd_repair_marker_pool
#define POOL_T     fd_repair_marker_t
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

struct fd_repair_blk_telemetry {
  uchar   cancelled_reason;  /* 0 if not cancelled, else FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_* */
  uchar   reported;          /* 1 once queued on the report queue */
  uchar   eqvoc_shred;       /* 1 if equivocating shred or Merkle root mismatch seen */
  long    cancelled_ts;
  long    first_shred_ts;
  long    last_shred_ts;
  uint    last_cmpl_fec_idx; /* fec_set_idx (k * 32) most recently completed, UINT_MAX if none */
  uint    turbine_shred_cnt;
  uint    parity_shred_cnt;
  uint    repair_shred_cnt;
  uint    recovered_shred_cnt;

  /* Outbound repair request counts & timestamps (updated by sched) */
  uint    req_window_cnt;
  uint    req_highest_cnt;
  uint    req_orphan_cnt;
  uint    req_shred_bid_cnt;
  uint    req_parent_cnt;
  uint    req_fec_root_cnt;
  long    first_req_ts;      /* first specific-shred (window / ShredForBlockId) request ns */

  /* Matched repair response counts & timestamps */
  uint    shred_res_cnt;
  uint    parent_res_cnt;
  uint    fec_root_res_cnt;
  long    last_shred_res_ts;
  long    first_meta_res_ts;
};
typedef struct fd_repair_blk_telemetry fd_repair_blk_telemetry_t;

struct fd_repair_blk {
  ulong     slot;
  fd_mr32_t dmr;          /* valid iff has_dmr == 1 */
  uint      gen;          /* monotonic non-zero generation bumped on acquire/release */
  uchar     role;         /* FD_REPAIR_ROLE_* scheduling priority (monotonic) */

  uchar     is_by_id           : 1; /* 0=Turbine ({slot,0}), 1=By-ID ({slot,dmr}), drives out_fec->is_known */
  uchar     has_dmr            : 1; /* 1 iff dmr is known (always 1 for is_by_id, set on eager completion) */
  uchar     votor_repaired     : 1; /* 1 for repaired By-ID stream, 0 for Turbine/leader */
  uchar     is_leader          : 1; /* own-leader fast path, bypasses parent gating and repair */
  uchar     is_notarized       : 1; /* notarized or verified parent of notarized/finalized block */
  uchar     is_finalized       : 1; /* explicit Votor per-slot finality ONLY, never inherited */
  uchar     final_delivered    : 1; /* 1 once slot_complete FEC emitted with is_finalized == 1 */
  uchar     eager              : 1; /* 1 while positional repair is active on !is_by_id block */

  uchar     in_orphan_map      : 1;
  uchar     in_treap           : 1;
  uchar     in_deliver_q       : 1;
  uchar     delivered_any      : 1;
  uchar     delivered_all      : 1;
  uchar     leader_first_deliv : 1;
  uchar     rserve_sent        : 1;
  uchar     hard_dead          : 1; /* consensus-invalid By-ID block, never repaired or delivered */

  uchar     dead               : 1; /* Replay SLOT_DEAD rejected, never repaired or further delivered */
  uchar     hdr_known          : 1; /* FEC 0 BlockHeader parsed into hdr_parent_{slot,dmr} */
  uchar     reconsuming        : 1; /* part of active MISSING_FEC ancestry chain */
  uchar     meta_req           : 1; /* sched: PARENT_AND_FEC_SET_COUNT timer enqueued */
  uchar     highest_req        : 1; /* sched: HIGHEST_WINDOW_INDEX timer enqueued */
  uchar     orphan_req         : 1; /* sched: ORPHAN timer enqueued */
  uchar     is_catchup         : 1; /* created by fd_repair_slot_catchup, cleared on first Turbine shred */

  /* Pool & map links (UINT_MAX = null) */
  uint      pool_next;
  uint      prev;
  uint      next;
  uint      orphan_prev;
  uint      orphan_next;

  /* Discovery treap links (shared across disjoint role treaps) */
  struct {
    uint    parent;
    uint    left;
    uint    right;
    uint    prio;
  } treap;

  /* LCRS fork tree links rooted at self->root_blk (UINT_MAX = null) */
  uint      parent;
  uint      child;
  uint      sibling;

  /* Intrusive block-level delivery queue links */
  uint      deliver_prev;
  uint      deliver_next;

  /* FEC progress & FLH state (FEC indices are 0..fec_blk_max-1) */
  uint      cmpl_fec_cnt;      /* total FEC sets in block, 0 if unknown */
  uint      rcvd_fec_cnt;      /* one past highest FEC index seen on positional path */
  uint      buff_fec_cnt;      /* FEC sets [0, buff_fec_cnt) are complete */
  uint      cons_fec_cnt;      /* FEC sets [init_fec_cnt, cons_fec_cnt) delivered */
  uint      wait_fec_cnt;      /* sched discovery cursor, reset on role upgrade */
  uint      init_fec_cnt;      /* UpdateParent FEC index (0 if none) */
  uint      completed_fec_cnt; /* count of completed FECs attached in fecs[] */
  uint      dead_fec_idx;      /* UINT_MAX unless prefix SLOT_DEAD awaits UpdateParent rescue */

  ulong     parent_slot;       /* ULONG_MAX until known */
  fd_mr32_t parent_dmr;
  ulong     hdr_parent_slot;   /* ULONG_MAX until shred 0 BlockHeader parsed */
  fd_mr32_t hdr_parent_dmr;
  ushort    parent_off;        /* 0 until first data shred observed */

  /* Per-FEC arrays in workspace memory (4-byte fec_pool indices, UINT_MAX = null) */
  uint *    fecs;              /* fec_blk_max entries */
  ulong *   root_req_bmap;     /* sched 1-to-1 FEC_SET_ROOT timer bits, cleared on role upgrade */
  ulong *   shred_req_bmap;    /* sched 1-to-1 WINDOW_INDEX[_FOR_BLOCK_ID] bits, cleared on role upgrade */

  long      eager_ts;          /* timestamp of latest positional range growth */

  /* Certificate signer hints (strat peer slots), valid while hint_epoch
     matches fd_repair_strat_epoch_gen.  Set by fd_repair_blk_set_hints. */
  ulong     hint_epoch;
  uint      hint_peers[ FD_REPAIR_HINT_MAX ];
  uchar     hint_cnt;

  fd_repair_blk_telemetry_t telemetry;
};

#define POOL_NAME  fd_repair_blk_pool
#define POOL_T     fd_repair_blk_t
#define POOL_IDX_T uint
#define POOL_NEXT  pool_next
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME                           fd_repair_blk_map
#define MAP_ELE_T                          fd_repair_blk_t
#define MAP_IDX_T                          uint
#define MAP_KEY                            slot
#define MAP_MULTI                          1
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

#define MAP_NAME                           fd_repair_blk_orphan_map
#define MAP_ELE_T                          fd_repair_blk_t
#define MAP_IDX_T                          uint
#define MAP_KEY_T                          fd_mr32_t
#define MAP_KEY                            parent_dmr
#define MAP_NEXT                           orphan_next
#define MAP_PREV                           orphan_prev
#define MAP_KEY_EQ(k0,k1)                  (!memcmp( (k0), (k1), sizeof(fd_mr32_t) ))
#define MAP_KEY_HASH(key,seed)             fd_hash( (seed), (key)->uc, sizeof(fd_mr32_t) )
#define MAP_MULTI                          1
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

#define TREAP_NAME      fd_repair_treap
#define TREAP_T         fd_repair_blk_t
#define TREAP_QUERY_T   fd_repair_blk_t const *
#define TREAP_IDX_T     uint
#define TREAP_CMP(q,e)  ((int)((q)->slot>(e)->slot || ((q)->slot==(e)->slot && (q)>(e))) - \
                         (int)((q)->slot<(e)->slot || ((q)->slot==(e)->slot && (q)<(e))))
#define TREAP_LT(e0,e1) ((e0)->slot<(e1)->slot || ((e0)->slot==(e1)->slot && (e0)<(e1)))
#define TREAP_PARENT    treap.parent
#define TREAP_LEFT      treap.left
#define TREAP_RIGHT     treap.right
#define TREAP_PRIO      treap.prio
#include "../../util/tmpl/fd_treap.c"

#define DLIST_NAME  fd_repair_deliver_dlist
#define DLIST_ELE_T fd_repair_blk_t
#define DLIST_IDX_T uint
#define DLIST_PREV  deliver_prev
#define DLIST_NEXT  deliver_next
#include "../../util/tmpl/fd_dlist.c"

struct __attribute__((aligned(32UL))) fd_repair_slot_meta {
  ulong slot;            /* ULONG_MAX if uninitialized */
  uint  eager_blk_idx;   /* blk_pool idx of positional Turbine/eager block, UINT_MAX if none */
  uint  final_blk_idx;   /* blk_pool idx of Votor-finalized block, UINT_MAX if none */
  uchar invalidated : 1; /* positional Turbine path cancelled on this slot */
  uchar skipped     : 1; /* finalized as IMPLICITLY_SKIPPED */
  uchar leader      : 1; /* validator is leader for this slot */
};
typedef struct fd_repair_slot_meta fd_repair_slot_meta_t;
FD_STATIC_ASSERT( sizeof(fd_repair_slot_meta_t)==32UL, fd_repair_slot_meta );

/* fd_repair_report_t is a self-contained snapshot of a block taken when
   it completes or is pruned (whichever comes first, once per block).
   It holds no references into fd_repair state. */

struct fd_repair_report_fec {
  fd_mr32_t mr;              /* valid iff fec_complete */
  uint      fec_set_idx;
  uint      data_rcvd;
  uint      parity_rcvd;
  uint      repair_rcvd;
  ushort    dup_shred_cnt;
  uchar     final_shred_src;
  uchar     fec_complete;
  long      first_ts;
  long      cmpl_ts;
};
typedef struct fd_repair_report_fec fd_repair_report_fec_t;

struct fd_repair_report {
  ulong                     slot;
  fd_mr32_t                 dmr;         /* valid iff has_dmr */
  ulong                     parent_slot; /* ULONG_MAX if unknown */
  fd_mr32_t                 parent_dmr;
  uint                      cmpl_fec_cnt;
  uchar                     has_dmr;
  uchar                     is_leader;
  uchar                     is_notarized;
  fd_repair_blk_telemetry_t telemetry;
  ulong                     fec_cnt;     /* in [0, FD_REPAIR_REPORT_FEC_MAX] */
  fd_repair_report_fec_t    fecs[ FD_REPAIR_REPORT_FEC_MAX ];
};
typedef struct fd_repair_report fd_repair_report_t;

struct fd_repair {
  ulong                        root;                      /* ULONG_MAX before fd_repair_init */
  fd_mr32_t                    root_dmr;
  fd_repair_blk_t *            root_blk;                  /* held root block, or NULL if unheld */
  ulong                        snap_slot;
  int                          snap_has_block_id;
  ulong                        catchup_slot;
  ulong                        highest_fec_complete_slot; /* network FEC completions only */
  int                          reconsume;                 /* REPLAY_SIG_MISSING_FEC pending */

  ulong                        slot_max;
  ulong                        blk_max;
  ulong                        fec_max;                   /* total fec_pool capacity */
  ulong                        fec_blk_max;               /* max FEC sets per block */
  ulong                        fec_bmap_words;            /* (fec_blk_max + 63) / 64 */

  fd_repair_slot_meta_t *      slot_meta;                 /* circular buffer indexed by slot % slot_max */
  fd_repair_blk_t *            blk_pool;
  fd_repair_blk_map_t *        blk_map;
  fd_repair_blk_orphan_map_t * orphan_map;
  fd_repair_fec_t *            fec_pool;
  fd_repair_fec_map_t *        fec_map;
  fd_repair_deliver_dlist_t *  deliver_q;
  fd_repair_marker_t *         marker_pool;
  fd_repair_treap_t *          treaps[ FD_REPAIR_ROLE_CNT ];

  /* Block report ring (FD_REPAIR_REPORT_MAX entries, oldest dropped on
     overflow), drained by fd_repair_report_pop. */
  fd_repair_report_t *         report_q;
  ulong                        report_head;
  ulong                        report_cnt;
  ulong                        report_drop_cnt;
};

FD_PROTOTYPES_BEGIN

/* fd_repair_align returns the alignment requirement in bytes for
   fd_repair_t. */

FD_FN_CONST ulong
fd_repair_align( void );

/* fd_repair_footprint returns the memory footprint in bytes for an
   fd_repair_t, or 0 if parameters are invalid. */

FD_FN_CONST ulong
fd_repair_footprint( ulong slot_max,
                     ulong fec_max,
                     ulong fec_blk_max );

/* fd_repair_new formats shmem as an fd_repair_t instance and returns
   shmem, or NULL on invalid arguments. */

void *
fd_repair_new( void * shmem,
               ulong  slot_max,
               ulong  fec_max,
               ulong  fec_blk_max,
               ulong  seed );

/* fd_repair_join joins the caller to an fd_repair_t formatted in
   shrepair, returning a local handle or NULL. */

fd_repair_t *
fd_repair_join( void * shrepair );

/* fd_repair_leave detaches the caller's local handle from self and
   returns the underlying shmem pointer. */

void *
fd_repair_leave( fd_repair_t const * self );

/* fd_repair_delete unformats shrepair and returns the underlying memory
   region, or NULL on invalid arguments. */

void *
fd_repair_delete( void * shrepair );

/* fd_repair_init initializes root state on snapshot or genesis boot;
   snap_has_block_id==0 enables legacy root-slot wildcard matching. */

void
fd_repair_init( fd_repair_t *     self,
                ulong             root,
                fd_mr32_t const * root_blk_mr,
                int               snap_has_block_id );

/* fd_repair_fini resets all live fork-tree, FEC, treap, delivery, and
   report state. */

void
fd_repair_fini( fd_repair_t * self );

/* Pure, non-mutating queries. */

/* fd_repair_slot_meta_query returns per-slot metadata if slot is in
   the live window, else NULL. */

FD_FN_PURE fd_repair_slot_meta_t const *
fd_repair_slot_meta_query( fd_repair_t const * self,
                           ulong               slot );

/* fd_repair_blk_query looks up a block by (slot, blk_mr), falling back
   to the eager block when blk_mr is zero. */

FD_FN_PURE fd_repair_blk_t *
fd_repair_blk_query( fd_repair_t *     self,
                     ulong             slot,
                     fd_mr32_t const * blk_mr );

/* fd_repair_blk_query_eager returns the positional Turbine/eager block
   for slot, or NULL. */

FD_FN_PURE fd_repair_blk_t *
fd_repair_blk_query_eager( fd_repair_t * self,
                           ulong         slot );

/* fd_repair_fec_query looks up an FEC entry by Merkle root matching
   slot and fec_set_idx, or NULL. */

FD_FN_PURE fd_repair_fec_t *
fd_repair_fec_query( fd_repair_t *   self,
                     ulong           slot,
                     uint            fec_set_idx,
                     fd_mr_t const * fec_mr );

/* fd_repair_blk_needs_repair returns 1 if blk still has missing
   metadata or FEC sets to repair, else 0. */

FD_FN_PURE int
fd_repair_blk_needs_repair( fd_repair_t const *     self,
                            fd_repair_blk_t const * blk );

/* fd_repair_treap_pending_cnt returns the total number of blocks
   queued across all discovery role treaps. */

FD_FN_PURE ulong
fd_repair_treap_pending_cnt( fd_repair_t const * self );

/* fd_repair_has_deliverable returns 1 if the delivery queue contains
   at least one deliverable block, else 0. */

FD_FN_PURE int
fd_repair_has_deliverable( fd_repair_t const * self );

/* Per-FEC scheduler timer bitmap helpers (fec_idx in [0, fec_blk_max)). */

/* fd_repair_blk_root_req_test returns 1 if fec_idx has a root timer. */

FD_FN_PURE static inline int
fd_repair_blk_root_req_test( fd_repair_blk_t const * blk,
                             uint                    fec_idx ) {
  return (int)((blk->root_req_bmap[ fec_idx >> 6 ] >> (fec_idx & 63U)) & 1UL);
}

/* fd_repair_blk_root_req_set marks fec_idx as having a root timer. */

static inline void
fd_repair_blk_root_req_set( fd_repair_blk_t * blk,
                            uint              fec_idx ) {
  blk->root_req_bmap[ fec_idx >> 6 ] |= (1UL << (fec_idx & 63U));
}

/* fd_repair_blk_root_req_clear clears the root timer bit for fec_idx. */

static inline void
fd_repair_blk_root_req_clear( fd_repair_blk_t * blk,
                              uint              fec_idx ) {
  blk->root_req_bmap[ fec_idx >> 6 ] &= ~(1UL << (fec_idx & 63U));
}

/* fd_repair_blk_shred_req_test returns 1 if fec_idx has a shred timer. */

FD_FN_PURE static inline int
fd_repair_blk_shred_req_test( fd_repair_blk_t const * blk,
                              uint                    fec_idx ) {
  return (int)((blk->shred_req_bmap[ fec_idx >> 6 ] >> (fec_idx & 63U)) & 1UL);
}

/* fd_repair_blk_shred_req_set marks fec_idx as having a shred timer. */

static inline void
fd_repair_blk_shred_req_set( fd_repair_blk_t * blk,
                             uint              fec_idx ) {
  blk->shred_req_bmap[ fec_idx >> 6 ] |= (1UL << (fec_idx & 63U));
}

/* fd_repair_blk_shred_req_clear clears fec_idx's shred timer bit. */

static inline void
fd_repair_blk_shred_req_clear( fd_repair_blk_t * blk,
                               uint              fec_idx ) {
  blk->shred_req_bmap[ fec_idx >> 6 ] &= ~(1UL << (fec_idx & 63U));
}

/* fd_repair_blk_set_hints records up to FD_REPAIR_HINT_MAX strat peer
   slots known to hold blk (e.g. certificate signers), tagged with the
   strat epoch generation they were resolved under.  Replaces any
   previous hints.  Extra peers beyond the cap are ignored. */

static inline void
fd_repair_blk_set_hints( fd_repair_blk_t * blk,
                         ulong             epoch,
                         uint const *      peers,
                         ulong             cnt ) {
  cnt = fd_ulong_min( cnt, FD_REPAIR_HINT_MAX );
  blk->hint_epoch = epoch;
  blk->hint_cnt   = (uchar)cnt;
  for( ulong i=0UL; i<cnt; i++ ) blk->hint_peers[ i ] = peers[ i ];
}

/* Discovery treap queue / pop operations for fd_repair_sched. */

/* fd_repair_blk_treap_insert queues blk into its role discovery treap
   if repairable and returns 1 if inserted, else 0. */

int
fd_repair_blk_treap_insert( fd_repair_t *     self,
                            fd_repair_blk_t * blk );

/* fd_repair_blk_treap_pop pops the lowest-slot block from the
   discovery treap for role, or NULL. */

fd_repair_blk_t *
fd_repair_blk_treap_pop( fd_repair_t * self,
                         uint          role );

/* Replay, Votor, Shred & Network metadata state transitions.
   All entry points enforce strict [root+1, root+slot_max) window bounds
   and gracefully ignore out-of-window or invalid inputs. */

/* fd_repair_root_advanced advances the finalized root and prunes slots
   and off-chain forks below it. */

void
fd_repair_root_advanced( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr );

/* fd_repair_missing_fec marks the next deliverable ancestry for
   re-delivery after Replay MISSING_FEC. */

void
fd_repair_missing_fec( fd_repair_t * self );

/* fd_repair_blk_dead marks a Replay-rejected block dead and halts
   further repair and delivery. */

void
fd_repair_blk_dead( fd_repair_t *     self,
                    ulong             slot,
                    fd_mr32_t const * blk_mr,
                    uint              latest_fec_idx );

/* fd_repair_blk_finalized records Votor finality for (slot, blk_mr),
   upgrading priority and re-emitting if needed. */

fd_repair_blk_t *
fd_repair_blk_finalized( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr,
                         long              ts );

/* fd_repair_blk_notarized records Votor notarization for
   (slot, blk_mr) and propagates priority to ancestors. */

fd_repair_blk_t *
fd_repair_blk_notarized( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr );

/* fd_repair_blk_parented links a By-ID block to its verified parent
   and FEC set count from metadata repair. */

fd_repair_blk_t *
fd_repair_blk_parented( fd_repair_t *     self,
                        ulong             slot,
                        fd_mr32_t const * blk_mr,
                        ulong             parent_slot,
                        fd_mr32_t const * parent_dmr,
                        uint              fec_set_cnt,
                        long              ts );

/* fd_repair_fec_notarized attaches a verified FEC Merkle root to a
   By-ID block and cancels conflicting eager state. */

fd_repair_fec_t *
fd_repair_fec_notarized( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr,
                         uint              fec_set_idx,
                         fd_mr_t const *   fec_mr,
                         long              ts );

/* fd_repair_shred_insert records a data shred arrival, updating
   positional FEC bitmaps and block markers. */

void
fd_repair_shred_insert( fd_repair_t *      self,
                        fd_shred_t const * shred,
                        fd_mr32_t const *  fec_mr,
                        int                is_duplicate,
                        int                is_repair,
                        long               ts );

/* fd_repair_fec_complete completes an FEC set from a shred-tile
   completion message and advances delivery. */

fd_repair_fec_t *
fd_repair_fec_complete( fd_repair_t *             self,
                        fd_fec_complete_t const * complete,
                        int                       is_leader,
                        int                       is_again,
                        long                      ts );

/* fd_repair_fec_evicted clears received shred bits for an evicted
   incomplete FEC and re-queues affected blocks. */

void
fd_repair_fec_evicted( fd_repair_t *   self,
                       ulong           slot,
                       uint            fec_set_idx,
                       fd_mr_t const * fec_mr );

/* fd_repair_slot_catchup seeds catch-up eager blocks for unknown slots
   in [root+1, slot) on unstaked nodes. */

void
fd_repair_slot_catchup( fd_repair_t * self,
                        ulong         slot );

/* fd_repair_slot_invalidated cancels the positional eager path on slot
   with the given cancellation reason. */

void
fd_repair_slot_invalidated( fd_repair_t * self,
                            ulong         slot,
                            int           reason,
                            long          ts );

/* fd_repair_slot_skipped marks slot as implicitly skipped by Votor and
   cancels any eager block on it. */

void
fd_repair_slot_skipped( fd_repair_t * self,
                        ulong         slot );

/* fd_repair_deliver_pop pops one deliverable FEC into *out_fec (1 or
   0), setting *opt_out_need_rserve on a block's first full delivery. */

int
fd_repair_deliver_pop( fd_repair_t *         self,
                       fd_repair_out_fec_t * out_fec,
                       fd_repair_blk_t **    opt_out_blk,
                       int *                 opt_out_need_rserve );

/* fd_repair_fill_rserve_blk serializes a completed block and its FEC
   Merkle roots for rserve, returning bytes written or 0. */

ulong
fd_repair_fill_rserve_blk( fd_repair_t const *     self,
                           fd_repair_blk_t const * blk,
                           fd_repair_out_blk_t *   out_blk );

/* fd_repair_compute_dmr computes the double Merkle root (block ID) of
   a completed block, returning 0 on success. */

int
fd_repair_compute_dmr( fd_repair_t const *     self,
                       fd_repair_blk_t const * blk,
                       fd_mr32_t *             out_dmr );

/* fd_repair_report_pop pops the oldest queued block report into *out
   and returns 1, or 0 if empty; drain after mutating calls. */

int
fd_repair_report_pop( fd_repair_t *        self,
                      fd_repair_report_t * out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_repair_fd_repair_h */
