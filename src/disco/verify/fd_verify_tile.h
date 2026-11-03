#ifndef HEADER_fd_src_disco_verify_fd_verify_tile_h
#define HEADER_fd_src_disco_verify_fd_verify_tile_h

/* The verify tile verifies that the cryptographic signatures of
   incoming transactions match the data being signed.  Transactions with
   invalid signatures are filtered out of the frag stream. */

#include "../topo/fd_topo.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/ed25519/fd_ed25519_verifier.h"
#include "../metrics/generated/fd_metrics_enums.h"

/* Signer precomputation cache entries per verify tile (gossip votes
   are signed by ~1.5k vote authorities) */
#define FD_VERIFY_ED25519_CACHE_ENT_CNT (2048UL)

extern fd_topo_run_tile_t fd_tile_verify;

/* fd_verify_in_ctx_t is a context object for each in (producer) mcache
   connected to the verify tile. */

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
} fd_verify_in_ctx_t;

/* Transactions are queued and their signatures verified batch.sig_max
   (FD_ED25519_VERIFIER_GROUP, tests may raise it to
   FD_VERIFY_BATCH_SIG_MAX) at a time from a ring of lanes, so a
   transaction's signatures may span several groups.  Transactions
   settle in arrival order.  Only a flush verifies a partial group:
   when idle, when the oldest transaction is getting old, or for an
   unparsed bundle transaction.  LANE_CNT is a multiple of the group so
   a group never wraps. */

#define FD_VERIFY_BATCH_TXN_MAX    (FD_ED25519_VERIFIER_BATCH)
#define FD_VERIFY_BATCH_SIG_MAX    (FD_ED25519_VERIFIER_BATCH)
#define FD_VERIFY_BATCH_LANE_CNT   FD_ULONG_ALIGN_UP( 2UL*FD_TXN_SIG_MAX+FD_VERIFY_BATCH_SIG_MAX-2UL, FD_VERIFY_BATCH_SIG_MAX )
#define FD_VERIFY_BATCH_MAX_AGE_NS (1000000L)

typedef struct {
  ulong chunk;       /* out chunk of the staged transaction */
  ulong realized_sz;
  ulong tsorig;
  ulong dedup_tag;   /* unused for a bundle transaction */
  ulong bundle_id;   /* 0 if not part of a bundle */
  long  enq_tick;
  ulong lane0;       /* its first lane */
  uchar sig_cnt;
  uchar out_idx;
} fd_verify_batch_txn_t;

#define FD_VERIFY_OUT_MAX (8UL)

/* fd_verify_dedup_route_ends is fd_verify_dedup_route from the 8
   payload bytes at offset 1 (head) and the last 8 (tail). */

static inline ulong
fd_verify_dedup_route_ends( ulong head,
                            ulong tail,
                            ulong seed,
                            ulong dedup_cnt ) {
  if( FD_UNLIKELY( dedup_cnt<=1UL ) ) return 0UL;
  ulong key = fd_ulong_hash( head ^ seed ) ^ tail;
  return fd_ulong_hash( key ) % dedup_cnt;
}

static inline ulong
fd_verify_dedup_route( uchar const * payload,
                       ulong         payload_sz,
                       ulong         seed,
                       ulong         dedup_cnt ) {
  if( FD_UNLIKELY( dedup_cnt<=1UL || payload_sz<17UL ) ) return 0UL;
  return fd_verify_dedup_route_ends( fd_ulong_load_8( payload+1UL ), fd_ulong_load_8( payload+payload_sz-8UL ), seed, dedup_cnt );
}

typedef struct {
  ulong chunk0;
  ulong wmark;
  ulong chunk;
} fd_verify_out_ctx_t;

typedef struct {
  fd_ed25519_verifier_t * verifier;

  /* Last bundle seen, and whether one of its members failed */
  int   bundle_failed;
  ulong bundle_id;

  struct {
    fd_verify_batch_txn_t txn[ FD_VERIFY_BATCH_TXN_MAX ];
    ulong                 txn_head;
    ulong                 txn_cnt;
    ulong                 lane_done; /* first unverified lane */
    ulong                 lane_tail; /* next lane */
    ulong                 sig_max;
    long                  max_age_ticks;

    uchar const *         msg   [ FD_VERIFY_BATCH_LANE_CNT ];
    ulong                 msg_sz[ FD_VERIFY_BATCH_LANE_CNT ];
    uchar const *         sig   [ FD_VERIFY_BATCH_LANE_CNT ];
    uchar const *         pubkey[ FD_VERIFY_BATCH_LANE_CNT ];
    int                   result[ FD_VERIFY_BATCH_LANE_CNT ];
  } batch;

  ulong round_robin_idx;
  ulong round_robin_cnt;

  ulong   tcache_depth;
  ulong   tcache_map_cnt;
  ulong * tcache_sync;
  ulong * tcache_ring;
  uint *  tcache_map;

  ulong              in_kind[ 32 ];
  fd_verify_in_ctx_t in[ 32 ];

  fd_wksp_t * out_mem;
  ulong       out_cnt;
  ulong       cur_out;
  fd_verify_out_ctx_t out[ FD_VERIFY_OUT_MAX ];

  ulong       hashmap_seed;
  ulong       dedup_route_seed;

  struct {
    ulong verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_CNT ];
  } metrics;
} fd_verify_ctx_t;

#endif /* HEADER_fd_src_disco_verify_fd_verify_tile_h */
