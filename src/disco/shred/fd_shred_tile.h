#ifndef HEADER_fd_src_disco_shred_fd_shred_tile_h
#define HEADER_fd_src_disco_shred_fd_shred_tile_h

#include "../tiles.h"
#include "fd_fec_resolver.h"
#include "fd_shred_batch.h"
#include "../../flamenco/alpenglow/fd_block_marker_serde.h"

#define FD_SHRED_STEM_BURST ( FD_SHRED_BATCH_FEC_SETS_MAX*(FD_FEC_SHRED_CNT+1UL) )
#define FD_SHRED_FIREDANCER_FEC_EXPOSURE ( FD_SHRED_BATCH_FEC_SETS_MAX )

/* Leader FEC sets wait for the sign tile in a queue of up to
   FD_SHRED_SIGN_PEND_MAX. */
#define FD_SHRED_SIGN_PEND_MAX ( 2UL*FD_SHRED_BATCH_FEC_SETS_MAX )

/* Largest shred_net frame (send_shred). */
#define FD_SHRED_NET_MTU ( sizeof(fd_ip4_udp_hdrs_t)+FD_SHRED_MAX_SZ )

/* Per-tile FEC arena: fec_exposure+FD_SHRED_SIGN_PEND_MAX full shredder
   sets, then the resolver's views and shred slab, rounded up to whole
   fd_fec_set_t units. */

FD_FN_CONST static inline ulong
fd_shred_tile_resolver_set_cnt( ulong fec_exposure,
                                ulong fec_resolver_depth ) {
  return fec_resolver_depth + 1UL + fec_exposure + 1UL;
}

FD_FN_CONST static inline ulong
fd_shred_tile_fec_arena_sz( ulong fec_exposure,
                            ulong fec_resolver_depth ) {
  return (fec_exposure+FD_SHRED_SIGN_PEND_MAX)*sizeof(fd_fec_set_t)
       + fd_ulong_align_up( fd_shred_tile_resolver_set_cnt( fec_exposure, fec_resolver_depth )*sizeof(fd_fec_view_t), 64UL )
       + fd_fec_resolver_shred_footprint( fec_resolver_depth, fec_exposure+1UL );
}

FD_FN_CONST static inline ulong
fd_shred_tile_fec_set_cnt( ulong fec_exposure,
                           ulong fec_resolver_depth ) {
  return fd_ulong_align_up( fd_shred_tile_fec_arena_sz( fec_exposure, fec_resolver_depth ), sizeof(fd_fec_set_t) )/sizeof(fd_fec_set_t);
}

/* Forward declarations */
typedef struct fd_fec_resolver fd_fec_resolver_t;
typedef struct fd_keyswitch_private fd_keyswitch_t;

/* Shred tile context structure */
typedef struct {
  fd_shredder_t      * shredder;
  fd_fec_resolver_t  * resolver;
  fd_pubkey_t          identity_key[1]; /* Just the public key */
  /* ... rest of the structure members ... */
} fd_shred_shared_ctx_t;

/* shred_out has 3 possible message types, but 8 different message sigs
   to differentiate between different data sources.  All individual
   shred messages
   SHRED_SIG_SRC_{TURBINE,LEADER,RECONSTRUCTED,REPAIR,BAD_REPAIR} have
   the same dcache type fd_shred_base_t.  Only repair/bad_repair shreds
   will populate the rnonce field.

   SHRED_SIG_FEC_{EVICTED,COMPLETE,COMPLETE_LEADER,COMPLETE_AGAIN} are
   not generated on every shred, but rather on events where a FEC set is
   completed by the fec_resolver or evicted from the fec_resolver.  In
   the case that a FEC set is completed by the 32nd shred in a FEC set,
   both a shred message and a complete message will be published.  It
   is convenient for downstream consumers to have both messages
   available.

   The last 32 LSB of sig is the data source of the message, and the
   first 32 MSB is the shred processing result. */

/* shred_base_t sigs */
#define SHRED_SIG_SRC_TURBINE         (0U) /* turbine shred */
#define SHRED_SIG_SRC_LEADER          (1U) /* shred created by leader */
#define SHRED_SIG_SRC_RECONSTRUCTED   (2U) /* reconstructed data shred */
#define SHRED_SIG_SRC_REPAIR          (3U) /* repair shred */
#define SHRED_SIG_SRC_BAD_REPAIR      (4U) /* repair shred with unverifiable nonce */

/* fec_resolver event sigs */
#define SHRED_SIG_FEC_EVICTED         (5UL) /* evicted */
#define SHRED_SIG_FEC_COMPLETE        (6UL) /* FEC set complete */
#define SHRED_SIG_FEC_COMPLETE_LEADER (7UL) /* leader FEC set complete */
#define SHRED_SIG_FEC_COMPLETE_AGAIN  (8UL) /* FEC set complete again, it was already in the store (Alpenglow only) */

/* SHRED_SIG_FUTURE has no payload: a turbine shred past the fec
   resolver's slot range, signed by its slot leader, with the slot in
   the high 32 bits of sig (Alpenglow only) */
#define SHRED_SIG_FUTURE              (9UL)

static inline ulong fd_shred_sig_future     ( ulong slot ) { return (slot<<32UL) | SHRED_SIG_FUTURE; }
static inline ulong fd_shred_sig_future_slot( ulong sig  ) { return sig>>32UL; }

/* shred processing result (first 32 bits of sig) */
#define SHRED_SIG_RESULT_COMPLETES     ( 1)
#define SHRED_SIG_RESULT_OKAY          ( 0) /* default */
#define SHRED_SIG_RESULT_DUPLICATE     (-1)
#define SHRED_SIG_RESULT_EQVOC         (-4)

FD_STATIC_ASSERT( SHRED_SIG_RESULT_COMPLETES == FD_FEC_RESOLVER_SHRED_COMPLETES, "shred sig result does not match fec_resolver result" );
FD_STATIC_ASSERT( SHRED_SIG_RESULT_OKAY      == FD_FEC_RESOLVER_SHRED_OKAY,      "shred sig result does not match fec_resolver result" );
FD_STATIC_ASSERT( SHRED_SIG_RESULT_DUPLICATE == FD_FEC_RESOLVER_SHRED_DUPLICATE, "shred sig result does not match fec_resolver result" );
FD_STATIC_ASSERT( SHRED_SIG_RESULT_EQVOC     == FD_FEC_RESOLVER_SHRED_EQUIVOC,   "shred sig result does not match fec_resolver result" );

static inline int  fd_shred_sig_res( ulong sig ) { return (int)(sig >> 32UL); }
static inline uint fd_shred_sig_src( ulong sig ) { return (uint)sig; }

/* For all individual shred messages:
   SHRED_SIG_SRC_{TURBINE,LEADER,RECONSTRUCTED,REPAIR,BAD_REPAIR} */
struct fd_shred_base {
  fd_hash_t merkle_root;
  union {
    uchar        shred_[ FD_SHRED_MAX_SZ ];
    fd_shred_t   shred;
  };
  uint      rnonce;        /* populated only for repair/bad_repair shreds */
};
typedef struct fd_shred_base fd_shred_base_t;

/* For the FEC evicted message: SHRED_SIG_FEC_EVICTED */
struct fd_fec_evicted {
  ulong slot;
  uint  fec_set_idx;
  fd_hash_t merkle_root;
};
typedef struct fd_fec_evicted fd_fec_evicted_t;


/* For an FEC complete message: SHRED_SIG_FEC_COMPLETE or SHRED_SIG_FEC_COMPLETE_LEADER */
struct fd_fec_complete {
  fd_hash_t  merkle_root;    /* placed first to match format of shred base */
  fd_shred_t last_shred_hdr; /* header of last data shred in the FEC set */
  fd_hash_t  chained_merkle_root;

  ulong turbine_shred_cnt;
  ulong repair_shred_cnt;
  ulong reconstructed_shred_cnt; /* data plus coding */

  /* Bit j set if the shred with in-type index j was received rather
     than recovered, repair_data_rcvd restricted to data shreds that
     arrived by repair.  All 0 for LEADER and AGAIN completions. */
  uint data_shred_rcvd;
  uint parity_shred_rcvd;
  uint repair_data_rcvd;

  /* Technically a block marker is an entry batch level concept, not FEC
     level concept, but the only two markers we care about (block header
     and update parent) fit easily within shred0 of the FEC set. */
  uchar is_block_header  : 1; /* whether shred0 opens with a block header, in block_marker.block_header */
  uchar is_update_parent : 1; /* whether shred0 opens with an update parent, in block_marker.update_parent */
  union {
    fd_block_header_t  block_header;
    fd_update_parent_t update_parent;
  } block_marker;
};
typedef struct fd_fec_complete fd_fec_complete_t;

union fd_shred_message {
  fd_shred_base_t   shred;
  fd_fec_evicted_t  evicted;
  fd_fec_complete_t complete;
};
typedef union fd_shred_message fd_shred_message_t;

/* shred_bat (efficient mode only) carries, batched, the shred_out
   records that the delay tolerant readers (rserve, gui) use:
   every individual shred message (SHRED_SIG_SRC_*, the raw shred
   bytes, with its FEC set's merkle root in the record) and every
   SHRED_SIG_FEC_COMPLETE{,_LEADER} (an fd_fec_complete_t), in shred_out
   order.  When rotor reads it (alpenglow) it carries every shred_out
   message, also each SHRED_SIG_FEC_COMPLETE_AGAIN, SHRED_SIG_FUTURE
   (no payload) and SHRED_SIG_FEC_EVICTED (an fd_fec_evicted_t), and a
   batch is published as soon as it holds a FEC complete, so
   completions are not delayed.  A frag has
   sig==record count and holds the records back to back, each an
   fd_shred_bat_rec_t followed by sz payload bytes padded to 8.  The
   shred tile publishes a batch when it has FD_SHRED_BAT_REC_MAX
   records or FD_SHRED_BAT_FLUSH_NS after its first record, so readers
   wake once per batch instead of once per shred. */

struct fd_shred_bat_rec {
  ulong     sig;         /* the shred_out sig */
  uint      tsorig;      /* the shred_out tsorig */
  uint      sz;          /* payload bytes */
  uint      rnonce;      /* the fd_shred_base_t rnonce, repair shreds only */
  uint      _pad;
  fd_hash_t merkle_root; /* the shred's FEC set (fd_shred_base_t), zero for a FEC complete or eviction */
};
typedef struct fd_shred_bat_rec fd_shred_bat_rec_t;

#define FD_SHRED_BAT_REC_MAX  (32UL)
#define FD_SHRED_BAT_MTU      (FD_SHRED_BAT_REC_MAX*(sizeof(fd_shred_bat_rec_t)+((FD_SHRED_MAX_SZ+7UL)&~7UL)))
#define FD_SHRED_BAT_FLUSH_NS (2L*1000L*1000L)

FD_STATIC_ASSERT( sizeof(fd_fec_complete_t)<=FD_SHRED_MAX_SZ, shred_bat_rec_sz );
FD_STATIC_ASSERT( sizeof(fd_fec_evicted_t )<=FD_SHRED_MAX_SZ, shred_bat_rec_sz );

static inline void const *
fd_shred_bat_rec_payload( fd_shred_bat_rec_t const * rec ) {
  return rec+1;
}

static inline fd_shred_bat_rec_t const *
fd_shred_bat_rec_next( fd_shred_bat_rec_t const * rec ) {
  return (fd_shred_bat_rec_t const *)( (uchar const *)(rec+1) + fd_ulong_align_up( rec->sz, 8UL ) );
}

#endif /* HEADER_fd_src_disco_shred_fd_shred_tile_h */
