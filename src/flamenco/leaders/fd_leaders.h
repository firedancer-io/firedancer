#ifndef HEADER_fd_src_flamenco_leaders_fd_leaders_h
#define HEADER_fd_src_flamenco_leaders_fd_leaders_h

/* fd_leaders provides APIs for the Solana leader schedule.

   Every slot is assigned a leader (identified by a "node identity"
   public key).  The sequence of leaders for all slots in an epoch is
   called the "leader schedule".  The main responsibility of the leader
   is to produce a block for the slot.

   The leader schedule is divided into sched_cnt rotations.  Each
   rotation spans one or more slots, such that

     slots_per_epoch = sched_cnt * slots_per_rotation

   The leader can only change between rotations.  An example leader
   schedule looks as follows (where A, B, C are node identities and each
   column is a slot, with 4 slots per rotation)

     A  A  A  A  B  B  B  B  B  B  B  B  C  C  C  C  A  A  A  A
     ^           ^           ^           ^           ^
     rotation    rotation    rotation    rotation    rotation

   The mainnet epoch duration is quite long (currently 432000 slots, for
   more information see fd_sysvar_epoch_schedule.h).  To save space, we
   store node identities in a lookup table and only store an index
   into it for each rotation. */

#include "../fd_flamenco_base.h"
#include "fd_leaders_base.h"
#include "../stakes/fd_stake_weight.h"
#include "../../ballet/wsample/fd_wsample.h"

#define FD_ULONG_MAX(  a, b ) (__builtin_choose_expr( __builtin_constant_p( a ) & __builtin_constant_p( b ),        \
                                                      ((ulong )(a))>=((ulong )(b)) ? ((ulong )(a)) : ((ulong )(b)), \
                                                      fd_ulong_max( (a), (b) ) ))

/* FD_EPOCH_LEADERS_GEO_RUN_LENGTH is the maximum number of leaders in
   a single cluster. Defined by SIMD-0675.

   N.b: SIMD-0675 originally had this value as 3, but this is being
   changed, likely to 7. This constant will be updated when SIMD-0675
   is merged. */
#define FD_EPOCH_LEADERS_GEO_RUN_LENGTH (7UL)

/* FD_EPOCH_LEADERS_GEO_SCRATCH_FOOTPRINT is the scratch space needed
   for the calculations for the geo-aware leader schedule re-ordering.

   For each validator (pub_cnt), we need:
   - its radius: sizeof(ulong)
   - its cluster - the member count plus up to RUN_LENGTH members:
     (1+RUN_LENGTH)*sizeof(uint)
   - its entry in the open clusters and eligible clusters lists:
     2*sizeof(uint) */

#define FD_EPOCH_LEADERS_GEO_SCRATCH_FOOTPRINT( pub_cnt ) \
  ((pub_cnt)*(sizeof(ulong)+(1UL+FD_EPOCH_LEADERS_GEO_RUN_LENGTH)*sizeof(uint)+2UL*sizeof(uint)))

/* FD_EPOCH_LEADERS_{ALIGN,FOOTPRINT} are compile-time-friendly versions
   of the fd_epoch_leaders_{align,footprint} functions. */

#define FD_EPOCH_LEADERS_ALIGN (64UL)
#define FD_EPOCH_LEADERS_FOOTPRINT( pub_cnt, slot_cnt )                                                     \
  ( FD_LAYOUT_FINI( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND(                                   \
    FD_LAYOUT_INIT,                                                                                         \
      alignof(fd_epoch_leaders_t), sizeof(fd_epoch_leaders_t)                            ),                 \
      alignof(uint),               (                                                                        \
        (slot_cnt+FD_EPOCH_SLOTS_PER_ROTATION-1UL)/FD_EPOCH_SLOTS_PER_ROTATION*sizeof(uint)                 \
        )                                                                                ),                 \
      32UL,                        (                                                                        \
        (slot_cnt+FD_EPOCH_SLOTS_PER_ROTATION-1UL)/FD_EPOCH_SLOTS_PER_ROTATION*32UL                         \
        )                                                                                ),                 \
      FD_EPOCH_LEADERS_ALIGN                                                             )  +               \
      FD_ULONG_ALIGN_UP( FD_ULONG_MAX( FD_ULONG_MAX( 32UL*(pub_cnt),                                        \
                                                     FD_WSAMPLE_FOOTPRINT( pub_cnt, 0 ) ),                  \
                                       FD_EPOCH_LEADERS_GEO_SCRATCH_FOOTPRINT( pub_cnt ) ), 64UL ) )

#define FD_EPOCH_SLOTS_PER_ROTATION (4UL)

/* fd_epoch_leaders_t contains the leader schedule of a Solana epoch. */

struct fd_epoch_leaders {
  /* This struct contains the schedule for epoch `epoch` which spans
     slots [slot0, slot0+slot_cnt). */
  ulong epoch;
  ulong slot0;
  ulong slot_cnt;

  /* pub is a lookup table of node public keys, one per vote-account
     stake entry, with length pub_cnt.  Node public keys may repeat. */
  fd_pubkey_t * pub;
  ulong         pub_cnt;

  /* sched contains the leader schedule in the form of indexes into
     the pub array.  For sched_cnt, refer to below. */
  uint *        sched;
  ulong         sched_cnt;

  /* vote_addr is the leader vote account address per rotation
     (sched_cnt entries).  Needed by SIMD-0232 fee collection: multiple
     vote accounts can share one node identity, so the vote address
     cannot be recovered from pub. */
  fd_pubkey_t * vote_addr;
};
typedef struct fd_epoch_leaders fd_epoch_leaders_t;

/* fd_leader_info_t is the SIMD-0558 struct returned by sol_get_leader */

struct fd_leader_info {
  fd_pubkey_t leader_identity;
  fd_pubkey_t leader_vote;
  fd_pubkey_t next_leader_identity;
  fd_pubkey_t next_leader_vote;
};
typedef struct fd_leader_info fd_leader_info_t;

FD_STATIC_ASSERT( sizeof(fd_leader_info_t)==128UL,                          "leader info size mismatch" );
FD_STATIC_ASSERT( offsetof( fd_leader_info_t, leader_identity      )== 0UL, "leader info layout mismatch" );
FD_STATIC_ASSERT( offsetof( fd_leader_info_t, leader_vote          )==32UL, "leader info layout mismatch" );
FD_STATIC_ASSERT( offsetof( fd_leader_info_t, next_leader_identity )==64UL, "leader info layout mismatch" );
FD_STATIC_ASSERT( offsetof( fd_leader_info_t, next_leader_vote     )==96UL, "leader info layout mismatch" );

FD_PROTOTYPES_BEGIN

/* fd_epoch_leaders_{align,footprint} describe the required footprint
   and alignment of the leader schedule object.  pub_cnt is the number
   of vote-account stake entries.  slot_cnt is the number of slots in
   the epoch. */

FD_FN_CONST ulong
fd_epoch_leaders_align( void );

FD_FN_CONST ulong
fd_epoch_leaders_footprint( ulong pub_cnt,
                            ulong slot_cnt );

/* fd_epoch_leaders_new formats a memory region for use as a leader
   schedule object.  shmem points to the first byte of a memory region
   with matching alignment and footprint requirements.  The leader
   schedule object will contain the leader schedule for epoch `epoch`
   which spans slots [slot0, slot0+slot_cnt).  `slot0` must be the first
   slot in the epoch, but slot_cnt can be less than the length of the
   epoch to derive only the first portion of the leader schedule.
   slot_cnt must be at most MAX_SLOTS_PER_EPOCH (FD_LOG_ERR otherwise).
   pub_cnt is the number of entries in stakes.
   `stakes` points to the first entry of pub_cnt entries of stake
   weights sorted by tuple (stake, pubkey) in descending order.

   If geo_aware is 1, the schedule is reordered so that nearby
   leaders tend to follow each other as in SIMD-0675.  Every leader
   still gets the same number of rotations, the schedule just goes
   through an extra re-ordering step at the end.  Every entry in stakes
   needs a valid location, otherwise this will FD_LOG_ERR.

   Deriving only the first portion of the leader schedule is not
   supported with the geo-aware leader schedule (geo_aware non-zero).

   Does NOT retain a read interest in stakes upon return.
   The caller is not joined to the object on return. */

void *
fd_epoch_leaders_new( void  *                  shmem,
                      ulong                    epoch,
                      ulong                    slot0,
                      ulong                    slot_cnt,
                      ulong                    pub_cnt,
                      fd_vote_stake_weight_t * stakes, /* indexed [0, pub_cnt) */
                      int                      geo_aware );

/* fd_epoch_leaders_use_geo_aware returns 1 if the leader schedule for
   schedule_epoch should be geo-aware, and 0 otherwise. */
int
fd_epoch_leaders_use_geo_aware( fd_features_t const *       features,
                                fd_epoch_schedule_t const * epoch_schedule,
                                ulong                       schedule_epoch );

/* fd_epoch_leaders_join joins the caller to the leader schedule object.
   fd_epoch_leaders_leave undoes an existing join. */

fd_epoch_leaders_t *
fd_epoch_leaders_join( void * shleaders );

void *
fd_epoch_leaders_leave( fd_epoch_leaders_t * leaders );

/* fd_epoch_leaders_delete unformats a memory region and returns owner-
   ship back to the caller. */

void *
fd_epoch_leaders_delete( void * shleaders );

/* fd_epoch_leaders_get returns a pointer to the selected public key
   given a slot.  Returns NULL if slot is not in [slot0, slot0+slot_cnt)
   given the values supplied in fd_epoch_leaders_new. */

FD_FN_PURE static inline fd_pubkey_t const *
fd_epoch_leaders_get( fd_epoch_leaders_t const * leaders,
                      ulong                      slot ) {
  if( FD_UNLIKELY( leaders==NULL ) ) return NULL;
  ulong slot_delta = slot - leaders->slot0;
  if( FD_UNLIKELY( slot      < leaders->slot0    ) ) return NULL;
  if( FD_UNLIKELY( slot_delta>=leaders->slot_cnt ) ) return NULL;
  return (fd_pubkey_t const *)( leaders->pub + leaders->sched[ slot_delta/FD_EPOCH_SLOTS_PER_ROTATION ] );
}

/* fd_epoch_leaders_get_vote returns a pointer to the vote account
   address of the leader for the given slot.  Same lookup semantics as
   fd_epoch_leaders_get. */

FD_FN_PURE static inline fd_pubkey_t const *
fd_epoch_leaders_get_vote( fd_epoch_leaders_t const * leaders,
                           ulong                      slot ) {
  if( FD_UNLIKELY( leaders==NULL ) ) return NULL;
  ulong slot_delta = slot - leaders->slot0;
  if( FD_UNLIKELY( slot      < leaders->slot0    ) ) return NULL;
  if( FD_UNLIKELY( slot_delta>=leaders->slot_cnt ) ) return NULL;
  return (fd_pubkey_t const *)( leaders->vote_addr + slot_delta/FD_EPOCH_SLOTS_PER_ROTATION );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_leaders_fd_leaders_h */
