#include "fd_ssload.h"
#include "../../../util/fd_util.h"
#include "../../../flamenco/runtime/fd_bank.h"
#include "../../../flamenco/runtime/fd_runtime_const.h"
#include "../../../flamenco/runtime/sysvar/fd_sysvar_epoch_schedule.h"
#include "../../../flamenco/stakes/test_stake_delegations_util.h"
#include "../../../ballet/hex/fd_hex.h"
#include <limits.h>

/* Shorthand for the common validate call pattern using the production
   capacity limits.  fd_ssload_manifest_validate rejects calls where
   the limits differ from FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS and
   FD_RUNTIME_MAX_STAKE_ACCOUNTS. */
#define VALIDATE_MANIFEST(m) fd_ssload_manifest_validate( (m), FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKE_ACCOUNTS )

/* Set up the minimum valid manifest state so that all validation
   stages can be reached.  Adds 1 blockhash with hash_index=0 and
   sets valid epoch schedule params.
   With defaults (slot=0, warmup=0, first_normal_epoch=0,
   first_normal_slot=0): epoch=0, leader_schedule_epoch=1,
   epoch_stakes_base=0, t_1_idx=1 (valid). */
static void
setup_valid_manifest_base( fd_snapshot_manifest_t * manifest ) {
  manifest->ticks_per_slot = 64UL;
  manifest->blockhashes_len = 1UL;
  manifest->blockhashes[0].hash_index = 0UL;
  manifest->epoch_schedule_params.slots_per_epoch             = 432000UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = 432000UL;
}

static void
test_ticks_per_slot( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing ticks_per_slot" ));

  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  manifest->ticks_per_slot = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_valid_base_manifest( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing valid base manifest" ));
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );

  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_capacity_mismatch( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing capacity mismatch" ));

  /* Mismatched max_vote_accounts. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  FD_TEST( fd_ssload_manifest_validate( manifest, 100UL, FD_RUNTIME_MAX_STAKE_ACCOUNTS )==-1 );

  /* Mismatched max_stake_accounts. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  FD_TEST( fd_ssload_manifest_validate( manifest, FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, 0UL )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_epoch_schedule( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing epoch schedule" ));

  /* Exactly min slots_per_epoch. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = FD_EPOCH_LEN_MIN;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = FD_EPOCH_LEN_MIN;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Zero slots_per_epoch. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Below min slots_per_epoch. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch = FD_EPOCH_LEN_MIN - 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* slots_per_epoch too large with warmup (would cause 1UL<<64 UB in
     fd_epoch_schedule_derive without the upper-bound guard). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = (1UL<<63) + 1UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = (1UL<<63) + 1UL;
  manifest->epoch_schedule_params.warmup                      = 1;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* slots_per_epoch exactly at 2^63 with warmup (valid, no UB). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = 1UL<<63;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = 1UL<<63;
  manifest->epoch_schedule_params.warmup                      = 1;
  fd_epoch_schedule_t huge_derived;
  FD_TEST( fd_epoch_schedule_derive( &huge_derived, 1UL<<63, 1UL<<63, 1 ) );
  manifest->epoch_schedule_params.first_normal_epoch = huge_derived.first_normal_epoch;
  manifest->epoch_schedule_params.first_normal_slot  = huge_derived.first_normal_slot;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Exactly max slots_per_epoch. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = FD_RUNTIME_SLOTS_PER_EPOCH;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = FD_RUNTIME_SLOTS_PER_EPOCH;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Above max slots_per_epoch. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = FD_RUNTIME_SLOTS_PER_EPOCH + 32UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = FD_RUNTIME_SLOTS_PER_EPOCH + 32UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Invalid warmup. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.warmup = 2;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Invalid first_normal_epoch/slot rejected (warmup=0). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.warmup             = 0;
  manifest->epoch_schedule_params.first_normal_epoch = ULONG_MAX;
  manifest->epoch_schedule_params.first_normal_slot  = ULONG_MAX;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Invalid first_normal_epoch/slot rejected (warmup=1). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.warmup             = 1;
  manifest->epoch_schedule_params.first_normal_epoch = 0UL;
  manifest->epoch_schedule_params.first_normal_slot  = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Invalid first_normal_epoch rejected by consistency check
     (derived first_normal_epoch=0 does not match ULONG_MAX). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.first_normal_epoch = ULONG_MAX;
  manifest->epoch_schedule_params.first_normal_slot  = 0UL;
  manifest->slot = 432000UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Correct derived first_normal values accepted (warmup=0). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.warmup             = 0;
  manifest->epoch_schedule_params.first_normal_epoch = 0UL;
  manifest->epoch_schedule_params.first_normal_slot  = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Correct derived first_normal values accepted (warmup=1). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.warmup = 1;
  fd_epoch_schedule_t expected;
  FD_TEST( fd_epoch_schedule_derive( &expected,
                                     manifest->epoch_schedule_params.slots_per_epoch,
                                     manifest->epoch_schedule_params.leader_schedule_slot_offset,
                                     1 ) );
  manifest->epoch_schedule_params.first_normal_epoch = expected.first_normal_epoch;
  manifest->epoch_schedule_params.first_normal_slot  = expected.first_normal_slot;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Valid warmup-region slot (slot < first_normal_slot).  Exercises
     the warmup branch of epoch stakes index validation. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = 64UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = 64UL;
  manifest->epoch_schedule_params.warmup                      = 1;
  fd_epoch_schedule_t warmup_derived;
  FD_TEST( fd_epoch_schedule_derive( &warmup_derived, 64UL, 64UL, 1 ) );
  manifest->epoch_schedule_params.first_normal_epoch = warmup_derived.first_normal_epoch;
  manifest->epoch_schedule_params.first_normal_slot  = warmup_derived.first_normal_slot;
  manifest->slot = 16UL; /* 16 < first_normal_slot(32), enters warmup branch */
  manifest->blockhashes_len = 1UL;
  manifest->blockhashes[0].hash_index = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* leader_schedule_slot_offset overflow. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->slot = 432000UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = ULONG_MAX;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Large leader_schedule_slot_offset without addition overflow
     but t_1_idx exceeds FD_RUNTIME_MANIFEST_EPOCH_STAKES_LEN. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = 64UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = ULONG_MAX - 32UL;
  manifest->epoch_schedule_params.warmup                      = 1;
  manifest->slot = 32UL;
  fd_epoch_schedule_t derived;
  FD_TEST( fd_epoch_schedule_derive( &derived, 64UL, ULONG_MAX - 32UL, 1 ) );
  manifest->epoch_schedule_params.first_normal_epoch = derived.first_normal_epoch;
  manifest->epoch_schedule_params.first_normal_slot  = derived.first_normal_slot;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Epoch stakes index out of range. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.slots_per_epoch             = 432000UL;
  manifest->epoch_schedule_params.leader_schedule_slot_offset = 432000UL * 5UL;
  manifest->slot = 432000UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_blockhash_queue( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing blockhash queue" ));

  /* Valid sorted blockhashes. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 3UL;
  for( ulong i=0UL; i<3UL; i++ ) {
    manifest->blockhashes[i].hash_index = i;
    FD_STORE( ulong, manifest->blockhashes[i].hash, i+1UL );
  }
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Valid unsorted blockhashes. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 3UL;
  manifest->blockhashes[0].hash_index = 2UL; FD_STORE( ulong, manifest->blockhashes[0].hash, 3UL );
  manifest->blockhashes[1].hash_index = 0UL; FD_STORE( ulong, manifest->blockhashes[1].hash, 1UL );
  manifest->blockhashes[2].hash_index = 1UL; FD_STORE( ulong, manifest->blockhashes[2].hash, 2UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Empty blockhashes. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Count exceeds max. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = FD_BLOCKHASHES_MAX + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Count exactly at max. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = FD_BLOCKHASHES_MAX;
  for( ulong i=0UL; i<FD_BLOCKHASHES_MAX; i++ ) {
    manifest->blockhashes[i].hash_index = i;
    FD_STORE( ulong, manifest->blockhashes[i].hash, i+1UL );
  }
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Gap in sequence (valid: Agave drops the older index when a
     blockhash is registered twice). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 3UL;
  manifest->blockhashes[0].hash_index = 0UL; FD_STORE( ulong, manifest->blockhashes[0].hash, 1UL );
  manifest->blockhashes[1].hash_index = 1UL; FD_STORE( ulong, manifest->blockhashes[1].hash, 2UL );
  manifest->blockhashes[2].hash_index = 3UL; FD_STORE( ulong, manifest->blockhashes[2].hash, 3UL ); /* gap at 2 */
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Span past 301 is valid: Agave's purge is lazy, so with holes the
     oldest entries linger (300 live entries over 302 indices is the
     shape every other block after a create-snapshot restart). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 300UL;
  for( ulong i=0UL; i<300UL; i++ ) {
    manifest->blockhashes[i].hash_index = i<299UL ? i : 301UL;
    FD_STORE( ulong, manifest->blockhashes[i].hash, i+1UL );
  }
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Entries store their own hash_index, so the index range is not
     bounded by the queue's capacity: any distinct indices are valid. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 2UL;
  manifest->blockhashes[0].hash_index = 0UL;       FD_STORE( ulong, manifest->blockhashes[0].hash, 1UL );
  manifest->blockhashes[1].hash_index = 1000000UL; FD_STORE( ulong, manifest->blockhashes[1].hash, 2UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Duplicate index. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 3UL;
  manifest->blockhashes[0].hash_index = 0UL; FD_STORE( ulong, manifest->blockhashes[0].hash, 1UL );
  manifest->blockhashes[1].hash_index = 1UL; FD_STORE( ulong, manifest->blockhashes[1].hash, 2UL );
  manifest->blockhashes[2].hash_index = 1UL; FD_STORE( ulong, manifest->blockhashes[2].hash, 3UL ); /* duplicate index */
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Duplicate hash with distinct indices. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 3UL;
  manifest->blockhashes[0].hash_index = 0UL; FD_STORE( ulong, manifest->blockhashes[0].hash, 1UL );
  manifest->blockhashes[1].hash_index = 1UL; FD_STORE( ulong, manifest->blockhashes[1].hash, 2UL );
  manifest->blockhashes[2].hash_index = 2UL; FD_STORE( ulong, manifest->blockhashes[2].hash, 1UL ); /* duplicate hash */
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Sequence wraparound (hash_index reaches ULONG_MAX). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 2UL;
  manifest->blockhashes[0].hash_index = ULONG_MAX - 1UL;
  manifest->blockhashes[1].hash_index = ULONG_MAX;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Leave room for one insertion after restore. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 1UL;
  manifest->blockhashes[0].hash_index = ULONG_MAX - 2UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  manifest->blockhashes[0].hash_index = ULONG_MAX - 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Single blockhash with hash_index=ULONG_MAX (wraparound). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 1UL;
  manifest->blockhashes[0].hash_index = ULONG_MAX;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_hard_forks( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing hard forks" ));

  /* Exactly at max. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->hard_fork_cnt = FD_HARD_FORKS_MAX;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Exceeds max. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->hard_fork_cnt = FD_HARD_FORKS_MAX + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_vote_accounts( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing vote accounts" ));

  /* Historical pre-VAT epoch stakes still obey the runtime VAT bound. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->slot = manifest->epoch_schedule_params.slots_per_epoch;
  manifest->epoch_stakes[0].vote_stakes_len = FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* T-1 epoch stakes exceed the VAT bound. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[1].vote_stakes_len = FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* T-2 epoch stakes exceed the VAT bound. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* epoch_stakes epoch_credits_history_len exceeds max. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = FD_EPOCH_CREDITS_MAX + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_epoch_credits_downcasting( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing epoch credits downcasting" ));

  /* Valid epoch credits with an epoch gap (epoch_stakes path). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 2UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = 100UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].epoch        = 3UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].credits      = 200UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].prev_credits = 100UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Epoch at USHORT_MAX boundary (epoch_stakes path). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = (ulong)USHORT_MAX;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = 100UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Credits delta at UINT_MAX boundary (epoch_stakes path). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = (ulong)UINT_MAX;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Epoch exceeds USHORT_MAX (epoch_stakes path). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = (ulong)USHORT_MAX + 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = 100UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Credits delta exceeds UINT_MAX (epoch_stakes path).  Alpenglow
     accumulates reward lamports here, so this is ordinary data. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = (ulong)UINT_MAX + 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Prev credits break the chain and exceed the final credits
     (epoch_stakes path). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 2UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = 100UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].epoch        = 2UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].credits      = 200UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].prev_credits = (ulong)UINT_MAX + 1UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Discontinuous credits (epoch_stakes path). */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = 2UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].epoch        = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].credits      = 100UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[0].prev_credits = 0UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].epoch        = 2UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].credits      = 200UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].prev_credits = 101UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Duplicate epoch (epoch_stakes path).  Legal: the two entries either
     side of an Alpenglow migration marker both carry the migration
     epoch, so epochs are only required to be non-decreasing. */
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].epoch        = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].prev_credits = 100UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Descending epoch (epoch_stakes path). */
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].epoch = 0UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Initial credits exceed final credits while continuity holds
     (epoch_stakes path). */
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].epoch   = 2UL;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[1].credits = 99UL;
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

/* SIMD-0326: Agave splices AG_MIGRATION_EPOCH_CREDIT into a migrating
   vote account's epoch credits.  It is a delimiter, not a credits
   record, so the surrounding entries chain across it. */

static void
set_epoch_credit( fd_snapshot_manifest_t * manifest,
                  ulong                    k,
                  ulong                    epoch,
                  ulong                    credits,
                  ulong                    prev_credits ) {
  epoch_credits_t * epc = &manifest->epoch_stakes[0].vote_stakes[0].epoch_credits[k];
  epc->epoch        = epoch;
  epc->credits      = credits;
  epc->prev_credits = prev_credits;
}

static void
setup_migration_marker_case( fd_snapshot_manifest_t * manifest,
                             ulong                    history_len ) {
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].vote_stakes[0].epoch_credits_history_len = history_len;
}

static void
test_epoch_credits_migration_marker( fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing alpenglow migration marker in epoch credits" ));

  /* Marker mid-history.  The post-marker entry repeats the migration
     epoch and chains back to the last tower-era entry, then jumps to
     lamport scale. */
  setup_migration_marker_case( manifest, 4UL );
  set_epoch_credit( manifest, 0UL, 5UL, 3184235UL, 2360133UL );
  set_epoch_credit( manifest, 1UL, 6UL, 3260485UL, 3184235UL );
  set_epoch_credit( manifest, 2UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  set_epoch_credit( manifest, 3UL, 6UL, 216746563450UL, 3260485UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Marker at index 0: nothing precedes it, so the following entry may
     start from any base. */
  setup_migration_marker_case( manifest, 2UL );
  set_epoch_credit( manifest, 0UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  set_epoch_credit( manifest, 1UL, 6UL, 9013356638607UL, 8892273541624UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Marker as the only entry. */
  setup_migration_marker_case( manifest, 1UL );
  set_epoch_credit( manifest, 0UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );

  /* Agave never pushes a second marker. */
  setup_migration_marker_case( manifest, 3UL );
  set_epoch_credit( manifest, 0UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  set_epoch_credit( manifest, 1UL, 6UL, 100UL, 0UL );
  set_epoch_credit( manifest, 2UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* The chain must still hold across the marker. */
  setup_migration_marker_case( manifest, 3UL );
  set_epoch_credit( manifest, 0UL, 5UL, 100UL, 0UL );
  set_epoch_credit( manifest, 1UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  set_epoch_credit( manifest, 2UL, 6UL, 300UL, 101UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* Epochs must still be non-decreasing across the marker. */
  setup_migration_marker_case( manifest, 3UL );
  set_epoch_credit( manifest, 0UL, 5UL, 100UL, 0UL );
  set_epoch_credit( manifest, 1UL, ULONG_MAX, ULONG_MAX, ULONG_MAX );
  set_epoch_credit( manifest, 2UL, 4UL, 300UL, 100UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  /* A near miss on the sentinel is not a marker, it is corruption. */
  setup_migration_marker_case( manifest, 2UL );
  set_epoch_credit( manifest, 0UL, 5UL, 100UL, 0UL );
  set_epoch_credit( manifest, 1UL, ULONG_MAX, ULONG_MAX, 100UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==-1 );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_recover_blockhash_queue_gap( fd_wksp_t * wksp, fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing recover with a gap in the blockhash queue" ));

  ulong max_banks = 16UL;
  ulong max_stake          = 64UL;
  ulong max_disk_records   = 1024UL;
  ulong max_vote           = 64UL;
  ulong seed               = 7UL;

  ulong banks_footprint = fd_banks_footprint( max_banks,
                                              8UL,
                                              max_stake, max_stake, max_vote );
  void * banks_mem = fd_wksp_alloc_laddr( wksp, fd_banks_align(),
                                          banks_footprint, 3UL );
  FD_TEST( banks_mem );

  fd_banks_t * banks = fd_banks_join( fd_banks_new( banks_mem, FD_STAKE_DELEGATIONS_FD, max_banks,
                                                    8UL,
                                                    max_stake, max_stake, max_disk_records, max_vote,
                                                    0UL /* max_cost_per_block */, seed ) );
  FD_TEST( banks );

  fd_bank_t * bank = fd_banks_init_bank( banks );
  FD_TEST( bank );

  /* Model the shape agave-ledger-tool create-snapshot produces: the
     synthetic child block re-registers the parent's blockhash, so the
     parent's hash_index disappears from the ages and the hash shows up
     once, at the newest index.  Indices 100,101,102 present, 103
     missing, 104 present (the duplicate carries index 104). */

  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 4UL;
  ulong const idxs[4] = { 100UL, 101UL, 102UL, 104UL };
  for( ulong i=0UL; i<4UL; i++ ) {
    manifest->blockhashes[i].hash_index = idxs[i];
    manifest->blockhashes[i].lamports_per_signature = 5000UL+idxs[i];
    fd_memset( manifest->blockhashes[i].hash, (int)(0x10+idxs[i]), 32 );
  }
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );

  fd_blockhash_queues_t * bhqs = fd_bank_blockhash_queues( bank );
  fd_blockhashes_t const * bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq );

  /* Four entries; index 103 is skipped and takes no space. */
  FD_TEST( fd_blockhash_deq_cnt( bhq->d.deque )==4UL );
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_blockhash_info_t const * info = fd_blockhash_deq_peek_index_const( bhq->d.deque, i );
    FD_TEST( info->hash_index==idxs[ i ] );               /* ascending, absolute */
    FD_TEST( info->lamports_per_signature==5000UL+idxs[ i ] );
  }

  /* The newest hash is the one at index 104. */
  fd_hash_t const * last = fd_blockhashes_peek_last_hash( bhq );
  FD_TEST( last && last->uc[0]==(uchar)(0x10+104) );

  /* Ages are measured by hash_index distance, skipped indices included. */
  fd_hash_t h; fd_memset( h.uc, 0x10+104, 32 ); FD_TEST( fd_blockhashes_check_age( bhq, &h, 0UL )==1 );
  fd_memset( h.uc, 0x10+102, 32 ); FD_TEST( fd_blockhashes_check_age( bhq, &h, 1UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 2UL )==1 );
  fd_memset( h.uc, 0x10+100, 32 ); FD_TEST( fd_blockhashes_check_age( bhq, &h, 3UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 4UL )==1 );

  /* A hash that was never registered is not found. */
  fd_memset( h.uc, 0x10+103, 32 ); FD_TEST( fd_blockhashes_check_age( bhq, &h, 300UL )==0 );
  fd_blockhash_queues_query_fini( bhqs );

  /* The runtime continues from the newest index, like Agave's
     last_hash_index+1, so later ages line up with Agave's. */
  fd_hash_t nh; fd_memset( nh.uc, 0x77, 32 );
  fd_blockhash_queues_insert( bhqs, bank->blockhash_queues_fork_id, &nh, 0UL );
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhashes_peek_last( bhq )->hash_index==105UL );
  fd_memset( h.uc, 0x10+100, 32 ); FD_TEST( fd_blockhashes_check_age( bhq, &h, 4UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 5UL )==1 );
  ulong cur_cnt = fd_blockhash_deq_cnt( bhq->d.deque );
  fd_blockhash_queues_query_fini( bhqs );

  /* Push unique hashes until FD_BLOCKHASHES_MAX entries are present,
     then three more so the head evicts the entries at 100, 101 and 102.
     Eviction is by entry count, and every survivor keeps its age. */
  ulong pushes = 0UL;
  while( cur_cnt+pushes<FD_BLOCKHASHES_MAX ) {
    fd_hash_t u; fd_memset( u.uc, 0, 32 ); u.ul[0] = 0xF000UL+pushes;
    fd_blockhash_queues_insert( bhqs, bank->blockhash_queues_fork_id, &u, 0UL );
    pushes++;
  }
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_hash_t u; fd_memset( u.uc, 0, 32 ); u.ul[0] = 0xF000UL+pushes+i;
    fd_blockhash_queues_insert( bhqs, bank->blockhash_queues_fork_id, &u, 0UL );
  }
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==FD_BLOCKHASHES_MAX );
  fd_memset( h.uc, 0x10+104, 32 );
  ulong age_104 = fd_blockhash_deq_peek_tail_const( bhq->d.deque )->hash_index - 104UL;
  FD_TEST( fd_blockhashes_check_age( bhq, &h, age_104     )==1 ); /* the oldest entry, at its exact age */
  FD_TEST( fd_blockhashes_check_age( bhq, &h, age_104-1UL )==0 );
  fd_memset( h.uc, 0x10+102, 32 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, ULONG_MAX )==0 ); /* genuinely evicted */
  fd_blockhash_queues_query_fini( bhqs );

  /* pop_new: with indices skipped right below the newest entry (201
     and 202 missing), popping the newest leaves 200 as the tail, and
     ages are measured from 200. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 2UL;
  ulong const idxs2[2] = { 200UL, 203UL };
  for( ulong i=0UL; i<2UL; i++ ) {
    manifest->blockhashes[i].hash_index = idxs2[i];
    fd_memset( manifest->blockhashes[i].hash, (int)(0x20+i), 32 );
  }
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==2UL );
  fd_blockhashes_t local_bhq = *bhq;
  fd_blockhash_queues_query_fini( bhqs );

  fd_blockhashes_pop_new( &local_bhq );
  FD_TEST( fd_blockhash_deq_cnt( local_bhq.d.deque )==1UL );
  fd_hash_t const * tail = fd_blockhashes_peek_last_hash( &local_bhq );
  FD_TEST( tail && tail->uc[0]==(uchar)0x20 );
  fd_memset( h.uc, 0x20, 32 ); FD_TEST( fd_blockhashes_check_age( &local_bhq, &h, 0UL )==1 );
  fd_memset( h.uc, 0x21, 32 ); FD_TEST( fd_blockhashes_check_age( &local_bhq, &h, ULONG_MAX )==0 );

  /* Popping the last entry empties the queue. */
  fd_blockhashes_pop_new( &local_bhq );
  FD_TEST( fd_blockhash_deq_empty( local_bhq.d.deque ) );
  FD_TEST( !fd_blockhashes_peek_last_hash( &local_bhq ) );

  /* The shape of the alpen-net restart snapshot at slot 2580606: 299
     entries over hash_index 2417617..2417917 with 2417915 and 2417916
     skipped.  Every entry keeps its absolute index, the tail is
     2417917, and the next registration continues at 2417918, which is
     what Agave's last_hash_index+1 produces. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  /* Listed newest first, as Agave's HashMap may order them, so
     recovery has to sort. */
  manifest->blockhashes_len = 0UL;
  for( ulong hi=2417917UL; hi>=2417617UL; hi-- ) {
    if( hi==2417915UL || hi==2417916UL ) continue;
    fd_snapshot_manifest_blockhash_t * e = &manifest->blockhashes[ manifest->blockhashes_len++ ];
    e->hash_index = hi;
    fd_memset( e->hash, 0, 32 );
    FD_STORE( ulong, e->hash, hi );
  }
  FD_TEST( manifest->blockhashes_len==299UL );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==299UL );
  for( ulong i=1UL; i<299UL; i++ ) { /* ascending, and each entry's hash still matches its index */
    fd_blockhash_info_t const * prev = fd_blockhash_deq_peek_index_const( bhq->d.deque, i-1UL );
    fd_blockhash_info_t const * cur  = fd_blockhash_deq_peek_index_const( bhq->d.deque, i     );
    FD_TEST( prev->hash_index<cur->hash_index );
    FD_TEST( FD_LOAD( ulong, cur->hash.uc )==cur->hash_index );
  }
  FD_TEST( fd_blockhash_deq_peek_tail_const( bhq->d.deque )->hash_index==2417917UL );
  fd_memset( h.uc, 0, 32 ); FD_STORE( ulong, h.uc, 2417914UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 3UL )==1 );  /* age counts the two skipped indices */
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 2UL )==0 );
  fd_memset( h.uc, 0, 32 ); FD_STORE( ulong, h.uc, 2417617UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 300UL )==1 ); /* oldest entry, at age 300 */
  fd_blockhash_queues_query_fini( bhqs );
  fd_hash_t next; fd_memset( next.uc, 0xEE, 32 );
  fd_blockhash_queues_insert( bhqs, bank->blockhash_queues_fork_id, &next, 0UL );
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhashes_peek_last( bhq )->hash_index==2417918UL );
  fd_blockhash_queues_query_fini( bhqs );

  /* A full FD_BLOCKHASHES_MAX queue recovers in order into the
     non-pow2 deque, then pushes wrap the array and evict by count. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 0UL;
  for( ulong hi=5300UL; hi>=5000UL; hi-- ) {
    fd_snapshot_manifest_blockhash_t * e = &manifest->blockhashes[ manifest->blockhashes_len++ ];
    e->hash_index = hi;
    fd_memset( e->hash, 0, 32 );
    FD_STORE( ulong, e->hash, hi );
  }
  FD_TEST( manifest->blockhashes_len==FD_BLOCKHASHES_MAX );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhash_deq_full( bhq->d.deque ) );
  for( ulong i=0UL; i<FD_BLOCKHASHES_MAX; i++ ) {
    FD_TEST( fd_blockhash_deq_peek_index_const( bhq->d.deque, i )->hash_index==5000UL+i );
  }
  fd_memset( h.uc, 0, 32 ); FD_STORE( ulong, h.uc, 5000UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 300UL )==1 );
  fd_blockhashes_t full_bhq = *bhq;
  fd_blockhash_queues_query_fini( bhqs );
  for( ulong i=0UL; i<2UL*FD_BLOCKHASHES_MAX+7UL; i++ ) {
    fd_hash_t u; fd_memset( u.uc, 0, 32 ); FD_STORE( ulong, u.uc, 5301UL+i );
    FD_TEST( fd_blockhashes_push_new( &full_bhq, &u )->hash_index==5301UL+i );
    FD_TEST( fd_blockhash_deq_full( full_bhq.d.deque ) );
    ulong tail = 5301UL+i;
    for( ulong age=0UL; age<FD_BLOCKHASHES_MAX; age++ ) {
      fd_memset( h.uc, 0, 32 ); FD_STORE( ulong, h.uc, tail-age );
      FD_TEST( fd_blockhashes_check_age( &full_bhq, &h, age )==1 );
      FD_TEST( fd_blockhash_deq_peek_index_const( full_bhq.d.deque, FD_BLOCKHASHES_MAX-1UL-age )->hash_index==tail-age );
    }
    fd_memset( h.uc, 0, 32 ); FD_STORE( ulong, h.uc, tail-FD_BLOCKHASHES_MAX );
    FD_TEST( fd_blockhashes_check_age( &full_bhq, &h, ULONG_MAX )==0 );
  }

  /* A wide index range is loaded without regard to capacity. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->blockhashes_len = 2UL;
  manifest->blockhashes[0].hash_index = 7UL;
  manifest->blockhashes[1].hash_index = 7UL+100000UL;
  fd_memset( manifest->blockhashes[0].hash, 0x41, 32 );
  fd_memset( manifest->blockhashes[1].hash, 0x42, 32 );
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  bhq = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==2UL );
  fd_memset( h.uc, 0x41, 32 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 100000UL     )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h, 100000UL-1UL )==0 );
  fd_blockhash_queues_query_fini( bhqs );

  fd_wksp_free_laddr( banks_mem );

  FD_LOG_NOTICE(( "... pass" ));
}

static void
test_recover_preserves_snapin_stake_delegations( fd_wksp_t * wksp, fd_snapshot_manifest_t * manifest ) {
  FD_LOG_NOTICE(( "testing recover preserves snapin stake delegations" ));

  /* Set up a tiny-capacity fd_banks_t.  Call fd_ssload_recover_apply
     directly (bypassing fd_ssload_recover_validate) because the
     validate step requires production-sized capacities outside the
     scope of this test. */

  ulong max_banks = 16UL;
  ulong max_stake          = 64UL;
  ulong max_disk_records   = 1024UL;
  ulong max_vote           = 64UL;
  ulong seed               = 42UL;

  ulong banks_footprint = fd_banks_footprint( max_banks,
                                              8UL,
                                              max_stake, max_stake, max_vote );
  void * banks_mem = fd_wksp_alloc_laddr( wksp, fd_banks_align(),
                                          banks_footprint, 2UL );
  FD_TEST( banks_mem );

  fd_banks_t * banks = fd_banks_join( fd_banks_new( banks_mem, FD_STAKE_DELEGATIONS_FD, max_banks,
                                                    8UL,
                                                    max_stake, max_stake, max_disk_records, max_vote,
                                                    0UL /* max_cost_per_block */, seed ) );
  FD_TEST( banks );

  fd_bank_t * bank = fd_banks_init_bank( banks );
  FD_TEST( bank );

  /* snapin has already populated the root cache directly from account
     data by the time ssload applies either manifest. */
  uchar pubkey_s[32]; fd_memset( pubkey_s, 0x99, 32 );
  uchar vote_s[32];   fd_memset( vote_s,   0x91, 32 );
  fd_stake_delegations_t * sd = fd_banks_stake_delegations_root_query( banks );
  fd_stake_delegations_root_update( sd,
                                    (fd_pubkey_t *)pubkey_s,
                                    (fd_pubkey_t *)vote_s,
                                    9000UL,
                                    0UL,
                                    ULONG_MAX,
                                    123UL,
                                    456UL,
                                    197U );

  /* Manifest A: one vote stake (pubkey_X).  With slot=0, epoch=0,
     leader_schedule_epoch=1,
     epoch_stakes_base=0, t_1_idx=1. */

  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->accdb_fork_id    = 37U;
  manifest->txncache_fork_id = 38U;

  uchar pubkey_x[32]; fd_memset( pubkey_x, 0xBB, 32 );
  uchar ident_x[32];  fd_memset( ident_x,  0xB1, 32 );
  manifest->epoch_stakes[1].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].vote,     pubkey_x, 32 );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity, ident_x,  32 );
  manifest->epoch_stakes[1].vote_stakes[0].stake      = 5000UL;
  manifest->epoch_stakes[1].vote_stakes[0].commission = 10;
  manifest->epoch_stakes[1].vote_stakes[0].has_identity_bls = 1;
  fd_memset( manifest->epoch_stakes[1].vote_stakes[0].identity_bls, 0xB2, sizeof(manifest->epoch_stakes[1].vote_stakes[0].identity_bls) );
  manifest->epoch_stakes[1].vote_stakes[0].location   = (fd_validator_location_t){ 4051542, 618526, 4870645 };
  manifest->epoch_stakes[1].total_stake               = 5000UL;

  uchar pubkey_t2[32]; fd_memset( pubkey_t2, 0xC0, 32 );
  uchar ident_t2[32];  fd_memset( ident_t2,  0xC1, 32 );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].vote,     pubkey_t2, 32 );
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].identity, ident_t2,  32 );
  manifest->epoch_stakes[0].vote_stakes[0].stake      = 3000UL;
  manifest->epoch_stakes[0].vote_stakes[0].commission = 10;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  fd_memset( manifest->epoch_stakes[0].vote_stakes[0].identity_bls, 0xC2, sizeof(manifest->epoch_stakes[0].vote_stakes[0].identity_bls) );
  manifest->epoch_stakes[0].vote_stakes[0].location   = (fd_validator_location_t){ -3955214, 3355452, 3699409 };
  manifest->epoch_stakes[0].total_stake               = 3000UL;

  /* First apply: simulate initial full snapshot load. */
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  FD_TEST( bank->accdb_fork_id.val==37U );
  FD_TEST( bank->parent_accdb_fork_id.val==37U );
  FD_TEST( bank->txncache_fork_id.val==38U );

  /* ssload must leave the cache populated by snapin untouched. */
  FD_TEST( test_stake_delegations_contains( sd, (fd_pubkey_t *)pubkey_s ) );
  FD_TEST( test_stake_delegations_base_cnt( sd )==1UL );

  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  FD_TEST( fd_vote_stakes_cnt_t_1( vote_stakes, bank->vote_stakes_fork_id )==1UL );
  fd_vote_stakes_ele_t q[1];
  FD_TEST( fd_vote_stakes_query_t_1( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_x, q ) );
  FD_TEST( q->stake==5000UL );
  FD_TEST( q->location.x==4051542 && q->location.y==618526 && q->location.z==4870645 );
  FD_TEST( fd_vote_stakes_query_t_2( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_t2, q ) );
  FD_TEST( q->location.x==-3955214 && q->location.y==3355452 && q->location.z==3699409 );

  /* Manifest B: different vote stake (pubkey_Y). */

  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->accdb_fork_id    = 39U;
  manifest->txncache_fork_id = 40U;

  uchar pubkey_y[32]; fd_memset( pubkey_y, 0xDD, 32 );
  uchar ident_y[32];  fd_memset( ident_y,  0xD1, 32 );
  manifest->epoch_stakes[1].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].vote,     pubkey_y, 32 );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity, ident_y,  32 );
  manifest->epoch_stakes[1].vote_stakes[0].stake      = 7000UL;
  manifest->epoch_stakes[1].vote_stakes[0].commission = 5;
  manifest->epoch_stakes[1].vote_stakes[0].has_identity_bls = 1;
  fd_memset( manifest->epoch_stakes[1].vote_stakes[0].identity_bls, 0xD2, sizeof(manifest->epoch_stakes[1].vote_stakes[0].identity_bls) );
  manifest->epoch_stakes[1].total_stake               = 7000UL;

  /* A second manifest apply must also leave snapin's cache untouched. */
  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  FD_TEST( bank->accdb_fork_id.val==39U );
  FD_TEST( bank->parent_accdb_fork_id.val==39U );
  FD_TEST( bank->txncache_fork_id.val==40U );

  /* snapin's delegation remains present. */
  FD_TEST( test_stake_delegations_contains( sd, (fd_pubkey_t *)pubkey_s ) );
  FD_TEST( test_stake_delegations_base_cnt( sd )==1UL );

  /* Top votes: pubkey_X must have been removed, pubkey_Y must be
     present, exactly 1 entry (not 2). */
  FD_TEST( fd_vote_stakes_cnt_t_1( vote_stakes, bank->vote_stakes_fork_id )==1UL );
  FD_TEST( !fd_vote_stakes_query_t_1( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_x, NULL ) );
  FD_TEST(  fd_vote_stakes_query_t_1( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_y, q ) );
  FD_TEST( q->stake==7000UL );

  /* Manifest C: an epoch-2 snapshot carrying only E-1..E+1, as
     snapshots did before E-3..E+1 were loaded, with a T-3 vote stake
     that is not present in T-1.  With slot=2*slots_per_epoch, epoch=2,
     leader_schedule_epoch=3, epoch_stakes_base=0, t_1_idx=3; E-2 is
     absent and stays non-resident. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->slot = 2UL*manifest->epoch_schedule_params.slots_per_epoch;

  manifest->epoch_stakes[3].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].vote,     pubkey_x, 32UL );
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].identity, ident_x,  32UL );
  manifest->epoch_stakes[3].vote_stakes[0].stake      = 5000UL;
  manifest->epoch_stakes[3].vote_stakes[0].commission = 10U;
  manifest->epoch_stakes[3].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[3].vote_stakes[0].commission_block_bps      = 1111U;
  manifest->epoch_stakes[3].vote_stakes[0].pending_delegator_rewards = 11UL;

  uchar valid_bls[2][ FD_BLS_PUBKEY_COMPRESSED_SZ ];
  fd_hex_decode( valid_bls[0], "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", sizeof(valid_bls[0]) );
  fd_hex_decode( valid_bls[1], "af9ff5448e60bc9a718f463ac102bd6f8772e6460c19076a6c89d5806e5a8ef44b6f3b8af09e37a4e564987a26b9deda", sizeof(valid_bls[1]) );

  uchar pubkey_w[32]; fd_memset( pubkey_w, 0xEF, 32UL );
  uchar ident_w[32];  fd_memset( ident_w,  0xE2, 32UL );
  manifest->epoch_stakes[2].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].vote,         pubkey_w,     32UL );
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].identity,     ident_w,      32UL );
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].identity_bls, valid_bls[1], sizeof(valid_bls[1]) );
  manifest->epoch_stakes[2].vote_stakes[0].stake            = 4000UL;
  manifest->epoch_stakes[2].vote_stakes[0].commission       = 11U;
  manifest->epoch_stakes[2].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[2].vote_stakes[0].commission_block_bps      = 2222U;
  manifest->epoch_stakes[2].vote_stakes[0].pending_delegator_rewards = 22UL;
  manifest->epoch_stakes[2].total_stake                     = 4000UL;

  uchar pubkey_z[32]; fd_memset( pubkey_z, 0xEE, 32UL );
  uchar ident_z[32];  fd_memset( ident_z,  0xE1, 32UL );
  manifest->epoch_stakes[1].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].vote,         pubkey_z,     32UL );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity,     ident_z,      32UL );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity_bls, valid_bls[0], sizeof(valid_bls[0]) );
  manifest->epoch_stakes[1].vote_stakes[0].stake            = 3000UL;
  manifest->epoch_stakes[1].vote_stakes[0].commission       = 17U;
  manifest->epoch_stakes[1].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[1].vote_stakes[0].commission_block_bps      = 4321U;
  manifest->epoch_stakes[1].vote_stakes[0].pending_delegator_rewards = 99UL;
  manifest->epoch_stakes[1].vote_stakes[0].location                  = (fd_validator_location_t){ -4646180, 2553206, -3534375 };
  manifest->epoch_stakes[1].total_stake                     = 3000UL;

  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );
  FD_TEST( fd_vote_stakes_query_t_1( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_x, q ) );
  FD_TEST( q->block_revenue_commission_bps==1111U && q->pending_delegator_rewards==11UL );
  FD_TEST( fd_vote_stakes_query_t_2( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_w, q ) );
  FD_TEST( q->block_revenue_commission_bps==2222U && q->pending_delegator_rewards==22UL );

  FD_TEST( fd_vote_stakes_query_t_3( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_z, q ) );
  FD_TEST( fd_pubkey_eq( &q->node_account, (fd_pubkey_t *)ident_z ) );
  FD_TEST( q->stake==3000UL && q->commission==17U );
  FD_TEST( q->location.x==-4646180 && q->location.y==2553206 && q->location.z==-3534375 );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 2UL )==4000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 1UL )==3000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 0UL )==0UL );

  uchar __attribute__((aligned(FD_VOTE_STAKES_ITER_ALIGN))) iter_mem[ FD_VOTE_STAKES_ITER_FOOTPRINT ];
  fd_vote_stakes_ele_t ele[1];
  fd_vote_stakes_iter_t * iter = fd_vote_stakes_iter_init( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_2, iter_mem );
  FD_TEST( !fd_vote_stakes_iter_done( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_2, iter ) );
  fd_vote_stakes_iter_ele( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_2, iter, ele );
  FD_TEST( fd_pubkey_eq( &ele->pubkey, (fd_pubkey_t *)pubkey_w ) && ele->rank==0U );

  iter = fd_vote_stakes_iter_init( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_3, iter_mem );
  FD_TEST( !fd_vote_stakes_iter_done( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_3, iter ) );
  fd_vote_stakes_iter_ele( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_3, iter, ele );
  FD_TEST( fd_pubkey_eq( &ele->pubkey, (fd_pubkey_t *)pubkey_z ) && ele->rank==0U );
  FD_TEST( ele->block_revenue_commission_bps==4321U && ele->pending_delegator_rewards==99UL );

  iter = fd_vote_stakes_iter_init( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_4, iter_mem );
  FD_TEST( fd_vote_stakes_iter_done( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_4, iter ) );

  /* Manifest D: an epoch-4 snapshot carrying E-3..E+1 as Agave
     serializes them.  With slot=4*slots_per_epoch, epoch=4,
     leader_schedule_epoch=5, epoch_stakes_base=1, t_1_idx=4; E-2 and
     E-3 land in the t-4 and t-5 sets. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->slot = 4UL*manifest->epoch_schedule_params.slots_per_epoch;

  manifest->epoch_stakes[4].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[4].vote_stakes[0].vote,     pubkey_x, 32UL );
  fd_memcpy( manifest->epoch_stakes[4].vote_stakes[0].identity, ident_x,  32UL );
  manifest->epoch_stakes[4].vote_stakes[0].stake      = 5000UL;
  manifest->epoch_stakes[4].vote_stakes[0].commission = 10U;
  manifest->epoch_stakes[4].vote_stakes[0].has_identity_bls = 1;

  manifest->epoch_stakes[3].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].vote,         pubkey_w,     32UL );
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].identity,     ident_w,      32UL );
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].identity_bls, valid_bls[1], sizeof(valid_bls[1]) );
  manifest->epoch_stakes[3].vote_stakes[0].stake            = 4000UL;
  manifest->epoch_stakes[3].vote_stakes[0].commission       = 11U;
  manifest->epoch_stakes[3].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[3].total_stake                     = 4000UL;

  manifest->epoch_stakes[2].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].vote,         pubkey_z,     32UL );
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].identity,     ident_z,      32UL );
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].identity_bls, valid_bls[0], sizeof(valid_bls[0]) );
  manifest->epoch_stakes[2].vote_stakes[0].stake            = 3000UL;
  manifest->epoch_stakes[2].vote_stakes[0].commission       = 17U;
  manifest->epoch_stakes[2].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[2].total_stake                     = 3000UL;

  uchar pubkey_v[32]; fd_memset( pubkey_v, 0xED, 32UL );
  uchar ident_v[32];  fd_memset( ident_v,  0xE3, 32UL );
  manifest->epoch_stakes[1].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].vote,         pubkey_v,     32UL );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity,     ident_v,      32UL );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity_bls, valid_bls[1], sizeof(valid_bls[1]) );
  manifest->epoch_stakes[1].vote_stakes[0].stake            = 2000UL;
  manifest->epoch_stakes[1].vote_stakes[0].commission       = 13U;
  manifest->epoch_stakes[1].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[1].total_stake                     = 2000UL;

  uchar pubkey_u[32]; fd_memset( pubkey_u, 0xEC, 32UL );
  uchar ident_u[32];  fd_memset( ident_u,  0xE4, 32UL );
  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].vote,         pubkey_u,     32UL );
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].identity,     ident_u,      32UL );
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].identity_bls, valid_bls[0], sizeof(valid_bls[0]) );
  manifest->epoch_stakes[0].vote_stakes[0].stake            = 1000UL;
  manifest->epoch_stakes[0].vote_stakes[0].commission       = 19U;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].total_stake                     = 1000UL;

  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );

  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 4UL )==4000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 3UL )==3000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 2UL )==2000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 1UL )==1000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 0UL )==0UL );

  iter = fd_vote_stakes_iter_init( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_4, iter_mem );
  FD_TEST( !fd_vote_stakes_iter_done( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_4, iter ) );
  fd_vote_stakes_iter_ele( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_4, iter, ele );
  FD_TEST( fd_pubkey_eq( &ele->pubkey, (fd_pubkey_t *)pubkey_v ) && ele->rank==0U );
  FD_TEST( fd_pubkey_eq( &ele->node_account, (fd_pubkey_t *)ident_v ) && ele->stake==2000UL && ele->commission==13U );

  iter = fd_vote_stakes_iter_init( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_5, iter_mem );
  FD_TEST( !fd_vote_stakes_iter_done( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_5, iter ) );
  fd_vote_stakes_iter_ele( vote_stakes, bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_5, iter, ele );
  FD_TEST( fd_pubkey_eq( &ele->pubkey, (fd_pubkey_t *)pubkey_u ) && ele->rank==0U );
  FD_TEST( fd_pubkey_eq( &ele->node_account, (fd_pubkey_t *)ident_u ) && ele->stake==1000UL && ele->commission==19U );

  /* Manifest E: an epoch-1 snapshot whose leader_schedule_slot_offset
     spans two epochs, so leader_schedule_epoch=3 and the manifest
     carries keys 0..3.  T-1 is key 3 and T-2 is key 1, the current
     epoch, not the key below T-1. */
  fd_memset( manifest, 0, sizeof(*manifest) );
  setup_valid_manifest_base( manifest );
  manifest->epoch_schedule_params.leader_schedule_slot_offset = 2UL*manifest->epoch_schedule_params.slots_per_epoch;
  manifest->slot = manifest->epoch_schedule_params.slots_per_epoch;

  manifest->epoch_stakes[3].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].vote,     pubkey_x, 32UL );
  fd_memcpy( manifest->epoch_stakes[3].vote_stakes[0].identity, ident_x,  32UL );
  manifest->epoch_stakes[3].vote_stakes[0].stake      = 5000UL;
  manifest->epoch_stakes[3].vote_stakes[0].commission = 10U;
  manifest->epoch_stakes[3].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[3].total_stake               = 5000UL;

  manifest->epoch_stakes[2].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].vote,         pubkey_w,     32UL );
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].identity,     ident_w,      32UL );
  fd_memcpy( manifest->epoch_stakes[2].vote_stakes[0].identity_bls, valid_bls[1], sizeof(valid_bls[1]) );
  manifest->epoch_stakes[2].vote_stakes[0].stake            = 4000UL;
  manifest->epoch_stakes[2].vote_stakes[0].commission       = 11U;
  manifest->epoch_stakes[2].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[2].total_stake                     = 4000UL;

  manifest->epoch_stakes[1].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].vote,         pubkey_z,     32UL );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity,     ident_z,      32UL );
  fd_memcpy( manifest->epoch_stakes[1].vote_stakes[0].identity_bls, valid_bls[0], sizeof(valid_bls[0]) );
  manifest->epoch_stakes[1].vote_stakes[0].stake            = 3000UL;
  manifest->epoch_stakes[1].vote_stakes[0].commission       = 17U;
  manifest->epoch_stakes[1].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[1].total_stake                     = 3000UL;

  manifest->epoch_stakes[0].vote_stakes_len = 1UL;
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].vote,         pubkey_v,     32UL );
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].identity,     ident_v,      32UL );
  fd_memcpy( manifest->epoch_stakes[0].vote_stakes[0].identity_bls, valid_bls[1], sizeof(valid_bls[1]) );
  manifest->epoch_stakes[0].vote_stakes[0].stake            = 2000UL;
  manifest->epoch_stakes[0].vote_stakes[0].commission       = 13U;
  manifest->epoch_stakes[0].vote_stakes[0].has_identity_bls = 1;
  manifest->epoch_stakes[0].total_stake                     = 2000UL;

  FD_TEST( VALIDATE_MANIFEST( manifest )==0 );
  FD_TEST( fd_ssload_recover_apply( manifest, bank )==0 );

  FD_TEST( bank->f.epoch==1UL && bank->f.total_epoch_stake==5000UL );
  FD_TEST(  fd_vote_stakes_query_t_2( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_z, q ) );
  FD_TEST( fd_pubkey_eq( &q->node_account, (fd_pubkey_t *)ident_z ) && q->stake==3000UL && q->commission==17U );
  FD_TEST( !fd_vote_stakes_query_t_2( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t *)pubkey_w, NULL ) );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 1UL )==3000UL );
  FD_TEST( fd_vote_stakes_total_stake( vote_stakes, 0UL )==2000UL );

  fd_wksp_free_laddr( banks_mem );

  FD_LOG_NOTICE(( "... pass" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, "gigantic"               );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 1UL                      );
  ulong        numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( 0UL ) );
  fd_wksp_t * wksp      = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  fd_snapshot_manifest_t * manifest = (fd_snapshot_manifest_t *)fd_wksp_alloc_laddr( wksp, alignof(fd_snapshot_manifest_t), sizeof(fd_snapshot_manifest_t), 1UL );
  FD_TEST( manifest );
  fd_memset( manifest, 0, sizeof(*manifest) );

  test_valid_base_manifest( manifest );
  test_capacity_mismatch( manifest );
  test_ticks_per_slot( manifest );
  test_epoch_schedule( manifest );
  test_blockhash_queue( manifest );
  test_hard_forks( manifest );
  test_vote_accounts( manifest );
  test_epoch_credits_downcasting( manifest );
  test_epoch_credits_migration_marker( manifest );
  test_recover_preserves_snapin_stake_delegations( wksp, manifest );
  test_recover_blockhash_queue_gap( wksp, manifest );

  fd_wksp_free_laddr( manifest );

  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "all ssload tests passed" ));

  fd_halt();
  return 0;
}
