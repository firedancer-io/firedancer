#ifndef HEADER_fd_src_flamenco_features_fd_features_h
#define HEADER_fd_src_flamenco_features_fd_features_h

#include "../fd_flamenco_base.h"
#include "fd_features_generated.h"
#include "../accdb/fd_accdb.h"

/* Macro FEATURE_ID_CNT expands to the number of features in
   fd_features_t. */

//#define FD_FEATURE_ID_CNT (... see generated.h ...)

/* FD_FEATURE_DISABLED is the sentinel value of the feature activation
   slot when the feature has not yet been activated. */

#define FD_FEATURE_DISABLED (ULONG_MAX)

/* Convenience macros for checking features */

#define FD_FEATURE_ACTIVE_(_slot, _features, _feature_name)               ( _slot >= (_features)-> _feature_name )
#define FD_FEATURE_JUST_ACTIVATED_(_slot, _features, _feature_name)       ( _slot == (_features)-> _feature_name )
#define FD_FEATURE_ACTIVE_OFFSET_(_slot, _features, _offset)              ( _slot >= (_features)->f[_offset>>3] )
#define FD_FEATURE_JUST_ACTIVATED_OFFSET_(_slot, _features, _offset)      ( _slot == (_features)->f[_offset>>3] )

#define FD_FEATURE_SET_ACTIVE(_features, _feature_name, _slot)            ( (_features)-> _feature_name = _slot )
#define FD_FEATURE_ACTIVE_OFFSET(_slot, _features, _offset)               FD_FEATURE_ACTIVE_OFFSET_( _slot, _features, _offset )
#define FD_FEATURE_JUST_ACTIVATED_OFFSET(_bank, _offset)                  FD_FEATURE_JUST_ACTIVATED_OFFSET_( (_bank)->f.slot, &(_bank)->f.features, _offset )
#define FD_FEATURE_ACTIVE(_slot, _features, _feature_name)                FD_FEATURE_ACTIVE_( _slot, _features, _feature_name )
#define FD_FEATURE_ACTIVE_BANK(_bank, _feature_name)                      FD_FEATURE_ACTIVE_( (_bank)->f.slot, &(_bank)->f.features, _feature_name )
#define FD_FEATURE_ACTIVE_BANK_OFFSET(_bank, _offset)                     FD_FEATURE_ACTIVE_OFFSET_( (_bank)->f.slot, &(_bank)->f.features, _offset )
#define FD_FEATURE_JUST_ACTIVATED_BANK(_bank, _feature_name)              FD_FEATURE_JUST_ACTIVATED_( (_bank)->f.slot, &(_bank)->f.features, _feature_name )

struct __attribute__((packed)) fd_feature {
  uchar is_active;  /* 0 or 1 */
  ulong activation_slot;
};

typedef struct fd_feature fd_feature_t;

/* fd_features_t is the current set of enabled feature flags.

   Each feature has a corresponding account in the account database,
   which are used to control activation.  This structure contains an
   ulong of the activation slots of each feature for convenience (or
   FD_FEATURE_DISABLED if not yet activated).  The feature params
   contained in this structure change over time, as activated features
   become default, and as new pending feature activations get added.

   Usage:

     fd_features_t * features;

     // Direct API
     ulong activation_slot = features->named.FEATURE_NAME;

     // Indirect API
     fd_feature_id_t const * id;
     ulong activation_slot = fd_features_get( features, id );
     ... id->index safe in [0,FD_FEATURE_ID_CNT) ... */

typedef union fd_features fd_features_t;

/* fd_feature_id_t maps a feature ID (account address) to its index
   in the fd_features_t activation-slot array. */

struct fd_feature_id {
  ulong        index;                /* index of feature in fd_features_t */
  fd_pubkey_t  id;                   /* pubkey of feature */
  char const * name;                 /* feature name cstr */
  uchar        implemented;          /* 1 if the feature's behavior is implemented in firedancer, 0 otherwise */
  uchar        cleaned_up;           /* 1 if feature is cleaned up in firedancer, 0 otherwise */
  uchar        reverted;             /* if the feature was reverted */
  uchar        hardcode_for_fuzzing; /* if the should be treated as hardcoded in the firedancer fuzzing harness */
};
typedef struct fd_feature_id fd_feature_id_t;

FD_PROTOTYPES_BEGIN

fd_feature_t *
fd_feature_decode( fd_feature_t * feature,
                   uchar const *  data,
                   ulong          data_sz );

/* fd_feature_ids is the list of known feature IDs.
   The last element has offset==ULONG_MAX. */
extern fd_feature_id_t const ids[];

/* fd_features_disable_all disables all features (cleaned_up or not). */

void
fd_features_disable_all( fd_features_t * f );

/* fd_features_enable_all enables all features (supported or not). */

void
fd_features_enable_all( fd_features_t * );

/* fd_features_enable_cleaned_up enables all features marked as "hard
   coded".  These are features that are baked into the current version
   of the Firedancer software and can't be disabled. */

void
fd_features_enable_cleaned_up( fd_features_t * );

/* fd_features_enable_one_offs forces all manually passed in features to
   activate at slot.  The feature will always stay activated. */

void
fd_features_enable_one_offs( fd_features_t * features,
                             char const * *  one_offs,
                             uint            one_offs_cnt,
                             ulong           slot );

/* fd_feature_iter_{...} is an iterator-style API over all supported
   features in this version of Firedancer.  Usage:

     for( fd_feature_id_t const * id = fd_feature_iter_init();
                                      !fd_feature_iter_done( id );
                                  id = fd_feature_iter_next( id ) ) {
       ...
     } */

static inline fd_feature_id_t const *
fd_feature_iter_init( void ) {
  return ids;
}

static inline int
fd_feature_iter_done( fd_feature_id_t const * id ) {
  return id->index == ULONG_MAX;
}

static inline fd_feature_id_t const *
fd_feature_iter_next( fd_feature_id_t const * id ) {
  return id+1;
}

/* fd_features_set sets the activation slot of the given feature ID. */

static inline void
fd_features_set( fd_features_t *         features,
                 fd_feature_id_t const * id,
                 ulong                   slot ) {
  features->f[ id->index ] = slot;
}

/* fd_features_get returns the activation slot of the given feature ID.
   Returns ULONG_MAX if the feature is not scheduled for activation. */

static inline ulong
fd_features_get( fd_features_t const *   features,
                 fd_feature_id_t const * id ) {
  return features->f[ id->index ];
}

/* fd_features_get_activation_slot_from_offset returns the
   activation slot of the feature at byte offset `offset` within
   fd_features_t.

   Returns ULONG_MAX if the feature is not scheduled for activation. */

static inline ulong
fd_features_get_activation_slot_from_offset( fd_features_t const * features,
                                             ulong                 offset ) {
  return features->f[ offset>>3 ];
}

/* fd_feature_id_query queries a feature ID given the first 8 bytes of
   the feature address (little-endian order).  Returns pointer to ID in
   `ids` array on success, or NULL on failure. */

FD_FN_PURE fd_feature_id_t const *
fd_feature_id_query( ulong prefix );

/* fd_features_restore loads all known feature accounts from the given
   accounts database fork and populates the in-memory feature set with
   their activation slots.  If slot is the last slot before an epoch
   boundary, any pending features (is_active==0) will also be populated
   with slot+1 as their activation slot.  Features forced on by
   fd_features_enable_one_offs stay activated. */

void
fd_features_restore( fd_features_t *             features,
                     fd_accdb_t *                accdb,
                     fd_accdb_fork_id_t          fork_id,
                     ulong                       slot,
                     fd_epoch_schedule_t const * epoch_schedule );

/* fd_features_restore_chunk behaves like fd_features_restore but only
   restores one balanced, contiguous chunk of the known feature IDs.
   Assumes chunk_cnt>0 and chunk_idx<chunk_cnt. */

void
fd_features_restore_chunk( fd_features_t *             features,
                           fd_accdb_t *                accdb,
                           fd_accdb_fork_id_t          fork_id,
                           ulong                       slot,
                           fd_epoch_schedule_t const * epoch_schedule,
                           ulong                       chunk_idx,
                           ulong                       chunk_cnt );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_features_fd_features_h */
