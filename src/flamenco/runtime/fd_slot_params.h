#ifndef HEADER_fd_src_flamenco_runtime_fd_slot_params_h
#define HEADER_fd_src_flamenco_runtime_fd_slot_params_h

#include "../fd_flamenco_base.h"

/* In order to hit the target slot time, when producing blocks we
   subtract a fixed overhead amount to compensate for time spent
   outside of block production itself, such as network propagation.

   50ms is used to match Agave's behaviour:
   https://github.com/anza-xyz/agave/blob/v4.2/poh/src/poh_service.rs#L47 */
#define FD_TARGET_SLOT_ADJUSTMENT_NS (50000000UL)

/* 200ms slot parameters (SIMD-525).
   https://github.com/anza-xyz/agave/blob/v4.2/runtime/src/slot_params.rs#L171-L181 */
#define FD_SLOT_MAX_BLOCK_UNITS                    (50000000UL)
#define FD_SLOT_MAX_WRITABLE_ACCOUNT_UNITS         (20000000UL)
#define FD_SLOT_MAX_BLOCK_ACCOUNTS_DATA_SIZE_DELTA (50000000UL)
#define FD_SLOT_MAX_SHRED_IDX                      (16384UL)
#define FD_SLOT_STAKE_ACCOUNT_STORES_PER_BLOCK     (2048UL)
#define FD_SLOT_VAT_TO_BURN_PER_EPOCH              (800000000UL)

struct fd_slot_params {
  ulong  ns_per_slot;
  double slots_per_year;
};
typedef struct fd_slot_params fd_slot_params_t;

#define FD_SLOT_PARAMS_200MS ((fd_slot_params_t){ \
  .ns_per_slot    = 200000000UL,                  \
  .slots_per_year = 157784629.968,                \
})

FD_PROTOTYPES_BEGIN

fd_slot_params_t
fd_slot_params_from_genesis( fd_genesis_t const * genesis );

int
fd_slot_params_any_reduction_effective( fd_features_t const *       features,
                                        fd_epoch_schedule_t const * epoch_schedule,
                                        ulong                       slot,
                                        ulong                       ns_per_slot );

fd_slot_params_t
fd_slot_params_lookup( fd_slot_params_t            default_params,
                       fd_features_t const *       features,
                       fd_epoch_schedule_t const * epoch_schedule,
                       ulong                       slot );

fd_slot_params_t
fd_slot_params_at_slot( fd_bank_t const * bank,
                        ulong             slot );

ulong
fd_slot_params_next_transition( fd_features_t const *       features,
                                fd_epoch_schedule_t const * epoch_schedule,
                                ulong                       slot,
                                ulong                       current_ns_per_slot );

FD_FN_PURE ulong
fd_slot_params_slot_range_duration_ns( fd_bank_t const * bank,
                                       ulong             start_slot,
                                       ulong             end_slot );

FD_FN_PURE double
fd_slot_params_slot_range_duration_years( fd_bank_t const * bank,
                                          ulong             start_slot,
                                          ulong             end_slot );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_slot_params_h */
