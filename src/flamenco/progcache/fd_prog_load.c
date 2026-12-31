#include "fd_prog_load.h"
#include "../runtime/program/fd_bpf_loader_program.h"
#include "../runtime/sysvar/fd_sysvar_epoch_schedule.h"
#include "../runtime/fd_system_ids.h"
#include "../../ballet/sbpf/fd_sbpf_loader.h"

static fd_prog_info_t *
fd_prog_info_v3( fd_prog_info_t * out,
                 uchar const *    data_prefix,
                 ulong            prefix_len,
                 ulong            full_data_len ) {
  if( FD_UNLIKELY( full_data_len<PROGRAMDATA_METADATA_SIZE || prefix_len<PROGRAMDATA_METADATA_SIZE ) ) {
    FD_LOG_WARNING(( "program data account is too small" ));
    return NULL;
  }
  fd_bpf_state_t state;
  if( FD_UNLIKELY( fd_bpf_state_decode( &state, data_prefix, prefix_len ) ) ) {
    FD_LOG_WARNING(( "program data account is invalid" ));
    return NULL;
  }
  if( FD_UNLIKELY( state.discriminant!=FD_BPF_STATE_PROGRAM_DATA ) ) {
    FD_LOG_WARNING(( "loader v3 account is not a program data account" ));
    return NULL;
  }

  *out = (fd_prog_info_t) {
    .elf_off     = PROGRAMDATA_METADATA_SIZE,
    .elf_sz      = full_data_len - PROGRAMDATA_METADATA_SIZE,
    .deploy_slot = state.inner.program_data.slot
  };
  return out;
}

static fd_prog_info_t *
fd_prog_info_v1( fd_prog_info_t * out,
                 ulong            full_data_len ) {
  *out = (fd_prog_info_t) {
    .elf_off     = 0UL,
    .elf_sz      = full_data_len,
    .deploy_slot = 0UL
  };
  return out;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/program_loader.rs#L34 */
fd_prog_info_t *
fd_prog_info_from_meta( fd_prog_info_t * out,
                        uchar const      pubkey[ 32 ],
                        uchar const      owner[ 32 ],
                        uchar const *    data_prefix,
                        ulong            prefix_len,
                        ulong            full_data_len ) {
  fd_pubkey_t const * program_owner = (fd_pubkey_t const *)owner;
  if( fd_pubkey_eq( program_owner, &fd_solana_bpf_loader_upgradeable_program_id ) ) {
    return fd_prog_info_v3( out, data_prefix, prefix_len, full_data_len );
  } else if( fd_pubkey_eq( program_owner, &fd_solana_bpf_loader_program_id ) ||
             fd_pubkey_eq( program_owner, &fd_solana_bpf_loader_deprecated_program_id ) ) {
    return fd_prog_info_v1( out, full_data_len );
  } else {
    FD_BASE58_ENCODE_32_BYTES( pubkey,             addr_b58  );
    FD_BASE58_ENCODE_32_BYTES( program_owner->key, owner_b58 );
    FD_LOG_WARNING(( "unsupported program data account (address=%s program_owner=%s)", addr_b58, owner_b58 ));
    return NULL;
  }
}

fd_prog_info_t *
fd_prog_info( fd_prog_info_t * out,
              fd_acc_t const * acc ) {
  return fd_prog_info_from_meta( out, acc->pubkey, acc->owner, acc->data, acc->data_len, acc->data_len );
}

FD_FN_PURE fd_prog_versions_t
fd_prog_versions( fd_features_t const * features,
                  ulong                 slot ) {
  int disable_v0  = FD_FEATURE_ACTIVE( slot, features, disable_sbpf_v0_execution );
  int reenable_v0 = FD_FEATURE_ACTIVE( slot, features, reenable_sbpf_v0_execution );
  int enable_v0   = !disable_v0 || reenable_v0;
  fd_prog_versions_t v = {0};
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L331-L337 */
  v.min_sbpf_version = enable_v0 ? FD_SBPF_V0 : FD_SBPF_V3;
  v.max_sbpf_version = FD_SBPF_V3;
  return v;
}

fd_prog_load_env_t *
fd_prog_load_env_from_bank( fd_prog_load_env_t * env,
                            fd_bank_t const *    bank ) {
  fd_features_t const * features = &bank->f.features;

  /* Max activation slot <= bank_slot.  Signed so DISABLED (ULONG_MAX) compares
     as -1 and never wins the max. */
  long const * f     = (long const *)features->f;
  long         limit = (long)bank->f.slot;
  long         acc   = 0L;
  for( ulong i=0UL; i<FD_FEATURE_ID_CNT; i++ ) {
    long s = f[ i ];
    long v = (s<=limit) ? s : 0L; /* a not-yet-active feature must not win */
    acc = v>acc ? v : acc;
  }
  ulong feature_slot = (ulong)acc;

#if FD_PROGCACHE_EB_ALWAYS_INVALIDATE
  /* Activation slot may exceed slot0 when slot0 is skipped. */
  feature_slot = fd_ulong_max( feature_slot, fd_epoch_slot0( &bank->f.epoch_schedule, bank->f.epoch ) );
#endif

  *env = (fd_prog_load_env_t) {
    .features     = features,
    .feature_slot = feature_slot
  };
  return env;
}
