#include "fd_vote_program.h"
#include "../fd_runtime.h"
#include "../fd_borrowed_account.h"
#include "../fd_executor.h"
#include "../fd_pubkey_utils.h"
#include "../sysvar/fd_sysvar_rent.h"
#include "../sysvar/fd_sysvar_cache.h"
#include "../sysvar/fd_sysvar.h"
#include "../fd_system_ids.h"
#include "vote/fd_authorized_voters.h"
#include "vote/fd_vote_utils.h"
#include "vote/fd_vote_codec_tmpl.h"
#include "vote/fd_vote_codec.h"
#include "vote/fd_vote_state_versioned.h"
#include "vote/fd_vote_state_v4.h"
#include "../../../ballet/bls/fd_bls12_381.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

// https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/state/mod.rs#L51
#define VOTE_CREDITS_MAXIMUM_PER_SLOT_OLD 8

// https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/clock.rs#L147
#define SLOT_MAX ULONG_MAX

#define ACCOUNTS_MAX 4 /* Vote instructions take in at most 4 accounts */

#define DEFAULT_COMPUTE_UNITS 2100UL
#define COMPUTE_UNITS_POP    34500UL

/**********************************************************************/
/* VoteStateHandler                                                   */
/**********************************************************************/

/* Check the vote state, deserialize it as V4 and convert older versions
   to V4 in-place.

   If the vote account is a V5 account, it is deserialized as a V5
   account. Non-V5 accounts are not automatically upgraded, because V5
   accounts require the location to be set.

   https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_state/mod.rs#L45-L77 */
static int
get_vote_state_handler_checked( fd_borrowed_account_t const * vote_account,
                                int                           target_version,
                                uchar                         check_initialized,
                                fd_vote_state_versioned_t *   vote_state_versioned ) {
  (void)target_version;
  (void)check_initialized; /* V4 vote states are always initialized */

  int rc = fd_vsv_deserialize( vote_account->acc, vote_state_versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  if( FD_UNLIKELY( fd_vsv_is_uninitialized( vote_state_versioned ) ) ) {
    return FD_EXECUTOR_INSTR_ERR_UNINITIALIZED_ACCOUNT;
  }

  if( vote_state_versioned->kind!=fd_vote_state_versioned_enum_v5 ) {
    rc = fd_vsv_try_convert_to_v4( vote_state_versioned, (fd_pubkey_t*)vote_account->acc->pubkey );
    if( FD_UNLIKELY( rc ) ) return rc;
  }

  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_state/handler.rs#L379-L393 */
static int
check_vote_account_length( fd_borrowed_account_t const * vote_account,
                           int                           target_version ) {
  (void)target_version;
  ulong length = fd_borrowed_account_get_data_len( vote_account );
  if( FD_UNLIKELY( length!=FD_VOTE_STATE_V4_SZ ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA;
  }
  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_state/handler.rs#L327-L342 */
static int
init_vote_account_state( fd_exec_instr_ctx_t *         ctx,
                         fd_borrowed_account_t *       vote_account,
                         fd_vote_state_versioned_t *   versioned,
                         int                           target_version,
                         fd_vote_init_t *              vote_init,
                         fd_sol_sysvar_clock_t const * clock ) {
  (void)target_version;
  fd_vote_state_v4_create_new_with_defaults( (fd_pubkey_t*)vote_account->acc->pubkey, vote_init, clock, versioned );
  return fd_vote_state_v4_set_vote_account_state( ctx, vote_account, versioned );
}

/* https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_state/handler.rs#L344-L362 */
static int
init_vote_account_state_v2( fd_exec_instr_ctx_t *         ctx,
                            fd_borrowed_account_t *       vote_account,
                            fd_vote_state_versioned_t *   versioned,
                            int                           target_version,
                            fd_vote_init_v2_t *           vote_init_v2,
                            fd_sol_sysvar_clock_t const * clock ) {
  (void)target_version;
  fd_vote_state_v4_create_new( vote_init_v2, clock, versioned );
  return fd_vote_state_v4_set_vote_account_state( ctx, vote_account, versioned );
}

/**********************************************************************/
/* mod vote_state                                                    */
/**********************************************************************/

__attribute__((weak)) int
fd_bls12_381_proof_of_possession_verify( uchar const msg[],
                                         ulong       msg_sz,
                                         uchar const proof[ static FD_BLS_PROOF_OF_POSSESSION_COMPRESSED_SZ ],
                                         uchar const public_key[ static FD_BLS_PUBKEY_COMPRESSED_SZ ] ) {
  (void)msg; (void)msg_sz; (void)proof; (void)public_key;
  FD_LOG_ERR(( "This build does not include BLST, which is required to run a validator.\n"
               "Rebuild with a MACHINE config that enables config/extra/with-blst.mk" ));
}

/* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1059-L1108 */
#define FD_VOTE_BLS_MSG_SZ ( 9 + 32 + 48 )
static int
fd_vote_verify_bls_proof_of_possession( fd_exec_instr_ctx_t * ctx,
                                        uchar const           vote_account_pubkey[ static 32 ],
                                        uchar const           bls_pubkey[ static FD_BLS_PUBKEY_COMPRESSED_SZ ],
                                        uchar const           bls_proof[ static FD_BLS_PROOF_OF_POSSESSION_COMPRESSED_SZ ] ) {
  /* Consume CUs for proof of possession */
  FD_EXEC_CU_UPDATE( ctx, COMPUTE_UNITS_POP );

  /* Build message */
  uchar msg[ FD_VOTE_BLS_MSG_SZ ];
  memcpy( msg, "ALPENGLOW", 9 );
  memcpy( msg+9, vote_account_pubkey, 32 );
  memcpy( msg+9+32, bls_pubkey, 48 );

  /* Verify */
  if( FD_UNLIKELY( fd_bls12_381_proof_of_possession_verify(
    msg,
    FD_VOTE_BLS_MSG_SZ,
    bls_proof,
    bls_pubkey
  )!=FD_BLS_SUCCESS ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_ARG;
  }
  return 0;
}
#undef FD_VOTE_BLS_MSG_SZ

/* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L716-L759 */
static int
authorize( fd_exec_instr_ctx_t *         ctx,
           fd_borrowed_account_t *       vote_account,
           int                           target_version,
           fd_pubkey_t const *           authorized,
           fd_vote_authorize_t const *   vote_authorize,
           fd_pubkey_t const *           signers[static FD_INSTR_SIGNERS_MAX],
           ulong                         signers_cnt,
           fd_sol_sysvar_clock_t const * clock,
           int                           is_vote_authorize_with_bls_enabled ) {
  fd_vote_state_versioned_t * vote_state_versioned = &ctx->runtime->vote_program.authorize.vote_state;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L724-L727 */
  int rc = get_vote_state_handler_checked( vote_account, target_version, 0, vote_state_versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L729-L756 */
  switch( vote_authorize->discriminant ) {

    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L730-L750 */
    case fd_vote_authorize_enum_voter: {

      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L741-L743 */
      if( FD_UNLIKELY( is_vote_authorize_with_bls_enabled && fd_vsv_has_bls_pubkey( vote_state_versioned ) ) ) {
        return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
      }

      /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L731-L732 */
      int authorized_withdrawer_signer = !fd_vote_verify_authorized_signer(
          fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
          signers,
          signers_cnt
      );

      /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L737-L740 */
      ulong target_epoch;
      rc = fd_ulong_checked_add( clock->leader_schedule_epoch, 1UL, &target_epoch );
      if( FD_UNLIKELY( rc!=FD_EXECUTOR_INSTR_SUCCESS ) ) {
        return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA;
      }

      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L747 */
      rc = fd_vsv_set_new_authorized_voter(
          ctx,
          vote_state_versioned,
          authorized,
          clock->epoch,
          target_epoch,
          NULL, /* no BLS pubkey */
          authorized_withdrawer_signer,
          signers,
          signers_cnt
      );
      if( FD_UNLIKELY( rc ) ) return rc;
      break;
    }

    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L751-L756 */
    case fd_vote_authorize_enum_withdrawer: {
      rc = fd_vote_verify_authorized_signer(
          fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
          signers,
          signers_cnt
      );
      if( FD_UNLIKELY( rc ) ) return rc;
      fd_vsv_set_authorized_withdrawer( vote_state_versioned, authorized );
      break;
    }

    /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L770 */
    case fd_vote_authorize_enum_voter_with_bls: {
      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L771-L773 */
      if( FD_UNLIKELY( !is_vote_authorize_with_bls_enabled ) ) {
        return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
      }

      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L774-L775 */
      int authorized_withdrawer_signer = !fd_vote_verify_authorized_signer(
          fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
          signers,
          signers_cnt
      );

      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L777-L782 */
      rc = fd_vote_verify_bls_proof_of_possession(
        ctx,
        vote_account->acc->pubkey,
        vote_authorize->voter_with_bls.bls_pubkey,
        vote_authorize->voter_with_bls.bls_proof_of_possession
      );
      if( FD_UNLIKELY( rc ) ) {
        return rc;
      }

      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L787-L790 */
      ulong target_epoch;
      rc = fd_ulong_checked_add( clock->leader_schedule_epoch, 1UL, &target_epoch );
      if( FD_UNLIKELY( rc!=FD_EXECUTOR_INSTR_SUCCESS ) ) {
        return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA;
      }

      /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L784 */
      rc = fd_vsv_set_new_authorized_voter(
          ctx,
          vote_state_versioned,
          authorized,
          clock->epoch,
          target_epoch,
          vote_authorize->voter_with_bls.bls_pubkey,
          authorized_withdrawer_signer,
          signers,
          signers_cnt
      );
      if( FD_UNLIKELY( rc ) ) return rc;

      break;
    }

    default:
      FD_LOG_CRIT(( "unsupported vote_authorize discriminant: %u", vote_authorize->discriminant ));
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L758 */
  return fd_vsv_set_vote_account_state( ctx, vote_account, vote_state_versioned );
}

/* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L808-L835 */
static int
update_validator_identity( fd_exec_instr_ctx_t *   ctx,
                           int                     target_version,
                           fd_borrowed_account_t * vote_account,
                           fd_pubkey_t const *     node_pubkey,
                           fd_pubkey_t const *     signers[static FD_INSTR_SIGNERS_MAX],
                           ulong                   signers_cnt,
                           int                     custom_commission_collector_enabled ) {
  fd_vote_state_versioned_t * vote_state_versioned = &ctx->runtime->vote_program.update_validator_identity.vote_state;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L768-L771 */
  int rc = get_vote_state_handler_checked( vote_account, target_version, 0, vote_state_versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L774 */
  rc = fd_vote_verify_authorized_signer(
      fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
      signers,
      signers_cnt
  );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L777 */
  rc = fd_vote_verify_authorized_signer( node_pubkey, signers, signers_cnt );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L826 */
  fd_vsv_set_node_pubkey( vote_state_versioned, node_pubkey );

  /* Before SIMD-0232, block_revenue_collector is always synced with node_pubkey.
     After SIMD-0232, the collector can be set independently.
     https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L828-L832 */
  if( !custom_commission_collector_enabled ) {
    fd_vsv_set_block_revenue_collector( vote_state_versioned, node_pubkey );
  }

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L834 */
  return fd_vsv_set_vote_account_state( ctx, vote_account, vote_state_versioned );
}

// https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_state/mod.rs#L971
static int
is_commission_update_allowed( ulong slot, fd_epoch_schedule_t const * epoch_schedule ) {
  if( FD_LIKELY( epoch_schedule->slots_per_epoch > 0UL ) ) {
    ulong relative_slot = fd_ulong_sat_sub( slot, epoch_schedule->first_normal_slot );
    relative_slot %= epoch_schedule->slots_per_epoch;
    return fd_ulong_sat_mul( relative_slot, 2 ) <= epoch_schedule->slots_per_epoch;
  } else {
    return 1;
  }
}

/* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L838-L869 */
static int
update_commission( fd_exec_instr_ctx_t *         ctx,
                   int                           target_version,
                   fd_borrowed_account_t *       vote_account,
                   uchar                         commission,
                   fd_pubkey_t const *           signers[static FD_INSTR_SIGNERS_MAX],
                   ulong                         signers_cnt,
                   fd_epoch_schedule_t const *   epoch_schedule,
                   fd_sol_sysvar_clock_t const * clock,
                   int                           disable_commission_update_rule ) {
  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L796-L799 */
  int rc         = 0;
  int get_vsv_rc = get_vote_state_handler_checked(
      vote_account,
      target_version,
      false,
      &ctx->runtime->vote_program.update_commission.vote_state
  );

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L851-L855 */
  fd_vote_state_versioned_t * vote_state_versioned           = NULL;
  int                         enforce_commission_update_rule = !disable_commission_update_rule;
  if( FD_LIKELY( get_vsv_rc==FD_EXECUTOR_INSTR_SUCCESS ) ) {
    vote_state_versioned           = &ctx->runtime->vote_program.update_commission.vote_state;
    enforce_commission_update_rule = (!disable_commission_update_rule) && (commission>fd_vsv_get_commission( vote_state_versioned ));
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L806-L808 */
  if( FD_UNLIKELY( enforce_commission_update_rule && !is_commission_update_allowed( clock->slot, epoch_schedule ) ) ) {
    ctx->txn_out->err.custom_err = FD_VOTE_ERR_COMMISSION_UPDATE_TOO_LATE;
    return FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L810 */
  if( FD_UNLIKELY( get_vsv_rc ) ) return get_vsv_rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L813 */
  rc = fd_vote_verify_authorized_signer(
      fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
      signers,
      signers_cnt
  );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L815 */
  fd_vsv_set_commission( vote_state_versioned, commission, clock->epoch );

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L817 */
  return fd_vsv_set_vote_account_state( ctx, vote_account, vote_state_versioned );
}

/* https://github.com/anza-xyz/agave/blob/v4.0.0-beta.6/programs/vote/src/vote_state/mod.rs#L871-L906 */
static int
update_commission_bps( fd_exec_instr_ctx_t *                    ctx,
                       fd_borrowed_account_t *                  vote_account,
                       int                                      target_version,
                       fd_update_commission_bps_args_t const *  args,
                       fd_pubkey_t const *                      signers[static FD_INSTR_SIGNERS_MAX],
                       ulong                                    signers_cnt,
                       int                                      block_revenue_sharing ) {
  fd_vote_state_versioned_t * vote_state_versioned = &ctx->runtime->vote_program.update_commission_bps.vote_state;

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-beta.6/programs/vote/src/vote_state/mod.rs#L882-L884 */
  if( FD_UNLIKELY( args->kind.discriminant==fd_commission_kind_enum_block_revenue && !block_revenue_sharing ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-beta.6/programs/vote/src/vote_state/mod.rs#L886-L889 */
  int rc = get_vote_state_handler_checked( vote_account, target_version, false, vote_state_versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-beta.6/programs/vote/src/vote_state/mod.rs#L894 */
  rc = fd_vote_verify_authorized_signer(
    fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
    signers,
    signers_cnt
  );
  if( FD_UNLIKELY( rc ) ) return rc;

  ulong current_epoch = 0UL;
  if( vote_state_versioned->kind==fd_vote_state_versioned_enum_v5 ) {
    fd_sol_sysvar_clock_t         clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;
    current_epoch = clock->epoch;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-beta.6/programs/vote/src/vote_state/mod.rs#L896-L903 */
  switch( args->kind.discriminant ) {
    case fd_commission_kind_enum_inflation_rewards: {
      fd_vsv_set_inflation_rewards_commission_bps( vote_state_versioned, args->commission_bps, current_epoch );
      break;
    }
    case fd_commission_kind_enum_block_revenue: {
      fd_vsv_set_block_revenue_commission_bps( vote_state_versioned, args->commission_bps, current_epoch );
      break;
    }
    default: {
      return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    }
  }

  return fd_vsv_set_vote_account_state( ctx, vote_account, vote_state_versioned );
}

/* Updates the vote account's commission collector (SIMD-0232).
   collector_account==NULL means the collector is the vote account
   itself, which is exempt from the collector constraints.
   https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_state/mod.rs#L907-L935 */
static int
update_commission_collector( fd_exec_instr_ctx_t *         ctx,
                             fd_borrowed_account_t *       vote_account,
                             int                           target_version,
                             fd_borrowed_account_t const * collector_account,
                             fd_commission_kind_t const *  kind,
                             fd_pubkey_t const *           signers[static FD_INSTR_SIGNERS_MAX],
                             ulong                         signers_cnt,
                             fd_rent_t const *             rent ) {
  fd_vote_state_versioned_t * vote_state_versioned = &ctx->runtime->vote_program.update_commission_collector.vote_state;

  /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_state/mod.rs#L916 */
  int rc = get_vote_state_handler_checked( vote_account, target_version, 0, vote_state_versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_state/mod.rs#L918-L919 */
  rc = fd_vote_verify_authorized_signer(
      fd_vsv_get_authorized_withdrawer( vote_state_versioned ),
      signers,
      signers_cnt
  );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* An external collector must be system program owned, rent-exempt,
     and not reserved (checked via the writable flag).
     https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_state/mod.rs#L866-L905 */
  fd_pubkey_t const * new_collector_key;
  if( !collector_account ) {
    new_collector_key = (fd_pubkey_t const *)vote_account->acc->pubkey;
  } else {
    if( FD_UNLIKELY( !fd_pubkey_eq( fd_borrowed_account_get_owner( collector_account ), &fd_solana_system_program_id ) ) ) {
      return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_OWNER;
    }

    if( FD_UNLIKELY( fd_borrowed_account_get_lamports( collector_account ) <
                     fd_rent_exempt_minimum_balance( rent, fd_borrowed_account_get_data_len( collector_account ) ) ) ) {
      return FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS;
    }

    if( FD_UNLIKELY( !fd_borrowed_account_is_writable( collector_account ) ) ) {
      return FD_EXECUTOR_INSTR_ERR_INVALID_ARG;
    }

    new_collector_key = (fd_pubkey_t const *)collector_account->acc->pubkey;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_state/mod.rs#L923-L930 */
  switch( kind->discriminant ) {
    case fd_commission_kind_enum_inflation_rewards: {
      fd_vsv_set_inflation_rewards_collector( vote_state_versioned, new_collector_key );
      break;
    }
    case fd_commission_kind_enum_block_revenue: {
      fd_vsv_set_block_revenue_collector( vote_state_versioned, new_collector_key );
      break;
    }
    default: {
      return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    }
  }

  /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_state/mod.rs#L934 */
  return fd_vsv_set_vote_account_state( ctx, vote_account, vote_state_versioned );
}

/* SIMD-0674 UpdateLocation: sets the location of a V5 vote account,
   converting a V4 account to V5. */

/*  */
static int
update_location( fd_exec_instr_ctx_t *           ctx,
                 fd_borrowed_account_t *         vote_account,
                 int                             target_version,
                 fd_validator_location_t const * location,
                 fd_pubkey_t const *             signers[static FD_INSTR_SIGNERS_MAX],
                 ulong                           signers_cnt,
                 fd_sol_sysvar_clock_t const *   clock ) {
  fd_vote_state_versioned_t * versioned = &ctx->runtime->vote_program.update_location.vote_state;

  int rc = get_vote_state_handler_checked( vote_account, target_version, 0, versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* The current epoch's authorized voter must sign */
  fd_pubkey_t * authorized_voter = NULL;
  rc = fd_authorized_voters_get_and_update_authorized_voter( versioned, clock->epoch, &authorized_voter );
  if( FD_UNLIKELY( rc ) ) return rc;

  rc = fd_vote_verify_authorized_signer( authorized_voter, signers, signers_cnt );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* The validator location must be within the allowed bounds */
  if( FD_UNLIKELY( !fd_validator_location_is_valid( location ) ) ) return FD_EXECUTOR_INSTR_ERR_INVALID_ARG;

  /* Convert the vote state account to a V5 vote account if it isn't already */
  if( versioned->kind!=fd_vote_state_versioned_enum_v5 ) {
    if( FD_UNLIKELY( fd_borrowed_account_get_data_len( vote_account )!=FD_VOTE_STATE_V4_SZ ) ) return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA;
    rc = fd_vsv_try_convert_to_v5( versioned, clock->epoch );
    if( FD_UNLIKELY( rc ) ) return rc;
    rc = fd_borrowed_account_set_data_length( vote_account, FD_VOTE_STATE_V5_SZ );
    if( FD_UNLIKELY( rc ) ) return rc;
  }

  /* Now, we can set the location */
  versioned->v5.location = *location;

  return fd_vsv_set_vote_account_state( ctx, vote_account, versioned );
}

/* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L848C8-L903 */
static int
withdraw( fd_exec_instr_ctx_t *         ctx,
          fd_borrowed_account_t *       vote_account,
          int                           target_version,
          ulong                         lamports,
          ushort                        to_account_index,
          fd_pubkey_t const *           signers[static FD_INSTR_SIGNERS_MAX],
          ulong                         signers_cnt,
          fd_rent_t const *             rent_sysvar,
          fd_sol_sysvar_clock_t const * clock,
          int *                         deinitialized ) {
  fd_vote_state_versioned_t * versioned = &ctx->runtime->vote_program.withdraw.vote_state;
  *deinitialized = 0;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L860-L863 */
  int rc = get_vote_state_handler_checked( vote_account, target_version, 0, versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L865 */
  rc = fd_vote_verify_authorized_signer(
      fd_vsv_get_authorized_withdrawer( versioned ),
      signers,
      signers_cnt
  );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* Always zero until SIMD-0123 is activated.
     https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1136 */
  ulong pending_delegator_rewards = fd_vsv_get_pending_delegator_rewards( versioned );

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L867-L870 */
  ulong vote_account_lamports = fd_borrowed_account_get_lamports( vote_account );
  if( FD_UNLIKELY( lamports>vote_account_lamports ) ) {
    return FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS;
  }
  ulong remaining_balance = vote_account_lamports-lamports;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L872-L896 */
  if( FD_UNLIKELY( remaining_balance==0UL ) ) {
    /* SIMD-0123: vote account cannot be closed if pending_delegator_rewards > 0.
       https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1139-L1143 */
    if( FD_UNLIKELY( pending_delegator_rewards > 0 ) ) {
      return FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS;
    }

    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L873-L883 */
    fd_vote_epoch_credits_t const * last_epoch_credits = fd_vsv_get_last_epoch_credits( versioned );
    ulong                           last_epoch_with_credits;
    int                             reject_active_vote_account_close = 0;
    if( FD_LIKELY( last_epoch_credits ) ) {
      ulong current_epoch              = clock->epoch;
      last_epoch_with_credits          = last_epoch_credits->epoch;
      reject_active_vote_account_close = fd_ulong_sat_sub( current_epoch, last_epoch_with_credits )<2UL;
    }

    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L885-L890 */
    if( FD_UNLIKELY( reject_active_vote_account_close ) ) {
      ctx->txn_out->err.custom_err = FD_VOTE_ERR_ACTIVE_VOTE_ACCOUNT_CLOSE;
      return FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
    } else {
      rc = fd_vsv_deinitialize_vote_account_state(
          ctx,
          vote_account,
          target_version
      );
      if( FD_UNLIKELY( rc ) ) return rc;
      *deinitialized = 1;
    }
  } else {
    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L892-L895 */
    ulong min_rent_exempt_balance = fd_rent_exempt_minimum_balance( rent_sysvar, fd_borrowed_account_get_data_len( vote_account ) );

    /* SIMD-0123: withdrawable balance when pending_delegator_rewards > 0
       is lamports - pending_delegator_rewards - rent_exempt_minimum.
       https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1164-L1169 */
    ulong min_balance;
    if( FD_UNLIKELY( fd_ulong_checked_add( min_rent_exempt_balance, pending_delegator_rewards, &min_balance ) ) ) {
      return FD_EXECUTOR_INSTR_ERR_ARITHMETIC_OVERFLOW;
    }

    if( FD_UNLIKELY( remaining_balance<min_balance ) ) {
      return FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS;
    }
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L898 */
  rc = fd_borrowed_account_checked_sub_lamports( vote_account, lamports );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L899 */
  fd_borrowed_account_drop( vote_account );

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L900 */
  fd_guarded_borrowed_account_t to = {0};
  FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( ctx, to_account_index, &to );

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L901 */
  rc = fd_borrowed_account_checked_add_lamports( &to, lamports );
  if( FD_UNLIKELY( rc ) ) return rc;

  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L905-L926 */
static int
initialize_account( fd_exec_instr_ctx_t *         ctx,
                    fd_borrowed_account_t *       vote_account,
                    int                           target_version,
                    fd_vote_init_t *              vote_init,
                    fd_pubkey_t const *           signers[static FD_INSTR_SIGNERS_MAX],
                    ulong                         signers_cnt,
                    fd_sol_sysvar_clock_t const * clock ) {
  int rc;
  fd_vote_state_versioned_t * versioned = &ctx->runtime->vote_program.init_account.vote_state;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L915 */
  rc = check_vote_account_length( vote_account, target_version );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L916 */
  rc = fd_vsv_get_state( vote_account->acc, versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L918-L920 */
  if( FD_UNLIKELY( !fd_vsv_is_uninitialized( versioned ) ) ) {
    return FD_EXECUTOR_INSTR_ERR_ACC_ALREADY_INITIALIZED;
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L923 */
  rc = fd_vote_verify_authorized_signer( &vote_init->node_pubkey, signers, signers_cnt );
  if( FD_UNLIKELY( rc ) ) {
    return rc;
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_state/mod.rs#L925 */
  return init_vote_account_state( ctx, vote_account, versioned, target_version, vote_init, clock );
}

/* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1182-L1216
   Note: this is very similar to initialize_account() but also does verify_bls_proof_of_possession() */
static int
initialize_account_v2( fd_exec_instr_ctx_t *         ctx,
                       fd_borrowed_account_t *       vote_account,
                       int                           target_version,
                       fd_vote_init_v2_t *           vote_init_v2,
                       fd_pubkey_t const *           signers[static FD_INSTR_SIGNERS_MAX],
                       ulong                         signers_cnt,
                       fd_sol_sysvar_clock_t const * clock ) {
  int rc;
  fd_vote_state_versioned_t * versioned = &ctx->runtime->vote_program.init_account.vote_state;

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1198 */
  rc = check_vote_account_length( vote_account, target_version );
  if( FD_UNLIKELY( rc ) ) return rc;

  rc = fd_vsv_get_state( vote_account->acc, versioned );
  if( FD_UNLIKELY( rc ) ) return rc;

  if( FD_UNLIKELY( !fd_vsv_is_uninitialized( versioned ) ) ) {
    return FD_EXECUTOR_INSTR_ERR_ACC_ALREADY_INITIALIZED;
  }

  rc = fd_vote_verify_authorized_signer( &vote_init_v2->node_pubkey, signers, signers_cnt );
  if( FD_UNLIKELY( rc ) ) {
    return rc;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1208-L1213 */
  rc = fd_vote_verify_bls_proof_of_possession(
    ctx,
    vote_account->acc->pubkey,
    vote_init_v2->authorized_voter_bls_pubkey,
    vote_init_v2->authorized_voter_bls_proof_of_possession
  );
  if( FD_UNLIKELY( rc ) ) {
    return rc;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_state/mod.rs#L1215 */
  return init_vote_account_state_v2( ctx, vote_account, versioned, target_version, vote_init_v2, clock );
}

/**********************************************************************/
/* mod vote_processor                                                 */
/**********************************************************************/

/* https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L21-L51 */
static int
process_authorize_with_seed_instruction( /* invoke_context */
                                         fd_exec_instr_ctx_t *       ctx,
                                         int                         target_version,
                                         fd_borrowed_account_t *     vote_account,
                                         fd_pubkey_t const *         new_authority,
                                         fd_vote_authorize_t const * authorization_type,
                                         fd_pubkey_t const *         current_authority_derived_key_owner,
                                         uchar const *               current_authority_derived_key_seed,
                                         ulong                       current_authority_derived_key_seed_len,
                                         int                         is_vote_authorize_with_bls_enabled ) {
  int rc = 0;

  /* https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L31 */
  rc = fd_sysvar_instr_acct_check( ctx, 1, &fd_sysvar_clock_id );
  if( FD_UNLIKELY( rc ) ) return rc;

  fd_sol_sysvar_clock_t clock_;
  fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
  if( FD_UNLIKELY( !clock ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

  fd_pubkey_t * expected_authority_keys[FD_INSTR_SIGNERS_MAX] = { 0 };
  ulong         expected_authority_keys_cnt             = 0UL;
  fd_pubkey_t   single_signer                           = { 0 };

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_processor.rs#L30-L42 */
  if( fd_instr_acc_is_signer_idx( ctx->instr, 2, &rc ) ) {

    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_processor.rs#L31 */
    fd_pubkey_t const * base_pubkey = NULL;
    rc = fd_exec_instr_ctx_get_key_of_account_at_index( ctx, 2UL, &base_pubkey );
    if( FD_UNLIKELY( rc ) ) return rc;

    /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_processor.rs#L34-L40 */
    expected_authority_keys[0] = &single_signer;
    rc = fd_pubkey_create_with_seed( ctx,
                                     base_pubkey->uc,
                                     (char const *)current_authority_derived_key_seed,
                                     current_authority_derived_key_seed_len,
                                     current_authority_derived_key_owner->uc,
                                     /* insert */ expected_authority_keys[0]->uc );
    if( FD_UNLIKELY( rc ) ) return rc;
    expected_authority_keys_cnt = 1UL;
  }

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_processor.rs#L43-L50 */
  return authorize(
      ctx,
      vote_account,
      target_version,
      new_authority,
      authorization_type,
      (fd_pubkey_t const **)expected_authority_keys,
      expected_authority_keys_cnt,
      clock,
      is_vote_authorize_with_bls_enabled
  );
}

/**********************************************************************/
/* Entry point for the Vote Program                                   */
/**********************************************************************/

// https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L57
int
fd_vote_program_execute( fd_exec_instr_ctx_t * ctx ) {
  /* FD-specific init */
  int rc = FD_EXECUTOR_INSTR_SUCCESS;

  // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L57
  FD_EXEC_CU_UPDATE( ctx, DEFAULT_COMPUTE_UNITS );

  /* https://github.com/anza-xyz/agave/blob/v3.1.1/programs/vote/src/vote_processor.rs#L64-L67 */
  fd_guarded_borrowed_account_t me = {0};
  FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( ctx, 0, &me );
  if( FD_UNLIKELY( !fd_pubkey_eq( fd_borrowed_account_get_owner( &me ), &fd_solana_vote_program_id ) ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_OWNER;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_processor.rs#L118-L119 */
  int target_version = VOTE_STATE_TARGET_VERSION_V4;

  // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L69
  fd_pubkey_t const * signers[FD_INSTR_SIGNERS_MAX] = { 0 };
  ulong               signers_cnt                   = 0UL;
  fd_exec_instr_ctx_get_signers( ctx, signers, &signers_cnt );

  int bls_pubkey_management_in_vote_account = FD_FEATURE_ACTIVE_BANK( ctx->bank, bls_pubkey_management_in_vote_account );
  int delay_commission_updates              = FD_FEATURE_ACTIVE_BANK( ctx->bank, delay_commission_updates );
  int commission_rate_in_basis_points       = FD_FEATURE_ACTIVE_BANK( ctx->bank, commission_rate_in_basis_points );
  int custom_commission_collector           = FD_FEATURE_ACTIVE_BANK( ctx->bank, custom_commission_collector );
  int block_revenue_sharing                 = FD_FEATURE_ACTIVE_BANK( ctx->bank, block_revenue_sharing );
  int validator_location_registration       = FD_FEATURE_ACTIVE_BANK( ctx->bank, validator_location_registration );
  int vote_account_initialize_v2            = 0;

  /* https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_processor.rs#L72-L76 */
  int is_vote_authorize_with_bls_enabled = bls_pubkey_management_in_vote_account;

  /* https://github.com/anza-xyz/agave/blob/v4.1.0-alpha.0/programs/vote/src/vote_processor.rs#L63-L70 */
  int is_init_account_v2_enabled =
      bls_pubkey_management_in_vote_account &&
      commission_rate_in_basis_points &&
      custom_commission_collector &&
      block_revenue_sharing &&
      vote_account_initialize_v2;

  fd_vote_instruction_t instruction[1];
  if( FD_UNLIKELY( !fd_vote_instruction_deserialize( instruction, ctx->instr->data, ctx->instr->data_sz ) ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
  }

  /* PLEASE PRESERVE SWITCH-CASE ORDERING TO MIRROR LABS IMPL:
   */
  switch( instruction->discriminant ) {

  /* InitializeAccount
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L32
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L71
   */
  case fd_vote_instruction_enum_initialize_account: {
    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L72
    rc = fd_sysvar_instr_acct_check( ctx, 1, &fd_sysvar_rent_id );
    if( FD_UNLIKELY( rc ) ) return rc;
    fd_rent_t rent_;
    fd_rent_t const * rent = fd_sysvar_cache_rent_read( ctx->sysvar_cache, &rent_ );
    if( FD_UNLIKELY( !rent ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    if( FD_UNLIKELY( fd_borrowed_account_get_lamports( &me ) <
                     fd_rent_exempt_minimum_balance( rent, fd_borrowed_account_get_data_len( &me ) ) ) )
      return FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L76
    rc = fd_sysvar_instr_acct_check( ctx, 2, &fd_sysvar_clock_id );
    if( FD_UNLIKELY( rc ) ) return rc;
    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L78
    rc = initialize_account( ctx, &me, target_version, &instruction->initialize_account, signers, signers_cnt, clock );

    if( FD_LIKELY( !rc ) ) {
      ctx->txn_out->accounts.new_vote[ ctx->instr->accounts[0].index_in_transaction ] = 1;
      ctx->txn_out->accounts.rm_vote[ ctx->instr->accounts[0].index_in_transaction ] = 0;
    }

    break;
  }

  /* Authorize
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L40
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L86
   *
   * Notes:
   * - Up to two signers: the vote authority and the authorized withdrawer.
   */
  case fd_vote_instruction_enum_authorize: {
    fd_pubkey_t const * voter_pubkey   = &instruction->authorize.pubkey;
    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L87
    rc = fd_sysvar_instr_acct_check( ctx, 1, &fd_sysvar_clock_id );
    if( FD_UNLIKELY( rc ) ) return rc;
    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    rc = authorize( ctx, &me, target_version, voter_pubkey, &instruction->authorize.vote_authorize, signers, signers_cnt, clock, is_vote_authorize_with_bls_enabled );

    break;
  }

  /* AuthorizeWithSeed
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L117
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L98
   */
  case fd_vote_instruction_enum_authorize_with_seed: {
    fd_vote_authorize_with_seed_args_t * args = &instruction->authorize_with_seed;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L99
    if( FD_UNLIKELY( ctx->instr->acct_cnt < 3 ) ) {
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    }

    rc = process_authorize_with_seed_instruction(
        ctx,
        target_version,
        &me,
        &args->new_authority,
        &args->authorization_type,
        &args->current_authority_derived_key_owner,
        args->current_authority_derived_key_seed,
        args->current_authority_derived_key_seed_len,
        is_vote_authorize_with_bls_enabled
    );

    break;
  }

  /* AuthorizeCheckedWithSeed
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L131
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L111
   */
  case fd_vote_instruction_enum_authorize_checked_with_seed: {
    fd_vote_authorize_checked_with_seed_args_t const * args = &instruction->authorize_checked_with_seed;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L112
    if( FD_UNLIKELY( ctx->instr->acct_cnt < 4 ) ) {
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    }

    // https://github.com/anza-xyz/agave/blob/v2.1.14/programs/vote/src/vote_processor.rs#L99-L100
    fd_pubkey_t const * new_authority = NULL;
    rc = fd_exec_instr_ctx_get_key_of_account_at_index( ctx, 3UL, &new_authority );
    if( FD_UNLIKELY( rc ) ) return rc;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L116
    if( FD_UNLIKELY( !fd_instr_acc_is_signer_idx( ctx->instr, 3, &rc ) ) ) {
      /* https://github.com/anza-xyz/agave/blob/v3.0.3/transaction-context/src/lib.rs#L789 */
      if( FD_UNLIKELY( !!rc ) ) break;
      // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L117
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_REQUIRED_SIGNATURE;
      break;
    }

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L119
    rc = process_authorize_with_seed_instruction(
        ctx,
        target_version,
        &me,
        new_authority,
        &args->authorization_type,
        &args->current_authority_derived_key_owner,
        args->current_authority_derived_key_seed,
        args->current_authority_derived_key_seed_len,
        is_vote_authorize_with_bls_enabled );

    break;
  }

  /* UpdateValidatorIdentity
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L65
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L130
   */
  case fd_vote_instruction_enum_update_validator_identity: {
    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L131
    if( FD_UNLIKELY( ctx->instr->acct_cnt < 2 ) ) {
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    }

    // https://github.com/anza-xyz/agave/blob/v2.1.14/programs/vote/src/vote_processor.rs#L118-L120
    fd_pubkey_t const * node_pubkey = NULL;
    rc = fd_exec_instr_ctx_get_key_of_account_at_index( ctx, 1UL, &node_pubkey );
    if( FD_UNLIKELY( rc ) ) return rc;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L135
    rc = update_validator_identity( ctx, target_version, &me, node_pubkey, signers, signers_cnt, custom_commission_collector );

    break;
  }

  // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L142
  case fd_vote_instruction_enum_update_commission: {

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L149
    fd_epoch_schedule_t epoch_schedule_;
    fd_epoch_schedule_t const * epoch_schedule = fd_sysvar_cache_epoch_schedule_read( ctx->sysvar_cache, &epoch_schedule_ );
    if( FD_UNLIKELY( !epoch_schedule ) ) {
      return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;
    }
    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L150

    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) {
      return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;
    }

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L145
    rc = update_commission(
        ctx,
        target_version,
        &me,
        instruction->update_commission,
        signers,
        signers_cnt,
        epoch_schedule,
        clock,
        delay_commission_updates
    );

    break;
  }

  /* Vote, VoteSwitch, UpdateVoteState, UpdateVoteStateSwitch,
   * CompactUpdateVoteState, CompactUpdateVoteStateSwitch, TowerSync,
   * TowerSyncSwitch
   *
   * These instructions were for Tower BFT.  They are always rejected.
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v5.0.0-alpha.1/programs/vote/src/vote_processor.rs#L176-L183
   */
  case fd_vote_instruction_enum_vote:
  case fd_vote_instruction_enum_vote_switch:
  case fd_vote_instruction_enum_update_vote_state:
  case fd_vote_instruction_enum_update_vote_state_switch:
  case fd_vote_instruction_enum_compact_update_vote_state:
  case fd_vote_instruction_enum_compact_update_vote_state_switch:
  case fd_vote_instruction_enum_tower_sync:
  case fd_vote_instruction_enum_tower_sync_switch:
    return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;

  /* Withdraw
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L57
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L216
   */
  case fd_vote_instruction_enum_withdraw: {
    if( FD_UNLIKELY( ctx->instr->acct_cnt < 2 ) ) {
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    }
    fd_rent_t rent_;
    fd_rent_t const * rent_sysvar = fd_sysvar_cache_rent_read( ctx->sysvar_cache, &rent_ );
    if( FD_UNLIKELY( !rent_sysvar ) )
      return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;
    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock_sysvar = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock_sysvar ) )
      return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    int deinitialized = 0;
    rc = withdraw(
        ctx,
        &me,
        target_version,
        instruction->withdraw,
        1UL,
        signers,
        signers_cnt,
        rent_sysvar,
        clock_sysvar,
        &deinitialized
    );

    if( FD_LIKELY( !rc && deinitialized ) ) {
      ctx->txn_out->accounts.new_vote[ ctx->instr->accounts[0].index_in_transaction ] = 0;
      ctx->txn_out->accounts.rm_vote[ ctx->instr->accounts[0].index_in_transaction ] = 1;
    }


    break;
  }

  /* AuthorizeChecked
   *
   * Instruction:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/sdk/program/src/vote/instruction.rs#L93
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L234
   *
   * Notes:
   * - Up to three signers: the vote authority, the authorized withdrawer, and the new authority.
   * - Feature gated, but live on mainnet.
   */
  case fd_vote_instruction_enum_authorize_checked: {
    if( FD_UNLIKELY( ctx->instr->acct_cnt < 4 ) ) {
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    }

    // https://github.com/anza-xyz/agave/blob/v2.1.14/programs/vote/src/vote_processor.rs#L243-L245
    fd_pubkey_t const * voter_pubkey = NULL;
    rc = fd_exec_instr_ctx_get_key_of_account_at_index( ctx, 3UL, &voter_pubkey );
    if( FD_UNLIKELY( rc ) ) return rc;

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L239
    if( FD_UNLIKELY( !fd_instr_acc_is_signer_idx( ctx->instr, 3, &rc ) ) ) {
      /* https://github.com/anza-xyz/agave/blob/v3.0.3/transaction-context/src/lib.rs#L789 */
      if( FD_UNLIKELY( !!rc ) ) break;

      rc = FD_EXECUTOR_INSTR_ERR_MISSING_REQUIRED_SIGNATURE;
      break;
    }

    // https://github.com/anza-xyz/agave/blob/v2.0.1/programs/vote/src/vote_processor.rs#L242
    rc = fd_sysvar_instr_acct_check( ctx, 1, &fd_sysvar_clock_id );
    if( FD_UNLIKELY( rc ) ) return rc;
    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    rc = authorize(
        ctx,
        &me,
        target_version,
        voter_pubkey,
        &instruction->authorize_checked,
        signers,
        signers_cnt,
        clock,
        is_vote_authorize_with_bls_enabled
    );
    break;
  }

  /* InitializeAccountV2
   *
   * Instruction:
   * https://github.com/anza-xyz/solana-sdk/blob/vote-interface%40v5.0.0/vote-interface/src/instruction.rs#L195-L200
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_processor.rs#L307-L324
   *
   * Notes:
   * - The code is identical to InitializeAccount, except calling the actual initialize_account_v2
   * - Feature gated.
   */
  case fd_vote_instruction_enum_initialize_account_v2: {
    /* https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_processor.rs#L308-L310 */
    if( FD_UNLIKELY( !is_init_account_v2_enabled ) ) {
      return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    }

    rc = fd_sysvar_instr_acct_check( ctx, 1, &fd_sysvar_rent_id );
    if( FD_UNLIKELY( rc ) ) return rc;
    fd_rent_t rent_;
    fd_rent_t const * rent = fd_sysvar_cache_rent_read( ctx->sysvar_cache, &rent_ );
    if( FD_UNLIKELY( !rent ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    if( FD_UNLIKELY( fd_borrowed_account_get_lamports( &me ) <
                     fd_rent_exempt_minimum_balance( rent, fd_borrowed_account_get_data_len( &me ) ) ) )
      return FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS;

    rc = fd_sysvar_instr_acct_check( ctx, 2, &fd_sysvar_clock_id );
    if( FD_UNLIKELY( rc ) ) return rc;
    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    rc = initialize_account_v2( ctx, &me, target_version, &instruction->initialize_account_v2, signers, signers_cnt, clock );

    if( FD_LIKELY( !rc ) ) {
      ctx->txn_out->accounts.new_vote[ ctx->instr->accounts[0].index_in_transaction ] = 1;
      ctx->txn_out->accounts.rm_vote[ ctx->instr->accounts[0].index_in_transaction ] = 0;
    }

    break;
  }

  /* UpdateCommissionBps (commission_rate_in_basis_points feature)
   *
   * Instruction:
   * https://github.com/anza-xyz/solana-sdk/blob/vote-interface%40v5.0.0/vote-interface/src/instruction.rs#L212-L221
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v4.0.0-alpha.0/programs/vote/src/vote_processor.rs#L325-L347
   *
   */
  case fd_vote_instruction_enum_update_commission_bps: {
    if( FD_UNLIKELY( !commission_rate_in_basis_points
                  || !delay_commission_updates ) ) {
      return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    }

    rc = update_commission_bps( ctx, &me, target_version, &instruction->update_commission_bps, signers, signers_cnt, block_revenue_sharing );

    break;
  }

  /* UpdateCommissionCollector (SIMD-0232)
   *
   * Instruction:
   * https://github.com/anza-xyz/solana-sdk/blob/vote-interface%40v5.0.0/vote-interface/src/instruction.rs#L202-L210
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_processor.rs#L383-L408
   *
   * Notes:
   * - Feature gated on custom_commission_collector
   */
  case fd_vote_instruction_enum_update_commission_collector: {
    /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_processor.rs#L384-L390 */
    if( FD_UNLIKELY( !custom_commission_collector ) ) {
      return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    }

    /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_processor.rs#L392 */
    if( FD_UNLIKELY( ctx->instr->acct_cnt < 3 ) ) {
      rc = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    }

    /* If instruction account 1 is the vote account itself, no account
       is borrowed.
       https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_processor.rs#L83-L98 */
    fd_pubkey_t const * collector_key = NULL;
    rc = fd_exec_instr_ctx_get_key_of_account_at_index( ctx, 1, &collector_key );
    if( FD_UNLIKELY( rc ) ) return rc;

    fd_guarded_borrowed_account_t collector = {0};
    fd_borrowed_account_t const * collector_account = NULL;
    if( !fd_pubkey_eq( collector_key, (fd_pubkey_t const *)me.acc->pubkey ) ) {
      FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( ctx, 1, &collector );
      collector_account = &collector;
    }

    /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.2/programs/vote/src/vote_processor.rs#L395-L398 */
    fd_rent_t rent_;
    fd_rent_t const * rent = fd_sysvar_cache_rent_read( ctx->sysvar_cache, &rent_ );
    if( FD_UNLIKELY( !rent ) ) return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;

    rc = update_commission_collector(
        ctx,
        &me,
        target_version,
        collector_account,
        &instruction->update_commission_collector,
        signers,
        signers_cnt,
        rent
    );

    break;
  }

  /* DepositDelegatorRewards (SIMD-0123)
   *
   * Instruction:
   * https://github.com/anza-xyz/solana-sdk/blob/vote-interface%40v5.0.0/vote-interface/src/instruction.rs#L223-L228
   *
   * Processor:
   * https://github.com/anza-xyz/agave/blob/b76028e061ed3bc794d1d802429b3315f02e5a51/programs/vote/src/vote_processor.rs#L391-L393
   *
   * Notes:
   * - Disabled, always fails with InvalidInstructionData
   */
  case fd_vote_instruction_enum_deposit_delegator_rewards: {
    rc = FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    break;
  }

  /* UpdateLocation (SIMD-0674 validator_location_registration feature)
   *
   * Notes:
   * - Feature gated on validator_location_registration
   * - Converts the vote account to a Vote State V5 account if it
   *   wasn't already.
   */
  case fd_vote_instruction_enum_update_location: {
    if( FD_UNLIKELY( !validator_location_registration ) ) {
      return FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA;
    }

    fd_sol_sysvar_clock_t clock_;
    fd_sol_sysvar_clock_t const * clock = fd_sysvar_cache_clock_read( ctx->sysvar_cache, &clock_ );
    if( FD_UNLIKELY( !clock ) ) {
      return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR;
    }

    rc = update_location( ctx, &me, target_version, &instruction->update_location, signers, signers_cnt, clock );
    break;
  }

  default:
    FD_LOG_CRIT(( "unsupported vote instruction: %u", instruction->discriminant ));
  }

  return rc;
}
