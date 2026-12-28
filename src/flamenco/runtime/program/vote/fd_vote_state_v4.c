#include "fd_vote_state_v4.h"
#include "fd_vote_codec_tmpl.h"
#include "fd_authorized_voters.h"
#include "fd_vote_state_versioned.h"
#include "fd_vote_utils.h"
#include "../fd_vote_program.h"
#include "../../fd_runtime.h"

static inline void
init_authorized_voters( fd_vote_authorized_voters_t * authorized_voters,
                        ulong                         epoch,
                        fd_pubkey_t const *           authorized_voter ) {
  fd_vote_authorized_voter_t * voter = fd_vote_authorized_voters_pool_ele_acquire( authorized_voters->pool );
  voter->epoch  = epoch;
  voter->pubkey = *authorized_voter;
  voter->prio   = voter->pubkey.uc[0];
  fd_vote_authorized_voters_treap_ele_insert( authorized_voters->treap, voter, authorized_voters->pool );
}

/* https://github.com/anza-xyz/solana-sdk/blob/vote-interface%40v7.3.0/vote-interface/src/state/vote_state_v4.rs#L85 */
void
fd_vote_state_v4_create_new_with_defaults( fd_pubkey_t const *           vote_pubkey,
                                           fd_vote_init_t const *        vote_init,
                                           fd_sol_sysvar_clock_t const * clock,
                                           fd_vote_state_versioned_t *   versioned /* out */ ) {
  fd_vote_state_versioned_new( versioned, fd_vote_state_versioned_enum_v4 );

  fd_vote_state_v4_t * vote_state              = &versioned->v4;
  vote_state->node_pubkey                      = vote_init->node_pubkey;
  vote_state->authorized_withdrawer            = vote_init->authorized_withdrawer;
  vote_state->inflation_rewards_commission_bps = (ushort)( vote_init->commission * 100 );
  vote_state->inflation_rewards_collector      = *vote_pubkey;
  vote_state->block_revenue_collector          = vote_init->node_pubkey;
  vote_state->block_revenue_commission_bps     = FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS;
  vote_state->has_bls_pubkey_compressed        = 0;

  init_authorized_voters( &vote_state->authorized_voters, clock->epoch, &vote_init->authorized_voter );
}

/* https://github.com/anza-xyz/solana-sdk/blob/vote-interface%40v7.3.0/vote-interface/src/state/vote_state_v4.rs#L102 */
void
fd_vote_state_v4_create_new( fd_vote_init_v2_t const *     vote_init_v2,
                             fd_pubkey_t const *           inflation_rewards_collector,
                             fd_pubkey_t const *           block_revenue_collector,
                             fd_sol_sysvar_clock_t const * clock,
                             fd_vote_state_versioned_t *   versioned /* out */ ) {
  fd_vote_state_versioned_new( versioned, fd_vote_state_versioned_enum_v4 );

  fd_vote_state_v4_t * vote_state              = &versioned->v4;
  vote_state->node_pubkey                      = vote_init_v2->node_pubkey;

  /* Important: BLS pubkey proof of possession MUST be validated first */
  vote_state->has_bls_pubkey_compressed        = 1;
  memcpy( vote_state->bls_pubkey_compressed, vote_init_v2->authorized_voter_bls_pubkey, FD_BLS_PUBKEY_COMPRESSED_SZ );

  vote_state->authorized_withdrawer            = vote_init_v2->authorized_withdrawer;
  vote_state->inflation_rewards_commission_bps = vote_init_v2->inflation_rewards_commission_bps;
  vote_state->inflation_rewards_collector      = *inflation_rewards_collector;
  vote_state->block_revenue_commission_bps     = vote_init_v2->block_revenue_commission_bps;
  vote_state->block_revenue_collector          = *block_revenue_collector;

  init_authorized_voters( &vote_state->authorized_voters, clock->epoch, &vote_init_v2->authorized_voter );
}

int
fd_vote_state_v4_set_vote_account_state( fd_exec_instr_ctx_t const * ctx,
                                         fd_borrowed_account_t *     vote_account,
                                         fd_vote_state_versioned_t * versioned ) {
  /* This is a horrible conditional expression in Agave.
     The terms were broken up into their own variables. */

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L359-L363 */
  fd_rent_t const * rent               = &ctx->bank->f.rent;
  int               resize_needed      = fd_borrowed_account_get_data_len( vote_account ) < FD_VOTE_STATE_V4_SZ;
  int               resize_rent_exempt = fd_rent_exempt_minimum_balance( rent, FD_VOTE_STATE_V4_SZ ) <= fd_borrowed_account_get_lamports( vote_account );

  /* The resize operation itself is part of the horrible conditional,
     but behind a short-circuit operator. */
  int resize_failed = 0;
  if( resize_needed && resize_rent_exempt ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L361-L363 */
    resize_failed =
      fd_borrowed_account_set_data_length( vote_account, FD_VOTE_STATE_V4_SZ ) != FD_EXECUTOR_INSTR_SUCCESS;
  }

  if( FD_UNLIKELY( resize_needed && ( !resize_rent_exempt || resize_failed ) ) ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L367 */
    return FD_EXECUTOR_INSTR_ERR_ACC_NOT_RENT_EXEMPT;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L370 */
  return fd_vsv_set_state( vote_account, versioned );
}

int
fd_vote_state_v4_get_and_update_authorized_voter( fd_vote_state_v4_t * self,
                                                  ulong                current_epoch,
                                                  fd_pubkey_t **       pubkey /* out */ ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L172-L175 */
  fd_vote_authorized_voter_t * authorized_voter =
      fd_authorized_voters_get_and_cache_authorized_voter_for_epoch( &self->authorized_voters,
                                                                  current_epoch );
  if( FD_UNLIKELY( !authorized_voter ) ) return FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA;
  *pubkey = &authorized_voter->pubkey;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L179-L180 */
  fd_authorized_voters_purge_authorized_voters( &self->authorized_voters, fd_ulong_sat_sub( current_epoch, 1UL ) );
  return FD_EXECUTOR_INSTR_SUCCESS;
}

int
fd_vote_state_v4_set_new_authorized_voter( fd_exec_instr_ctx_t * ctx,
                                           fd_vote_state_v4_t *  self,
                                           fd_pubkey_t const *   authorized_pubkey,
                                           ulong                 current_epoch,
                                           ulong                 target_epoch,
                                           uchar const *         bls_pubkey,
                                           int                   authorized_withdrawer_signer,
                                           fd_pubkey_t const *   signers[ FD_INSTR_SIGNERS_MAX ],
                                           ulong                 signers_cnt ) {
  int           rc;
  fd_pubkey_t * epoch_authorized_voter = NULL;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L140 */
  rc = fd_vote_state_v4_get_and_update_authorized_voter( self, current_epoch, &epoch_authorized_voter );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L141 */
  rc = fd_vote_signature_verify( epoch_authorized_voter, authorized_withdrawer_signer, signers, signers_cnt );
  if( FD_UNLIKELY( rc ) ) return rc;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L150-L152 */
  if( FD_UNLIKELY( fd_authorized_voters_contains( &self->authorized_voters, target_epoch ) ) ) {
    ctx->txn_out->err.custom_err = FD_VOTE_ERR_TOO_SOON_TO_REAUTHORIZE;
    return FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L154-L155 */
  if( FD_UNLIKELY( !fd_vote_authorized_voters_pool_free( self->authorized_voters.pool ) ) ) {
    FD_LOG_CRIT(( "invariant violation: max authorized voter count of vote account exceeded" ));
  }

  fd_vote_authorized_voter_t * ele =
      fd_vote_authorized_voters_pool_ele_acquire( self->authorized_voters.pool );
  ele->epoch  = target_epoch;
  ele->pubkey = *authorized_pubkey;
  ele->prio   = ele->pubkey.uc[0];
  fd_vote_authorized_voters_treap_ele_insert(
      self->authorized_voters.treap, ele, self->authorized_voters.pool );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/programs/vote/src/vote_state/handler.rs#L157-L159 */
  if( FD_LIKELY( bls_pubkey!=NULL ) ) {
    self->has_bls_pubkey_compressed = 1;
    memcpy( self->bls_pubkey_compressed, bls_pubkey, FD_BLS_PUBKEY_COMPRESSED_SZ );
  }

  return 0;
}
