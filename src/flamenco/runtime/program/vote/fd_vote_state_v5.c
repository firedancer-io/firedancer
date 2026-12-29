#include "fd_vote_state_v5.h"
#include "fd_vote_utils.h"
#include "../fd_vote_program.h"
#include "../../fd_runtime.h"

int
fd_vote_state_v5_get_and_update_authorized_voter( fd_vote_state_v5_t * self,
                                                  fd_pubkey_t **       pubkey ) {
  *pubkey = &self->authorized_voter.pubkey;
  return FD_EXECUTOR_INSTR_SUCCESS;
}

int
fd_vote_state_v5_set_new_authorized_voter( fd_exec_instr_ctx_t * ctx,
                                           fd_vote_state_v5_t *  self,
                                           fd_pubkey_t const *   authorized_pubkey,
                                           ulong                 target_epoch,
                                           uchar const *         bls_pubkey,
                                           int                   authorized_withdrawer_signer,
                                           fd_pubkey_t const *   signers[ FD_INSTR_SIGNERS_MAX ],
                                           ulong                 signers_cnt ) {
  int rc = fd_vote_signature_verify( &self->authorized_voter.pubkey, authorized_withdrawer_signer, signers, signers_cnt );
  if( FD_UNLIKELY( rc ) ) return rc;

  if( FD_UNLIKELY( target_epoch<self->authorized_voter.epoch ) ) return FD_EXECUTOR_INSTR_ERR_INVALID_ARG;
  if( FD_UNLIKELY( target_epoch==self->authorized_voter.epoch ) ) {
    ctx->txn_out->err.custom_err = FD_VOTE_ERR_TOO_SOON_TO_REAUTHORIZE;
    return FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
  }

  self->authorized_voter = (fd_vote_state_v5_authorized_voter_t){ .epoch=target_epoch, .pubkey=*authorized_pubkey };

  if( FD_LIKELY( bls_pubkey ) ) memcpy( self->bls_pubkey_compressed, bls_pubkey, FD_BLS_PUBKEY_COMPRESSED_SZ );
  return FD_EXECUTOR_INSTR_SUCCESS;
}
