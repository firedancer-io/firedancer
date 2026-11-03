#include "fd_event_runtime.h"
#include "../../disco/events/fd_event_report.h"
#include "../runtime/fd_system_ids.h"
#include "../runtime/sysvar/fd_sysvar_last_restart_slot.h"
#include "../runtime/sysvar/fd_sysvar_recent_hashes.h"
#include "../../ballet/blake3/fd_blake3.h"

FD_TL fd_event_reporter_t * fd_event_runtime_diff_tl = NULL;

FD_STATIC_ASSERT( sizeof(fd_event_runtime_stake_delegation_t)<=FD_EVENT_RUNTIME_DIFF_MTU, diff_mtu );
FD_STATIC_ASSERT( sizeof(fd_event_runtime_vote_account_t    )<=FD_EVENT_RUNTIME_DIFF_MTU, diff_mtu );
FD_STATIC_ASSERT( sizeof(fd_event_runtime_epoch_t           )<=FD_EVENT_RUNTIME_DIFF_MTU, diff_mtu );
FD_STATIC_ASSERT( sizeof(fd_event_runtime_rooted_t          )<=FD_EVENT_RUNTIME_DIFF_MTU, diff_mtu );
FD_STATIC_ASSERT( sizeof(fd_event_runtime_reward_t          )<=FD_EVENT_RUNTIME_DIFF_MTU, diff_mtu );
FD_STATIC_ASSERT( sizeof(fd_event_runtime_vote_write_t      )<=FD_EVENT_RUNTIME_DIFF_MTU, diff_mtu );

FD_STATIC_ASSERT( FD_EVENT_RUNTIME_TXN_ACCOUNT_DIFFS_MAX    ==MAX_TX_ACCOUNT_LOCKS, runtime_txn_schema_accounts );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_TXN_WRITABLE_ACCOUNTS_MAX==MAX_TX_ACCOUNT_LOCKS, runtime_txn_schema_accounts );
FD_STATIC_ASSERT( FD_EVENT_RUNTIME_TXN_READONLY_ACCOUNTS_MAX==MAX_TX_ACCOUNT_LOCKS, runtime_txn_schema_accounts );

#define REPORT_DIFF( call ) do {                                      \
    fd_event_reporter_t * _tl = fd_event_tl;                          \
    if( fd_event_runtime_diff_tl ) fd_event_tl = fd_event_runtime_diff_tl; \
    call;                                                             \
    fd_event_tl = _tl;                                                \
  } while(0)

static void
stake_delegation_txn_emit( fd_txn_in_t      const * txn_in,
                           fd_bank_t        const * bank,
                           fd_pubkey_t      const * pubkey,
                           fd_stake_state_t const * stake_state );

void
fd_event_runtime_txn_emit( fd_txn_in_t  const * txn_in,
                           fd_txn_out_t const * txn_out,
                           fd_bank_t    const * bank ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  if( FD_UNLIKELY( !txn_in || !txn_in->txn || !bank ) ) return;

  fd_event_runtime_txn_t ev = {0};

  /* Identity */
  uchar const *    payload = (uchar const *)txn_in->txn->payload;
  fd_txn_t const * txn_d   = TXN( txn_in->txn );
  fd_memcpy( ev.signature, payload + txn_d->signature_off, 64UL );
  fd_memcpy( ev.blockhash,       txn_out->details.blockhash.uc, 32UL );
  fd_memcpy( ev.fec_merkle_root, txn_in->fec_merkle_root,       32UL );
  if( FD_LIKELY( txn_out->accounts.cnt>0UL ) ) {
    fd_memcpy( ev.fee_payer, txn_out->accounts.keys[ 0 ].uc, 32UL );
  }

  ev.bank_seq             = bank->bank_seq;
  ev.slot                 = bank->f.slot;
  ev.epoch                = bank->f.epoch;
  ev.index_in_slot        = txn_in->index_in_slot;
  ev.commit_index_in_slot = txn_out->err.is_committable ? txn_out->details.commit_index_in_slot : 0UL;

  /* Flags */
  ev.is_bundle      = !!txn_in->bundle.is_bundle;
  ev.is_committable = !!txn_out->err.is_committable;
  ev.is_fees_only   = !!txn_out->err.is_fees_only;

  /* Errors */
  ev.txn_err       = fd_event_txn_err_from_txn_err( txn_out->err.txn_err );
  int is_instr_err = ( txn_out->err.txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR );
  ev.exec_err      = is_instr_err ? fd_event_exec_err_from_exec_err          ( txn_out->err.exec_err      ) : FD_EVENT_RUNTIME_TXN_EXEC_ERR_SUCCESS;
  ev.exec_err_kind = is_instr_err ? fd_event_exec_err_kind_from_exec_err_kind( txn_out->err.exec_err_kind ) : FD_EVENT_RUNTIME_TXN_EXEC_ERR_KIND_NONE;
  ev.exec_err_idx  = is_instr_err ? txn_out->err.exec_err_idx : UINT_MAX;
  ev.custom_err    = ( is_instr_err && txn_out->err.exec_err==FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR )
                       ? txn_out->err.custom_err : UINT_MAX;

  /* Compute budget */
  fd_compute_budget_details_t const * cb = &txn_out->details.compute_budget;
  ev.compute_unit_limit              = cb->compute_unit_limit;
  ev.compute_unit_price              = cb->compute_unit_price;
  ev.compute_units_consumed          = (cb->compute_unit_limit > cb->compute_meter)
                                         ? cb->compute_unit_limit - cb->compute_meter : 0UL;
  ev.heap_size                       = cb->heap_size;
  ev.num_builtin_instrs              = cb->num_builtin_instrs;
  ev.num_non_builtin_instrs          = cb->num_non_builtin_instrs;
  ev.loaded_accounts_data_size       = txn_out->details.loaded_accounts_data_size;
  ev.loaded_accounts_data_size_limit = cb->loaded_accounts_data_size_limit;
  ev.accounts_resize_delta           = txn_out->details.accounts_resize_delta;

  /* Fees */
  ev.execution_fee   = txn_out->details.execution_fee;
  ev.priority_fee    = txn_out->details.priority_fee;
  ev.tips            = txn_out->details.tips;
  ev.signature_count = txn_out->details.signature_count;

  /* Cost tracker */
  fd_usage_cost_details_t const * c = &txn_out->details.txn_cost.transaction;
  ev.cost_signature                    = c->signature_cost;
  ev.cost_write_lock                   = c->write_lock_cost;
  ev.cost_data_bytes                   = c->data_bytes_cost;
  ev.cost_programs_execution           = c->programs_execution_cost;
  ev.cost_loaded_accounts_data_size    = c->loaded_accounts_data_size_cost;
  ev.cost_allocated_accounts_data_size = c->allocated_accounts_data_size;

  /* account_diffs: the accounts this transaction stores */
  fd_event_runtime_bundle_txn_t * bundle_txn = NULL;
  if( FD_UNLIKELY( fd_event_runtime_bundle_captured( txn_in ) ) ) {
    bundle_txn = &txn_in->bundle.event_capture->txn[ txn_in->bundle.prev_txn_cnt ];
    if( FD_UNLIKELY( bundle_txn->txn_out!=txn_out ) ) bundle_txn = NULL;
  }
  ulong diff_cnt = 0UL;
  if( FD_UNLIKELY( bundle_txn ) ) {
    if( FD_LIKELY( txn_out->err.is_committable && !txn_out->err.txn_err ) ) {
      for( ulong j=0UL; j<bundle_txn->stake_cnt; j++ ) {
        fd_event_runtime_bundle_stake_t const * st = &bundle_txn->stake[ j ];
        stake_delegation_txn_emit( txn_in, bank, &st->pubkey, st->remove ? NULL : &st->state );
      }
    }
    diff_cnt = bundle_txn->diff_cnt;
    fd_memcpy( ev.account_diffs, bundle_txn->diff, diff_cnt*sizeof(fd_event_runtime_txn_account_diffs_t) );
    bundle_txn->txn_out = NULL;
  } else {
    for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
      if( diff_cnt>=FD_EVENT_RUNTIME_TXN_ACCOUNT_DIFFS_MAX ) break;
      fd_acc_t const * acc = txn_out->accounts.account[ i ];
      if( FD_UNLIKELY( !acc ) ) continue;
      if( !txn_out->accounts.is_writable[ i ] ) continue;

      if( !acc->commit ) continue;
      if( !txn_out->err.txn_err && !txn_out->accounts.touched[ i ] ) continue;
      if( !acc->lamports && !acc->prior_lamports ) continue;

      fd_event_runtime_txn_account_diffs_t * d = &ev.account_diffs[ diff_cnt++ ];
      fd_memcpy( d->pubkey,     txn_out->accounts.keys[ i ].uc, 32UL );
      fd_memcpy( d->owner,      acc->owner,                     32UL );
      fd_memcpy( d->prev_owner, acc->prior_owner,               32UL );
      d->lamports      = acc->lamports;
      d->prev_lamports = acc->prior_lamports;
      d->data_sz       = acc->data_len;
      d->prev_data_sz  = acc->prior_data_len;
      d->is_executable   = !!acc->executable;
      d->is_stake_update = !!txn_out->accounts.stake_update[ i ];
      d->is_vote_update  = !!txn_out->accounts.vote_update [ i ];
      d->is_new_vote     = !!txn_out->accounts.new_vote    [ i ];
      d->is_rm_vote      = !!txn_out->accounts.rm_vote     [ i ];
    }
  }
  ev.account_diffs_cnt = diff_cnt;

  /* writable / readonly account lists */
  ulong w_cnt = 0UL, r_cnt = 0UL;
  for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
    fd_acc_t const * acc = txn_out->accounts.account[ i ];
    if( FD_UNLIKELY( !acc ) ) continue;
    if( txn_out->accounts.is_writable[ i ] ) {
      if( w_cnt<FD_EVENT_RUNTIME_TXN_WRITABLE_ACCOUNTS_MAX ) fd_memcpy( ev.writable_accounts[ w_cnt++ ], txn_out->accounts.keys[ i ].uc, 32UL );
    } else {
      if( r_cnt<FD_EVENT_RUNTIME_TXN_READONLY_ACCOUNTS_MAX ) fd_memcpy( ev.readonly_accounts[ r_cnt++ ], txn_out->accounts.keys[ i ].uc, 32UL );
    }
  }
  ev.writable_accounts_cnt = w_cnt;
  ev.readonly_accounts_cnt = r_cnt;

  /* program_ids: walk top-level instructions, dedupe in first-occurrence order */
  ulong p_cnt = 0UL;
  for( ushort ii=0; ii<txn_d->instr_cnt; ii++ ) {
    if( p_cnt>=FD_EVENT_RUNTIME_TXN_PROGRAM_IDS_MAX ) break;
    uchar pid_idx = txn_d->instr[ ii ].program_id;
    if( (ulong)pid_idx>=txn_out->accounts.cnt ) continue;
    uchar const * pid = txn_out->accounts.keys[ pid_idx ].uc;
    int seen = 0;
    for( ulong j=0UL; j<p_cnt; j++ ) {
      if( memcmp( ev.program_ids[ j ], pid, 32UL )==0 ) { seen = 1; break; }
    }
    if( !seen ) fd_memcpy( ev.program_ids[ p_cnt++ ], pid, 32UL );
  }
  ev.program_ids_cnt = p_cnt;

  fd_event_report_runtime_txn( &ev );
}

FD_STATIC_ASSERT( FD_EVENT_RUNTIME_BUNDLE_DIFF_MAX==sizeof(((fd_event_runtime_txn_t *)0)->account_diffs)/sizeof(fd_event_runtime_txn_account_diffs_t), bundle_diff_max );

static int
bundle_has_delegation( ulong         lamports,
                       uchar const * owner,
                       uchar const * data,
                       ulong         data_len ) {
  if( !lamports || memcmp( owner, fd_solana_stake_program_id.uc, 32UL ) ) return 0;
  fd_stake_state_t const * stake_state = fd_stake_state_view( data, data_len );
  return stake_state && stake_state->stake_type==FD_STAKE_STATE_STAKE;
}

static void
bundle_acct_hash( uchar *       hash,
                  ulong         lamports,
                  int           executable,
                  ulong         data_len,
                  uchar const * owner,
                  uchar const * data ) {
  fd_blake3_t b3[1];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, &lamports,   sizeof(ulong) );
  fd_blake3_append( b3, &executable, sizeof(int)   );
  fd_blake3_append( b3, &data_len,   sizeof(ulong) );
  fd_blake3_append( b3, owner,       32UL          );
  fd_blake3_append( b3, data,        data_len      );
  fd_blake3_fini( b3, hash );
}

#define BUNDLE_STAKE_NONE   (0)
#define BUNDLE_STAKE_UPSERT (1)
#define BUNDLE_STAKE_REMOVE (2)

static int
bundle_stake_action( fd_bank_t const *          bank,
                     fd_stake_history_t const * stake_history,
                     fd_stake_state_t const *   stake_state,
                     int                        prior_has_delegation,
                     int                        account_changed ) {
  if( !stake_state || stake_state->stake_type!=FD_STAKE_STATE_STAKE ) {
    return prior_has_delegation ? BUNDLE_STAKE_REMOVE : BUNDLE_STAKE_NONE;
  }
  if( prior_has_delegation && !account_changed ) return BUNDLE_STAKE_NONE;

  if( FD_FEATURE_ACTIVE_BANK( bank, remove_inactive_stakes ) ) {
    int                        use_fp_stake_math = FD_FEATURE_ACTIVE_BANK( bank, upgrade_bpf_stake_program_to_v5_1 );
    ulong                      warmup_epoch      = bank->f.warmup_cooldown_rate_epoch;
    fd_delegation_t const *    delegation        = &stake_state->stake.stake.delegation;
    if( fd_delegation_is_inactive( delegation, bank->f.epoch, stake_history, &warmup_epoch, use_fp_stake_math ) &&
        fd_delegation_is_inactive( delegation, fd_ulong_sat_sub( bank->f.epoch, 1UL ), stake_history, &warmup_epoch, use_fp_stake_math ) ) {
      return BUNDLE_STAKE_REMOVE;
    }
  }

  return BUNDLE_STAKE_UPSERT;
}

void
fd_event_runtime_bundle_txn_prepare( fd_txn_in_t  const * txn_in,
                                     fd_txn_out_t const * txn_out ) {
  fd_event_runtime_bundle_t * capture = txn_in->bundle.event_capture;
  ulong                       idx     = txn_in->bundle.prev_txn_cnt;
  FD_TEST( capture && idx<FD_PACK_MAX_TXN_PER_BUNDLE );
  if( !idx ) capture->acct_cnt = 0UL;

  fd_event_runtime_bundle_txn_t * t = &capture->txn[ idx ];
  t->txn_out   = NULL;
  t->diff_cnt  = 0UL;
  t->stake_cnt = 0UL;
  t->carry_cnt = 0UL;

  for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
    for( ulong p=idx; p>0UL; p-- ) {
      fd_txn_out_t * owner = txn_in->bundle.prev_txn_outs[ p-1UL ];
      ulong k = 0UL;
      while( k<owner->accounts.cnt &&
             !( owner->accounts.account_acquired[ k ] && fd_pubkey_eq( &owner->accounts.keys[ k ], &txn_out->accounts.keys[ i ] ) ) ) k++;
      if( k==owner->accounts.cnt ) continue;

      fd_event_runtime_bundle_carry_t * c = &t->carry[ t->carry_cnt++ ];
      c->owner     = owner;
      c->owner_idx = k;
      c->idx       = i;
      c->touched   = owner->accounts.touched[ k ];
      owner->accounts.touched[ k ] = 0;
      break;
    }
  }
}

void
fd_event_runtime_bundle_txn_capture( fd_txn_in_t const *        txn_in,
                                     fd_txn_out_t *             txn_out,
                                     fd_bank_t   const *        bank,
                                     fd_stake_history_t const * stake_history ) {
  fd_event_runtime_bundle_t *     capture = txn_in->bundle.event_capture;
  fd_event_runtime_bundle_txn_t * t       = &capture->txn[ txn_in->bundle.prev_txn_cnt ];
  t->txn_out = txn_out;

  if( FD_LIKELY( !txn_out->err.txn_err && txn_out->err.is_committable ) ) {
    for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
      fd_acc_t const * acc = txn_out->accounts.account[ i ];
      if( FD_UNLIKELY( !acc ) ) continue;
      if( !txn_out->accounts.is_writable[ i ] || !txn_out->accounts.touched[ i ] ) continue;

      int is_stake = !memcmp( acc->owner, fd_solana_stake_program_id.uc, 32UL );
      int is_vote  = !is_stake && !memcmp( acc->owner, fd_solana_vote_program_id.uc, 32UL );

      ulong prior_lamports = txn_out->accounts.starting_lamports[ i ];
      if( t->diff_cnt<FD_EVENT_RUNTIME_BUNDLE_DIFF_MAX && ( acc->lamports || prior_lamports ) ) {
        fd_event_runtime_txn_account_diffs_t * d = &t->diff[ t->diff_cnt++ ];
        fd_memcpy( d->pubkey,     txn_out->accounts.keys[ i ].uc,           32UL );
        if( acc->lamports ) fd_memcpy( d->owner, acc->owner, 32UL );
        else                fd_memset( d->owner, 0,          32UL );
        fd_memcpy( d->prev_owner, txn_out->accounts.starting_owner[ i ].uc, 32UL );
        d->lamports        = acc->lamports;
        d->prev_lamports   = prior_lamports;
        d->data_sz         = acc->lamports ? acc->data_len : 0UL;
        d->prev_data_sz    = txn_out->accounts.starting_data_len[ i ];
        d->is_executable   = acc->lamports && acc->executable;
        d->is_stake_update = is_stake;
        d->is_vote_update  = is_vote;
        d->is_new_vote     = !!txn_out->accounts.new_vote[ i ];
        d->is_rm_vote      = !!txn_out->accounts.rm_vote [ i ];
      }

      fd_event_runtime_bundle_acct_t * prior = NULL;
      for( ulong j=0UL; j<capture->acct_cnt; j++ ) {
        if( capture->acct[ j ].acc==acc ) { prior = &capture->acct[ j ]; break; }
      }

      int   prior_has_delegation;
      uchar prior_hash[ 32 ];
      if( prior ) {
        prior_has_delegation = prior->has_delegation;
        fd_memcpy( prior_hash, prior->hash, 32UL );
      } else {
        prior_has_delegation = bundle_has_delegation( acc->prior_lamports, acc->prior_owner, acc->prior_data, acc->prior_data_len );
        if( prior_has_delegation ) {
          bundle_acct_hash( prior_hash, acc->prior_lamports, acc->prior_executable, acc->prior_data_len, acc->prior_owner, acc->prior_data );
        }
      }

      /* A delegated stake account closed and reassigned away from the
         stake program still needs its removal reported. */
      if( is_stake || prior_has_delegation ) {
        fd_stake_state_t const * stake_state = fd_stakes_get_state( acc );
        int account_changed = 1;
        if( prior_has_delegation && stake_state && stake_state->stake_type==FD_STAKE_STATE_STAKE ) {
          uchar hash[ 32 ];
          bundle_acct_hash( hash, acc->lamports, acc->executable, acc->data_len, acc->owner, acc->data );
          account_changed = !!memcmp( hash, prior_hash, 32UL );
        }

        int action = bundle_stake_action( bank, stake_history, stake_state, prior_has_delegation, account_changed );
        if( action!=BUNDLE_STAKE_NONE ) {
          fd_event_runtime_bundle_stake_t * st = &t->stake[ t->stake_cnt++ ];
          st->pubkey = txn_out->accounts.keys[ i ];
          st->remove = action==BUNDLE_STAKE_REMOVE;
          if( !st->remove ) st->state = *stake_state;
        }
      }

      if( !prior ) {
        FD_TEST( capture->acct_cnt<sizeof(capture->acct)/sizeof(capture->acct[0]) );
        prior      = &capture->acct[ capture->acct_cnt++ ];
        prior->acc = acc;
      }
      prior->has_delegation = bundle_has_delegation( acc->lamports, acc->owner, acc->data, acc->data_len );
      if( prior->has_delegation ) {
        bundle_acct_hash( prior->hash, acc->lamports, acc->executable, acc->data_len, acc->owner, acc->data );
      }
    }
  }

  for( ulong j=0UL; j<t->carry_cnt; j++ ) {
    fd_event_runtime_bundle_carry_t const * c = &t->carry[ j ];
    c->owner->accounts.touched[ c->owner_idx ] = c->touched;
    if( !c->owner->accounts.account_acquired[ c->owner_idx ] ) txn_out->accounts.touched[ c->idx ] |= c->touched;
  }
}

static void
stake_delegation_txn_emit( fd_txn_in_t      const * txn_in,
                           fd_bank_t        const * bank,
                           fd_pubkey_t      const * pubkey,
                           fd_stake_state_t const * stake_state ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  if( FD_UNLIKELY( !txn_in || !txn_in->txn || !bank ) ) return;

  fd_event_runtime_stake_delegation_t ev = {0};

  ev.bank_seq      = bank->bank_seq;
  ev.slot          = bank->f.slot;
  ev.epoch         = bank->f.epoch;
  ev.index_in_slot = txn_in->index_in_slot;

  uchar const *    payload = (uchar const *)txn_in->txn->payload;
  fd_txn_t const * txn_d   = TXN( txn_in->txn );
  fd_memcpy( ev.signature, payload + txn_d->signature_off, 64UL );

  fd_memcpy( ev.stake_account, pubkey->uc, 32UL );

  if( FD_LIKELY( stake_state ) ) {
    ev.kind = FD_EVENT_RUNTIME_STAKE_DELEGATION_KIND_UPSERT;
    fd_memcpy( ev.vote_account, stake_state->stake.stake.delegation.voter_pubkey.uc, 32UL );
    ev.stake              = stake_state->stake.stake.delegation.stake;
    ev.activation_epoch   = stake_state->stake.stake.delegation.activation_epoch;
    ev.deactivation_epoch = stake_state->stake.stake.delegation.deactivation_epoch;
    ev.credits_observed   = stake_state->stake.stake.credits_observed;
  } else {
    ev.kind = FD_EVENT_RUNTIME_STAKE_DELEGATION_KIND_REMOVE;
  }

  fd_event_report_runtime_stake_delegation( &ev );
}

void
fd_event_runtime_stake_delegation_emit( fd_txn_in_t      const * txn_in,
                                        fd_bank_t        const * bank,
                                        fd_pubkey_t      const * pubkey,
                                        fd_stake_state_t const * stake_state ) {
  if( FD_UNLIKELY( txn_in && fd_event_runtime_bundle_captured( txn_in ) ) ) return;
  stake_delegation_txn_emit( txn_in, bank, pubkey, stake_state );
}

static void
fd_event_runtime_stake_delegation_entry_emit( ulong             bank_seq,
                                              ulong             slot,
                                              ulong             epoch,
                                              int               kind,
                                              uchar const *     stake_account,
                                              uchar const *     vote_account,
                                              ulong             stake,
                                              ulong             activation_epoch,
                                              ulong             deactivation_epoch,
                                              ulong             credits_observed ) {
  if( FD_UNLIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_stake_delegation_t ev = {0};

  ev.bank_seq      = bank_seq;
  ev.slot          = slot;
  ev.epoch         = epoch;
  ev.index_in_slot = ULONG_MAX;
  ev.kind          = kind;

  fd_memcpy( ev.stake_account, stake_account, 32UL );
  fd_memcpy( ev.vote_account,  vote_account,  32UL );
  ev.stake              = stake;
  ev.activation_epoch   = activation_epoch;
  ev.deactivation_epoch = deactivation_epoch;
  ev.credits_observed   = credits_observed;

  REPORT_DIFF( fd_event_report_runtime_stake_delegation( &ev ) );
}

void
fd_event_runtime_stake_delegation_remove_emit( fd_bank_t const * bank,
                                               uchar const *     stake_account ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_stake_delegation_t ev = {0};
  ev.bank_seq      = bank->bank_seq;
  ev.slot          = bank->f.slot;
  ev.epoch         = bank->f.epoch;
  ev.index_in_slot = ULONG_MAX;
  ev.kind          = FD_EVENT_RUNTIME_STAKE_DELEGATION_KIND_REMOVE;
  fd_memcpy( ev.stake_account, stake_account, 32UL );

  REPORT_DIFF( fd_event_report_runtime_stake_delegation( &ev ) );
}

void
fd_event_runtime_stake_delegation_payout_emit( fd_bank_t const * bank,
                                               uchar const *     stake_account,
                                               uchar const *     vote_account,
                                               ulong             stake,
                                               ulong             activation_epoch,
                                               ulong             deactivation_epoch,
                                               ulong             credits_observed ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  fd_event_runtime_stake_delegation_entry_emit( bank->bank_seq, bank->f.slot, bank->f.epoch, FD_EVENT_RUNTIME_STAKE_DELEGATION_KIND_REWARD,
                                                stake_account, vote_account, stake,
                                                activation_epoch, deactivation_epoch, credits_observed );
}

/* Boundary processing runs single-threaded; pieces of the runtime_epoch event computed
   at different points are stashed here and emitted together at the end of the boundary. */

static FD_TL struct {
  fd_event_runtime_epoch_stake_history_sysvar_t stake_history;
  fd_event_runtime_epoch_epoch_rewards_sysvar_t epoch_rewards;

  ulong staked_vote_accounts;
  ulong top_votes_eligible;

  ulong vote_cnt;  /* runtime_vote_account rows emitted this boundary */
  ulong min_stake; /* smallest stake among them */

  uchar features[ 16 ][ 32 ];
  ulong feature_cnt;

  ulong vat_burn_per_vote_account;
} fd_event_runtime_epoch_summary;

void
fd_event_runtime_epoch_vat_burn( ulong burn_per_vote_account ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  fd_event_runtime_epoch_summary.vat_burn_per_vote_account = burn_per_vote_account;
}

void
fd_event_runtime_epoch_feature( uchar const * feature_id ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  if( FD_UNLIKELY( fd_event_runtime_epoch_summary.feature_cnt>=16UL ) ) {
    FD_LOG_WARNING(( "runtime_epoch feature_activations overflow (cap 16), dropping activation" ));
    return;
  }
  fd_memcpy( fd_event_runtime_epoch_summary.features[ fd_event_runtime_epoch_summary.feature_cnt++ ], feature_id, 32UL );
}

void
fd_event_runtime_epoch_stake_history( fd_stake_history_entry_t const * entry ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  fd_event_runtime_epoch_summary.stake_history.epoch        = entry->epoch;
  fd_event_runtime_epoch_summary.stake_history.effective    = entry->effective;
  fd_event_runtime_epoch_summary.stake_history.activating   = entry->activating;
  fd_event_runtime_epoch_summary.stake_history.deactivating = entry->deactivating;
}

void
fd_event_runtime_epoch_rewards( fd_sysvar_epoch_rewards_t const * epoch_rewards ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  fd_event_runtime_epoch_summary.epoch_rewards.total_rewards                      = epoch_rewards->total_rewards;
  fd_event_runtime_epoch_summary.epoch_rewards.distributed                        = epoch_rewards->distributed_rewards;
  fd_event_runtime_epoch_summary.epoch_rewards.distribution_starting_block_height = epoch_rewards->distribution_starting_block_height;
  fd_event_runtime_epoch_summary.epoch_rewards.num_partitions                     = epoch_rewards->num_partitions;
  fd_event_runtime_epoch_summary.epoch_rewards.total_points                       = epoch_rewards->total_points.ud;
  fd_memcpy( fd_event_runtime_epoch_summary.epoch_rewards.parent_blockhash, epoch_rewards->parent_blockhash.uc, 32UL );
}

void
fd_event_runtime_epoch_votes( ulong staked_vote_accounts,
                              ulong top_votes_eligible ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  fd_event_runtime_epoch_summary.staked_vote_accounts = staked_vote_accounts;
  fd_event_runtime_epoch_summary.top_votes_eligible   = top_votes_eligible;
}

void
fd_event_runtime_vote_account_emit( fd_bank_t const *          bank,
                                    uchar const *              pubkey,
                                    uchar const *              node_account,
                                    ulong                      stake,
                                    uint                       commission_bps,
                                    int                        has_commission_t_2,
                                    uint                       commission_t_2_bps,
                                    int                        has_commission_t_3,
                                    uint                       commission_t_3_bps,
                                    uint                       reward_commission_bps,
                                    fd_epoch_credits_t const * epoch_credits ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  if( !fd_event_runtime_epoch_summary.vote_cnt || stake<fd_event_runtime_epoch_summary.min_stake ) {
    fd_event_runtime_epoch_summary.min_stake = stake;
  }

  fd_event_runtime_epoch_summary.vote_cnt++;

  fd_event_runtime_vote_account_t ev = {0};

  ev.bank_seq = bank->bank_seq;
  ev.slot     = bank->f.slot;
  ev.epoch    = bank->f.epoch;

  fd_memcpy( ev.pubkey,       pubkey,       32UL );
  fd_memcpy( ev.node_account, node_account, 32UL );

  ev.stake                 = stake;
  ev.commission_bps        = commission_bps;
  ev.has_commission_t_2    = !!has_commission_t_2;
  ev.commission_t_2_bps    = has_commission_t_2 ? commission_t_2_bps : 0U;
  ev.has_commission_t_3    = !!has_commission_t_3;
  ev.commission_t_3_bps    = has_commission_t_3 ? commission_t_3_bps : 0U;
  ev.reward_commission_bps = reward_commission_bps;
  ev.credits               = epoch_credits->cnt ? epoch_credits->base_credits + epoch_credits->credits_delta     [ epoch_credits->cnt-1UL ] : 0UL;
  ev.prev_credits          = epoch_credits->cnt ? epoch_credits->base_credits + epoch_credits->prev_credits_delta[ epoch_credits->cnt-1UL ] : 0UL;
  ev.epoch_credits_cnt     = epoch_credits->cnt;

  REPORT_DIFF( fd_event_report_runtime_vote_account( &ev ) );
}

void
fd_event_runtime_vote_write_emit( fd_bank_t const * bank,
                                  uchar const *     vote_account,
                                  uchar const *     owner,
                                  ulong             lamports,
                                  ulong             data_sz,
                                  int               kind,
                                  ulong             cert_slot,
                                  ulong             credits_added,
                                  ulong             credits_after,
                                  ulong             vote_slot,
                                  long              vote_timestamp,
                                  ulong             root_slot ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_vote_write_t ev = {
    .bank_seq       = bank->bank_seq,
    .slot           = bank->f.slot,
    .epoch          = bank->f.epoch,
    .kind           = kind,
    .cert_slot      = cert_slot,
    .credits_added  = credits_added,
    .credits_after  = credits_after,
    .vote_slot      = vote_slot,
    .vote_timestamp = vote_timestamp,
    .root_slot      = root_slot,
    .lamports       = lamports,
    .data_sz        = data_sz,
  };
  fd_memcpy( ev.vote_account, vote_account, 32UL );
  fd_memcpy( ev.owner,        owner,        32UL );
  REPORT_DIFF( fd_event_report_runtime_vote_write( &ev ) );
}

void
fd_event_runtime_epoch_emit( fd_bank_t const * bank ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_epoch_t ev = {0};

  ev.bank_seq    = bank->bank_seq;
  ev.slot        = bank->f.slot;
  ev.parent_slot = bank->f.parent_slot;
  ev.epoch       = bank->f.epoch;

  ev.total_effective_stake    = bank->f.total_effective_stake;
  ev.total_activating_stake   = bank->f.total_activating_stake;
  ev.total_deactivating_stake = bank->f.total_deactivating_stake;
  ev.total_epoch_stake        = bank->f.total_epoch_stake;

  ev.num_staked_vote_accounts = fd_event_runtime_epoch_summary.staked_vote_accounts;
  ev.num_vote_accounts        = fd_event_runtime_epoch_summary.vote_cnt;
  ev.num_top_votes_eligible   = fd_event_runtime_epoch_summary.top_votes_eligible;
  ev.top_votes_min_stake      = fd_event_runtime_epoch_summary.min_stake;

  ev.stake_history_sysvar = fd_event_runtime_epoch_summary.stake_history;

  ev.epoch_schedule_sysvar.slots_per_epoch             = bank->f.epoch_schedule.slots_per_epoch;
  ev.epoch_schedule_sysvar.leader_schedule_slot_offset = bank->f.epoch_schedule.leader_schedule_slot_offset;
  ev.epoch_schedule_sysvar.warmup                      = !!bank->f.epoch_schedule.warmup;
  ev.epoch_schedule_sysvar.first_normal_epoch          = bank->f.epoch_schedule.first_normal_epoch;
  ev.epoch_schedule_sysvar.first_normal_slot           = bank->f.epoch_schedule.first_normal_slot;

  for( ulong i=0UL; i<fd_event_runtime_epoch_summary.feature_cnt; i++ ) {
    fd_memcpy( ev.feature_activations[ i ], fd_event_runtime_epoch_summary.features[ i ], 32UL );
  }
  ev.feature_activations_cnt = fd_event_runtime_epoch_summary.feature_cnt;

  ev.epoch_rewards_sysvar = fd_event_runtime_epoch_summary.epoch_rewards;

  ev.vat_burn_per_vote_account = fd_event_runtime_epoch_summary.vat_burn_per_vote_account;

  REPORT_DIFF( fd_event_report_runtime_epoch( &ev ) );

  fd_memset( &fd_event_runtime_epoch_summary, 0, sizeof(fd_event_runtime_epoch_summary) );
}

void
fd_event_runtime_epoch_reset( void ) {
  fd_memset( &fd_event_runtime_epoch_summary, 0, sizeof(fd_event_runtime_epoch_summary) );
}

void
fd_event_runtime_rooted_emit( fd_bank_t const *                          bank,
                              ulong                                      prev_root_slot,
                              fd_stake_delegations_t const *             stake_delegations,
                              fd_stake_delegations_delta_stats_t const * stake_delegations_delta_stats ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_rooted_t ev = {0};

  ev.bank_seq       = bank->bank_seq;
  ev.slot           = bank->f.slot;
  ev.epoch          = bank->f.epoch;
  ev.prev_root_slot = prev_root_slot;

  fd_stake_history_entry_t totals = fd_stake_delegations_totals( stake_delegations );
  ev.stake_delegations_upserts = stake_delegations_delta_stats->upserts;
  ev.stake_delegations_removes = stake_delegations_delta_stats->removes;
  ev.stake_delegations_cnt     = stake_delegations_delta_stats->root_cnt;
  ev.effective_stake           = totals.effective;
  ev.activating_stake          = totals.activating;
  ev.deactivating_stake        = totals.deactivating;

  fd_memcpy( ev.block_id, bank->f.block_id.uc, 32UL );

  REPORT_DIFF( fd_event_report_runtime_rooted( &ev ) );
}

void
fd_event_runtime_reward_emit( fd_bank_t const * bank,
                              int               kind,
                              uchar const *     pubkey,
                              uchar const *     owner,
                              ulong             prev_lamports,
                              ulong             lamports,
                              ulong             partition_idx,
                              ulong             credits_observed,
                              ulong             stake,
                              uchar const *     vote_account ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_reward_t ev = {
    .bank_seq         = bank->bank_seq,
    .slot             = bank->f.slot,
    .epoch            = bank->f.epoch,
    .kind             = kind,
    .prev_lamports    = prev_lamports,
    .lamports         = lamports,
    .partition_idx    = partition_idx,
    .credits_observed = credits_observed,
    .stake            = stake,
  };
  fd_memcpy( ev.pubkey, pubkey, 32UL );
  fd_memcpy( ev.owner,  owner,  32UL );
  if( FD_LIKELY( vote_account ) ) fd_memcpy( ev.vote_account, vote_account, 32UL );
  REPORT_DIFF( fd_event_report_runtime_reward( &ev ) );
}

/* Accumulator for slot-level account diffs, which get staged in the bank
   and emitted to the runtime_block event at block finalize. */

struct fd_event_runtime_account_diff {
  uchar pubkey    [ 32 ];
  uchar owner     [ 32 ];
  uchar prev_owner[ 32 ];
  ulong prev_lamports;
  ulong lamports;
  ulong prev_data_sz;
  ulong data_sz;
  int   executable;
};

typedef struct fd_event_runtime_account_diff fd_event_runtime_account_diff_t;

struct fd_event_runtime_slot_diffs {
  fd_event_runtime_account_diff_t sysvar[ 16UL ]; ulong sysvar_cnt;
  fd_event_runtime_account_diff_t other [ 32UL ]; ulong other_cnt;
};

typedef struct fd_event_runtime_slot_diffs fd_event_runtime_slot_diffs_t;

FD_STATIC_ASSERT( sizeof (fd_event_runtime_slot_diffs_t)<=FD_EVENT_RUNTIME_SLOT_DIFFS_FOOTPRINT, event_slot_diffs_fit );
FD_STATIC_ASSERT( alignof(fd_event_runtime_slot_diffs_t)<=8UL,                                   event_slot_diffs_align );

static FD_TL uchar * fd_event_runtime_slot_diffs_mem;
static FD_TL ulong   fd_event_runtime_slot_diffs_max;

void
fd_event_runtime_slot_diffs_init( void * mem,
                                  ulong  bank_max ) {
  fd_memset( mem, 0, bank_max*FD_EVENT_RUNTIME_SLOT_DIFFS_FOOTPRINT );
  fd_event_runtime_slot_diffs_mem = mem;
  fd_event_runtime_slot_diffs_max = bank_max;
}

static inline fd_event_runtime_slot_diffs_t *
fd_event_runtime_slot_diffs_at( ulong bank_idx ) {
  if( FD_UNLIKELY( !fd_event_runtime_slot_diffs_mem || bank_idx>=fd_event_runtime_slot_diffs_max ) ) return NULL;
  return fd_type_pun( fd_event_runtime_slot_diffs_mem + bank_idx*FD_EVENT_RUNTIME_SLOT_DIFFS_FOOTPRINT );
}

void
fd_event_runtime_slot_diffs_reset( ulong bank_idx ) {
  fd_event_runtime_slot_diffs_t * diffs = fd_event_runtime_slot_diffs_at( bank_idx );
  if( FD_UNLIKELY( !diffs ) ) return;
  diffs->sysvar_cnt = 0UL;
  diffs->other_cnt  = 0UL;
}

static void
fd_event_runtime_account_diff_set( fd_event_runtime_account_diff_t * e,
                                   uchar const *                     pubkey,
                                   uchar const *                     prev_owner,
                                   uchar const *                     owner,
                                   ulong                             prev_lamports,
                                   ulong                             lamports,
                                   ulong                             prev_data_sz,
                                   ulong                             data_sz,
                                   int                               executable ) {
  fd_memcpy( e->pubkey,     pubkey,     32UL );
  fd_memcpy( e->owner,      owner,      32UL );
  fd_memcpy( e->prev_owner, prev_owner, 32UL );
  e->prev_lamports = prev_lamports;
  e->lamports      = lamports;
  e->prev_data_sz  = prev_data_sz;
  e->data_sz       = data_sz;
  e->executable    = executable;
}

void
fd_event_runtime_block_account( fd_bank_t *   bank,
                                uchar const * pubkey,
                                uchar const * prev_owner,
                                uchar const * owner,
                                ulong         prev_lamports,
                                ulong         lamports,
                                ulong         prev_data_sz,
                                ulong         data_sz,
                                int           executable ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_runtime_slot_diffs_t * diffs = fd_event_runtime_slot_diffs_at( bank->idx );
  if( FD_UNLIKELY( !diffs ) ) return;

  fd_event_runtime_account_diff_t * arr; ulong * cnt; ulong cap;
  if( FD_UNLIKELY( !memcmp( owner, fd_sysvar_owner_id.uc, 32UL ) ) ) {
    arr = diffs->sysvar;
    cnt = &diffs->sysvar_cnt;
    cap = 16UL;
  } else {
    arr = diffs->other;
    cnt = &diffs->other_cnt;
    cap = 32UL;
  }

  /* Coalesce repeated writes to one account into a single diff: first
     pre-state, last post-state. */
  for( ulong i=0UL; i<*cnt; i++ ) {
    if( FD_UNLIKELY( !memcmp( arr[ i ].pubkey, pubkey, 32UL ) ) ) {
      fd_memcpy( arr[ i ].owner, owner, 32UL );
      arr[ i ].lamports   = lamports;
      arr[ i ].data_sz    = data_sz;
      arr[ i ].executable = executable;
      return;
    }
  }

  if( FD_UNLIKELY( *cnt>=cap ) ) {
    FD_LOG_WARNING(( "runtime_block account diff overflow (cap %lu), dropping diff", cap ));
    return;
  }
  fd_event_runtime_account_diff_set( &arr[ (*cnt)++ ], pubkey, prev_owner, owner, prev_lamports, lamports, prev_data_sz, data_sz, executable );
}

void
fd_event_runtime_block_emit( fd_bank_t const *             bank,
                             uchar const *                 block_id,
                             uchar const *                 parent_block_id,
                             uchar const *                 leader,
                             ulong                         execution_fees,
                             ulong                         priority_fees,
                             ulong                         tips,
                             ulong                         num_shreds,
                             fd_sol_sysvar_clock_t const * clock,
                             fd_hash_t const *             fec_mrs,
                             ulong                         fec_mr_cnt ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  static FD_TL fd_event_runtime_block_t ev;
  fd_memset( &ev, 0, sizeof(ev) );

  ev.bank_seq     = bank->bank_seq;
  ev.slot         = bank->f.slot;
  ev.parent_slot  = bank->f.parent_slot;
  ev.epoch        = bank->f.epoch;
  ev.block_height = bank->f.block_height;

  fd_memcpy( ev.block_id,        block_id,        32UL );
  fd_memcpy( ev.parent_block_id, parent_block_id, 32UL );
  fd_memcpy( ev.leader,          leader,          32UL );

  fd_memcpy( ev.bank_hash,      bank->f.bank_hash.uc,      32UL );
  fd_memcpy( ev.prev_bank_hash, bank->f.prev_bank_hash.uc, 32UL );
  fd_memcpy( ev.poh_hash,       bank->f.poh.uc,            32UL );

  fd_lthash_value_t const * lthash = fd_bank_lthash_locking_query( (fd_bank_t *)bank );
  fd_blake3_hash( lthash->bytes, FD_LTHASH_LEN_BYTES, ev.accounts_lt_hash_checksum );
  fd_bank_lthash_end_locking_query( (fd_bank_t *)bank );

  ev.num_transactions        = bank->f.txn_count;
  ev.num_failed_txns         = bank->f.failed_txn_count;
  ev.num_nonvote_txns        = bank->f.nonvote_txn_count;
  ev.num_nonvote_failed_txns = bank->f.nonvote_failed_txn_count;
  ev.num_signatures          = bank->f.signature_count;
  ev.num_shreds              = num_shreds;
  ev.tick_height             = bank->f.max_tick_height;

  ulong fees_burned, leader_fee_reward;
  fd_runtime_fee_split( execution_fees, priority_fees, &fees_burned, &leader_fee_reward );

  ev.execution_fees    = execution_fees;
  ev.priority_fees     = priority_fees;
  ev.tips              = tips;
  ev.fees_burned       = fees_burned;
  ev.leader_fee_reward = leader_fee_reward;

  ev.capitalization           = bank->f.capitalization;
  ev.total_effective_stake    = bank->f.total_effective_stake;
  ev.total_activating_stake   = bank->f.total_activating_stake;
  ev.total_deactivating_stake = bank->f.total_deactivating_stake;
  ev.total_epoch_stake        = bank->f.total_epoch_stake;

  ev.clock_sysvar.slot                  = clock->slot;
  ev.clock_sysvar.epoch_start_timestamp = clock->epoch_start_timestamp;
  ev.clock_sysvar.epoch                 = clock->epoch;
  ev.clock_sysvar.leader_schedule_epoch = clock->leader_schedule_epoch;
  ev.clock_sysvar.unix_timestamp        = clock->unix_timestamp;

  fd_event_runtime_slot_diffs_t const * diffs = fd_event_runtime_slot_diffs_at( bank->idx );
  if( FD_UNLIKELY( !diffs ) ) return;

  /* The two lists cut off differently once hash_index values skip (see
     fd_blockhashes.h).  recent_blockhashes is the set a child block may
     reference, so it stops at age 150, measured in hash_index like
     fd_blockhashes_check_age.  The sysvar is the newest 150 entries
     (agave takes the 150 highest hash_index entries), which may reach
     past age 150 when indices skip. */
  ulong bh_cnt     = 0UL;
  ulong sysvar_cnt = 0UL;
  fd_blockhash_queues_t *     bhqs  = fd_bank_blockhash_queues( bank );
  fd_blockhashes_t const *    queue = fd_blockhash_queues_query( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( queue );
  fd_blockhash_info_t const * bhq   = queue->d.deque;
  for( fd_blockhash_deq_iter_t iter = fd_blockhash_deq_iter_init_rev( bhq );
       !fd_blockhash_deq_iter_done_rev( bhq, iter );
       iter = fd_blockhash_deq_iter_prev( bhq, iter ) ) {
    fd_blockhash_info_t const * info = fd_blockhash_deq_iter_ele_const( bhq, iter );
    int in_window = fd_blockhashes_age( queue, info )<=FD_SYSVAR_RECENT_HASHES_CAP;
    if( FD_UNLIKELY( !in_window && sysvar_cnt>=FD_SYSVAR_RECENT_HASHES_CAP ) ) break;
    if( FD_LIKELY( sysvar_cnt<FD_SYSVAR_RECENT_HASHES_CAP ) ) {
      fd_memcpy( ev.recent_blockhashes_sysvar[ sysvar_cnt ].blockhash, info->hash.uc, 32UL );
      ev.recent_blockhashes_sysvar[ sysvar_cnt ].lamports_per_signature = info->lamports_per_signature;
      sysvar_cnt++;
    }
    if( FD_LIKELY( in_window ) ) fd_memcpy( ev.recent_blockhashes[ bh_cnt++ ], info->hash.uc, 32UL );
  }
  fd_blockhash_queues_query_fini( bhqs );
  ev.recent_blockhashes_cnt        = bh_cnt;
  ev.recent_blockhashes_sysvar_cnt = sysvar_cnt;

  ev.last_restart_slot_sysvar = fd_sysvar_last_restart_slot_derive( bank );

  for( ulong i=0UL; i<diffs->sysvar_cnt; i++ ) {
    fd_event_runtime_block_sysvar_diffs_t * d = &ev.sysvar_diffs[ i ];
    fd_memcpy( d->pubkey,     diffs->sysvar[ i ].pubkey,     32UL );
    fd_memcpy( d->owner,      diffs->sysvar[ i ].owner,      32UL );
    fd_memcpy( d->prev_owner, diffs->sysvar[ i ].prev_owner, 32UL );
    d->lamports      = diffs->sysvar[ i ].lamports;
    d->prev_lamports = diffs->sysvar[ i ].prev_lamports;
    d->data_sz       = diffs->sysvar[ i ].data_sz;
    d->prev_data_sz  = diffs->sysvar[ i ].prev_data_sz;
    d->is_executable = diffs->sysvar[ i ].executable;
  }
  ev.sysvar_diffs_cnt = diffs->sysvar_cnt;

  for( ulong i=0UL; i<diffs->other_cnt; i++ ) {
    fd_event_runtime_block_other_diffs_t * d = &ev.other_diffs[ i ];
    fd_memcpy( d->pubkey,     diffs->other[ i ].pubkey,     32UL );
    fd_memcpy( d->owner,      diffs->other[ i ].owner,      32UL );
    fd_memcpy( d->prev_owner, diffs->other[ i ].prev_owner, 32UL );
    d->lamports      = diffs->other[ i ].lamports;
    d->prev_lamports = diffs->other[ i ].prev_lamports;
    d->data_sz       = diffs->other[ i ].data_sz;
    d->prev_data_sz  = diffs->other[ i ].prev_data_sz;
    d->is_executable = diffs->other[ i ].executable;
  }
  ev.other_diffs_cnt = diffs->other_cnt;

  ulong fec_cnt = fd_ulong_min( fec_mr_cnt, sizeof(ev.fec_merkle_roots)/sizeof(ev.fec_merkle_roots[0]) );
  for( ulong i=0UL; i<fec_cnt; i++ ) fd_memcpy( ev.fec_merkle_roots[ i ], fec_mrs[ i ].uc, 32UL );
  ev.fec_count            = fec_mr_cnt;
  ev.fec_merkle_roots_cnt = fec_cnt;

  fd_event_report_runtime_block( &ev );
}
