#include "fd_solfuzz_private.h"
#include "generated/context.pb.h"
#include "../fd_runtime.h"
#include "../fd_bank.h"
#include "../fd_system_ids.h"
#include "../../features/fd_features.h"

void
fd_solfuzz_pb_restore_fee_rate_governor( fd_bank_t *                              bank,
                                         fd_exec_test_fee_rate_governor_t const * fee_rate_governor ) {
  fd_fee_rate_governor_t * frg = &bank->f.fee_rate_governor;
  *frg = (fd_fee_rate_governor_t){
    .target_lamports_per_signature = fee_rate_governor->target_lamports_per_signature,
    .target_signatures_per_slot    = fee_rate_governor->target_signatures_per_slot,
    .min_lamports_per_signature    = fee_rate_governor->min_lamports_per_signature,
    .max_lamports_per_signature    = fee_rate_governor->max_lamports_per_signature,
    .burn_percent                  = (uchar)fee_rate_governor->burn_percent,
  };
}

void
fd_solfuzz_pb_restore_blockhash_queue( fd_bank_t *                                  bank,
                                       fd_exec_test_blockhash_queue_entry_t const * entries,
                                       ulong                                        entries_cnt ) {
  /* Restore the fixture on the root, then fork the execution bank from
     it so the queue can be reconstructed after cache eviction. */
  fd_blockhashes_store_t * store = fd_bank_blockhashes( bank );
  fd_bank_t *              root  = fd_banks_root( fd_bank_get_banks( bank ) );
  FD_TEST( bank->parent_idx==root->idx );
  fd_blockhashes_store_release( store, bank->blockhashes_fork_id );

  ulong blockhash_seed; FD_TEST( fd_rng_secure( &blockhash_seed, sizeof(ulong) ) );
  fd_blockhashes_t * blockhashes = fd_blockhashes_init( fd_blockhashes_store_root( store ), blockhash_seed );
  for( ulong i=0UL; i<entries_cnt; i++ ) {
    fd_hash_t hash                   = FD_LOAD( fd_hash_t, entries[i].blockhash );
    ulong     lamports_per_signature = entries[i].lamports_per_signature;

    fd_blockhash_info_t * blockhash = fd_blockhashes_push_new( blockhashes, &hash );
    blockhash->lamports_per_signature = lamports_per_signature;
  }
  bank->blockhashes_fork_id = fd_blockhashes_store_new_fork( store, root->blockhashes_fork_id );
}

ulong
fd_solfuzz_pb_get_slot( fd_exec_test_acct_state_t const * acct_states,
                        ulong                             acct_states_cnt ) {
  for( ulong i=0UL; i<acct_states_cnt; i++ ) {
    if( !memcmp( &acct_states[i].address, &fd_sysvar_clock_id, sizeof(fd_pubkey_t) ) ) {
      fd_pb_bytes_array_t const * data = fd_solfuzz_acct_data( &acct_states[i] );
      FD_TEST( data && data->size==sizeof(fd_sol_sysvar_clock_t) );
      return FD_LOAD( ulong, data->bytes );
    }
  }
  FD_LOG_ERR(( "invariant violation: clock sysvar account not found in acct states" ));
}

int
fd_solfuzz_pb_load_account( fd_runtime_t *                    runtime,
                            fd_accdb_t *                      accdb,
                            fd_accdb_fork_id_t                fork_id,
                            fd_exec_test_acct_state_t const * state,
                            ulong                             acc_idx ) {
  (void)runtime; (void)acc_idx;
  if( state->lamports==0UL ) return 0;

  fd_pb_bytes_array_t const * state_data = fd_solfuzz_acct_data( state );
  ulong size = state_data ? state_data->size : 0UL;

  fd_pubkey_t pubkey[1];  memcpy( pubkey, state->address, sizeof(fd_pubkey_t) );

  /* Account must not yet exist */
  if( FD_UNLIKELY( fd_accdb_exists( accdb, fork_id, pubkey->key ) ) ) {
    return 0;
  }

  fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, pubkey->key );
  if( size ) {
    fd_memcpy( acc.data, state_data->bytes, size );
  }
  acc.data_len   = size;
  acc.lamports   = state->lamports;
  acc.executable = state->executable;
  fd_memcpy( acc.owner, state->owner, 32UL );
  acc.commit = 1;
  fd_accdb_unwrite_one( accdb, &acc );

  return 1;
}

int
fd_solfuzz_pb_restore_features( fd_features_t *                    features,
                                fd_exec_test_feature_set_t const * feature_set ) {
  fd_features_disable_all( features );
  for( ulong j=0UL; j < feature_set->features_count; j++ ) {
    ulong                   prefix = feature_set->features[j];
    fd_feature_id_t const * id     = fd_feature_id_query( prefix );
    if( FD_UNLIKELY( !id ) ) {
      FD_LOG_WARNING(( "unsupported feature ID 0x%016lx", prefix ));
      return 0;
    }
    if( FD_UNLIKELY( !id->implemented ) ) {
      FD_LOG_WARNING(( "unimplemented feature %s", id->name ));
      return 0;
    }
    /* Enabled since genesis */
    fd_features_set( features, id, 0UL );
  }
  return 1;
}

int
fd_solfuzz_pb_restore_bank_features( fd_bank_t *                        bank,
                                     fd_exec_test_feature_set_t const * feature_set ) {
  fd_features_store_t * store = fd_bank_features( bank );
  fd_bank_t *           root  = fd_banks_root( fd_bank_get_banks( bank ) );
  FD_TEST( bank->parent_idx==root->idx );
  fd_features_store_release( store, bank->features_fork_id );
  bank->features_fork_id = root->features_fork_id;
  fd_features_store_acquire( store, bank->features_fork_id );
  return fd_solfuzz_pb_restore_features( fd_features_store_root( store ), feature_set );
}

void
fd_solfuzz_handle_cu_exhaustion( ulong                       cu_avail,
                                 int                         has_err,
                                 fd_exec_test_acct_state_t * accounts,
                                 uint                        accounts_cnt ) {
  if( cu_avail==0UL && has_err ) {
    for( uint i=0; i<accounts_cnt; i++ ) {
      fd_solfuzz_acct_set_data_hash( &accounts[i], NULL, 0UL );
    }
  }
}

void
fd_solfuzz_pb_create_feature_accounts( fd_accdb_t *                       accdb,
                                       fd_accdb_fork_id_t                 fork_id,
                                       fd_exec_test_feature_set_t const * feature_set,
                                       fd_exec_test_acct_state_t const *  acct_states,
                                       uint                          acct_states_count ) {
  for( ulong j=0UL; j<feature_set->features_count; j++ ) {
    fd_feature_id_t const * id = fd_feature_id_query( feature_set->features[j] );
    if( FD_UNLIKELY( !id ) ) continue;

    /* Skip if an acct_state already owns this pubkey so the
       caller-supplied state wins. */
    int collision = 0;
    for( uint i=0U; i<acct_states_count; i++ ) {
      if( !memcmp( acct_states[i].address, id->id.key, sizeof(fd_pubkey_t) ) ) {
        collision = 1;
        break;
      }
    }
    if( collision ) continue;

    /* Genesis activation slot */
    fd_feature_t feature = { .is_active = 1, .activation_slot = 0UL };

    fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, id->id.key );
    fd_memcpy( acc.data, &feature, sizeof(feature) );
    acc.data_len   = sizeof(feature);
    acc.lamports   = 100000000UL;
    acc.executable = 0;
    fd_memcpy( acc.owner, fd_solana_feature_program_id.key, sizeof(fd_pubkey_t) );
    acc.commit = 1;
    fd_accdb_unwrite_one( accdb, &acc );
  }
}
