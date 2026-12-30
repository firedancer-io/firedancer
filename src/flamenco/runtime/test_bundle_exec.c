#include "tests/fd_svm_mini.h"
#include "fd_runtime.h"
#include "fd_executor.h"
#include "fd_bank.h"
#include "fd_system_ids.h"
#include "fd_alut.h"
#include "../stakes/test_stake_delegations_util.h"
#include "../stakes/fd_stake_types.h"
#include "../stakes/fd_stakes.h"
#include "../rewards/fd_stake_rewards.h"
#include "sysvar/fd_sysvar_stake_history.h"
#include "program/fd_system_program.h"
#include "program/fd_bpf_loader_program.h"
#include "sysvar/fd_sysvar.h"
#include "sysvar/fd_sysvar_base.h"
#include "sysvar/fd_sysvar_cache.h"
#include "../accdb/fd_accdb.h"
#include "../features/fd_features.h"
#include "../../disco/fd_txn_p.h"
#include "../../ballet/txn/fd_compact_u16.h"

#define TEST_SLOTS_PER_EPOCH         (32UL)
#define TEST_PARENT_SLOT             (9UL)
#define TEST_CHILD_SLOT              (10UL)

struct test_env {
  fd_svm_mini_t *    mini;
  fd_bank_t *        bank;
  fd_accdb_fork_id_t fork_id;
  fd_runtime_t *     runtime;
  fd_txn_in_t        txn_in;
  fd_txn_out_t       txn_out[ 5UL ];
};
typedef struct test_env test_env_t;

static test_env_t env[1];

static void
create_test_account( fd_accdb_t *        accdb,
                     fd_accdb_fork_id_t  fork_id,
                     fd_pubkey_t const * pubkey,
                     ulong               lamports,
                     uint                dlen,
                     uchar *             data,
                     fd_pubkey_t const * owner ) {
  fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, pubkey->key );
  if( data && dlen ) memcpy( acc.data, data, dlen );
  acc.data_len   = dlen;
  acc.lamports   = lamports;
  acc.executable = 0;
  if( owner ) memcpy( acc.owner, owner->key, 32UL );
  else        memset( acc.owner, 0,          32UL );
  acc.commit = 1;
  fd_accdb_unwrite_one( accdb, &acc );
}

static uchar              test_stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
static fd_stake_history_t test_stake_history[1];
#define TEST_STAKE_HISTORY( env ) fd_sysvar_stake_history_read( (env)->runtime->accdb, (env)->bank->accdb_fork_id, test_stake_history_data, test_stake_history )

static fd_stake_delegations_t *
test_stake_delegations_frontier_mark( test_env_t * env ) {
  fd_bank_t *          bank          = env->bank;
  fd_stake_history_t * stake_history = TEST_STAKE_HISTORY( env );

  fd_stake_delegations_t * stake_delegations = fd_bank_stake_delegations_modify( bank );
  fd_stake_delegations_view_begin( stake_delegations,
                                   bank->f.epoch,
                                   stake_history,
                                   &bank->f.warmup_cooldown_rate_epoch,
                                   bank->stake_delegations_fork_id );
  return stake_delegations;
}

static void
test_stake_delegations_frontier_unmark( test_env_t * env ) {
  fd_bank_t * bank = env->bank;
  fd_stake_delegations_view_end( fd_bank_stake_delegations_modify( bank ),
                                 TEST_STAKE_HISTORY( env ),
                                 &bank->f.warmup_cooldown_rate_epoch );
}

static void
setup_env( test_env_t * env, fd_svm_mini_t * mini ) {
  fd_memset( env, 0, sizeof(test_env_t) );
  env->mini    = mini;
  env->runtime = mini->runtime;

  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  params->slots_per_epoch = TEST_SLOTS_PER_EPOCH;
  params->root_slot       = TEST_PARENT_SLOT;
  ulong root_idx = fd_svm_mini_reset( mini, params );
  fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
  root_bank->f.epoch = 4UL;

  ulong child_idx = fd_svm_mini_attach_child( mini, root_idx, TEST_CHILD_SLOT );
  env->bank    = fd_svm_mini_bank( mini, child_idx );
  env->fork_id = fd_svm_mini_fork_id( mini, child_idx );

  fd_features_enable_cleaned_up( &env->bank->f.features );
}

#define FD_CHECKED_ADD_TO_TXN_DATA( _begin, _cur_data, _to_add, _sz ) __extension__({ \
  if( FD_UNLIKELY( (*_cur_data)+_sz>_begin+FD_TXN_MTU ) ) return ULONG_MAX;          \
  fd_memcpy( *_cur_data, _to_add, _sz );                                             \
  *_cur_data += _sz;                                                                 \
})

#define FD_CHECKED_ADD_CU16_TO_TXN_DATA( _begin, _cur_data, _to_add ) __extension__({ \
  do {                                                                                \
     uchar _buf[3];                                                                   \
     ulong _sz = (ulong)fd_cu16_enc( (ushort)_to_add, _buf );                         \
     FD_CHECKED_ADD_TO_TXN_DATA( _begin, _cur_data, _buf, _sz );                      \
  } while(0);                                                                         \
})

struct txn_instr {
  uchar         program_id_idx;
  uchar const * account_idxs;
  ushort        account_idxs_cnt;
  uchar const * data;
  ushort        data_sz;
};
typedef struct txn_instr txn_instr_t;

static ulong
txn_serialize( uchar *          txn_raw_begin,
               ulong            signatures_cnt,
               fd_signature_t * signatures,
               ulong            num_required_signatures,
               ulong            num_readonly_signed_accounts,
               ulong            num_readonly_unsigned_accounts,
               ulong            account_keys_cnt,
               fd_pubkey_t *    account_keys,
               fd_hash_t *      recent_blockhash ) {
  uchar * txn_raw_cur_ptr = txn_raw_begin;

  uchar signature_cnt = fd_uchar_max( 1, (uchar)signatures_cnt );
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &signature_cnt, sizeof(uchar) );
  for( uchar i = 0; i < signature_cnt; ++i ) {
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &signatures[i], FD_TXN_SIGNATURE_SZ );
  }

  uchar header_b0 = (uchar) 0x80UL;
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &header_b0, sizeof(uchar) );

  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &num_required_signatures,        sizeof(uchar) );
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &num_readonly_signed_accounts,   sizeof(uchar) );
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &num_readonly_unsigned_accounts, sizeof(uchar) );

  ushort num_acct_keys = (ushort)account_keys_cnt;
  FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, num_acct_keys );
  for( ushort i = 0; i < num_acct_keys; ++i ) {
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &account_keys[i], sizeof(fd_pubkey_t) );
  }

  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, recent_blockhash, sizeof(fd_hash_t) );

  ushort instr_count = 0;
  FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, instr_count );

  ushort addr_table_cnt = 0;
  FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, addr_table_cnt );

  return (ulong)(txn_raw_cur_ptr - txn_raw_begin);
}

static ulong
txn_serialize_with_instrs( uchar *             txn_raw_begin,
                           ulong               signatures_cnt,
                           fd_signature_t *    signatures,
                           ulong               num_required_signatures,
                           ulong               num_readonly_signed_accounts,
                           ulong               num_readonly_unsigned_accounts,
                           ulong               account_keys_cnt,
                           fd_pubkey_t *       account_keys,
                           fd_hash_t *         recent_blockhash,
                           txn_instr_t const * instrs,
                           ushort              instr_cnt ) {
  uchar * txn_raw_cur_ptr = txn_raw_begin;

  uchar signature_cnt = fd_uchar_max( 1, (uchar)signatures_cnt );
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &signature_cnt, sizeof(uchar) );
  for( uchar i = 0; i < signature_cnt; ++i ) {
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &signatures[i], FD_TXN_SIGNATURE_SZ );
  }

  uchar header_b0 = (uchar) 0x80UL;
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &header_b0, sizeof(uchar) );

  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &num_required_signatures,        sizeof(uchar) );
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &num_readonly_signed_accounts,   sizeof(uchar) );
  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &num_readonly_unsigned_accounts, sizeof(uchar) );

  ushort num_acct_keys = (ushort)account_keys_cnt;
  FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, num_acct_keys );
  for( ushort i = 0; i < num_acct_keys; ++i ) {
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &account_keys[i], sizeof(fd_pubkey_t) );
  }

  FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, recent_blockhash, sizeof(fd_hash_t) );

  FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, instr_cnt );
  for( ushort i=0; i<instr_cnt; i++ ) {
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, &instrs[i].program_id_idx, sizeof(uchar) );
    FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, instrs[i].account_idxs_cnt );
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, instrs[i].account_idxs, instrs[i].account_idxs_cnt );
    FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, instrs[i].data_sz );
    FD_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, instrs[i].data, instrs[i].data_sz );
  }

  ushort addr_table_cnt = 0;
  FD_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur_ptr, addr_table_cnt );

  return (ulong)(txn_raw_cur_ptr - txn_raw_begin);
}

static void
durable_nonce_from_blockhash( fd_hash_t *       out,
                              fd_hash_t const * blockhash ) {
  uchar buf[45];
  memcpy( buf,    "DURABLE_NONCE", 13UL );
  memcpy( buf+13, blockhash,       sizeof(fd_hash_t) );
  fd_sha256_hash( buf, sizeof(buf), out );
}

static void
write_nonce_state_into( uchar *             data,
                        ulong               dlen,
                        fd_pubkey_t const * authority,
                        fd_hash_t const *   durable_nonce ) {
  fd_nonce_state_versions_t state = {
    .version                = FD_NONCE_VERSION_CURRENT,
    .kind                   = FD_NONCE_STATE_INITIALIZED,
    .authority              = *authority,
    .durable_nonce          = *durable_nonce,
    .lamports_per_signature = 0UL
  };

  ulong written = 0UL;
  FD_TEST( !fd_nonce_state_versions_encode( &state, data, dlen, &written ) );
}

static void
create_nonce_account_initialized( test_env_t *          env,
                                  fd_pubkey_t const *   nonce_pubkey,
                                  fd_pubkey_t const *   authority,
                                  fd_hash_t const *     durable_nonce ) {
  uchar nonce_data[ FD_SYSTEM_PROGRAM_NONCE_DLEN ] = {0};
  write_nonce_state_into( nonce_data, FD_SYSTEM_PROGRAM_NONCE_DLEN, authority, durable_nonce );
  create_test_account( env->mini->runtime->accdb, env->fork_id, nonce_pubkey, 10000000UL,
                       FD_SYSTEM_PROGRAM_NONCE_DLEN, nonce_data, &fd_solana_system_program_id );
}

/* bundle_acquire mirrors the production execle path: it validates keys
   and initializes the leader bundle overlay for txn_cnt members before
   any member executes.  Each member then acquires per-txn against accdb
   and carries writes through the overlay.  Must be paired with
   fd_runtime_fini_bundle after the bundle's txns are committed or
   cancelled. */

static void
bundle_acquire( test_env_t * env, fd_txn_p_t * representative_txn, ulong txn_cnt ) {
  fd_txn_in_t prep_in[ FD_PACK_MAX_TXN_PER_BUNDLE ] = {0};
  FD_TEST( txn_cnt<=FD_PACK_MAX_TXN_PER_BUNDLE );
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    prep_in[ i ].txn              = representative_txn;
    prep_in[ i ].bundle.is_bundle = 1;
  }
  fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, prep_in, env->txn_out, txn_cnt );
}

/* test_execute_bundles is a single mega-function spanning the original
   tests, but updated for accdb v4.  Invariants on accdb refcounts
   (`ro_active`/`rw_active`) and `acc_pool` free-counts have been
   dropped — those primitives no longer exist in v4.  We keep the
   functional bundle behavior under test (rw->rw, rw->ro->rw->ro,
   bundle failure modes, account reclaim divergence, program-cache
   coherency, and ALT extension stale-read regression). */

static void
test_execute_bundles( fd_svm_mini_t * mini ) {
  setup_env( env, mini );

  fd_pubkey_t system  = {0};
  fd_pubkey_t pubkey1 = { .ul[0] = 1UL };
  create_test_account( env->mini->runtime->accdb, env->fork_id, &pubkey1, 1000000UL, 0UL, NULL, &system );
  fd_pubkey_t pubkey2 = { .ul[0] = 2UL };
  uchar data2[5] = {6, 7, 8, 9, 10};
  create_test_account( env->mini->runtime->accdb, env->fork_id, &pubkey2, 1000000UL, 5UL, data2, &system );
  fd_pubkey_t pubkey3 = { .ul[0] = 3UL };
  uchar data3[5] = {11, 12, 13, 14, 15};
  create_test_account( env->mini->runtime->accdb, env->fork_id, &pubkey3, 1000000UL, 5UL, data3, &system );

  fd_signature_t signature = {0};
  fd_hash_t dummy_hash = {0};
  fd_memset( dummy_hash.uc, 0xAB, FD_HASH_FOOTPRINT );
  fd_pubkey_t account_keys[3] = { pubkey1, pubkey2, pubkey3 };

  #define TEST_FILLER_MAX (8UL)
  fd_pubkey_t filler[ TEST_FILLER_MAX ];
  for( ulong i=0UL; i<TEST_FILLER_MAX; i++ ) filler[i] = (fd_pubkey_t){ .ul[0] = 0xF000UL + i };
  ulong filler_idx = 0UL; (void)filler_idx;
  #define reset_world() do {                                                                                       \
    setup_env( env, mini );                                                                                        \
    create_test_account( env->mini->runtime->accdb, env->fork_id, &pubkey1, 1000000UL, 0UL, NULL,  &system );      \
    create_test_account( env->mini->runtime->accdb, env->fork_id, &pubkey2, 1000000UL, 5UL, data2, &system );      \
    create_test_account( env->mini->runtime->accdb, env->fork_id, &pubkey3, 1000000UL, 5UL, data3, &system );      \
    for( ulong _i=0UL; _i<TEST_FILLER_MAX; _i++ )                                                                  \
      create_test_account( env->mini->runtime->accdb, env->fork_id, &filler[_i], 1000000UL, 0UL, NULL, &system );  \
    filler_idx = 0UL;                                                                                              \
  } while(0)

  #define serialize_bundle_txn( out_p, base_keys, base_cnt, base_ro_unsigned ) (__extension__({  \
    fd_pubkey_t _ks[ FD_TXN_ACCT_ADDR_MAX ];                                                      \
    ulong _n = (base_cnt);                                                                        \
    for( ulong _i=0UL; _i<_n; _i++ ) _ks[_i] = (base_keys)[_i];                                   \
    _ks[_n] = filler[ filler_idx++ ];                                                             \
    ulong _sz = txn_serialize( (out_p)->payload, 1, &signature, 1UL, 0UL,                         \
                               (base_ro_unsigned)+1UL, _n+1UL, _ks, &dummy_hash );                \
    (out_p)->payload_sz = (ushort)_sz;                                                            \
    FD_TEST( fd_txn_parse( (out_p)->payload, _sz, TXN( (out_p) ), NULL ) );                       \
    _sz; }))

  #define bundle_acquire_repr( base_keys, base_cnt, txn_cnt ) do {                                \
    fd_txn_p_t _repr = {0};                                                                       \
    fd_pubkey_t _rk[ FD_TXN_ACCT_ADDR_MAX ];                                                      \
    ulong _n = (base_cnt);                                                                        \
    for( ulong _i=0UL; _i<_n; _i++ ) _rk[_i] = (base_keys)[_i];                                   \
    for( ulong _i=0UL; _i<TEST_FILLER_MAX; _i++ ) _rk[_n+_i] = filler[_i];                        \
    ulong _sz = txn_serialize( _repr.payload, 1, &signature, 1UL, 0UL,                            \
                               TEST_FILLER_MAX, _n+TEST_FILLER_MAX, _rk, &dummy_hash );           \
    _repr.payload_sz = (ushort)_sz;                                                               \
    FD_TEST( fd_txn_parse( _repr.payload, _sz, TXN( &_repr ), NULL ) );                           \
    bundle_acquire( env, &_repr, (txn_cnt) );                                                     \
  } while(0)

  /* Shared reads remain read-only; a later writer acquires writable.
     A requested-writable sysvar is still read-only after demotion. */
  {
    fd_txn_p_t perms_txn[2] = {0};
    fd_txn_in_t perms_in[2] = {0};
    fd_pubkey_t keys[2][4] = { { pubkey1, pubkey2, pubkey3, fd_sysvar_clock_id },
                              { pubkey1, pubkey2, fd_sysvar_clock_id, pubkey3 } };
    for( ulong i=0UL; i<2UL; i++ ) {
      ulong sz = txn_serialize( perms_txn[i].payload, 1UL, &signature, 1UL, 0UL,
                                i ? 1UL : 3UL, 4UL, keys[i], &dummy_hash );
      perms_txn[i].payload_sz = (ushort)sz;
      FD_TEST( fd_txn_parse( perms_txn[i].payload, sz, TXN( &perms_txn[i] ), NULL ) );
      perms_in[i].txn              = &perms_txn[i];
      perms_in[i].bundle.is_bundle = 1;
      perms_in[i].bundle.prev_txn_cnt = i;
      if( i ) perms_in[i].bundle.prev_txn_outs[0] = &env->txn_out[0];
    }
    FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, perms_in, env->txn_out, 2UL )==FD_RUNTIME_EXECUTE_SUCCESS );
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &perms_in[0], &env->txn_out[0] );
    FD_TEST( env->txn_out[0].accounts.account[2] && !env->txn_out[0].accounts.account[2]->_writable );
    FD_TEST( env->txn_out[0].accounts.account[1] && !env->txn_out[0].accounts.account[1]->_writable );
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &perms_in[1], &env->txn_out[1] );
    FD_TEST( env->txn_out[1].accounts.account[1] &&  env->txn_out[1].accounts.account[1]->_writable );
    FD_TEST( env->txn_out[1].accounts.account[2] && !env->txn_out[1].accounts.account[2]->_writable );
    FD_TEST( env->txn_out[1].accounts.account[3] && !env->txn_out[1].accounts.account[3]->_writable );
    for( ulong i=0UL; i<2UL; i++ ) {
      env->txn_out[i].err.is_committable = 0;
      fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[i] );
    }
    fd_runtime_fini_bundle( env->runtime );
  }

  /* ==========================================================================
     Test 1: rw -> rw — bundle reuses a writable account as writable
     ========================================================================== */

  fd_txn_p_t txn_p = {0};
  fd_txn_p_t bundle_txns[5]; memset( bundle_txns, 0, sizeof(bundle_txns) );
  ulong sz; (void)sz;
  serialize_bundle_txn( &bundle_txns[0], account_keys, 2UL, 0UL );
  serialize_bundle_txn( &bundle_txns[1], account_keys, 2UL, 0UL );

  bundle_acquire_repr( account_keys, 2UL, 2UL );

  env->txn_in.txn                     = &bundle_txns[0];
  env->txn_in.bundle.is_bundle        = 1;
  env->txn_in.bundle.prev_txn_cnt     = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable );
  FD_TEST( env->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( !memcmp( &env->txn_out[0].accounts.keys[0], &pubkey1, sizeof(fd_pubkey_t) ) );
  FD_TEST( !memcmp( &env->txn_out[0].accounts.keys[1], &pubkey2, sizeof(fd_pubkey_t) ) );
  FD_TEST( env->txn_out[0].accounts.is_writable[0] == 1 );
  FD_TEST( env->txn_out[0].accounts.is_writable[1] == 1 );
  FD_TEST( env->txn_out[0].accounts.account[1]->lamports == 1000000UL );
  env->txn_out[0].accounts.account[1]->lamports = 2000000UL;
  env->txn_out[0].accounts.touched[ 1 ] = 1;

  env->txn_in.txn                     = &bundle_txns[1];
  env->txn_in.bundle.is_bundle        = 1;
  env->txn_in.bundle.prev_txn_cnt     = 1;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
  FD_TEST( env->txn_out[1].err.is_committable );
  FD_TEST( env->txn_out[1].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( env->txn_out[1].accounts.account[1]->lamports == 2000000UL );

  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
  fd_runtime_fini_bundle( env->runtime );

  /* After commit, a fresh non-bundle txn sees 2000000. */
  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn              = &txn_p;
  env->txn_in.bundle.is_bundle = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
  FD_TEST( env->txn_out[2].err.is_committable );
  FD_TEST( env->txn_out[2].accounts.account[1]->lamports == 2000000UL );
  env->txn_out[2].err.is_committable = 0;
  fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[2] );

  FD_LOG_NOTICE(( "test rw -> rw... ok" ));

  /* ==========================================================================
     Test 2: rw -> ro -> rw -> ro
     ========================================================================== */

  reset_world();
  bundle_acquire_repr( account_keys, 2UL, 4UL );

  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.is_bundle        = 1;
  env->txn_in.bundle.prev_txn_cnt     = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable );
  FD_TEST( env->txn_out[0].accounts.is_writable[1] == 1 );
  env->txn_out[0].accounts.account[1]->lamports = 2000001UL;
  env->txn_out[0].accounts.touched[ 1 ] = 1;

  /* tx1: account becomes readonly */
  serialize_bundle_txn( &txn_p, account_keys, 2UL, 1UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 1;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
  FD_TEST( env->txn_out[1].err.is_committable );
  FD_TEST( env->txn_out[1].accounts.is_writable[1] == 0 );
  FD_TEST( env->txn_out[1].accounts.account[1]->lamports == 2000001UL );

  /* tx2: account becomes writable again */
  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 2;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  env->txn_in.bundle.prev_txn_outs[1] = &env->txn_out[1];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
  FD_TEST( env->txn_out[2].err.is_committable );
  FD_TEST( env->txn_out[2].accounts.is_writable[1] == 1 );
  FD_TEST( env->txn_out[2].accounts.account[1]->lamports == 2000001UL );
  env->txn_out[2].accounts.account[1]->lamports = 2000011UL;
  env->txn_out[2].accounts.touched[ 1 ] = 1;

  /* tx3: readonly again */
  serialize_bundle_txn( &txn_p, account_keys, 2UL, 1UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 3;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  env->txn_in.bundle.prev_txn_outs[1] = &env->txn_out[1];
  env->txn_in.bundle.prev_txn_outs[2] = &env->txn_out[2];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[3] );
  FD_TEST( env->txn_out[3].err.is_committable );
  FD_TEST( env->txn_out[3].accounts.is_writable[1] == 0 );
  FD_TEST( env->txn_out[3].accounts.account[1]->lamports == 2000011UL );

  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[2] );
  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[3] );
  fd_runtime_fini_bundle( env->runtime );

  FD_LOG_NOTICE(( "test rw -> ro -> rw -> ro... ok" ));

  /* ==========================================================================
     Test 3: Bundle fails after first transaction — single cancel
     ========================================================================== */

  reset_world();
  bundle_acquire_repr( account_keys, 2UL, 1UL );

  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.is_bundle        = 1;
  env->txn_in.bundle.prev_txn_cnt     = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable );
  FD_TEST( env->txn_out[0].accounts.account[1]->lamports == 1000000UL );
  env->txn_out[0].accounts.account[1]->lamports = 2000021UL;
  env->txn_out[0].accounts.touched[ 1 ] = 1;
  /* Single acquire for the bundle; release once via fini_bundle. */
  env->txn_out[0].err.is_committable = 0;
  fd_runtime_fini_bundle( env->runtime );

  FD_LOG_NOTICE(( "test bundle cancel after tx0... ok" ));

  /* ==========================================================================
     Test 4: 5-tx bundle, all cancelled
     ========================================================================== */

  reset_world();
  bundle_acquire_repr( account_keys, 2UL, 5UL );

  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.is_bundle        = 1;
  env->txn_in.bundle.prev_txn_cnt     = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable );
  FD_TEST( env->txn_out[0].accounts.account[1]->lamports == 1000000UL );
  env->txn_out[0].accounts.account[1]->lamports = 2000021UL;
  env->txn_out[0].accounts.touched[ 1 ] = 1;

  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 1;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
  FD_TEST( env->txn_out[1].err.is_committable );
  FD_TEST( env->txn_out[1].accounts.account[1]->lamports == 2000021UL );
  env->txn_out[1].accounts.account[1]->lamports = 2000031UL;
  env->txn_out[1].accounts.touched[ 1 ] = 1;

  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 2;
  env->txn_in.bundle.prev_txn_outs[1] = &env->txn_out[1];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
  FD_TEST( env->txn_out[2].err.is_committable );
  FD_TEST( env->txn_out[2].accounts.account[1]->lamports == 2000031UL );
  env->txn_out[2].accounts.account[1]->lamports = 2000041UL;
  env->txn_out[2].accounts.touched[ 1 ] = 1;

  /* tx3: readonly */
  serialize_bundle_txn( &txn_p, account_keys, 2UL, 1UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 3;
  env->txn_in.bundle.prev_txn_outs[2] = &env->txn_out[2];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[3] );
  FD_TEST( env->txn_out[3].err.is_committable );
  FD_TEST( env->txn_out[3].accounts.is_writable[1] == 0 );
  FD_TEST( env->txn_out[3].accounts.account[1]->lamports == 2000041UL );

  /* tx4: writable, simulated failure */
  serialize_bundle_txn( &txn_p, account_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 4;
  env->txn_in.bundle.prev_txn_outs[3] = &env->txn_out[3];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[4] );
  FD_TEST( env->txn_out[4].err.is_committable );
  FD_TEST( env->txn_out[4].accounts.account[1]->lamports == 2000041UL );
  env->txn_out[4].err.txn_err = FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR;

  /* The bundle was acquired once; release once via fini_bundle (do not
     cancel per-txn, which would double-release the single acquire). */
  for( int i=0; i<5; i++ ) env->txn_out[i].err.is_committable = 0;
  fd_runtime_fini_bundle( env->runtime );

  FD_LOG_NOTICE(( "test 5-tx bundle cancel... ok" ));

  /* ==========================================================================
     Test 4b: owner-readonly + later-writer must still be committed.

     The accdb reference for an account is owned by the FIRST bundle txn
     to acquire it.  Only that owner lthashes the (final, shared) account
     state at commit, and only if its is_writable slot is set.  If the
     owner acquired the account read-only but a LATER txn in the bundle
     reuses it writable and modifies it, the modification must still be
     committed to the lthash exactly once.  Regression: previously the
     write was dropped (owner: not writable -> skipped; writer: not the
     owner -> skipped) producing a bank hash mismatch.
     ========================================================================== */

  {
    reset_world();
    fd_pubkey_t rw_after_ro = { .ul[0] = 0x52574146544552UL };
    create_test_account( env->mini->runtime->accdb, env->fork_id, &rw_after_ro,
                         3000000UL, 0UL, NULL, &system );
    fd_pubkey_t ro_keys[2] = { pubkey1, rw_after_ro };
    bundle_acquire_repr( ro_keys, 2UL, 2UL );

    /* tx0: target is read-only -> owner acquires the accdb ref RO. */
    serialize_bundle_txn( &txn_p, ro_keys, 2UL, 1UL );
    env->txn_in.txn                     = &txn_p;
    env->txn_in.bundle.is_bundle        = 1;
    env->txn_in.bundle.prev_txn_cnt     = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
    FD_TEST( env->txn_out[0].err.is_committable );
    FD_TEST( env->txn_out[0].accounts.is_writable[1] == 0 );
    FD_TEST( env->txn_out[0].accounts.account_acquired[1] == 1 ); /* owner of the ref */
    FD_TEST( env->txn_out[0].accounts.account[1]->lamports == 3000000UL );

    /* tx1: target becomes writable, writes it. */
    serialize_bundle_txn( &txn_p, ro_keys, 2UL, 0UL );
    env->txn_in.txn                     = &txn_p;
    env->txn_in.bundle.prev_txn_cnt     = 1;
    env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
    FD_TEST( env->txn_out[1].err.is_committable );
    FD_TEST( env->txn_out[1].accounts.is_writable[1] == 1 );
    FD_TEST( env->txn_out[1].accounts.account[1]->lamports == 3000000UL );
    env->txn_out[1].accounts.account[1]->lamports = 4000000UL;
    env->txn_out[1].accounts.touched[ 1 ] = 1;

    FD_TEST( env->txn_out[1].accounts.account_acquired[1] == 1 );
    FD_TEST( env->txn_out[0].accounts.is_writable[1] == 0 );      /* still read-only for tx0 */

    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
    fd_runtime_fini_bundle( env->runtime );

    /* Post-commit non-bundle read must observe the write (would be the
       stale 3000000 if the modification was dropped from the lthash).
       Fresh message so it is not deduped against the committed tx1. */
    serialize_bundle_txn( &txn_p, ro_keys, 2UL, 0UL );
    env->txn_in.txn              = &txn_p;
    env->txn_in.bundle.is_bundle = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
    FD_TEST( env->txn_out[2].err.is_committable );
    FD_TEST( env->txn_out[2].accounts.account[1]->lamports == 4000000UL );
    env->txn_out[2].err.is_committable = 0;
    fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[2] );

    env->txn_in.bundle.is_bundle = 1; /* restore for subsequent tests */
  }

  FD_LOG_NOTICE(( "test owner-readonly + later-writer commit... ok" ));

  /* ==========================================================================
     Test 4c: a later writer that leaves the account untouched still
     commits what an earlier bundle txn wrote.

     tx0 writes the account, tx1 takes ownership of it writable without
     touching it.  tx1 commits the shared state, so it must inherit tx0's
     touched flag, and tx0 keeps its own.
     ========================================================================== */

  {
    reset_world();
    fd_pubkey_t handoff = { .ul[0] = 0x48414e444f4646UL };
    create_test_account( env->mini->runtime->accdb, env->fork_id, &handoff,
                         3000000UL, 0UL, NULL, &system );
    fd_pubkey_t handoff_keys[2] = { pubkey1, handoff };
    bundle_acquire_repr( handoff_keys, 2UL, 2UL );

    serialize_bundle_txn( &txn_p, handoff_keys, 2UL, 0UL );
    env->txn_in.txn                     = &txn_p;
    env->txn_in.bundle.is_bundle        = 1;
    env->txn_in.bundle.prev_txn_cnt     = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
    FD_TEST( env->txn_out[0].err.is_committable );
    FD_TEST( env->txn_out[0].accounts.touched[ 1 ]==0 );
    env->txn_out[0].accounts.account[1]->lamports = 5000000UL;
    env->txn_out[0].accounts.touched[ 1 ] = 1;

    serialize_bundle_txn( &txn_p, handoff_keys, 2UL, 0UL );
    env->txn_in.txn                     = &txn_p;
    env->txn_in.bundle.prev_txn_cnt     = 1;
    env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
    FD_TEST( env->txn_out[1].err.is_committable );
    FD_TEST( env->txn_out[1].accounts.account[1]->lamports == 5000000UL );
    FD_TEST( env->txn_out[1].accounts.account_acquired[1] == 1 );
    FD_TEST( env->txn_out[0].accounts.touched[ 1 ]==1 ); /* kept */

    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
    fd_runtime_fini_bundle( env->runtime );

    serialize_bundle_txn( &txn_p, handoff_keys, 2UL, 1UL );
    env->txn_in.txn              = &txn_p;
    env->txn_in.bundle.is_bundle = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
    FD_TEST( env->txn_out[2].err.is_committable );
    FD_TEST( env->txn_out[2].accounts.account[1]->lamports == 5000000UL );
    env->txn_out[2].err.is_committable = 0;
    fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[2] );

    env->txn_in.bundle.is_bundle = 1; /* restore for subsequent tests */
  }

  FD_LOG_NOTICE(( "test untouched later writer commits earlier write... ok" ));

  /* ==========================================================================
     Test 5: Account reclaim divergence between bundle and replay
     ========================================================================== */

  reset_world();
  fd_pubkey_t some_program = { .ul[0] = 0xDEADBEEFUL };
  fd_pubkey_t victim       = { .ul[0] = 0xCAFEUL };
  uchar victim_data[64];
  memset( victim_data, 0xAA, 64UL );
  create_test_account( env->mini->runtime->accdb, env->fork_id, &victim, 500000UL, 64UL, victim_data, &some_program );

  fd_pubkey_t reclaim_keys[2] = { pubkey1, victim };
  bundle_acquire_repr( reclaim_keys, 2UL, 2UL );
  serialize_bundle_txn( &txn_p, reclaim_keys, 2UL, 0UL );

  env->txn_in.txn              = &txn_p;
  env->txn_in.bundle.is_bundle = 1;
  env->txn_in.bundle.prev_txn_cnt = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable );
  FD_TEST( env->txn_out[0].accounts.account[1]->lamports == 500000UL );
  FD_TEST( env->txn_out[0].accounts.account[1]->data_len == 64UL );
  FD_TEST( !memcmp( env->txn_out[0].accounts.account[1]->owner, &some_program, 32UL ) );

  /* Simulate SBF program draining lamports to 0. */
  env->txn_out[0].accounts.account[1]->lamports = 0UL;
  env->txn_out[0].accounts.touched[ 1 ] = 1;

  serialize_bundle_txn( &txn_p, reclaim_keys, 2UL, 0UL );
  env->txn_in.txn                     = &txn_p;
  env->txn_in.bundle.prev_txn_cnt     = 1;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
  FD_TEST( env->txn_out[1].err.is_committable );

  /* In bundle mode, tx1 must not see un-reclaimed state from tx0. */
  FD_TEST( env->txn_out[1].accounts.account[1]->lamports == 0UL );
  FD_TEST( env->txn_out[1].accounts.account[1]->data_len != 64UL );
  FD_TEST( memcmp( env->txn_out[1].accounts.account[1]->owner, &some_program, 32UL ) );

  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
  fd_runtime_fini_bundle( env->runtime );

  /* Post-commit non-bundle read (fresh message). */
  serialize_bundle_txn( &txn_p, reclaim_keys, 2UL, 0UL );
  env->txn_in.txn              = &txn_p;
  env->txn_in.bundle.is_bundle = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
  FD_TEST( env->txn_out[2].err.is_committable );
  FD_TEST( env->txn_out[2].accounts.account[1]->lamports == 0UL );
  FD_TEST( env->txn_out[2].accounts.account[1]->data_len == 0UL );
  fd_pubkey_t zero_owner = {0};
  FD_TEST( !memcmp( env->txn_out[2].accounts.account[1]->owner, &zero_owner, 32UL ) );
  env->txn_out[2].err.is_committable = 0;
  fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[2] );

  FD_LOG_NOTICE(( "test reclaim divergence... ok" ));

  /* ==========================================================================
     Test 5b: Bundle carry-forward must preserve stake cache update for a
     closed stake account.  The bank starts with a visible delegation in
     the parent/root view.  tx0 simulates closing the stake account after
     execution, and tx1 reuses the same pubkey as writable inside the
     bundle.  Correct behavior is that committing the bundle removes the
     stake delegation from the frontier view.
     ========================================================================== */

  {
    reset_world();
    fd_pubkey_t stake_account = { .ul[0] = 0x5154414b45UL };
    fd_pubkey_t vote_account  = { .ul[0] = 0x564f5445UL };
    uchar stake_data[ FD_STAKE_STATE_SZ ] = {0};
    FD_STORE( fd_stake_state_t, stake_data, ((fd_stake_state_t) {
      .stake_type = FD_STAKE_STATE_STAKE,
      .stake = {
        .meta = {
          .staker     = stake_account,
          .withdrawer = stake_account
        },
        .stake = {
          .delegation = {
            .voter_pubkey         = vote_account,
            .stake                = 1000000000UL,
            .activation_epoch     = 0UL,
            .deactivation_epoch   = ULONG_MAX,
            .warmup_cooldown_rate = 0.25
          }
        }
      }
    }) );
    create_test_account( env->mini->runtime->accdb, env->fork_id, &stake_account, 2000000000UL,
                         (uint)FD_STAKE_STATE_SZ, stake_data,
                         &fd_solana_stake_program_id );

    fd_stake_delegations_t * root_stake_delegations = fd_banks_stake_delegations_root_query( env->mini->banks );
    fd_stake_delegations_root_update( root_stake_delegations,
                                      &stake_account,
                                      &vote_account,
                                      1000000000UL,
                                      0UL,
                                      ULONG_MAX,
                                      0UL,
                                      2000000000UL,
                                      (uint)FD_STAKE_STATE_SZ );

    {
      fd_stake_delegations_t * frontier = test_stake_delegations_frontier_mark( env );
      FD_TEST( test_stake_delegations_contains( frontier, &stake_account ) );
      test_stake_delegations_frontier_unmark( env );
    }

    fd_pubkey_t stake_keys[2] = { pubkey1, stake_account };
    txn_p = (fd_txn_p_t){0};
    bundle_acquire_repr( stake_keys, 2UL, 2UL );
    serialize_bundle_txn( &txn_p, stake_keys, 2UL, 0UL );

    env->txn_in.txn                 = &txn_p;
    env->txn_in.bundle.is_bundle    = 1;
    env->txn_in.bundle.prev_txn_cnt = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
    FD_TEST( env->txn_out[0].err.is_committable );
    FD_TEST( env->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
    FD_TEST( env->txn_out[0].accounts.is_writable[1] );
    FD_TEST( env->txn_out[0].accounts.stake_update[1] );

    /* Simulate the post-close reclaimed state after txn_check had already
       queued stake_update for tx0.  This is the state tx1 carries
       forward in the vulnerable bundle path. */
    env->txn_out[0].accounts.account[1]->lamports   = 0UL;
    env->txn_out[0].accounts.account[1]->data_len   = 0UL;
    env->txn_out[0].accounts.account[1]->executable = 0;
    env->txn_out[0].accounts.touched[ 1 ] = 1;
    fd_memset( env->txn_out[0].accounts.account[1]->owner, 0, 32UL );

    serialize_bundle_txn( &txn_p, stake_keys, 2UL, 0UL );
    env->txn_in.txn                     = &txn_p;
    env->txn_in.bundle.is_bundle        = 1;
    env->txn_in.bundle.prev_txn_cnt     = 1;
    env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
    FD_TEST( env->txn_out[1].err.is_committable );
    FD_TEST( env->txn_out[1].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
    FD_TEST( env->txn_out[1].accounts.is_writable[1] );
    FD_TEST( env->txn_out[1].accounts.account[1]->lamports==0UL );

    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
    fd_runtime_fini_bundle( env->runtime );

    {
      fd_stake_delegations_t * frontier = test_stake_delegations_frontier_mark( env );
      FD_TEST( !test_stake_delegations_contains( frontier, &stake_account ) );
      test_stake_delegations_frontier_unmark( env );
    }

    FD_LOG_NOTICE(( "test bundle stake-cache carry-forward... ok" ));
  }

  /* ==========================================================================
     Test 6: Bundle program-cache coherency regression
     ========================================================================== */

  reset_world();
  fd_pubkey_t system_prog     = {0};
  fd_pubkey_t payer           = { .ul[0] = 0xC0DE01UL };
  fd_pubkey_t program_key     = { .ul[0] = 0xC0DE02UL };
  fd_pubkey_t programdata_key = { .ul[0] = 0xC0DE03UL };
  fd_pubkey_t authority_key   = { .ul[0] = 0xC0DE04UL };

  create_test_account( env->mini->runtime->accdb, env->fork_id, &payer, 10000000UL, 0UL, NULL, &system_prog );

  /* program account */
  uchar program_data_buf[ SIZE_OF_PROGRAM ];
  {
    fd_bpf_state_t state;
    fd_memset( &state, 0, sizeof(state) );
    state.discriminant                      = FD_BPF_STATE_PROGRAM;
    state.inner.program.programdata_address = programdata_key;
    ulong out_sz = 0UL;
    FD_TEST( !fd_bpf_state_encode( &state, program_data_buf, SIZE_OF_PROGRAM, &out_sz ) );
  }
  create_test_account( env->mini->runtime->accdb, env->bank->parent_accdb_fork_id, &program_key, 1000000UL,
                       SIZE_OF_PROGRAM, program_data_buf,
                       &fd_solana_bpf_loader_upgradeable_program_id );

  /* programdata: starts pre-upgrade with slot=5 */
  uchar programdata_data_buf[ PROGRAMDATA_METADATA_SIZE ];
  {
    fd_bpf_state_t state;
    fd_memset( &state, 0, sizeof(state) );
    state.discriminant                                     = FD_BPF_STATE_PROGRAM_DATA;
    state.inner.program_data.slot                          = 5UL;
    state.inner.program_data.upgrade_authority_address     = authority_key;
    state.inner.program_data.has_upgrade_authority_address = 1;
    ulong out_sz = 0UL;
    FD_TEST( !fd_bpf_state_encode( &state, programdata_data_buf, PROGRAMDATA_METADATA_SIZE, &out_sz ) );
  }
  create_test_account( env->mini->runtime->accdb, env->bank->parent_accdb_fork_id, &programdata_key, 1000000UL,
                       PROGRAMDATA_METADATA_SIZE, programdata_data_buf,
                       &fd_solana_bpf_loader_upgradeable_program_id );

  /* Build the whole 2-txn bundle up front so it can be prepared in a
     single pass (prepared txn count must equal executed txn count).
     tx0: simulated upgrade — empty txn including programdata, then we
     manually update its data to slot=10 in txn_out.
     tx1: invoke program WITHOUT programdata in its account list. */
  fd_txn_p_t   coherency_txn[2]; memset( coherency_txn, 0, sizeof(coherency_txn) );
  fd_txn_in_t  coherency_in [2]; memset( coherency_in,  0, sizeof(coherency_in)  );
  fd_pubkey_t txn1_keys[3] = { payer, program_key, programdata_key };
  sz = txn_serialize( coherency_txn[0].payload, 1, &signature, 1UL, 0UL, 0UL, 3UL, txn1_keys, &dummy_hash );
  coherency_txn[0].payload_sz = (ushort)sz;
  FD_TEST( fd_txn_parse( coherency_txn[0].payload, sz, TXN( &coherency_txn[0] ), NULL ) );

  fd_pubkey_t txn2_keys[2] = { payer, program_key };
  sz = txn_serialize( coherency_txn[1].payload, 1, &signature, 1UL, 0UL, 0UL, 2UL, txn2_keys, &dummy_hash );
  coherency_txn[1].payload_sz = (ushort)sz;
  FD_TEST( fd_txn_parse( coherency_txn[1].payload, sz, TXN( &coherency_txn[1] ), NULL ) );

  coherency_in[0].txn              = &coherency_txn[0];
  coherency_in[0].bundle.is_bundle = 1;
  coherency_in[1].txn              = &coherency_txn[1];
  coherency_in[1].bundle.is_bundle = 1;
  fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, coherency_in, env->txn_out, 2UL );

  env->txn_in.txn                 = &coherency_txn[0];
  env->txn_in.bundle.is_bundle    = 1;
  env->txn_in.bundle.prev_txn_cnt = 0;
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable );

  int pd_idx = -1;
  for( ushort i = 0; i < env->txn_out[0].accounts.cnt; i++ ) {
    if( fd_pubkey_eq( &env->txn_out[0].accounts.keys[i], &programdata_key ) ) {
      pd_idx = i;
      break;
    }
  }
  FD_TEST( pd_idx >= 0 );
  FD_TEST( env->txn_out[0].accounts.is_writable[ pd_idx ] );

  fd_acc_t * pd_acc      = env->txn_out[0].accounts.account[ pd_idx ];
  uchar *    pd_out_data = fd_accdb_acc_data_mut( pd_acc, pd_acc->data_len ); /* keep all: edited in place */
  {
    fd_bpf_state_t upgraded;
    fd_memset( &upgraded, 0, sizeof(upgraded) );
    upgraded.discriminant                                     = FD_BPF_STATE_PROGRAM_DATA;
    upgraded.inner.program_data.slot                          = 10UL;
    upgraded.inner.program_data.upgrade_authority_address     = authority_key;
    upgraded.inner.program_data.has_upgrade_authority_address = 1;
    ulong out_sz = 0UL;
    FD_TEST( !fd_bpf_state_encode( &upgraded, pd_out_data, PROGRAMDATA_METADATA_SIZE, &out_sz ) );
    env->txn_out[0].accounts.touched[ pd_idx ] = 1;
  }

  env->txn_in.txn                     = &coherency_txn[1];
  env->txn_in.bundle.prev_txn_cnt     = 1;
  env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
  FD_TEST( env->txn_out[1].err.is_committable );

  /* Locate the loaded programdata in txn_out->accounts.executable[]
     (an array of pointers into runtime-owned storage). */
  int found_programdata = 0;
  for( ulong i = 0; i < env->txn_out[1].accounts.executable_cnt; i++ ) {
    fd_acc_t const * acc = env->txn_out[1].accounts.executable[i];
    if( memcmp( acc->pubkey, programdata_key.uc, 32UL ) ) continue;

    fd_bpf_state_t pd_state[1];
    FD_TEST( fd_bpf_loader_program_get_state( acc, pd_state ) == FD_EXECUTOR_INSTR_SUCCESS );
    FD_TEST( pd_state->discriminant == FD_BPF_STATE_PROGRAM_DATA );
    FD_TEST( pd_state->inner.program_data.slot == 10UL );
    found_programdata = 1;
    break;
  }
  FD_TEST( found_programdata );

  /* Single bundle acquire -> single release via fini_bundle. */
  env->txn_out[0].err.is_committable = 0;
  env->txn_out[1].err.is_committable = 0;
  fd_runtime_fini_bundle( env->runtime );

  FD_LOG_NOTICE(( "test bundle program-cache coherency... ok" ));

  /* ==========================================================================
     Test 7: Bundle ALT stale-read regression
     ========================================================================== */

  {
    reset_world();
    /* Initialize slot hashes sysvar for
       fd_executor_setup_txn_alut_account_keys, and drop the runtime's
       cached copy of this bank's sysvars. */

    uchar slot_hashes_data[ FD_SYSVAR_SLOT_HASHES_BINCODE_SZ ];
    ulong sh_cnt = 10UL;
    FD_STORE( ulong, slot_hashes_data, sh_cnt );
    fd_slot_hash_t * sh_entries = (fd_slot_hash_t *)( slot_hashes_data + sizeof(ulong) );
    for( ulong i = 0UL; i < sh_cnt; i++ ) {
      sh_entries[i].slot = 10UL - i;
      fd_memset( sh_entries[i].hash.hash, 0, 32UL );
    }
    ulong sh_sz = sizeof(ulong) + sh_cnt * sizeof(fd_slot_hash_t);
    fd_sysvar_account_update( env->bank, env->runtime->accdb, NULL, &fd_sysvar_slot_hashes_id, slot_hashes_data, sh_sz );
    env->runtime->sysvar_bank_seq = 0UL;

    fd_pubkey_t alut_key = { .ul[0] = 0xA107UL };
    ulong num_alut_addrs = 4UL;
    ulong alut_data_sz   = FD_LOOKUP_TABLE_META_SIZE + num_alut_addrs * 32UL;
    uchar alut_data[ FD_LOOKUP_TABLE_META_SIZE + 4 * 32 ];

    fd_alut_meta_t alut_meta = {
      .discriminant                   = FD_ALUT_STATE_DISC_LOOKUP_TABLE,
      .deactivation_slot              = ULONG_MAX,
      .last_extended_slot             = 10UL,
      .last_extended_slot_start_index = 2,
      .has_authority                  = 0,
    };
    FD_TEST( fd_alut_state_encode( &alut_meta, alut_data, FD_LOOKUP_TABLE_META_SIZE ) == 0 );

    fd_acct_addr_t * alut_addrs = (fd_acct_addr_t *)( alut_data + FD_LOOKUP_TABLE_META_SIZE );
    for( ulong i = 0UL; i < num_alut_addrs; i++ ) {
      fd_memset( alut_addrs[i].b, 0, 32UL );
      alut_addrs[i].b[0] = (uchar)( 0xE0 + i );
      alut_addrs[i].b[1] = (uchar)( 0xF0 + i );
    }

    create_test_account( env->mini->runtime->accdb, env->bank->parent_accdb_fork_id, &alut_key, 1000000UL,
                         (uint)alut_data_sz, alut_data,
                         &fd_solana_address_lookup_table_program_id );

    /* tx0: include the ALT as writable and simulate an in-bundle
       extension by updating its data in txn_out.  tx1 below references
       the same lookup table but does not include the ALT account in its
       own account list, so it must not see tx0's in-memory mutation via
       the bundle-wide account pool. */
    fd_pubkey_t alt_resolved_addr = {0};
    alt_resolved_addr.uc[0] = 0xE3;
    alt_resolved_addr.uc[1] = 0xF3;
    fd_pubkey_t txn0_keys[3] = { pubkey1, alut_key, alt_resolved_addr };
    txn_p = (fd_txn_p_t){0};
    sz = txn_serialize( txn_p.payload, 1, &signature, 1UL, 0UL, 1UL,
                        3UL, txn0_keys, &dummy_hash );
    txn_p.payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( txn_p.payload, sz, TXN( &txn_p ), NULL ) );

    /* tx1: V0 transaction using the ALT to resolve index 3. */
    fd_txn_p_t txn1_p = {0};
    uchar * pl  = txn1_p.payload;
    ulong   off = 0UL;

    pl[off++] = 1;
    fd_memset( pl + off, 0, 64UL );
    off += 64UL;

    pl[off++] = 0x80;
    pl[off++] = 1;
    pl[off++] = 0;
    pl[off++] = 0;

    pl[off++] = 1;
    fd_memcpy( pl + off, &pubkey1, 32UL );
    ulong acct_addr_off = off;
    off += 32UL;

    ulong rbh_off = off;
    fd_memcpy( pl + off, &dummy_hash, 32UL );
    off += 32UL;

    pl[off++] = 0;

    pl[off++] = 1;
    ulong alut_addr_payload_off = off;
    fd_memcpy( pl + off, &alut_key, 32UL );
    off += 32UL;
    pl[off++] = 1;
    pl[off++] = 3;
    ulong writable_off = off - 1UL;
    pl[off++] = 0;

    txn1_p.payload_sz = (ushort)off;

    uchar txn1_mem[ sizeof(fd_txn_t) + sizeof(fd_txn_acct_addr_lut_t) ] __attribute__((aligned(16UL)));
    fd_txn_t * txn1 = (fd_txn_t *)txn1_mem;
    fd_memset( txn1, 0, sizeof(txn1_mem) );

    txn1->transaction_version          = FD_TXN_V0;
    txn1->signature_cnt                = 1;
    txn1->signature_off                = 1;
    txn1->message_off                  = 65;
    txn1->readonly_signed_cnt          = 0;
    txn1->readonly_unsigned_cnt        = 0;
    txn1->acct_addr_cnt                = 1;
    txn1->acct_addr_off                = (ushort)acct_addr_off;
    txn1->recent_blockhash_off         = (ushort)rbh_off;
    txn1->instr_cnt                    = 0;
    txn1->addr_table_lookup_cnt        = 1;
    txn1->addr_table_adtl_writable_cnt = 1;
    txn1->addr_table_adtl_cnt          = 1;

    fd_txn_acct_addr_lut_t * lut = fd_txn_get_address_tables( txn1 );
    lut->addr_off     = (ushort)alut_addr_payload_off;
    lut->writable_cnt = 1;
    lut->writable_off = (ushort)writable_off;
    lut->readonly_cnt = 0;
    lut->readonly_off = (ushort)off;

    FD_TEST( sizeof(txn1_mem) <= sizeof(txn1_p._) );
    fd_memcpy( txn1_p._, txn1_mem, sizeof(txn1_mem) );

    fd_txn_in_t alut_bundle_in[2] = {0};
    alut_bundle_in[0].txn              = &txn_p;
    alut_bundle_in[0].bundle.is_bundle = 1;
    alut_bundle_in[1].txn              = &txn1_p;
    alut_bundle_in[1].bundle.is_bundle = 1;

    int prep_err = fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, alut_bundle_in, env->txn_out, 2UL );
    FD_TEST( prep_err == FD_RUNTIME_TXN_ERR_INVALID_ADDRESS_LOOKUP_TABLE_INDEX );
    FD_TEST( env->txn_out[1].err.txn_err==prep_err );

    FD_LOG_NOTICE(( "test bundle ALT peer isolation... ok" ));
  }

  /* ==========================================================================
     Test 8: Bundle-forwarded nonce account during transaction age check
     ========================================================================== */

  {
    reset_world();
    fd_pubkey_t nonce_fee_payer = { .ul[0] = 0xFEEFUL };
    fd_pubkey_t nonce_key       = { .ul[0] = 0xFACEUL };

    fd_hash_t stale_blockhash = {0};
    fd_memset( stale_blockhash.uc, 0x11, FD_HASH_FOOTPRINT );
    fd_hash_t stale_nonce;
    durable_nonce_from_blockhash( &stale_nonce, &stale_blockhash );

    fd_hash_t bundle_blockhash = {0};
    fd_memset( bundle_blockhash.uc, 0x22, FD_HASH_FOOTPRINT );
    fd_hash_t bundle_nonce;
    durable_nonce_from_blockhash( &bundle_nonce, &bundle_blockhash );

    create_test_account( env->mini->runtime->accdb, env->fork_id, &nonce_fee_payer, 10000000UL,
                         0UL, NULL, &fd_solana_system_program_id );
    create_test_account( env->mini->runtime->accdb, env->fork_id, &fd_solana_system_program_id, 1UL,
                         0UL, NULL, &fd_solana_native_loader_id );
    create_nonce_account_initialized( env, &nonce_key, &nonce_fee_payer, &stale_nonce );

    /* tx0: load nonce account writable, then write the staged bundle
       nonce.  tx0 also references (read-only) the two extra accounts tx1
       pulls in (the recent block hashes sysvar and the system program)
       so the whole bundle's account set is acquired once, up front. */
    fd_pubkey_t txn0_nonce_keys[4] = {
      nonce_fee_payer, nonce_key,
      fd_sysvar_recent_block_hashes_id, fd_solana_system_program_id
    };
    txn_p = (fd_txn_p_t){0};
    sz = txn_serialize( txn_p.payload, 1, &signature, 1UL, 0UL, 2UL,
                        4UL, txn0_nonce_keys, &dummy_hash );
    txn_p.payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( txn_p.payload, sz, TXN( &txn_p ), NULL ) );

    env->txn_in.txn                 = &txn_p;
    env->txn_in.bundle.is_bundle    = 1;
    env->txn_in.bundle.prev_txn_cnt = 0;
    bundle_acquire( env, &txn_p, 2UL );
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
    FD_TEST( env->txn_out[0].err.is_committable );
    FD_TEST( env->txn_out[0].err.txn_err == FD_RUNTIME_EXECUTE_SUCCESS );
    FD_TEST( fd_pubkey_eq( &env->txn_out[0].accounts.keys[1], &nonce_key ) );
    FD_TEST( env->txn_out[0].accounts.is_writable[1] );
    fd_acc_t * nonce_acc = env->txn_out[0].accounts.account[1];
    write_nonce_state_into( fd_accdb_acc_data_mut( nonce_acc, nonce_acc->data_len ), /* keep all: edited in place */
                            nonce_acc->data_len,
                            &nonce_fee_payer,
                            &bundle_nonce );
    env->txn_out[0].accounts.touched[ 1 ] = 1;

    /* tx1: durable nonce txn whose recent blockhash matches only the
       staged bundle nonce. */
    fd_pubkey_t txn1_nonce_keys[4] = {
      nonce_fee_payer, nonce_key,
      fd_sysvar_recent_block_hashes_id, fd_solana_system_program_id
    };
    uchar ix_accts[3] = { 1, 2, 0 };
    uchar ix_data[4];
    FD_STORE( uint, ix_data, (uint)FD_SYSTEM_PROGRAM_INSTR_ADVANCE_NONCE_ACCOUNT );
    txn_instr_t nonce_instr = {
      .program_id_idx   = 3,
      .account_idxs     = ix_accts,
      .account_idxs_cnt = 3,
      .data             = ix_data,
      .data_sz          = sizeof(ix_data)
    };

    fd_txn_p_t nonce_txn = {0};
    sz = txn_serialize_with_instrs( nonce_txn.payload, 1, &signature,
                                    1UL, 0UL, 2UL, 4UL, txn1_nonce_keys,
                                    &bundle_nonce, &nonce_instr, 1U );
    nonce_txn.payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( nonce_txn.payload, sz, TXN( &nonce_txn ), NULL ) );

    env->txn_in.txn                     = &nonce_txn;
    env->txn_in.bundle.is_bundle        = 1;
    env->txn_in.bundle.prev_txn_cnt     = 1;
    env->txn_in.bundle.prev_txn_outs[0] = &env->txn_out[0];
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );

    FD_TEST( env->txn_out[1].err.is_committable );
    FD_TEST( env->txn_out[1].err.txn_err == FD_RUNTIME_EXECUTE_SUCCESS );

    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
    fd_runtime_fini_bundle( env->runtime );

    FD_LOG_NOTICE(( "test bundle-forwarded nonce... ok" ));
  }

  /* Test: stake_update queued by a non-owner txn must still fire once,
     on the txn that ends up owning the accdb ref.  tx0 marks the stake
     account; tx1 reuses it writable (ownership moves to tx1).  The
     delegation must be removed exactly once (drained to zero in tx1). */
  {
    reset_world();
    fd_pubkey_t stake_acct = { .ul[0] = 0x53544B4544474531UL };
    fd_pubkey_t vote_acct  = { .ul[0] = 0x564F544543414331UL };
    uchar sdata[ FD_STAKE_STATE_SZ ] = {0};
    FD_STORE( fd_stake_state_t, sdata, ((fd_stake_state_t){
      .stake_type = FD_STAKE_STATE_STAKE,
      .stake = { .meta = { .staker = stake_acct, .withdrawer = stake_acct },
                 .stake = { .delegation = { .voter_pubkey = vote_acct, .stake = 5UL,
                                            .activation_epoch = 0UL, .deactivation_epoch = ULONG_MAX,
                                            .warmup_cooldown_rate = 0.25 } } } }) );
    create_test_account( env->mini->runtime->accdb, env->fork_id, &stake_acct, 2000000000UL,
                         (uint)FD_STAKE_STATE_SZ, sdata, &fd_solana_stake_program_id );
    fd_stake_delegations_root_update( fd_banks_stake_delegations_root_query( env->mini->banks ),
                                      &stake_acct, &vote_acct, 5UL, 0UL, ULONG_MAX, 0UL,
                                      2000000000UL, (uint)FD_STAKE_STATE_SZ );

    fd_txn_p_t sp[2] = {0};
    fd_pubkey_t skeys[2] = { pubkey1, stake_acct };
    bundle_acquire_repr( skeys, 2UL, 2UL );
    for( ulong i=0UL; i<2UL; i++ ) {
      serialize_bundle_txn( &sp[i], skeys, 2UL, 0UL );
      env->txn_in.txn                 = &sp[i];
      env->txn_in.bundle.is_bundle    = 1;
      env->txn_in.bundle.prev_txn_cnt = i;
      for( ulong j=0UL; j<i; j++ ) env->txn_in.bundle.prev_txn_outs[j] = &env->txn_out[j];
      fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[i] );
      FD_TEST( env->txn_out[i].err.is_committable );
      FD_TEST( env->txn_out[i].accounts.is_writable[1] );
    }

    /* tx1 drains the stake account to zero (closed); flushing the
       overlay must remove it from stake delegations once. */
    FD_TEST( env->txn_out[1].accounts.account_acquired[1] == 1 );
    FD_TEST( env->txn_out[1].accounts.stake_update[1] );
    env->txn_out[1].accounts.account[1]->lamports   = 0UL;
    env->txn_out[1].accounts.account[1]->data_len   = 0UL;
    env->txn_out[1].accounts.touched[ 1 ] = 1;
    fd_memset( env->txn_out[1].accounts.account[1]->owner, 0, 32UL );

    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );
    fd_runtime_fini_bundle( env->runtime );

    fd_stake_delegations_t * frontier = test_stake_delegations_frontier_mark( env );
    FD_TEST( !test_stake_delegations_contains( frontier, &stake_acct ) ); /* removed exactly once */
    test_stake_delegations_frontier_unmark( env );
  }

  FD_LOG_NOTICE(( "test bundle non-owner stake_update carry... ok" ));

  /* Test: a lamport-only stake account change must create a fork delta
     so the delegation cache tracks the balance used by epoch rewards. */
  {
    reset_world();
    fd_pubkey_t stake_acct = { .ul[0] = 0x53544B454E4F4F50UL };
    fd_pubkey_t vote_acct  = { .ul[0] = 0x564F54454E4F4F50UL };
    uchar prior_data[ FD_STAKE_STATE_SZ ] = {0};
    uchar data      [ FD_STAKE_STATE_SZ ] = {0};
    FD_STORE( fd_stake_state_t, prior_data, ((fd_stake_state_t){
      .stake_type = FD_STAKE_STATE_STAKE,
      .stake = { .meta = { .staker = stake_acct, .withdrawer = stake_acct },
                 .stake = { .delegation = { .voter_pubkey = vote_acct, .stake = 5UL,
                                            .activation_epoch = 0UL, .deactivation_epoch = ULONG_MAX,
                                            .warmup_cooldown_rate = 0.25 } } } }) );
    fd_memcpy( data, prior_data, sizeof(data) );

    fd_stake_delegations_t * root = fd_banks_stake_delegations_root_query( env->mini->banks );
    fd_stake_delegations_root_update( root, &stake_acct, &vote_acct, 5UL, 0UL, ULONG_MAX, 0UL,
                                      2000000000UL, (uint)FD_STAKE_STATE_SZ );
    fd_stake_delegation_t root_delegation[1];
    FD_TEST( test_stake_delegations_find_copy( root, &stake_acct, root_delegation ) );

    fd_acc_t acc = {
      .lamports       = 2000000001UL,
      .data_len       = FD_STAKE_STATE_SZ,
      .data           = data,
      .prior_lamports = 2000000000UL,
      .prior_data_len = FD_STAKE_STATE_SZ,
      .prior_data     = prior_data,
    };
    fd_memcpy( acc.owner,       fd_solana_stake_program_id.uc, 32UL );
    fd_memcpy( acc.prior_owner, fd_solana_stake_program_id.uc, 32UL );

    fd_stakes_update_stake_delegation( &stake_acct, &acc, env->bank, TEST_STAKE_HISTORY( env ), NULL );

    fd_stake_delegations_t * frontier = test_stake_delegations_frontier_mark( env );
    fd_stake_delegation_t updated_delegation[1];
    FD_TEST( test_stake_delegations_find_copy( frontier, &stake_acct, updated_delegation ) );
    FD_TEST( updated_delegation->lamports!=root_delegation->lamports );
    FD_TEST( updated_delegation->lamports==2000000001UL );
    test_stake_delegations_frontier_unmark( env );
  }

  FD_LOG_NOTICE(( "test lamport-only stake change creates delta... ok" ));

  /* Test: a change outside the cached delegation fields must still
     create a fork delta. */
  {
    reset_world();
    fd_pubkey_t stake_acct = { .ul[0] = 0x53544B454D455441UL };
    fd_pubkey_t vote_acct  = { .ul[0] = 0x564F54454D455441UL };
    uchar prior_data[ FD_STAKE_STATE_SZ ] = {0};
    uchar data      [ FD_STAKE_STATE_SZ ] = {0};
    FD_STORE( fd_stake_state_t, prior_data, ((fd_stake_state_t){
      .stake_type = FD_STAKE_STATE_STAKE,
      .stake = { .meta = { .staker = stake_acct, .withdrawer = stake_acct },
                 .stake = { .delegation = { .voter_pubkey = vote_acct, .stake = 5UL,
                                            .activation_epoch = 0UL, .deactivation_epoch = ULONG_MAX,
                                            .warmup_cooldown_rate = 0.25 } } } }) );
    fd_memcpy( data, prior_data, sizeof(data) );
    FD_STORE( long, data + offsetof(fd_stake_state_t, stake.meta.unix_timestamp), 1L );

    fd_stake_delegations_t * root = fd_banks_stake_delegations_root_query( env->mini->banks );
    fd_stake_delegations_root_update( root, &stake_acct, &vote_acct, 5UL, 0UL, ULONG_MAX, 0UL,
                                      2000000000UL, (uint)FD_STAKE_STATE_SZ );
    FD_TEST( test_stake_delegations_contains( root, &stake_acct ) );

    fd_acc_t acc = {
      .lamports       = 2000000000UL,
      .data_len       = FD_STAKE_STATE_SZ,
      .data           = data,
      .prior_lamports = 2000000000UL,
      .prior_data_len = FD_STAKE_STATE_SZ,
      .prior_data     = prior_data,
    };
    fd_memcpy( acc.owner,       fd_solana_stake_program_id.uc, 32UL );
    fd_memcpy( acc.prior_owner, fd_solana_stake_program_id.uc, 32UL );

    fd_stakes_update_stake_delegation( &stake_acct, &acc, env->bank, TEST_STAKE_HISTORY( env ), NULL );

    /* Distinguish the base from the cache-equivalent fork delta. */
    fd_stake_delegations_root_update( root, &stake_acct, &vote_acct, 5UL, 0UL, ULONG_MAX, 1UL,
                                      2000000000UL, (uint)FD_STAKE_STATE_SZ );
    fd_stake_delegation_t root_delegation[1];
    FD_TEST( test_stake_delegations_find_copy( root, &stake_acct, root_delegation ) );

    fd_stake_delegations_t * frontier = test_stake_delegations_frontier_mark( env );
    fd_stake_delegation_t updated_delegation[1];
    FD_TEST( test_stake_delegations_find_copy( frontier, &stake_acct, updated_delegation ) );
    FD_TEST( updated_delegation->credits_observed!=root_delegation->credits_observed );
    FD_TEST( updated_delegation->credits_observed==0UL );
    test_stake_delegations_frontier_unmark( env );
  }

  FD_LOG_NOTICE(( "test stake metadata change creates delta... ok" ));

  /* Test: closing an initialized (never delegated) stake account must
     not create a removal tombstone. */
  {
    reset_world();
    fd_pubkey_t stake_acct = { .ul[0] = 0x53544B454E4F4445UL };
    uchar prior_data[ 124UL ] = {0};
    FD_STORE( uint, prior_data, FD_STAKE_STATE_INITIALIZED );

    fd_acc_t acc = {
      .lamports       = 0UL,
      .data_len       = 0UL,
      .data           = NULL,
      .prior_lamports = 2000000000UL,
      .prior_data_len = sizeof(prior_data),
      .prior_data     = prior_data,
    };
    fd_memcpy( acc.prior_owner, fd_solana_stake_program_id.uc, 32UL );

    fd_stake_delegations_t * root = fd_banks_stake_delegations_root_query( env->mini->banks );
    FD_TEST( !test_stake_delegations_contains( root, &stake_acct ) );

    fd_stakes_update_stake_delegation( &stake_acct, &acc, env->bank, TEST_STAKE_HISTORY( env ), NULL );

    fd_stake_delegations_t * frontier = test_stake_delegations_frontier_mark( env );
    FD_TEST( frontier );
    FD_TEST( !test_stake_delegations_contains( root, &stake_acct ) );
    test_stake_delegations_frontier_unmark( env );
  }

  FD_LOG_NOTICE(( "test nondelegated stake close skips tombstone... ok" ));

  /* ==========================================================================
     Test: commit skips write-locked accounts left untouched
     ========================================================================== */

  {
    fd_pubkey_t gate_key = { .ul[0] = 0xF00DUL };
    create_test_account( env->mini->runtime->accdb, env->fork_id, &gate_key, 7000000UL, 0UL, NULL, &system );
    fd_pubkey_t gate_keys[2] = { pubkey1, gate_key };

    serialize_bundle_txn( &txn_p, gate_keys, 2UL, 0UL );
    env->txn_in.txn                 = &txn_p;
    env->txn_in.bundle.is_bundle    = 0;
    env->txn_in.bundle.prev_txn_cnt = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[0] );
    FD_TEST( env->txn_out[0].err.is_committable );
    FD_TEST( env->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
    FD_TEST( env->txn_out[0].accounts.is_writable[1]==1 );
    FD_TEST( env->txn_out[0].accounts.account[1]->lamports==7000000UL );
    FD_TEST( env->txn_out[0].accounts.touched[ 1 ]==0 );

    /* Simulate state that changed without any mutable access: commit
       must not publish a new version of the untouched account. */
    env->txn_out[0].accounts.account[1]->lamports = 8000000UL;
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );

    serialize_bundle_txn( &txn_p, gate_keys, 2UL, 0UL );
    env->txn_in.txn                 = &txn_p;
    env->txn_in.bundle.is_bundle    = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[1] );
    FD_TEST( env->txn_out[1].err.is_committable );
    FD_TEST( env->txn_out[1].accounts.account[1]->lamports==7000000UL ); /* prior version retained */

    /* Touched counterpart: the same mutation marked touched must publish. */
    env->txn_out[1].accounts.account[1]->lamports = 8000000UL;
    env->txn_out[1].accounts.touched[ 1 ]  = 1;
    fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[1] );

    serialize_bundle_txn( &txn_p, gate_keys, 2UL, 0UL );
    env->txn_in.txn                 = &txn_p;
    env->txn_in.bundle.is_bundle    = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, &env->txn_out[2] );
    FD_TEST( env->txn_out[2].err.is_committable );
    FD_TEST( env->txn_out[2].accounts.account[1]->lamports==8000000UL ); /* new version published */
    env->txn_out[2].err.is_committable = 0;
    fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[2] );

    FD_LOG_NOTICE(( "test untouched account commit skipped... ok" ));
  }
}

static void
test_cancel_bundle( fd_svm_mini_t * mini ) {
  setup_env( env, mini );
  fd_pubkey_t keys[3] = { { .ul[0]=1UL }, { .ul[0]=2UL }, { .ul[0]=3UL } };
  for( ulong i=0UL; i<3UL; i++ ) {
    create_test_account( env->runtime->accdb, env->fork_id, &keys[i], 1000000UL, 0UL, NULL, &fd_solana_system_program_id );
  }

  fd_txn_p_t txns[2] = {0};
  fd_txn_in_t ins[2] = {0};
  fd_signature_t signature = {0};
  fd_hash_t blockhash;
  fd_memset( blockhash.uc, 0xAB, sizeof(blockhash) );
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_pubkey_t txn_keys[2] = { keys[0], keys[i+1UL] };
    ulong sz = txn_serialize( txns[i].payload, 1UL, &signature, 1UL, 0UL, 1UL, 2UL, txn_keys, &blockhash );
    txns[i].payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( txns[i].payload, sz, TXN( &txns[i] ), NULL ) );
    ins[i].txn                 = &txns[i];
    ins[i].bundle.is_bundle    = 1;
    ins[i].bundle.prev_txn_cnt = i;
    if( i ) ins[i].bundle.prev_txn_outs[0] = &env->txn_out[0];
  }

  /* The shared union is larger than either member's account list.
     Cancel every executed member, release once, and acquire it again. */
  for( ulong round=0UL; round<2UL; round++ ) {
    FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, ins, env->txn_out, 2UL )==FD_RUNTIME_EXECUTE_SUCCESS );
    FD_TEST( !env->runtime->accounts.account_cnt );
    for( ulong i=0UL; i<2UL; i++ ) {
      fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &ins[i], &env->txn_out[i] );
      FD_TEST( env->txn_out[i].accounts.is_setup );
      FD_TEST( env->txn_out[i].accounts.is_bundle );
      FD_TEST( env->txn_out[i].err.is_committable );
      FD_TEST( env->txn_out[i].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
      if( i==0UL ) {
        env->txn_out[0].accounts.account[0]->lamports = 900000UL;
        env->txn_out[0].accounts.touched[ 0 ] = 1;
      } else {
        FD_TEST( env->txn_out[1].accounts.account[0]->lamports==900000UL - env->txn_out[1].details.execution_fee );
      }
    }
    for( ulong i=0UL; i<2UL; i++ ) {
      env->txn_out[i].err.is_committable = 0;
      fd_runtime_cancel_txn( env->runtime, NULL, NULL, &env->txn_out[i] );
    }
    fd_runtime_fini_bundle( env->runtime );
    FD_TEST( !env->runtime->accounts.account_cnt );
    FD_TEST( !env->runtime->accounts.executable_cnt );

    fd_acc_t acc = fd_accdb_read_one( env->runtime->accdb, env->fork_id, keys[0].uc );
    FD_TEST( acc.lamports==1000000UL );
    fd_accdb_unread_one( env->runtime->accdb, &acc );
  }

  FD_LOG_NOTICE(( "test bundle cancel... ok" ));
}

/* test_lazy_no_copy: a writable account the txn does not modify stays
   shared and copies no data from acquire through commit. */

static void
test_lazy_no_copy( fd_svm_mini_t * mini, int is_bundle ) {
  setup_env( env, mini );
  fd_pubkey_t keys[2] = { { .ul[0]=0x1A1UL }, { .ul[0]=0x1A2UL } };
  static uchar data[ 256UL<<10 ];
  create_test_account( env->runtime->accdb, env->fork_id, &keys[0], 1000000UL, 0UL,          NULL, &fd_solana_system_program_id );
  create_test_account( env->runtime->accdb, env->fork_id, &keys[1], 1000000UL, sizeof(data), data, &fd_solana_system_program_id );

  fd_txn_p_t     txn[1] = {0};
  fd_txn_in_t    in [1] = {0};
  fd_signature_t sig    = {0};
  fd_hash_t      bh; fd_memset( bh.uc, 0xAB, sizeof(bh) );
  ulong sz = txn_serialize( txn->payload, 1UL, &sig, 1UL, 0UL, 0UL, 2UL, keys, &bh );
  txn->payload_sz = (ushort)sz;
  FD_TEST( fd_txn_parse( txn->payload, sz, TXN( txn ), NULL ) );
  in->txn              = txn;
  in->bundle.is_bundle = is_bundle;

  ulong cp = fd_accdb_metrics( env->runtime->accdb )->bytes_copied;
  if( is_bundle ) FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, in, env->txn_out, 1UL )==FD_RUNTIME_EXECUTE_SUCCESS );
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, in, &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable && !env->txn_out[0].err.txn_err );
  FD_TEST( fd_accdb_acc_data_is_shared( env->txn_out[0].accounts.account[1] ) );
  fd_runtime_commit_txn( env->runtime, env->bank, NULL, &env->txn_out[0] );
  if( is_bundle ) fd_runtime_fini_bundle( env->runtime );
  FD_TEST( fd_accdb_metrics( env->runtime->accdb )->bytes_copied==cp );

  FD_LOG_NOTICE(( "test lazy no copy (bundle=%d)... ok", is_bundle ));
}

static void
test_inactive_stake_update( fd_svm_mini_t * mini ) {
  struct {
    ulong activation_epoch;
    ulong deactivation_epoch;
    int   feature_active;
    int   in_epoch_rewards_period;
    int   retained;
  } const cases[] = {
    { 4UL,       ULONG_MAX, 1, 0, 1 }, /* activating */
    { ULONG_MAX, ULONG_MAX, 1, 0, 1 }, /* active */
    { ULONG_MAX, 4UL,       1, 0, 1 }, /* deactivating */
    { ULONG_MAX, 3UL,       1, 0, 0 }, /* newly inactive outside rewards period */
    { ULONG_MAX, 3UL,       1, 1, 1 }, /* newly inactive during rewards period */
    { ULONG_MAX, 2UL,       1, 0, 0 }, /* inactive in current and previous epochs */
    { ULONG_MAX, 2UL,       1, 1, 0 }, /* inactive in current and previous epochs during rewards period */
    { 4UL,       4UL,       1, 0, 0 }, /* activated and deactivated together */
    { 4UL,       4UL,       1, 1, 0 }, /* activated and deactivated together during rewards period */
    { ULONG_MAX, 2UL,       0, 0, 1 }, /* feature disabled */
  };

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    setup_env( env, mini );
    env->bank->f.features.remove_inactive_stakes =
        cases[i].feature_active ? 0UL : FD_FEATURE_DISABLED;
    if( cases[i].in_epoch_rewards_period ) {
      fd_hash_t parent_blockhash = {0};
      env->bank->stake_rewards_fork_id = fd_stake_rewards_init(
          fd_bank_stake_rewards_modify( env->bank ), &parent_blockhash, 1UL, 1U, 0U, 0UL );
      FD_TEST( env->bank->stake_rewards_fork_id!=USHORT_MAX );
    }

    fd_pubkey_t stake_acct = { .ul[0] = 0x494e455254000000UL+i };
    fd_pubkey_t vote_acct  = { .ul[0] = 0x564f5445494e4552UL };
    uchar prior_data[ FD_STAKE_STATE_SZ ] = {0};
    uchar data      [ FD_STAKE_STATE_SZ ] = {0};
    FD_STORE( fd_stake_state_t, prior_data, ((fd_stake_state_t){
      .stake_type = FD_STAKE_STATE_STAKE,
      .stake = {
        .meta = { .staker = stake_acct, .withdrawer = stake_acct },
        .stake = {
          .delegation = {
            .voter_pubkey        = vote_acct,
            .stake               = 1UL,
            .activation_epoch    = cases[i].activation_epoch,
            .deactivation_epoch  = cases[i].deactivation_epoch,
            .warmup_cooldown_rate = 0.25
          }
        }
      }
    }) );
    fd_memcpy( data, prior_data, sizeof(data) );

    fd_stake_delegations_root_update(
        fd_banks_stake_delegations_root_query( env->mini->banks ),
        &stake_acct,
        &vote_acct,
        1UL,
        cases[i].activation_epoch,
        cases[i].deactivation_epoch,
        0UL,
        2000000000UL,
        (uint)FD_STAKE_STATE_SZ );

    fd_acc_t acc = {
      .lamports       = 2000000001UL,
      .data_len       = FD_STAKE_STATE_SZ,
      .data           = data,
      .prior_lamports = 2000000000UL,
      .prior_data_len = FD_STAKE_STATE_SZ,
      .prior_data     = prior_data,
    };
    fd_memcpy( acc.owner,       fd_solana_stake_program_id.uc, 32UL );
    fd_memcpy( acc.prior_owner, fd_solana_stake_program_id.uc, 32UL );

    fd_stakes_update_stake_delegation( &stake_acct, &acc, env->bank, TEST_STAKE_HISTORY( env ), NULL );

    fd_stake_delegations_t * frontier =
        test_stake_delegations_frontier_mark( env );
    FD_TEST( !!test_stake_delegations_contains( frontier, &stake_acct )==cases[i].retained );
    test_stake_delegations_frontier_unmark( env );
  }

  /* Newly created inactive stake (e.g. Split outside rewards period)
     must not be retained or insert a tombstone delta. */
  {
    setup_env( env, mini );
    env->bank->f.features.remove_inactive_stakes = 0UL;

    fd_pubkey_t stake_acct = { .ul[0] = 0x53504c4954000001UL };
    fd_pubkey_t vote_acct  = { .ul[0] = 0x564f5445494e4552UL };
    uchar data[ FD_STAKE_STATE_SZ ] = {0};
    FD_STORE( fd_stake_state_t, data, ((fd_stake_state_t){
      .stake_type = FD_STAKE_STATE_STAKE,
      .stake = {
        .meta = { .staker = stake_acct, .withdrawer = stake_acct },
        .stake = {
          .delegation = {
            .voter_pubkey         = vote_acct,
            .stake                = 1UL,
            .activation_epoch     = ULONG_MAX,
            .deactivation_epoch   = 3UL,
            .warmup_cooldown_rate = 0.25
          }
        }
      }
    }) );

    fd_acc_t acc = {
      .lamports       = 2000000000UL,
      .data_len       = FD_STAKE_STATE_SZ,
      .data           = data,
      .prior_lamports = 0UL,
    };
    fd_memcpy( acc.owner, fd_solana_stake_program_id.uc, 32UL );

    fd_stakes_update_stake_delegation( &stake_acct, &acc, env->bank, TEST_STAKE_HISTORY( env ), NULL );

    fd_stake_delegations_metrics_t metrics[1];
    fd_stake_delegations_metrics_snap( fd_banks_stake_delegations_root_query( env->mini->banks ), metrics );
    FD_TEST( metrics->delta_used==0UL );

    fd_stake_delegations_t * frontier =
        test_stake_delegations_frontier_mark( env );
    FD_TEST( !test_stake_delegations_contains( frontier, &stake_acct ) );
    test_stake_delegations_frontier_unmark( env );
  }

  FD_LOG_NOTICE(( "test inactive stake update... ok" ));
}

static void
test_v1_account_lock_limit( fd_svm_mini_t * mini ) {
  setup_env( env, mini );

  static fd_txn_p_t txnp[1];
  fd_memset( txnp, 0, sizeof(txnp) );
  env->txn_in.txn = txnp;

  fd_txn_out_t * txn_out = &env->txn_out[0];
  for( ulong i=0UL; i<MAX_TX_ACCOUNT_LOCKS; i++ ) {
    fd_memset( txn_out->accounts.keys[ i ].uc, 0, sizeof(fd_pubkey_t) );
    FD_STORE( ulong, txn_out->accounts.keys[ i ].uc, i+1UL );
  }

  struct {
    uchar version;
    ulong feature_96;
    ulong feature_128;
    ulong cnt;
    int   err;
  } const cases[] = {
    { FD_TXN_V1,      FD_FEATURE_DISABLED, FD_FEATURE_DISABLED, MAX_TX_ACCOUNT_LOCKS_V0,        FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V1,      FD_FEATURE_DISABLED, FD_FEATURE_DISABLED, MAX_TX_ACCOUNT_LOCKS_V0+1UL,    FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_V1,      FD_FEATURE_DISABLED, 0UL,                 MAX_TX_ACCOUNT_LOCKS_V0,        FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V1,      FD_FEATURE_DISABLED, 0UL,                 MAX_TX_ACCOUNT_LOCKS_V0+1UL,    FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_V1,      0UL,                 FD_FEATURE_DISABLED, MAX_TX_ACCOUNT_LOCKS_V0+1UL,    FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V1,      0UL,                 FD_FEATURE_DISABLED, MAX_TX_ACCOUNT_LOCKS_V1_96,     FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V1,      0UL,                 FD_FEATURE_DISABLED, MAX_TX_ACCOUNT_LOCKS_V1_96+1UL, FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_V1,      0UL,                 TEST_CHILD_SLOT+1UL, MAX_TX_ACCOUNT_LOCKS_V1_96+1UL, FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_V1,      0UL,                 0UL,                 MAX_TX_ACCOUNT_LOCKS_V1_96+1UL, FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V1,      0UL,                 0UL,                 MAX_TX_ACCOUNT_LOCKS,           FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V1,      0UL,                 0UL,                 MAX_TX_ACCOUNT_LOCKS+1UL,       FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_V1,      TEST_CHILD_SLOT+1UL, 0UL,                 MAX_TX_ACCOUNT_LOCKS_V0+1UL,    FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_V0,      0UL,                 0UL,                 MAX_TX_ACCOUNT_LOCKS_V0,        FD_RUNTIME_EXECUTE_SUCCESS                },
    { FD_TXN_V0,      0UL,                 0UL,                 MAX_TX_ACCOUNT_LOCKS_V0+1UL,    FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { FD_TXN_VLEGACY, 0UL,                 0UL,                 MAX_TX_ACCOUNT_LOCKS_V0+1UL,    FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
  };

  for( ulong c=0UL; c<sizeof(cases)/sizeof(cases[0]); c++ ) {
    TXN( txnp )->transaction_version = cases[c].version;
    env->bank->f.features.increase_tx_v1_account_lock_limit_96  = cases[c].feature_96;
    env->bank->f.features.increase_tx_v1_account_lock_limit_128 = cases[c].feature_128;
    txn_out->accounts.cnt = (uchar)cases[c].cnt;
    FD_TEST( fd_executor_validate_account_locks( env->bank, &env->txn_in, txn_out )==cases[c].err );
  }

  /* Duplicates past the old limit are still caught */
  TXN( txnp )->transaction_version = FD_TXN_V1;
  env->bank->f.features.increase_tx_v1_account_lock_limit_96  = 0UL;
  env->bank->f.features.increase_tx_v1_account_lock_limit_128 = 0UL;
  txn_out->accounts.cnt = (uchar)MAX_TX_ACCOUNT_LOCKS;
  txn_out->accounts.keys[ MAX_TX_ACCOUNT_LOCKS-1UL ] = txn_out->accounts.keys[ 0 ];
  FD_TEST( fd_executor_validate_account_locks( env->bank, &env->txn_in, txn_out )==FD_RUNTIME_TXN_ERR_ACCOUNT_LOADED_TWICE );
}

/* test_invoked_program_writable: a program the txn both invokes and
   requests as writable is demoted to readonly, unless the upgradeable
   loader (here the last key) is also in the txn. */

static void
test_invoked_program_writable( fd_svm_mini_t * mini,
                               int             is_bundle,
                               int             has_loader ) {
  setup_env( env, mini );
  fd_pubkey_t keys[8] = {0};
  for( ulong i=0UL; i<8UL; i++ ) keys[i].ul[0] = 0x1B1UL+i;
  if( has_loader ) keys[7] = fd_solana_bpf_loader_upgradeable_program_id;

  fd_txn_p_t     txn[1] = {0};
  fd_txn_in_t    in [1] = {0};
  fd_signature_t sig    = {0};
  fd_hash_t      bh     = {0};
  txn_instr_t    instr  = { .program_id_idx=1 };
  ulong sz = txn_serialize_with_instrs( txn->payload, 1UL, &sig, 1UL, 0UL, 0UL, 8UL, keys, &bh, &instr, 1 );
  FD_TEST( fd_txn_parse( txn->payload, sz, TXN( txn ), NULL ) );
  txn->payload_sz      = (ushort)sz;
  in->txn              = txn;
  in->bundle.is_bundle = is_bundle;

  fd_txn_out_t * out = &env->txn_out[0];
  if( is_bundle ) FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, in, out, 1UL )==FD_RUNTIME_EXECUTE_SUCCESS );
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, in, out );
  FD_TEST( out->accounts.is_setup );
  FD_TEST( out->accounts.is_writable[0]==1 );
  FD_TEST( out->accounts.is_writable[1]==has_loader );
  out->err.is_committable = 0;
  fd_runtime_cancel_txn( env->runtime, env->bank, in, out );
  if( is_bundle ) fd_runtime_fini_bundle( env->runtime );
}

static ulong
txn_serialize_v1( uchar *             buf,
                  fd_pubkey_t const * keys,
                  ulong               key_cnt,
                  ulong               dst_off,
                  ulong               transfer_cnt,
                  uint                cu_limit,
                  fd_hash_t const *   blockhash,
                  ulong               lamports,
                  ulong               sig );

static ulong
read_lamports( test_env_t * env, fd_pubkey_t const * pk ) {
  fd_acc_t acc = fd_accdb_read_one( env->runtime->accdb, env->fork_id, pk->uc );
  ulong    lam = acc.lamports;
  fd_accdb_unread_one( env->runtime->accdb, &acc );
  return lam;
}

/* test_bundle_overlay_wide_and_rollback verifies that a 5-transaction
   bundle touching >MAX_TX_ACCOUNT_LOCKS distinct writable accounts
   executes against single-transaction accdb via the leader overlay:
   1. Cross-member carry + chunked overlay flush commit cleanly and
      produce the exact same bank LtHash as sequential execution.
   2. A late failure rolls back all overlay mutations with zero changes
      to accdb or bank LtHash. */

static void
test_bundle_overlay_wide_and_rollback( fd_svm_mini_t * mini ) {
  ulong const per_txn_dsts = 40UL; /* 5 * 40 = 200 > MAX_TX_ACCOUNT_LOCKS (128) */
  ulong const total_dsts   = FD_PACK_MAX_TXN_PER_BUNDLE * per_txn_dsts;
  ulong const xfer_amt     = 1000000UL;
  ulong const start_bal    = 1000000000UL;

  fd_pubkey_t system = {0};
  fd_pubkey_t payer  = { .ul = { 0xB100UL, 1UL } };
  fd_pubkey_t relay  = { .ul = { 0xB100UL, 2UL } };
  static fd_pubkey_t dsts[ FD_PACK_MAX_TXN_PER_BUNDLE * 40UL ];
  for( ulong i=0UL; i<total_dsts; i++ ) {
    dsts[ i ] = (fd_pubkey_t){ .ul = { 0xB200UL, i+1UL } };
  }

  fd_hash_t blockhash;
  fd_memset( blockhash.uc, 0xAB, FD_HASH_FOOTPRINT );

  static fd_txn_p_t txns[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_in_t       bundle_in[ FD_PACK_MAX_TXN_PER_BUNDLE ] = {0};
  for( ulong t=0UL; t<FD_PACK_MAX_TXN_PER_BUNDLE; t++ ) {
    fd_pubkey_t keys[ 3UL + 40UL ];
    keys[ 0 ] = payer;
    keys[ 1 ] = system;
    keys[ 2 ] = relay; /* touched by every member to test repeated overlay carry */
    for( ulong j=0UL; j<per_txn_dsts; j++ ) keys[ 3UL+j ] = dsts[ t*per_txn_dsts + j ];

    fd_memset( &txns[ t ], 0, sizeof(txns[ t ]) );
    ulong sz = txn_serialize_v1( txns[ t ].payload, keys, 3UL+per_txn_dsts, 2UL,
                                 1UL+per_txn_dsts, 200000U, &blockhash, xfer_amt, 0x100UL+t );
    FD_TEST( sz<=FD_TXN_MTU );
    txns[ t ].payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( txns[ t ].payload, sz, TXN( &txns[ t ] ), NULL ) );

    bundle_in[ t ].txn                 = &txns[ t ];
    bundle_in[ t ].bundle.is_bundle    = 1;
    bundle_in[ t ].bundle.prev_txn_cnt = t;
    for( ulong j=0UL; j<t; j++ ) bundle_in[ t ].bundle.prev_txn_outs[ j ] = &env->txn_out[ j ];
  }

  /* Run 1: sequential non-bundle baseline to capture reference LtHash. */
  fd_lthash_value_t seq_lthash;
  {
    setup_env( env, mini );
    env->bank->f.features.enable_tx_v1 = 0UL;
    create_test_account( env->runtime->accdb, env->fork_id, &payer, start_bal, 0U, NULL, &system );

    for( ulong t=0UL; t<FD_PACK_MAX_TXN_PER_BUNDLE; t++ ) {
      fd_txn_in_t    in[1] = { { .txn = &txns[ t ] } };
      fd_txn_out_t * out   = &env->txn_out[ 0 ];
      fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, in, out );
      FD_TEST( out->err.is_committable && out->err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
      fd_runtime_commit_txn( env->runtime, env->bank, in, out );
    }
    seq_lthash = env->bank->f.lthash;
  }

  /* Run 2: bundle execution (>128 distinct touched accounts in overlay). */
  {
    setup_env( env, mini );
    env->bank->f.features.enable_tx_v1 = 0UL;
    create_test_account( env->runtime->accdb, env->fork_id, &payer, start_bal, 0U, NULL, &system );

    FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, bundle_in, env->txn_out, FD_PACK_MAX_TXN_PER_BUNDLE )==FD_RUNTIME_EXECUTE_SUCCESS );
    for( ulong t=0UL; t<FD_PACK_MAX_TXN_PER_BUNDLE; t++ ) {
      fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &bundle_in[ t ], &env->txn_out[ t ] );
      FD_TEST( env->txn_out[ t ].err.is_committable && env->txn_out[ t ].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
    }
    for( ulong t=0UL; t<FD_PACK_MAX_TXN_PER_BUNDLE; t++ ) {
      fd_runtime_commit_txn( env->runtime, env->bank, &bundle_in[ t ], &env->txn_out[ t ] );
    }
    fd_runtime_fini_bundle( env->runtime );

    FD_TEST( !memcmp( &env->bank->f.lthash, &seq_lthash, sizeof(fd_lthash_value_t) ) );
    FD_TEST( read_lamports( env, &relay )==FD_PACK_MAX_TXN_PER_BUNDLE*xfer_amt );
    for( ulong i=0UL; i<total_dsts; i++ ) FD_TEST( read_lamports( env, &dsts[ i ] )==xfer_amt );
  }

  /* Run 3: rollback when member 4 runs out of funds after 162 accounts
     were mutated in the overlay by members 0..3. */
  {
    setup_env( env, mini );
    env->bank->f.features.enable_tx_v1 = 0UL;
    /* Enough for members 0..3 (4 * 41 * 1M = 164M + fees), not member 4. */
    ulong tight_bal = 170000000UL;
    create_test_account( env->runtime->accdb, env->fork_id, &payer, tight_bal, 0U, NULL, &system );
    fd_lthash_value_t pre_lthash = env->bank->f.lthash;

    FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, bundle_in, env->txn_out, FD_PACK_MAX_TXN_PER_BUNDLE )==FD_RUNTIME_EXECUTE_SUCCESS );
    ulong executed = 0UL;
    for( ulong t=0UL; t<FD_PACK_MAX_TXN_PER_BUNDLE; t++ ) {
      fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &bundle_in[ t ], &env->txn_out[ t ] );
      executed++;
      if( !env->txn_out[ t ].err.is_committable || env->txn_out[ t ].err.txn_err!=FD_RUNTIME_EXECUTE_SUCCESS ) break;
    }
    FD_TEST( executed==FD_PACK_MAX_TXN_PER_BUNDLE );
    FD_TEST( env->txn_out[ FD_PACK_MAX_TXN_PER_BUNDLE-1UL ].err.txn_err!=FD_RUNTIME_EXECUTE_SUCCESS );

    for( ulong t=0UL; t<executed; t++ ) {
      env->txn_out[ t ].err.is_committable = 0;
      fd_runtime_cancel_txn( env->runtime, env->bank, &bundle_in[ t ], &env->txn_out[ t ] );
    }
    fd_runtime_fini_bundle( env->runtime );

    FD_TEST( !memcmp( &env->bank->f.lthash, &pre_lthash, sizeof(fd_lthash_value_t) ) );
    FD_TEST( read_lamports( env, &payer )==tight_bal );
    FD_TEST( read_lamports( env, &relay )==0UL );
    for( ulong i=0UL; i<total_dsts; i++ ) FD_TEST( read_lamports( env, &dsts[ i ] )==0UL );
  }

  FD_LOG_NOTICE(( "test bundle overlay wide and rollback... ok" ));
}

/* txn_serialize_v1 writes a V1 transaction with one signer (keys[0] =
   payer), system program at keys[1], and transfer_cnt System::Transfer
   instructions from keys[0] to keys[dst_off + i]. */

static ulong
txn_serialize_v1( uchar *             buf,
                  fd_pubkey_t const * keys,
                  ulong               key_cnt,
                  ulong               dst_off,
                  ulong               transfer_cnt,
                  uint                cu_limit,
                  fd_hash_t const *   blockhash,
                  ulong               lamports,
                  ulong               sig ) {
  uchar * p = buf;
  *p++ = (uchar)0x81;
  *p++ = (uchar)1;                                        /* signatures */
  *p++ = (uchar)0;                                        /* readonly signed */
  *p++ = (uchar)0;                                        /* readonly unsigned */
  FD_STORE( uint, p, 0xCU );              p += 4UL;       /* config mask: CU limit, loaded data limit */
  fd_memcpy( p, blockhash, 32UL );        p += 32UL;
  *p++ = (uchar)transfer_cnt;                             /* instructions */
  *p++ = (uchar)key_cnt;
  fd_memcpy( p, keys, 32UL*key_cnt );     p += 32UL*key_cnt;
  FD_STORE( uint, p, cu_limit );          p += 4UL;       /* CU limit */
  FD_STORE( uint, p, 32768U );            p += 4UL;       /* loaded data limit */
  for( ulong i=0UL; i<transfer_cnt; i++ ) {
    *p++ = (uchar)1;                                      /* program id index */
    *p++ = (uchar)2;                                      /* instruction accounts */
    FD_STORE( ushort, p, (ushort)12 );    p += 2UL;       /* instruction data size */
  }
  for( ulong i=0UL; i<transfer_cnt; i++ ) {
    *p++ = (uchar)0;
    *p++ = (uchar)(dst_off+i);
    FD_STORE( uint,  p, (uint)FD_SYSTEM_PROGRAM_INSTR_TRANSFER ); p += 4UL;
    FD_STORE( ulong, p, lamports );       p += 8UL;
  }
  fd_memset( p, 0, 64UL );
  FD_STORE( ulong, p, sig );              p += 64UL;
  return (ulong)(p-buf);
}

static void
test_v1_wide_txn( fd_svm_mini_t * mini ) {
  setup_env( env, mini );
  env->bank->f.features.enable_tx_v1                         = 0UL;
  env->bank->f.features.increase_tx_v1_account_lock_limit_96 = 0UL;

  fd_pubkey_t system = {0};
  fd_hash_t   blockhash;
  fd_memset( blockhash.uc, 0xAB, FD_HASH_FOOTPRINT );

  static fd_pubkey_t keys[ 123 ];
  for( ulong i=0UL; i<123UL; i++ ) keys[ i ] = (fd_pubkey_t){ .ul[0] = 0xA000UL + i };
  keys[ 1 ] = system;
  create_test_account( env->mini->runtime->accdb, env->fork_id, &keys[0], 1000000000UL, 0UL, NULL, &system );

  struct {
    ulong cnt;
    ulong feature_128;
    int   err;
  } const cases[] = {
    {  96UL, FD_FEATURE_DISABLED, FD_RUNTIME_EXECUTE_SUCCESS                },
    {  97UL, FD_FEATURE_DISABLED, FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    { 123UL, FD_FEATURE_DISABLED, FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS },
    {  97UL, 0UL,                 FD_RUNTIME_EXECUTE_SUCCESS                },
    { 123UL, 0UL,                 FD_RUNTIME_EXECUTE_SUCCESS                },
  };

  /* 123 is the most accounts that fit beside the transfer. */
  ulong const lamports = 1000000UL;

  static fd_txn_p_t txnp[1];
  for( ulong c=0UL; c<sizeof(cases)/sizeof(cases[0]); c++ ) {
    env->bank->f.features.increase_tx_v1_account_lock_limit_128 = cases[c].feature_128;
    FD_TEST( fd_runtime_v1_account_lock_limit( env->bank )==( cases[c].feature_128==FD_FEATURE_DISABLED ? MAX_TX_ACCOUNT_LOCKS_V1_96 : MAX_TX_ACCOUNT_LOCKS ) );

    fd_memset( txnp, 0, sizeof(txnp) );
    ulong sz = txn_serialize_v1( txnp->payload, keys, cases[c].cnt, cases[c].cnt-1UL, 1UL, 1000U, &blockhash, lamports, c+1UL );
    FD_TEST( sz<=FD_TXN_MTU );
    txnp->payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( txnp->payload, sz, TXN( txnp ), NULL ) );
    FD_TEST( TXN( txnp )->acct_addr_cnt==cases[c].cnt );

    fd_txn_out_t * txn_out = &env->txn_out[0];
    env->txn_in.txn              = txnp;
    env->txn_in.bundle.is_bundle = 0;
    fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &env->txn_in, txn_out );
    FD_TEST( txn_out->err.txn_err==cases[c].err );

    /* A transaction over the limit is not committable: the leader drops
       it and replay marks a block holding it dead. */
    if( cases[c].err==FD_RUNTIME_EXECUTE_SUCCESS ) {
      FD_TEST( txn_out->err.is_committable );
      FD_TEST( txn_out->accounts.cnt==cases[c].cnt );
      fd_runtime_commit_txn( env->runtime, env->bank, NULL, txn_out );
    } else {
      FD_TEST( !txn_out->err.is_committable );
      fd_runtime_cancel_txn( env->runtime, NULL, NULL, txn_out );
    }

    /* The transfer credits the last account only if the transaction
       committed. */
    FD_TEST( read_lamports( env, &keys[ cases[c].cnt-1UL ] )==( cases[c].err==FD_RUNTIME_EXECUTE_SUCCESS ? lamports : 0UL ) );
  }
}

static fd_event_runtime_txn_account_diffs_t const *
find_bundle_diff( fd_bundle_overlay_t const * bundle,
                  ulong                       member_idx,
                  fd_pubkey_t const *         pk ) {
  for( ulong k=0UL; k<bundle->diff_cnt[ member_idx ]; k++ ) {
    fd_event_runtime_txn_account_diffs_t const * d = &bundle->diffs[ member_idx ][ k ];
    if( !memcmp( d->pubkey, pk->uc, 32UL ) ) return d;
  }
  return NULL;
}

/* Verify per-member runtime diff capture for bundles when
   report_runtime_diffs is enabled:
   1. A round-trip balance change (100 -> 110 -> 100 across two members)
      records both transitions (100->110 on member 0, 110->100 on member 1).
   2. Draining a data-bearing account to 0 lamports records a normalized
      post-state (lamports=0, data_sz=0, owner=0, is_executable=0) and
      emits no spurious diff on a later member that leaves it untouched. */

static void
test_bundle_runtime_diffs( fd_svm_mini_t * mini ) {
  setup_env( env, mini );
  mini->banks->report_runtime_diffs = 1;

  fd_pubkey_t system    = fd_solana_system_program_id;
  fd_pubkey_t prog_own  = { .ul = { 0xD1FF0001UL } };
  fd_pubkey_t payer     = { .ul = { 0xD1FF0002UL } };
  fd_pubkey_t bounce    = { .ul = { 0xD1FF0003UL } };
  fd_pubkey_t drain     = { .ul = { 0xD1FF0004UL } };
  fd_pubkey_t filler    = { .ul = { 0xD1FF0005UL } };
  uchar       dbytes[16]; fd_memset( dbytes, 0x5A, sizeof(dbytes) );

  create_test_account( env->runtime->accdb, env->fork_id, &payer,  10000000UL, 0U,             NULL,   &system   );
  create_test_account( env->runtime->accdb, env->fork_id, &bounce,      100UL, 0U,             NULL,   &system   );
  create_test_account( env->runtime->accdb, env->fork_id, &drain,    500000UL, sizeof(dbytes), dbytes, &prog_own );

  fd_signature_t sig     = {0};
  fd_hash_t      bh;     fd_memset( bh.uc, 0xAB, sizeof(bh) );
  fd_pubkey_t    keys[4] = { payer, bounce, drain, filler };
  fd_txn_p_t     txns[2] = {0};
  fd_txn_in_t    ins [2] = {0};
  for( ulong i=0UL; i<2UL; i++ ) {
    sig.uc[0] = (uchar)(i+1UL);
    ulong sz = txn_serialize( txns[i].payload, 1UL, &sig, 1UL, 0UL, i, 3UL+i, keys, &bh );
    txns[i].payload_sz = (ushort)sz;
    FD_TEST( fd_txn_parse( txns[i].payload, sz, TXN( &txns[i] ), NULL ) );
    ins[i].txn                 = &txns[i];
    ins[i].bundle.is_bundle    = 1;
    ins[i].bundle.prev_txn_cnt = i;
    if( i ) ins[i].bundle.prev_txn_outs[0] = &env->txn_out[0];
  }

  FD_TEST( fd_runtime_prepare_bundle_accounts( env->runtime, env->bank, ins, env->txn_out, 2UL )==FD_RUNTIME_EXECUTE_SUCCESS );

  /* Member 0: bounce 100 -> 110; drain -> 0 lamports (unnormalized in acc). */
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &ins[0], &env->txn_out[0] );
  FD_TEST( env->txn_out[0].err.is_committable && env->txn_out[0].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  env->txn_out[0].accounts.account[1]->lamports   = 110UL;
  env->txn_out[0].accounts.touched[1]             = 1;
  env->txn_out[0].accounts.account[2]->lamports   = 0UL;
  env->txn_out[0].accounts.account[2]->executable = 1; /* must be normalized to 0 */
  env->txn_out[0].accounts.touched[2]             = 1;

  /* Member 1: bounce 110 -> 100 (back to pre-bundle balance); drain untouched. */
  fd_runtime_prepare_and_execute_txn( env->runtime, env->bank, &ins[1], &env->txn_out[1] );
  FD_TEST( env->txn_out[1].err.is_committable && env->txn_out[1].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( env->txn_out[1].accounts.account[1]->lamports==110UL );
  env->txn_out[1].accounts.account[1]->lamports = 100UL;
  env->txn_out[1].accounts.touched[1]           = 1;

  /* First commit captures member 1's diff before flushing overlay. */
  fd_runtime_commit_txn( env->runtime, env->bank, &ins[0], &env->txn_out[0] );

  uchar zero_owner[32] = {0};
  fd_event_runtime_txn_account_diffs_t const * d;

  d = find_bundle_diff( env->runtime->bundle, 0UL, &bounce );
  FD_TEST( d && d->prev_lamports==100UL && d->lamports==110UL );

  d = find_bundle_diff( env->runtime->bundle, 0UL, &drain );
  FD_TEST( d && d->prev_lamports==500000UL && d->lamports==0UL );
  FD_TEST( d->prev_data_sz==sizeof(dbytes) && d->data_sz==0UL );
  FD_TEST( !memcmp( d->prev_owner, prog_own.uc, 32UL ) );
  FD_TEST( !memcmp( d->owner, zero_owner, 32UL ) && !d->is_executable );

  d = find_bundle_diff( env->runtime->bundle, 1UL, &bounce );
  FD_TEST( d && d->prev_lamports==110UL && d->lamports==100UL );
  FD_TEST( !find_bundle_diff( env->runtime->bundle, 1UL, &drain ) );

  fd_runtime_commit_txn( env->runtime, env->bank, &ins[1], &env->txn_out[1] );
  fd_runtime_fini_bundle( env->runtime );
  mini->banks->report_runtime_diffs = 0;

  FD_LOG_NOTICE(( "test bundle runtime diffs... ok" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  limits->max_accounts = 1024UL;
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  test_execute_bundles( mini );
  test_cancel_bundle( mini );
  test_lazy_no_copy( mini, 0 );
  test_lazy_no_copy( mini, 1 );
  test_inactive_stake_update( mini );
  test_v1_account_lock_limit( mini );
  test_v1_wide_txn( mini );
  test_bundle_overlay_wide_and_rollback( mini );
  test_bundle_runtime_diffs( mini );
  for( int i=0; i<4; i++ ) test_invoked_program_writable( mini, i&1, i>>1 );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
