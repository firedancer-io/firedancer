#include "fd_genesis_create.h"
#include "fd_genesis_parse.h"
#include "../runtime/fd_runtime_const.h"
#include "../runtime/fd_system_ids.h"
#include "../runtime/fd_pubkey_utils.h"
#include "../runtime/program/fd_bpf_loader_program.h"
#include "../runtime/program/fd_vote_program.h"
#include "../runtime/program/vote/fd_vote_state_versioned.h"
#include "../runtime/sysvar/fd_sysvar_rent.h"
#include "../stakes/fd_stake_types.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/sha512/fd_sha512.h"

#define BUFSZ (131072UL)
#define TEST_GENESIS_ACCOUNT_MAX (4096UL)

static fd_genesis_account_t *
find_account( fd_genesis_t const *   genesis,
              uchar const *          bin,
              fd_pubkey_t const *    pubkey,
              fd_genesis_account_t * out ) {
  for( ulong i=0UL; i<genesis->account_cnt; i++ ) {
    fd_genesis_account( genesis, bin, out, i );
    if( fd_pubkey_eq( &out->pubkey, pubkey ) ) return out;
  }
  return NULL;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* Suppress warning logs */

  int log_level = fd_log_level_logfile();
  fd_log_level_logfile_set( fd_int_max( log_level, 4 ) );

  static uchar scratch_smem[ 65536 ];
         ulong scratch_fmem[ 4 ];
  fd_scratch_attach( scratch_smem, scratch_fmem,
                     sizeof(scratch_smem), sizeof(scratch_fmem)/sizeof(ulong) );

  /* Minimal configuration */
  fd_genesis_options_t options[1] = {{
    .identity_pubkey             = { .ul = { 0, 0, 0, 1 } },
    .faucet_pubkey               = { .ul = { 0, 0, 0, 2 } },
    .stake_pubkey                = { .ul = { 0, 0, 0, 3 } },
    .vote_pubkey                 = { .ul = { 0, 0, 0, 4 } },
    .creation_time               = 123UL,
    .ticks_per_slot              = 64UL,
    .target_tick_duration_micros = 6250UL
  }};

  /* Buffer too small */

  FD_TEST( !fd_genesis_create( NULL, 0UL, options ) );
  uchar tiny_buf[ 7 ];
  FD_TEST( !fd_genesis_create( tiny_buf, sizeof(tiny_buf), options ) );

  /* No more warnings expected */

  fd_log_level_logfile_set( log_level );

  /* Serialize to buffer */

  static uchar result_mem[ BUFSZ ];
  ulong result_sz = fd_genesis_create( result_mem, sizeof(result_mem), options );
  FD_TEST( result_sz );

  /* Now try adding a few accounts */

  options->fund_initial_accounts = 16UL;
  result_sz = fd_genesis_create( result_mem, sizeof(result_mem), options );
  FD_TEST( result_sz );

  /* Add a feature gate */
  fd_features_t features[1];
  fd_features_disable_all( features );
  options->features = features;
  result_sz = fd_genesis_create( result_mem, sizeof(result_mem), options );
  FD_TEST( result_sz );

  /* Reject account tables that overflow arithmetic or scratch memory. */

  fd_log_level_logfile_set( fd_int_max( log_level, 4 ) );
  options->fund_initial_accounts = 1024UL;
  FD_TEST( !fd_genesis_create( result_mem, sizeof(result_mem), options ) );
  options->fund_initial_accounts = ULONG_MAX/2UL;
  FD_TEST( !fd_genesis_create( result_mem, sizeof(result_mem), options ) );
  options->fund_initial_accounts = ULONG_MAX;
  FD_TEST( !fd_genesis_create( result_mem, sizeof(result_mem), options ) );
  options->fund_initial_accounts = ULONG_MAX-5UL;
  FD_TEST( !fd_genesis_create( result_mem, sizeof(result_mem), options ) );
  options->fund_initial_accounts = ULONG_MAX-4UL;
  FD_TEST( !fd_genesis_create( result_mem, sizeof(result_mem), options ) );
  options->fund_initial_accounts = 16UL;
  fd_log_level_logfile_set( log_level );

  /* Round-trip: parse the blob back and verify the resulting genesis
     config matches the options we used to create it. */

  static uchar genesis_mem[ FD_GENESIS_FOOTPRINT( TEST_GENESIS_ACCOUNT_MAX ) ] __attribute__((aligned(FD_GENESIS_ALIGN)));
  fd_genesis_t * genesis = fd_genesis_new( genesis_mem, TEST_GENESIS_ACCOUNT_MAX );
  FD_TEST( genesis );
  FD_TEST( fd_genesis_parse( genesis, result_mem, result_sz ) );

  /* The account table capacity is enforced: a table smaller than the
     blob's account count is rejected, an exact fit is accepted. */

  fd_log_level_logfile_set( fd_int_max( log_level, 4 ) );
  static uchar small_mem[ FD_GENESIS_FOOTPRINT( 4UL ) ] __attribute__((aligned(FD_GENESIS_ALIGN)));
  fd_genesis_t * small = fd_genesis_new( small_mem, 4UL );
  FD_TEST( small );
  FD_TEST( genesis->account_cnt>4UL );
  FD_TEST( !fd_genesis_parse( small, result_mem, result_sz ) );
  FD_TEST( small->account_max==4UL );
  fd_log_level_logfile_set( log_level );

  static uchar exact_mem[ FD_GENESIS_FOOTPRINT( TEST_GENESIS_ACCOUNT_MAX ) ] __attribute__((aligned(FD_GENESIS_ALIGN)));
  fd_genesis_t * exact = fd_genesis_new( exact_mem, genesis->account_cnt );
  FD_TEST( exact );
  FD_TEST( fd_genesis_parse( exact, result_mem, result_sz ) );
  FD_TEST( exact->account_cnt==genesis->account_cnt );

  /* The creator emits empty native-processor and reward-pool vectors.
     Mutate the following Duration in the otherwise valid genesis. */
  ulong vectors_off = genesis->account[ genesis->account_cnt-1UL ].owner_off+32UL+1UL+8UL;
  FD_TEST( FD_LOAD( ulong, result_mem+vectors_off     )==0UL );
  FD_TEST( FD_LOAD( ulong, result_mem+vectors_off+8UL )==0UL );
  ulong duration_off = vectors_off+32UL;
  ulong saved_seconds = FD_LOAD( ulong, result_mem+duration_off );
  uint saved_nanos = FD_LOAD( uint, result_mem+duration_off+8UL );
  ulong seconds[] = { 0UL, ULONG_MAX-1UL, ULONG_MAX };
  uint nanos[] = { 999999999U, 1000000000U, UINT_MAX };
  for( ulong i=0UL; i<sizeof(seconds)/sizeof(seconds[0]); i++ ) {
    for( ulong j=0UL; j<sizeof(nanos)/sizeof(nanos[0]); j++ ) {
      FD_STORE( ulong, result_mem+duration_off,     seconds[i] );
      FD_STORE( uint,  result_mem+duration_off+8UL, nanos[j] );
      FD_TEST( !!fd_genesis_parse( exact, result_mem, result_sz )==(j==0UL) );
      if( !j ) {
        FD_TEST( exact->poh.tick_duration_secs==seconds[i] );
        FD_TEST( exact->poh.tick_duration_ns==nanos[j] );
      }
    }
  }
  FD_STORE( ulong, result_mem+duration_off,     saved_seconds );
  FD_STORE( uint,  result_mem+duration_off+8UL, saved_nanos );

  /* Verify POH config */

  FD_TEST( genesis->poh.ticks_per_slot == options->ticks_per_slot );
  FD_TEST( genesis->poh.tick_duration_secs == 0UL );
  FD_TEST( genesis->poh.tick_duration_ns   == options->target_tick_duration_micros * 1000UL );

  /* Verify creation time */

  FD_TEST( genesis->creation_time == options->creation_time );

  /* Verify epoch schedule defaults from fd_genesis_create */

  FD_TEST( genesis->epoch_schedule.slots_per_epoch == 8192UL );
  FD_TEST( genesis->epoch_schedule.leader_schedule_slot_offset == 8192UL );

  /* Agave refuses genesis when
     ceil(leader_schedule_slot_offset/slots_per_epoch) exceeds
     MAX_LEADER_SCHEDULE_EPOCH_OFFSET (3).  Mutate the field in the
     otherwise valid blob: epoch_schedule sits immediately before the
     trailing cluster_type. */

  ulong const slots_per_epoch = genesis->epoch_schedule.slots_per_epoch;
  ulong const leader_off = result_sz - sizeof(uint)
                         - 8UL /* first_normal_slot */
                         - 8UL /* first_normal_epoch */
                         - 1UL /* warmup */
                         - 8UL /* leader_schedule_slot_offset */;
  FD_TEST( FD_LOAD( ulong, result_mem+leader_off     )==8192UL );
  FD_TEST( FD_LOAD( ulong, result_mem+leader_off-8UL )==slots_per_epoch );

  FD_TEST( FD_MAX_LEADER_SCHEDULE_EPOCH_OFFSET==3UL );
  ulong const max_leader_offset = FD_MAX_LEADER_SCHEDULE_EPOCH_OFFSET*slots_per_epoch;
  ulong accept_offsets[] = { 0UL, 8192UL, max_leader_offset-1UL, max_leader_offset };
  ulong reject_offsets[] = { max_leader_offset+1UL, ULONG_MAX };

  for( ulong i=0UL; i<sizeof(accept_offsets)/sizeof(accept_offsets[0]); i++ ) {
    FD_STORE( ulong, result_mem+leader_off, accept_offsets[i] );
    FD_TEST( fd_genesis_parse( genesis, result_mem, result_sz ) );
    FD_TEST( genesis->epoch_schedule.leader_schedule_slot_offset==accept_offsets[i] );
  }

  fd_log_level_logfile_set( fd_int_max( log_level, 4 ) );
  for( ulong i=0UL; i<sizeof(reject_offsets)/sizeof(reject_offsets[0]); i++ ) {
    FD_STORE( ulong, result_mem+leader_off, reject_offsets[i] );
    FD_TEST( !fd_genesis_parse( genesis, result_mem, result_sz ) );
  }
  fd_log_level_logfile_set( log_level );

  FD_STORE( ulong, result_mem+leader_off, 8192UL );
  FD_TEST( fd_genesis_parse( genesis, result_mem, result_sz ) );

  /* Verify rent defaults match Agave's Rent::default() */

  FD_TEST( genesis->rent.lamports_per_uint8_year == 6960UL );
  FD_TEST( genesis->rent.exemption_threshold     == 1.0    );
  FD_TEST( genesis->rent.burn_percent            == 50     );

  /* Verify cluster type (development) */

  FD_TEST( genesis->cluster_type == FD_GENESIS_TYPE_DEVELOPMENT );

  /* Verify account count: 4 primordial (faucet, identity, vote, stake)
     + 16 funded + two Alpenglow accounts.  Just check minimums. */
  FD_TEST( genesis->account_cnt >= 20UL );

  /* Verify the vote account is present with correct size */

  int found_vote = 0;
  for( ulong i=0UL; i<genesis->account_cnt; i++ ) {
    fd_genesis_account_t account[1];
    fd_genesis_account( genesis, result_mem, account, i );
    if( fd_pubkey_eq( &account->pubkey, &options->vote_pubkey ) ) {
      FD_TEST( account->data_len == FD_VOTE_STATE_V4_SZ );
      FD_TEST( !memcmp( account->owner.key, fd_solana_vote_program_id.key, 32 ) );
      FD_TEST( fd_vsv_is_correct_size_owner_and_init( account->owner.uc, account->data, account->data_len ) );
      FD_TEST( fd_vote_account_has_bls_pubkey( account->data, account->data_len ) );
      fd_rent_t rent = {
        .lamports_per_uint8_year = genesis->rent.lamports_per_uint8_year,
        .exemption_threshold     = genesis->rent.exemption_threshold,
        .burn_percent            = genesis->rent.burn_percent
      };
      FD_TEST( account->lamports > fd_rent_exempt_minimum_balance( &rent, FD_VOTE_STATE_V4_SZ ) );

      found_vote = 1;
      break;
    }
  }
  FD_TEST( found_vote );

  /* Verify the stake account is present with correct size */

  int found_stake = 0;
  for( ulong i=0UL; i<genesis->account_cnt; i++ ) {
    fd_genesis_account_t account[1];
    fd_genesis_account( genesis, result_mem, account, i );
    if( fd_pubkey_eq( &account->pubkey, &options->stake_pubkey ) ) {
      FD_TEST( account->data_len == FD_STAKE_STATE_SZ );
      FD_TEST( !memcmp( account->owner.key, fd_solana_stake_program_id.key, 32 ) );
      FD_TEST( account->lamports > 0UL );
      found_stake = 1;
      break;
    }
  }
  FD_TEST( found_stake );

  /* Verify genesis hash is deterministic (same options => same hash) */

  fd_hash_t hash1[1];
  fd_sha256_hash( result_mem, result_sz, hash1->hash );

  ulong result_sz2 = fd_genesis_create( result_mem, sizeof(result_mem), options );
  FD_TEST( result_sz2 == result_sz );

  fd_hash_t hash2[1];
  fd_sha256_hash( result_mem, result_sz2, hash2->hash );
  FD_TEST( fd_hash_eq( hash1, hash2 ) );

  /* Token-enabled round-trip. */

  static uchar const token_elf[] = { 0x7f, 'E', 'L', 'F', 1, 2, 3, 4 };
  options->token_program_elf    = token_elf;
  options->token_program_elf_sz = sizeof(token_elf);

  result_sz = fd_genesis_create( result_mem, sizeof(result_mem), options );
  FD_TEST( result_sz );
  FD_TEST( fd_genesis_parse( genesis, result_mem, result_sz ) );
  FD_TEST( genesis->account_cnt==20UL+FD_GENESIS_TOKEN_ACCOUNTS_PER_ACCOUNT*16UL+3UL+2UL );

  fd_rent_t rent = {
    .lamports_per_uint8_year = genesis->rent.lamports_per_uint8_year,
    .exemption_threshold     = genesis->rent.exemption_threshold,
    .burn_percent            = genesis->rent.burn_percent
  };

  fd_pubkey_t programdata_addr[1];
  uchar const * seed   = fd_solana_spl_token_id.uc;
  ulong const   seed_sz = sizeof(fd_pubkey_t);
  uchar         bump;
  uint          custom_err;
  FD_TEST( FD_PUBKEY_SUCCESS==fd_pubkey_find_program_address( &fd_solana_bpf_loader_upgradeable_program_id,
                                                              1UL, &seed, &seed_sz,
                                                              programdata_addr, &bump, &custom_err ) );

  fd_genesis_account_t account[1];
  FD_TEST( find_account( genesis, result_mem, &fd_solana_spl_token_id, account ) );
  FD_TEST( account->executable );
  FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_bpf_loader_upgradeable_program_id ) );
  FD_TEST( account->lamports==fd_rent_exempt_minimum_balance( &rent, SIZE_OF_PROGRAM ) );
  FD_TEST( account->data_len==SIZE_OF_PROGRAM );
  FD_TEST( FD_LOAD( uint, account->data )==2U );
  FD_TEST( !memcmp( account->data+4UL, programdata_addr->uc, sizeof(fd_pubkey_t) ) );

  FD_TEST( find_account( genesis, result_mem, programdata_addr, account ) );
  FD_TEST( !account->executable );
  FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_bpf_loader_upgradeable_program_id ) );
  FD_TEST( account->lamports==fd_rent_exempt_minimum_balance( &rent, PROGRAMDATA_METADATA_SIZE+sizeof(token_elf) ) );
  FD_TEST( account->data_len==PROGRAMDATA_METADATA_SIZE+sizeof(token_elf) );
  FD_TEST( FD_LOAD( uint, account->data )==3U );
  FD_TEST( FD_LOAD( ulong, account->data+4UL )==0UL );
  FD_TEST( account->data[ 12 ]==0U );
  FD_TEST( !memcmp( account->data+PROGRAMDATA_METADATA_SIZE, token_elf, sizeof(token_elf) ) );

  fd_pubkey_t mint_addr[1];
  fd_genesis_token_mint_address( mint_addr );
  FD_TEST( find_account( genesis, result_mem, mint_addr, account ) );
  FD_TEST( !account->executable );
  FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_spl_token_id ) );
  FD_TEST( account->lamports==fd_rent_exempt_minimum_balance( &rent, 82UL ) );
  FD_TEST( account->data_len==82UL );
  FD_TEST( FD_LOAD( uint, account->data )==0U );
  FD_TEST( FD_LOAD( ulong, account->data+36UL )==16UL*FD_GENESIS_TOKEN_ACCOUNTS_PER_ACCOUNT*FD_GENESIS_TOKEN_AMOUNT );
  FD_TEST( account->data[ 44 ]==0U );
  FD_TEST( account->data[ 45 ]==1U );
  FD_TEST( FD_LOAD( uint, account->data+46UL )==0U );

  fd_sha512_t sha[1];
  for( ulong j=0UL; j<16UL; j++ ) {
    uchar private_key[ 32 ] = {0};
    FD_STORE( ulong, private_key, j );
    fd_pubkey_t owner[1];
    fd_ed25519_public_from_private( owner->uc, private_key, sha );

    for( ulong k=0UL; k<FD_GENESIS_TOKEN_ACCOUNTS_PER_ACCOUNT; k++ ) {
      fd_pubkey_t token_addr[1];
      fd_genesis_token_account_address( token_addr, j, k );
      FD_TEST( find_account( genesis, result_mem, token_addr, account ) );
      FD_TEST( !account->executable );
      FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_spl_token_id ) );
      FD_TEST( account->lamports==fd_rent_exempt_minimum_balance( &rent, 165UL ) );
      FD_TEST( account->data_len==165UL );
      FD_TEST( !memcmp( account->data,      mint_addr->uc, sizeof(fd_pubkey_t) ) );
      FD_TEST( !memcmp( account->data+32UL, owner->uc,     sizeof(fd_pubkey_t) ) );
      FD_TEST( FD_LOAD( ulong, account->data+64UL )==FD_GENESIS_TOKEN_AMOUNT );
      FD_TEST( account->data[ 108 ]==1U );
    }
  }

  /* Alpenglow at genesis, token accounts included so the Alpenglow
     accounts land after them in the account table. */

  for( ulong i=0UL; i<sizeof(options->bls_pubkey); i++ ) options->bls_pubkey[ i ] = (uchar)(i+1UL);
  features->alpenglow = 0UL;

  result_sz = fd_genesis_create( result_mem, sizeof(result_mem), options );
  FD_TEST( result_sz );
  FD_TEST( fd_genesis_parse( genesis, result_mem, result_sz ) );
  FD_TEST( genesis->account_cnt==20UL+FD_GENESIS_TOKEN_ACCOUNTS_PER_ACCOUNT*16UL+3UL+3UL );

  fd_pubkey_t const * alpenglow_feature = &ids[ offsetof( fd_features_t, alpenglow )>>3 ].id;
  FD_TEST( find_account( genesis, result_mem, alpenglow_feature, account ) );
  FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_feature_program_id ) );

  /* Agave genesis certificate: slot 0, zero block id, zero signature,
     bitmap Vec<u8> [ 0, 0, 0 ] */
  fd_pubkey_t cert_addr[1];
  uchar const * cert_seed    = (uchar const *)"carlgration";
  ulong const   cert_seed_sz = 11UL;
  FD_TEST( FD_PUBKEY_SUCCESS==fd_pubkey_find_program_address( alpenglow_feature, 1UL, &cert_seed, &cert_seed_sz, cert_addr, &bump, &custom_err ) );
  FD_TEST( find_account( genesis, result_mem, cert_addr, account ) );
  FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_system_program_id ) );
  FD_TEST( account->data_len==243UL );
  FD_TEST( account->lamports==fd_rent_exempt_minimum_balance( &rent, 243UL ) );
  for( ulong i=0UL; i<232UL; i++ ) FD_TEST( account->data[ i ]==0U );
  FD_TEST( FD_LOAD( ulong, account->data+232UL )==3UL );
  for( ulong i=240UL; i<243UL; i++ ) FD_TEST( account->data[ i ]==0U );

  fd_pubkey_t infl_addr[1];
  uchar const * infl_seed    = (uchar const *)"vote_reward_account";
  ulong const   infl_seed_sz = 19UL;
  FD_TEST( FD_PUBKEY_SUCCESS==fd_pubkey_find_program_address( alpenglow_feature, 1UL, &infl_seed, &infl_seed_sz, infl_addr, &bump, &custom_err ) );
  FD_TEST( find_account( genesis, result_mem, infl_addr, account ) );
  FD_TEST( fd_pubkey_eq( &account->owner, &fd_solana_system_program_id ) );
  FD_TEST( account->data_len==25UL );
  FD_TEST( account->lamports==fd_rent_exempt_minimum_balance( &rent, 25UL ) );
  FD_TEST( FD_LOAD( ulong, account->data      )==0UL );
  FD_TEST( FD_LOAD( ulong, account->data+8UL  )==genesis->epoch_schedule.slots_per_epoch );
  FD_TEST( FD_LOAD( ulong, account->data+16UL )==0UL );
  FD_TEST( account->data[ 24 ]==0U );

  FD_TEST( find_account( genesis, result_mem, &options->vote_pubkey, account ) );
  static fd_vote_state_versioned_t vsv[1];
  FD_TEST( fd_vote_state_versioned_deserialize( vsv, account->data, account->data_len ) );
  FD_TEST( vsv->kind==fd_vote_state_versioned_enum_v4 );
  FD_TEST( vsv->v4.has_bls_pubkey_compressed );
  FD_TEST( !memcmp( vsv->v4.bls_pubkey_compressed, options->bls_pubkey, sizeof(options->bls_pubkey) ) );

  FD_LOG_NOTICE(( "pass" ));

  fd_scratch_detach( NULL );
  fd_halt();
  return 0;
}
