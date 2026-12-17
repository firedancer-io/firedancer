#include "test_sysvar_cache_util.h"
#include "fd_sysvar_base.h"
#include "fd_sysvar_recent_hashes.h"
#include "../fd_bank.h"
#include "../fd_system_ids.h"

FD_IMPORT_BINARY( example_recent_hashes, "src/flamenco/runtime/sysvar/test_sysvar_recent_hashes.bin" );

static int
fd_mem_iszero8( uchar const * mem,
                ulong         sz ) {
  /* FIXME ... add a fast & tested "is memzero" API */
  ulong xor = 0UL;
  FD_TEST( fd_ulong_is_aligned( sz, sizeof(ulong) ) );
  for( ulong i=0UL; i<sz; i+=8UL ) xor ^= FD_LOAD( ulong, mem+i );
  return xor==0UL;
}

static void
test_sysvar_recent_hashes_init( fd_wksp_t * wksp ) {
  test_sysvar_cache_env_t env[1];
  FD_TEST( test_sysvar_cache_env_create( env, wksp ) );
  FD_TEST( fd_sysvar_cache_recent_hashes_is_valid( env->sysvar_cache )==0 );

  /* Cannot create any sysvar without the rent sysvar */
  fd_rent_t const rent = {
    .lamports_per_uint8_year = 3480UL,
    .exemption_threshold     = 2.0,
    .burn_percent            = 100
  };
  env->bank->f.rent = rent;

  /* Create an empty recent hashes sysvar */
  fd_sysvar_recent_hashes_init( env->bank, env->accdb, NULL );
  fd_sysvar_cache_restore( env->sysvar_cache, env->accdb, env->bank->accdb_fork_id );
  FD_TEST( fd_sysvar_cache_recent_hashes_is_valid( env->sysvar_cache )==1 );
  {
    env->bank->f.poh = (fd_hash_t){0};
    ulong sz = 0UL;
    uchar const * data = fd_sysvar_cache_data_query( env->sysvar_cache, &fd_sysvar_recent_block_hashes_id, &sz );
    FD_TEST( data && sz==FD_SYSVAR_RECENT_HASHES_BINCODE_SZ );
    FD_TEST( FD_LOAD( ulong, data )==0UL ); /* zero blockhashes */
    FD_TEST( fd_mem_iszero8( data+8, FD_SYSVAR_RECENT_HASHES_BINCODE_SZ-8 ) );
  }

  test_sysvar_cache_env_destroy( env );
}

static void
test_sysvar_recent_hashes_update( fd_wksp_t * wksp ) {
  test_sysvar_cache_env_t env[1];
  FD_TEST( test_sysvar_cache_env_create( env, wksp ) );
  FD_TEST( fd_sysvar_cache_recent_hashes_is_valid( env->sysvar_cache )==0 );

  /* Cannot create any sysvar without the rent sysvar */
  fd_rent_t const rent = {
    .lamports_per_uint8_year = 3480UL,
    .exemption_threshold     = 2.0,
    .burn_percent            = 100
  };
  env->bank->f.rent = rent;

  /* The recent blockhashes sysvar is tied to the blockhash queue */
  fd_blockhash_queues_t * bhqs = fd_bank_blockhash_queues( env->bank );
  fd_blockhash_queues_reset( bhqs );
  env->bank->blockhash_queues_fork_id = fd_blockhash_queues_init( bhqs );

  /* Register a new blockhash (creating the sysvar) */
  FD_TEST( fd_sysvar_cache_recent_hashes_is_valid( env->sysvar_cache )==0 );
  fd_hash_t poh = { .ul={ 0x110b8a330ecf93c2UL, 0xb709306fbd53c744, 0xda66f7127781dd72, 0UL } };
  env->bank->f.poh = poh;
  env->bank->f.rbh_lamports_per_sig = 1000UL;
  fd_sysvar_recent_hashes_update( env->bank, env->accdb, NULL );
  fd_sysvar_cache_restore( env->sysvar_cache, env->accdb, env->bank->accdb_fork_id );
  FD_TEST( fd_sysvar_cache_recent_hashes_is_valid( env->sysvar_cache )==1 );
  {
    ulong sz = 0UL;
    uchar const * data = fd_sysvar_cache_data_query( env->sysvar_cache, &fd_sysvar_recent_block_hashes_id, &sz );
    FD_TEST( data && sz==FD_SYSVAR_RECENT_HASHES_BINCODE_SZ );
    FD_TEST( FD_LOAD( ulong, data )==1UL );
    FD_TEST( fd_hash_eq1( FD_LOAD( fd_hash_t, data+8 ), poh ) );
    FD_TEST( FD_LOAD( ulong, data+40 )==1000UL ); /* fee calculator */
    FD_TEST( fd_mem_iszero8( data+48, FD_SYSVAR_RECENT_HASHES_BINCODE_SZ-48 ) );
  }

  /* Keep adding hashes */
  for( ulong i=0UL; i<149UL; i++ ) {
    poh.ul[3] = i+1UL;
    env->bank->f.poh = poh;
    env->bank->f.rbh_lamports_per_sig = 1001UL+i;
    fd_sysvar_recent_hashes_update( env->bank, env->accdb, NULL );
    fd_sysvar_cache_restore( env->sysvar_cache, env->accdb, env->bank->accdb_fork_id );

    ulong sz = 0UL;
    uchar const * data = fd_sysvar_cache_data_query( env->sysvar_cache, &fd_sysvar_recent_block_hashes_id, &sz );
    FD_TEST( data && sz==FD_SYSVAR_RECENT_HASHES_BINCODE_SZ );
    FD_TEST( FD_LOAD( ulong, data )==i+2 ); /* count */
  }

  /* Verify queue content */
  {
    ulong sz = 0UL;
    uchar const * data = fd_sysvar_cache_data_query( env->sysvar_cache, &fd_sysvar_recent_block_hashes_id, &sz );
    FD_TEST( data && sz==FD_SYSVAR_RECENT_HASHES_BINCODE_SZ );
    fd_blockhashes_t const * blockhashes = fd_blockhash_queues_pin( bhqs, env->bank->blockhash_queues_fork_id );
    FD_TEST( blockhashes );
    FD_TEST( FD_LOAD( ulong, data )==150 ); /* count */
    for( ulong i=0UL; i<150UL; i++ ) {
      uchar const *   entry = data+8 + i*40;
      fd_hash_t const hash  = FD_LOAD( fd_hash_t, entry    );
      ulong     const lps   = FD_LOAD( ulong,     entry+32 );
      ulong     const idx   = 149UL-i;
      FD_TEST( hash.ul[3]==idx        );
      FD_TEST( lps       ==1000UL+idx );

      fd_blockhash_info_t const * info = fd_blockhash_deq_peek_index_const( blockhashes->d.deque, idx );
      FD_TEST( lps==info->lamports_per_signature );
      FD_TEST( fd_hash_eq1( hash, info->hash ) );
      FD_TEST( fd_blockhashes_check_age( blockhashes, &hash, i )==1 );
    }
    fd_blockhash_queues_unpin( bhqs, env->bank->blockhash_queues_fork_id );
  }

  test_sysvar_cache_env_destroy( env );
}

/* hash_index values can skip (see fd_blockhashes.h), when
   agave-ledger-tool re-registers a blockhash.  Agave builds the sysvar
   from the 150 queue entries with the highest hash_index, newest first
   (recent_blockhashes_account::update_account), so skipped indices do
   not count towards the 150: with indices skipped among the newest, the
   sysvar reaches past age 150.

   Build that queue the way snapshot load does: entries in ascending
   hash_index order, each carrying its own index.  The queue covers
   indices 0..199 with 197 and 198 (ages 1 and 2) and 99 (age 100)
   skipped. */

static void
test_sysvar_recent_hashes_holes( fd_wksp_t * wksp ) {
  test_sysvar_cache_env_t env[1];
  FD_TEST( test_sysvar_cache_env_create( env, wksp ) );

  fd_rent_t const rent = {
    .lamports_per_uint8_year = 3480UL,
    .exemption_threshold     = 2.0,
    .burn_percent            = 100
  };
  env->bank->f.rent = rent;

  ulong const span = 200UL;
# define IS_HOLE(i) ( (i)==99UL || (i)==197UL || (i)==198UL )

  fd_blockhash_queues_t * bhqs = fd_bank_blockhash_queues( env->bank );
  fd_blockhash_queues_reset( bhqs );
  env->bank->blockhash_queues_fork_id = fd_blockhash_queues_init( bhqs );
  for( ulong i=0UL; i<span; i++ ) {
    if( IS_HOLE( i ) ) continue;
    fd_hash_t hash = {0};
    hash.ul[0] = 0x7EC5UL;
    hash.ul[3] = i;
    fd_blockhash_queues_snap_insert( bhqs, env->bank->blockhash_queues_fork_id, &hash, i, 2000UL+i );
  }

  fd_sysvar_recent_hashes_init( env->bank, env->accdb, NULL );
  fd_sysvar_cache_restore( env->sysvar_cache, env->accdb, env->bank->accdb_fork_id );

  ulong sz = 0UL;
  uchar const * data = fd_sysvar_cache_data_query( env->sysvar_cache, &fd_sysvar_recent_block_hashes_id, &sz );
  FD_TEST( data && sz==FD_SYSVAR_RECENT_HASHES_BINCODE_SZ );
  FD_TEST( FD_LOAD( ulong, data )==150UL ); /* count of entries, not of indices */

  /* Expected: hash_index 199, 196, 195, ..., 100, 98, ..., stopping at
     150 entries.  The three skipped indices push the oldest entry down
     to index 47, i.e. age 152. */
  ulong idx = span;
  for( ulong i=0UL; i<150UL; i++ ) {
    do idx--; while( IS_HOLE( idx ) );
    uchar const *   entry = data+8UL + i*40UL;
    fd_hash_t const hash  = FD_LOAD( fd_hash_t, entry    );
    ulong     const lps   = FD_LOAD( ulong,     entry+32 );
    FD_TEST( hash.ul[0]==0x7EC5UL );
    FD_TEST( hash.ul[3]==idx       );
    FD_TEST( lps       ==2000UL+idx );
  }
  FD_TEST( idx==47UL );

  /* The next entry, index 46, is in the queue but not encoded. */
  fd_hash_t past = { .ul = { 0x7EC5UL, 0UL, 0UL, 46UL } };
  fd_blockhashes_t const * blockhashes = fd_blockhash_queues_pin( bhqs, env->bank->blockhash_queues_fork_id );
  FD_TEST( blockhashes );
  FD_TEST( fd_blockhashes_check_age( blockhashes, &past, ULONG_MAX )==1 );
  fd_blockhash_queues_unpin( bhqs, env->bank->blockhash_queues_fork_id );
  FD_TEST( fd_mem_iszero8( data+8UL+150UL*40UL, FD_SYSVAR_RECENT_HASHES_BINCODE_SZ-8UL-150UL*40UL ) );

# undef IS_HOLE
  test_sysvar_cache_env_destroy( env );
}

static void
test_sysvar_recent_hashes_validate( void ) {
  FD_TEST( !fd_sysvar_recent_hashes_validate( NULL, 0 ) );
  FD_TEST( !fd_sysvar_recent_hashes_validate( example_recent_hashes, 8 ) );
  FD_TEST( !fd_sysvar_recent_hashes_validate( example_recent_hashes, example_recent_hashes_sz-1UL ) );
  FD_TEST(  fd_sysvar_recent_hashes_validate( example_recent_hashes, example_recent_hashes_sz ) );
  FD_TEST(  fd_sysvar_recent_hashes_validate( example_recent_hashes, example_recent_hashes_sz+1UL ) );
  FD_TEST(  fd_sysvar_recent_hashes_validate( (uchar[]){0,0,0,0,0,0,0,0}, 8UL ) );
}

static void
test_sysvar_recent_hashes( fd_wksp_t * wksp ) {
  test_sysvar_recent_hashes_init( wksp );
  test_sysvar_recent_hashes_update( wksp );
  test_sysvar_recent_hashes_holes( wksp );
  test_sysvar_recent_hashes_validate();
}
