#define _GNU_SOURCE

#include "../../util/archive/fd_tar.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "fd_snapin_tile.c"

#define TEST_APPENDVEC_CNT   (9UL)
#define TEST_ACCOUNT_CNT     (FD_SSPARSE_ACC_BATCH_MAX+TEST_APPENDVEC_CNT-1UL)
#define TEST_WORKER_MAX      (9UL)
#define TEST_MAX_ACCOUNTS    (65536UL)
#define TEST_PARTITION_SZ    (32UL<<20)
#define TEST_CACHE_FOOTPRINT (42UL<<20)

typedef struct {
  uchar pubkey[ 32UL ];
  uchar owner [ 32UL ];
  ulong lamports;
  int   executable;
  ulong data_len;
  uchar data[ 64UL ];
} test_account_t;

typedef struct {
  ulong                    worker_cnt;
  void *                   shmem_mem;
  fd_accdb_shmem_t *       shmem;
  void *                   snapin_shmem_mem;
  fd_snapin_shmem_t *      snapin_shmem;
  void *                   stake_mem;
  fd_snapin_tile_t *       worker;
  void *                   join_mem [ TEST_WORKER_MAX ];
  fd_accdb_fork_id_t       root;
} test_env_t;

static ulong
tar_entry( uchar *       tar,
           ulong         tar_max,
           ulong         off,
           char const *  name,
           uchar const * data,
           ulong         data_sz ) {
  ulong padded = fd_ulong_align_up( data_sz, 512UL );
  FD_TEST( off+512UL+padded<=tar_max );
  FD_TEST( fd_tar_meta_init_file_default( (fd_tar_meta_t *)(tar+off),
                                          name, data_sz,
                                          1700000000L*1000000000L ) );
  off += 512UL;
  if( data_sz ) fd_memcpy( tar+off, data, data_sz );
  fd_memset( tar+off+data_sz, 0, padded-data_sz );
  return off+padded;
}

static ulong
appendvec_account( uchar *                dst,
                   test_account_t const * account ) {
  ulong sz = fd_ulong_align_up( 136UL+account->data_len, 8UL );
  fd_memset( dst, 0, sz );
  FD_STORE( ulong, dst,      account->lamports );
  FD_STORE( ulong, dst+8UL,  account->data_len );
  fd_memcpy( dst+16UL, account->pubkey, 32UL );
  FD_STORE( ulong, dst+48UL, account->lamports );
  fd_memcpy( dst+64UL, account->owner, 32UL );
  dst[ 96UL ] = (uchar)account->executable;
  fd_memcpy( dst+136UL, account->data, account->data_len );
  return sz;
}

static ulong
build_snapshot( uchar *          tar,
                ulong            tar_max,
                test_account_t const * accounts ) {
  uchar batch_body[ FD_SSPARSE_ACC_BATCH_MAX*136UL ];
  ulong batch_sz = 0UL;
  for( ulong i=0UL; i<FD_SSPARSE_ACC_BATCH_MAX; i++ ) {
    batch_sz += appendvec_account( batch_body+batch_sz, &accounts[ i ] );
  }

  uchar metadata = 0xA5U;

  ulong off = 0UL;
  off = tar_entry( tar, tar_max, off, "version",                (uchar const *)"1.2.0", 5UL );
  off = tar_entry( tar, tar_max, off, "snapshots/500/500",      &metadata,              1UL );
  off = tar_entry( tar, tar_max, off, "accounts/100.0",         batch_body,             batch_sz );
  for( ulong av=1UL; av<TEST_APPENDVEC_CNT; av++ ) {
    uchar body[ 256UL ];
    ulong body_sz = appendvec_account( body, &accounts[ FD_SSPARSE_ACC_BATCH_MAX+av-1UL ] );
    char name[ 64UL ];
    FD_TEST( fd_cstr_printf_check( name, sizeof(name), NULL, "accounts/%lu.%lu", 100UL+av, av ) );
    off = tar_entry( tar, tar_max, off, name, body, body_sz );
  }
  off = tar_entry( tar, tar_max, off, "snapshots/status_cache", &metadata,              1UL );
  FD_TEST( off+1024UL<=tar_max );
  fd_memset( tar+off, 0, 1024UL );
  return off+1024UL;
}

static void
test_env_init( test_env_t * env,
               ulong        worker_cnt ) {
  FD_TEST( worker_cnt==1UL || worker_cnt==9UL );
  fd_memset( env, 0, sizeof(*env) );
  env->worker_cnt = worker_cnt;

  int fd = memfd_create( "snapin_accdb", 0 );
  FD_TEST( fd>=0 );
  FD_TEST( dup2( fd, FD_ACCDB_FD_RW )==FD_ACCDB_FD_RW );
  if( fd!=FD_ACCDB_FD_RW ) FD_TEST( !close( fd ) );

  int stake_fd = memfd_create( "snapin_accdb_stake", 0 );
  FD_TEST( stake_fd>=0 );
  FD_TEST( dup2( stake_fd, FD_STAKE_DELEGATIONS_FD )==FD_STAKE_DELEGATIONS_FD );
  if( stake_fd!=FD_STAKE_DELEGATIONS_FD ) FD_TEST( !close( stake_fd ) );

  ulong shmem_fp = fd_accdb_shmem_footprint( TEST_MAX_ACCOUNTS, 16UL, 128UL, 32UL,
                                             TEST_CACHE_FOOTPRINT, 1UL,
                                             worker_cnt, 0UL );
  env->shmem_mem = aligned_alloc( fd_accdb_shmem_align(), shmem_fp );
  FD_TEST( env->shmem_mem );
  env->shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( env->shmem_mem, TEST_MAX_ACCOUNTS, 16UL, 128UL, 32UL,
                          TEST_PARTITION_SZ, TEST_CACHE_FOOTPRINT, 1UL,
                          0, 42UL, worker_cnt, 0UL ) );
  FD_TEST( env->shmem );

  env->snapin_shmem_mem = aligned_alloc( alignof(fd_snapin_shmem_t), sizeof(fd_snapin_shmem_t) );
  FD_TEST( env->snapin_shmem_mem );
  env->snapin_shmem = (fd_snapin_shmem_t *)env->snapin_shmem_mem;
  fd_memset( env->snapin_shmem, 0, sizeof(fd_snapin_shmem_t) );
  env->snapin_shmem->stake_fork = USHORT_MAX;

  /* Replaced versions tombstone snooped stake delegations. */
  ulong stake_fp = fd_ulong_align_up( fd_stake_delegations_footprint( 16UL, 4UL ), fd_stake_delegations_align() );
  env->stake_mem = aligned_alloc( fd_stake_delegations_align(), stake_fp );
  FD_TEST( env->stake_mem );
  FD_TEST( fd_stake_delegations_new( env->stake_mem, FD_STAKE_DELEGATIONS_FD, 1UL, 16UL, 16UL, 4UL ) );
  fd_stake_delegations_t * stake_delegations = fd_stake_delegations_join( env->stake_mem, FD_STAKE_DELEGATIONS_FD );
  FD_TEST( stake_delegations );

  ulong worker_fp = fd_ulong_align_up( worker_cnt*sizeof(fd_snapin_tile_t), alignof(fd_snapin_tile_t) );
  env->worker = aligned_alloc( alignof(fd_snapin_tile_t), worker_fp );
  FD_TEST( env->worker );
  fd_memset( env->worker, 0, worker_fp );

  for( ulong i=0UL; i<worker_cnt; i++ ) {
    ulong join_fp = fd_accdb_footprint( 16UL, 0 );
    env->join_mem[ i ] = aligned_alloc( fd_accdb_align(), join_fp );
    FD_TEST( env->join_mem[ i ] );

    fd_snapin_tile_t * ctx = &env->worker[ i ];
    ctx->accdb = fd_accdb_join( fd_accdb_new( env->join_mem[ i ], env->shmem,
                                               FD_ACCDB_FD_RW, 0UL, NULL, NULL, 0UL, 0 ) );
    FD_TEST( ctx->accdb );
    ctx->full              = 1;
    ctx->tile_idx          = i;
    ctx->incr_fork         = (ulong)USHORT_MAX;
    ctx->shmem             = env->snapin_shmem;
    ctx->stake_delegations = stake_delegations;
    fd_lthash_adder_new( ctx->lthash_adder );

    /* Same reopen as privileged_init.  Direct IO on a memfd needs
       kernel support; fall back to the buffered fd where it is missing
       so the padding logic is still exercised. */
    char path[ 64 ];
    FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/proc/self/fd/%d", FD_ACCDB_FD_RW ) );
    ctx->writer.accdb_direct_fd = open( path, O_WRONLY|O_DIRECT|O_CLOEXEC );
    if( FD_UNLIKELY( ctx->writer.accdb_direct_fd<0 ) ) {
      FD_LOG_NOTICE(( "O_DIRECT unsupported here (%i-%s), testing with buffered writes", errno, fd_io_strerror( errno ) ));
      ctx->writer.accdb_direct_fd = FD_ACCDB_FD_RW;
    }
  }

  env->root = fd_accdb_attach_child( env->worker[ 0 ].accdb, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  fd_accdb_snapshot_load_begin( env->worker[ 0 ].accdb );
}

static void
dispatch_snapshot( test_env_t *  env,
                   uchar const * tar,
                   ulong         tar_sz ) {
  fd_ssparse_t parser[ 1 ];
  fd_ssparse_init( parser );
  fd_ssparse_batch_enable( parser, 1 );

  fd_snapin_tile_t * owner = NULL;
  ulong off                = 0UL;
  ulong appendvec_cnt      = 0UL;
  ulong batch_cnt          = 0UL;
  ulong batch_account_cnt  = 0UL;
  ulong header_cnt         = 0UL;
  ulong header_fragment_cnt = 0UL;
  ulong data_cnt           = 0UL;
  ulong zero_progress      = 0UL;
  int   fragment_account   = 0;
  int   awaiting_header    = 0;
  int   done               = 0;

  while( off<tar_sz ) {
    ulong feed_sz = fragment_account ? fd_ulong_min( 11UL, tar_sz-off ) : tar_sz-off;
    fd_ssparse_advance_result_t result[ 1 ];
    int res = fd_ssparse_advance( parser, tar+off, feed_sz, result );
    FD_TEST( res!=FD_SSPARSE_ADVANCE_ERROR );
    FD_TEST( result->bytes_consumed<=feed_sz );

    switch( res ) {
      case FD_SSPARSE_ADVANCE_APPENDVEC:
        FD_TEST( appendvec_cnt<TEST_APPENDVEC_CNT );
        owner = &env->worker[ appendvec_cnt%env->worker_cnt ];
        fd_ssparse_appendvec_parse( parser );
        appendvec_cnt++;
        fragment_account = appendvec_cnt==2UL;
        awaiting_header  = fragment_account;
        break;
      case FD_SSPARSE_ADVANCE_ACCOUNT_BATCH:
        FD_TEST( owner );
        FD_TEST( !process_account_batch( owner, result ) );
        batch_cnt++;
        batch_account_cnt += result->account_batch.batch_cnt;
        break;
      case FD_SSPARSE_ADVANCE_ACCOUNT_HEADER:
        FD_TEST( owner );
        FD_TEST( !process_account_header( owner, result ) );
        awaiting_header = 0;
        header_cnt++;
        break;
      case FD_SSPARSE_ADVANCE_ACCOUNT_DATA:
        FD_TEST( owner );
        FD_TEST( !process_account_data( owner, result ) );
        data_cnt++;
        break;
      case FD_SSPARSE_ADVANCE_DONE:
        done = 1;
        break;
      default:
        break;
    }
    if( awaiting_header && res==FD_SSPARSE_ADVANCE_AGAIN && result->bytes_consumed ) header_fragment_cnt++;

    off += result->bytes_consumed;
    if( result->bytes_consumed ) zero_progress = 0UL;
    else                         FD_TEST( ++zero_progress<1024UL );
    if( done ) break;
  }

  FD_TEST( done );
  FD_TEST( off==tar_sz );
  FD_TEST( appendvec_cnt==TEST_APPENDVEC_CNT );
  FD_TEST( batch_cnt==1UL );
  FD_TEST( batch_account_cnt==FD_SSPARSE_ACC_BATCH_MAX );
  FD_TEST( header_cnt==TEST_APPENDVEC_CNT-1UL );
  FD_TEST( header_fragment_cnt>1UL );
  FD_TEST( data_cnt>1UL );
}

static void
read_account( test_env_t *          env,
              test_account_t const * expected ) {
  uchar const * pubkeys[ 1 ] = { expected->pubkey };
  int           writable[ 1 ] = { 0 };
  fd_acc_t      account[ 1 ];
  fd_memset( account, 0, sizeof(account) );

  fd_accdb_acquire( env->worker[ 0 ].accdb, env->root, 1UL, pubkeys, writable, account );
  FD_TEST( fd_memeq( account->pubkey, expected->pubkey, 32UL ) );
  FD_TEST( fd_memeq( account->owner,  expected->owner,  32UL ) );
  FD_TEST( account->lamports==expected->lamports );
  FD_TEST( account->executable==expected->executable );
  FD_TEST( account->data_len==expected->data_len );
  if( expected->data_len ) FD_TEST( fd_memeq( account->data, expected->data, expected->data_len ) );
  fd_accdb_release( env->worker[ 0 ].accdb, 1UL, account );
}

static void
test_env_free( test_env_t * env ) {
  for( ulong i=0UL; i<env->worker_cnt; i++ ) {
    if( env->worker[ i ].writer.accdb_direct_fd!=FD_ACCDB_FD_RW ) FD_TEST( !close( env->worker[ i ].writer.accdb_direct_fd ) );
    free( env->join_mem[ i ] );
  }
  free( env->worker );
  free( env->stake_mem );
  free( env->snapin_shmem_mem );
  free( env->shmem_mem );
  FD_TEST( !close( FD_ACCDB_FD_RW ) );
  FD_TEST( !close( FD_STAKE_DELEGATIONS_FD ) );
}

static void
test_env_fini( test_env_t *          env,
               test_account_t const * accounts ) {
  /* Every account is still buffered: exactly one flush per worker,
     each padded to FD_SNAPIN_DIRECT_ALIGN. */
  ulong buffered_bytes = 0UL;
  ulong expected_bytes = 0UL;
  ulong bytes_written  = 0UL;
  for( ulong i=0UL; i<env->worker_cnt; i++ ) {
    fd_snapin_tile_t * ctx = &env->worker[ i ];
    buffered_bytes += ctx->writer.buf_used;
    if( ctx->writer.buf_used ) expected_bytes += fd_ulong_align_up( ctx->writer.buf_used+sizeof(fd_accdb_disk_meta_t), FD_SNAPIN_DIRECT_ALIGN );
    FD_TEST( !writer_flush( ctx ) );
    bytes_written += ctx->metrics.disk_bytes_written;
    fd_accdb_flush_metrics( ctx->accdb );
  }

  FD_TEST( buffered_bytes==TEST_ACCOUNT_CNT*sizeof(fd_accdb_disk_meta_t)+accounts[ FD_SSPARSE_ACC_BATCH_MAX ].data_len );
  FD_TEST( bytes_written==expected_bytes );

  fd_accdb_snapshot_load_end( env->worker[ 0 ].accdb );
  for( ulong i=0UL; i<TEST_ACCOUNT_CNT; i++ ) read_account( env, &accounts[ i ] );

  test_env_free( env );
}

static void
test_snapin_accdb( ulong worker_cnt ) {
  test_account_t accounts[ TEST_ACCOUNT_CNT ];
  fd_memset( accounts, 0, sizeof(accounts) );
  for( ulong i=0UL; i<TEST_ACCOUNT_CNT; i++ ) {
    accounts[ i ].pubkey[ 0 ] = (uchar)(i+1UL);
    accounts[ i ].pubkey[ 31 ] = 0xC3U;
    accounts[ i ].owner[ 0 ] = (uchar)(0x80UL+i);
    accounts[ i ].owner[ 31 ] = 0x5AU;
    accounts[ i ].lamports   = 1000UL+i;
    accounts[ i ].executable = (int)(i&1UL);
  }
  accounts[ FD_SSPARSE_ACC_BATCH_MAX ].data_len = 37UL;
  accounts[ FD_SSPARSE_ACC_BATCH_MAX ].executable = 1;
  for( ulong i=0UL; i<accounts[ FD_SSPARSE_ACC_BATCH_MAX ].data_len; i++ ) {
    accounts[ FD_SSPARSE_ACC_BATCH_MAX ].data[ i ] = (uchar)(0x40UL+i);
  }

  uchar tar[ 16384UL ];
  ulong tar_sz = build_snapshot( tar, sizeof(tar), accounts );

  test_env_t env[ 1 ];
  test_env_init( env, worker_cnt );
  dispatch_snapshot( env, tar, tar_sz );
  test_env_fini( env, accounts );
}

/* Capitalization across a full and an incremental snapshot whose
   per-version lamport totals pass 2^64 (an incremental stores each vote
   account once per slot) while capitalization stays small. */

#define TEST_CAP_FULL_SLOT (100UL)
#define TEST_CAP_BIG       (2000000000000000000UL) /* 2e18, a whale vote account */
#define TEST_CAP_SMALL     (   1000000000000000UL) /* 1e15 */
#define TEST_CAP_VERSIONS  (10UL)                  /* 2e19 of versions, past 2^64 */

static void
cap_stage( fd_snapin_tile_t * ctx,
           ulong              id,
           ulong              slot,
           ulong              lamports ) {
  uchar pubkey[ 32UL ] = {0};
  uchar owner [ 32UL ] = { 0x42U };
  uchar data  [ 1UL  ] = {0};
  FD_STORE( ulong, pubkey, id );
  pubkey[ 31 ] = 0xC3U;
  FD_TEST( !writer_append_account( ctx, pubkey, owner, data, slot, lamports, 0UL, 0 ) );
}

static void
cap_flush( test_env_t * env ) {
  for( ulong i=0UL; i<env->worker_cnt; i++ ) FD_TEST( !writer_flush( &env->worker[ i ] ) );
}

/* Loads a whale (id 1) and three small accounts as the full snapshot,
   checks it, then begins an incremental the way INIT_INCR does.
   Returns the full snapshot's capitalization. */

static ulong
cap_full_then_begin_incr( test_env_t * env ) {
  fd_snapin_tile_t * lead = &env->worker[ 0 ];
  fd_snapin_tile_t * w1   = &env->worker[ 1 ];
  cap_stage( lead, 1UL, TEST_CAP_FULL_SLOT, TEST_CAP_BIG   );
  cap_stage( lead, 2UL, TEST_CAP_FULL_SLOT, TEST_CAP_SMALL );
  cap_stage( w1,   3UL, TEST_CAP_FULL_SLOT, TEST_CAP_SMALL );
  cap_stage( w1,   4UL, TEST_CAP_FULL_SLOT, TEST_CAP_SMALL );
  cap_flush( env );

  ulong full_cap = TEST_CAP_BIG + 3UL*TEST_CAP_SMALL;
  lead->lead.manifest.capitalization = full_cap;
  FD_TEST( !validate_capitalization( lead ) );
  lead->lead.recovery.capitalization = full_cap;

  fd_accdb_fork_id_t incr = fd_accdb_attach_child( lead->accdb, env->root );
  fd_memset( &env->snapin_shmem->values, 0, sizeof(env->snapin_shmem->values) );
  for( ulong i=0UL; i<env->worker_cnt; i++ ) {
    env->worker[ i ].full      = 0;
    env->worker[ i ].incr_fork = (ulong)incr.val;
  }
  return full_cap;
}

/* The testnet case: the whale once per slot, newest first on another
   worker so the accdb both replaces and ignores versions, and one small
   balance up by 7.  Input and duplicate lamports each pass 2^64 while
   capitalization moves by 7.  Saturating sums computed 0 here. */

static void
test_capitalization_versions_past_2_64( void ) {
  test_env_t env[1];
  test_env_init( env, 9UL );
  fd_snapin_tile_t * lead = &env->worker[ 0 ];
  ulong full_cap = cap_full_then_begin_incr( env );

  for( ulong v=0UL; v<TEST_CAP_VERSIONS; v++ ) {
    cap_stage( &env->worker[ 1UL-(v&1UL) ], 1UL, TEST_CAP_FULL_SLOT+TEST_CAP_VERSIONS-v, TEST_CAP_BIG );
  }
  cap_stage( lead, 2UL, TEST_CAP_FULL_SLOT+5UL, TEST_CAP_SMALL+7UL );
  cap_flush( env );
  FD_TEST( TEST_CAP_BIG>ULONG_MAX/TEST_CAP_VERSIONS );

  lead->lead.manifest.capitalization = full_cap+7UL; FD_TEST( !validate_capitalization( lead ) );
  lead->lead.manifest.capitalization = full_cap+6UL; FD_TEST(  validate_capitalization( lead ) );
  lead->lead.manifest.capitalization = full_cap+8UL; FD_TEST(  validate_capitalization( lead ) );

  fd_accdb_snapshot_load_end( lead->accdb );
  test_env_free( env );
}

/* A crafted incremental: one balance up by 7, and a new account that
   holds H lamports and is then closed, with H picked so the saturated
   sum lands on the full snapshot's capitalization.  Saturating sums
   accepted a manifest that claims nothing changed. */

static void
test_capitalization_crafted_mismatch( void ) {
  test_env_t env[1];
  test_env_init( env, 9UL );
  fd_snapin_tile_t * lead = &env->worker[ 0 ];
  ulong full_cap = cap_full_then_begin_incr( env );

  cap_stage( lead,            2UL, TEST_CAP_FULL_SLOT+5UL, TEST_CAP_SMALL+7UL );
  cap_stage( lead,            5UL, TEST_CAP_FULL_SLOT+1UL, ULONG_MAX-full_cap-TEST_CAP_SMALL );
  cap_stage( &env->worker[1], 5UL, TEST_CAP_FULL_SLOT+2UL, 0UL );
  cap_flush( env );

  lead->lead.manifest.capitalization = full_cap;     FD_TEST(  validate_capitalization( lead ) );
  lead->lead.manifest.capitalization = full_cap+7UL; FD_TEST( !validate_capitalization( lead ) );

  fd_accdb_snapshot_load_end( lead->accdb );
  test_env_free( env );
}

/* An account with no lamports is stored without its data. */

static void
test_zero_lamport_data_dropped( void ) {
  test_env_t env[1];
  test_env_init( env, 1UL );
  fd_snapin_tile_t * ctx = &env->worker[ 0 ];

  uchar pubkey[ 32UL ] = { 0x77U };
  uchar owner [ 32UL ] = { 0x42U };
  uchar data  [ 37UL ] = { 0x01U };
  ulong idx  = ctx->writer.batch.cnt;
  ulong used = ctx->writer.buf_used;
  FD_TEST( !writer_append_account( ctx, pubkey, owner, data, TEST_CAP_FULL_SLOT, 0UL, sizeof(data), 0 ) );
  FD_TEST( ctx->writer.batch.data_lens[ idx ]==0U );
  FD_TEST( ctx->writer.buf_used==used+sizeof(fd_accdb_disk_meta_t) );

  pubkey[ 0 ] = 0x78U;
  idx  = ctx->writer.batch.cnt;
  used = ctx->writer.buf_used;
  FD_TEST( !writer_append_account( ctx, pubkey, owner, data, TEST_CAP_FULL_SLOT, 1UL, sizeof(data), 0 ) );
  FD_TEST( ctx->writer.batch.data_lens[ idx ]==(uint)sizeof(data) );
  FD_TEST( ctx->writer.buf_used==used+sizeof(fd_accdb_disk_meta_t)+sizeof(data) );

  cap_flush( env );
  fd_accdb_snapshot_load_end( ctx->accdb );
  test_env_free( env );
}

/* LtHash verification across full, incremental, multi-worker duplicates,
   large (>16 KiB) replaced accounts, zero-lamport deletions and retry. */

static void
lthash_stage( fd_snapin_tile_t * ctx,
              ulong              id,
              ulong              slot,
              ulong              lamports,
              uchar              owner_tag,
              uchar const *      data,
              ulong              data_len,
              int                executable ) {
  uchar pubkey[ 32UL ] = {0};
  uchar owner [ 32UL ] = { owner_tag };
  FD_STORE( ulong, pubkey, id );
  pubkey[ 31 ] = 0xC3U;
  FD_TEST( !writer_append_account( ctx, pubkey, owner, data, slot, lamports, data_len, executable ) );
}

static void
lthash_add_expected( fd_lthash_value_t * sum,
                     ulong               id,
                     ulong               lamports,
                     uchar               owner_tag,
                     uchar const *       data,
                     ulong               data_len,
                     int                 executable ) {
  uchar pubkey[ 32UL ] = {0};
  uchar owner [ 32UL ] = { owner_tag };
  FD_STORE( ulong, pubkey, id );
  pubkey[ 31 ] = 0xC3U;
  fd_lthash_value_t h[1];
  fd_hashes_account_lthash_simple( pubkey, owner, lamports, executable, data, data_len, h );
  fd_lthash_add( sum, h );
}

static void
lthash_enable( test_env_t * env ) {
  for( ulong i=0UL; i<env->worker_cnt; i++ ) {
    env->worker[ i ].enable_lthash_verification = 1;
  }
}

static void
lthash_flush( test_env_t * env ) {
  for( ulong i=0UL; i<env->worker_cnt; i++ ) {
    fd_snapin_tile_t * ctx = &env->worker[ i ];
    FD_TEST( !writer_flush( ctx ) );
    fd_lthash_adder_flush( ctx->lthash_adder, ctx->shmem->values[ i ].lthash );
  }
}

static fd_accdb_fork_id_t
lthash_begin_incr( test_env_t * env ) {
  fd_accdb_fork_id_t incr = fd_accdb_attach_child( env->worker[ 0 ].accdb, env->root );
  fd_memset( &env->snapin_shmem->values, 0, sizeof(env->snapin_shmem->values) );
  for( ulong i=0UL; i<env->worker_cnt; i++ ) {
    env->worker[ i ].full      = 0;
    env->worker[ i ].incr_fork = (ulong)incr.val;
    fd_lthash_adder_new( env->worker[ i ].lthash_adder );
  }
  return incr;
}

static void
test_lthash_detects_content_mutations( void ) {
  test_env_t env[1];
  test_env_init( env, 9UL );
  lthash_enable( env );
  fd_snapin_tile_t * lead = &env->worker[ 0 ];

  uchar data[ 128UL ];
  for( ulong i=0UL; i<sizeof(data); i++ ) data[ i ] = (uchar)(i*3UL+1UL);

  lthash_stage( lead,            1UL, TEST_CAP_FULL_SLOT, 5000UL, 0x11U, data, sizeof(data), 0 );
  lthash_stage( &env->worker[1], 2UL, TEST_CAP_FULL_SLOT, 7000UL, 0x22U, data, 37UL,         2 /* non-canonical truthy */ );
  lthash_stage( &env->worker[2], 3UL, TEST_CAP_FULL_SLOT,    0UL, 0x33U, data, 16UL,         1 );
  lthash_flush( env );

  fd_lthash_value_t expected[1];
  fd_lthash_zero( expected );
  lthash_add_expected( expected, 1UL, 5000UL, 0x11U, data, sizeof(data), 0 );
  lthash_add_expected( expected, 2UL, 7000UL, 0x22U, data, 37UL,         1 );

  lead->lead.manifest.capitalization = 12000UL;
  fd_memcpy( lead->lead.manifest.lthash, expected, sizeof(fd_lthash_value_t) );
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST( !validate_lthash( lead ) );

  /* Flip one data byte with lamports unchanged. */
  uchar bad_data[ 128UL ];
  fd_memcpy( bad_data, data, sizeof(data) );
  bad_data[ 63 ] ^= 0x01U;
  fd_lthash_zero( lead->lead.manifest.lthash );
  lthash_add_expected( lead->lead.manifest.lthash, 1UL, 5000UL, 0x11U, bad_data, sizeof(data), 0 );
  lthash_add_expected( lead->lead.manifest.lthash, 2UL, 7000UL, 0x22U, data,     37UL,         1 );
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST(  validate_lthash( lead )==-1 );

  fd_accdb_snapshot_load_end( lead->accdb );
  test_env_free( env );
}

/* Exercises the 16-lane SIMD adder path, the 439/440 B batch threshold,
   and a 33+ account single flush crossing the 32-entry write_batch
   boundary with an earlier key replaced in the second sub-batch. */
static void
test_lthash_simd_and_multibatch( void ) {
  test_env_t env[1];
  test_env_init( env, 1UL );
  lthash_enable( env );
  fd_snapin_tile_t * lead = &env->worker[ 0 ];

  uchar buf[ 440UL ];
  for( ulong i=0UL; i<sizeof(buf); i++ ) buf[ i ] = (uchar)(i*17UL+3UL);

  ulong const n = 35UL;
  ulong total_lamports = 0UL;
  fd_lthash_value_t expected[1];
  fd_lthash_zero( expected );

  for( ulong i=0UL; i<n; i++ ) {
    ulong id       = 100UL+i;
    ulong lamports = 1000UL+i;
    ulong len      = (i==10UL) ? 439UL : (i==11UL) ? 440UL : (i%32UL);
    int   exec     = (int)(i&1UL);
    uchar tag      = (uchar)(0x50UL+i);
    lthash_stage( lead, id, TEST_CAP_FULL_SLOT, lamports, tag, buf, len, exec );
    if( i!=2UL ) {
      total_lamports += lamports;
      lthash_add_expected( expected, id, lamports, tag, buf, len, exec );
    }
  }
  /* Entry 35 lands in sub-batch 2 (>32) and replaces entry 2 from sub-batch 1. */
  lthash_stage( lead, 102UL, TEST_CAP_FULL_SLOT+3UL, 9999UL, 0x99U, buf, 439UL, 1 );
  total_lamports += 9999UL;
  lthash_add_expected( expected, 102UL, 9999UL, 0x99U, buf, 439UL, 1 );

  lthash_flush( env );

  lead->lead.manifest.capitalization = total_lamports;
  fd_memcpy( lead->lead.manifest.lthash, expected, sizeof(fd_lthash_value_t) );
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST( !validate_lthash( lead ) );

  fd_accdb_snapshot_load_end( lead->accdb );
  test_env_free( env );
}

static void
test_lthash_duplicates_and_large_replaced( void ) {
  test_env_t env[1];
  test_env_init( env, 9UL );
  lthash_enable( env );
  fd_snapin_tile_t * lead = &env->worker[ 0 ];
  fd_snapin_tile_t * w1   = &env->worker[ 1 ];

  static uchar big_old[ 40000UL ]; /* >16 KiB to exercise multi-chunk disk read */
  static uchar big_new[ 20000UL ];
  for( ulong i=0UL; i<sizeof(big_old); i++ ) big_old[ i ] = (uchar)(i*7UL+3UL);
  for( ulong i=0UL; i<sizeof(big_new); i++ ) big_new[ i ] = (uchar)(i*11UL+5UL);
  uchar small_a[ 64UL ] = { 0xAAU };
  uchar small_b[ 64UL ] = { 0xBBU };

  /* Account 1: older large version on tile 0, replaced by newer on tile 1. */
  lthash_stage( lead, 1UL, TEST_CAP_FULL_SLOT,     1000UL, 0x10U, big_old, sizeof(big_old), 1 );
  FD_TEST( !writer_flush( lead ) );
  lthash_stage( w1,   1UL, TEST_CAP_FULL_SLOT+5UL, 2000UL, 0x11U, big_new, sizeof(big_new), 0 );

  /* Account 2: newer version on tile 1 first, older version on tile 0 ignored. */
  lthash_stage( w1,   2UL, TEST_CAP_FULL_SLOT+9UL, 3000UL, 0x20U, small_b, sizeof(small_b), 1 );
  FD_TEST( !writer_flush( w1 ) );
  lthash_stage( lead, 2UL, TEST_CAP_FULL_SLOT+1UL, 4000UL, 0x21U, small_a, sizeof(small_a), 0 );

  /* Account 3: two slots in the same batch (older then newer -> REPLACED). */
  lthash_stage( lead, 3UL, TEST_CAP_FULL_SLOT+1UL, 500UL, 0x30U, small_a, 16UL, 0 );
  lthash_stage( lead, 3UL, TEST_CAP_FULL_SLOT+4UL, 600UL, 0x31U, small_b, 24UL, 1 );

  /* Account 4: two slots in the same batch (newer then older -> IGNORED). */
  lthash_stage( lead, 4UL, TEST_CAP_FULL_SLOT+8UL, 700UL, 0x40U, small_b, 20UL, 1 );
  lthash_stage( lead, 4UL, TEST_CAP_FULL_SLOT+2UL, 800UL, 0x41U, small_a, 12UL, 0 );

  lthash_flush( env );

  fd_lthash_zero( lead->lead.manifest.lthash );
  lthash_add_expected( lead->lead.manifest.lthash, 1UL, 2000UL, 0x11U, big_new, sizeof(big_new), 0 );
  lthash_add_expected( lead->lead.manifest.lthash, 2UL, 3000UL, 0x20U, small_b, sizeof(small_b), 1 );
  lthash_add_expected( lead->lead.manifest.lthash, 3UL,  600UL, 0x31U, small_b, 24UL,            1 );
  lthash_add_expected( lead->lead.manifest.lthash, 4UL,  700UL, 0x40U, small_b, 20UL,            1 );

  lead->lead.manifest.capitalization = 6300UL;
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST( !validate_lthash( lead ) );

  fd_accdb_snapshot_load_end( lead->accdb );
  test_env_free( env );
}

static void
test_lthash_full_incr_delete_and_retry( void ) {
  test_env_t env[1];
  test_env_init( env, 9UL );
  lthash_enable( env );
  fd_snapin_tile_t * lead = &env->worker[ 0 ];
  fd_snapin_tile_t * w1   = &env->worker[ 1 ];

  static uchar big[ 36000UL ];
  for( ulong i=0UL; i<sizeof(big); i++ ) big[ i ] = (uchar)(i*5UL+9UL);
  uchar d1[ 32UL ] = { 0x11U };
  uchar d2[ 48UL ] = { 0x22U };
  uchar d3[ 24UL ] = { 0x33U };

  /* Full snapshot: accounts 1 (large), 2, 3. */
  lthash_stage( lead, 1UL, TEST_CAP_FULL_SLOT, 10000UL, 0x01U, big, sizeof(big), 0 );
  lthash_stage( lead, 2UL, TEST_CAP_FULL_SLOT, 20000UL, 0x02U, d1,  sizeof(d1),  1 );
  lthash_stage( w1,   3UL, TEST_CAP_FULL_SLOT, 30000UL, 0x03U, d2,  sizeof(d2),  0 );
  lthash_flush( env );

  fd_lthash_value_t full_hash[1];
  fd_lthash_zero( full_hash );
  lthash_add_expected( full_hash, 1UL, 10000UL, 0x01U, big, sizeof(big), 0 );
  lthash_add_expected( full_hash, 2UL, 20000UL, 0x02U, d1,  sizeof(d1),  1 );
  lthash_add_expected( full_hash, 3UL, 30000UL, 0x03U, d2,  sizeof(d2),  0 );

  lead->lead.manifest.capitalization = 60000UL;
  fd_memcpy( lead->lead.manifest.lthash, full_hash, sizeof(fd_lthash_value_t) );
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST( !validate_lthash( lead ) );
  lead->lead.recovery.capitalization = 60000UL;
  fd_memcpy( lead->lead.recovery.lthash, full_hash, sizeof(fd_lthash_value_t) );
  fd_accdb_snapshot_save_whead( lead->accdb, &lead->lead.recovery.accdb_metadata );

  /* First incremental attempt: fails LtHash check, then rolled back. */
  fd_accdb_fork_id_t incr1 = lthash_begin_incr( env );
  lthash_stage( w1, 1UL, TEST_CAP_FULL_SLOT+10UL, 0UL, 0x01U, NULL, 0UL, 0 );
  lthash_flush( env );
  lead->lead.manifest.capitalization = 50000UL;
  fd_memcpy( lead->lead.manifest.lthash, full_hash, sizeof(fd_lthash_value_t) ); /* stale hash */
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST(  validate_lthash( lead )==-1 );

  /* Roll back failed incremental and retry on a fresh child fork. */
  fd_accdb_purge( lead->accdb, incr1 );
  int busy = 0;
  while( fd_accdb_requests_pending( lead->accdb ) ) fd_accdb_background( lead->accdb, &busy );
  fd_accdb_snapshot_revert_whead( lead->accdb, &lead->lead.recovery.accdb_metadata );
  FD_TEST( fd_lthash_eq( lead->lead.recovery.lthash, full_hash ) );

  (void)lthash_begin_incr( env );

  /* Delete funded >16 KiB full account 1; replace full account 2 twice
     in incr across tiles (exercises packed offset_fork strip on the
     second replace); add 4; zero-lamport 5 then fund 5. */
  lthash_stage( w1,   1UL, TEST_CAP_FULL_SLOT+10UL,     0UL, 0x01U, NULL, 0UL,        0 );
  lthash_stage( w1,   2UL, TEST_CAP_FULL_SLOT+11UL, 22000UL, 0x08U, d2,   sizeof(d2), 1 );
  FD_TEST( !writer_flush( w1 ) );
  lthash_stage( lead, 2UL, TEST_CAP_FULL_SLOT+14UL, 25000UL, 0x09U, d3,   sizeof(d3), 0 );
  lthash_stage( w1,   4UL, TEST_CAP_FULL_SLOT+12UL,  4000UL, 0x04U, d1,   sizeof(d1), 1 );
  lthash_stage( lead, 5UL, TEST_CAP_FULL_SLOT+10UL,     0UL, 0x05U, NULL, 0UL,        0 );
  lthash_stage( lead, 5UL, TEST_CAP_FULL_SLOT+13UL,  1500UL, 0x05U, d3,   sizeof(d3), 0 );
  lthash_flush( env );

  fd_lthash_zero( lead->lead.manifest.lthash );
  lthash_add_expected( lead->lead.manifest.lthash, 2UL, 25000UL, 0x09U, d3, sizeof(d3), 0 );
  lthash_add_expected( lead->lead.manifest.lthash, 3UL, 30000UL, 0x03U, d2, sizeof(d2), 0 );
  lthash_add_expected( lead->lead.manifest.lthash, 4UL,  4000UL, 0x04U, d1, sizeof(d1), 1 );
  lthash_add_expected( lead->lead.manifest.lthash, 5UL,  1500UL, 0x05U, d3, sizeof(d3), 0 );

  lead->lead.manifest.capitalization = 60500UL;
  FD_TEST( !validate_capitalization( lead ) );
  FD_TEST( !validate_lthash( lead ) );

  fd_accdb_snapshot_load_end( lead->accdb );
  test_env_free( env );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_snapin_accdb( 1UL );
  test_snapin_accdb( 9UL );
  test_capitalization_versions_past_2_64();
  test_capitalization_crafted_mismatch();
  test_zero_lamport_data_dropped();
  test_lthash_detects_content_mutations();
  test_lthash_simd_and_multibatch();
  test_lthash_duplicates_and_large_replaced();
  test_lthash_full_incr_delete_and_retry();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
