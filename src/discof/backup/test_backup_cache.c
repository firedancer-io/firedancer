/* test_backup_cache.c exercises fd_backup_cache_scan against a
   hand-built index and cache instead of a live accdb. */

#include "fd_backup_cache.h"
#if FD_HAS_RACESAN
#include "../../util/racesan/fd_racesan.h"
#endif

#define MAX_ACCOUNTS 16UL
#define CHAIN_CNT     8UL /* power of 2 */
#define LINE_CNT      8UL
#define ROOT_GEN     10U

static uint               acc_map [ CHAIN_CNT    ];
static fd_accdb_accmeta_t acc_pool[ MAX_ACCOUNTS ];
static uchar              lines   [ LINE_CNT*(128UL+FD_ACCDB_CACHE_META_SZ) ] __attribute__((aligned(64)));

static fd_backup_cache_t scan[1];

static void
env_reset( void ) {
  for( ulong i=0UL; i<CHAIN_CNT; i++ ) acc_map[ i ] = UINT_MAX;
  memset( acc_pool, 0, sizeof(acc_pool) );
  memset( lines,    0, sizeof(lines)    );
  fd_backup_cache_reset( scan, ROOT_GEN );
}

static uchar const *
pubkey_n( ulong n ) {
  static uchar pk[ 32 ];
  memset( pk, 0, sizeof(pk) );
  pk[ 0 ] = (uchar)n;
  pk[ 2 ] = 0xa5;
  return pk;
}

static fd_accdb_cache_line_t *
line( uint i ) {
  return (fd_accdb_cache_line_t *)( lines + i*fd_accdb_cache_slot_sz[ 0 ] );
}

/* acc_fill writes index entry ele and binds it to cache line line_idx,
   in the order a commit does.  The entry is not in the map yet. */

static void
acc_fill( uint          ele,
          uchar const * pubkey,
          uint          generation,
          ulong         lamports,
          uint          line_idx ) {
  fd_accdb_accmeta_t * m = &acc_pool[ ele ];
  memcpy( m->key.pubkey, pubkey, 32UL );
  m->key.generation = generation;
  m->lamports       = lamports;
  m->data           = FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_PACK( 0U, line_idx ), FD_ACCDB_SIZE_CACHE_VALID_BIT );
  line( line_idx )->acc_idx = ele;
}

/* acc_link prepends index entry ele onto its map chain. */

static void
acc_link( uint ele ) {
  ulong chain = fd_backup_accidx_chain( &scan->idx, acc_pool[ ele ].key.pubkey );
  acc_pool[ ele ].map.next = acc_map[ chain ];
  acc_map[ chain ]         = ele;
}

/* scan_all runs a whole scan.  Returns how many accounts it yielded and
   stores their index entries in out. */

static ulong
scan_all( uint * out ) {
  fd_backup_cache_msg_t frag[1];
  ulong cnt = 0UL;
  while( fd_backup_cache_scan( scan, frag ) ) {
    for( ulong i=0UL; i<FD_BACKUP_CACHE_PARA; i++ ) {
      uint acc_idx = frag->acc_idx[ i ];
      if( acc_idx==UINT_MAX ) {
        continue;
      }
      FD_TEST( cnt<MAX_ACCOUNTS );
      FD_TEST( acc_pool[ acc_idx ].key.generation<=ROOT_GEN );
      out[ cnt++ ] = acc_idx;
    }
  }
  return cnt;
}

/* The scan yields a rooted account.  It skips one that is not rooted,
   one with no lamports and one that is not in the map, unless it was
   kept for the snapshot. */

static void
test_scan_rooted( void ) {
  env_reset();
  acc_fill( 1U, pubkey_n( 1UL ), ROOT_GEN,    1UL, 0U );
  acc_fill( 2U, pubkey_n( 2UL ), ROOT_GEN+1U, 1UL, 1U );
  acc_fill( 3U, pubkey_n( 3UL ), ROOT_GEN,    0UL, 2U );
  acc_fill( 4U, pubkey_n( 4UL ), ROOT_GEN,    1UL, 3U );
  acc_link( 1U );
  acc_link( 2U );
  acc_link( 3U );

  acc_fill( 5U, pubkey_n( 5UL ), ROOT_GEN,    1UL, 4U );
  acc_pool[ 5U ].data |= FD_ACCDB_DATA( 0U, FD_ACCDB_SIZE_KEPT_BIT );

  uint  out[ MAX_ACCOUNTS ];
  ulong cnt = scan_all( out );
  FD_TEST( cnt==2UL     );
  FD_TEST( out[ 0 ]==1U && out[ 1 ]==5U );

  static uchar raw[ 4096 ];
  ulong        raw_sz = 0UL;
  FD_VOLATILE( *scan->idx.epoch_slot ) = 0UL;
  FD_TEST( fd_backup_cache_read( scan, fd_type_pun_const( pubkey_n( 5UL ) ), 5U, raw, &raw_sz, sizeof(raw) )==FD_BACKUP_CACHE_SUCCESS  );
  FD_TEST( fd_backup_cache_read( scan, fd_type_pun_const( pubkey_n( 4UL ) ), 4U, raw, &raw_sz, sizeof(raw) )==FD_BACKUP_CACHE_ERR_MISS );
  FD_VOLATILE( *scan->idx.epoch_slot ) = ULONG_MAX;
}

#if FD_HAS_RACESAN

/* reuse_entry reuses free index entry 1 for a new write that is not
   rooted. */

static void
reuse_entry( void * ctx,
             ulong  name_hash ) {
  (void)name_hash;
  int * done = ctx;
  if( *done ) return;
  *done = 1;
  acc_fill( 1U, pubkey_n( 1UL ), ROOT_GEN+1U, 3UL, 2U );
  acc_link( 1U );
}

/* The scan skips an index entry that was free and is reused between its
   two checks. */

static void
test_scan_reused_entry( void ) {
  env_reset();

  /* Entry 1 is an old rooted version that was freed.  Cache line 0
     still names it.  Entry 2 is the rooted version that replaced it. */
  acc_fill( 1U, pubkey_n( 1UL ), ROOT_GEN-1U, 1UL, 0U );
  acc_fill( 2U, pubkey_n( 1UL ), ROOT_GEN,    2UL, 1U );
  acc_link( 2U );

  int done = 0;
  fd_racesan_t racesan[ 1 ];
  FD_TEST( fd_racesan_new( racesan, &done ) );
  fd_racesan_inject( racesan, "backup_cache:pre_walk", reuse_entry );
  uint  out[ MAX_ACCOUNTS ];
  ulong cnt = 0UL;
  FD_RACESAN_INJECT_BEGIN( racesan ) {
    cnt = scan_all( out );
  } FD_RACESAN_INJECT_END;
  fd_racesan_delete( racesan );

  FD_TEST( done         );
  FD_TEST( cnt==1UL     );
  FD_TEST( out[ 0 ]==2U );
}

/* keep_entry moves index entry 1 to keep_map, as rooting does. */

static void
keep_entry( void * ctx,
            ulong  name_hash ) {
  (void)name_hash;
  *(int *)ctx = 1;
  acc_pool[ 1U ].data |= FD_ACCDB_DATA( 0U, FD_ACCDB_SIZE_KEPT_BIT|FD_ACCDB_SIZE_UNLINKED_BIT );
  acc_map[ fd_backup_accidx_chain( &scan->idx, pubkey_n( 1UL ) ) ] = UINT_MAX;
}

/* An account kept while it is copied is not an evicted one: nothing
   would evict it for the caller to wait on. */

static void
test_read_vs_keep( void ) {
  env_reset();
  acc_fill( 1U, pubkey_n( 1UL ), ROOT_GEN, 1UL, 0U );
  acc_link( 1U );

  int done = 0;
  fd_racesan_t racesan[ 1 ];
  FD_TEST( fd_racesan_new( racesan, &done ) );
  fd_racesan_inject( racesan, "accdb_nocache:post_copy", keep_entry );
  static uchar raw[ 4096 ];
  ulong        raw_sz = 0UL;
  int          err    = 0;
  FD_VOLATILE( *scan->idx.epoch_slot ) = 0UL;
  FD_RACESAN_INJECT_BEGIN( racesan ) {
    err = fd_backup_cache_read( scan, fd_type_pun_const( pubkey_n( 1UL ) ), 1U, raw, &raw_sz, sizeof(raw) );
  } FD_RACESAN_INJECT_END;
  FD_VOLATILE( *scan->idx.epoch_slot ) = ULONG_MAX;
  fd_racesan_delete( racesan );
  FD_TEST( done && err==FD_BACKUP_CACHE_SUCCESS );
}

#endif /* FD_HAS_RACESAN */

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  FD_TEST( sizeof(lines)==LINE_CNT*fd_accdb_cache_slot_sz[ 0 ] );

  static ulong epoch      = 42UL;
  static ulong epoch_slot = ULONG_MAX;

  static fd_accdb_shmem_t shmem[1];
  fd_backup_accidx_t idx = {
    .acc_map      = acc_map,
    .acc_pool     = acc_pool,
    .max_accounts = MAX_ACCOUNTS,
    .seed         = 0x1234abcdUL,
    .chain_mask   = (uint)( CHAIN_CNT-1UL ),
    .epoch_slot   = &epoch_slot,
    .epoch        = &epoch,
    .shmem        = shmem
  };
  uchar const * cache    [ FD_ACCDB_CACHE_CLASS_CNT ] = { lines    };
  ulong         cache_max[ FD_ACCDB_CACHE_CLASS_CNT ] = { LINE_CNT };
  FD_TEST( fd_backup_cache_init( scan, cache, cache_max, &idx ) );

  test_scan_rooted();
# if FD_HAS_RACESAN
  test_scan_reused_entry();
  test_read_vs_keep();
# endif

  FD_TEST( epoch_slot==ULONG_MAX );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
