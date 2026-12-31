/* test_backup_loc.c: snapshot production with a location table (accdb
   index_cache_size_gib below max_accounts).  Builds a small lowmem
   accdb with rooted accounts in every state (dirty in a cache line,
   clean on disk only, clean with a cached copy in R, closed, and with
   an unrooted newer version), then runs the cache pass and the disk
   pass as snapmk and snapzp do, and checks every live rooted account
   is emitted exactly once with its rooted contents. */

#define _GNU_SOURCE
#include "fd_backup_cache.h"
#include "fd_backup_disk.h"
#include "../../flamenco/accdb/fd_accdb.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define SENTINEL ((fd_accdb_fork_id_t){ .val = USHORT_MAX })

static fd_accdb_shmem_t * g_shmem;

static void
key_of( ulong i, uchar pk[ 32 ] ) {
  for( ulong j=0UL; j<4UL; j++ ) FD_STORE( ulong, pk+8UL*j, fd_ulong_hash( i*4UL+j+991UL ) );
}

static ulong val_lamports( ulong i, ulong v ) { return 1UL + i*1000UL + v; }
static ulong val_len     ( ulong i, ulong v ) { return ( i*7UL + v*13UL ) % 300UL + ( (i%97UL==0UL) ? 20000UL : 0UL ); }
static uchar val_byte    ( ulong i, ulong v, ulong k ) { return (uchar)( i*31UL + v*17UL + k ); }

static void
write_acct( fd_accdb_t * accdb, fd_accdb_fork_id_t f, ulong i, ulong v, int close ) {
  uchar pk[ 32 ]; key_of( i, pk );
  uchar const * pks[1] = { pk };
  int wr[1] = { 1 };
  fd_acc_t acc[1];
  fd_accdb_acquire( accdb, f, 1UL, pks, wr, acc );
  acc[0].lamports = close ? 0UL : val_lamports( i, v );
  acc[0].data_len = close ? 0UL : val_len( i, v );
  for( ulong k=0UL; k<acc[0].data_len; k++ ) acc[0].data[ k ] = val_byte( i, v, k );
  fd_memset( acc[0].owner, (int)( i&0xff ), 32UL );
  acc[0].executable = close ? 0 : (int)( i%5UL==0UL );
  acc[0].commit = 1;
  fd_accdb_release( accdb, 1UL, acc );
}

static void
read_acct( fd_accdb_t * accdb, fd_accdb_fork_id_t f, ulong i ) {
  uchar pk[ 32 ]; key_of( i, pk );
  uchar const * pks[1] = { pk };
  int wr[1] = { 0 };
  fd_acc_t acc[1];
  fd_accdb_acquire( accdb, f, 1UL, pks, wr, acc );
  fd_accdb_release( accdb, 1UL, acc );
}

static void
bg( fd_accdb_t * accdb ) {
  for( ulong i=0UL; i<64UL; i++ ) {
    int busy = 0;
    fd_accdb_background( accdb, &busy );
    if( !busy ) break;
  }
}

/* Emitted accounts: seen[ i ] counts emissions of account i */

static ulong   g_n;
static ulong * g_ver;    /* rooted version, ULONG_MAX if absent */
static uchar * g_seen;
static ulong   g_from_cache;
static ulong   g_from_disk;

/* idx_of maps a pubkey back to its account (open addressing on the
   key's first word) */

#define IDX_TBL_CNT (1UL<<16)
static uint g_idx_tbl[ IDX_TBL_CNT ];

static void
idx_tbl_init( void ) {
  memset( g_idx_tbl, 0xff, sizeof(g_idx_tbl) );
  for( ulong i=0UL; i<g_n; i++ ) {
    uchar k[ 32 ]; key_of( i, k );
    ulong h = FD_LOAD( ulong, k ) & (IDX_TBL_CNT-1UL);
    while( g_idx_tbl[ h ]!=UINT_MAX ) h = (h+1UL) & (IDX_TBL_CNT-1UL);
    g_idx_tbl[ h ] = (uint)i;
  }
}

static ulong
idx_of( uchar const pk[ 32 ] ) {
  for( ulong h=FD_LOAD( ulong, pk ) & (IDX_TBL_CNT-1UL); g_idx_tbl[ h ]!=UINT_MAX; h=(h+1UL) & (IDX_TBL_CNT-1UL) ) {
    uchar k[ 32 ]; key_of( g_idx_tbl[ h ], k );
    if( !memcmp( k, pk, 32UL ) ) return g_idx_tbl[ h ];
  }
  FD_LOG_ERR(( "emitted an unknown account" ));
}

static void
check_emit( uchar const pk[ 32 ],
            uchar const owner[ 32 ],
            ulong       lamports,
            int         executable,
            uchar const * data,
            ulong       data_len ) {
  ulong i = idx_of( pk );
  ulong v = g_ver[ i ];
  if( v==ULONG_MAX ) FD_LOG_ERR(( "acct %lu emitted but closed", i ));
  if( lamports!=val_lamports( i, v ) ) FD_LOG_ERR(( "acct %lu: lamports %lu want %lu", i, lamports, val_lamports( i, v ) ));
  FD_TEST( data_len==val_len( i, v ) );
  for( ulong k=0UL; k<data_len; k++ ) FD_TEST( data[ k ]==val_byte( i, v, k ) );
  uchar o[ 32 ]; fd_memset( o, (int)( i&0xff ), 32UL );
  FD_TEST( !memcmp( owner, o, 32UL ) );
  FD_TEST( executable==(int)( i%5UL==0UL ) );
  g_seen[ i ]++;
}

static uchar visited_mem[ 1UL<<20 ] __attribute__((aligned(128)));
static uchar raw[ 1UL<<22 ];

static void
produce( int fd, fd_accdb_fork_id_t root ) {
  memset( g_seen, 0, g_n );
  g_from_cache = g_from_disk = 0UL;

  ulong idx_max = fd_accdb_shmem_backup_idx_max( g_shmem->max_accounts, g_shmem->acc_max );
  FD_TEST( idx_max==g_shmem->loc_bkt_cnt*FD_ACCDB_LOC_BKT_WORDS );
  FD_TEST( visited_set_footprint( idx_max )<=sizeof(visited_mem) );
  visited_set_t * visited = visited_set_join( visited_set_new( visited_mem, idx_max ) );
  visited_set_null( visited );

  static ulong epoch_slot = ULONG_MAX;
  static fd_backup_cache_t cache[1];
  FD_TEST( fd_backup_cache_join( cache, g_shmem, &epoch_slot ) );
  FD_TEST( fd_backup_accidx_loc( &cache->idx ) );
  fd_accdb_fork_shmem_t const * shfork;
  {
    FD_SCRATCH_ALLOC_INIT( l, g_shmem );
    FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN, sizeof(fd_accdb_shmem_t) );
    shfork = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), g_shmem->max_live_slots*sizeof(fd_accdb_fork_shmem_t) );
  }
  uint root_gen = shfork[ root.val ].generation;
  fd_backup_cache_reset( cache, root_gen );

  /* Cache pass (snapmk_accdb_cache + snapzp msg_acc_cache) */
  fd_backup_cache_msg_t frag[1];
  while( fd_backup_cache_scan( cache, frag ) ) {
    for( ulong i=0UL; i<FD_BACKUP_CACHE_PARA; i++ ) {
      uint a = frag->acc_idx[ i ];
      if( a==UINT_MAX ) continue;
      if( fd_backup_visited_test( visited, a ) ) continue;
      fd_backup_visited_insert( visited, a );
      FD_VOLATILE( epoch_slot ) = g_shmem->epoch;
      ulong sz = 0UL;
      int err = fd_backup_cache_read( cache, &frag->pubkey[ i ], a, raw, &sz, sizeof(raw) );
      FD_VOLATILE( epoch_slot ) = ULONG_MAX;
      FD_TEST( err==FD_BACKUP_CACHE_SUCCESS );   /* nothing evicts concurrently here */
      snap_acc_hdr_t const * h = (snap_acc_hdr_t const *)raw;
      check_emit( h->pubkey.uc, h->owner.uc, h->lamports, h->executable, raw+sizeof(snap_acc_hdr_t), h->data_len );
      g_from_cache++;
    }
  }

  /* Disk pass (snaprd + snapmk parser + snapzp msg_acc_disk_batch) */
  fd_snapmk_accparse_t parse[1];
  *parse = (fd_snapmk_accparse_t){ .idx = cache->idx, .acc_keep = 1U, .visited_set = visited };
  ulong part_sz = fd_accdb_shmem_partition_sz( g_shmem );
  for( ulong p=0UL; p<fd_accdb_shmem_partition_max( g_shmem ); p++ ) {
    fd_accdb_shmem_partition_info_t info[1];
    fd_accdb_shmem_partition_info( g_shmem, p, info );
    ulong sz = info->write_offset_raw;
    if( !sz || info->compaction_offset>=sz ) continue;
    FD_TEST( sz<=part_sz );
    uchar * buf = malloc( sz );
    FD_TEST( pread( fd, buf, sz, (long)( p*part_sz ) )==(long)sz );
    parse->data            = buf;
    parse->data_sz         = sz;
    parse->src_gaddr       = 0x1000000UL;
    parse->frag_base_gaddr = 0x1000000UL;
    parse->src_off         = p*part_sz;
    parse->pf_cursor       = buf;
    parse->input_active    = 1;
    fd_backup_disk_batch_msg_t batch[1];
    for(;;) {
      ulong n = fd_snapmk_accparse_publish_batch( parse, batch );
      if( !n ) break;
      for( ulong i=0UL; i<n; i++ ) {
        if( batch->acc_idx[ i ]==UINT_MAX ) continue;
        fd_accdb_disk_meta_t const * dm = (fd_accdb_disk_meta_t const *)( buf + batch->frag_off[ i ] );
        check_emit( dm->pubkey, dm->owner, dm->lamports, FD_ACCDB_SIZE_EXEC( dm->size ),
                    (uchar const *)( dm+1 ), FD_ACCDB_SIZE_DATA( dm->size ) );
        g_from_disk++;
      }
    }
    FD_TEST( !parse->data_sz );   /* whole partition parsed as whole records */
    free( buf );
  }

  ulong live = 0UL;
  for( ulong i=0UL; i<g_n; i++ ) {
    if( g_ver[ i ]==ULONG_MAX ) {
      FD_TEST( !g_seen[ i ] );
    } else {
      if( g_seen[ i ]!=1 ) FD_LOG_ERR(( "acct %lu emitted %u times", i, (uint)g_seen[ i ] ));
      live++;
    }
  }
  FD_LOG_NOTICE(( "produced %lu accounts (%lu from cache, %lu from disk)", live, g_from_cache, g_from_disk ));
  FD_TEST( g_from_cache+g_from_disk==live );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  int fd = memfd_create( "backup_loc", 0 );
  FD_TEST( fd>=0 );
  g_n = 20000UL;
  ulong max_accounts    = 4UL*g_n;
  ulong index_cache_max = 8192UL;
  ulong max_live_slots  = 64UL;
  ulong writes          = 4096UL;
  ulong partition_cnt   = 64UL;
  ulong partition_sz    = 1UL<<26;
  ulong cache_fp        = 42UL<<20;
  ulong fp = fd_accdb_shmem_footprint( max_accounts, index_cache_max, max_live_slots, writes, partition_cnt, cache_fp, 1UL, 1UL, 0UL );
  void * mem = aligned_alloc( fd_accdb_shmem_align(), fp );
  FD_TEST( mem );
  g_shmem = fd_accdb_shmem_join( fd_accdb_shmem_new( mem, max_accounts, index_cache_max, max_live_slots, writes,
                                                     partition_cnt, partition_sz, cache_fp, 1UL, 7UL, 1UL, 0UL ) );
  FD_TEST( g_shmem && g_shmem->loc_bkt_cnt );
  void * lmem = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( max_live_slots, FD_ACCDB_JOIN_COMPACT ) );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( lmem, g_shmem, fd, fd, 0UL, NULL, NULL, 0UL, FD_ACCDB_JOIN_COMPACT ) );
  FD_TEST( accdb );
  fd_accdb_set_preevict_interval( accdb, 0L );

  g_ver  = malloc( g_n*sizeof(ulong) );
  g_seen = malloc( g_n );
  for( ulong i=0UL; i<g_n; i++ ) g_ver[ i ] = ULONG_MAX;
  idx_tbl_init();

  /* Many rooted slots through the small index: most accounts end up on
     disk only, some cached clean, the last slots' still dirty */
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 9U, 0UL ) );
  for( ulong s=0UL; s<30UL; s++ ) {
    fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, root );
    for( ulong k=0UL; k<600UL; k++ ) {
      ulong i = fd_rng_ulong_roll( rng, g_n );
      if( s>2UL && !( k%37UL ) && g_ver[ i ]!=ULONG_MAX ) {
        write_acct( accdb, f, i, 0UL, 1 );   /* close it */
        g_ver[ i ] = ULONG_MAX;
        continue;
      }
      ulong v = g_ver[ i ]==ULONG_MAX ? 0UL : g_ver[ i ]+1UL;
      write_acct( accdb, f, i, v, 0 );
      g_ver[ i ] = v;
      if( !(k&127UL) ) bg( accdb );
    }
    fd_accdb_advance_root( accdb, f );
    bg( accdb );
    root = f;
  }
  /* Promote some rooted accounts (clean cached copies in R) */
  for( ulong i=0UL; i<g_n; i+=11UL ) read_acct( accdb, root, i );
  bg( accdb );

  /* An unrooted child with newer versions and closes: not in the
     snapshot of root */
  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, root );
  for( ulong i=0UL; i<g_n; i+=13UL ) {
    write_acct( accdb, child, i, 500UL, (int)( i%2UL ) );
    if( !( i%(13UL*64UL) ) ) bg( accdb );   /* evicts only, roots nothing */
  }
  bg( accdb );

  /* The snapshot of root: rooting and compaction stop (nothing runs
     the accdb tile meanwhile here) */
  produce( fd, root );
  FD_TEST( g_from_cache>0UL && g_from_disk>0UL );

  /* Write everything back, then again: all from disk */
  fd_accdb_purge( accdb, child );
  bg( accdb );
  for( ulong r=0UL; r<8UL; r++ ) {
    fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, root );
    for( ulong k=0UL; k<1500UL; k++ ) {   /* churn other keys through the cache */
      ulong i = fd_rng_ulong_roll( rng, g_n );
      ulong v = g_ver[ i ]==ULONG_MAX ? 0UL : g_ver[ i ]+1UL;
      write_acct( accdb, f, i, v, 0 );
      g_ver[ i ] = v;
      if( !(k&127UL) ) bg( accdb );
    }
    fd_accdb_advance_root( accdb, f );
    for( ulong b=0UL; b<16UL; b++ ) bg( accdb );
    root = f;
  }
  produce( fd, root );

  fd_rng_delete( fd_rng_leave( rng ) );
  free( g_seen );
  free( g_ver );
  free( accdb );
  free( g_shmem );
  close( fd );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
