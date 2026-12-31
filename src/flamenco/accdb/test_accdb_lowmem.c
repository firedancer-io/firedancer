/* test_accdb_lowmem: the accounts database with a location table (L
   holds every rooted account, the in-memory index R is a small cache).
   See accdb_lowmem_2_plan.md. */

#define _GNU_SOURCE
#include "fd_accdb.h"
#include "fd_accdb_shmem.h"
#include "fd_accdb_private.h"
#include "../../util/fd_util.h"

#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define SENTINEL ((fd_accdb_fork_id_t){ .val = USHORT_MAX })


static fd_accdb_shmem_t * g_shmem;

static ulong g_joiner_cnt = 1UL;

static fd_accdb_t *
setup( int * out_fd,
       ulong max_accounts,
       ulong index_cache_max ) {
  int fd = memfd_create( "accdb_lowmem", 0 );
  FD_TEST( fd>=0 );
  *out_fd = fd;
  ulong max_live_slots = 64UL;
  ulong writes         = 4096UL;
  ulong partition_cnt  = 64UL;
  ulong partition_sz   = 1UL<<26;   /* 64 MiB: compaction sees several */
  ulong cache_fp       = 42UL<<20;
  ulong fp = fd_accdb_shmem_footprint( max_accounts, index_cache_max, max_live_slots, writes, partition_cnt, cache_fp, 1UL, g_joiner_cnt, 0UL );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_accdb_shmem_align(), fp );
  FD_TEST( mem );
  g_shmem = fd_accdb_shmem_join( fd_accdb_shmem_new( mem, max_accounts, index_cache_max, max_live_slots, writes,
                                                     partition_cnt, partition_sz, cache_fp, 1UL, 42UL, g_joiner_cnt, 0UL ) );
  FD_TEST( g_shmem );
  void * lmem = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( max_live_slots, FD_ACCDB_JOIN_COMPACT ) );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( lmem, g_shmem, fd, fd, 0UL, NULL, NULL, 0UL, FD_ACCDB_JOIN_COMPACT ) );
  FD_TEST( accdb );
  fd_accdb_set_preevict_interval( accdb, 0L );
  return accdb;
}

static void
teardown( fd_accdb_t * accdb, int fd ) {
  free( g_shmem );
  free( accdb );
  close( fd );
}

static void
bg( fd_accdb_t * accdb ) {
  for( ulong i=0UL; i<64UL; i++ ) {
    int busy = 0;
    fd_accdb_background( accdb, &busy );
    if( !busy ) break;
  }
}

static void
key_of( ulong i, uchar pk[ 32 ] ) {
  for( ulong j=0UL; j<4UL; j++ ) FD_STORE( ulong, pk+8UL*j, fd_ulong_hash( i*4UL+j+77UL ) );
}

/* value of account i at version v: lamports, a data length and data */
static ulong val_lamports( ulong i, ulong v ) { return 1UL + i*1000UL + v; }
static ulong val_len     ( ulong i, ulong v ) { return ( i*7UL + v*13UL ) % 300UL + ( (i%97UL==0UL) ? 100000UL : 0UL ); }
static uchar val_byte    ( ulong i, ulong v, ulong k ) { return (uchar)( i*31UL + v*17UL + k ); }

static void
write_acct( fd_accdb_t * accdb, fd_accdb_fork_id_t f, ulong i, ulong v ) {
  uchar pk[ 32 ]; key_of( i, pk );
  uchar const * pks[1] = { pk };
  int wr[1] = { 1 };
  fd_acc_t acc[1];
  fd_accdb_acquire( accdb, f, 1UL, pks, wr, acc );
  acc[0].lamports = val_lamports( i, v );
  acc[0].data_len = val_len( i, v );
  for( ulong k=0UL; k<acc[0].data_len; k++ ) acc[0].data[ k ] = val_byte( i, v, k );
  fd_memset( acc[0].owner, (int)( i&0xff ), 32UL );
  acc[0].executable = (int)( i%5UL==0UL );
  acc[0].commit = 1;
  fd_accdb_release( accdb, 1UL, acc );
}

/* check_acct: v==ULONG_MAX means absent */
static void
check_acct( fd_accdb_t * accdb, fd_accdb_fork_id_t f, ulong i, ulong v ) {
  uchar pk[ 32 ]; key_of( i, pk );
  uchar const * pks[1] = { pk };
  int wr[1] = { 0 };
  fd_acc_t acc[1];
  fd_accdb_acquire( accdb, f, 1UL, pks, wr, acc );
  if( v==ULONG_MAX ) {
    FD_TEST( !acc[0].lamports );
  } else {
    if( acc[0].lamports!=val_lamports( i, v ) ) FD_LOG_ERR(( "acct %lu: lamports %lu want %lu", i, acc[0].lamports, val_lamports( i, v ) ));
    FD_TEST( acc[0].data_len==val_len( i, v ) );
    for( ulong k=0UL; k<acc[0].data_len; k++ ) FD_TEST( acc[0].data[ k ]==val_byte( i, v, k ) );
    uchar o[ 32 ]; fd_memset( o, (int)( i&0xff ), 32UL );
    FD_TEST( !memcmp( acc[0].owner, o, 32UL ) );
    FD_TEST( acc[0].executable==(int)( i%5UL==0UL ) );
  }
  fd_accdb_release( accdb, 1UL, acc );

  /* the read-only paths agree */
  ulong lam = fd_accdb_lamports( accdb, f, pk );
  FD_TEST( lam==( v==ULONG_MAX ? 0UL : val_lamports( i, v ) ) );
  FD_TEST( fd_accdb_exists( accdb, f, pk )==( v!=ULONG_MAX ) );
  FD_TEST( fd_accdb_data_len( accdb, f, pk )==( v==ULONG_MAX ? 0UL : val_len( i, v ) ) );
  if( v!=ULONG_MAX ) {
    ulong l2; int ex; uchar own[ 32 ]; static uchar data[ 1UL<<20 ]; ulong dl;
    int r = fd_accdb_read_one_nocache( accdb, f, pk, &l2, &ex, own, data, &dl );
    FD_TEST( r!=FD_ACCDB_READ_ONE_NOCACHE_MISS );
    FD_TEST( l2==val_lamports( i, v ) && dl==val_len( i, v ) && ex==(int)( i%5UL==0UL ) );
    for( ulong k=0UL; k<dl; k++ ) FD_TEST( data[ k ]==val_byte( i, v, k ) );
  }
}

/* Many accounts through a small index: write in many slots, root each,
   let the accdb tile demote, and check every account at every step. */

static void
test_churn( void ) {
  int fd;
  ulong n = 20000UL;
  fd_accdb_t * accdb = setup( &fd, 4UL*n, 8192UL );
  FD_TEST( g_shmem->loc_bkt_cnt );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  ulong * ver = malloc( n*sizeof(ulong) );
  for( ulong i=0UL; i<n; i++ ) ver[ i ] = ULONG_MAX;

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 3U, 0UL ) );
  ulong slots = 60UL;
  for( ulong s=0UL; s<slots; s++ ) {
    fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, root );
    /* a fork that will be purged, to check L and R stay consistent */
    fd_accdb_fork_id_t loser = fd_accdb_attach_child( accdb, root );
    for( ulong k=0UL; k<1000UL; k++ ) {
      ulong i = fd_rng_ulong_roll( rng, n );
      ulong v = ver[ i ]==ULONG_MAX ? 0UL : ver[ i ]+1UL;
      write_acct( accdb, f, i, v );
      ver[ i ] = v;
      if( !(k&15UL) ) write_acct( accdb, loser, fd_rng_ulong_roll( rng, n ), 999UL );
      if( !(k&127UL) ) bg( accdb );  /* the accdb tile runs concurrently in production */
    }
    for( ulong k=0UL; k<200UL; k++ ) { ulong i = fd_rng_ulong_roll( rng, n ); check_acct( accdb, f, i, ver[ i ] ); }
    fd_accdb_advance_root( accdb, f );
    bg( accdb );
    root = f;
  }

  /* Batched acquires: 32 keys at once, most missing R (L-only), some
     absent, read ahead together then resolved one by one */
  ulong ra0 = fd_accdb_shmetrics( accdb )->loc_readaheads;
  for( ulong i0=0UL; i0+32UL<=n; i0+=997UL ) {
    uchar         pkb[ 32 ][ 32 ];
    uchar const * pks[ 32 ];
    int           wr [ 32 ];
    fd_acc_t      acc[ 32 ];
    for( ulong k=0UL; k<32UL; k++ ) {
      ulong i = ( i0 + k*613UL ) % n;
      key_of( i, pkb[ k ] ); pks[ k ] = pkb[ k ]; wr[ k ] = 0;
    }
    fd_accdb_acquire( accdb, root, 32UL, pks, wr, acc );
    for( ulong k=0UL; k<32UL; k++ ) {
      ulong i = ( i0 + k*613UL ) % n;
      if( ver[ i ]==ULONG_MAX ) { FD_TEST( !acc[ k ].lamports ); continue; }
      FD_TEST( acc[ k ].lamports==val_lamports( i, ver[ i ] ) );
      FD_TEST( acc[ k ].data_len==val_len( i, ver[ i ] ) );
      for( ulong b=0UL; b<acc[ k ].data_len; b++ ) FD_TEST( acc[ k ].data[ b ]==val_byte( i, ver[ i ], b ) );
    }
    fd_accdb_release( accdb, 32UL, acc );
    bg( accdb );
  }
  ulong ra = fd_accdb_shmetrics( accdb )->loc_readaheads - ra0;
  FD_LOG_NOTICE(( "churn: batched acquires read ahead %lu records", ra ));
  FD_TEST( ra>0UL );

  for( ulong i=0UL; i<n; i++ ) {
    check_acct( accdb, root, i, ver[ i ] );
    if( !(i&255UL) ) bg( accdb );  /* reads promote: let the accdb tile keep up */
  }
  fd_accdb_shmem_metrics_t const * m = fd_accdb_shmetrics( accdb );
  FD_LOG_NOTICE(( "churn: promoted %lu evicted %lu false matches %lu, acc_live %lu / %lu",
                  m->loc_promoted, m->loc_evicted, m->loc_false_match, g_shmem->acc_live, g_shmem->acc_max ));
  FD_TEST( m->loc_evicted>n/2UL );
  FD_TEST( m->loc_promoted>0UL );
  FD_TEST( g_shmem->acc_live<=g_shmem->acc_max );

  /* the loc_used gauge matches L, which holds every live account */
  ulong live = 0UL, scan = 0UL;
  for( ulong i=0UL; i<n; i++ ) live += (ulong)( ver[ i ]!=ULONG_MAX );
  fd_accdb_loc_t loc[1];
  fd_accdb_shmem_loc( g_shmem, loc );
  for( ulong b=0UL; b<loc->bkt_cnt; b++ ) {
    ulong const * bk = fd_accdb_loc_bkt( loc, b );
    for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_SLOTS; l++ ) scan += (ulong)( bk[ 1UL+l ]!=FD_ACCDB_LOC_FREE );
  }
  FD_LOG_NOTICE(( "churn: L used %lu (scan %lu, live %lu) / %lu", m->loc_used, scan, live, m->loc_capacity ));
  FD_TEST( m->loc_used==scan && scan==live );
  FD_TEST( m->loc_capacity==g_shmem->loc_bkt_cnt*FD_ACCDB_LOC_BKT_SLOTS && m->index_capacity==g_shmem->acc_max );

  fd_rng_delete( fd_rng_leave( rng ) );
  free( ver );
  teardown( accdb, fd );
}

/* snap_write writes a batch of snapshot records (as snapin does: the
   header's generation holds the slot) and indexes them. */

static int
snap_write( fd_accdb_t *       accdb,
            int                fd,
            fd_accdb_fork_id_t fork,
            ulong              cnt,
            ulong const *      idx,
            ulong const *      slot,
            ulong const *      v,
            uchar *            results ) {
  uchar         pkb[ 8 ][ 32 ];
  uchar const * pks[ 8 ];
  ulong lam[ 8 ], len[ 8 ], off[ 8 ], slots[ 8 ];
  int   ex[ 8 ];
  ulong tot = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    key_of( idx[ i ], pkb[ i ] ); pks[ i ] = pkb[ i ];
    lam[ i ] = val_lamports( idx[ i ], v[ i ] ); len[ i ] = val_len( idx[ i ], v[ i ] );
    ex[ i ] = (int)( idx[ i ]%5UL==0UL ); slots[ i ] = slot[ i ];
    tot += sizeof(fd_accdb_disk_meta_t)+len[ i ];
  }
  ulong base = fd_accdb_snapshot_reserve_write( accdb, tot, 0UL );
  ulong o = base;
  static uchar buf[ 1UL<<21 ];
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_accdb_disk_meta_t h;
    fd_memcpy( h.pubkey, pks[ i ], 32UL );
    h.size       = FD_ACCDB_DISK_SIZE( len[ i ], ex[ i ] );
    h.generation = FD_ACCDB_DISK_GEN_SNAP( slot[ i ] );
    h.lamports   = lam[ i ];
    fd_memset( h.owner, (int)( idx[ i ]&0xff ), 32UL );
    fd_memcpy( buf, &h, sizeof(h) );
    for( ulong k=0UL; k<len[ i ]; k++ ) buf[ sizeof(h)+k ] = val_byte( idx[ i ], v[ i ], k );
    FD_TEST( pwrite( fd, buf, sizeof(h)+len[ i ], (long)o )==(long)( sizeof(h)+len[ i ] ) );
    off[ i ] = o;
    o += sizeof(h)+len[ i ];
  }
  ulong ign, rep, lod, repl, ignl;
  return fd_accdb_snapshot_write_batch( accdb, fork, cnt, pks, slots, lam, len, ex, off, &ign, &rep, &lod, &repl, &ignl, results );
}

static void
test_snapshot( void ) {
  int fd;
  ulong n = 30000UL;
  fd_accdb_t * accdb = setup( &fd, 2UL*n, 16384UL );
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );

  /* Full: every account at slot 100+i%7 with version 0, and a third of
     them again at a later slot (version 1) and an earlier one (ignored) */
  fd_accdb_snapshot_load_begin( accdb );
  ulong * ver = malloc( n*sizeof(ulong) );
  for( ulong pass=0UL; pass<3UL; pass++ ) {
    for( ulong i0=0UL; i0<n; i0+=8UL ) {
      ulong idx[ 8 ], slot[ 8 ], v[ 8 ], cnt=0UL;
      uchar res[ 8 ];
      for( ulong i=i0; i<fd_ulong_min( n, i0+8UL ); i++ ) {
        if( pass && i%3UL ) continue;
        idx[ cnt ] = i;
        slot[ cnt ] = pass==0UL ? 100UL+i%7UL : pass==1UL ? 200UL : 50UL;
        v[ cnt ] = pass==1UL ? 1UL : pass==2UL ? 7UL : 0UL;
        cnt++;
      }
      if( !cnt ) continue;
      FD_TEST( !snap_write( accdb, fd, SENTINEL, cnt, idx, slot, v, res ) );
      for( ulong k=0UL; k<cnt; k++ ) {
        if( pass==2UL ) FD_TEST( res[ k ]==FD_ACCDB_SNAPSHOT_WRITE_IGNORED );
        if( pass==1UL ) FD_TEST( res[ k ]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED );
      }
    }
  }
  for( ulong i=0UL; i<n; i++ ) ver[ i ] = ( i%3UL ) ? 0UL : 1UL;
  fd_accdb_snapshot_load_end( accdb );
  FD_LOG_NOTICE(( "full load: acc_live %lu (R holds %lu)", g_shmem->acc_live, g_shmem->acc_max ));
  FD_TEST( !g_shmem->acc_live );   /* a full load writes L only */

  /* Incremental: a fork with version 2 of every fifth account (R holds
     the new versions; their rooted versions stay in L). */
  fd_accdb_fork_id_t inc = fd_accdb_attach_child( accdb, root );
  fd_accdb_snapshot_load_begin( accdb );
  for( ulong i0=0UL; i0<n; i0+=40UL ) {
    ulong idx[ 8 ], slot[ 8 ], v[ 8 ], cnt=0UL;
    uchar res[ 8 ];
    for( ulong i=i0; i<fd_ulong_min( n, i0+40UL ); i+=5UL ) { idx[ cnt ] = i; slot[ cnt ] = 300UL; v[ cnt ] = 2UL; cnt++; }
    FD_TEST( !snap_write( accdb, fd, inc, cnt, idx, slot, v, res ) );
    for( ulong k=0UL; k<cnt; k++ ) FD_TEST( res[ k ]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS );
    for( ulong k=0UL; k<cnt; k++ ) ver[ idx[ k ] ] = 2UL;
  }
  ulong hint0 = fd_accdb_shmetrics( accdb )->loc_root_hint_hit;
  fd_accdb_advance_root( accdb, inc );
  bg( accdb );
  fd_accdb_snapshot_load_end( accdb );
  ulong hints = fd_accdb_shmetrics( accdb )->loc_root_hint_hit - hint0;
  FD_LOG_NOTICE(( "incremental root: %lu slots from the load's hint", hints ));
  FD_TEST( hints>0UL );   /* every incremental key was found in L at load: no root-time L search */

  for( ulong i=0UL; i<n; i++ ) {
    check_acct( accdb, inc, i, ver[ i ] );
    if( !(i&255UL) ) bg( accdb );
  }
  FD_TEST( !fd_accdb_lamports( accdb, inc, (uchar[32]){ 9, 9, 9 } ) );

  /* Keep writing so compaction relocates L records: every record moves
     at least once as its partitions fill with garbage */
  for( ulong s=0UL; s<40UL; s++ ) {
    fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, inc );
    for( ulong k=0UL; k<1500UL; k++ ) {
      ulong i = fd_ulong_hash( s*7919UL+k ) % n;
      ver[ i ]++;
      write_acct( accdb, f, i, ver[ i ] );
      if( !(k&127UL) ) bg( accdb );
    }
    fd_accdb_advance_root( accdb, f );
    for( ulong r=0UL; r<64UL; r++ ) bg( accdb );
    inc = f;
  }
  for( ulong i=0UL; i<n; i++ ) {
    check_acct( accdb, inc, i, ver[ i ] );
    if( !(i&255UL) ) bg( accdb );
  }
  fd_accdb_shmem_metrics_t const * sm = fd_accdb_shmetrics( accdb );
  fd_accdb_shmem_metrics_t const * m  = fd_accdb_shmetrics( accdb );
  FD_LOG_NOTICE(( "snapshot: relocated %lu compactions %lu promoted %lu evicted %lu",
                  sm->accounts_relocated, sm->compactions_completed, m->loc_promoted, m->loc_evicted ));
  FD_TEST( sm->compactions_completed>0UL );
  free( ver );
  teardown( accdb, fd );
}

/* test_snapshot_race: snapin tiles write L without a lock.  T threads
   each load every key at its own slot (slot = thread), in a different
   order, so every key's versions race.  The newest (thread T-1's)
   must win, exactly one version of each key must remain, and the
   per-record results must add up (one LOADED per key; the others are
   REPLACED or IGNORED; lamports conserved). */

#define RACE_T 6UL
static fd_accdb_t * race_accdb[ RACE_T ];
static int          race_fd;
static ulong        race_n;
static ulong        race_cnt[ RACE_T ][ 4 ];
static ulong        race_lam[ RACE_T ][ 2 ];   /* replaced, ignored */
static ulong        race_lam_in[ RACE_T ];     /* lamports written */
static ulong volatile race_go;

static void *
race_thread( void * arg ) {
  ulong t = (ulong)arg;
  while( !race_go ) FD_SPIN_PAUSE();
  for( ulong j0=0UL; j0<race_n; j0+=8UL ) {
    ulong idx[ 8 ], slot[ 8 ], v[ 8 ], cnt=0UL;
    uchar res[ 8 ];
    for( ulong j=j0; j<fd_ulong_min( race_n, j0+8UL ); j++ ) {
      ulong i = ( t&1UL ) ? race_n-1UL-j : ( j*7919UL + t*104729UL )%race_n;   /* distinct orders, may repeat a key within a batch */
      int dup = 0; for( ulong k=0UL; k<cnt; k++ ) dup |= idx[ k ]==i;
      if( dup ) continue;
      idx[ cnt ] = i; slot[ cnt ] = 100UL+t; v[ cnt ] = t; cnt++;
    }
    /* snap_write's buffer is static: serialize the pwrites only */
    uchar         pkb[ 8 ][ 32 ];
    uchar const * pks[ 8 ];
    ulong lam[ 8 ], len[ 8 ], off[ 8 ];
    int   ex[ 8 ];
    ulong tot = 0UL;
    for( ulong k=0UL; k<cnt; k++ ) {
      key_of( idx[ k ], pkb[ k ] ); pks[ k ] = pkb[ k ];
      lam[ k ] = val_lamports( idx[ k ], v[ k ] ); len[ k ] = val_len( idx[ k ], v[ k ] )%300UL;
      ex[ k ] = (int)( idx[ k ]%5UL==0UL );
      tot += sizeof(fd_accdb_disk_meta_t)+len[ k ];
    }
    ulong o = fd_accdb_snapshot_reserve_write( race_accdb[ t ], tot, 0UL );
    uchar buf[ 8UL*(sizeof(fd_accdb_disk_meta_t)+300UL) ];
    ulong bo = 0UL;
    for( ulong k=0UL; k<cnt; k++ ) {
      fd_accdb_disk_meta_t h;
      fd_memcpy( h.pubkey, pks[ k ], 32UL );
      h.size       = FD_ACCDB_DISK_SIZE( len[ k ], ex[ k ] );
      h.generation = FD_ACCDB_DISK_GEN_SNAP( slot[ k ] );
      h.lamports   = lam[ k ];
      fd_memset( h.owner, (int)( idx[ k ]&0xff ), 32UL );
      fd_memcpy( buf+bo, &h, sizeof(h) );
      for( ulong b=0UL; b<len[ k ]; b++ ) buf[ bo+sizeof(h)+b ] = val_byte( idx[ k ], v[ k ], b );
      off[ k ] = o+bo;
      bo += sizeof(h)+len[ k ];
    }
    FD_TEST( pwrite( race_fd, buf, bo, (long)o )==(long)bo );
    ulong ign, rep, lod, repl, ignl;
    FD_TEST( !fd_accdb_snapshot_write_batch( race_accdb[ t ], SENTINEL, cnt, pks, slot, lam, len, ex, off, &ign, &rep, &lod, &repl, &ignl, res ) );
    for( ulong k=0UL; k<cnt; k++ ) { race_cnt[ t ][ res[ k ] & 3U ]++; race_lam_in[ t ] += lam[ k ]; }
    race_lam[ t ][ 0 ] += repl;
    race_lam[ t ][ 1 ] += ignl;
  }
  return NULL;
}

static void
test_snapshot_race( void ) {
  ulong n = 20000UL;
  fd_memset( race_cnt, 0, sizeof(race_cnt) ); fd_memset( race_lam, 0, sizeof(race_lam) ); fd_memset( race_lam_in, 0, sizeof(race_lam_in) );
  race_go = 0UL;
  /* index_cache_max small: almost every key routes to L */
  g_joiner_cnt = RACE_T;
  race_accdb[ 0 ] = setup( &race_fd, 2UL*n, 256UL );
  g_joiner_cnt = 1UL;
  race_n = n;
  for( ulong t=1UL; t<RACE_T; t++ ) {
    void * lmem = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 64UL, FD_ACCDB_JOIN_WRITER ) );
    race_accdb[ t ] = fd_accdb_join( fd_accdb_new( lmem, g_shmem, race_fd, race_fd, 0UL, NULL, NULL, 0UL, FD_ACCDB_JOIN_WRITER ) );
    FD_TEST( race_accdb[ t ] );
  }
  fd_accdb_fork_id_t root = fd_accdb_attach_child( race_accdb[ 0 ], SENTINEL );
  fd_accdb_snapshot_load_begin( race_accdb[ 0 ] );
  pthread_t th[ RACE_T ];
  for( ulong t=0UL; t<RACE_T; t++ ) FD_TEST( !pthread_create( &th[ t ], NULL, race_thread, (void *)t ) );
  race_go = 1UL;
  for( ulong t=0UL; t<RACE_T; t++ ) FD_TEST( !pthread_join( th[ t ], NULL ) );
  fd_accdb_snapshot_load_end( race_accdb[ 0 ] );

  ulong tot[ 4 ] = {0}; ulong repl = 0UL, ignl = 0UL, recs = 0UL;
  for( ulong t=0UL; t<RACE_T; t++ ) {
    for( ulong r=0UL; r<4UL; r++ ) { tot[ r ] += race_cnt[ t ][ r ]; recs += race_cnt[ t ][ r ]; }
    repl += race_lam[ t ][ 0 ]; ignl += race_lam[ t ][ 1 ];
  }
  FD_LOG_NOTICE(( "race: records %lu loaded %lu replaced %lu ignored %lu (other %lu)",
                  recs, tot[ FD_ACCDB_SNAPSHOT_WRITE_LOADED ], tot[ FD_ACCDB_SNAPSHOT_WRITE_REPLACED ],
                  tot[ FD_ACCDB_SNAPSHOT_WRITE_IGNORED ], tot[ 3 ] ));
  /* Every thread loaded every key except within-batch repeats, which
     it skipped; the losers of each key were each either replaced (and
     their lamports counted once) or ignored (counted once). */
  ulong lam_all = 0UL, lam_win = 0UL;
  for( ulong i=0UL; i<n; i++ ) lam_win += val_lamports( i, RACE_T-1UL );
  for( ulong t=0UL; t<RACE_T; t++ ) lam_all += race_lam_in[ t ];
  FD_TEST( tot[ FD_ACCDB_SNAPSHOT_WRITE_LOADED ]==n );
  FD_TEST( repl+ignl==lam_all-lam_win );   /* every losing version counted once */
  FD_TEST( tot[ FD_ACCDB_SNAPSHOT_WRITE_REPLACED ]+tot[ FD_ACCDB_SNAPSHOT_WRITE_IGNORED ]+tot[ FD_ACCDB_SNAPSHOT_WRITE_LOADED ]==recs );

  fd_accdb_t * accdb = race_accdb[ 0 ];
  for( ulong i=0UL; i<n; i++ ) {
    uchar pk[ 32 ]; key_of( i, pk );
    /* thread 5 iterates j -> n-1-j, so it wrote every key: it wins */
    ulong lam = fd_accdb_lamports( accdb, root, pk );
    if( lam!=val_lamports( i, RACE_T-1UL ) ) FD_LOG_ERR(( "key %lu: lamports %lu want %lu", i, lam, val_lamports( i, RACE_T-1UL ) ));
  }
  /* exactly one L entry per key */
  fd_accdb_loc_t loc[1];
  fd_accdb_loc_init( loc, (uchar *)g_shmem + g_shmem->loc_off, g_shmem->loc_bkt_cnt, g_shmem->seed+3UL );
  ulong live = 0UL;
  for( ulong b=0UL; b<loc->bkt_cnt; b++ ) {
    ulong const * bk = fd_accdb_loc_bkt( loc, b );
    for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_SLOTS; l++ ) live += (ulong)( bk[ 1UL+l ]!=FD_ACCDB_LOC_FREE );
  }
  FD_LOG_NOTICE(( "race: L entries %lu, R live %lu, keys %lu", live, g_shmem->acc_live, n ));
  FD_TEST( live==n );   /* every rooted account in L */
  FD_TEST( tot[ FD_ACCDB_SNAPSHOT_WRITE_LOADED ]+tot[ FD_ACCDB_SNAPSHOT_WRITE_REPLACED ] >= n );
  for( ulong t=1UL; t<RACE_T; t++ ) free( race_accdb[ t ] );
  teardown( race_accdb[ 0 ], race_fd );
}

/* test_incr_race: snapin tiles load an incremental into one fork
   without a lock (CAS prepend + walk again, in-place update under a
   slot claim), while the accdb tile runs.  Every key was in the full
   load (slot 100); thread t loads every key at slot 200+t.  The newest
   must win, exactly one version per key on the fork, each record
   counted once, lamports conserved.  With and without L. */

static fd_accdb_t *   incr_bg_accdb;
static ulong volatile incr_bg_stop;
static fd_accdb_fork_id_t incr_fork;

static void *
incr_bg_thread( void * arg ) {
  (void)arg;
  while( !incr_bg_stop ) { int busy = 0; fd_accdb_background( incr_bg_accdb, &busy ); }
  return NULL;
}

static void *
incr_thread( void * arg ) {
  ulong t = (ulong)arg;
  while( !race_go ) FD_SPIN_PAUSE();
  for( ulong j0=0UL; j0<race_n; j0+=8UL ) {
    ulong idx[ 8 ], cnt=0UL;
    for( ulong j=j0; j<fd_ulong_min( race_n, j0+8UL ); j++ ) {
      ulong i = ( t&1UL ) ? race_n-1UL-j : ( j*7919UL + t*104729UL )%race_n;
      int dup = 0; for( ulong k=0UL; k<cnt; k++ ) dup |= idx[ k ]==i;
      if( dup ) continue;
      idx[ cnt++ ] = i;
    }
    uchar         pkb[ 8 ][ 32 ];
    uchar const * pks[ 8 ];
    ulong lam[ 8 ], len[ 8 ], off[ 8 ], slot[ 8 ];
    int   ex[ 8 ];
    uchar res[ 8 ];
    ulong tot = 0UL;
    for( ulong k=0UL; k<cnt; k++ ) {
      key_of( idx[ k ], pkb[ k ] ); pks[ k ] = pkb[ k ];
      lam[ k ] = val_lamports( idx[ k ], 10UL+t ); len[ k ] = val_len( idx[ k ], 10UL+t );
      ex[ k ] = (int)( idx[ k ]%5UL==0UL ); slot[ k ] = 200UL+t;
      tot += sizeof(fd_accdb_disk_meta_t)+len[ k ];
    }
    ulong o = fd_accdb_snapshot_reserve_write( race_accdb[ t ], tot, 0UL );
    uchar * buf = malloc( tot );
    ulong bo = 0UL;
    for( ulong k=0UL; k<cnt; k++ ) {
      fd_accdb_disk_meta_t h;
      fd_memcpy( h.pubkey, pks[ k ], 32UL );
      h.size       = FD_ACCDB_DISK_SIZE( len[ k ], ex[ k ] );
      h.generation = FD_ACCDB_DISK_GEN_SNAP( slot[ k ] );
      h.lamports   = lam[ k ];
      fd_memset( h.owner, (int)( idx[ k ]&0xff ), 32UL );
      fd_memcpy( buf+bo, &h, sizeof(h) );
      for( ulong b=0UL; b<len[ k ]; b++ ) buf[ bo+sizeof(h)+b ] = val_byte( idx[ k ], 10UL+t, b );
      off[ k ] = o+bo;
      bo += sizeof(h)+len[ k ];
    }
    FD_TEST( pwrite( race_fd, buf, bo, (long)o )==(long)bo );
    free( buf );
    ulong ign, rep, lod, repl, ignl;
    FD_TEST( !fd_accdb_snapshot_write_batch( race_accdb[ t ], incr_fork, cnt, pks, slot, lam, len, ex, off, &ign, &rep, &lod, &repl, &ignl, res ) );
    for( ulong k=0UL; k<cnt; k++ ) { race_cnt[ t ][ res[ k ] & 3U ]++; race_lam_in[ t ] += lam[ k ]; }
    race_lam[ t ][ 0 ] += repl;
    race_lam[ t ][ 1 ] += ignl;
  }
  return NULL;
}

static void
test_incr_race( int lowmem ) {
  ulong n = 6000UL;
  fd_memset( race_cnt, 0, sizeof(race_cnt) ); fd_memset( race_lam, 0, sizeof(race_lam) ); fd_memset( race_lam_in, 0, sizeof(race_lam_in) );
  race_go = 0UL; incr_bg_stop = 0UL;
  g_joiner_cnt = RACE_T+1UL;
  race_accdb[ 0 ] = setup( &race_fd, 8UL*n, lowmem ? 4UL*n : 0UL );   /* R holds the incremental's versions */
  g_joiner_cnt = 1UL;
  FD_TEST( !!g_shmem->loc_bkt_cnt==!!lowmem );
  race_n = n;
  for( ulong t=1UL; t<RACE_T; t++ ) {
    void * lmem = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 64UL, FD_ACCDB_JOIN_WRITER ) );
    race_accdb[ t ] = fd_accdb_join( fd_accdb_new( lmem, g_shmem, race_fd, race_fd, 0UL, NULL, NULL, 0UL, FD_ACCDB_JOIN_WRITER ) );
    FD_TEST( race_accdb[ t ] );
  }
  fd_accdb_t * accdb = race_accdb[ 0 ];
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );

  /* Full load: every key at slot 100 */
  fd_accdb_snapshot_load_begin( accdb );
  ulong lam_full = 0UL;
  for( ulong i0=0UL; i0<n; i0+=8UL ) {
    ulong idx[ 8 ], slot[ 8 ], v[ 8 ], cnt=0UL;
    uchar res[ 8 ];
    for( ulong i=i0; i<fd_ulong_min( n, i0+8UL ); i++ ) { idx[ cnt ] = i; slot[ cnt ] = 100UL; v[ cnt ] = 0UL; lam_full += val_lamports( i, 0UL ); cnt++; }
    FD_TEST( !snap_write( accdb, race_fd, SENTINEL, cnt, idx, slot, v, res ) );
  }
  fd_accdb_snapshot_load_end( accdb );

  /* Incremental, raced, with the accdb tile running */
  incr_fork = fd_accdb_attach_child( accdb, root );
  void * bmem = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 64UL, FD_ACCDB_JOIN_COMPACT ) );
  incr_bg_accdb = fd_accdb_join( fd_accdb_new( bmem, g_shmem, race_fd, race_fd, 0UL, NULL, NULL, 0UL, FD_ACCDB_JOIN_COMPACT ) );
  FD_TEST( incr_bg_accdb );
  fd_accdb_snapshot_load_begin( accdb );
  pthread_t bt;
  FD_TEST( !pthread_create( &bt, NULL, incr_bg_thread, NULL ) );
  pthread_t th[ RACE_T ];
  for( ulong t=0UL; t<RACE_T; t++ ) FD_TEST( !pthread_create( &th[ t ], NULL, incr_thread, (void *)t ) );
  race_go = 1UL;
  for( ulong t=0UL; t<RACE_T; t++ ) FD_TEST( !pthread_join( th[ t ], NULL ) );
  incr_bg_stop = 1UL;
  FD_TEST( !pthread_join( bt, NULL ) );
  fd_accdb_snapshot_load_end( accdb );

  ulong tot[ 4 ] = {0}; ulong repl = 0UL, ignl = 0UL, recs = 0UL, lam_all = 0UL, lam_win = 0UL;
  for( ulong t=0UL; t<RACE_T; t++ ) {
    for( ulong r=0UL; r<4UL; r++ ) { tot[ r ] += race_cnt[ t ][ r ]; recs += race_cnt[ t ][ r ]; }
    repl += race_lam[ t ][ 0 ]; ignl += race_lam[ t ][ 1 ]; lam_all += race_lam_in[ t ];
  }
  for( ulong i=0UL; i<n; i++ ) lam_win += val_lamports( i, 10UL+RACE_T-1UL );
  FD_LOG_NOTICE(( "incr race (lowmem %d): records %lu cross %lu replaced %lu ignored %lu loaded %lu",
                  lowmem, recs, tot[ FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS ], tot[ FD_ACCDB_SNAPSHOT_WRITE_REPLACED ],
                  tot[ FD_ACCDB_SNAPSHOT_WRITE_IGNORED ], tot[ FD_ACCDB_SNAPSHOT_WRITE_LOADED ] ));
  FD_TEST( tot[ FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS ]==n );   /* one fork version per key, prepended once */
  FD_TEST( !tot[ FD_ACCDB_SNAPSHOT_WRITE_LOADED ] );
  FD_TEST( repl+ignl==lam_all-lam_win+lam_full );                /* every losing version counted once */

  fd_accdb_advance_root( accdb, incr_fork );
  bg( accdb );
  for( ulong i=0UL; i<n; i++ ) {
    check_acct( accdb, incr_fork, i, 10UL+RACE_T-1UL );
    if( !(i&255UL) ) bg( accdb );
  }
  for( ulong t=1UL; t<RACE_T; t++ ) free( race_accdb[ t ] );
  free( incr_bg_accdb );
  teardown( race_accdb[ 0 ], race_fd );
}

/* test_pd_probe_and_prefix verifies Plan 3's fd_accdb_probe_pd_batch
   and fd_accdb_read_one_prefix under U+L lowmem mode across DISK,
   RESIDENT, unrooted U over rooted L, and upgrade -> root -> evict ->
   re-probe -> re-promote cycles (verifying parent_gen monotonicity and
   prefix capping on L-only DISK records). */

static int
loc_is_disk( int fd, uchar const pk[ 32 ] ) {
  fd_accdb_loc_t loc[1];
  fd_accdb_loc_init( loc, (uchar *)g_shmem + g_shmem->loc_off, g_shmem->loc_bkt_cnt, g_shmem->seed+3UL );
  fd_accdb_loc_key_t k = fd_accdb_loc_key( loc, pk );
  fd_accdb_loc_iter_t it[1];
  for( ulong * s=fd_accdb_loc_iter_init( loc, k, it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) {
    ulong w = FD_VOLATILE_CONST( *s );
    if( w==FD_ACCDB_LOC_FREE || fd_accdb_loc_slot_resident( w ) ) continue;
    uchar disk_pk[ 32 ];
    FD_TEST( pread( fd, disk_pk, 32UL, (long)fd_accdb_loc_slot_off( w ) )==32L );
    if( !memcmp( disk_pk, pk, 32UL ) ) return 1;
  }
  return 0;
}

static void
evict_until_disk( fd_accdb_t * accdb, int fd, fd_accdb_fork_id_t * root, uchar const target_pk[ 32 ], ulong base_id ) {
  /* Churn 200 KiB (class-6) accounts across rooted forks in 32-account
     batches (<10% of R=512 so we never outrun single-threaded bg()) until
     target_pk has been written back and evicted from R back to L DISK. */
  for( ulong s=0UL; s<64UL && !loc_is_disk( fd, target_pk ); s++ ) {
    fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, *root );
    for( ulong k=0UL; k<32UL; k++ ) {
      uchar pk[ 32 ]; key_of( base_id + s*32UL + k, pk );
      uchar const * pks[1] = { pk }; int wr[1] = { 1 }; fd_acc_t acc[1] = {0};
      fd_accdb_acquire( accdb, f, 1UL, pks, wr, acc );
      acc[0].lamports = 500UL + s*32UL + k; acc[0].data_len = 200000UL; acc[0].commit = 1;
      fd_memset( acc[0].owner, 0x55, 32UL );
      fd_memset( acc[0].data,  0x44, 200000UL );
      fd_accdb_release( accdb, 1UL, acc );
    }
    fd_accdb_advance_root( accdb, f );
    for( ulong r=0UL; r<8UL; r++ ) bg( accdb );
    *root = f;
  }
  FD_TEST( loc_is_disk( fd, target_pk ) );
}

static void
test_pd_probe_and_prefix( void ) {
  int fd;
  /* Small R (512 accmetas) with large L so eviction triggers easily. */
  fd_accdb_t * accdb = setup( &fd, 16384UL, 512UL );
  FD_TEST( g_shmem->loc_bkt_cnt );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );

  /* 1. Snapshot-load a 200 KiB ProgramData directly into L as DISK. */
  fd_pubkey_t pk_pd = { .ul = { 0xCAFE0001UL, 0xCAFE0002UL, 0xCAFE0003UL, 0xCAFE0004UL } };
  uchar own[ 32 ]; fd_memset( own, 0x77, 32UL );
  {
    ulong const len0 = 200000UL;
    ulong const tot  = sizeof(fd_accdb_disk_meta_t) + len0;
    ulong off = fd_accdb_snapshot_reserve_write( accdb, tot, 0UL );
    uchar * rec = malloc( tot ); FD_TEST( rec );
    fd_accdb_disk_meta_t h;
    fd_memcpy( h.pubkey, pk_pd.uc, 32UL );
    h.size       = FD_ACCDB_DISK_SIZE( len0, 0 );
    h.generation = FD_ACCDB_DISK_GEN_SNAP( 50UL );
    h.lamports   = 9000UL;
    fd_memcpy( h.owner, own, 32UL );
    fd_memcpy( rec, &h, sizeof(h) );
    fd_memset( rec+sizeof(h), 0x11, len0 );
    FD_TEST( pwrite( fd, rec, tot, (long)off )==(long)tot );
    free( rec );

    uchar const * pks[1] = { pk_pd.uc };
    ulong sl[1] = { 50UL }, lm[1] = { 9000UL }, ln[1] = { len0 }, fo[1] = { off };
    int   ex[1] = { 0 };
    uchar rs[1] = { 0 };
    ulong ign, rep, lod, repl, ignl;
    fd_accdb_snapshot_load_begin( accdb );
    FD_TEST( !fd_accdb_snapshot_write_batch( accdb, SENTINEL, 1UL, pks, sl, lm, ln, ex, fo, &ign, &rep, &lod, &repl, &ignl, rs ) );
    fd_accdb_snapshot_load_end( accdb );
    FD_TEST( lod==1UL );
  }
  FD_TEST( loc_is_disk( fd, pk_pd.uc ) );

  /* Probe while DISK in L, and verify read_one_prefix caps to 45 B. */
  fd_accdb_fork_id_t c1 = fd_accdb_attach_child( accdb, root );
  fd_accdb_pd_meta_t pm[1];
  fd_accdb_probe_pd_batch( accdb, c1, root, 1UL, &pk_pd, pm );
  FD_TEST( pm[0].cur_live && !pm[0].pd_write && pm[0].cur_len==200000U && pm[0].parent_live && pm[0].parent_gen==0U );

  {
    ulong lam = 0UL, full_len = 0UL; int exe = 0;
    uchar ro[ 32 ] = {0}, pfx[ 64 ];
    fd_memset( pfx, 0xCC, sizeof(pfx) );
    int rc = fd_accdb_read_one_prefix( accdb, root, pk_pd.uc, &lam, &exe, ro, pfx, 45UL, &full_len );
    FD_TEST( rc==FD_ACCDB_READ_ONE_NOCACHE_DISK && lam==9000UL && full_len==200000UL );
    FD_TEST( !memcmp( ro, own, 32UL ) );
    for( ulong k=0UL; k<45UL; k++ ) FD_TEST( pfx[ k ]==0x11 );
    for( ulong k=45UL; k<sizeof(pfx); k++ ) FD_TEST( pfx[ k ]==0xCC );
  }

  /* 2. Upgrade pk_pd on unrooted c1 with pd_write=1 (U over L DISK). */
  {
    uchar const * pks[1] = { pk_pd.uc }; int wr[1] = { 1 }; fd_acc_t acc[1] = {0};
    fd_accdb_acquire( accdb, c1, 1UL, pks, wr, acc );
    acc[0].lamports = 9500UL; acc[0].data_len = 210000UL; acc[0].pd_write = 1; acc[0].commit = 1;
    fd_memcpy( acc[0].owner, own, 32UL );
    fd_memset( acc[0].data, 0x22, 210000UL );
    fd_accdb_release( accdb, 1UL, acc );
  }
  fd_accdb_probe_pd_batch( accdb, c1, root, 1UL, &pk_pd, pm );
  FD_TEST( pm[0].cur_live && pm[0].pd_write && pm[0].cur_len==210000U && pm[0].parent_live && pm[0].parent_gen==0U );

  /* Root c1, advance, evict pk_pd back to L DISK, verify parent_gen persists! */
  fd_accdb_advance_root( accdb, c1 );
  bg( accdb );
  fd_accdb_fork_id_t c2 = fd_accdb_attach_child( accdb, c1 );
  fd_accdb_probe_pd_batch( accdb, c2, c1, 1UL, &pk_pd, pm );
  uint gen1 = pm[0].parent_gen;
  FD_TEST( pm[0].cur_live && !pm[0].pd_write && pm[0].cur_len==210000U && pm[0].parent_live && gen1>0U );

  root = c2;
  fd_accdb_advance_root( accdb, root );
  bg( accdb );
  evict_until_disk( accdb, fd, &root, pk_pd.uc, 100000UL );

  /* Re-probe while DISK: parent_gen MUST equal gen1 (not 0!). */
  fd_accdb_fork_id_t c3 = fd_accdb_attach_child( accdb, root );
  fd_accdb_probe_pd_batch( accdb, c3, root, 1UL, &pk_pd, pm );
  FD_TEST( pm[0].cur_live && !pm[0].pd_write && pm[0].cur_len==210000U && pm[0].parent_live && pm[0].parent_gen==gen1 );

  /* Prefix read on evicted L DISK record. */
  {
    ulong lam = 0UL, full_len = 0UL; int exe = 0;
    uchar ro[ 32 ] = {0}, pfx[ 64 ];
    fd_memset( pfx, 0xCC, sizeof(pfx) );
    int rc = fd_accdb_read_one_prefix( accdb, root, pk_pd.uc, &lam, &exe, ro, pfx, 45UL, &full_len );
    FD_TEST( rc==FD_ACCDB_READ_ONE_NOCACHE_DISK && lam==9500UL && full_len==210000UL );
    for( ulong k=0UL; k<45UL; k++ ) FD_TEST( pfx[ k ]==0x22 );
    for( ulong k=45UL; k<sizeof(pfx); k++ ) FD_TEST( pfx[ k ]==0xCC );
  }

  /* Promote back to RESIDENT and re-probe: parent_gen MUST STILL equal gen1! */
  {
    fd_acc_t warm = fd_accdb_read_one( accdb, root, pk_pd.uc );
    FD_TEST( warm.lamports==9500UL && warm.data_len==210000UL );
    fd_accdb_unread_one( accdb, &warm );
  }
  FD_TEST( !loc_is_disk( fd, pk_pd.uc ) );
  fd_accdb_probe_pd_batch( accdb, c3, root, 1UL, &pk_pd, pm );
  FD_TEST( pm[0].cur_live && !pm[0].pd_write && pm[0].cur_len==210000U && pm[0].parent_live && pm[0].parent_gen==gen1 );

  /* 3. Second upgrade -> root -> evict -> re-probe -> re-promote: gen2 > gen1. */
  {
    uchar const * pks[1] = { pk_pd.uc }; int wr[1] = { 1 }; fd_acc_t acc[1] = {0};
    fd_accdb_acquire( accdb, c3, 1UL, pks, wr, acc );
    acc[0].lamports = 9800UL; acc[0].data_len = 220000UL; acc[0].pd_write = 1; acc[0].commit = 1;
    fd_memcpy( acc[0].owner, own, 32UL );
    fd_memset( acc[0].data, 0x33, 220000UL );
    fd_accdb_release( accdb, 1UL, acc );
  }
  fd_accdb_advance_root( accdb, c3 );
  bg( accdb );
  root = c3;
  evict_until_disk( accdb, fd, &root, pk_pd.uc, 200000UL );

  fd_accdb_fork_id_t c4 = fd_accdb_attach_child( accdb, root );
  fd_accdb_probe_pd_batch( accdb, c4, root, 1UL, &pk_pd, pm );
  uint gen2 = pm[0].parent_gen;
  FD_TEST( pm[0].cur_live && !pm[0].pd_write && pm[0].cur_len==220000U && pm[0].parent_live && gen2>gen1 );

  /* 4. Unrooted close tombstone over L DISK parent, then root close. */
  {
    uchar const * pks[1] = { pk_pd.uc }; int wr[1] = { 1 }; fd_acc_t acc[1] = {0};
    fd_accdb_acquire( accdb, c4, 1UL, pks, wr, acc );
    acc[0].lamports = 0UL; acc[0].data_len = 0UL; acc[0].pd_write = 1; acc[0].commit = 1;
    fd_accdb_release( accdb, 1UL, acc );
  }
  fd_accdb_probe_pd_batch( accdb, c4, root, 1UL, &pk_pd, pm );
  FD_TEST( !pm[0].cur_live && pm[0].pd_write && pm[0].cur_len==0U && pm[0].parent_live && pm[0].parent_gen==gen2 );

  fd_accdb_advance_root( accdb, c4 );
  bg( accdb );
  fd_accdb_fork_id_t c5 = fd_accdb_attach_child( accdb, c4 );
  fd_accdb_probe_pd_batch( accdb, c5, c4, 1UL, &pk_pd, pm );
  FD_TEST( !pm[0].cur_live && !pm[0].pd_write && pm[0].cur_len==0U && !pm[0].parent_live && pm[0].parent_gen==0U );

  FD_LOG_NOTICE(( "pd probe & prefix (U+L): gen0=0 -> gen1=%u -> gen2=%u -> closed ok", gen1, gen2 ));
  teardown( accdb, fd );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_churn();
  test_snapshot();
  test_snapshot_race();
  test_incr_race( 1 );
  test_incr_race( 0 );
  test_pd_probe_and_prefix();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
