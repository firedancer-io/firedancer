#include "../../util/fd_util.h"
#include "fd_gui_store.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>

/* DBs for the test. */
#define DB_ENT8  (0UL)  /* entity, 8-byte key  (key + payload)          */
#define DB_ENT16 (1UL)  /* entity, 16-byte key ((slot,bank_seq)+payload) */
#define DB_ENTBIG (2UL) /* entity, 8-byte key, 256-byte value           */
#define DB_TS    (3UL)  /* time-series, 8-byte val                      */
#define DB_CNT   (4UL)
#define TEST_SEED (0x0123456789abcdefUL)

struct ent8_val  { ulong key;                  ulong payload; };
struct ent16_val { ulong slot; ulong bank_seq; ulong payload; };
typedef struct ent8_val  ent8_val_t;
typedef struct ent16_val ent16_val_t;

struct ts_val { long ts; ulong seq; };
typedef struct ts_val ts_val_t;

static ulong
ent_key_hash( void const * key ) {
  return fd_ulong_hash( ((ulong const *)key)[ 0 ] );
}

static int
ent8_key_cmp( void const * a, void const * b ) {
  ulong ka = ((ulong const *)a)[ 0 ];
  ulong kb = ((ulong const *)b)[ 0 ];
  if( ka<kb ) return -1;
  if( ka>kb ) return  1;
  return 0;
}

static int
ent16_key_cmp( void const * a, void const * b ) {
  ulong const * ka = a;
  ulong const * kb = b;
  if( ka[ 0 ]<kb[ 0 ] ) return -1;
  if( ka[ 0 ]>kb[ 0 ] ) return  1;
  if( ka[ 1 ]==ULONG_MAX || kb[ 1 ]==ULONG_MAX ) return 0;
  if( ka[ 1 ]<kb[ 1 ] ) return -1;
  if( ka[ 1 ]>kb[ 1 ] ) return  1;
  return 0;
}

static fd_gui_store_desc_t const descs[] = {
  { .name="ent8",  .kind=FD_GUI_STORE_KIND_KV, .key_off=0UL, .key_sz=8UL,  .key_hash=ent_key_hash, .key_cmp=ent8_key_cmp,  .val_sz=sizeof(ent8_val_t),  .val_align=8UL, .max_records=1UL<<20, .base_regions=2UL },
  { .name="ent16", .kind=FD_GUI_STORE_KIND_KV, .key_off=0UL, .key_sz=16UL, .key_hash=ent_key_hash, .key_cmp=ent16_key_cmp, .val_sz=sizeof(ent16_val_t), .val_align=8UL, .max_records=1UL<<20, .base_regions=2UL },
  { .name="entbig",.kind=FD_GUI_STORE_KIND_KV, .key_off=0UL, .key_sz=8UL,  .key_hash=ent_key_hash, .key_cmp=ent8_key_cmp,  .val_sz=256UL,              .val_align=8UL, .max_records=1UL<<20, .base_regions=2UL },
  { .name="ts",    .kind=FD_GUI_STORE_KIND_TS,                                                                             .val_sz=sizeof(ts_val_t),   .val_align=8UL, .ts_off=0UL, .granularity=1UL, .base_regions=2UL },
};

static char *
mk_path( char * buf, ulong buf_sz ) {
  fd_cstr_printf_check( buf, buf_sz, NULL, "/tmp/fd_gui_store_test.%i", (int)getpid() );
  return buf;
}

/* test helpers: allocate the store's workspace region with the C heap (the
   gui tile uses its tile workspace; the unit test just needs aligned
   memory) and wrap new/join + delete/free. */
static fd_gui_store_t *
db_open( char const * path, ulong size ) {
  ulong fp = fd_gui_store_footprint( size, DB_CNT, descs );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_ulong_align_up( fp, fd_gui_store_align() ) );
  FD_TEST( mem );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, DB_CNT, TEST_SEED, descs ) );
  FD_TEST( db );
  return db;
}
static void
db_close( fd_gui_store_t * db ) {
  void * mem = fd_gui_store_delete( fd_gui_store_leave( db ) );
  free( mem );
}

/* cleanup removes the store's backing file so the test leaves nothing on
   disk.  The store is a single mmap'd file at `path` (no lock file, no
   directory). */
static void
cleanup( char const * path ) {
  if( FD_UNLIKELY( unlink( path ) && errno!=ENOENT ) ) FD_LOG_WARNING(( "failed to clean up %s", path ));
}

/* ent8_put upserts an ENT8 record (key + payload).  The store seeds the key
   into the value on insert; we (re)write it explicitly too and fill the
   payload through the returned pointer.  Returns the fd_gui_store_kv_get_or_create
   status. */
static int
ent8_put( fd_gui_store_t * db, ulong key, ulong payload ) {
  void * dst = NULL;
  int rc = fd_gui_store_kv_get_or_create( db, DB_ENT8, &key, &dst );
  if( FD_LIKELY( rc==FD_GUI_STORE_SUCCESS ) ) {
    ent8_val_t * v = dst;
    v->key = key; v->payload = payload;
  }
  return rc;
}

/* ent16_put upserts an ENT16 record ((slot,bank_seq) + payload). */
static int
ent16_put( fd_gui_store_t * db, ulong slot, ulong bank_seq, ulong payload ) {
  ulong key[ 2 ] = { slot, bank_seq };
  void * dst = NULL;
  int rc = fd_gui_store_kv_get_or_create( db, DB_ENT16, key, &dst );
  if( FD_LIKELY( rc==FD_GUI_STORE_SUCCESS ) ) {
    ent16_val_t * v = dst;
    v->slot = slot; v->bank_seq = bank_seq; v->payload = payload;
  }
  return rc;
}

/* entbig_put upserts an ENTBIG record: 8-byte key followed by a 248-byte
   payload filled with `fill`. */
static int
entbig_put( fd_gui_store_t * db, ulong key, uchar fill ) {
  void * dst = NULL;
  int rc = fd_gui_store_kv_get_or_create( db, DB_ENTBIG, &key, &dst );
  if( FD_LIKELY( rc==FD_GUI_STORE_SUCCESS ) ) {
    uchar * b = dst;
    memcpy( b, &key, sizeof(ulong) );
    memset( b+sizeof(ulong), (int)fill, 256UL-sizeof(ulong) );
  }
  return rc;
}

/* ---- entity DB tests -------------------------------------------------- */

static void
test_entity_open_wipe( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );

  fd_gui_store_t * db = db_open( path, 1UL<<30 );
  FD_TEST( fd_gui_store_cnt( db )==DB_CNT );

  ulong k = 7UL;
  FD_TEST( ent8_put( db, k, 42UL )==FD_GUI_STORE_SUCCESS );

  ent8_val_t const * got = fd_gui_store_kv_get( db, DB_ENT8, &k );
  FD_TEST( got && got->key==7UL && got->payload==42UL );
  db_close( db );

  /* reopen: the store is wiped on open (see fd_gui_store_new) */
  db = db_open( path, 1UL<<30 );
  FD_TEST( fd_gui_store_kv_get( db, DB_ENT8, &k )==NULL );
  db_close( db );

  cleanup( path );
  FD_LOG_NOTICE(( "test_entity_open_wipe: ok" ));
}

static void
test_entity_upsert_get( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  /* upsert several times; a later upsert of the same key modifies in
     place (last writer wins) */
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    for( ulong i=0UL; i<8UL; i++ ) {
      FD_TEST( ent8_put( db, i, pass*100UL + i )==FD_GUI_STORE_SUCCESS );
    }
  }
  for( ulong i=0UL; i<8UL; i++ ) {
    ent8_val_t const * got = fd_gui_store_kv_get( db, DB_ENT8, &i );
    FD_TEST( got && got->key==i && got->payload==100UL+i );
  }

  /* missing key */
  ulong k99 = 99UL;
  FD_TEST( fd_gui_store_kv_get( db, DB_ENT8, &k99 )==NULL );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_entity_upsert_get: ok" ));
}

static void
test_entity_get_any( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  /* two-ulong keys (slot, bank_seq); insert (5,2),(5,7),(9,0) */
  FD_TEST( ent16_put( db, 5UL, 2UL, 1000UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 5UL, 7UL, 1001UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 9UL, 0UL, 1002UL )==FD_GUI_STORE_SUCCESS );

  /* get_any for slot 5 (wildcard bank_seq) -> lowest bank_seq (5,2) -> payload 1000 */
  ulong key5[2] = { 5UL, ULONG_MAX };
  ent16_val_t const * got = fd_gui_store_kv_get_any( db, DB_ENT16, key5 );
  FD_TEST( got && got->slot==5UL && got->bank_seq==2UL && got->payload==1000UL );

  /* slot with no match */
  ulong key7[2] = { 7UL, ULONG_MAX };
  FD_TEST( fd_gui_store_kv_get_any( db, DB_ENT16, key7 )==NULL );

  /* exact get must disambiguate the two slot-5 records (same bucket,
     different bank_seq) by matching the full (slot,bank_seq) key. */
  ulong k52[2] = { 5UL, 2UL };
  ulong k57[2] = { 5UL, 7UL };
  ent16_val_t const * g52 = fd_gui_store_kv_get( db, DB_ENT16, k52 );
  ent16_val_t const * g57 = fd_gui_store_kv_get( db, DB_ENT16, k57 );
  FD_TEST( g52 && g52->payload==1000UL );
  FD_TEST( g57 && g57->payload==1001UL );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_entity_get_any: ok" ));
}

static void
test_entity_iter( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  /* Three forks of slot 5 (out of bank_seq order on insert) plus a slot 9. */
  FD_TEST( ent16_put( db, 5UL, 7UL, 2000UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 5UL, 2UL, 2001UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 5UL, 4UL, 2002UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 9UL, 0UL, 2003UL )==FD_GUI_STORE_SUCCESS );

  /* Iterate slot 5 (wildcard bank_seq) -> ascending bank_seq: (5,2)=2001,
     (5,4)=2002, (5,7)=2000. */
  ulong key5[2] = { 5UL, ULONG_MAX };
  fd_gui_store_kv_iter_t it[ 1 ];
  fd_gui_store_kv_iter_begin( db, it, DB_ENT16, key5 );

  ulong exp_seq[3] = { 2UL, 4UL, 7UL };
  ulong exp_val[3] = { 2001UL, 2002UL, 2000UL };
  ulong n = 0UL;
  for( ; !fd_gui_store_kv_iter_done( it ); fd_gui_store_kv_iter_next( it ) ) {
    FD_TEST( n<3UL );
    ent16_val_t const * rec = it->rec;
    FD_TEST( it->key_sz==2UL*sizeof(ulong) && it->val_sz==sizeof(ent16_val_t) );
    FD_TEST( rec->slot==5UL && rec->bank_seq==exp_seq[n] );
    FD_TEST( rec->payload==exp_val[n] );
    n++;
  }
  FD_TEST( n==3UL );

  /* iter_begin == get_any for the first element. */
  fd_gui_store_kv_iter_begin( db, it, DB_ENT16, key5 );
  FD_TEST( !fd_gui_store_kv_iter_done( it ) );
  FD_TEST( ((ent16_val_t const *)it->rec)->payload==2001UL );

  /* slot with no records -> done immediately. */
  ulong key7[2] = { 7UL, ULONG_MAX };
  fd_gui_store_kv_iter_begin( db, it, DB_ENT16, key7 );
  FD_TEST( fd_gui_store_kv_iter_done( it ) );
  FD_TEST( !fd_gui_store_kv_iter_next( it ) );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_entity_iter: ok" ));
}

static void
test_entity_evict( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  /* (slot, bank_seq) keys for slots 0..9, bank_seq 0 */
  for( ulong i=0UL; i<10UL; i++ ) {
    FD_TEST( ent16_put( db, i, 0UL, i )==FD_GUI_STORE_SUCCESS );
  }

  /* evict every key < (7, 0): removes slots 0..6 */
  ulong hi[2] = { 7UL, 0UL };
  ulong budget = 100UL; int drained = 0;
  FD_TEST( fd_gui_store_kv_evict( db, DB_ENT16, hi, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained==1 && budget==93UL ); /* 7 reclaimed */

  /* survivors: slots 7,8,9 */
  for( ulong i=0UL; i<10UL; i++ ) {
    ulong k[2] = { i, 0UL };
    ent16_val_t const * got = fd_gui_store_kv_get( db, DB_ENT16, k );
    if( i<7UL ) FD_TEST( got==NULL );
    else        FD_TEST( got && got->payload==i );
  }

  /* bounded budget: evicting the remaining with budget 1 stops early */
  ulong hiall[2] = { 100UL, 0UL };
  budget = 1UL; drained = 1;
  FD_TEST( fd_gui_store_kv_evict( db, DB_ENT16, hiall, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained==0 && budget==0UL );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_entity_evict: ok" ));
}

/* ---- footprint tests -------------------------------------------------- */

static void
test_kv_index_footprint( void ) {
  fd_gui_store_desc_t const kv_desc = {
    .name        = "kv",
    .kind        = FD_GUI_STORE_KIND_KV,
    .key_off     = 0UL,
    .key_sz      = sizeof(ulong),
    .key_hash    = ent_key_hash,
    .key_cmp     = ent8_key_cmp,
    .val_sz      = sizeof(ent8_val_t),
    .val_align   = alignof(ent8_val_t),
    .max_records = 1UL<<20,
    .base_regions = 2UL,
  };
  ulong fp = fd_gui_store_footprint( 512UL<<20, 1UL, &kv_desc );
  FD_TEST( fp && fp<(4UL<<20) ); /* 21-bit packed links + chains */

  fd_gui_store_desc_t big = kv_desc;
  big.max_records = UINT_MAX;
  FD_TEST( !fd_gui_store_footprint( 512UL<<20, 1UL, &big ) );

  FD_LOG_NOTICE(( "test_kv_index_footprint: ok" ));
}

/* ---- time-series DB tests --------------------------------------------- */

static void
test_ts_index_footprint( void ) {
  fd_gui_store_desc_t const ts_desc = {
    .name        = "ts",
    .kind        = FD_GUI_STORE_KIND_TS,
    .val_sz      = sizeof(ts_val_t),
    .val_align   = alignof(ts_val_t),
    .ts_off      = 0UL,
    .granularity = 1UL,
    .base_regions = 2UL,
  };
  ulong ts_fp = fd_gui_store_footprint( 512UL<<20, 1UL, &ts_desc );
  FD_TEST( ts_fp && ts_fp<(1UL<<20) );

  fd_gui_store_desc_t const mixed_descs[] = {
    ts_desc,
    { .name="kv", .kind=FD_GUI_STORE_KIND_KV, .key_off=0UL, .key_sz=8UL, .key_hash=ent_key_hash, .key_cmp=ent8_key_cmp, .val_sz=sizeof(ent8_val_t), .val_align=alignof(ent8_val_t), .max_records=1UL, .base_regions=2UL },
  };
  ulong mixed_fp = fd_gui_store_footprint( 512UL<<20, 2UL, mixed_descs );
  FD_TEST( mixed_fp && mixed_fp-ts_fp<(1UL<<20) );

  fd_gui_store_desc_t const kv_desc = mixed_descs[ 1 ];
  ulong kv_fp = fd_gui_store_footprint( 512UL<<20, 1UL, &kv_desc );
  FD_TEST( kv_fp && kv_fp<(1UL<<20) );
  char path[ 128 ]; mk_path( path, sizeof(path) );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_ulong_align_up( kv_fp, fd_gui_store_align() ) );
  FD_TEST( mem );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, 512UL<<20, 1UL, TEST_SEED, &kv_desc ) );
  FD_TEST( db );
  db_close( db );
  cleanup( path );

  FD_LOG_NOTICE(( "test_ts_index_footprint: ok" ));
}

static void
test_ts_append_scan( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  /* append 3 records to window 1, 2 to window 2, 1 to window 5 */
  ulong seq = 0UL;
  for( ulong w=1UL; w<=5UL; w++ ) {
    ulong n = (w==1UL) ? 3UL : (w==2UL) ? 2UL : (w==5UL) ? 1UL : 0UL;
    for( ulong i=0UL; i<n; i++ ) {
      ts_val_t v = { .ts = (long)w, .seq = seq++ };
      FD_TEST( fd_gui_store_ts_append( db, DB_TS, &v )==FD_GUI_STORE_SUCCESS );
    }
  }

  /* full scan [0, ULONG_MAX]: 6 records, window-nondecreasing, insertion
     order within a window */
  fd_gui_store_ts_iter_t it[ 1 ];
  fd_gui_store_ts_scan_begin( db, it, DB_TS, 0UL, ULONG_MAX, NULL, NULL );
  ulong cnt = 0UL; ulong prev_window = 0UL; ulong expect_val = 0UL;
  while( !fd_gui_store_ts_scan_done( it ) ) {
    FD_TEST( it->window>=prev_window ); prev_window = it->window;
    FD_TEST( ((ts_val_t const *)it->rec)->seq==expect_val ); expect_val++;
    cnt++;
    fd_gui_store_ts_scan_next( it );
  }
  fd_gui_store_ts_scan_end( it );
  FD_TEST( cnt==6UL );

  /* windowed scan [2,2]: only the 2 records in window 2 (values 3,4) */
  fd_gui_store_ts_scan_begin( db, it, DB_TS, 2UL, 2UL, NULL, NULL );
  cnt = 0UL;
  while( !fd_gui_store_ts_scan_done( it ) ) {
    FD_TEST( it->window==2UL );
    cnt++;
    fd_gui_store_ts_scan_next( it );
  }
  fd_gui_store_ts_scan_end( it );
  FD_TEST( cnt==2UL );

  ulong low_window = 7UL;
  ts_val_t low = { .ts = (long)low_window, .seq = seq++ };
  FD_TEST( fd_gui_store_ts_append( db, DB_TS, &low )==FD_GUI_STORE_SUCCESS );
  ulong high_window = (1UL<<32) + low_window;
  ts_val_t high = { .ts = (long)high_window, .seq = seq++ };
  FD_TEST( fd_gui_store_ts_append( db, DB_TS, &high )==FD_GUI_STORE_SUCCESS );
  fd_gui_store_ts_scan_begin( db, it, DB_TS, high_window, high_window, NULL, NULL );
  FD_TEST( !fd_gui_store_ts_scan_done( it ) );
  FD_TEST( it->window==high_window && ((ts_val_t const *)it->rec)->seq==high.seq );
  fd_gui_store_ts_scan_next( it );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );
  fd_gui_store_ts_scan_begin( db, it, DB_TS, low_window, low_window, NULL, NULL );
  FD_TEST( !fd_gui_store_ts_scan_done( it ) );
  FD_TEST( it->window==low_window && ((ts_val_t const *)it->rec)->seq==low.seq );
  fd_gui_store_ts_scan_next( it );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );
  fd_gui_store_ts_scan_begin( db, it, DB_TS, low_window+1UL, ULONG_MAX, NULL, NULL );
  FD_TEST( !fd_gui_store_ts_scan_done( it ) );
  FD_TEST( it->window==high_window && ((ts_val_t const *)it->rec)->seq==high.seq );
  fd_gui_store_ts_scan_next( it );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );
  fd_gui_store_ts_scan_begin( db, it, DB_TS, high_window, low_window, NULL, NULL );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );

  void * slot = NULL;
  /* Appends must be in nondecreasing timestamp order. */
  ulong appends_before = fd_gui_store_metrics( db )->ts_appends[ DB_TS ];
  ts_val_t regressed = { .ts = (long)(high_window-1UL), .seq = seq };
  FD_TEST( fd_gui_store_ts_append( db, DB_TS, &regressed )==FD_GUI_STORE_ERR );
  FD_TEST( fd_gui_store_ts_emplace( db, DB_TS, (long)(high_window-1UL), &slot )==FD_GUI_STORE_ERR );
  FD_TEST( fd_gui_store_metrics( db )->ts_appends[ DB_TS ]==appends_before );
  fd_gui_store_ts_scan_begin( db, it, DB_TS, high_window-1UL, high_window-1UL, NULL, NULL );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );
  ts_val_t same = { .ts = (long)high_window, .seq = seq++ };
  FD_TEST( fd_gui_store_ts_append( db, DB_TS, &same )==FD_GUI_STORE_SUCCESS );
  fd_gui_store_ts_scan_begin( db, it, DB_TS, high_window, high_window, NULL, NULL );
  FD_TEST( ((ts_val_t const *)it->rec)->seq==high.seq );
  fd_gui_store_ts_scan_next( it );
  FD_TEST( ((ts_val_t const *)it->rec)->seq==same.seq );
  fd_gui_store_ts_scan_next( it );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );

  /* In-place appends are indexed by the given timestamp and hold the
     caller's bytes. */
  ulong emplace_window = high_window+1UL;
  FD_TEST( fd_gui_store_ts_emplace( db, DB_TS, (long)emplace_window, &slot )==FD_GUI_STORE_SUCCESS );
  FD_TEST( slot && ((ts_val_t *)slot)->ts==(long)emplace_window );
  ((ts_val_t *)slot)->seq = seq;
  fd_gui_store_ts_scan_begin( db, it, DB_TS, emplace_window, emplace_window, NULL, NULL );
  FD_TEST( !fd_gui_store_ts_scan_done( it ) );
  FD_TEST( it->rec==slot && ((ts_val_t const *)it->rec)->seq==seq );
  fd_gui_store_ts_scan_next( it );
  FD_TEST( fd_gui_store_ts_scan_done( it ) );
  fd_gui_store_ts_scan_end( it );
  FD_TEST( fd_gui_store_ts_emplace( db, DB_ENT8, 0L, &slot )==FD_GUI_STORE_ERR );

  ulong budget = ULONG_MAX;
  int drained = 0;
  FD_TEST( fd_gui_store_ts_evict( db, DB_TS, ULONG_MAX, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_ts_append_scan: ok" ));
}

static void
test_ts_live_timestamp_bounds( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  long first_ts;
  long last_ts;
  FD_TEST( !fd_gui_store_ts_live_timestamp_bounds( db, DB_TS, &first_ts, &last_ts ) );
  FD_TEST( !fd_gui_store_ts_live_timestamp_bounds( db, DB_ENT8, &first_ts, &last_ts ) );
  FD_TEST( !fd_gui_store_ts_live_timestamp_bounds( db, DB_CNT, &first_ts, &last_ts ) );

  ts_val_t values[] = {
    { .ts=10L, .seq=0UL },
    { .ts=15L, .seq=1UL },
    { .ts=20L, .seq=2UL },
  };
  for( ulong i=0UL; i<3UL; i++ ) FD_TEST( fd_gui_store_ts_append( db, DB_TS, &values[ i ] )==FD_GUI_STORE_SUCCESS );

  fd_gui_store_metrics_t const * metrics = fd_gui_store_metrics( db );
  ulong reads_before       = metrics->ts_reads       [ DB_TS ];
  ulong records_before     = metrics->ts_read_records[ DB_TS ];
  FD_TEST( fd_gui_store_ts_live_timestamp_bounds( db, DB_TS, &first_ts, &last_ts ) );
  FD_TEST( first_ts==10L && last_ts==20L );
  FD_TEST( metrics->ts_reads       [ DB_TS ]==reads_before   );
  FD_TEST( metrics->ts_read_records[ DB_TS ]==records_before );

  ulong budget = 3UL;
  int drained = 0;
  FD_TEST( fd_gui_store_ts_evict( db, DB_TS, ULONG_MAX, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained && !budget );
  FD_TEST( !fd_gui_store_ts_live_timestamp_bounds( db, DB_TS, &first_ts, &last_ts ) );

  for( long ts=30L; ts<=32L; ts++ ) {
    ts_val_t value = { .ts=ts, .seq=(ulong)ts };
    FD_TEST( fd_gui_store_ts_append( db, DB_TS, &value )==FD_GUI_STORE_SUCCESS );
  }
  budget = 1UL;
  drained = 1;
  FD_TEST( fd_gui_store_ts_evict( db, DB_TS, 32UL, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( !drained && !budget );
  FD_TEST( fd_gui_store_ts_live_timestamp_bounds( db, DB_TS, &first_ts, &last_ts ) );
  FD_TEST( first_ts==31L && last_ts==32L );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_ts_live_timestamp_bounds: ok" ));
}

static void
test_ts_live_timestamp_bounds_wrap( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_desc_t const desc = {
    .name        = "ts",
    .kind        = FD_GUI_STORE_KIND_TS,
    .val_sz      = FD_GUI_STORE_REGION_SZ/2UL,
    .val_align   = alignof(long),
    .ts_off      = 0UL,
    .granularity = 1UL,
    .base_regions = 2UL,
  };
  ulong size = fd_gui_store_min_size( 1UL, &desc );
  ulong fp = fd_gui_store_footprint( size, 1UL, &desc );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_ulong_align_up( fp, fd_gui_store_align() ) );
  FD_TEST( mem );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, 1UL, TEST_SEED, &desc ) );
  FD_TEST( db );

  void * rec = aligned_alloc( alignof(long), desc.val_sz );
  FD_TEST( rec );
  memset( rec, 0, desc.val_sz );
  for( long ts=0L; ts<4L; ts++ ) {
    *(long *)rec = ts;
    FD_TEST( fd_gui_store_ts_append( db, 0UL, rec )==FD_GUI_STORE_SUCCESS );
  }

  long first_ts;
  long last_ts;
  FD_TEST( fd_gui_store_ts_live_timestamp_bounds( db, 0UL, &first_ts, &last_ts ) );
  FD_TEST( first_ts==0L && last_ts==3L );

  ulong budget = ULONG_MAX;
  int drained = 0;
  FD_TEST( fd_gui_store_ts_evict( db, 0UL, 2UL, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained );
  FD_TEST( fd_gui_store_ts_live_timestamp_bounds( db, 0UL, &first_ts, &last_ts ) );
  FD_TEST( first_ts==2L && last_ts==3L );

  for( long ts=4L; ts<6L; ts++ ) {
    *(long *)rec = ts;
    FD_TEST( fd_gui_store_ts_append( db, 0UL, rec )==FD_GUI_STORE_SUCCESS );
  }
  FD_TEST( fd_gui_store_ts_live_timestamp_bounds( db, 0UL, &first_ts, &last_ts ) );
  FD_TEST( first_ts==2L && last_ts==5L );

  budget = ULONG_MAX;
  FD_TEST( fd_gui_store_ts_evict( db, 0UL, ULONG_MAX, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained );
  FD_TEST( !fd_gui_store_ts_live_timestamp_bounds( db, 0UL, &first_ts, &last_ts ) );

  *(long *)rec = 7L;
  FD_TEST( fd_gui_store_ts_append( db, 0UL, rec )==FD_GUI_STORE_SUCCESS );
  FD_TEST( fd_gui_store_ts_live_timestamp_bounds( db, 0UL, &first_ts, &last_ts ) );
  FD_TEST( first_ts==7L && last_ts==7L );

  free( rec );
  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_ts_live_timestamp_bounds_wrap: ok" ));
}

/* keep only even record values */
static int
even_filter( void const * rec, void * ctx ) {
  (void)ctx;
  return ( ((ts_val_t const *)rec)->seq % 2UL )==0UL;
}

static void
test_ts_filter_and_evict( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );

  /* values 0..9 across windows 0..9 (one each) */
  for( ulong i=0UL; i<10UL; i++ ) {
    ts_val_t v = { .ts = (long)i, .seq = i };
    FD_TEST( fd_gui_store_ts_append( db, DB_TS, &v )==FD_GUI_STORE_SUCCESS );
  }

  /* filtered scan: only even values -> 0,2,4,6,8 */
  fd_gui_store_ts_iter_t it[ 1 ];
  fd_gui_store_ts_scan_begin( db, it, DB_TS, 0UL, ULONG_MAX, even_filter, NULL );
  ulong cnt = 0UL;
  while( !fd_gui_store_ts_scan_done( it ) ) {
    FD_TEST( ( ((ts_val_t const *)it->rec)->seq % 2UL )==0UL );
    cnt++;
    fd_gui_store_ts_scan_next( it );
  }
  fd_gui_store_ts_scan_end( it );
  FD_TEST( cnt==5UL );

  /* evict windows < 5 with a generous budget: drains 5 records */
  ulong budget = 100UL; int drained = 0;
  FD_TEST( fd_gui_store_ts_evict( db, DB_TS, 5UL, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained==1 && budget==95UL );

  /* survivors: windows 5..9 (5 records) */
  fd_gui_store_ts_scan_begin( db, it, DB_TS, 0UL, ULONG_MAX, NULL, NULL );
  cnt = 0UL;
  while( !fd_gui_store_ts_scan_done( it ) ) { FD_TEST( it->window>=5UL ); cnt++; fd_gui_store_ts_scan_next( it ); }
  fd_gui_store_ts_scan_end( it );
  FD_TEST( cnt==5UL );

  /* bounded-budget evict of the rest: budget 2 stops early (not drained) */
  budget = 2UL; drained = 1;
  FD_TEST( fd_gui_store_ts_evict( db, DB_TS, ULONG_MAX, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained==0 && budget==0UL );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_ts_filter_and_evict: ok" ));
}

static void
test_map_full( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  /* A base-only store: 256-byte entity inserts eventually overflow the
     writer's three regions, and the upsert must surface the distinct
     FD_GUI_STORE_MAP_FULL code (Layer 1 does NOT evict). */
  ulong const size = fd_gui_store_min_size( DB_CNT, descs );
  fd_gui_store_t * db = db_open( path, size );

  int saw_map_full = 0;
  for( ulong i=0UL; i<1000000UL && !saw_map_full; i++ ) {
    int rc = entbig_put( db, i, (uchar)i );
    if( rc==FD_GUI_STORE_MAP_FULL ) { saw_map_full = 1; break; }
    FD_TEST( rc==FD_GUI_STORE_SUCCESS );
  }
  FD_TEST( saw_map_full );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_map_full: ok" ));
}

static void
test_space_accounting( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  ulong size = fd_gui_store_min_size( DB_CNT, descs );
  fd_gui_store_t * db = db_open( path, size );

  FD_TEST( fd_gui_store_size( db )==size );

  ulong used0 = fd_gui_store_used_bytes( db );
  FD_TEST( used0>0UL && used0<=size );
  FD_TEST( fd_gui_store_live_bytes( db )==0UL ); /* nothing live yet */

  for( ulong i=0UL; i<2000UL; i++ ) {
    FD_TEST( entbig_put( db, i, (uchar)i )==FD_GUI_STORE_SUCCESS );
  }

  ulong used1 = fd_gui_store_used_bytes( db );
  FD_TEST( used1>used0 && used1<=size );
  /* committed = superblock + live + fragmentation */
  FD_TEST( fd_gui_store_live_bytes( db )>0UL );
  FD_TEST( fd_gui_store_used_bytes( db )>=fd_gui_store_live_bytes( db ) );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_space_accounting: ok" ));
}

/* test_region_grow_reclaim drives the region allocator across several
   regions: 256-byte ENTBIG records force multiple region claims as we insert.
   Eviction then advances the watermark past whole regions, which must release
   them back to the pool (used_bytes shrinks) and let later inserts re-claim
   the freed space without exceeding the ceiling. */
static void
test_region_grow_reclaim( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  ulong size = 1UL<<30;
  fd_gui_store_t * db = db_open( path, size );

  ulong open_used = fd_gui_store_used_bytes( db );

  /* Insert enough 256-byte records to force at least three region claims. */
  ulong const N = 800000UL;
  for( ulong i=0UL; i<N; i++ ) {
    FD_TEST( entbig_put( db, i, (uchar)i )==FD_GUI_STORE_SUCCESS );
  }

  ulong grown_used = fd_gui_store_used_bytes( db );
  FD_TEST( grown_used>open_used );          /* claimed regions */
  FD_TEST( grown_used<=size );              /* never exceeds ceiling */
  FD_TEST( grown_used-open_used >= FD_GUI_STORE_REGION_SZ ); /* at least one region */

  /* All inserted records still readable. */
  for( ulong i=0UL; i<N; i+=4096UL ) {
    uchar const * out = fd_gui_store_kv_get( db, DB_ENTBIG, &i );
    FD_TEST( out );
    FD_TEST( out[ sizeof(ulong) ]==(uchar)i ); /* first payload byte */
  }

  /* Evict the oldest ~2/3 (keys < 2N/3 in numeric order).  Generous budget so
     it drains. */
  ulong hi = ( 2UL*N )/3UL;
  ulong budget = N; int drained = 0;
  FD_TEST( fd_gui_store_kv_evict( db, DB_ENTBIG, &hi, &budget, &drained )==FD_GUI_STORE_SUCCESS );
  FD_TEST( drained==1 );

  ulong evicted_used = fd_gui_store_used_bytes( db );
  FD_TEST( evicted_used<grown_used );       /* regions returned to the pool */

  /* Evicted keys are gone, survivors remain. */
  ulong probe_lo = 10UL;
  FD_TEST( fd_gui_store_kv_get( db, DB_ENTBIG, &probe_lo )==NULL );
  ulong probe_hi = N-1UL;
  FD_TEST( fd_gui_store_kv_get( db, DB_ENTBIG, &probe_hi )!=NULL );

  /* Re-insert: the freed regions are reusable, so this succeeds and stays
     under the ceiling. */
  for( ulong i=N; i<N+50000UL; i++ ) {
    FD_TEST( entbig_put( db, i, (uchar)i )==FD_GUI_STORE_SUCCESS );
  }
  FD_TEST( fd_gui_store_used_bytes( db )<=size );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_region_grow_reclaim: ok" ));
}

static int
prefix_eligible_cb( void const * rec,
                    void *       ctx ) {
  return ((ent16_val_t const *)rec)->payload<*(ulong *)ctx;
}

static void
test_kv_prefix_scan( void ) {
  char path[ 128 ];
  mk_path( path, sizeof(path) );
  fd_gui_store_t * db = db_open( path, 1UL<<30 );
  fd_gui_store_kv_scan_t it;
  fd_gui_store_kv_scan_begin( db, &it, DB_ENT16 );
  FD_TEST( !it.append_capacity && !fd_gui_store_kv_scan_next( &it ) );
  ulong cap = FD_GUI_STORE_REGION_SZ / sizeof(ent16_val_t);
  FD_TEST( ent16_put( db, 9UL, 1UL, 0UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 9UL, 2UL, 2UL )==FD_GUI_STORE_SUCCESS );
  FD_TEST( ent16_put( db, 8UL, 1UL, 0UL )==FD_GUI_STORE_SUCCESS );
  fd_gui_store_kv_scan_begin( db, &it, DB_ENT16 );
  FD_TEST( it.end-it.cur==3UL && it.append_capacity==cap-3UL );
  FD_TEST( ent16_put( db, 7UL, 1UL, 0UL )==FD_GUI_STORE_SUCCESS );
  ulong eligible = 1UL;
  FD_TEST( !fd_gui_store_kv_reclaim_prefix( db, DB_ENT16, 0UL, prefix_eligible_cb, &eligible ) );
  FD_TEST( fd_gui_store_kv_reclaim_prefix( db, DB_ENT16, 4UL, prefix_eligible_cb, &eligible )==1UL );
  FD_TEST( fd_gui_store_kv_scan_next( &it ) );
  FD_TEST( ((ent16_val_t const *)it.rec)->slot==9UL && ((ent16_val_t const *)it.rec)->bank_seq==2UL );
  FD_TEST( !fd_gui_store_kv_reclaim_prefix( db, DB_ENT16, 4UL, prefix_eligible_cb, &eligible ) );
  FD_TEST( fd_gui_store_kv_scan_next( &it ) && ((ent16_val_t const *)it.rec)->slot==8UL );
  FD_TEST( !fd_gui_store_kv_scan_next( &it ) );
  ulong key[ 2 ] = { 9UL, 1UL };
  FD_TEST( !fd_gui_store_kv_get( db, DB_ENT16, key ) );
  key[ 1 ] = 2UL;
  FD_TEST( fd_gui_store_kv_get( db, DB_ENT16, key ) );
  eligible = 3UL;
  FD_TEST( fd_gui_store_kv_reclaim_prefix( db, DB_ENT16, 1UL, prefix_eligible_cb, &eligible )==1UL );
  FD_TEST( fd_gui_store_kv_reclaim_prefix( db, DB_ENT16, 4UL, prefix_eligible_cb, &eligible )==2UL );
  FD_TEST( !fd_gui_store_kv_reclaim_prefix( db, DB_ENT16, 4UL, prefix_eligible_cb, &eligible ) );
  FD_TEST( ent16_put( db, 9UL, 1UL, 1UL )==FD_GUI_STORE_SUCCESS );
  fd_gui_store_kv_scan_begin( db, &it, DB_ENT16 );
  FD_TEST( it.end-it.cur==1UL && it.append_capacity==cap-5UL );
  FD_TEST( fd_gui_store_kv_scan_next( &it ) && ((ent16_val_t const *)it.rec)->payload==1UL );
  FD_TEST( !fd_gui_store_kv_scan_next( &it ) );

  /* Seek skips the prefix below a monotone predicate, never moves
     backward and stops at the snapshot end. */
  for( ulong i=2UL; i<8UL; i++ ) FD_TEST( ent16_put( db, 10UL, i, i )==FD_GUI_STORE_SUCCESS );
  fd_gui_store_kv_scan_begin( db, &it, DB_ENT16 );
  FD_TEST( ent16_put( db, 10UL, 8UL, 8UL )==FD_GUI_STORE_SUCCESS );
  ulong below = 0UL;
  fd_gui_store_kv_scan_seek( &it, prefix_eligible_cb, &below );
  FD_TEST( fd_gui_store_kv_scan_next( &it ) && ((ent16_val_t const *)it.rec)->payload==1UL );
  below = 5UL;
  fd_gui_store_kv_scan_seek( &it, prefix_eligible_cb, &below );
  FD_TEST( fd_gui_store_kv_scan_next( &it ) && ((ent16_val_t const *)it.rec)->payload==5UL );
  below = 0UL;
  fd_gui_store_kv_scan_seek( &it, prefix_eligible_cb, &below );
  FD_TEST( fd_gui_store_kv_scan_next( &it ) && ((ent16_val_t const *)it.rec)->payload==6UL );
  below = ULONG_MAX;
  fd_gui_store_kv_scan_seek( &it, prefix_eligible_cb, &below );
  FD_TEST( !fd_gui_store_kv_scan_next( &it ) );
  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_kv_prefix_scan: FIFO prefix, hash collisions, snapshot end, live eviction, empty-ring reuse, seek: ok" ));
}

/* Two records per region make physical boundaries observable without
   millions of inserts.  Only the key/timestamp and payload are touched. */
static int
base_put( fd_gui_store_t * db,
          ulong            ring,
          ulong            key ) {
  void * val;
  int rc = ring==2UL ? fd_gui_store_ts_emplace( db, ring, (long)(key/2UL), &val )
                    : fd_gui_store_kv_get_or_create( db, ring, &key, &val );
  if( !rc ) ((ulong *)val)[ 1 ] = key+100UL*ring;
  return rc;
}

static void
base_check( fd_gui_store_t * db,
            ulong            ring,
            ulong            first,
            ulong            end ) {
  if( ring==2UL ) {
    fd_gui_store_ts_iter_t it;
    fd_gui_store_ts_scan_begin( db, &it, ring, 0UL, ULONG_MAX, NULL, NULL );
    for( ulong i=first; i<end; i++ ) {
      FD_TEST( !fd_gui_store_ts_scan_done( &it ) );
      FD_TEST( ((ulong const *)it.rec)[ 1 ]==i+100UL*ring );
      fd_gui_store_ts_scan_next( &it );
    }
    FD_TEST( fd_gui_store_ts_scan_done( &it ) );
    fd_gui_store_ts_scan_end( &it );
  } else {
    for( ulong i=0UL; i<end; i++ ) {
      ulong const * val = fd_gui_store_kv_get( db, ring, &i );
      if( i<first ) FD_TEST( !val );
      else FD_TEST( val && val[ 0 ]==i && val[ 1 ]==i+100UL*ring );
    }
  }
}

static int
base_eligible_cb( ulong        ring,
                  void const * rec,
                  void *       ctx ) {
  (void)ring;
  return ((ulong const *)rec)[ 1 ]!=*(ulong *)ctx;
}

static void
test_protected_bases( ulong shared ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_desc_t d[ 3 ] = { descs[ DB_ENT8 ], descs[ DB_ENT8 ], descs[ DB_TS ] };
  for( ulong i=0UL; i<3UL; i++ ) { d[ i ].val_sz = FD_GUI_STORE_REGION_SZ/2UL; d[ i ].max_records = 32UL; }
  ulong size = fd_gui_store_min_size( 3UL, d )+shared*FD_GUI_STORE_REGION_SZ;
  ulong base = 2UL*2UL; /* records in one ring's base */
  ulong fp = fd_gui_store_footprint( size, 3UL, d );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_gui_store_align(), fp );
  FD_TEST( mem );
  cleanup( path );
  FD_TEST( !fd_gui_store_footprint( fd_gui_store_min_size( 3UL, d )-1UL, 3UL, d ) );
  FD_TEST( !fd_gui_store_new( mem, path, fd_gui_store_min_size( 3UL, d )-1UL, 3UL, TEST_SEED, d ) );
  FD_TEST( access( path, F_OK )==-1 && errno==ENOENT );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, 3UL, TEST_SEED, d ) );
  FD_TEST( db && fd_gui_store_shared_free_region_cnt( db )==shared );

  /* An early writer fills shared space; both late KV and TS rings must
     still receive all their reserved regions. */
  ulong end = base+2UL*shared;
  for( ulong i=0UL; i<end; i++ ) FD_TEST( !base_put( db, 0UL, i ) );
  FD_TEST( base_put( db, 0UL, end )==FD_GUI_STORE_MAP_FULL );
  FD_TEST( fd_gui_store_free_region_cnt( db )==2UL*2UL );
  for( ulong ring=1UL; ring<3UL; ring++ )
    for( ulong i=0UL; i<base; i++ ) FD_TEST( !base_put( db, ring, i ) );
  FD_TEST( !fd_gui_store_free_region_cnt( db ) );

  /* Cross-ring pressure can remove only the excess prefix, including
     when its budget ends partway through a region. */
  for( ulong i=0UL; i<2UL*shared; i++ ) {
    FD_TEST( fd_gui_store_reclaim( db, ULONG_MAX, 1UL, NULL, NULL )==1UL );
    base_check( db, 0UL, i+1UL, end );
    base_check( db, 1UL, 0UL, base );
    base_check( db, 2UL, 0UL, base );
  }
  FD_TEST( !fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL ) );

  /* Give the excess back to ring 0, then pin its head.  Reclamation
     makes no false progress and cannot delete protected peers. */
  for( ulong i=0UL; i<2UL*shared; i++ ) FD_TEST( !base_put( db, 0UL, end+i ) );
  end += 2UL*shared;
  ulong pinned = 2UL*shared;
  FD_TEST( !fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, base_eligible_cb, &pinned ) );
  FD_TEST( !fd_gui_store_reclaim( db, 0UL, ULONG_MAX, base_eligible_cb, &pinned ) );

  /* Rollover at a completely full store, repeated beyond the physical
     region-id ring's wrap.  Reclaiming a base restores the entitlement:
     a peer cannot steal that region before the owner reclaims it. */
  for( ulong round=0UL; round<40UL; round++ ) {
    FD_TEST( base_put( db, 0UL, end )==FD_GUI_STORE_MAP_FULL );
    FD_TEST( fd_gui_store_reclaim( db, 0UL, 1UL, NULL, NULL )==1UL );
    FD_TEST( !fd_gui_store_free_region_cnt( db ) );
    FD_TEST( fd_gui_store_reclaim( db, 0UL, 1UL, NULL, NULL )==1UL );
    FD_TEST( fd_gui_store_free_region_cnt( db )==1UL );
    if( !shared ) FD_TEST( base_put( db, 1UL, base )==FD_GUI_STORE_MAP_FULL );
    FD_TEST( !base_put( db, 0UL, end++ ) );
    FD_TEST( !base_put( db, 0UL, end++ ) );
    base_check( db, 0UL, end-base-2UL*shared, end );
    base_check( db, 1UL, 0UL, base );
    base_check( db, 2UL, 0UL, base );
  }
  /* TS owner rollover and indexed reads across reused regions. */
  for( ulong i=base; i<base+40UL; i+=2UL ) {
    FD_TEST( base_put( db, 2UL, i )==FD_GUI_STORE_MAP_FULL );
    FD_TEST( fd_gui_store_reclaim( db, 2UL, ULONG_MAX, NULL, NULL )==2UL );
    FD_TEST( base_put( db, 1UL, base )==FD_GUI_STORE_MAP_FULL );
    FD_TEST( !base_put( db, 2UL, i ) && !base_put( db, 2UL, i+1UL ) );
    base_check( db, 2UL, i+2UL-base, i+2UL );
    fd_gui_store_ts_iter_t it;
    fd_gui_store_ts_scan_begin( db, &it, 2UL, i/2UL, i/2UL, NULL, NULL );
    FD_TEST( !fd_gui_store_ts_scan_done( &it ) && ((ulong const *)it.rec)[ 1 ]==i+200UL );
    FD_TEST( fd_gui_store_ts_scan_next( &it ) && ((ulong const *)it.rec)[ 1 ]==i+201UL );
    FD_TEST( !fd_gui_store_ts_scan_next( &it ) );
    fd_gui_store_ts_scan_end( &it );
  }
  if( shared ) {
    /* A pinned oldest donor must not prevent progress on another
       eligible donor.  Allocation age orders otherwise eligible heads. */
    FD_TEST( fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL )==2UL );
    FD_TEST( !base_put( db, 1UL, base ) && !base_put( db, 1UL, base+1UL ) );
    pinned = end-base-2UL;
    FD_TEST( fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, base_eligible_cb, &pinned )==2UL );
    base_check( db, 0UL, end-base-2UL, end );
    base_check( db, 1UL, 2UL, base+2UL );
    FD_TEST( !fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, base_eligible_cb, &pinned ) );
    FD_TEST( fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL )==2UL );
    base_check( db, 0UL, end-base, end );
    FD_TEST( !fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL ) );
  }
  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_protected_bases: shared=%lu; ok", shared ));
}

/* Rings with different base_regions: each keeps its own reserve, and
   cross-ring reclaim never takes a ring below its base. */
static void
test_per_ring_bases( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_desc_t d[ 3 ] = { descs[ DB_ENT8 ], descs[ DB_ENT8 ], descs[ DB_TS ] };
  for( ulong i=0UL; i<3UL; i++ ) { d[ i ].val_sz = FD_GUI_STORE_REGION_SZ/2UL; d[ i ].max_records = 32UL; }
  d[ 0 ].base_regions = 1UL;
  d[ 1 ].base_regions = 4UL;
  d[ 2 ].base_regions = 2UL;
  ulong const base0 = 2UL*1UL, base1 = 2UL*4UL, base2 = 2UL*2UL; /* records */
  ulong min = fd_gui_store_min_size( 3UL, d );
  FD_TEST( min==fd_gui_store_min_size( 1UL, &(fd_gui_store_desc_t){ .base_regions=7UL } ) );
  FD_TEST( !fd_gui_store_footprint( min-1UL, 3UL, d ) );
  ulong size = min+FD_GUI_STORE_REGION_SZ; /* one shared region */
  void * mem = aligned_alloc( fd_gui_store_align(), fd_gui_store_footprint( size, 3UL, d ) );
  FD_TEST( mem );
  cleanup( path );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, 3UL, TEST_SEED, d ) );
  FD_TEST( db && fd_gui_store_shared_free_region_cnt( db )==1UL );

  /* Ring 0 gets its base plus the shared region, then is full. */
  ulong end = base0+2UL;
  for( ulong i=0UL; i<end; i++ ) FD_TEST( !base_put( db, 0UL, i ) );
  FD_TEST( base_put( db, 0UL, end )==FD_GUI_STORE_MAP_FULL );
  /* Late rings still receive their whole (different-sized) bases. */
  for( ulong i=0UL; i<base1; i++ ) FD_TEST( !base_put( db, 1UL, i ) );
  for( ulong i=0UL; i<base2; i++ ) FD_TEST( !base_put( db, 2UL, i ) );
  FD_TEST( !fd_gui_store_free_region_cnt( db ) );
  FD_TEST( base_put( db, 1UL, base1 )==FD_GUI_STORE_MAP_FULL );

  /* Cross-ring reclaim takes only ring 0's excess region, the oldest. */
  FD_TEST( fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL )==2UL );
  FD_TEST( !fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL ) );
  base_check( db, 0UL, 2UL, end );
  base_check( db, 1UL, 0UL, base1 );
  base_check( db, 2UL, 0UL, base2 );

  /* Ring 1 (largest base) may grow into the freed shared region. */
  FD_TEST( !base_put( db, 1UL, base1 ) && !base_put( db, 1UL, base1+1UL ) );
  base_check( db, 1UL, 0UL, base1+2UL );
  FD_TEST( fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL )==2UL );
  base_check( db, 1UL, 2UL, base1+2UL );
  base_check( db, 0UL, 2UL, end );

  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_per_ring_bases: ok" ));
}

static void
test_private_index_budget( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_desc_t d[ 2 ] = { descs[ DB_ENT8 ], descs[ DB_ENT8 ] };
  d[ 0 ].max_records = 3UL;
  d[ 1 ].max_records = 2UL;
  ulong size = fd_gui_store_min_size( 2UL, d );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_gui_store_footprint( size, 2UL, d ) );
  FD_TEST( mem );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, 2UL, TEST_SEED, d ) );
  FD_TEST( db );
  for( ulong i=0UL; i<3UL; i++ ) FD_TEST( !base_put( db, 0UL, i ) );
  for( ulong i=3UL; i<10UL; i++ ) FD_TEST( base_put( db, 0UL, i )==FD_GUI_STORE_RING_FULL );
  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( !base_put( db, 1UL, i ) );
  FD_TEST( base_put( db, 1UL, 2UL )==FD_GUI_STORE_RING_FULL );
  FD_TEST( !base_put( db, 0UL, 2UL ) ); /* duplicate needs no index node */
  FD_TEST( !fd_gui_store_reclaim( db, ULONG_MAX, ULONG_MAX, NULL, NULL ) );
  for( ulong i=3UL; i<30UL; i++ ) {
    FD_TEST( fd_gui_store_reclaim( db, 0UL, 1UL, NULL, NULL )==1UL );
    FD_TEST( !base_put( db, 0UL, i ) );
    base_check( db, 0UL, i-2UL, i+1UL );
    base_check( db, 1UL, 0UL, 2UL );
  }
  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_private_index_budget: ok" ));
}

/* The whole file is allocated at creation, and a store the disk can't
   hold is refused (here via a file size limit) without leaving a file
   behind. */
static void
test_preallocate( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  cleanup( path );
  ulong size = fd_gui_store_min_size( DB_CNT, descs )+4UL*FD_GUI_STORE_REGION_SZ;
  fd_gui_store_t * db = db_open( path, size );
  struct stat st;
  FD_TEST( !stat( path, &st ) );
  FD_TEST( (ulong)st.st_size==fd_gui_store_file_sz( db ) && (ulong)st.st_blocks*512UL>=fd_gui_store_file_sz( db ) );
  FD_TEST( fd_gui_store_file_sz( db )>=fd_gui_store_free_region_cnt( db )*FD_GUI_STORE_REGION_SZ );
  db_close( db );
  cleanup( path );

  struct rlimit old;
  FD_TEST( !getrlimit( RLIMIT_FSIZE, &old ) );
  struct rlimit lim = old;
  lim.rlim_cur = (rlim_t)( size/2UL );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &lim ) );
  void (*old_handler)( int ) = signal( SIGXFSZ, SIG_IGN );
  ulong fp = fd_gui_store_footprint( size, DB_CNT, descs );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_ulong_align_up( fp, fd_gui_store_align() ) );
  FD_TEST( mem );
  FD_TEST( !fd_gui_store_new( mem, path, size, DB_CNT, TEST_SEED, descs ) );
  FD_TEST( access( path, F_OK )==-1 && errno==ENOENT );
  free( mem );
  signal( SIGXFSZ, old_handler );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &old ) );
}

static ulong const_key_hash( void const * key ) { (void)key; return 7UL; }

static int
kv_slot_lt( void const * rec, void * ctx ) {
  return ((ulong const *)rec)[ 0 ]<*(ulong *)ctx;
}

/* One chain holds every record: positions cur%max_records are reused
   after wraparound across all three evict paths and fork aliases. */
static void
test_kv_index_wrap_alias( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_desc_t d = descs[ DB_ENT16 ];
  d.key_hash    = const_key_hash;
  d.max_records = 5UL;
  ulong size = fd_gui_store_min_size( 1UL, &d );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_gui_store_footprint( size, 1UL, &d ) );
  FD_TEST( mem );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, 1UL, TEST_SEED, &d ) );
  FD_TEST( db );
  ulong lo = 0UL; /* slots [lo,hi) are live, two forks each */
  ulong hi = 0UL;
  for( ulong round=0UL; round<64UL; round++ ) {
    while( hi-lo<2UL ) {
      for( ulong f=0UL; f<2UL; f++ ) {
        ulong key[ 2 ] = { hi, 1UL-f }; void * val;
        FD_TEST( !fd_gui_store_kv_get_or_create( db, 0UL, key, &val ) );
        ((ulong *)val)[ 2 ] = hi*2UL+key[ 1 ];
      }
      hi++;
    }
    ulong key[ 2 ] = { hi, 0UL }; void * val;
    FD_TEST( fd_gui_store_kv_get_or_create( db, 0UL, key, &val )==FD_GUI_STORE_SUCCESS ); /* 5th */
    ((ulong *)val)[ 2 ] = hi*2UL;
    FD_TEST( fd_gui_store_kv_get_or_create( db, 0UL, (ulong[2]){ hi, 1UL }, &val )==FD_GUI_STORE_RING_FULL );
    for( ulong s=lo; s<=hi; s++ ) {
      for( ulong f=0UL; f<2UL; f++ ) {
        ent16_val_t const * v = fd_gui_store_kv_get( db, 0UL, (ulong[2]){ s, f } );
        if( s==hi && f ) FD_TEST( !v );
        else FD_TEST( v && v->slot==s && v->bank_seq==f && v->payload==s*2UL+f );
      }
      ent16_val_t const * any = fd_gui_store_kv_get_any( db, 0UL, (ulong[2]){ s, ULONG_MAX } );
      FD_TEST( any && any->slot==s && any->bank_seq==0UL );
    }
    FD_TEST( !fd_gui_store_kv_get( db, 0UL, (ulong[2]){ lo-1UL, 0UL } ) );
    /* evict slot lo via a rotating path */
    switch( round%3UL ) {
    case 0UL: { ulong b = ULONG_MAX; int dr; FD_TEST( !fd_gui_store_kv_evict( db, 0UL, (ulong[2]){ lo+1UL, 0UL }, &b, &dr ) ); break; }
    case 1UL: { ulong t = lo+1UL; FD_TEST( fd_gui_store_kv_reclaim_prefix( db, 0UL, ULONG_MAX, kv_slot_lt, &t )==2UL ); break; }
    case 2UL:   FD_TEST( fd_gui_store_reclaim( db, 0UL, 2UL, NULL, NULL )==2UL ); break;
    }
    lo++;
    FD_TEST( !fd_gui_store_kv_get_or_create( db, 0UL, (ulong[2]){ hi, 1UL }, &val ) );
    ((ulong *)val)[ 2 ] = hi*2UL+1UL;
    hi++;
  }
  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_kv_index_wrap_alias: ok" ));
}

static ulong mod13_key_hash( void const * key ) { return *(ulong const *)key % 13UL; }

/* Packed links (w=10 at 1000 records, fields straddle bytes): fill to
   max_records with collisions, evict FIFO, check against a reference. */
static void
test_kv_index_packed_ref( void ) {
  char path[ 128 ]; mk_path( path, sizeof(path) );
  fd_gui_store_desc_t d = descs[ DB_ENT8 ];
  d.key_hash    = mod13_key_hash;
  d.max_records = 1000UL;
  ulong size = fd_gui_store_min_size( 1UL, &d );
  void * mem = aligned_alloc( fd_gui_store_align(), fd_ulong_align_up( fd_gui_store_footprint( size, 1UL, &d ), fd_gui_store_align() ) );
  FD_TEST( mem );
  fd_gui_store_t * db = fd_gui_store_join( fd_gui_store_new( mem, path, size, 1UL, TEST_SEED, &d ) );
  FD_TEST( db );
  static ulong fifo[ 1UL<<16 ];
  static uchar live[ 4096 ];
  memset( live, 0, sizeof(live) );
  ulong lo = 0UL, hi = 0UL;
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1234U, 0UL ) );
  for( ulong iter=0UL; iter<40000UL; iter++ ) {
    ulong key = fd_rng_ulong_roll( rng, 4096UL );
    void * val;
    int rc = fd_gui_store_kv_get_or_create( db, 0UL, &key, &val );
    if( live[ key ] ) {
      FD_TEST( !rc && ((ent8_val_t *)val)->payload==key*3UL );
    } else if( hi-lo==d.max_records ) {
      FD_TEST( rc==FD_GUI_STORE_RING_FULL );
      ulong n = 1UL+fd_rng_ulong_roll( rng, 300UL );
      FD_TEST( fd_gui_store_reclaim( db, 0UL, n, NULL, NULL )==n );
      for( ulong j=0UL; j<n; j++ ) live[ fifo[ (lo++)&0xffffUL ] ] = 0;
    } else {
      FD_TEST( !rc );
      ((ent8_val_t *)val)->payload = key*3UL;
      live[ key ] = 1; fifo[ (hi++)&0xffffUL ] = key;
    }
    if( !(iter%997UL) ) {
      for( ulong k=0UL; k<4096UL; k++ ) {
        ent8_val_t const * v = fd_gui_store_kv_get( db, 0UL, &k );
        FD_TEST( live[ k ] ? ( v && v->key==k && v->payload==k*3UL ) : !v );
      }
    }
  }
  FD_TEST( hi>3UL*d.max_records );
  fd_rng_delete( fd_rng_leave( rng ) );
  db_close( db );
  cleanup( path );
  FD_LOG_NOTICE(( "test_kv_index_packed_ref: ok" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_entity_open_wipe();
  test_entity_upsert_get();
  test_entity_get_any();
  test_entity_iter();
  test_entity_evict();
  test_kv_prefix_scan();
  test_kv_index_footprint();
  test_ts_index_footprint();
  test_ts_append_scan();
  test_ts_live_timestamp_bounds();
  test_ts_live_timestamp_bounds_wrap();
  test_ts_filter_and_evict();
  test_map_full();
  test_space_accounting();
  test_region_grow_reclaim();
  test_protected_bases( 0UL );
  test_protected_bases( 2UL );
  test_per_ring_bases();
  test_private_index_budget();
  test_preallocate();
  test_kv_index_wrap_alias();
  test_kv_index_packed_ref();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
