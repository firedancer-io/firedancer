#define _GNU_SOURCE
#include "fd_store.h"
#include <errno.h>
#include <fcntl.h>
#include "fd_store.c"

#include <sys/stat.h>

#define TEST_PAYLOAD_PATH "/tmp/test_store_fec_payload.db"

/* Helpers: reserve a payload of sz bytes of byte and insert it as mr
   of slot into partition part.  Returns the insert's err, with the new
   FEC in *fec. */

static int
insert_slot( fd_store_t *       store,
             fd_store_map_t *   map,
             int                disk_fd,
             fd_hash_t const *  mr,
             ulong              slot,
             ulong              part,
             uchar              byte,
             ulong              sz,
             fd_store_fec_t **  fec ) {
  uint    data_idx;
  uchar * data = fd_store_fec_data_reserve( store, disk_fd, &data_idx, NULL );
  FD_TEST( data );
  fd_memset( data, byte, sz );
  FD_TEST( sz<=USHORT_MAX );
  ushort shred_sz[ FD_FEC_SHRED_CNT ] = { (ushort)sz };
  return fd_store_insert( store, map, mr, slot, part, data_idx, (uint)sz, shred_sz, fec );
}

static fd_store_fec_t *
insert_payload_slot( fd_store_t * store,
                     fd_store_map_t * map,
                     int disk_fd,
                     fd_hash_t const * mr,
                     ulong slot,
                     uchar byte,
                     ulong sz ) {
  fd_store_fec_t * fec;
  FD_TEST( !insert_slot( store, map, disk_fd, mr, slot, 0UL, byte, sz, &fec ) && fec );
  return fec;
}

static fd_store_fec_t *
insert_payload( fd_store_t * store,
                fd_store_map_t * map,
                int disk_fd,
                fd_hash_t const * mr,
                uchar byte,
                ulong sz ) {
  return insert_payload_slot( store, map, disk_fd, mr, 0UL, byte, sz );
}

static fd_store_fec_t *
insert( fd_store_t * store, fd_store_map_t * map, fd_hash_t const * mr ) {
  return insert_payload( store, map, -1, mr, 0, 0UL );
}

static int
store_file_open( fd_store_t * store,
                 int          flags ) {
  FD_TEST( flags==O_RDWR );
  return fd_store_file_create( TEST_PAYLOAD_PATH, store->wire_off, store->disk_max_shreds, 0UL );
}

/* fd_store_publish removes exactly the FECs of slots below the root
   across all slot_to_fecs partitions, a FEC inserted below the last
   published root goes with the next publish, and a reused FEC is
   published by its new slot. */

void
test_publish( fd_wksp_t * wksp ) {
  ulong  fec_max     = 8;
  void * mem         = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, 2UL ), 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, 2UL ) );
  FD_TEST( store );
  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( store, map ) );

  fd_hash_t mr[5];
  fd_store_fec_t * fec;
  for( ulong i=0UL; i<4UL; i++ ) {
    mr[ i ] = (fd_hash_t){ .ul = { i+1UL } };
    FD_TEST( !insert_slot( store, map, -1, &mr[ i ], 10UL+i, i%2UL, 0, 0UL, &fec ) && fec ); /* slots 10..13, alternating partitions */
  }

  FD_TEST( fd_store_publish( store, map, 10UL )==0UL );
  FD_TEST( fd_store_publish( store, map, 12UL )==2UL );
  FD_TEST( !fd_store_query( map, &mr[ 0 ] ) && !fd_store_query( map, &mr[ 1 ] ) );
  FD_TEST(  fd_store_query( map, &mr[ 2 ] ) &&  fd_store_query( map, &mr[ 3 ] ) );

  mr[ 4 ] = (fd_hash_t){ .ul = { 5UL } };
  FD_TEST( !insert_slot( store, map, -1, &mr[ 4 ], 5UL,  1UL, 0, 0UL, &fec ) && fec ); /* below the root */
  FD_TEST( !insert_slot( store, map, -1, &mr[ 0 ], 20UL, 0UL, 0, 0UL, &fec ) && fec );
  FD_TEST( fd_store_publish( store, map, 13UL )==2UL ); /* slot 12 and the late slot 5 */
  FD_TEST( !fd_store_query( map, &mr[ 4 ] ) && !fd_store_query( map, &mr[ 2 ] ) );
  FD_TEST(  fd_store_query( map, &mr[ 3 ] ) &&  fd_store_query( map, &mr[ 0 ] ) );
  FD_TEST( fd_store_publish( store, map, 21UL )==2UL );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

/* A payload reserved and filled before fd_store_insert survives a
   publish that lands mid-write, since nothing is linked yet; the FEC is
   RAM_READY once linked; and a duplicate frees its cache slot. */

void
test_insert_reserved( fd_wksp_t * wksp ) {
  ulong  fec_max     = 4;
  void * mem         = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, 1UL ), 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( store );
  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( store, map ) );

  ushort shred_sz[ FD_FEC_SHRED_CNT ] = { 0 };
  fd_hash_t mr0 = { .ul = { 1UL } };
  fd_hash_t mr1 = { .ul = { 2UL } };
  fd_store_fec_t * fec;
  FD_TEST( fd_store_publish( store, map, 10UL )==0UL );

  uint    data_idx;
  uchar * data = fd_store_fec_data_reserve( store, -1, &data_idx, NULL );
  FD_TEST( data && store->cache_free_cnt==fec_max-1UL );
  fd_memset( data, 0xAA, 100UL );
  FD_TEST( fd_store_publish( store, map, 11UL )==0UL ); /* mid-write, nothing to remove */
  FD_TEST( store->cache_free_cnt==fec_max-1UL );
  shred_sz[ 0 ] = 100;
  FD_TEST( !fd_store_insert( store, map, &mr0, 5UL, 0UL, data_idx, 100U, shred_sz, &fec ) && fec ); /* below the root */
  FD_TEST( fec->data_state==FD_STORE_FEC_DATA_RAM_READY && fec->data_idx==data_idx && fec->data_sz==100U );
  FD_TEST( fec->slot==11U );
  FD_TEST( store->cache_lru_tail==data_idx && cache_lru_laddr( store )[ data_idx ].fec==cache_fec_idx( store, fec ) );

  /* Keyed by the 20 B prefix: a root differing only past it is the same FEC. */
  fd_hash_t mr0_tail = mr0; mr0_tail.uc[ 31 ] ^= 1;
  fd_hash_t mr0_head = mr0; mr0_head.uc[ 19 ] ^= 1;
  FD_TEST( fd_store_query( map, &mr0_tail )==fec && !fd_store_query( map, &mr0_head ) );

  fd_store_fec_data_view_t view[1];
  FD_TEST( !fd_store_fec_data_view( store, -1, fec, view ) && view->data[ 99 ]==0xAA && view->shred_sz[ 0 ]==100 );
  fd_store_fec_data_view_release( store, view );

  data = fd_store_fec_data_reserve( store, -1, &data_idx, NULL );
  FD_TEST( data && store->cache_free_cnt==fec_max-2UL );
  fd_store_fec_t * dup;
  FD_TEST( fd_store_insert( store, map, &mr0_tail, 11UL, 0UL, data_idx, 0U, shred_sz, &dup )==FD_MAP_ERR_KEY && !dup );
  FD_TEST( store->cache_free_cnt==fec_max-1UL );

  FD_TEST( fd_store_publish( store, map, 12UL )==1UL );
  FD_TEST( !fd_store_query( map, &mr0 ) );
  FD_TEST( store->cache_free_cnt==fec_max );
  FD_TEST( fec->data_state==FD_STORE_FEC_DATA_CONSUMED );

  /* The whole pool and cache are reusable. */
  for( ulong i=0UL; i<fec_max; i++ ) {
    fd_hash_t mr = { .ul = { 100UL+i } };
    data = fd_store_fec_data_reserve( store, -1, &data_idx, NULL );
    FD_TEST( data );
    FD_TEST( !fd_store_insert( store, map, &mr, 12UL, 0UL, data_idx, 0U, shred_sz, &fec ) && fec );
  }
  FD_TEST( !store->cache_free_cnt );
  FD_TEST( !fd_store_fec_data_reserve( store, -1, &data_idx, NULL ) ); /* no disk to spill to */
  FD_TEST( fd_store_publish( store, map, 13UL )==fec_max );
  FD_TEST( store->cache_free_cnt==fec_max && store->cache_lru_head==UINT_MAX && store->cache_lru_tail==UINT_MAX );
  for( ulong i=0UL; i<store->cache_slot_cnt; i++ ) FD_TEST( cache_lru_laddr( store )[ i ].fec==UINT_MAX );
  FD_TEST( !insert_slot( store, map, -1, &mr1, 13UL, 0UL, 0, 0UL, &fec ) && fec );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_api( fd_wksp_t * wksp ) {
  FD_TEST( sizeof(fd_store_fec_t)==44UL );

  ulong  fec_max     = 8;
  void * mem         = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, 1UL ), 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( store );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( store, map ) );

  fd_store_pool_t pool = pool_ljoin( store );
  FD_TEST( pool.ele );
  FD_TEST( pool.ele_max == fec_max );
  FD_TEST( pool.pool );

  fd_hash_t mr0 = { { 0 } };
  fd_hash_t mr1 = { { 1 } };
  fd_hash_t mr2 = { { 2 } };
  fd_hash_t mr3 = { { 3 } };
  fd_hash_t mr4 = { { 4 } };
  fd_hash_t mr5 = { { 5 } };
  fd_hash_t mr6 = { { 6 } };
  fd_hash_t mr7 = { { 7 } };
  fd_hash_t mr8 = { { 8 } };
  insert_payload_slot( store, map, -1, &mr0, 2UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr1, 1UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr2, 2UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr4, 2UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr3, 2UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr5, 2UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr6, 2UL, 0, 0UL );
  insert_payload_slot( store, map, -1, &mr7, 0UL, 0, 0UL );

  FD_TEST( fd_store_publish( store, map, 1UL )==1UL ); /* free a cache slot to reserve */
  fd_store_fec_t * duplicate;
  FD_TEST( insert_slot( store, map, -1, &mr0, 0UL, 0UL, 0, 0UL, &duplicate )==FD_MAP_ERR_KEY );
  FD_TEST( !duplicate );
  FD_TEST( store->cache_free_cnt==1UL ); /* the duplicate's slot is freed */

  fd_store_fec_t const * fec0 = fd_store_query( map, &mr0 );
  fd_store_fec_t const * fec1 = fd_store_query( map, &mr1 );
  fd_store_fec_t const * fec2 = fd_store_query( map, &mr2 );
  fd_store_fec_t const * fec3 = fd_store_query( map, &mr3 );
  fd_store_fec_t const * fec4 = fd_store_query( map, &mr4 );
  fd_store_fec_t const * fec5 = fd_store_query( map, &mr5 );
  fd_store_fec_t const * fec6 = fd_store_query( map, &mr6 );
  FD_TEST( fec0 );
  FD_TEST( fec1 );
  FD_TEST( fec2 );
  FD_TEST( fec3 );
  FD_TEST( fec4 );
  FD_TEST( fec5 );
  FD_TEST( fec6 );

  /* A subsequent query must miss and a second publish is a no-op. */
  FD_TEST( fd_store_publish( store, map, 2UL )==1UL );
  FD_TEST( !fd_store_query( map, &mr1 ) );
  FD_TEST( !fd_store_publish( store, map, 2UL ) );
  FD_TEST( insert( store, map, &mr8 ) );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_file_create( fd_wksp_t * wksp ) {
  FD_TEST( !unlink( TEST_PAYLOAD_PATH ) || errno==ENOENT );

  ulong footprint = fd_store_footprint( 2UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 2UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    0UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 16UL;
  FD_TEST( access( TEST_PAYLOAD_PATH, F_OK ) && errno==ENOENT );

  int fd = fd_store_file_create( TEST_PAYLOAD_PATH, store->wire_off, store->disk_max_shreds, 0UL );
  FD_TEST( fd>=0 );
  struct stat st[1];
  FD_TEST( !fstat( fd, st ) );
  FD_TEST( (ulong)st->st_size==fd_store_tail_off( store ) && fd_store_tail_off( store )==fd_store_tbl_off( store )+64UL*sizeof(fd_shredb_tbl_rec_t) );
  FD_TEST( (ulong)st->st_blocks*512UL<store->disk_max_shreds*sizeof(fd_shredb_entry_t) );

  uchar value = 0xa5U;
  FD_TEST( pwrite( fd, &value, 1UL, 0 )==1L );

  char proc_path[ 64 ];
  FD_TEST( fd_cstr_printf_check( proc_path, sizeof(proc_path), NULL, "/proc/self/fd/%d", fd ) );
  int ro_fd = open( proc_path, O_RDONLY );
  FD_TEST( ro_fd>=0 );
  uchar observed = 0U;
  FD_TEST( pread( ro_fd, &observed, 1UL, 0 )==1L );
  FD_TEST( observed==value );
  errno = 0;
  FD_TEST( pwrite( ro_fd, &value, 1UL, 0 )<0L && errno==EBADF );
  close( ro_fd );
  close( fd );

  /* Reopening keeps the previous contents and resizes to the new ring
     and tail. */
  store->disk_max_shreds = 32UL;
  fd = fd_store_file_create( TEST_PAYLOAD_PATH, store->wire_off, store->disk_max_shreds, 4096UL );
  FD_TEST( fd>=0 );
  FD_TEST( !fstat( fd, st ) );
  FD_TEST( (ulong)st->st_size==fd_store_tail_off( store )+4096UL );
  observed = 0U;
  FD_TEST( pread( fd, &observed, 1UL, 0 )==1L && observed==value );
  close( fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_pread_all( void ) {
  int fd = open( TEST_PAYLOAD_PATH, O_RDWR | O_CREAT | O_TRUNC, (mode_t)0600 );
  FD_TEST( fd>=0 );

  uchar src[ 32 ];
  uchar dst[ 33 ];
  for( ulong i=0UL; i<sizeof(src); i++ ) src[ i ] = (uchar)i;
  FD_TEST( !store_pwrite_all( fd, src, sizeof(src), 0 ) );
  FD_TEST( !store_pread_all ( fd, dst, sizeof(src), 0 ) );
  FD_TEST( !memcmp( src, dst, sizeof(src) ) );

  close( fd );
}

void
test_query_miss( fd_wksp_t * wksp ) {
  ulong  fec_max     = 16;
  void * mem         = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, 1UL ), 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( store );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( store, map ) );

  fd_hash_t mr0 = { .ul = { 0xdeadbeefUL } };
  FD_TEST( !fd_store_query( map, &mr0 ) );

  for( ulong i=0UL; i<fec_max; i++ ) {
    fd_hash_t mr = { .ul = { i, 0xaUL } };
    insert( store, map, &mr );
    FD_TEST( fd_store_query( map, &mr ) );
  }

  fd_hash_t missing = { .ul = { fec_max, 0xaUL } };
  FD_TEST( !fd_store_query( map, &missing ) );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_disk_index_footprint( void ) {
  ulong fp_no_disk = fd_store_footprint( 8UL, 31840UL,  0UL, 0UL, 0UL, 1UL );
  ulong fp_50_gib  = fd_store_footprint( 8UL, 31840UL, 50UL, 0UL, 0UL, 1UL );
  /* 8B ring pool + 2-bit states + slot map bucket array (max_shreds/16
     rounded up to 2^22 heads) + per-slot hints and table counts. */
  ulong m = fd_shredb_max_shreds( 50UL );
  FD_TEST( fd_shredb_disk_chain_cnt( m )==(1UL<<22) );
  FD_TEST( fp_50_gib-fp_no_disk==fd_ulong_align_up( fd_shredb_slot_map_footprint( 1UL<<22 ) + 8UL*m + 8UL*fd_shredb_state_word_cnt( m ) + 12UL*fd_shredb_max_slots( 50UL ), 4096UL ) );
  FD_TEST( fd_shredb_tbl_rec_cnt( m )>2UL*m && fd_shredb_tbl_rec_cnt( 1UL<<22 )==(1UL<<24) ); /* 5 GiB ring is 2^22 cells */

  /* A 4 TiB ring fits the 32-bit index. */
  ulong ring_4_tib = fd_shredb_max_shreds( 4096UL );
  FD_TEST( ring_4_tib==3435973836UL && ring_4_tib<UINT_MAX );
  FD_TEST( fd_store_footprint( 8UL, 31840UL, 4096UL, 0UL, 0UL, 1UL )>0UL );
}

void
test_fec_data_max( fd_wksp_t * wksp ) {
  ulong fec_max = 8;

  FD_TEST( fd_shredb_max_slots( 1UL )==fd_shredb_max_shreds( 1UL )/FD_FEC_SHRED_CNT );
  FD_TEST( fd_store_footprint( fec_max, 31840UL, FD_SHREDB_MAX_SIZE_GIB,     0UL, 0UL, 1UL )>0UL );
  FD_TEST( fd_store_footprint( fec_max, 31840UL, FD_SHREDB_MAX_SIZE_GIB+1UL, 0UL, 0UL, 1UL )==0UL );
  FD_TEST( fd_store_footprint( fec_max, 31840UL, 50UL, 0UL, 0UL, 1UL )<(4UL<<30) );
  FD_TEST( !fd_store_payload_slot_sz( ULONG_MAX ) );
  FD_TEST( !fd_store_footprint( fec_max, ULONG_MAX, 0UL, 1UL, 0UL, 1UL ) );
  FD_TEST( !fd_store_footprint( fec_max, (ulong)UINT_MAX+1UL, 0UL, 1UL, 0UL, 1UL ) );
  FD_TEST( !fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, ULONG_MAX, 1UL ) );

  /* With shred_cache_bytes==0, the RAM cache can hold all live FECs, so
     the footprint scales with the aligned payload slot size.  With a
     bounded cache, footprint scales with the cache budget instead. */
  ulong fp_fixed = fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, 1UL );
  ulong fp_var   = fd_store_footprint( fec_max, 63985UL, 0UL, 0UL, 0UL, 1UL );
  ulong fp_cap   = fd_store_footprint( fec_max, 63985UL, 0UL, 2UL*fd_store_payload_slot_sz( 63985UL ), 0UL, 1UL );
  FD_TEST( fp_fixed );
  FD_TEST( fp_var );
  FD_TEST( fp_var > fp_fixed );
  FD_TEST( fp_cap < fp_var );

  void * mem         = fd_wksp_alloc_laddr( wksp, fd_store_align(), fp_var, 1UL );
  fd_store_t * st    = fd_store_join( fd_store_new( mem, fec_max, 63985UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st );
  FD_TEST( st->fec_data_max == 63985UL );

  FD_TEST( st->payload_slot_sz >= 63985UL );
  FD_TEST( fd_ulong_is_aligned( st->payload_slot_sz, FD_STORE_PAYLOAD_PAGE_SZ ) );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( st, map ) );

  fd_hash_t mr0 = { { 0 } };
  fd_hash_t mr1 = { { 1 } };
  fd_store_fec_t * fec0 = insert_payload( st, map, -1, &mr0, 0xAA, 63985UL );
  fd_store_fec_t * fec1 = insert_payload( st, map, -1, &mr1, 0xBB, 63985UL );
  uchar * data0 = cache_data_laddr( st ) + (ulong)fec0->data_idx*st->payload_slot_sz + FD_STORE_PAYLOAD_HDR_SZ;
  uchar * data1 = cache_data_laddr( st ) + (ulong)fec1->data_idx*st->payload_slot_sz + FD_STORE_PAYLOAD_HDR_SZ;

  FD_TEST( fec0->data_idx != fec1->data_idx );
  FD_TEST( st->payload_slot_sz >= 63985UL );
  FD_TEST( fec0->data_sz==63985UL && fec1->data_sz==63985UL );

  FD_TEST( data0[ 63984UL ] == 0xAA );
  FD_TEST( data1[ 63984UL ] == 0xBB );

  fd_store_fec_data_view_t view[1];
  FD_TEST( !fd_store_fec_data_view( st, -1, fec0, view ) );
  FD_TEST( view->fec==fec0 );
  FD_TEST( !view->flags );
  FD_TEST( view->data[ 63984UL ] == 0xAA );
  fd_store_fec_data_view_release( st, view );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );

  mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), fp_fixed, 1UL );
  st  = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st );
  FD_TEST( st->fec_data_max == 31840UL );

  FD_TEST( fd_store_map_ljoin( st, map ) );

  fec0  = insert_payload( st, map, -1, &mr0, 0xCC, 31840UL );
  fec1  = insert_payload( st, map, -1, &mr1, 0xDD, 31840UL );
  data0 = cache_data_laddr( st ) + (ulong)fec0->data_idx*st->payload_slot_sz + FD_STORE_PAYLOAD_HDR_SZ;
  data1 = cache_data_laddr( st ) + (ulong)fec1->data_idx*st->payload_slot_sz + FD_STORE_PAYLOAD_HDR_SZ;

  FD_TEST( fec0->data_idx != fec1->data_idx );
  FD_TEST( st->payload_slot_sz >= 31840UL );

  FD_TEST( data0[ 31839UL ] == 0xCC );
  FD_TEST( data1[ 31839UL ] == 0xDD );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );
}

void
test_fec_sets_arena( fd_wksp_t * wksp ) {
  ulong fec_max     = 4UL;
  ulong fec_set_cnt = 5UL;

  ulong fp_without = fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, 1UL );
  ulong fp_with    = fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, fec_set_cnt, 1UL );
  FD_TEST( fp_with > fp_without );

  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), fp_with, 1UL );
  fd_store_t * st = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, fec_set_cnt, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st );
  FD_TEST( st->fec_set_cnt==fec_set_cnt );

  fd_fec_set_t * fec_sets = fd_store_fec_sets( st );
  FD_TEST( fec_sets );
  FD_TEST( fd_ulong_is_aligned( (ulong)fec_sets, alignof(fd_fec_set_t) ) );

  fec_sets[ 0 ].data_shred_rcvd = 0x12345678U;
  fec_sets[ 4 ].parity_shred_rcvd = 0x87654321U;
  FD_TEST( fec_sets[ 0 ].data_shred_rcvd==0x12345678U );
  FD_TEST( fec_sets[ 4 ].parity_shred_rcvd==0x87654321U );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );
}

void
test_spill( fd_wksp_t * wksp ) {
  ulong fec_max      = 3UL;
  ulong fec_data_max = 64UL;
  ulong cache_bytes  = 2UL * fd_store_payload_slot_sz( fec_data_max );

  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, fec_data_max, 0UL, cache_bytes, 0UL, 1UL ), 1UL );
  fd_store_t * st = fd_store_join( fd_store_new( mem, fec_max, fec_data_max, 0UL, cache_bytes, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st );
  FD_TEST( st->cache_slot_cnt==2UL );
  FD_TEST( st->cache_free_cnt==2UL );
  FD_TEST( st->spill_slot_cnt==0UL );
  FD_TEST( st->spill_free_cnt==0UL );
  FD_TEST( st->fec_spill_cnt==0UL );

  int fd = store_file_open( st, O_RDWR );
  FD_TEST( fd>=0 );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( st, map ) );

  fd_hash_t mr0 = { { 0 } };
  fd_hash_t mr1 = { { 1 } };
  fd_hash_t mr2 = { { 2 } };
  fd_store_fec_t * fec0 = insert_payload_slot( st, map, fd, &mr0, 0UL, 0xA0, fec_data_max );
  fd_store_fec_t * fec1 = insert_payload_slot( st, map, fd, &mr1, 2UL, 0xB0, fec_data_max );
  fd_store_fec_t * fec2 = insert_payload_slot( st, map, fd, &mr2, 1UL, 0xC0, fec_data_max );
  FD_TEST( st->cache_slot_cnt-st->cache_free_cnt==2UL );
  FD_TEST( st->fec_spill_cnt==1UL );
  FD_TEST( st->spill_slot_cnt==1UL );
  FD_TEST( st->spill_free_cnt==0UL );

  struct stat spill_stat0[1];
  FD_TEST( !fstat( fd, spill_stat0 ) );

  FD_TEST( fec0->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( fec1->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( fec2->data_state==FD_STORE_FEC_DATA_RAM_READY );

  fd_store_fec_data_view_t view[1];
  FD_TEST( !fd_store_fec_data_view( st, fd, fec0, view ) );
  FD_TEST( view->fec==fec0 );
  FD_TEST( view->flags==FD_STORE_FEC_DATA_VIEW_SPILL );
  FD_TEST( view->data[0]==0xA0 );
  FD_TEST( view->data[fec_data_max-1UL]==0xA0 );
  FD_TEST( view->shred_sz[0]==(ushort)fec_data_max && !view->shred_sz[1] ); /* header spills with the payload */
  fd_store_fec_data_view_t second_view[1];
  FD_TEST( fd_store_fec_data_view( st, fd, fec0, second_view )==-1 );
  FD_TEST( !second_view->data && !second_view->fec && !second_view->flags );
  fd_store_fec_data_view_release( st, view );
  FD_TEST( fec0->data_state==FD_STORE_FEC_DATA_DISK );

  FD_TEST( !fd_store_fec_data_view( st, fd, fec2, view ) );
  FD_TEST( view->fec==fec2 );
  FD_TEST( !view->flags );
  FD_TEST( view->data[0]==0xC0 );
  fd_store_fec_data_view_release( st, view );

  /* Recycle fec0's spill slot for the payload that was already read. */
  uint reused_idx = fec0->data_idx;
  FD_TEST( fd_store_publish( st, map, 1UL )==1UL );
  FD_TEST( st->spill_slot_cnt==1UL );
  FD_TEST( st->spill_free_cnt==1UL );

  fd_hash_t mr3 = { { 3 } };
  fd_store_fec_t * fec3 = insert_payload_slot( st, map, fd, &mr3, 2UL, 0xD0, fec_data_max );
  FD_TEST( fec3->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( fec2->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( fec2->data_idx==reused_idx );
  FD_TEST( st->spill_slot_cnt==1UL );
  FD_TEST( st->spill_free_cnt==0UL );
  FD_TEST( !fd_store_fec_data_view( st, fd, fec2, view ) );
  FD_TEST( view->data[0]==0xC0 );
  fd_store_fec_data_view_release( st, view );
  struct stat spill_stat1[1];
  FD_TEST( !fstat( fd, spill_stat1 ) );
  FD_TEST( spill_stat1->st_blocks==spill_stat0->st_blocks );

  /* A freed slot keeps its disk blocks for the next spill. */
  FD_TEST( fd_store_publish( st, map, 2UL )==1UL );
  FD_TEST( st->spill_free_cnt==1UL && st->spill_slot_cnt==1UL );
  struct stat freed_stat[1];
  FD_TEST( !fstat( fd, freed_stat ) );
  FD_TEST( freed_stat->st_blocks==spill_stat0->st_blocks );

  close( fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );
}

/* Spill slots in use stay a dense prefix: churn reuses freed slots, so
   the file's spill blocks track the most payloads spilled at once, not
   the number of spills. */

void
test_spill_high_water( fd_wksp_t * wksp ) {
  ulong fec_max      = 16UL;
  ulong fec_data_max = 64UL;
  ulong cache_bytes  = 1UL * fd_store_payload_slot_sz( fec_data_max );

  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, fec_data_max, 0UL, cache_bytes, 0UL, 1UL ), 1UL );
  fd_store_t * st = fd_store_join( fd_store_new( mem, fec_max, fec_data_max, 0UL, cache_bytes, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st && st->cache_slot_cnt==1UL );
  int fd = store_file_open( st, O_RDWR );
  FD_TEST( fd>=0 );
  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( st, map ) );
  struct stat stat0[1];
  FD_TEST( !fstat( fd, stat0 ) );

  /* Five payloads through a one-slot cache: four spill to slots 0..3. */
  fd_hash_t mr[ 5 ];
  for( ulong i=0UL; i<5UL; i++ ) {
    mr[ i ] = (fd_hash_t){ { (uchar)(i+1UL) } };
    insert_payload_slot( st, map, fd, &mr[ i ], i, (uchar)(0xA0+i), fec_data_max );
  }
  FD_TEST( st->spill_slot_cnt==4UL && st->fec_spill_cnt==4UL );
  struct stat peak[1];
  FD_TEST( !fstat( fd, peak ) );
  FD_TEST( peak->st_blocks>stat0->st_blocks );

  /* 100 rounds of remove-oldest, insert-new keep four spilled at once:
     every spill reuses a freed slot, so no slot past the prefix is ever
     touched and the file does not grow. */
  for( ulong r=0UL; r<100UL; r++ ) {
    FD_TEST( fd_store_publish( st, map, r+1UL )==1UL );
    mr[ r%5UL ] = (fd_hash_t){ .ul = { 0x100UL+r } };
    fd_store_fec_t * fec = insert_payload_slot( st, map, fd, &mr[ r%5UL ], r+5UL, (uchar)r, fec_data_max );
    FD_TEST( fec );
  }
  FD_TEST( st->spill_slot_cnt==4UL && st->fec_spill_cnt==104UL );
  struct stat churn[1];
  FD_TEST( !fstat( fd, churn ) );
  FD_TEST( churn->st_blocks==peak->st_blocks );

  /* Freeing everything keeps the blocks: the high-water mark stays. */
  FD_TEST( fd_store_publish( st, map, 105UL )==5UL );
  FD_TEST( !st->spill_live_cnt && st->spill_free_cnt==4UL && st->spill_slot_cnt==4UL );
  struct stat freed[1];
  FD_TEST( !fstat( fd, freed ) );
  FD_TEST( freed->st_blocks==peak->st_blocks );

  close( fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );
}

void
test_preevict( fd_wksp_t * wksp ) {
  ulong fec_max      = 4UL;
  ulong fec_data_max = 64UL;
  ulong cache_bytes  = 2UL * fd_store_payload_slot_sz( fec_data_max );

  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, fec_data_max, 0UL, cache_bytes, 0UL, 1UL ), 1UL );
  fd_store_t * st = fd_store_join( fd_store_new( mem, fec_max, fec_data_max, 0UL, cache_bytes, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st );
  int fd = store_file_open( st, O_RDWR );
  FD_TEST( fd>=0 );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( st, map ) );
  fd_hash_t mr0 = { { 0 } };
  fd_hash_t mr1 = { { 1 } };
  fd_hash_t mr2 = { { 2 } };
  fd_hash_t mr3 = { { 3 } };
  fd_store_fec_t * fec0 = insert_payload( st, map, fd, &mr0, 0xA0, fec_data_max );
  insert_payload( st, map, fd, &mr1, 0xB0, fec_data_max );

  fd_store_fec_cache_stats_t stats[1];
  fd_store_fec_cache_stats_query( st, stats );
  FD_TEST( !stats->free_cnt && stats->target==1UL && stats->low_water==1UL );

  fd_store_fec_spill_stats_t spill[1];
  FD_TEST( fd_store_fec_data_preevict( st, fd, spill ) );
  FD_TEST( spill->write_cnt==1UL && spill->write_bytes==fec_data_max );
  FD_TEST( fec0->data_state==FD_STORE_FEC_DATA_DISK );

  uint data_idx;
  FD_TEST( fd_store_fec_data_reserve( st, fd, &data_idx, spill ) );
  FD_TEST( !spill->write_cnt );
  ushort shred_sz[ FD_FEC_SHRED_CNT ] = { (ushort)fec_data_max };
  fd_store_fec_t * fec2;
  FD_TEST( !fd_store_insert( st, map, &mr2, 0UL, 0UL, data_idx, (uint)fec_data_max, shred_sz, &fec2 ) && fec2 );

  FD_TEST( fd_store_fec_data_reserve( st, fd, &data_idx, spill ) );
  FD_TEST( spill->write_cnt==1UL );
  fd_store_fec_t * fec3;
  FD_TEST( !fd_store_insert( st, map, &mr3, 0UL, 0UL, data_idx, 0U, shred_sz, &fec3 ) && fec3 );

  close( fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );
}

void
test_pinned_spill( fd_wksp_t * wksp ) {
  ulong fec_max      = 4UL;
  ulong fec_data_max = 64UL;
  ulong cache_bytes  = 2UL * fd_store_payload_slot_sz( fec_data_max );

  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, fec_data_max, 0UL, cache_bytes, 0UL, 1UL ), 1UL );
  fd_store_t * st = fd_store_join( fd_store_new( mem, fec_max, fec_data_max, 0UL, cache_bytes, 0UL, FD_SHRED_BLK_MAX, 0UL, 1UL ) );
  FD_TEST( st );
  int fd = store_file_open( st, O_RDWR );
  FD_TEST( fd>=0 );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( st, map ) );
  fd_hash_t mr0 = { { 0 } };
  fd_hash_t mr1 = { { 1 } };
  fd_hash_t mr2 = { { 2 } };
  fd_hash_t mr3 = { { 3 } };
  fd_store_fec_t * fec0 = insert_payload( st, map, fd, &mr0, 0xA0, fec_data_max );
  fd_store_fec_t * fec1 = insert_payload( st, map, fd, &mr1, 0xB0, fec_data_max );

  fd_store_fec_data_view_t view[1];
  FD_TEST( !fd_store_fec_data_view( st, fd, fec0, view ) );
  FD_TEST( st->cache_pinned_cnt==1UL );
  FD_TEST( view->data[0]==0xA0 );

  fd_store_fec_t * fec2 = insert_payload( st, map, fd, &mr2, 0xC0, fec_data_max );
  FD_TEST( fec0->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( fec1->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( fec2->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( view->data[0]==0xA0 );

  fd_store_fec_data_view_release( st, view );
  FD_TEST( !st->cache_pinned_cnt );
  FD_TEST( st->cache_lru_head==fec0->data_idx && st->cache_lru_tail==fec2->data_idx ); /* unpinned goes to the head */
  FD_TEST( cache_lru_laddr( st )[ fec0->data_idx ].next==fec2->data_idx && cache_lru_laddr( st )[ fec2->data_idx ].prev==fec0->data_idx );

  fd_store_fec_t * fec3 = insert_payload( st, map, fd, &mr3, 0xD0, fec_data_max );
  FD_TEST( fec0->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( fec2->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( fec3->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( st->fec_spill_cnt==2UL );
  FD_TEST( st->fec_spill_bytes==2UL*fec_data_max );

  close( fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( st ) ) );
}

/* disk_root returns a merkle root for shred's FEC set, derived from
   (slot, idx/FD_FEC_SHRED_CNT) so re-inserting a (slot,idx) repeats its
   (root,idx). */

static fd_hash_t
disk_root( ulong slot,
           uint  fec_idx ) {
  fd_hash_t root;
  for( ulong i=0UL; i<4UL; i++ ) root.ul[ i ] = fd_ulong_hash( (slot<<20) ^ ((ulong)fec_idx<<2) ^ i );
  return root;
}

static int
disk_insert( fd_store_t *       store,
             int                disk_fd,
             fd_shred_t const * shred ) {
  fd_hash_t root = disk_root( shred->slot, shred->idx/FD_FEC_SHRED_CNT );
  return fd_store_disk_insert( store, disk_fd, shred, &root );
}

static fd_store_t * disk_concurrent_store;
static int          disk_concurrent_fd;
static uchar        disk_concurrent_shred[ FD_TILE_MAX ][ FD_SHRED_MAX_SZ ];
static int          disk_concurrent_result[ FD_TILE_MAX ];
static atomic_ulong disk_concurrent_go;
static int          disk_concurrent_alt;

static fd_shred_t *
disk_make_shred( uchar buf[ FD_SHRED_MAX_SZ ],
                 ulong slot,
                 uint  idx,
                 uchar marker ) {
  fd_memset( buf, 0, FD_SHRED_MAX_SZ );
  fd_shred_t * shred = fd_type_pun( buf );
  shred->variant   = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
  shred->slot      = slot;
  shred->idx       = idx;
  shred->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ+1UL);
  buf[ FD_SHRED_DATA_HEADER_SZ ] = marker;
  return shred;
}

static int
disk_tile_insert_concurrent( int argc FD_PARAM_UNUSED,
                             char ** argv FD_PARAM_UNUSED ) {
  ulong tile_idx = fd_tile_idx();
  while( !atomic_load_explicit( &disk_concurrent_go, memory_order_acquire ) ) FD_SPIN_PAUSE();
  fd_shred_t const * shred = (fd_shred_t const *)fd_type_pun_const( disk_concurrent_shred[ tile_idx ] );
  fd_hash_t root = disk_root( shred->slot, disk_concurrent_alt ? 1000U : 0U );
  disk_concurrent_result[ tile_idx ] = fd_store_disk_insert( disk_concurrent_store, disk_concurrent_fd, shred, &root );
  return 0;
}

void
test_disk_query_highest( fd_wksp_t * wksp ) {
  ulong fec_max      = 8UL;
  ulong fec_data_max = 31840UL;
  ulong footprint    = fd_store_footprint( fec_max, fec_data_max, 1UL, 0UL, 0UL, 1UL );
  void * mem         = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, fec_max, fec_data_max, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 64UL;

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  struct stat file_stat[1];
  FD_TEST( !fstat( disk_fd, file_stat ) );
  FD_TEST( (ulong)file_stat->st_size==fd_store_tail_off( store ) );
  FD_TEST( (ulong)file_stat->st_blocks*512UL<store->disk_max_shreds*sizeof(fd_shredb_entry_t) );
  FD_TEST( (ulong)file_stat->st_blocks*512UL<(ulong)file_stat->st_size );

  uchar buf[ FD_SHRED_MAX_SZ ];
  fd_memset( buf, 0, sizeof(buf) );
  fd_shred_t * shred = (fd_shred_t *)fd_type_pun( buf );
  shred->variant   = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
  shred->slot      = 42UL;
  shred->idx       = 3U;
  shred->data.size = (ushort)FD_SHRED_DATA_HEADER_SZ;

  FD_TEST( disk_insert( store, disk_fd, shred )==FD_STORE_DISK_INSERT_SUCCESS );

  uchar out[ FD_SHRED_MAX_SZ ];
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, 42UL, 3U, out )>0 );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, 42UL, 4U, out )==FD_STORE_DISK_QUERY_MISS );

  fd_store_disk_stats_t stats[1];
  FD_TEST( !fd_store_disk_stats_query( store, stats ) );
  FD_TEST( stats->shred_cnt==1UL );
  FD_TEST( stats->current_bytes==sizeof(fd_shredb_entry_t) );
  FD_TEST( stats->allocated_bytes==sizeof(fd_shredb_entry_t) );
  FD_TEST( stats->insert_cnt==1UL );
  FD_TEST( stats->write_bytes==sizeof(fd_shredb_entry_t) );

  fd_shredb_entry_t raw_entry[1];
  FD_TEST( pread( disk_fd, raw_entry, sizeof(fd_shredb_entry_t), (off_t)store->wire_off )==(long)sizeof(fd_shredb_entry_t) );
  ulong first_shred_sz = fd_shred_sz( shred );
  FD_TEST( first_shred_sz<FD_SHRED_MAX_SZ );
  FD_TEST( raw_entry->shred_sz==first_shred_sz );
  /* Every byte past the shred is zero through the end of the struct
     (the writer only zeroes that tail, not the whole entry). */
  for( ulong i=__builtin_offsetof( fd_shredb_entry_t, shred )+first_shred_sz; i<sizeof(fd_shredb_entry_t); i++ ) {
    FD_TEST( !((uchar const *)raw_entry)[ i ] );
  }
  ulong first_tag = raw_entry->tag;

  fd_memset( buf, 0, sizeof(buf) );
  shred->variant   = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
  shred->slot      = 43UL;
  shred->idx       = 3U;
  shred->data.size = (ushort)FD_SHRED_DATA_HEADER_SZ;
  shred->data.flags = FD_SHRED_DATA_FLAG_SLOT_COMPLETE;

  FD_TEST( disk_insert( store, disk_fd, shred )==FD_STORE_DISK_INSERT_SUCCESS );
  /* An unrelated metadata update does not invalidate this binding. */
  FD_TEST( pread( disk_fd, raw_entry, sizeof(fd_shredb_entry_t), (off_t)store->wire_off )==(long)sizeof(fd_shredb_entry_t) );
  FD_TEST( raw_entry->tag==first_tag );

  FD_TEST( fd_store_disk_query_highest( store, disk_fd, 43UL, 4U, out )>0 );
  fd_shred_t const * result = (fd_shred_t const *)fd_type_pun_const( out );
  FD_TEST( result->slot==43UL );
  FD_TEST( result->idx==3U );
  FD_TEST( result->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE );

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_disk_many_wraps( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 16UL;

  /* Start 5 laps before 2^54 tickets, the old tag wrap. */
  ulong first_ticket = (1UL<<54)-80UL;
  atomic_store_explicit( &store->disk_reservation_head, first_ticket, memory_order_relaxed );

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar out[ FD_SHRED_MAX_SZ ];

  /* Cross 2^54 and overwrite the 16-cell ring repeatedly. */
  for( ulong i=0UL; i<160UL; i++ ) {
    FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, i/4UL, (uint)(i%4UL), (uchar)i ) )==FD_STORE_DISK_INSERT_SUCCESS );
    if( i==79UL ) FD_TEST( fd_store_disk_query( store, disk_fd, 19UL, 3U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==79U );
  }

  /* Only the last ringful remains readable. */
  FD_TEST( atomic_load_explicit( &store->disk_cnt, memory_order_relaxed )==16UL );
  for( ulong i=144UL; i<160UL; i++ ) {
    int sz = fd_store_disk_query( store, disk_fd, i/4UL, (uint)(i%4UL), out );
    FD_TEST( sz>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==(uchar)i );
  }
  FD_TEST( fd_store_disk_query( store, disk_fd, 35UL, 3U, out )==FD_STORE_DISK_QUERY_MISS );

  /* Snapshot a live cell before replacing it. */
  disk_view_t stale;
  fd_rwlock_read( &store->disk_lock );
  FD_TEST( !disk_query_prepare_read_locked( store, fd_shredb_key_pack( 39UL, 3U ), &stale ) );
  fd_rwlock_unread( &store->disk_lock );

  /* Masked-ticket tags' ABA case: 2^30 (or 2^54) tickets later the ring
     index repeats.  The view still sees the cell's next ticket go by. */
  ulong stale_ticket = first_ticket+159UL;
  ulong next_ticket  = stale_ticket+(1UL<<30);
  FD_TEST( stale.head==stale_ticket+1UL );
  FD_TEST( (ulong)stale.ring_idx==next_ticket%store->disk_max_shreds );
  atomic_store_explicit( &store->disk_reservation_head, next_ticket, memory_order_relaxed );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 1000UL, 0U, 0xe0U ) )==FD_STORE_DISK_INSERT_SUCCESS );

  /* The head rejects the stale view; the new shred is readable.  A view
     is good up to its cell's next ticket and no further. */
  fd_rwlock_read( &store->disk_lock );
  FD_TEST( disk_query_finish_read_locked( store, stale )==FD_STORE_DISK_QUERY_BUSY );
  fd_rwlock_unread( &store->disk_lock );
  FD_TEST( fd_store_disk_query( store, disk_fd, 1000UL, 0U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xe0U );
  disk_view_t view;
  fd_rwlock_read( &store->disk_lock );
  FD_TEST( !disk_query_prepare_read_locked( store, fd_shredb_key_pack( 1000UL, 0U ), &view ) );
  fd_rwlock_unread( &store->disk_lock );
  for( ulong i=0UL; i<17UL; i++ ) {
    fd_rwlock_read( &store->disk_lock );
    FD_TEST( disk_query_finish_read_locked( store, view )==(i<16UL ? 0 : FD_STORE_DISK_QUERY_BUSY) );
    fd_rwlock_unread( &store->disk_lock );
    FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 2000UL+i, 0U, 0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  }

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

/* Several versions of one (slot,idx): the slot map serves the first
   stored, the root map serves each, and both follow ring eviction. */

void
test_disk_versions( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 4UL;

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  ulong const slot = 50UL;
  uint  const idx  = 3U;
  fd_hash_t root_a = disk_root( 1000UL, 0U );
  fd_hash_t root_b = disk_root( 1001UL, 0U );
  fd_hash_t root_c = disk_root( 1002UL, 0U );
  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar out[ FD_SHRED_MAX_SZ ];

  /* Two versions are both stored and addressable by root; (slot,idx)
     keeps the first. */
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot, idx, 0xa0U ), &root_a )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot, idx, 0xb0U ), &root_b )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( atomic_load_explicit( &store->disk_cnt, memory_order_relaxed )==2UL );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xa0U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_a.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xa0U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_b.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xb0U );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot, 0U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xa0U );

  /* Only the root prefix is keyed and checked */
  fd_hash_t root_b_tail = root_b; root_b_tail.uc[ 31 ] ^= 1;
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_b_tail.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xb0U );

  /* Wrong idx or unknown root misses */
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_a.uc, idx+1U, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_c.uc, idx,    out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_a.uc, FD_SHRED_BLK_MAX, out )==FD_STORE_DISK_QUERY_MISS );

  /* The same offset in the next FEC set is another key */
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_a.uc, idx+FD_FEC_SHRED_CNT, out )==FD_STORE_DISK_QUERY_MISS );

  /* Re-inserting a stored (root,idx) does not take a ring cell */
  ulong head = atomic_load_explicit( &store->disk_reservation_head, memory_order_relaxed );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot, idx, 0xb1U ), &root_b )==FD_STORE_DISK_INSERT_DUP );
  FD_TEST( atomic_load_explicit( &store->disk_reservation_head, memory_order_relaxed )==head );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_b.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xb0U );

  /* Fill the four-cell ring, then overwrite version A's cell.  (slot,idx)
     misses even though version B is still stored under its root. */
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot+1UL, 0U, 0xc0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot+1UL, 1U, 0xc1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot+1UL, 2U, 0xc2U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_a.uc, idx, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot, idx, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_b.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xb0U );
  FD_TEST( atomic_load_explicit( &store->disk_cnt, memory_order_relaxed )==4UL );

  /* With (slot,idx) free again, the next new version takes it */
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot, idx, 0xd0U ), &root_c )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xd0U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_c.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xd0U );

  /* That insert overwrote version B's cell */
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_b.uc, idx, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( atomic_load_explicit( &store->disk_cnt, memory_order_relaxed )==4UL );

  /* An evicted (root,idx) can be stored again */
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot, idx, 0xa1U ), &root_a )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, slot, root_a.uc, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xa1U );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot, idx, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xd0U );

  /* A root is required */
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot, idx, 0U ), NULL )==FD_STORE_DISK_INSERT_ERR );

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

/* Reformat the empty slot map with a tiny bucket count so distinct
   keys collide in one chain.  Call after fd_store_new and before any
   disk insertion. */
static void
test_force_disk_chain_cnt( fd_wksp_t *  wksp,
                           fd_store_t * store,
                           ulong        chain_cnt ) {
  FD_TEST( fd_shredb_slot_map_new( fd_wksp_laddr_fast( wksp, store->shred_map_gaddr ), chain_cnt, 42UL ) );
}

/* Versions are keyed by (slot,root,idx): a shred that shares only the
   root and idx%32 with a stored one is stored too.  Exact repeats of
   either version take no ticket and dedup reads the table once later
   versions exist.  Overwriting a recorded cell retires its record, so
   the table never holds more records than cells.  The file keeps the
   seed-42 records of test_disk_versions, which another boot's gen
   ignores. */
void
test_disk_root_offset_alias( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    43UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 4UL;

  test_force_disk_chain_cnt( wksp, store, 1UL );
  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  fd_hash_t root   = disk_root( 500UL, 0U );
  fd_hash_t root_b = disk_root( 501UL, 0U );
  uchar     buf[ FD_SHRED_MAX_SZ ];
  uchar     out[ FD_SHRED_MAX_SZ ];
  uint *    tbl_cnt = disk_tbl_cnt_laddr( store );

  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 10UL, 0U, 0xa0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, 11UL, 3U, 0xb0U ), &root )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, 11UL, 35U, 0xc0U ), &root )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 11UL, root.uc, 3U,  out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xb0U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 11UL, root.uc, 35U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xc0U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 12UL, root.uc, 3U,  out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( !tbl_cnt[ 11UL % store->disk_max_slots ] );

  /* A second version of (11,3) goes to the table. */
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, 11UL, 3U, 0xd0U ), &root_b )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( tbl_cnt[ 11UL % store->disk_max_slots ]==1U );
  FD_TEST( fd_store_disk_query( store, disk_fd, 11UL, 3U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xb0U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 11UL, root_b.uc, 3U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xd0U );

  /* Exact repeats of both versions are no-ops. */
  ulong head = atomic_load_explicit( &store->disk_reservation_head, memory_order_relaxed );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, 11UL, 3U, 0xe0U ), &root   )==FD_STORE_DISK_INSERT_DUP );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, 11UL, 3U, 0xe1U ), &root_b )==FD_STORE_DISK_INSERT_DUP );
  FD_TEST( atomic_load_explicit( &store->disk_reservation_head, memory_order_relaxed )==head );

  /* The ring wraps onto (10,0) then the first version (11,3): the next
     version of (11,3) becomes the first and is linked. */
  fd_hash_t root_c = disk_root( 502UL, 0U );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 13UL, 0U, 0xf0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, 11UL, 3U, 0xf1U ), &root_c )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, 11UL, 3U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf1U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 11UL, root.uc,   3U, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 11UL, root_b.uc, 3U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xd0U );

  /* Overwrite the recorded cell: its record and count go with it. */
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 14UL, 0U, 0xf2U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 14UL, 1U, 0xf3U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( !tbl_cnt[ 11UL % store->disk_max_slots ] );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, 11UL, root_b.uc, 3U, out )==FD_STORE_DISK_QUERY_MISS );
  fd_shredb_tbl_rec_t rec[1];
  for( ulong pos=0UL; pos<fd_shredb_tbl_rec_cnt( store->disk_max_shreds ); pos++ ) {
    disk_tbl_read( store, disk_fd, pos, rec );
    FD_TEST( rec->gen!=store->disk_tbl_gen );
  }

  /* Slots 2^(32-key_idx_bits) apart share a map key.  The older first
     version keeps it, the newer gets an ALIAS record, and both are
     served as first versions, as are later versions of the newer. */
  ulong const slot  = 20UL;
  ulong const alias = slot + (1UL<<(32UL-store->key_idx_bits));
  FD_TEST( store->key_idx_bits==14UL );
  FD_TEST( disk_map_key( store, fd_shredb_key_pack( alias, 5U ) )==disk_map_key( store, fd_shredb_key_pack( slot, 5U ) ) );
  fd_hash_t root_x = disk_root( 3000UL, 0U );
  fd_hash_t root_y = disk_root( 3001UL, 0U );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot, 5U, 0xe0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( !fd_store_disk_probe( store, alias, 6U ) );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, alias, 5U, 0xf0U ), &root_x )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( tbl_cnt[ alias % store->disk_max_slots ]==1U );
  FD_TEST( fd_store_disk_query( store, disk_fd, alias, 5U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf0U );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot,  5U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xe0U );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, alias, 0U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf0U );
  FD_TEST( fd_store_disk_probe( store, alias, 5U ) );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, alias, 5U, 0xf1U ), &root_x )==FD_STORE_DISK_INSERT_DUP );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, alias, 5U, 0xf2U ), &root_y )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( tbl_cnt[ alias % store->disk_max_slots ]==2U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, alias, root_y.uc, 5U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf2U );
  FD_TEST( fd_store_disk_query_root( store, disk_fd, alias, root_x.uc, 5U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf0U );
  FD_TEST( fd_store_disk_query( store, disk_fd, alias, 5U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf0U );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, alias, 5U, 0xf3U ), &root_y )==FD_STORE_DISK_INSERT_DUP );

  /* Overwriting every alias record drops it */
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot+10UL+i, 0U, 0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( !tbl_cnt[ alias % store->disk_max_slots ] );
  FD_TEST( fd_store_disk_query( store, disk_fd, alias, 5U, out )==FD_STORE_DISK_QUERY_MISS );
  for( ulong pos=0UL; pos<fd_shredb_tbl_rec_cnt( store->disk_max_shreds ); pos++ ) {
    disk_tbl_read( store, disk_fd, pos, rec );
    FD_TEST( rec->gen!=store->disk_tbl_gen );
  }

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_disk_concurrent_writes( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = fd_ulong_max( 16UL, 2UL*fd_tile_cnt() );
  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  /* Round 1 stores first versions through the slot map, round 2 a later
     version of each at once through the version table. */
  ulong tile_cnt = fd_tile_cnt();
  for( disk_concurrent_alt=0; disk_concurrent_alt<2; disk_concurrent_alt++ ) {
    for( ulong tile_idx=0UL; tile_idx<tile_cnt; tile_idx++ ) {
      disk_make_shred( disk_concurrent_shred[ tile_idx ], 100UL+tile_idx, 0U, (uchar)tile_idx );
      disk_concurrent_result[ tile_idx ] = FD_STORE_DISK_INSERT_ERR;
    }

    disk_concurrent_store = store;
    disk_concurrent_fd    = disk_fd;
    atomic_store_explicit( &disk_concurrent_go, 0UL, memory_order_relaxed );
    for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ )
      fd_tile_exec_new( tile_idx, disk_tile_insert_concurrent, 0, NULL );
    atomic_store_explicit( &disk_concurrent_go, 1UL, memory_order_release );
    FD_TEST( !disk_tile_insert_concurrent( 0, NULL ) );
    for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ )
      fd_tile_exec_delete( fd_tile_exec( tile_idx ), NULL );

    uchar out[ FD_SHRED_MAX_SZ ];
    for( ulong tile_idx=0UL; tile_idx<tile_cnt; tile_idx++ ) {
      FD_TEST( disk_concurrent_result[ tile_idx ]==FD_STORE_DISK_INSERT_SUCCESS );
      FD_TEST( fd_store_disk_query( store, disk_fd, 100UL+tile_idx, 0U, out )>0 );
      fd_hash_t root = disk_root( 100UL+tile_idx, disk_concurrent_alt ? 1000U : 0U );
      FD_TEST( fd_store_disk_query_root( store, disk_fd, 100UL+tile_idx, root.uc, 0U, out )>0 );
    }
    FD_TEST( atomic_load_explicit( &store->disk_cnt, memory_order_relaxed )==(ulong)(disk_concurrent_alt+1)*tile_cnt );
  }

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_disk_slot_hint( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 4UL;

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  ulong const stride = store->disk_max_slots;
  ulong const slot_a = 17UL;
  ulong const slot_b = slot_a + stride;
  ulong const slot_c = slot_b + stride;
  ulong const slot_d = slot_c + stride;
  FD_TEST( stride>8UL && slot_d<FD_SHREDB_KEY_SLOT_MAX );
  FD_TEST( slot_a%stride==slot_b%stride && slot_b%stride==slot_c%stride && slot_c%stride==slot_d%stride );

  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar out[ FD_SHRED_MAX_SZ ];

  /* A newer slot that wraps onto this bucket replaces the stale owner
     even when its shred index is lower. */
  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_a, 10U, 0xa1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_b, 5U, 0xb1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot_b, 5U, out )>0 );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0xb1U );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_b, 0U, out )>0 );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0xb1U );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_a, 0U, out )==FD_STORE_DISK_QUERY_BUSY );

  /* Monotonicity still applies within one slot. */
  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_b, 3U, 0xb2U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_b, 0U, out )>0 );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0xb1U );

  /* The next modulo generation can take ownership in the same way. */
  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_c, 11U, 0xc1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_c, 0U, out )>0 );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0xc1U );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_a, 0U, out )==FD_STORE_DISK_QUERY_BUSY );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot_a, 10U, out )>0 );

  /* Advance the four-cell ring until slot_c:11 is evicted.  The hint is
     intentionally never lowered or removed, so a missing hinted exact
     key must return SCAN_LIMIT rather than a false lower result. */
  for( ulong i=0UL; i<4UL; i++ )
    FD_TEST( disk_insert( store, disk_fd,
                                   disk_make_shred( buf, slot_a+1UL+i, 0U, (uchar)(0xd0U+i) ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot_c, 11U, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_c, 0U, out )==FD_STORE_DISK_QUERY_SCAN_LIMIT );

  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_c, 3U, 0xc2U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot_c, 3U, out )>0 );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0xc2U );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_c, 0U, out )==FD_STORE_DISK_QUERY_SCAN_LIMIT );
  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_c, FD_SHRED_BLK_MAX, 0xc3U ) )==FD_STORE_DISK_INSERT_ERR );

  /* A fresh modulo generation must be serviceable from shred zero; it
     must not wait to exceed slot_c's stale index 11 watermark. */
  FD_TEST( disk_insert( store, disk_fd,
                                 disk_make_shred( buf, slot_d, 0U, 0xe0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_d, 0U, out )>0 );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0xe0U );

  /* A root-only version must not replace another slot's hint. */
  ulong const slot_e = slot_d + stride;
  ulong const slot_f = slot_e + stride;
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot_e, 0U, 0xf0U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot_f, 0U, 0xf1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  fd_hash_t other_root = disk_root( slot_e+1UL, 0U );
  FD_TEST( fd_store_disk_insert( store, disk_fd, disk_make_shred( buf, slot_e, 0U, 0xf2U ), &other_root )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_f, 0U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0xf1U );

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

/* The probe must never say miss when the query would hit, return
   BUSY or return SCAN_LIMIT; it may say maybe when the query misses. */

void
test_disk_probe( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 4UL;

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  ulong const stride = store->disk_max_slots;
  ulong const slot_a = 17UL;
  ulong const slot_b = slot_a + stride;
  ulong const slot_z = slot_a + 1UL; /* never inserted, own bucket */

  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar out[ FD_SHRED_MAX_SZ ];

  /* Empty store: everything is a certain miss. */
  FD_TEST( !fd_store_disk_probe( store, slot_a, 0U ) );
  FD_TEST( !fd_store_disk_probe( store, slot_a, UINT_MAX ) );
  FD_TEST( !fd_store_disk_probe( store, slot_a, (uint)store->max_shreds_per_block ) );
  FD_TEST( !fd_store_disk_probe( store, FD_SHREDB_KEY_SLOT_MAX, 0U ) );
  FD_TEST( !fd_store_disk_probe( NULL, slot_a, 0U ) );

  /* Exact hit and highest hit; other shreds of the slot still miss. */
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot_a, 10U, 0xa1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST(  fd_store_disk_probe( store, slot_a, 10U ) );
  FD_TEST(  fd_store_disk_probe( store, slot_a, UINT_MAX ) );
  FD_TEST( !fd_store_disk_probe( store, slot_a, 9U ) );
  FD_TEST( !fd_store_disk_probe( store, slot_z, UINT_MAX ) );
  FD_TEST( !fd_store_disk_probe( store, slot_z, 10U ) );

  /* A colliding slot takes the hint: the query for slot_a now returns
     BUSY, so the probe must still say maybe. */
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot_b, 5U, 0xb1U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_a, 0U, out )==FD_STORE_DISK_QUERY_BUSY );
  FD_TEST( fd_store_disk_probe( store, slot_a, UINT_MAX ) );
  FD_TEST( fd_store_disk_probe( store, slot_b, UINT_MAX ) );
  FD_TEST( fd_store_disk_probe( store, slot_a, 10U ) );
  FD_TEST( fd_store_disk_probe( store, slot_b, 5U ) );

  /* Evict slot_a:10 through the four-cell ring.  The exact probe now
     misses for certain; the hint is never lowered, so the highest
     query returns SCAN_LIMIT and the probe keeps saying maybe. */
  for( ulong i=0UL; i<4UL; i++ )
    FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot_a+2UL+i, 0U, (uchar)(0xd0U+i) ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot_b, 5U, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( !fd_store_disk_probe( store, slot_b, 5U ) );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot_b, 0U, out )==FD_STORE_DISK_QUERY_SCAN_LIMIT );
  FD_TEST( fd_store_disk_probe( store, slot_b, UINT_MAX ) );

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_disk_lazy_highest( fd_wksp_t * wksp ) {
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    42UL, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 2UL;

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );
  uchar buf[ FD_SHRED_MAX_SZ ];
  uint idxs[3] = { 15000U, 0U, 0U };
  ulong slots[3] = { 7UL, 7UL, 8UL };
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_memset( buf, 0, sizeof(buf) );
    fd_shred_t * shred = fd_type_pun( buf );
    shred->variant   = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
    shred->slot      = slots[i];
    shred->idx       = idxs[i];
    shred->data.size = (ushort)FD_SHRED_DATA_HEADER_SZ;
    FD_TEST( disk_insert( store, disk_fd, shred )==FD_STORE_DISK_INSERT_SUCCESS );
  }

  uchar out[ FD_SHRED_MAX_SZ ];
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, 7UL, 0U, out )==FD_STORE_DISK_QUERY_SCAN_LIMIT );
  FD_TEST( fd_store_disk_query( store, disk_fd, 7UL, 0U, out )>0 );

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

void
test_disk_collision_eviction( fd_wksp_t * wksp ) {
  ulong const seed = 42UL;
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,
                                                    seed, 1UL ) );
  FD_TEST( store );
  store->disk_max_shreds = 2UL;
  test_force_disk_chain_cnt( wksp, store, 1UL );

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  /* Force both maps' keys into a single bucket, then wrap after two
     entries to exercise removal in the middle of each chain. */
  ulong keys[ 3 ] = { fd_shredb_key_pack( 7UL, 1U ),
                      fd_shredb_key_pack( 8UL, 1U ),
                      fd_shredb_key_pack( 9UL, 1U ) };

  uchar payloads[ 3 ] = { 1U, 2U, 3U };
  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar out[ FD_SHRED_MAX_SZ ];
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_memset( buf, 0, sizeof(buf) );
    fd_shred_t * shred = (fd_shred_t *)fd_type_pun( buf );
    shred->variant   = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
    shred->slot      = fd_shredb_key_slot( keys[ i ] );
    shred->idx       = fd_shredb_key_shred_idx( keys[ i ] );
    shred->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ+1UL);
    buf[ FD_SHRED_DATA_HEADER_SZ ] = payloads[ i ];

    FD_TEST( disk_insert( store, disk_fd, shred )==FD_STORE_DISK_INSERT_SUCCESS );
  }

  FD_TEST( fd_store_disk_query( store, disk_fd, fd_shredb_key_slot( keys[ 0 ] ), fd_shredb_key_shred_idx( keys[ 0 ] ), out )==FD_STORE_DISK_QUERY_MISS );
  for( ulong i=1UL; i<3UL; i++ ) {
    FD_TEST( fd_store_disk_query( store, disk_fd, fd_shredb_key_slot( keys[ i ] ), fd_shredb_key_shred_idx( keys[ i ] ), out )>0 );
    FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==payloads[ i ] );
  }

  /* A malformed in-memory header must not make the fixed-size disk
     entry copy past either its source or destination buffer. */
  fd_memset( buf, 0, sizeof(buf) );
  fd_shred_t * oversized = (fd_shred_t *)fd_type_pun( buf );
  oversized->variant   = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
  oversized->slot      = 9UL;
  oversized->idx       = 0U;
  oversized->data.size = USHRT_MAX;
  FD_TEST( disk_insert( store, disk_fd, oversized )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, 9UL, 0U, out )==(int)FD_SHRED_MIN_SZ );

  /* A busy ring cell consumes a ticket so the next insert can try a
     different cell. */
  fd_rwlock_write( &store->disk_lock );
  ulong state = disk_cell_state( store, 0UL );
  disk_cell_state_set( store, 0UL, FD_SHREDB_CELL_WRITING );
  fd_rwlock_unwrite( &store->disk_lock );
  ulong head = atomic_load_explicit( &store->disk_reservation_head, memory_order_relaxed );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 10UL, 0U, 4U ) )==FD_STORE_DISK_INSERT_ERR );
  FD_TEST( atomic_load_explicit( &store->disk_reservation_head, memory_order_relaxed )==head+1UL );

  fd_rwlock_write( &store->disk_lock );
  disk_cell_state_set( store, 0UL, state );
  fd_rwlock_unwrite( &store->disk_lock );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, 10UL, 0U, 4U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query( store, disk_fd, 9UL, 1U, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==3U );

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

/* The batch insert must leave the same bytes on disk, the same index
   state and the same per-shred results as the single-shred insert.
   Two stores with the same seed take the same sequence of shreds, one
   through fd_store_disk_insert and one through
   fd_store_disk_insert_batch in frag-sized groups; the sequence wraps
   the ring several times (so a batch straddles the wrap), repeats keys
   (exact duplicates skip, other versions publish), refuses out-of-range
   idxs mid batch, and lands colliding hash chains. */

#define TEST_BATCH_PATH "/tmp/test_store_batch_payload.db"

static void
disk_batch_fill( fd_store_t * store,
                 int          disk_fd,
                 ulong        seed,
                 int          batched,
                 int *        results,
                 ulong        shred_cnt ) {
  fd_rng_t _rng[1]; fd_rng_t * r = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
  static uchar bufs[ FD_STORE_DISK_INSERT_BATCH_MAX ][ FD_SHRED_MAX_SZ ];
  static fd_shredb_entry_t entries[ FD_STORE_DISK_INSERT_BATCH_MAX ];
  fd_shred_t const * shreds[ FD_STORE_DISK_INSERT_BATCH_MAX ];
  fd_hash_t          roots [ FD_STORE_DISK_INSERT_BATCH_MAX ];
  fd_hash_t const *  rootp [ FD_STORE_DISK_INSERT_BATCH_MAX ];
  ulong done = 0UL;
  while( done<shred_cnt ) {
    ulong cnt = fd_ulong_min( shred_cnt-done, 1UL+fd_rng_ulong_roll( r, 32UL ) );
    for( ulong i=0UL; i<cnt; i++ ) {
      ulong k    = done+i;
      ulong slot = 100UL + k/6UL;                 /* six shreds per slot, so the hint moves */
      uint  idx  = (uint)(k%6UL);
      uint  roll = fd_rng_uint_roll( r, 16U );
      if( roll==0U && k>8UL ) { slot -= 1UL+(roll&1U); idx = (uint)fd_rng_uint_roll( r, 6U ); } /* duplicate key */
      if( roll==1U ) idx = (uint)store->max_shreds_per_block;                                  /* refused */
      if( roll==2U ) slot = FD_SHREDB_KEY_SLOT_MAX;                                            /* refused */
      shreds[ i ] = disk_make_shred( bufs[ i ], slot, idx, (uchar)(k*7UL+1UL) );
      ((fd_shred_t *)fd_type_pun( bufs[ i ] ))->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ+1UL+fd_rng_uint_roll( r, 900U ));
      roots[ i ] = disk_root( slot, idx/FD_FEC_SHRED_CNT );
      if( roll==3U ) roots[ i ].ul[ 0 ] ^= 1UL; /* another version of the key */
      rootp[ i ] = &roots[ i ];
    }
    if( batched ) {
      fd_store_disk_insert_batch( store, disk_fd, shreds, rootp, cnt, entries, results+done );
    } else {
      for( ulong i=0UL; i<cnt; i++ ) results[ done+i ] = fd_store_disk_insert( store, disk_fd, shreds[ i ], rootp[ i ] );
    }
    done += cnt;
  }
  fd_rng_delete( fd_rng_leave( r ) );
}

void
test_disk_insert_batch( fd_wksp_t * wksp ) {
  ulong const seed      = 42UL;
  ulong const shred_cnt = 4000UL;
  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );

  void * mem_a = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  void * mem_b = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  fd_store_t * a = fd_store_join( fd_store_new( mem_a, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX, seed, 1UL ) );
  fd_store_t * b = fd_store_join( fd_store_new( mem_b, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX, seed, 1UL ) );
  FD_TEST( a && b );
  a->disk_max_shreds = 1000UL; /* 4000 shreds wrap the ring four times */
  b->disk_max_shreds = 1000UL;
  FD_TEST( a->disk_max_slots==b->disk_max_slots );

  FD_TEST( !unlink( TEST_PAYLOAD_PATH ) || errno==ENOENT );
  FD_TEST( !unlink( TEST_BATCH_PATH   ) || errno==ENOENT );
  int fd_a = fd_store_file_create( TEST_PAYLOAD_PATH, a->wire_off, a->disk_max_shreds, 0UL );
  int fd_b = fd_store_file_create( TEST_BATCH_PATH,   b->wire_off, b->disk_max_shreds, 0UL );
  FD_TEST( fd_a>=0 && fd_b>=0 );

  static int results_a[ 4000 ];
  static int results_b[ 4000 ];
  disk_batch_fill( a, fd_a, seed, 0, results_a, shred_cnt );
  disk_batch_fill( b, fd_b, seed, 1, results_b, shred_cnt );

  ulong ok = 0UL, err = 0UL;
  for( ulong i=0UL; i<shred_cnt; i++ ) {
    FD_TEST( results_a[ i ]==results_b[ i ] );
    ok  += results_a[ i ]==FD_STORE_DISK_INSERT_SUCCESS;
    err += results_a[ i ]==FD_STORE_DISK_INSERT_ERR;
  }
  FD_TEST( ok>3000UL && err>100UL ); /* both paths were exercised */

  /* Byte-identical files, version table included */
  ulong file_sz = fd_store_tail_off( a );
  static uchar chunk_a[ 1UL<<20 ];
  static uchar chunk_b[ 1UL<<20 ];
  for( ulong off=0UL; off<file_sz; off+=sizeof(chunk_a) ) {
    ulong sz = fd_ulong_min( sizeof(chunk_a), file_sz-off );
    FD_TEST( !store_pread_all( fd_a, chunk_a, sz, (off_t)off ) );
    FD_TEST( !store_pread_all( fd_b, chunk_b, sz, (off_t)off ) );
    FD_TEST( !memcmp( chunk_a, chunk_b, sz ) );
  }

  /* Identical index: every cell tag and key, the slot hints and the
     counters. */
  for( ulong i=0UL; i<a->disk_max_shreds; i++ ) {
    fd_shredb_ring_entry_t const * cell_a = disk_ring_pool_laddr( a )+i;
    fd_shredb_ring_entry_t const * cell_b = disk_ring_pool_laddr( b )+i;
    FD_TEST( disk_cell_state( a, i )==disk_cell_state( b, i ) );
    FD_TEST( cell_a->key==cell_b->key );
    FD_TEST( disk_cell_recorded_locked( a, (uint)i )==disk_cell_recorded_locked( b, (uint)i ) );
  }
  for( ulong i=0UL; i<a->disk_max_slots; i++ ) FD_TEST( disk_tbl_cnt_laddr( a )[ i ]==disk_tbl_cnt_laddr( b )[ i ] );
  for( ulong i=0UL; i<a->disk_max_slots; i++ ) {
    FD_TEST( atomic_load_explicit( disk_slot_hint_laddr( a )+i, memory_order_relaxed )==
             atomic_load_explicit( disk_slot_hint_laddr( b )+i, memory_order_relaxed ) );
  }
  fd_store_disk_stats_t stats_a[1], stats_b[1];
  FD_TEST( !fd_store_disk_stats_query( a, stats_a ) && !fd_store_disk_stats_query( b, stats_b ) );
  FD_TEST( stats_a->shred_cnt      ==stats_b->shred_cnt       );
  FD_TEST( stats_a->current_bytes  ==stats_b->current_bytes   );
  FD_TEST( stats_a->allocated_bytes==stats_b->allocated_bytes );
  FD_TEST( stats_a->insert_cnt     ==stats_b->insert_cnt      );
  FD_TEST( stats_a->write_bytes    ==stats_b->write_bytes     );
  FD_TEST( stats_a->insert_cnt==ok );

  /* Every live key reads back the same through both stores. */
  uchar out_a[ FD_SHRED_MAX_SZ ];
  uchar out_b[ FD_SHRED_MAX_SZ ];
  for( ulong slot=100UL; slot<100UL+shred_cnt/6UL+1UL; slot++ ) {
    for( uint idx=0U; idx<6U; idx++ ) {
      int sz_a = fd_store_disk_query( a, fd_a, slot, idx, out_a );
      int sz_b = fd_store_disk_query( b, fd_b, slot, idx, out_b );
      FD_TEST( sz_a==sz_b );
      if( sz_a>0 ) FD_TEST( !memcmp( out_a, out_b, (ulong)sz_a ) );
    }
    int hi_a = fd_store_disk_query_highest( a, fd_a, slot, 0U, out_a );
    int hi_b = fd_store_disk_query_highest( b, fd_b, slot, 0U, out_b );
    FD_TEST( hi_a==hi_b );
    if( hi_a>0 ) FD_TEST( !memcmp( out_a, out_b, (ulong)hi_a ) );
  }

  /* A batch on a store without disk, and an empty batch, refuse cleanly. */
  int results[ 2 ];
  fd_shredb_entry_t entries[ 2 ];
  uchar buf[ FD_SHRED_MAX_SZ ];
  fd_shred_t const * one[ 2 ] = { disk_make_shred( buf, 1UL, 0U, 1U ), disk_make_shred( buf, 1UL, 1U, 1U ) };
  fd_hash_t root1 = disk_root( 1UL, 0U );
  fd_hash_t const * one_root[ 2 ] = { &root1, &root1 };
  FD_TEST( !fd_store_disk_insert_batch( a, -1, one, one_root, 2UL, entries, results ) );
  FD_TEST( results[ 0 ]==FD_STORE_DISK_INSERT_ERR && results[ 1 ]==FD_STORE_DISK_INSERT_ERR );
  FD_TEST( !fd_store_disk_insert_batch( a, fd_a, one, one_root, 0UL, entries, results ) );

  close( fd_a );
  close( fd_b );
  FD_TEST( !unlink( TEST_BATCH_PATH ) );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( a ) ) );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( b ) ) );
}

/* max_shreds_per_block is a runtime value: a store sized for 4x
   FD_SHRED_BLK_MAX round-trips shred idxs above the production bound
   through the exact index and the per-slot highest hint, and rejects
   idxs at or beyond its own bound.  Also pins the key encoding. */

void
test_disk_max_shreds_per_block( fd_wksp_t * wksp ) {
  ulong const shred_max = 4UL*FD_SHRED_BLK_MAX;
  FD_TEST( fd_shredb_key_pack( 5UL, (uint)shred_max-1U )==((5UL<<32)|(shred_max-1UL)) );
  FD_TEST( fd_shredb_key_slot( fd_shredb_key_pack( FD_SHREDB_KEY_SLOT_MAX-1UL, 7U ) )==FD_SHREDB_KEY_SLOT_MAX-1UL );
  FD_TEST( fd_shredb_key_shred_idx( fd_shredb_key_pack( FD_SHREDB_KEY_SLOT_MAX-1UL, 7U ) )==7U );

  ulong footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  FD_TEST( !fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, 0UL,                      42UL, 1UL ) );
  FD_TEST( !fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHREDB_HINT_VALID+1UL, 42UL, 1UL ) );
  FD_TEST( !fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX,        42UL, 0UL ) ); /* no slot_to_fecs partition */
  fd_store_t * store = fd_store_join( fd_store_new( mem, 8UL, 31840UL, 1UL, 0UL, 0UL, shred_max,
                                                    42UL, 1UL ) );
  FD_TEST( store && store->max_shreds_per_block==shred_max );
  store->disk_max_shreds = 8UL;

  int disk_fd = store_file_open( store, O_RDWR );
  FD_TEST( disk_fd>=0 );

  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar out[ FD_SHRED_MAX_SZ ];
  ulong const slot = 21UL;
  uint  const lo   = FD_SHRED_BLK_MAX-1U; /* highest production idx */
  uint  const hi   = (uint)shred_max-1U;  /* highest bench idx, bit 15 set */

  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot, lo, 0x10U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot, hi, 0x20U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot, (uint)shred_max, 0x30U ) )==FD_STORE_DISK_INSERT_ERR );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, FD_SHREDB_KEY_SLOT_MAX, 0U, 0x40U ) )==FD_STORE_DISK_INSERT_ERR );

  FD_TEST( fd_store_disk_query( store, disk_fd, slot, lo, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0x10U );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot, hi, out )>0 && out[ FD_SHRED_DATA_HEADER_SZ ]==0x20U );
  FD_TEST( fd_store_disk_query( store, disk_fd, slot, (uint)shred_max, out )==FD_STORE_DISK_QUERY_MISS );
  FD_TEST( fd_store_disk_query( store, disk_fd, FD_SHREDB_KEY_SLOT_MAX, 0U, out )==FD_STORE_DISK_QUERY_MISS );

  /* The hint tracks hi, which a 15-bit hint field would have folded. */
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot, 0U, out )>0 );
  FD_TEST( ((fd_shred_t const *)fd_type_pun_const( out ))->idx==hi );
  FD_TEST( out[ FD_SHRED_DATA_HEADER_SZ ]==0x20U );
  FD_TEST( disk_insert( store, disk_fd, disk_make_shred( buf, slot, lo+1U, 0x11U ) )==FD_STORE_DISK_INSERT_SUCCESS );
  FD_TEST( fd_store_disk_query_highest( store, disk_fd, slot, 0U, out )>0 );
  FD_TEST( ((fd_shred_t const *)fd_type_pun_const( out ))->idx==hi ); /* never lowered */

  close( disk_fd );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( store ) ) );
}

/* Concurrent insert test: multiple tiles insert distinct keys into the
   shared map with no external locking.  Verifies fd_map_chain_para's
   per-chain locking correctly serializes concurrent inserts. */

static ulong        tile_go;
static ulong        num_insert = 64;
static fd_store_t * g_store;
static atomic_ulong unique_insert_success_cnt;

static int
shred_tile_insert( int argc, char ** argv ) {
  (void)argc; (void)argv;

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( g_store, map ) );

  while( !FD_VOLATILE_CONST( tile_go ) ) FD_SPIN_PAUSE();

  ulong tile_idx = fd_tile_idx();
  for( ulong i = 1; i < num_insert; i++ ) {
    fd_hash_t mr = { .ul = { (i << 16) | tile_idx } };
    fd_store_fec_t * fec;
    FD_TEST( !insert_slot( g_store, map, -1, &mr, 0UL, tile_idx, 0, 0UL, &fec ) && fec );
  }
  return 0;
}

static int
shred_tile_insert_same( int argc FD_PARAM_UNUSED,
                        char ** argv FD_PARAM_UNUSED ) {
  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( g_store, map ) );
  while( !FD_VOLATILE_CONST( tile_go ) ) FD_SPIN_PAUSE();

  fd_hash_t mr = { .ul = { 0xdeadbeefUL } };
  fd_store_fec_t * fec;
  int err = insert_slot( g_store, map, -1, &mr, 0UL, fd_tile_idx(), 0, 0UL, &fec );
  if( FD_LIKELY( !err ) ) atomic_fetch_add_explicit( &unique_insert_success_cnt, 1UL, memory_order_relaxed );
  else FD_TEST( err==FD_MAP_ERR_KEY && !fec );
  return 0;
}

void
test_concurrent( fd_wksp_t * wksp ) {
  ulong  tile_cnt = fd_tile_cnt();
  ulong  fec_max  = tile_cnt * num_insert + 16UL;
  void * mem      = fd_wksp_alloc_laddr( wksp, fd_store_align(), fd_store_footprint( fec_max, 31840UL, 0UL, 0UL, 0UL, tile_cnt ), 1UL );
  g_store         = fd_store_join( fd_store_new( mem, fec_max, 31840UL, 0UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 0UL, tile_cnt ) );
  FD_TEST( g_store );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( tile_go ) = 0;
  FD_COMPILER_MFENCE();

  for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ ) {
    fd_tile_exec_new( tile_idx, shred_tile_insert, 0, NULL );
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( tile_go ) = 1;
  FD_COMPILER_MFENCE();

  for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ ) {
    fd_tile_exec_delete( fd_tile_exec( tile_idx ), NULL );
  }

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( g_store, map ) );
  for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ ) {
    for( ulong i = 1; i < num_insert; i++ ) {
      fd_hash_t mr = { .ul = { (i << 16) | tile_idx } };
      FD_TEST( fd_store_query( map, &mr ) );
    }
  }

  /* Exactly one tile may insert this key. */
  FD_VOLATILE( tile_go ) = 0UL;
  atomic_store_explicit( &unique_insert_success_cnt, 0UL, memory_order_relaxed );
  for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ )
    fd_tile_exec_new( tile_idx, shred_tile_insert_same, 0, NULL );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( tile_go ) = 1UL;
  FD_COMPILER_MFENCE();
  FD_TEST( !shred_tile_insert_same( 0, NULL ) );
  for( ulong tile_idx=1UL; tile_idx<tile_cnt; tile_idx++ )
    fd_tile_exec_delete( fd_tile_exec( tile_idx ), NULL );
  FD_TEST( atomic_load_explicit( &unique_insert_success_cnt, memory_order_relaxed )==1UL );
  fd_hash_t unique_mr = { .ul = { 0xdeadbeefUL } };
  FD_TEST( fd_store_query( map, &unique_mr ) );

  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( g_store ) ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );

  test_disk_index_footprint();

  int require_multitile = fd_env_strip_cmdline_contains( &argc, &argv, "--require-multitile" );
  if( FD_UNLIKELY( require_multitile && fd_tile_cnt()<2UL ) )
    FD_LOG_ERR(( "--require-multitile needs at least two tile CPUs" ));

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, "gigantic"              );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 1UL                     );
  ulong        numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( 0UL ) );
  fd_wksp_t * wksp      = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  test_api         ( wksp );
  test_publish     ( wksp );
  test_insert_reserved( wksp );
  test_file_create ( wksp );
  test_pread_all   ();
  test_query_miss  ( wksp );
  test_fec_data_max( wksp );
  test_fec_sets_arena( wksp );
  test_spill       ( wksp );
  test_spill_high_water( wksp );
  test_preevict    ( wksp );
  test_pinned_spill( wksp );
  test_disk_query_highest( wksp );
  test_disk_collision_eviction( wksp );
  test_disk_many_wraps( wksp );
  test_disk_versions( wksp );
  test_disk_root_offset_alias( wksp );
  test_disk_concurrent_writes( wksp );
  test_disk_slot_hint( wksp );
  test_disk_lazy_highest( wksp );
  test_disk_probe( wksp );
  test_disk_max_shreds_per_block( wksp );
  test_disk_insert_batch( wksp );
  test_concurrent  ( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
