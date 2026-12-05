#include "fd_blockhashes_store.h"

#include <stdlib.h> /* aligned_alloc */

static fd_blockhashes_store_t *
store_create( void ** mem_out,
              ulong   max_live_slots,
              ulong   cache_cnt ) {
  ulong footprint = fd_blockhashes_store_footprint( max_live_slots, cache_cnt );
  FD_TEST( footprint );
  void * mem = aligned_alloc( fd_blockhashes_store_align(), footprint );
  FD_TEST( mem );
  fd_blockhashes_store_t * store = fd_blockhashes_store_join( fd_blockhashes_store_new( mem, max_live_slots, cache_cnt, 456UL ) );
  FD_TEST( store );
  *mem_out = mem;
  return store;
}

static void
test_new_join( void ) {
  FD_TEST( !fd_blockhashes_store_footprint( 0UL, 1UL ) );
  FD_TEST( !fd_blockhashes_store_footprint( 2UL, 0UL ) );
  FD_TEST( !fd_blockhashes_store_footprint( USHORT_MAX, 1UL ) );
  FD_TEST( fd_blockhashes_store_footprint( 2UL, 3UL )==fd_blockhashes_store_footprint( 2UL, 2UL ) );

  ulong  footprint = fd_blockhashes_store_footprint( 2UL, 1UL );
  void * mem       = aligned_alloc( fd_blockhashes_store_align(), footprint );
  FD_TEST( mem );
  FD_TEST( !fd_blockhashes_store_new( NULL,             2UL, 1UL, 0UL ) );
  FD_TEST( !fd_blockhashes_store_new( (uchar *)mem+1UL, 2UL, 1UL, 0UL ) );
  FD_TEST(  fd_blockhashes_store_new( mem,              2UL, 1UL, 0UL ) );
  FD_TEST( !fd_blockhashes_store_join( NULL             ) );
  FD_TEST( !fd_blockhashes_store_join( (uchar *)mem+1UL ) );
  FD_TEST(  fd_blockhashes_store_join( mem              ) );
  free( mem );
}

/* More forks than cache entries evict and rebuild in RAM with identical
   queue contents, sibling forks stay isolated, and a pinned queue is
   never evicted. */

static void
test_evict_rebuild_and_pin( void ) {
  void * mem;
  fd_blockhashes_store_t * store = store_create( &mem, 16UL, 2UL );

  ushort root = fd_blockhashes_store_init_root( store );
  FD_TEST( !fd_blockhashes_store_peek_last( store, root ) );

  fd_hash_t h0 = { .ul = { 100UL } };
  fd_hash_t h1 = { .ul = { 101UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, root, &h0, 5000UL )->hash_index==0UL );
  FD_TEST( fd_blockhashes_store_push_new( store, root, &h1, 5001UL )->hash_index==1UL );

  /* Branch two siblings off root, then extend each by two more slots
     so earlier forks are evicted from the 2-entry cache. */
  ushort a1 = fd_blockhashes_store_new_fork( store, root );
  fd_hash_t ha1 = { .ul = { 201UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, a1, &ha1, 6001UL )->hash_index==2UL );

  ushort b1 = fd_blockhashes_store_new_fork( store, root );
  fd_hash_t hb1 = { .ul = { 301UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, b1, &hb1, 7001UL )->hash_index==2UL );

  ushort a2 = fd_blockhashes_store_new_fork( store, a1 );
  fd_hash_t ha2 = { .ul = { 202UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, a2, &ha2, 6002UL )->hash_index==3UL );

  ushort b2 = fd_blockhashes_store_new_fork( store, b1 );
  fd_hash_t const * inherited = fd_blockhashes_store_peek_last_hash( store, b2 );
  FD_TEST( inherited && fd_hash_eq( inherited, &hb1 ) );
  fd_hash_t hb2 = { .ul = { 302UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, b2, &hb2, 7002UL )->hash_index==3UL );

  /* a1 and b1 were evicted, yet peek_last works without pinning. */
  FD_TEST( fd_hash_eq( fd_blockhashes_store_peek_last_hash( store, a1 ), &ha1 ) );
  FD_TEST( fd_hash_eq( fd_blockhashes_store_peek_last_hash( store, b1 ), &hb1 ) );
  FD_TEST( fd_blockhashes_store_peek_last( store, a1 )->lamports_per_signature==6001UL );

  /* Pin a2, thrash the other cache slot across a1/b1/b2, and confirm
     a2 stays at the exact same pointer while every rebuilt fork sees
     only its own lineage. */
  fd_blockhashes_t const * pinned = fd_blockhashes_store_pin( store, a2 );
  FD_TEST( fd_blockhashes_check_age( pinned, &ha2, 0UL ) );
  FD_TEST( fd_blockhashes_check_age( pinned, &ha1, 1UL ) );
  FD_TEST( fd_blockhashes_check_age( pinned, &h1,  2UL ) );
  FD_TEST( fd_blockhashes_check_age( pinned, &h0,  3UL ) );
  FD_TEST( !fd_blockhashes_check_age( pinned, &hb1, ULONG_MAX ) );
  FD_TEST( !fd_blockhashes_check_age( pinned, &hb2, ULONG_MAX ) );

  for( ulong round=0UL; round<2UL; round++ ) {
    fd_blockhashes_t const * qb2 = fd_blockhashes_store_pin( store, b2 );
    FD_TEST( fd_blockhashes_store_peek( store, b2 )==qb2 );
    FD_TEST( fd_blockhashes_check_age( qb2, &hb2, 0UL ) );
    FD_TEST( fd_blockhashes_check_age( qb2, &hb1, 1UL ) );
    FD_TEST( fd_blockhashes_check_age( qb2, &h1,  2UL ) );
    FD_TEST( !fd_blockhashes_check_age( qb2, &ha1, ULONG_MAX ) );
    fd_blockhashes_store_unpin( store, b2 );

    fd_blockhashes_t const * qa1 = fd_blockhashes_store_pin( store, a1 );
    FD_TEST( fd_blockhashes_store_peek( store, a1 )==qa1 );
    FD_TEST( fd_blockhashes_check_age( qa1, &ha1, 0UL ) );
    FD_TEST( !fd_blockhashes_check_age( qa1, &ha2, ULONG_MAX ) );
    fd_blockhashes_store_unpin( store, a1 );
  }

  /* Reusing b2's cache entry for a1 must not change its inherited hash. */
  FD_TEST( fd_hash_eq( inherited, &hb1 ) );
  FD_TEST( fd_blockhashes_store_peek( store, a2 )==pinned );
  fd_blockhashes_store_unpin( store, a2 );

  free( mem );
}

/* Advancing root folds the new root's entry into store->root, preserves
   hash_index gaps, and keeps a pinned new_root (e.g. snapmk) valid
   until unpin. */

static void
test_advance_root( void ) {
  void * mem;
  fd_blockhashes_store_t * store = store_create( &mem, 8UL, 2UL );

  ushort root = fd_blockhashes_store_init_root( store );
  fd_blockhashes_t * rbhq = fd_blockhashes_store_root( store );

  /* Populate root with a skipped hash_index (gap at index 1). */
  fd_hash_t h0 = { .ul = { 10UL } };
  fd_hash_t h2 = { .ul = { 12UL } };
  fd_blockhash_info_t * i0 = fd_blockhashes_push_new( rbhq, &h0 );
  i0->lamports_per_signature = 5000UL;
  i0->hash_index             = 0UL;
  fd_blockhash_info_t * i2 = fd_blockhashes_push_new( rbhq, &h2 );
  i2->lamports_per_signature = 5002UL;
  i2->hash_index             = 2UL;

  ushort c1 = fd_blockhashes_store_new_fork( store, root );
  fd_hash_t h3 = { .ul = { 13UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, c1, &h3, 5003UL )->hash_index==3UL );

  ushort sib = fd_blockhashes_store_new_fork( store, root );
  fd_hash_t hs = { .ul = { 99UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, sib, &hs, 9999UL )->hash_index==3UL );

  ushort c2 = fd_blockhashes_store_new_fork( store, c1 );
  fd_hash_t h4 = { .ul = { 14UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, c2, &h4, 5004UL )->hash_index==4UL );

  /* Pin c1 (simulating snapmk) while advancing root from root -> c1. */
  fd_blockhashes_t const * pinned_c1 = fd_blockhashes_store_pin( store, c1 );
  fd_blockhashes_store_advance_root( store, c1 );
  fd_blockhashes_store_release( store, root );
  fd_blockhashes_store_release( store, sib );

  /* Pinned pointer remains valid while pinned. */
  FD_TEST( fd_blockhashes_store_peek( store, c1 )==pinned_c1 );
  FD_TEST( fd_blockhashes_check_age( pinned_c1, &h3, 0UL ) );
  FD_TEST( fd_blockhashes_check_age( pinned_c1, &h2, 1UL ) );
  FD_TEST( !fd_blockhashes_check_age( pinned_c1, &h0, 2UL ) );
  FD_TEST( fd_blockhashes_check_age( pinned_c1, &h0, 3UL ) );
  fd_blockhashes_store_unpin( store, c1 );

  /* After unpin, c1's redundant cache slot is dropped and peek returns
     store->root directly with the exact same gap preserved. */
  fd_blockhashes_t const * after = fd_blockhashes_store_peek( store, c1 );
  FD_TEST( after==fd_blockhashes_store_root( store ) );
  FD_TEST( fd_blockhashes_check_age( after, &h3, 0UL ) );
  FD_TEST( !fd_blockhashes_check_age( after, &h0, 2UL ) );
  FD_TEST( fd_blockhashes_check_age( after, &h0, 3UL ) );

  /* Child c2 still rebuilds cleanly from the advanced root. */
  fd_blockhashes_t const * qc2 = fd_blockhashes_store_pin( store, c2 );
  FD_TEST( fd_blockhashes_check_age( qc2, &h4, 0UL ) );
  FD_TEST( fd_blockhashes_check_age( qc2, &h3, 1UL ) );
  FD_TEST( fd_blockhashes_check_age( qc2, &h2, 2UL ) );
  FD_TEST( !fd_blockhashes_check_age( qc2, &h0, 3UL ) );
  FD_TEST( fd_blockhashes_check_age( qc2, &h0, 4UL ) );
  fd_blockhashes_store_unpin( store, c2 );

  free( mem );
}

/* Deep chain exceeding FD_BLOCKHASHES_DEQ_MAX slots above root rebuilds
   exact deque contents and hash_index values after eviction. */

static void
test_deep_chain_eviction( void ) {
  ulong const depth = FD_BLOCKHASHES_DEQ_MAX + 20UL;
  void * mem;
  fd_blockhashes_store_t * store = store_create( &mem, depth+4UL, 2UL );

  ushort root = fd_blockhashes_store_init_root( store );
  fd_hash_t h0 = { .ul = { 0UL } };
  FD_TEST( fd_blockhashes_store_push_new( store, root, &h0, 1000UL )->hash_index==0UL );

  ushort cur = root;
  ushort mid = USHORT_MAX;
  for( ulong i=1UL; i<=depth; i++ ) {
    cur = fd_blockhashes_store_new_fork( store, cur );
    fd_hash_t h = { .ul = { i } };
    FD_TEST( fd_blockhashes_store_push_new( store, cur, &h, 1000UL+i )->hash_index==i );
    if( i==10UL ) mid = cur;
  }

  /* Evict tip by touching mid and root-child, then rebuild tip from
     scratch (hitting the path_cnt==FD_BLOCKHASHES_DEQ_MAX path). */
  ushort other = fd_blockhashes_store_new_fork( store, root );
  fd_blockhashes_t const * qmid = fd_blockhashes_store_pin( store, mid );
  FD_TEST( fd_blockhashes_peek_last( qmid )->hash_index==10UL );
  fd_blockhashes_store_unpin( store, mid );
  fd_blockhashes_store_release( store, other );

  fd_blockhashes_t const * qtip = fd_blockhashes_store_pin( store, cur );
  FD_TEST( fd_blockhash_deq_cnt( qtip->d.deque )==FD_BLOCKHASHES_DEQ_MAX );
  FD_TEST( fd_blockhashes_peek_last( qtip )->hash_index==depth );
  for( ulong i=0UL; i<=depth; i++ ) {
    fd_hash_t h = { .ul = { i } };
    int expected = (i > depth - FD_BLOCKHASHES_DEQ_MAX);
    FD_TEST( fd_blockhashes_check_age( qtip, &h, depth-i )==expected );
  }
  fd_blockhashes_store_unpin( store, cur );

  free( mem );
}

static void
test_clear_and_reset( void ) {
  void * mem;
  fd_blockhashes_store_t * store = store_create( &mem, 4UL, 2UL );

  ushort root = fd_blockhashes_store_init_root( store );
  fd_hash_t h0 = { .ul = { 1UL } };
  fd_blockhashes_store_push_new( store, root, &h0, 5000UL );

  ushort child = fd_blockhashes_store_new_fork( store, root );
  fd_hash_t h1 = { .ul = { 2UL } };
  fd_blockhashes_store_push_new( store, child, &h1, 5001UL );

  /* Clearing child empties child while leaving root intact. */
  fd_blockhashes_store_clear_fork( store, child );
  FD_TEST( !fd_blockhashes_store_peek_last( store, child ) );
  FD_TEST( fd_hash_eq( fd_blockhashes_store_peek_last_hash( store, root ), &h0 ) );

  /* Clearing root empties root. */
  fd_blockhashes_store_clear_fork( store, root );
  FD_TEST( !fd_blockhashes_store_peek_last( store, root ) );

  fd_blockhashes_store_reset( store );
  FD_TEST( fd_blockhashes_store_init_root( store )<4 );

  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_new_join();
  test_evict_rebuild_and_pin();
  test_advance_root();
  test_deep_chain_eviction();
  test_clear_and_reset();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
