#include "fd_features_store.h"

#include <stdlib.h> /* aligned_alloc */

static fd_features_store_t *
store_create( void ** mem_out,
              ulong   max_live_slots,
              ulong   cache_cnt ) {
  ulong footprint = fd_features_store_footprint( max_live_slots, cache_cnt );
  FD_TEST( footprint );
  void * mem = aligned_alloc( fd_features_store_align(), footprint );
  FD_TEST( mem );
  fd_features_store_t * store = fd_features_store_join( fd_features_store_new( mem, max_live_slots, cache_cnt ) );
  FD_TEST( store );
  *mem_out = mem;
  return store;
}

static void
test_new_join( void ) {
  FD_TEST( !fd_features_store_footprint( 0UL, 1UL ) );
  FD_TEST( !fd_features_store_footprint( 2UL, 0UL ) );
  FD_TEST( !fd_features_store_footprint( USHORT_MAX, 1UL ) );
  FD_TEST( fd_features_store_footprint( 2UL, 3UL )==fd_features_store_footprint( 2UL, 2UL ) );

  ulong  footprint = fd_features_store_footprint( 2UL, 1UL );
  void * mem       = aligned_alloc( fd_features_store_align(), footprint );
  FD_TEST( mem );
  FD_TEST( !fd_features_store_new( NULL,             2UL, 1UL ) );
  FD_TEST( !fd_features_store_new( (uchar *)mem+1UL, 2UL, 1UL ) );
  FD_TEST(  fd_features_store_new( mem,              2UL, 1UL ) );
  FD_TEST( !fd_features_store_join( NULL             ) );
  FD_TEST( !fd_features_store_join( (uchar *)mem+1UL ) );
  FD_TEST(  fd_features_store_join( mem              ) );
  free( mem );
}

/* Unchanged children share parent's fork_id; divergent siblings isolate
   their activations, survive cache eviction, and reconstruct in RAM. */

static void
test_share_diverge_and_evict( void ) {
  void * mem;
  fd_features_store_t * store = store_create( &mem, 16UL, 2UL );

  ushort root = fd_features_store_init_root( store );
  fd_features_t * rf = fd_features_store_root( store );
  rf->f[ 0 ] = 10UL;

  /* Inherited child shares root fork_id until a feature changes. */
  fd_features_store_acquire( store, root );
  ushort same = fd_features_store_apply( store, root, rf );
  FD_TEST( same==root );

  /* Divergent forks a, b, c activate distinct features across cache_cnt=2. */
  fd_features_store_acquire( store, root );
  ushort a = fd_features_store_set( store, root, 1UL, 100UL );
  FD_TEST( a!=root );

  fd_features_store_acquire( store, root );
  ushort b = fd_features_store_set( store, root, 2UL, 200UL );
  FD_TEST( b!=root && b!=a );

  fd_features_store_acquire( store, a );
  ushort a2 = fd_features_store_set( store, a, 65UL, 150UL );
  FD_TEST( a2!=a );

  fd_features_store_acquire( store, b );
  ushort b2 = fd_features_store_set( store, b, 316UL, 250UL );
  FD_TEST( b2!=b );

  /* Evicted forks still answer get() without pinning. */
  FD_TEST( fd_features_store_get( store, a,  0UL   )==10UL                );
  FD_TEST( fd_features_store_get( store, a,  1UL   )==100UL               );
  FD_TEST( fd_features_store_get( store, a,  2UL   )==FD_FEATURE_DISABLED );
  FD_TEST( fd_features_store_get( store, a,  65UL  )==FD_FEATURE_DISABLED );
  FD_TEST( fd_features_store_get( store, b,  2UL   )==200UL               );
  FD_TEST( fd_features_store_get( store, b,  1UL   )==FD_FEATURE_DISABLED );

  /* Pin a2 and thrash the other cache slot across b/b2/a. */
  fd_features_t const * pinned = fd_features_store_pin( store, a2 );
  FD_TEST( pinned->f[ 0  ]==10UL                );
  FD_TEST( pinned->f[ 1  ]==100UL               );
  FD_TEST( pinned->f[ 65 ]==150UL               );
  FD_TEST( pinned->f[ 2  ]==FD_FEATURE_DISABLED );

  for( ulong r=0UL; r<2UL; r++ ) {
    fd_features_t const * fb2 = fd_features_store_pin( store, b2 );
    FD_TEST( fd_features_store_peek( store, b2 )==fb2 );
    FD_TEST( fb2->f[ 0   ]==10UL                );
    FD_TEST( fb2->f[ 2   ]==200UL               );
    FD_TEST( fb2->f[ 316 ]==250UL               );
    FD_TEST( fb2->f[ 1   ]==FD_FEATURE_DISABLED );
    fd_features_store_unpin( store, b2 );

    fd_features_t const * fa = fd_features_store_pin( store, a );
    FD_TEST( fd_features_store_peek( store, a )==fa );
    FD_TEST( fa->f[ 1  ]==100UL               );
    FD_TEST( fa->f[ 65 ]==FD_FEATURE_DISABLED );
    fd_features_store_unpin( store, a );
  }

  FD_TEST( fd_features_store_peek( store, a2 )==pinned );
  fd_features_store_unpin( store, a2 );

  fd_features_store_release( store, same );
  fd_features_store_release( store, a2 );
  fd_features_store_release( store, a );
  fd_features_store_release( store, b2 );
  fd_features_store_release( store, b );
  free( mem );
}

/* Advancing root folds multi-hop feature activations into store->root,
   keeps a pinned new_root valid until unpin, and lets old root + pruned
   siblings release cleanly. */

static void
test_advance_root_and_multi_slot_apply( void ) {
  void * mem;
  fd_features_store_t * store = store_create( &mem, 16UL, 2UL );

  ushort root = fd_features_store_init_root( store );
  fd_features_store_root( store )->f[ 0 ] = 5UL;

  /* Sibling keeps root; c1 applies two different activation slots
     (creating a 2-hop chain above root). */
  fd_features_store_acquire( store, root );
  ushort sib = root;

  fd_features_store_acquire( store, root );
  fd_features_t next = *fd_features_store_root( store );
  next.f[ 10  ] = 100UL;
  next.f[ 200 ] = 101UL;
  ushort c1 = fd_features_store_apply( store, root, &next );
  FD_TEST( c1!=root );

  /* Child c2 inherits c1 and activates feature 300. */
  fd_features_store_acquire( store, c1 );
  ushort c2 = fd_features_store_set( store, c1, 300UL, 300UL );

  /* Pin c1 while advancing root from root -> c1. */
  fd_features_t const * pinned_c1 = fd_features_store_pin( store, c1 );
  fd_features_store_advance_root( store, c1 );
  fd_features_store_release( store, root );
  fd_features_store_release( store, sib );

  FD_TEST( fd_features_store_peek( store, c1 )==pinned_c1 );
  FD_TEST( pinned_c1->f[ 0   ]==5UL   );
  FD_TEST( pinned_c1->f[ 10  ]==100UL );
  FD_TEST( pinned_c1->f[ 200 ]==101UL );
  FD_TEST( pinned_c1->f[ 300 ]==FD_FEATURE_DISABLED );
  fd_features_store_unpin( store, c1 );

  /* After unpin, c1's cache slot drops and root holds all folded values. */
  fd_features_t const * after = fd_features_store_peek( store, c1 );
  FD_TEST( after==fd_features_store_root( store ) );
  FD_TEST( after->f[ 0   ]==5UL   );
  FD_TEST( after->f[ 10  ]==100UL );
  FD_TEST( after->f[ 200 ]==101UL );

  /* c2 still sees everything from advanced root plus its own delta. */
  fd_features_t const * fc2 = fd_features_store_pin( store, c2 );
  FD_TEST( fc2->f[ 0   ]==5UL   );
  FD_TEST( fc2->f[ 10  ]==100UL );
  FD_TEST( fc2->f[ 200 ]==101UL );
  FD_TEST( fc2->f[ 300 ]==300UL );
  fd_features_store_unpin( store, c2 );

  fd_features_store_release( store, c2 );
  free( mem );
}

static void
test_clear_and_toggle( void ) {
  void * mem;
  fd_features_store_t * store = store_create( &mem, 8UL, 2UL );

  ushort root = fd_features_store_init_root( store );
  fd_features_store_root( store )->f[ 5 ] = 0UL;

  fd_features_store_acquire( store, root );
  ushort child = fd_features_store_set( store, root, 7UL, 0UL );
  FD_TEST( fd_features_store_get( store, child, 7UL )==0UL );
  /* Toggling back to parent's value updates in place. */
  ushort same = fd_features_store_set( store, child, 7UL, FD_FEATURE_DISABLED );
  FD_TEST( same==child );
  FD_TEST( fd_features_store_get( store, child, 7UL )==FD_FEATURE_DISABLED );

  /* Clearing child leaves root untouched. */
  child = fd_features_store_clear_fork( store, child );
  FD_TEST( fd_features_store_get( store, child, 5UL )==FD_FEATURE_DISABLED );
  FD_TEST( fd_features_store_get( store, root,  5UL )==0UL                 );

  fd_features_store_release( store, child );
  root = fd_features_store_clear_fork( store, root );
  FD_TEST( fd_features_store_get( store, root, 5UL )==FD_FEATURE_DISABLED );

  fd_features_store_reset( store );
  FD_TEST( fd_features_store_init_root( store )<8 );
  free( mem );
}

/* Repeated clears on a minimal 2-bank pool reuse the unshared child
   fork in place, toggling back to FD_FEATURE_DISABLED on a detached
   fork updates in place, and a no-op apply on an uncached fork does
   not evict when all cache slots are pinned. */

static void
test_clear_inplace_and_noop_apply( void ) {
  void * mem;
  fd_features_store_t * store = store_create( &mem, 2UL, 1UL );

  ushort root = fd_features_store_init_root( store );
  fd_features_store_root( store )->f[ 0 ] = 10UL;

  fd_features_store_acquire( store, root );
  ushort child = fd_features_store_clear_fork( store, root );
  FD_TEST( child!=root );
  FD_TEST( fd_features_store_get( store, child, 0UL )==FD_FEATURE_DISABLED );

  /* Set and toggle back to disabled in place on detached fork. */
  FD_TEST( fd_features_store_set( store, child, 3UL, 0UL                 )==child );
  FD_TEST( fd_features_store_set( store, child, 3UL, FD_FEATURE_DISABLED )==child );
  FD_TEST( fd_features_store_get( store, child, 3UL )==FD_FEATURE_DISABLED );

  /* Clearing the unshared child repeatedly must reuse child in place. */
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( fd_features_store_clear_fork( store, child )==child );
  }

  /* No-op apply on an uncached fork must not evict when all cache
     slots are pinned. */
  fd_features_store_acquire( store, root );
  ushort other = fd_features_store_set( store, root, 1UL, 50UL );
  fd_features_t expected[1];
  fd_features_t const * other_ptr = fd_features_store_read( store, other, expected );
  if( other_ptr!=expected ) fd_memcpy( expected, other_ptr, sizeof(fd_features_t) );

  fd_features_t const * pinned_child = fd_features_store_pin( store, child );
  FD_TEST( fd_features_store_apply( store, other, expected )==other );
  FD_TEST( fd_features_store_peek( store, child )==pinned_child );
  fd_features_store_unpin( store, child );

  fd_features_store_release( store, other );
  fd_features_store_release( store, child );
  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_new_join();
  test_share_diverge_and_evict();
  test_advance_root_and_multi_slot_apply();
  test_clear_and_toggle();
  test_clear_inplace_and_noop_apply();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
