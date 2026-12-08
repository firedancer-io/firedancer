#include "fd_blockhash_queues.h"

#include <stdlib.h>

static fd_hash_t
make_hash( ulong x ) {
  return (fd_hash_t){ .ul = { x, x ^ 0x9e3779b97f4a7c15UL, ~x, x + 1UL } };
}

static fd_blockhash_queues_t *
create_queues( ulong   max_live_slots,
               ulong   cache_cnt,
               ulong   seed,
               void ** mem_out ) {
  ulong fp = fd_blockhash_queues_footprint( max_live_slots, cache_cnt );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_blockhash_queues_align(), fp );
  FD_TEST( mem );
  *mem_out = mem;
  fd_blockhash_queues_t * q = fd_blockhash_queues_join( fd_blockhash_queues_new( mem, max_live_slots, cache_cnt, seed ) );
  FD_TEST( q );
  return q;
}

static void
test_lifecycle( void ) {
  FD_TEST( !fd_blockhash_queues_footprint( 0UL, 1UL ) );
  FD_TEST( !fd_blockhash_queues_footprint( UINT_MAX, 1UL ) );
  FD_TEST( !fd_blockhash_queues_footprint( 16UL, 0UL ) );
  FD_TEST( !fd_blockhash_queues_new( NULL, 16UL, 2UL, 1UL ) );
  FD_TEST( !fd_blockhash_queues_join( NULL ) );

  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 8UL, 2UL, 42UL, &mem );

  uint root = fd_blockhash_queues_init( q );
  fd_blockhash_info_t last[1];
  FD_TEST( !fd_blockhash_queues_peek_last_hash( q, root ) );
  FD_TEST( !fd_blockhash_queues_peek_last( q, root, last ) );
  fd_blockhashes_t const * bhq = fd_blockhash_queues_query( q, root );
  FD_TEST( bhq );
  FD_TEST( fd_blockhash_deq_empty( bhq->d.deque ) );
  FD_TEST( !fd_blockhashes_peek_last( bhq ) );
  fd_blockhash_queues_query_fini( q );

  fd_hash_t h0 = make_hash( 1UL );
  fd_blockhash_queues_insert( q, root, &h0, 5000UL );
  FD_TEST( fd_hash_eq( fd_blockhash_queues_peek_last_hash( q, root ), &h0 ) );
  FD_TEST( fd_blockhash_queues_peek_last( q, root, last ) );
  FD_TEST( fd_hash_eq( &last->hash, &h0 ) && last->hash_index==0UL && last->lamports_per_signature==5000UL );
  bhq = fd_blockhash_queues_query( q, root );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==1UL );
  FD_TEST( fd_blockhashes_peek_last( bhq )->hash_index==0UL );
  FD_TEST( fd_blockhashes_peek_last( bhq )->lamports_per_signature==5000UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h0, 0UL )==1 );
  fd_blockhash_queues_query_fini( q );

  fd_blockhash_queues_reset( q );
  root = fd_blockhash_queues_init( q );
  bhq = fd_blockhash_queues_query( q, root );
  FD_TEST( bhq && fd_blockhash_deq_empty( bhq->d.deque ) );
  fd_blockhash_queues_query_fini( q );

  /* The largest supported snapshot index still allows one insertion. */
  fd_hash_t h1 = make_hash( 2UL );
  fd_blockhash_queues_snap_insert( q, root, &h0, ULONG_MAX-2UL, 5000UL );
  fd_blockhash_queues_insert( q, root, &h1, 5000UL );
  FD_TEST( fd_blockhash_queues_peek_last( q, root, last ) );
  FD_TEST( fd_hash_eq( &last->hash, &h1 ) && last->hash_index==ULONG_MAX-1UL );

  free( mem );
}

static void
test_snap_insert_and_gaps( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 2UL, 99UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  /* Insert in ascending order with skipped hash index (103 skipped). */
  ulong const idxs[ 4 ] = { 100UL, 101UL, 102UL, 104UL };
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_hash_t h = make_hash( idxs[ i ] );
    fd_blockhash_queues_snap_insert( q, root, &h, idxs[ i ], 5000UL + idxs[ i ] );
  }

  fd_blockhashes_t const * bhq = fd_blockhash_queues_query( q, root );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==4UL );

  for( ulong i=0UL; i<4UL; i++ ) {
    fd_blockhash_info_t const * info = fd_blockhash_deq_peek_index_const( bhq->d.deque, i );
    FD_TEST( info->hash_index==idxs[ i ] );
    FD_TEST( info->lamports_per_signature==5000UL + idxs[ i ] );
    fd_hash_t h = make_hash( idxs[ i ] );
    FD_TEST( fd_hash_eq( &info->hash, &h ) );
  }

  fd_hash_t h100 = make_hash( 100UL );
  fd_hash_t h102 = make_hash( 102UL );
  fd_hash_t h103 = make_hash( 103UL );
  fd_hash_t h104 = make_hash( 104UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h104, 0UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h102, 1UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h102, 2UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h100, 3UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h100, 4UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h103, 300UL )==0 );
  fd_blockhash_queues_query_fini( q );

  /* Child continues at last_hash_index + 1 = 105. */
  uint child = fd_blockhash_queues_new_fork( q, root );
  fd_hash_t h105 = make_hash( 105UL );
  fd_blockhash_queues_insert( q, child, &h105, 6000UL );

  bhq = fd_blockhash_queues_query( q, child );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==5UL );
  FD_TEST( fd_blockhashes_peek_last( bhq )->hash_index==105UL );
  FD_TEST( fd_blockhashes_peek_last( bhq )->lamports_per_signature==6000UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h100, 4UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h100, 5UL )==1 );
  fd_blockhash_queues_query_fini( q );

  free( mem );
}

static void
test_fork_branching( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 2UL, 7UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h_root = make_hash( 10UL );
  fd_blockhash_queues_insert( q, root, &h_root, 1000UL );

  uint f_a = fd_blockhash_queues_new_fork( q, root );
  uint f_b = fd_blockhash_queues_new_fork( q, root );

  /* Before insert, f_a sees root's queue (and gets cached). */
  FD_TEST( fd_hash_eq( fd_blockhash_queues_peek_last_hash( q, f_a ), &h_root ) );
  fd_blockhash_info_t last[1];
  FD_TEST( fd_blockhash_queues_peek_last( q, f_a, last ) );
  FD_TEST( last->lamports_per_signature==1000UL && last->hash_index==0UL );
  fd_blockhashes_t const * bhq = fd_blockhash_queues_query( q, f_a );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==1UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_root, 0UL )==1 );
  fd_blockhash_queues_query_fini( q );

  /* Inserting into already-cached f_a updates its cached queue. */
  fd_hash_t h_a = make_hash( 20UL );
  fd_hash_t h_b = make_hash( 30UL );
  fd_blockhash_queues_insert( q, f_a, &h_a, 2000UL );
  fd_blockhash_queues_insert( q, f_b, &h_b, 3000UL );
  FD_TEST( fd_hash_eq( fd_blockhash_queues_peek_last_hash( q, f_a ), &h_a ) );
  FD_TEST( fd_hash_eq( fd_blockhash_queues_peek_last_hash( q, f_b ), &h_b ) );
  FD_TEST( fd_blockhash_queues_peek_last( q, f_b, last ) && last->lamports_per_signature==3000UL && last->hash_index==1UL );

  bhq = fd_blockhash_queues_query( q, f_a );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==2UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_a, 0UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_root, 1UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_b, 300UL )==0 );
  fd_blockhash_queues_query_fini( q );

  bhq = fd_blockhash_queues_query( q, f_b );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==2UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_b, 0UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_root, 1UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_a, 300UL )==0 );
  fd_blockhash_queues_query_fini( q );

  free( mem );
}

static void
test_lru_eviction( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 2UL, 123UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h_root = make_hash( 1UL );
  fd_blockhash_queues_insert( q, root, &h_root, 100UL );

  uint forks[ 3 ];
  for( ulong i=0UL; i<3UL; i++ ) {
    forks[ i ] = fd_blockhash_queues_new_fork( q, root );
    fd_hash_t h = make_hash( 100UL + i );
    fd_blockhash_queues_insert( q, forks[ i ], &h, 200UL + i );
  }

  /* Fill both working cache slots with forks[0] (older) and forks[1] (newer). */
  fd_blockhashes_t const * q0 = fd_blockhash_queues_query( q, forks[ 0 ] );
  FD_TEST( q0 );
  fd_blockhash_queues_query_fini( q );

  fd_blockhashes_t const * q1 = fd_blockhash_queues_query( q, forks[ 1 ] );
  FD_TEST( q1 && q1!=q0 );
  fd_blockhash_queues_query_fini( q );

  /* Cache hit returns the same slot and refreshes forks[0]'s LRU. */
  FD_TEST( fd_blockhash_queues_query( q, forks[ 0 ] )==q0 );
  fd_blockhash_queues_query_fini( q );

  /* Querying forks[2] evicts forks[1] (oldest LRU, reusing q1's slot) and leaves forks[0] resident. */
  fd_blockhashes_t const * q2 = fd_blockhash_queues_query( q, forks[ 2 ] );
  FD_TEST( q2==q1 );
  fd_blockhash_queues_query_fini( q );

  FD_TEST( fd_blockhash_queues_query( q, forks[ 0 ] )==q0 );
  fd_blockhash_queues_query_fini( q );

  /* Root is always resident in its own slot. */
  fd_blockhashes_t const * qr = fd_blockhash_queues_query( q, root );
  FD_TEST( qr && qr!=q0 && qr!=q1 );
  fd_blockhash_queues_query_fini( q );

  /* Querying evicted forks[1] evicts forks[2] (reusing q1's slot) and rebuilds forks[1]. */
  fd_blockhashes_t const * q1_rebuilt = fd_blockhash_queues_query( q, forks[ 1 ] );
  FD_TEST( q1_rebuilt==q1 );
  fd_hash_t h1 = make_hash( 101UL );
  FD_TEST( fd_blockhashes_check_age( q1_rebuilt, &h1, 0UL )==1 );
  fd_blockhash_queues_query_fini( q );

  free( mem );
}

static void
test_deep_chain_301_cap( void ) {
  void * mem = NULL;
  ulong const depth = 400UL;
  fd_blockhash_queues_t * q = create_queues( depth + 8UL, 2UL, 777UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  /* Start root with a snapshot entry at hash_index 1000. */
  fd_hash_t h_snap = make_hash( 1000UL );
  fd_blockhash_queues_snap_insert( q, root, &h_snap, 1000UL, 5000UL );

  uint cur = root;
  for( ulong i=1UL; i<=depth; i++ ) {
    cur = fd_blockhash_queues_new_fork( q, cur );
    fd_hash_t h = make_hash( 1000UL + i );
    fd_blockhash_queues_insert( q, cur, &h, 5000UL + i );
  }

  /* Cold cache miss on depth=400 must stop after 301 entries without touching root. */
  fd_blockhashes_t const * bhq = fd_blockhash_queues_query( q, cur );
  FD_TEST( bhq );
  FD_TEST( fd_blockhash_deq_cnt( bhq->d.deque )==FD_BLOCKHASHES_MAX );

  ulong newest_idx = 1000UL + depth;
  ulong oldest_idx = newest_idx - (FD_BLOCKHASHES_MAX - 1UL);
  FD_TEST( fd_blockhashes_peek_last( bhq )->hash_index==newest_idx );
  FD_TEST( fd_blockhashes_peek_last( bhq )->lamports_per_signature==5000UL + depth );

  for( ulong i=0UL; i<FD_BLOCKHASHES_MAX; i++ ) {
    fd_blockhash_info_t const * info = fd_blockhash_deq_peek_index_const( bhq->d.deque, i );
    FD_TEST( info->hash_index==oldest_idx + i );
    FD_TEST( info->lamports_per_signature==5000UL + (oldest_idx + i - 1000UL) );
    fd_hash_t expected = make_hash( oldest_idx + i );
    FD_TEST( fd_hash_eq( &info->hash, &expected ) );
  }

  fd_hash_t h_oldest  = make_hash( oldest_idx );
  fd_hash_t h_evicted = make_hash( oldest_idx - 1UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_oldest,  300UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_oldest,  299UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_evicted, ULONG_MAX )==0 );
  fd_blockhash_queues_query_fini( q );

  /* Extend one more fork (incremental from cached cur) and confirm count stays 301. */
  uint next = fd_blockhash_queues_new_fork( q, cur );
  fd_hash_t h_next = make_hash( newest_idx + 1UL );
  fd_blockhash_queues_insert( q, next, &h_next, 9999UL );

  bhq = fd_blockhash_queues_query( q, next );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==FD_BLOCKHASHES_MAX );
  FD_TEST( fd_blockhashes_peek_last( bhq )->hash_index==newest_idx + 1UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_oldest, ULONG_MAX )==0 );
  fd_blockhash_queues_query_fini( q );

  free( mem );
}

static void
test_advance_root_and_purge( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 1UL, 555UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h0 = make_hash( 1UL );
  fd_hash_t h1 = make_hash( 2UL );
  fd_hash_t h2 = make_hash( 3UL );
  fd_hash_t h3 = make_hash( 4UL );
  fd_hash_t hd = make_hash( 99UL );

  fd_blockhash_queues_snap_insert( q, root, &h0, 0UL, 100UL );

  uint f1   = fd_blockhash_queues_new_fork( q, root );
  uint dead = fd_blockhash_queues_new_fork( q, root );
  fd_blockhash_queues_insert( q, f1,   &h1, 200UL );
  fd_blockhash_queues_insert( q, dead, &hd, 900UL );

  uint f2 = fd_blockhash_queues_new_fork( q, f1 );
  fd_blockhash_queues_insert( q, f2, &h2, 300UL );

  /* Populate the sole working slot with dead, then advance root to uncached f1. */
  fd_blockhashes_t const * q_dead = fd_blockhash_queues_query( q, dead );
  FD_TEST( fd_blockhashes_check_age( q_dead, &hd, 0UL )==1 );
  fd_blockhash_queues_query_fini( q );

  fd_blockhash_queues_advance_root( q, f1 );
  fd_blockhash_queues_purge_fork( q, dead );

  fd_blockhashes_t const * q_f1 = fd_blockhash_queues_query( q, f1 );
  FD_TEST( q_f1 && fd_blockhash_deq_cnt( q_f1->d.deque )==2UL );
  FD_TEST( fd_blockhashes_check_age( q_f1, &h1, 0UL )==1 );
  fd_blockhash_queues_query_fini( q );

  /* Reuse the snapshot root's slot before purging the old roots. */
  fd_blockhash_queues_advance_root( q, f2 );
  fd_blockhash_queues_purge_fork( q, root );
  fd_blockhash_queues_purge_fork( q, f1 );

  /* Descendant f3 of new root f2 reconstructs cleanly from f2. */
  uint f3 = fd_blockhash_queues_new_fork( q, f2 );
  fd_blockhash_queues_insert( q, f3, &h3, 400UL );

  fd_blockhashes_t const * q_f3 = fd_blockhash_queues_query( q, f3 );
  FD_TEST( q_f3 && fd_blockhash_deq_cnt( q_f3->d.deque )==4UL );
  FD_TEST( fd_blockhashes_check_age( q_f3, &h3, 0UL )==1 );
  FD_TEST( fd_blockhashes_check_age( q_f3, &h2, 1UL )==1 );
  FD_TEST( fd_blockhashes_check_age( q_f3, &h1, 2UL )==1 );
  FD_TEST( fd_blockhashes_check_age( q_f3, &h0, 3UL )==1 );
  fd_blockhash_queues_query_fini( q );

  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_lifecycle();
  test_snap_insert_and_gaps();
  test_fork_branching();
  test_lru_eviction();
  test_deep_chain_301_cap();
  test_advance_root_and_purge();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
