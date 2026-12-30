#include "fd_blockhash_queues.h"

#include <stdlib.h>

static fd_hash_t
make_hash( ulong x ) {
  return (fd_hash_t){ .ul = { x, x ^ 0x9e3779b97f4a7c15UL, ~x, x + 1UL } };
}

static fd_blockhash_queues_t *
create_queues( ulong   max_live_slots,
               ulong   seed,
               void ** mem_out ) {
  ulong fp = fd_blockhash_queues_footprint( max_live_slots );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_blockhash_queues_align(), fp );
  FD_TEST( mem );
  *mem_out = mem;
  fd_blockhash_queues_t * q = fd_blockhash_queues_join( fd_blockhash_queues_new( mem, max_live_slots, seed ) );
  FD_TEST( q );
  return q;
}

static void
test_lifecycle( void ) {
  FD_TEST( !fd_blockhash_queues_footprint( 0UL ) );
  FD_TEST( !fd_blockhash_queues_footprint( UINT_MAX ) );
  FD_TEST( !fd_blockhash_queues_footprint( ULONG_MAX ) );
  FD_TEST( !fd_blockhash_queues_new( NULL, 16UL, 1UL ) );
  FD_TEST( !fd_blockhash_queues_join( NULL ) );

  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 8UL, 42UL, &mem );
  FD_TEST( !fd_blockhash_queues_new( (uchar *)mem + 1UL, 8UL, 42UL ) );
  FD_TEST( !fd_blockhash_queues_join( (uchar *)mem + 1UL ) );

  uint root = fd_blockhash_queues_init( q );
  fd_blockhash_info_t last[1];
  FD_TEST( !fd_blockhash_queues_peek_last_hash( q, root ) );
  FD_TEST( !fd_blockhash_queues_peek_last( q, root, last ) );
  fd_blockhashes_t const * bhq = fd_blockhash_queues_peek( q, root );
  FD_TEST( bhq && fd_blockhash_deq_empty( bhq->d.deque ) && !fd_blockhashes_peek_last( bhq ) );

  fd_hash_t h0 = make_hash( 1UL );
  fd_blockhash_queues_insert( q, root, &h0, 5000UL );
  FD_TEST( fd_hash_eq( fd_blockhash_queues_peek_last_hash( q, root ), &h0 ) );
  FD_TEST( fd_blockhash_queues_peek_last( q, root, last ) && fd_hash_eq( &last->hash, &h0 ) && !last->hash_index && last->lamports_per_signature==5000UL );

  bhq = fd_blockhash_queues_pin( q, root );
  FD_TEST( bhq==fd_blockhash_queues_peek( q, root ) && fd_blockhash_deq_cnt( bhq->d.deque )==1UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h0, 0UL )==1 );
  fd_blockhash_queues_unpin( q, root );

  fd_blockhash_queues_reset( q );
  root = fd_blockhash_queues_init( q );
  FD_TEST( fd_blockhash_deq_empty( fd_blockhash_queues_peek( q, root )->d.deque ) );

  /* Largest supported snapshot index still allows one insertion. */
  fd_hash_t h1 = make_hash( 2UL );
  fd_blockhash_queues_snap_insert( q, root, &h0, ULONG_MAX-2UL, 5000UL );
  fd_blockhash_queues_insert( q, root, &h1, 5000UL );
  FD_TEST( fd_blockhash_queues_peek_last( q, root, last ) && fd_hash_eq( &last->hash, &h1 ) && last->hash_index==ULONG_MAX-1UL );

  /* Exhaust all 8 fork slots, purge and re-acquire via freelist. */
  uint kids[ 7 ];
  for( ulong r=0UL; r<2UL; r++ ) {
    for( ulong i=0UL; i<7UL; i++ ) kids[ i ] = fd_blockhash_queues_new_fork( q, root );
    for( ulong i=0UL; i<7UL; i++ ) fd_blockhash_queues_purge_fork( q, kids[ i ] );
  }

  free( mem );
}

static void
test_snap_insert_and_gaps( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 99UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  ulong const idxs[ 4 ] = { 100UL, 101UL, 102UL, 104UL }; /* 103 skipped */
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_hash_t h = make_hash( idxs[ i ] );
    fd_blockhash_queues_snap_insert( q, root, &h, idxs[ i ], 5000UL + idxs[ i ] );
  }

  fd_blockhashes_t const * bhq = fd_blockhash_queues_peek( q, root );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==4UL );
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_blockhash_info_t const * info = fd_blockhash_deq_peek_index_const( bhq->d.deque, i );
    fd_hash_t h = make_hash( idxs[ i ] );
    FD_TEST( info->hash_index==idxs[ i ] && info->lamports_per_signature==5000UL + idxs[ i ] && fd_hash_eq( &info->hash, &h ) );
  }

  fd_hash_t h100 = make_hash( 100UL ), h102 = make_hash( 102UL ), h103 = make_hash( 103UL ), h104 = make_hash( 104UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h104, 0UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h102, 1UL )==0 && fd_blockhashes_check_age( bhq, &h102, 2UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h100, 3UL )==0 && fd_blockhashes_check_age( bhq, &h100, 4UL )==1 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h103, 300UL )==0 );

  /* Child continues at last_hash_index + 1 = 105. */
  uint child = fd_blockhash_queues_new_fork( q, root );
  fd_hash_t h105 = make_hash( 105UL );
  fd_blockhash_queues_insert( q, child, &h105, 6000UL );

  bhq = fd_blockhash_queues_pin( q, child );
  FD_TEST( bhq==fd_blockhash_queues_peek( q, child ) && fd_blockhash_deq_cnt( bhq->d.deque )==5UL );
  FD_TEST( fd_blockhashes_peek_last( bhq )->hash_index==105UL && fd_blockhashes_peek_last( bhq )->lamports_per_signature==6000UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h100, 4UL )==0 && fd_blockhashes_check_age( bhq, &h100, 5UL )==1 );
  fd_blockhash_queues_unpin( q, child );

  free( mem );
}

static void
test_fork_branching( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 7UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h_root = make_hash( 10UL ), h_a = make_hash( 20UL ), h_b = make_hash( 30UL ), h_ac = make_hash( 40UL );
  fd_blockhash_queues_insert( q, root, &h_root, 1000UL );
  fd_blockhashes_t const * q_root = fd_blockhash_queues_peek( q, root );

  uint f_a  = fd_blockhash_queues_new_fork( q, root );
  uint f_b  = fd_blockhash_queues_new_fork( q, root );
  uint f_aa = fd_blockhash_queues_new_fork( q, f_a  );

  /* Unmodified descendants share root's exact queue pointer. */
  fd_blockhash_info_t last[1];
  FD_TEST( fd_hash_eq( fd_blockhash_queues_peek_last_hash( q, f_a ), &h_root ) );
  FD_TEST( fd_blockhash_queues_peek_last( q, f_a, last ) && last->lamports_per_signature==1000UL && !last->hash_index );
  FD_TEST( fd_blockhash_queues_pin( q, f_aa )==q_root && fd_blockhash_queues_peek( q, f_aa )==q_root );
  fd_blockhash_queues_unpin( q, f_aa );
  fd_blockhash_queues_purge_fork( q, f_aa );

  /* Inserts materialize independent sibling queues. */
  fd_blockhash_queues_insert( q, f_a, &h_a, 2000UL );
  fd_blockhash_queues_insert( q, f_b, &h_b, 3000UL );
  FD_TEST( fd_blockhash_queues_peek_last( q, f_b, last ) && fd_hash_eq( &last->hash, &h_b ) && last->lamports_per_signature==3000UL && last->hash_index==1UL );

  fd_blockhashes_t const * q_a = fd_blockhash_queues_pin( q, f_a );
  fd_blockhashes_t const * q_b = fd_blockhash_queues_pin( q, f_b );
  FD_TEST( q_a!=q_root && q_b!=q_root && q_b!=q_a );
  FD_TEST( fd_blockhash_deq_cnt( q_a->d.deque )==2UL && fd_blockhashes_check_age( q_a, &h_a, 0UL )==1 && fd_blockhashes_check_age( q_a, &h_b, 300UL )==0 );
  FD_TEST( fd_blockhash_deq_cnt( q_b->d.deque )==2UL && fd_blockhashes_check_age( q_b, &h_b, 0UL )==1 && fd_blockhashes_check_age( q_b, &h_a, 300UL )==0 );
  fd_blockhash_queues_unpin( q, f_b );

  /* Unmodified child shares f_a; modified child must NOT steal pinned f_a. */
  uint f_ac = fd_blockhash_queues_new_fork( q, f_a );
  FD_TEST( fd_blockhash_queues_pin( q, f_ac )==q_a && fd_blockhash_queues_peek( q, f_ac )==q_a );
  fd_blockhash_queues_unpin( q, f_ac );

  fd_blockhash_queues_insert( q, f_ac, &h_ac, 4000UL );
  fd_blockhashes_t const * q_ac = fd_blockhash_queues_pin( q, f_ac );
  FD_TEST( q_ac!=q_a && q_ac!=q_root && fd_blockhash_queues_peek( q, f_a )==q_a );
  FD_TEST( fd_blockhash_deq_cnt( q_a->d.deque )==2UL && fd_blockhash_deq_cnt( q_ac->d.deque )==3UL );
  fd_blockhash_queues_unpin( q, f_ac );
  fd_blockhash_queues_unpin( q, f_a );

  free( mem );
}

static void
test_pin_and_lru_eviction( void ) {
  void * mem = NULL;
  ulong const N = FD_BLOCKHASH_QUEUES_CACHE_CNT;
  fd_blockhash_queues_t * q = create_queues( N + 8UL, 123UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h_root = make_hash( 1UL );
  fd_blockhash_queues_insert( q, root, &h_root, 100UL );
  fd_blockhashes_t const * q_root = fd_blockhash_queues_peek( q, root );

  uint forks[ FD_BLOCKHASH_QUEUES_CACHE_CNT + 1UL ];
  for( ulong i=0UL; i<=N; i++ ) {
    forks[ i ] = fd_blockhash_queues_new_fork( q, root );
    fd_hash_t h = make_hash( 100UL + i );
    fd_blockhash_queues_insert( q, forks[ i ], &h, 200UL + i );
  }

  /* Fill all N working slots; keep 0..N-3 pinned (nested on 0). */
  fd_blockhashes_t const * ptrs[ FD_BLOCKHASH_QUEUES_CACHE_CNT ];
  for( ulong i=0UL; i<N; i++ ) {
    ptrs[ i ] = fd_blockhash_queues_pin( q, forks[ i ] );
    FD_TEST( ptrs[ i ] && ptrs[ i ]!=q_root );
    for( ulong j=0UL; j<i; j++ ) FD_TEST( ptrs[ i ]!=ptrs[ j ] );
  }
  FD_TEST( fd_blockhash_queues_pin( q, forks[ 0 ] )==ptrs[ 0 ] );
  fd_blockhash_queues_unpin( q, forks[ 0 ] );

  /* Unpin N-2 and N-1, then refresh N-2 so N-1 is LRU unpinned. */
  fd_blockhash_queues_unpin( q, forks[ N-2UL ] );
  fd_blockhash_queues_unpin( q, forks[ N-1UL ] );
  FD_TEST( fd_blockhash_queues_pin( q, forks[ N-2UL ] )==ptrs[ N-2UL ] );
  fd_blockhash_queues_unpin( q, forks[ N-2UL ] );

  /* Materializing forks[N] evicts forks[N-1], leaving root and 0..N-2 intact. */
  fd_blockhashes_t const * q_new = fd_blockhash_queues_pin( q, forks[ N ] );
  fd_hash_t h_new = make_hash( 100UL + N );
  FD_TEST( q_new==ptrs[ N-1UL ] && fd_blockhashes_check_age( q_new, &h_new, 0UL )==1 );
  fd_blockhash_queues_unpin( q, forks[ N ] );

  FD_TEST( fd_blockhash_queues_peek( q, root )==q_root );
  for( ulong i=0UL; i<N-1UL; i++ ) FD_TEST( fd_blockhash_queues_peek( q, forks[ i ] )==ptrs[ i ] );
  for( ulong i=0UL; i<N-2UL; i++ ) fd_blockhash_queues_unpin( q, forks[ i ] );

  /* Evicted forks[N-1] rebuilds cleanly. */
  fd_blockhashes_t const * q_rebuilt = fd_blockhash_queues_pin( q, forks[ N-1UL ] );
  fd_hash_t h_last = make_hash( 100UL + N - 1UL );
  FD_TEST( fd_blockhashes_check_age( q_rebuilt, &h_last, 0UL )==1 );
  fd_blockhash_queues_unpin( q, forks[ N-1UL ] );

  free( mem );
}

static void
test_deep_chain_301_cap( void ) {
  void * mem = NULL;
  ulong const depth = 400UL;
  fd_blockhash_queues_t * q = create_queues( depth + 8UL, 777UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h_snap = make_hash( 1000UL );
  fd_blockhash_queues_snap_insert( q, root, &h_snap, 1000UL, 5000UL );

  uint cur = root;
  for( ulong i=1UL; i<=depth; i++ ) {
    cur = fd_blockhash_queues_new_fork( q, cur );
    fd_hash_t h = make_hash( 1000UL + i );
    fd_blockhash_queues_insert( q, cur, &h, 5000UL + i );
  }

  /* Cold cache miss stops after FD_BLOCKHASHES_MAX entries. */
  fd_blockhashes_t const * bhq = fd_blockhash_queues_pin( q, cur );
  FD_TEST( bhq && fd_blockhash_deq_cnt( bhq->d.deque )==FD_BLOCKHASHES_MAX );

  ulong newest_idx = 1000UL + depth;
  ulong oldest_idx = newest_idx - (FD_BLOCKHASHES_MAX - 1UL);
  for( ulong i=0UL; i<FD_BLOCKHASHES_MAX; i++ ) {
    fd_blockhash_info_t const * info = fd_blockhash_deq_peek_index_const( bhq->d.deque, i );
    fd_hash_t expected = make_hash( oldest_idx + i );
    FD_TEST( info->hash_index==oldest_idx + i && info->lamports_per_signature==5000UL + (oldest_idx + i - 1000UL) && fd_hash_eq( &info->hash, &expected ) );
  }
  fd_hash_t h_oldest = make_hash( oldest_idx ), h_evicted = make_hash( oldest_idx - 1UL );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_oldest, 300UL )==1 && fd_blockhashes_check_age( bhq, &h_oldest, 299UL )==0 );
  FD_TEST( fd_blockhashes_check_age( bhq, &h_evicted, ULONG_MAX )==0 );
  fd_blockhash_queues_unpin( q, cur );

  /* Extending unpinned cur steals its slot in-place and keeps count at 301. */
  uint next = fd_blockhash_queues_new_fork( q, cur );
  fd_hash_t h_next = make_hash( newest_idx + 1UL );
  fd_blockhash_queues_insert( q, next, &h_next, 9999UL );

  fd_blockhashes_t const * bhq_next = fd_blockhash_queues_pin( q, next );
  FD_TEST( bhq_next==bhq && fd_blockhash_deq_cnt( bhq_next->d.deque )==FD_BLOCKHASHES_MAX );
  FD_TEST( fd_blockhashes_peek_last( bhq_next )->hash_index==newest_idx + 1UL && fd_blockhashes_check_age( bhq_next, &h_oldest, ULONG_MAX )==0 );
  fd_blockhash_queues_unpin( q, next );

  free( mem );
}

static void
test_advance_root_and_purge( void ) {
  void * mem = NULL;
  fd_blockhash_queues_t * q = create_queues( 16UL, 555UL, &mem );
  uint root = fd_blockhash_queues_init( q );

  fd_hash_t h0 = make_hash( 1UL ), h1 = make_hash( 2UL ), h2 = make_hash( 3UL ), h3 = make_hash( 4UL ), hd = make_hash( 99UL );
  fd_blockhash_queues_snap_insert( q, root, &h0, 0UL, 100UL );
  fd_blockhashes_t const * q_root = fd_blockhash_queues_peek( q, root );

  uint f1   = fd_blockhash_queues_new_fork( q, root );
  uint dead = fd_blockhash_queues_new_fork( q, root );
  fd_blockhash_queues_insert( q, f1,   &h1, 200UL );
  fd_blockhash_queues_insert( q, dead, &hd, 900UL );
  uint f2 = fd_blockhash_queues_new_fork( q, f1 );
  fd_blockhash_queues_insert( q, f2, &h2, 300UL );

  FD_TEST( fd_blockhashes_check_age( fd_blockhash_queues_pin( q, dead ), &hd, 0UL )==1 );
  fd_blockhash_queues_unpin( q, dead );

  /* advance_root steals unpinned old root's slot in-place. */
  fd_blockhash_queues_advance_root( q, f1 );
  fd_blockhash_queues_purge_fork( q, dead );
  fd_blockhashes_t const * q_f1 = fd_blockhash_queues_peek( q, f1 );
  FD_TEST( q_f1==q_root && fd_blockhash_deq_cnt( q_f1->d.deque )==2UL && fd_blockhashes_check_age( q_f1, &h1, 0UL )==1 );

  /* advance_root must NOT steal a pinned old root. */
  FD_TEST( fd_blockhash_queues_pin( q, f1 )==q_f1 );
  fd_blockhash_queues_advance_root( q, f2 );
  fd_blockhashes_t const * q_f2 = fd_blockhash_queues_peek( q, f2 );
  FD_TEST( q_f2 && q_f2!=q_f1 && fd_blockhash_deq_cnt( q_f2->d.deque )==3UL && fd_blockhash_deq_cnt( q_f1->d.deque )==2UL );
  fd_blockhash_queues_unpin( q, f1 );
  fd_blockhash_queues_purge_fork( q, root );
  fd_blockhash_queues_purge_fork( q, f1 );

  /* Descendant f3 reconstructs cleanly from new root f2. */
  uint f3 = fd_blockhash_queues_new_fork( q, f2 );
  fd_blockhash_queues_insert( q, f3, &h3, 400UL );
  fd_blockhashes_t const * q_f3 = fd_blockhash_queues_pin( q, f3 );
  FD_TEST( q_f3 && fd_blockhash_deq_cnt( q_f3->d.deque )==4UL );
  FD_TEST( fd_blockhashes_check_age( q_f3, &h3, 0UL )==1 && fd_blockhashes_check_age( q_f3, &h0, 3UL )==1 );
  fd_blockhash_queues_unpin( q, f3 );

  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_lifecycle();
  test_snap_insert_and_gaps();
  test_fork_branching();
  test_pin_and_lru_eviction();
  test_deep_chain_301_cap();
  test_advance_root_and_purge();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
