#include "fd_votor_loop.c"
#include "test_fd_cert_builder.h"

#define NV                 (2UL)
#define TEST_SLOT_MAX      (16UL)
#define TEST_SHRED_VERSION ((ushort)0x5a5a)

#define TEST_NS_PER_SLOT       (400000000L)

#define FD_TEST_NO_MSG( votor ) do {           \
    fd_vote_t unused_;                         \
    FD_TEST( !try_recv( (votor), &unused_ ) ); \
  } while( 0 )

#define SCRATCH_MAX (1UL<<23)

static uchar scratch_a[ SCRATCH_MAX ] __attribute__((aligned(128)));
static uchar scratch_b[ SCRATCH_MAX ] __attribute__((aligned(128)));

static fd_bls_sec_t g_sk[ NV ];
static ulong        g_hash_ctr = 0UL;

static void
genesis_hash( fd_block_hash_t * out ) {
  fd_memset( out, 0, sizeof(fd_block_hash_t) );
}

static void
random_hash( fd_block_hash_t * out ) {
  fd_memset( out, 0, sizeof(fd_block_hash_t) );
  FD_STORE( ulong, out->uc,     0x9000UL + (++g_hash_ctr) );
  FD_STORE( ulong, out->uc+8UL, 0xc0ffee00UL ^ g_hash_ctr );
}

static fd_block_id_t
genesis_block_id( void ) {
  fd_block_id_t b; b.slot = 0UL; genesis_hash( &b.hash );
  return b;
}

static void
create_validators( void ) {
  for( ulong i=0UL; i<NV; i++ ) fd_memset( &g_sk[i], (int)(i*7UL+1UL), FD_BLS_SEC_SZ );
}

static int
try_recv( fd_votor_loop_t * votor,
          fd_vote_t *       out ) {
  uchar reason;
  return fd_votor_loop_poll_vote( votor, out, &reason );
}

static fd_vote_t
recv( fd_votor_loop_t * votor ) {
  fd_vote_t vote;
  FD_TEST( try_recv( votor, &vote ) );
  return vote;
}

static fd_votor_loop_t *
setup_votor_at_root( void * mem,
                     long   now,
                     ulong  root_slot ) {
  create_validators();
  FD_TEST( fd_votor_loop_footprint( TEST_SLOT_MAX )<=SCRATCH_MAX );
  fd_votor_loop_t * votor = fd_votor_loop_join( fd_votor_loop_new( mem, TEST_SLOT_MAX, 42UL ) );
  FD_TEST( votor );
  uchar bls_key[ FD_BLS_PUB_COMPRESSED_SZ ]; bls_key_from_sec( bls_key, &g_sk[0] );
  fd_block_id_t root = genesis_block_id();
  root.slot = root_slot;
  fd_votor_loop_init         ( votor, &root, now, TEST_NS_PER_SLOT, TEST_SHRED_VERSION, sec_sign_fn, &g_sk[0] );
  fd_votor_loop_advance_epoch( votor, TEST_NS_PER_SLOT, 0UL, 0UL, bls_key );
  return votor;
}

static fd_votor_loop_t *
setup_votor( void * mem,
             long   now ) {
  return setup_votor_at_root( mem, now, 0UL );
}

static void
teardown_votor( fd_votor_loop_t * votor ) {
  fd_votor_loop_delete( fd_votor_loop_leave( votor ) );
}

static fd_vote_t
send_block_and_expect_notar( fd_votor_loop_t *     votor,
                             ulong                 slot,
                             fd_block_id_t const * parent ) {
  fd_block_info_t block = {0};
  random_hash( &block.hash );
  block.parent = *parent;
  fd_votor_loop_process_replay( votor, slot, &block );

  fd_vote_t msg = recv( votor );
  FD_TEST( msg.kind==FD_VOTE_KIND_NOTAR );
  FD_TEST( fd_vote_slot( &msg )==slot );
  return msg;
}

static void
expect_rec( fd_votor_hist_t const * hist,
            ulong                   idx,
            ulong                   slot,
            uint                    flags,
            fd_block_hash_t const * notar_hash ) {
  FD_TEST( idx<hist->rec_cnt );
  fd_votor_hist_rec_t const * rec = &hist->rec[ idx ];
  FD_TEST( rec->slot ==slot         );
  FD_TEST( rec->flags==(uchar)flags );
  if( notar_hash ) FD_TEST( fd_memeq( &rec->notar_hash, notar_hash, sizeof(fd_block_hash_t) ) );
}

static void
round_trip( fd_votor_hist_t const * hist ) {
  uchar buf[ FD_VOTOR_HIST_SER_MAX ];
  ulong sz = 0UL;
  FD_TEST( !fd_votor_hist_ser( hist, buf, sizeof(buf), &sz ) );

  fd_votor_hist_t out; fd_memset( &out, 0xAA, sizeof(fd_votor_hist_t) );
  FD_TEST( !fd_votor_hist_de( buf, sz, &out ) );
  FD_TEST( out.anchor          ==hist->anchor           );
  FD_TEST( out.last_leader_slot==hist->last_leader_slot );
  FD_TEST( out.vote_bound      ==hist->vote_bound       );
  FD_TEST( out.rec_cnt         ==hist->rec_cnt          );
  for( ulong i=0UL; i<hist->rec_cnt; i++ ) {
    FD_TEST( out.rec[ i ].slot ==hist->rec[ i ].slot  );
    FD_TEST( out.rec[ i ].flags==hist->rec[ i ].flags );
    if( hist->rec[ i ].flags & FD_VOTOR_HIST_FLAG_VOTED_NOTAR ) FD_TEST( fd_memeq( &out.rec[ i ].notar_hash, &hist->rec[ i ].notar_hash, sizeof(fd_block_hash_t) ) );
  }
}

static void
test_export_shape( void ) {
  fd_votor_loop_t * votor  = setup_votor( scratch_a, 0L );
  fd_block_id_t     parent = genesis_block_id();

  fd_block_hash_t hash[ 4 ];
  genesis_hash( &hash[ 0 ] );
  for( ulong s=1UL; s<=3UL; s++ ) {
    fd_vote_t vote = send_block_and_expect_notar( votor, s, &parent );
    fd_memcpy( &hash[ s ], &vote.notar.block_hash, sizeof(fd_block_hash_t) );
    parent = fd_block_id( s, hash[ s ].uc );
  }
  FD_TEST_NO_MSG( votor );

  fd_votor_hist_t hist;
  FD_TEST( !fd_votor_loop_failover_hist_export( votor, 42UL, &hist ) );
  FD_TEST( hist.anchor          ==0UL  );
  FD_TEST( hist.last_leader_slot==42UL );
  FD_TEST( hist.vote_bound      ==ULONG_MAX );
  FD_TEST( hist.rec_cnt         ==4UL  );
  expect_rec( &hist, 0UL, 0UL, FD_VOTOR_HIST_FLAG_VOTED|FD_VOTOR_HIST_FLAG_VOTED_NOTAR|FD_VOTOR_HIST_FLAG_RETIRED, &hash[ 0 ] );
  for( ulong s=1UL; s<=3UL; s++ ) expect_rec( &hist, s, s, FD_VOTOR_HIST_FLAG_VOTED|FD_VOTOR_HIST_FLAG_VOTED_NOTAR, &hash[ s ] );
  round_trip( &hist );

  teardown_votor( votor );
  FD_LOG_NOTICE(( "pass: export_shape" ));
}

/* Test that the exporter's vote bound goes out with its history and holds
   on the adopter. */

static void
test_bound_travels( void ) {
  fd_votor_loop_t * a      = setup_votor( scratch_a, 0L );
  fd_block_id_t     parent = genesis_block_id();
  fd_vote_t         notar  = send_block_and_expect_notar( a, 1UL, &parent );
  fd_block_id_t     tip    = fd_block_id( 1UL, notar.notar.block_hash.uc );
  FD_TEST_NO_MSG(   a );

  fd_votor_hist_t plain;
  FD_TEST( !fd_votor_loop_failover_hist_export( a, ULONG_MAX, &plain ) );
  FD_TEST( plain.vote_bound==ULONG_MAX );
  fd_votor_loop_failover_set_vote_bound( a, 5UL );
  fd_votor_hist_t bounded;
  FD_TEST( !fd_votor_loop_failover_hist_export( a, ULONG_MAX, &bounded ) );
  FD_TEST( bounded.vote_bound==5UL );
  round_trip( &bounded );
  teardown_votor( a );

  /* Without a vote bound the adopted notar on slot 1 lets slot 2 vote. */
  fd_votor_loop_t * b = setup_votor( scratch_b, 0L );
  FD_TEST( !fd_votor_loop_failover_stage_hist( b, &plain, 0 ) );
  fd_votor_loop_failover_finish_hist( b, 1 );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( b )==ULONG_MAX );
  send_block_and_expect_notar( b, 2UL, &tip );
  teardown_votor( b );

  b = setup_votor( scratch_b, 0L );
  FD_TEST( !fd_votor_loop_failover_stage_hist( b, &bounded, 0 ) );
  fd_votor_loop_failover_finish_hist( b, 1 );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( b )==5UL );
  fd_block_info_t block = {0};
  random_hash( &block.hash );
  block.parent = tip;
  fd_votor_loop_process_replay( b, 2UL, &block );
  FD_TEST_NO_MSG( b );

  /* A lower vote bound from a later history does not lower ours. */
  bounded.vote_bound = 3UL;
  FD_TEST( !fd_votor_loop_failover_stage_hist( b, &bounded, 0 ) );
  fd_votor_loop_failover_finish_hist( b, 1 );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( b )==5UL );
  teardown_votor( b );

  FD_LOG_NOTICE(( "pass: bound_travels" ));
}

static void
expect_adopt_full( fd_votor_loop_t *       votor,
                   fd_votor_hist_t const * hist ) {
  round_trip( hist );
  ulong footprint = fd_votor_loop_footprint( TEST_SLOT_MAX );
  fd_memcpy( scratch_b, scratch_a, footprint );
  FD_TEST( fd_votor_loop_failover_stage_hist( votor, hist, 0 )==ULONG_MAX );
  FD_TEST( fd_memeq( scratch_a, scratch_b, footprint ) );
}

static void
test_adopt_capacity( void ) {
  fd_votor_loop_t * votor = setup_votor( scratch_a, 0L );
  for( ulong slot=1UL; slot<TEST_SLOT_MAX; slot++ ) state_mut( votor, slot );
  FD_TEST( slot_state_pool_used( votor->slot_states->pool )==TEST_SLOT_MAX );

  fd_votor_hist_t hist = { .anchor = 12UL, .last_leader_slot = 80UL, .vote_bound = 83UL, .rec_cnt = FD_VOTOR_HIST_MAX };
  for( ulong i=0UL; i<hist.rec_cnt; i++ ) {
    hist.rec[ i ].slot  = 32UL+i;
    hist.rec[ i ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  }
  expect_adopt_full( votor, &hist );

  /* The peer's anchor cannot free local slots before the switch. */
  hist.rec_cnt       = 6UL;
  hist.rec[ 0 ].slot = 4UL;
  hist.rec[ 1 ].slot = 12UL;
  for( ulong i=2UL; i<hist.rec_cnt; i++ ) hist.rec[ i ].slot = 14UL+i;
  expect_adopt_full( votor, &hist );
  FD_TEST( votor->root==0UL && votor->highest_final_slot==0UL );

  /* Local finality frees four entries.  Two records already exist, so
     the remaining four fit exactly, including on a repeat adoption. */
  advance_root( votor, 12UL );
  for( int i=0; i<2; i++ ) {
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
    fd_votor_loop_failover_finish_hist( votor, 1 );
    FD_TEST( votor->root==4UL && votor->highest_final_slot==12UL );
    FD_TEST( fd_votor_loop_failover_get_vote_bound( votor )==83UL );
    FD_TEST( slot_state_pool_used( votor->slot_states->pool )==TEST_SLOT_MAX );
  }

  hist.rec[ hist.rec_cnt++ ].slot = 20UL;
  expect_adopt_full( votor, &hist );
  advance_root( votor, 16UL );
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( votor->root==8UL && votor->highest_final_slot==16UL );
  FD_TEST( slot_state_pool_used( votor->slot_states->pool )==TEST_SLOT_MAX-3UL );
  FD_TEST( !slot_state_map_ele_query_const( votor->slot_states->map, &hist.rec[ 0 ].slot, NULL, votor->slot_states->pool ) );
  FD_TEST( has_voted( votor, 20UL ) );

  teardown_votor( votor );

  /* The last window needs space for its votes, even though it has no timers. */
  ulong last_window = fd_first_slot_in_window( ULONG_MAX );
  votor = setup_votor_at_root( scratch_a, 0L, last_window-TEST_SLOT_MAX );
  fd_votor_loop_arm_skip_timeouts( votor, 0L );
  for( ulong s=last_window-TEST_SLOT_MAX; s<last_window-1UL; s++ ) state_mut( votor, s );
  hist.anchor        = last_window;
  hist.rec_cnt       = 2UL;
  hist.rec[ 0 ].slot = last_window;
  hist.rec[ 1 ].slot = last_window+1UL;
  FD_TEST( fd_votor_loop_failover_stage_hist( votor, &hist, 0 )==ULONG_MAX );
  hist.rec_cnt = 1UL;
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( has_voted( votor, last_window ) && fd_votor_loop_next_skip_timeout( votor )==LONG_MAX );
  teardown_votor( votor );

  FD_LOG_NOTICE(( "pass: adopt_capacity" ));
}

/* Successive histories can fill the adoption budget before replay
   pauses.  Local slots still need their full capacity. */
static void
test_replay_during_adoption( void ) {
  fd_votor_hist_t hist = { .anchor=0UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=TEST_SLOT_MAX-2UL };
  for( ulong i=0UL; i<hist.rec_cnt; i++ )
    hist.rec[ i ] = (fd_votor_hist_rec_t){ .slot=TEST_SLOT_MAX+i, .flags=FD_VOTOR_HIST_FLAG_VOTED };

  for( int install=0; install<=1; install++ ) {
    fd_votor_loop_t * votor = setup_votor( scratch_a, 0L );
    fd_votor_hist_t extra = { .anchor=0UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                              .rec={{ .slot=TEST_SLOT_MAX+hist.rec_cnt, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &extra, 0 ) );
    fd_block_id_t root = genesis_block_id();
    send_block_and_expect_notar( votor, 1UL, &root );
    fd_block_info_t block = { .parent=root };
    for( ulong s=2UL; s<TEST_SLOT_MAX; s++ ) fd_votor_loop_process_replay( votor, s, &block );
    FD_TEST( has_voted( votor, 1UL ) && !has_voted( votor, TEST_SLOT_MAX ) );

    /* An overlapping retry fits but a new peer slot cannot use the reserve. */
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
    extra.rec[0].slot++;
    FD_TEST( fd_votor_loop_failover_stage_hist( votor, &extra, 0 )==ULONG_MAX );

    for( ulong s=2UL; s<TEST_SLOT_MAX; s++ ) fd_votor_loop_handle_skip_timeout( votor, s );
    fd_votor_loop_failover_finish_hist( votor, install );
    fd_votor_hist_t out;
    FD_TEST( !fd_votor_loop_failover_hist_export( votor, ULONG_MAX, &out ) );
    FD_TEST( out.rec_cnt==(install ? 2UL*TEST_SLOT_MAX-1UL : TEST_SLOT_MAX) );
    for( ulong i=0UL; i<out.rec_cnt; i++ ) FD_TEST( out.rec[i].slot==i );
    round_trip( &out );
    teardown_votor( votor );
  }
}

/* A local and a peer notar vote can disagree on the same slot.  A
   retry compares against the peer vote, while export sees the local one. */
static void
test_staged_votes( void ) {
  for( int install=0; install<=1; install++ ) {
    fd_votor_loop_t * votor = setup_votor( scratch_a, 0L );
    fd_block_id_t root = genesis_block_id();
    fd_vote_t local = send_block_and_expect_notar( votor, 1UL, &root );
    uint flags = FD_VOTOR_HIST_FLAG_VOTED | FD_VOTOR_HIST_FLAG_VOTED_NOTAR;
    fd_votor_hist_t peer = { .vote_bound=3UL, .last_leader_slot=ULONG_MAX, .rec_cnt=1UL };
    peer.rec[0].slot  = 1UL;
    peer.rec[0].flags = (uchar)( flags | FD_VOTOR_HIST_FLAG_BAD_WINDOW | FD_VOTOR_HIST_FLAG_RETIRED );
    random_hash( &peer.rec[0].notar_hash );
    FD_TEST( fd_votor_loop_failover_stage_hist( votor, &peer, 1 )==1UL );
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &peer, 0 ) );
    FD_TEST( fd_votor_loop_failover_has_staged_hist( votor ) );

    fd_votor_loop_failover_set_vote_bound( votor, 7UL );
    FD_TEST( fd_votor_loop_failover_get_vote_bound( votor )==7UL );
    FD_TEST( fd_votor_loop_failover_get_staged_vote_bound( votor )==3UL );
    fd_votor_hist_t exported;
    FD_TEST( !fd_votor_loop_failover_hist_export( votor, ULONG_MAX, &exported ) );
    expect_rec( &exported, 1UL, 1UL, flags, &local.notar.block_hash );

    fd_votor_loop_failover_finish_hist( votor, install );
    FD_TEST( !fd_votor_loop_failover_has_staged_hist( votor ) );
    FD_TEST( fd_votor_loop_failover_get_staged_vote_bound( votor )==ULONG_MAX );
    FD_TEST( !fd_votor_loop_failover_hist_export( votor, ULONG_MAX, &exported ) );
    FD_TEST( exported.vote_bound==(install ? 3UL : 7UL) );
    if( install ) expect_rec( &exported, 1UL, 1UL, peer.rec[0].flags, &peer.rec[0].notar_hash );
    else          expect_rec( &exported, 1UL, 1UL, flags, &local.notar.block_hash );
    fd_votor_loop_failover_clear_vote_bound( votor );
    FD_TEST( fd_votor_loop_failover_get_vote_bound( votor )==ULONG_MAX );
    teardown_votor( votor );
  }
}

/* Keep the old votes until the replacement history fits. */
static void
test_replace_staged_history( void ) {
  fd_votor_loop_t * votor = setup_votor( scratch_a, 0L );
  fd_votor_hist_t hist = { .anchor=0UL, .last_leader_slot=ULONG_MAX, .vote_bound=5UL, .rec_cnt=TEST_SLOT_MAX-1UL };
  for( ulong i=0UL; i<hist.rec_cnt; i++ )
    hist.rec[ i ] = (fd_votor_hist_rec_t){ .slot=16UL+i, .flags=FD_VOTOR_HIST_FLAG_VOTED };
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  FD_TEST( slot_state_pool_used( votor->slot_states->pool )==TEST_SLOT_MAX );

  slot_states_t * slots = votor->slot_states;
  ulong slot = 16UL;
  FD_TEST( !slot_state_map_ele_query_const( slots->map, &slot, NULL, slots->pool ) );
  FD_TEST( staged_slot_map_ele_query_const( slots->staged_map, &slot, NULL, slots->staged_pool ) );

  /* Replay still needs slot 16 after we replace the peer's votes. */
  fd_block_info_t block = { .parent={ .slot=14UL } };
  fd_votor_loop_process_replay( votor, 16UL, &block );
  for( ulong i=0UL; i<hist.rec_cnt; i++ ) hist.rec[ i ].slot = 32UL+i;
  hist.vote_bound = 3UL;
  FD_TEST( fd_votor_loop_failover_stage_hist( votor, &hist, 1 )==ULONG_MAX );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( votor )==ULONG_MAX );
  FD_TEST( fd_votor_loop_failover_get_staged_vote_bound( votor )==5UL );
  slot_state_ele_t const * local = slot_state_map_ele_query_const( slots->map, &slot, NULL, slots->pool );
  staged_slot_t const * staged = staged_slot_map_ele_query_const( slots->staged_map, &slot, NULL, slots->staged_pool );
  FD_TEST( local && local->pending_block && !local->voted && staged && staged->voted );
  FD_TEST( slot_state_pool_used( slots->pool )==TEST_SLOT_MAX );

  hist.rec_cnt--;
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 1 ) );
  FD_TEST( fd_votor_loop_failover_get_staged_vote_bound( votor )==3UL );
  FD_TEST( !staged_slot_map_ele_query_const( slots->staged_map, &slot, NULL, slots->staged_pool ) );
  FD_TEST( local->pending_block );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( !has_voted( votor, 16UL ) && has_voted( votor, 32UL ) );
  teardown_votor( votor );
}

static void
test_staged_anchor( void ) {
  fd_votor_loop_t * votor = setup_votor( scratch_a, 0L );
  fd_votor_loop_arm_skip_timeouts( votor, 0L );
  long deadline = fd_votor_loop_next_skip_timeout( votor );
  fd_block_id_t root = genesis_block_id();
  send_block_and_expect_notar( votor, 1UL, &root );
  fd_block_info_t block = { .parent=root };
  fd_votor_loop_process_replay( votor, 2UL, &block );

  fd_votor_hist_t hist = { .anchor=16UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                           .rec={{ .slot=19UL, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  fd_votor_loop_process_replay( votor, 5UL, &block );
  fd_votor_loop_failover_finish_hist( votor, 0 );
  FD_TEST( !votor->highest_final_slot && has_voted( votor, 1UL ) );
  FD_TEST( fd_votor_loop_next_skip_timeout( votor )==deadline );
  FD_TEST( state_mut( votor, 2UL )->pending_block && state_mut( votor, 5UL )->pending_block );
  FD_TEST( slot_state_pool_used( votor->slot_states->pool )==5UL );

  /* Replay takes the remaining slots before the matching switch. */
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  for( ulong s=32UL; slot_state_pool_free( votor->slot_states->pool ); s++ ) state_mut( votor, s );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( votor->highest_final_slot==16UL && votor->root==8UL );
  FD_TEST( !has_voted( votor, 1UL ) && has_voted( votor, 19UL ) );
  FD_TEST( !has_voted( votor, 16UL ) && state_mut( votor, 16UL )->timeout!=LONG_MAX );
  teardown_votor( votor );

  /* Timers start after staging.  Installing anchor 104 frees no slots. */
  votor = setup_votor_at_root( scratch_a, 0L, 100UL );
  hist.anchor        = 104UL;
  hist.rec[ 0 ].slot = 96UL;
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  fd_votor_loop_arm_skip_timeouts( votor, 0L );
  FD_TEST( next_timeout( votor )->slot==100UL );
  for( ulong s=128UL; slot_state_pool_free( votor->slot_states->pool ); s++ ) state_mut( votor, s );
  /* A retry can reuse its four timer reservations even with a full pool. */
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  /* The old window can time out completely before the switch. */
  for( ulong s=100UL; s<104UL; s++ ) {
    ulong slot;
    FD_TEST( fd_votor_loop_poll_skip_timeout( votor, fd_votor_loop_next_skip_timeout( votor ), &slot ) && slot==s );
    fd_votor_loop_handle_skip_timeout( votor, slot );
  }
  FD_TEST( fd_votor_loop_next_skip_timeout( votor )==LONG_MAX );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( votor->highest_final_slot==104UL && has_voted( votor, 96UL ) );
  for( ulong s=104UL; s<108UL; s++ )
    FD_TEST( state_mut( votor, s )->timeout!=LONG_MAX && !has_voted( votor, s ) );
  teardown_votor( votor );

  /* If a FINAL cert reaches the staged anchor while older timers are still
     live or after they expired, installing still arms the anchor window. */
  votor = setup_votor_at_root( scratch_a, 0L, 100UL );
  fd_votor_loop_arm_skip_timeouts( votor, 0L );
  long old_deadline = fd_votor_loop_next_skip_timeout( votor );
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
  fd_votor_pool_event_t final_cert = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED,
                                       .cert_created = { .kind = FD_CERT_KIND_FINAL, .final = { .slot = 104UL } } };
  fd_votor_loop_handle_pool_event( votor, &final_cert, 0L );
  FD_TEST( votor->highest_final_slot==104UL && fd_votor_loop_next_skip_timeout( votor )==old_deadline );
  for( ulong s=128UL; slot_state_pool_free( votor->slot_states->pool ); s++ ) state_mut( votor, s );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( fd_votor_loop_next_skip_timeout( votor )==old_deadline );
  for( ulong s=104UL; s<108UL; s++ ) FD_TEST( state_mut( votor, s )->timeout!=LONG_MAX );
  teardown_votor( votor );

  /* If a FINAL cert advances past a staged anchor whose window also holds
     adopted votes while local replay uses its full reserve, the new finality
     window still reserves and arms its skip timers on install. */
  votor = setup_votor_at_root( scratch_a, 0L, 100UL );
  fd_votor_loop_arm_skip_timeouts( votor, 0L );
  fd_votor_hist_t full_win = { .anchor=104UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=4UL };
  for( ulong i=0UL; i<4UL; i++ ) full_win.rec[ i ] = (fd_votor_hist_rec_t){ .slot=104UL+i, .flags=FD_VOTOR_HIST_FLAG_VOTED };
  FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &full_win, 0 ) );
  for( ulong s=100UL; s<104UL; s++ ) {
    ulong slot;
    FD_TEST( fd_votor_loop_poll_skip_timeout( votor, fd_votor_loop_next_skip_timeout( votor ), &slot ) && slot==s );
    fd_votor_loop_handle_skip_timeout( votor, slot );
  }
  for( ulong s=128UL; s<128UL+TEST_SLOT_MAX-4UL; s++ ) state_mut( votor, s );
  final_cert.cert_created.final.slot = 108UL;
  fd_votor_loop_handle_pool_event( votor, &final_cert, 0L );
  for( ulong s=200UL; slot_state_pool_free( votor->slot_states->pool ); s++ ) state_mut( votor, s );
  fd_votor_loop_failover_finish_hist( votor, 1 );
  FD_TEST( votor->highest_final_slot==108UL );
  for( ulong s=108UL; s<112UL; s++ ) FD_TEST( state_mut( votor, s )->timeout!=LONG_MAX );
  teardown_votor( votor );

  /* Local finality prunes shared replay even if the peer history was discarded. */
  for( int discard=0; discard<=1; discard++ ) {
    votor = setup_votor_at_root( scratch_a, 0L, 100UL );
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
    fd_votor_loop_process_replay( votor, 96UL, &block );
    if( discard ) fd_votor_loop_failover_finish_hist( votor, 0 );
    FD_TEST( state_mut( votor, 96UL )->pending_block );
    advance_root( votor, 120UL );
    if( !discard ) fd_votor_loop_failover_finish_hist( votor, 1 );
    FD_TEST( pending_dlist_is_empty( votor->pending_dlist, votor->slot_states->pool ) );
    FD_TEST( votor->highest_final_slot==120UL && !slot_state_pool_used( votor->slot_states->pool ) );
    teardown_votor( votor );
  }
}

/* A notarization certificate can arrive on either side of the switch.
   Only finish a vote the previous holder left unfinished. */
static void
test_adopt_final( void ) {
  fd_votor_hist_t hist = { .anchor=0UL, .last_leader_slot=ULONG_MAX, .vote_bound=3UL, .rec_cnt=1UL,
                           .rec={{ .slot=8UL, .flags=FD_VOTOR_HIST_FLAG_VOTED | FD_VOTOR_HIST_FLAG_VOTED_NOTAR }} };
  random_hash( &hist.rec[0].notar_hash );
  fd_votor_pool_event_t event = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED,
                           .cert_created = { .kind = FD_CERT_KIND_NOTAR, .notar = { .slot=8UL, .block_hash=hist.rec[0].notar_hash } } };
  for( int retired=0; retired<=1; retired++ ) {
    if( retired ) hist.rec[0].flags |= FD_VOTOR_HIST_FLAG_RETIRED;
    for( int when=0; when<3; when++ ) {
      fd_votor_loop_t * votor = setup_votor( scratch_a, 0L );
      uchar key[ FD_BLS_PUB_COMPRESSED_SZ ];
      bls_key_from_sec( key, &g_sk[0] );
      fd_votor_loop_set_bls_key( votor, 0UL, NULL );
      FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 1 ) );
      if( when==0 ) fd_votor_loop_handle_pool_event( votor, &event, 0L );
      fd_votor_loop_failover_finish_hist( votor, 1 );
      if( when==1 ) fd_votor_loop_handle_pool_event( votor, &event, 0L );
      FD_TEST_NO_MSG( votor );
      fd_votor_loop_set_bls_key( votor, 0UL, key );
      if( when==2 ) fd_votor_loop_handle_pool_event( votor, &event, 0L );
      if( !retired ) {
        fd_vote_t vote = recv( votor );
        FD_TEST( vote.kind==FD_VOTE_KIND_FINAL && fd_vote_slot( &vote )==8UL );
      }
      FD_TEST_NO_MSG( votor );
      teardown_votor( votor );
    }
  }
}

static void
test_adopt_equal_anchor_prunes( void ) {
  fd_votor_loop_t * votor = setup_votor_at_root( scratch_a, 0L, 100UL );
  fd_votor_loop_arm_skip_timeouts( votor, 0L );
  long armed = fd_votor_loop_next_skip_timeout( votor );
  FD_TEST( armed!=LONG_MAX );

  /* A rejected import must leave the pruning cursor and all state
     unchanged, even when its records start below the initial root. */
  fd_votor_hist_t hist = { .anchor = 100UL, .last_leader_slot = ULONG_MAX, .vote_bound = ULONG_MAX, .rec_cnt = TEST_SLOT_MAX+1UL };
  for( ulong i=0UL; i<hist.rec_cnt; i++ ) {
    hist.rec[ i ].slot  = 92UL+i;
    hist.rec[ i ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  }
  expect_adopt_full( votor, &hist );

  /* Slots 92-99 are valid at anchor 100.  They must be reclaimed when
     finality advances, even though this adoption does not raise it. */
  hist.rec_cnt = 8UL;
  round_trip( &hist );
  for( int i=0; i<2; i++ ) {
    FD_TEST( !fd_votor_loop_failover_stage_hist( votor, &hist, 0 ) );
    fd_votor_loop_failover_finish_hist( votor, 1 );
  }
  for( ulong slot=92UL; slot<=100UL; slot++ ) FD_TEST( has_voted( votor, slot ) );
  FD_TEST( fd_votor_loop_next_skip_timeout( votor )==armed ); /* an equal anchor prunes nothing, the timers stay */

  fd_votor_pool_event_t event = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED,
                           .cert_created = { .kind = FD_CERT_KIND_FINAL, .final = { .slot = 112UL } } };
  fd_votor_loop_handle_pool_event( votor, &event, 0L );
  FD_TEST( votor->root==104UL && votor->highest_final_slot==112UL );
  for( ulong slot=92UL; slot<=100UL; slot++ ) {
    FD_TEST( !slot_state_map_ele_query_const( votor->slot_states->map, &slot, NULL, votor->slot_states->pool ) );
  }
  FD_TEST( !slot_state_pool_used( votor->slot_states->pool ) );

  teardown_votor( votor );
  FD_LOG_NOTICE(( "pass: adopt_equal_anchor_prunes" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_export_shape();
  test_bound_travels();
  test_adopt_capacity();
  test_adopt_equal_anchor_prunes();
  test_replay_during_adoption();
  test_staged_votes();
  test_replace_staged_history();
  test_staged_anchor();
  test_adopt_final();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
