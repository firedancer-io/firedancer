#include "fd_vote_state_versioned.h"
#include "fd_vote_state_v5.h"
#include "fd_vote_codec_tmpl.h"
#include "fd_authorized_voters.h"
#include "../fd_vote_program.h"
#include "../../fd_executor_err.h"
#include "../../fd_runtime.h"

static fd_validator_location_t const LOC_FRA = { 4051542, 618526, 4870645 };

static void
make_v4( fd_vote_state_versioned_t * vsv,
         int                         has_bls ) {
  FD_TEST( fd_vote_state_versioned_new( vsv, fd_vote_state_versioned_enum_v4 ) );
  fd_vote_state_v4_t * s = &vsv->v4;
  fd_memset( s->node_pubkey.uc,                 0x11, 32UL );
  fd_memset( s->authorized_withdrawer.uc,       0x22, 32UL );
  fd_memset( s->inflation_rewards_collector.uc, 0x33, 32UL );
  fd_memset( s->block_revenue_collector.uc,     0x44, 32UL );
  fd_memset( s->bls_pubkey_compressed,          0x55, FD_BLS_PUBKEY_COMPRESSED_SZ );
  s->inflation_rewards_commission_bps = 1234;
  s->block_revenue_commission_bps     = 5678;
  s->pending_delegator_rewards        = 999UL;
  s->has_bls_pubkey_compressed        = (uchar)has_bls;
  s->has_root_slot                    = 1;
  s->root_slot                        = 80UL;
  s->last_timestamp                   = (fd_vote_block_timestamp_t){ .slot=91UL, .timestamp=1700000000L };
  deq_fd_landed_vote_t_push_tail( s->votes, (fd_landed_vote_t){ .lockout={ .slot=90UL, .confirmation_count=2U } } );
  deq_fd_landed_vote_t_push_tail( s->votes, (fd_landed_vote_t){ .lockout={ .slot=91UL, .confirmation_count=1U } } );
  deq_fd_vote_epoch_credits_t_push_tail( s->epoch_credits, (fd_vote_epoch_credits_t){ .epoch=2UL, .credits=50UL, .prev_credits=0UL  } );
  deq_fd_vote_epoch_credits_t_push_tail( s->epoch_credits, (fd_vote_epoch_credits_t){ .epoch=3UL, .credits=80UL, .prev_credits=50UL } );
  fd_vote_authorized_voter_t * v = fd_vote_authorized_voters_pool_ele_acquire( s->authorized_voters.pool );
  v->epoch = 3UL;
  v->prio  = 0x66;
  fd_memset( v->pubkey.uc, 0x66, 32UL );
  fd_vote_authorized_voters_treap_ele_insert( s->authorized_voters.treap, v, s->authorized_voters.pool );
}

static void
test_convert( void ) {
  static fd_vote_state_versioned_t vsv[1], out[1];

  make_v4( vsv, 1 );
  FD_TEST( fd_vsv_has_tower_votes( vsv ) );
  FD_TEST( fd_vsv_try_convert_to_v5( vsv )==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( vsv->kind==fd_vote_state_versioned_enum_v5 );
  FD_TEST( !fd_vsv_has_tower_votes( vsv ) );
  fd_vote_state_v5_t const * s = &vsv->v5;
  FD_TEST( s->node_pubkey.uc[ 0 ]==0x11 && s->authorized_withdrawer.uc[ 0 ]==0x22 );
  FD_TEST( s->inflation_rewards_collector.uc[ 0 ]==0x33 && s->block_revenue_collector.uc[ 0 ]==0x44 );
  FD_TEST( s->inflation_rewards_commission_bps==1234 && s->block_revenue_commission_bps==5678 );
  FD_TEST( s->pending_delegator_rewards==999UL && s->bls_pubkey_compressed[ FD_BLS_PUBKEY_COMPRESSED_SZ-1UL ]==0x55 );
  FD_TEST( !s->location.x && !s->location.y && !s->location.z );
  FD_TEST( s->latest_vote==91UL && s->root_slot==80UL );
  FD_TEST( s->authorized_voter.epoch==3UL && s->authorized_voter.pubkey.uc[ 0 ]==0x66 );
  FD_TEST( s->accumulated_lamports_len==2U && s->accumulated_lamports[ 1 ].epoch==3UL && s->accumulated_lamports[ 1 ].credits==80UL );
  FD_TEST( fd_mem_iszero( (uchar const *)( s->accumulated_lamports+2 ), (FD_VOTE_STATE_V5_ACCUMULATED_LAMPORTS_MAX-2UL)*sizeof(fd_vote_epoch_credits_t) ) );
  FD_TEST( s->last_timestamp.slot==91UL && s->last_timestamp.timestamp==1700000000L );

  vsv->v5.location = LOC_FRA;
  uchar data[ FD_VOTE_STATE_V5_SZ ];
  FD_TEST( !fd_vote_state_versioned_serialize( vsv, data, sizeof(data) ) );
  FD_TEST( fd_vote_state_versioned_deserialize( out, data, sizeof(data) ) && out->kind==fd_vote_state_versioned_enum_v5 );
  FD_TEST( fd_memeq( &out->v5, &vsv->v5, sizeof(fd_vote_state_v5_t) ) );
  FD_TEST( FD_LOAD( ulong, data+232UL )==3UL && data[ 240UL ]==0x66 );
  FD_TEST( FD_LOAD( ushort, data+272UL )==1234 && FD_LOAD( ushort, data+274UL )==5678 );
  FD_TEST( FD_LOAD( uint, data+276UL )==2U && FD_LOAD( ulong, data+280UL )==2UL );
  FD_TEST( fd_mem_iszero( data+400UL, 551UL ) );
  FD_TEST( fd_vsv_try_convert_to_v5( vsv )==FD_EXECUTOR_INSTR_SUCCESS && fd_memeq( &out->v5, &vsv->v5, sizeof(fd_vote_state_v5_t) ) );

  make_v4( vsv, 0 );
  FD_TEST( fd_vsv_try_convert_to_v5( vsv )==FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA );
  FD_TEST( vsv->kind==fd_vote_state_versioned_enum_v4 && deq_fd_landed_vote_t_cnt( vsv->v4.votes )==2UL );

  make_v4( vsv, 1 );
  deq_fd_landed_vote_t_remove_all( vsv->v4.votes );
  vsv->v4.has_root_slot = 0;
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) );
  FD_TEST( vsv->v5.latest_vote==ULONG_MAX && vsv->v5.root_slot==ULONG_MAX );

  make_v4( vsv, 1 );
  vsv->v4.root_slot = ULONG_MAX;
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) && vsv->v5.root_slot==ULONG_MAX );
  vsv->v5.location = LOC_FRA;
  FD_TEST( !fd_vote_state_versioned_serialize( vsv, data, sizeof(data) ) );

  make_v4( vsv, 1 );
  for( ulong e=4UL; deq_fd_vote_epoch_credits_t_cnt( vsv->v4.epoch_credits )<=MAX_EPOCH_CREDITS_HISTORY; e++ ) {
    deq_fd_vote_epoch_credits_t_push_tail( vsv->v4.epoch_credits, (fd_vote_epoch_credits_t){ .epoch=e, .credits=10UL*e, .prev_credits=10UL*(e-1UL) } );
  }
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) && vsv->v5.accumulated_lamports_len==5U );
  for( ulong i=0UL; i<5UL; i++ ) FD_TEST( vsv->v5.accumulated_lamports[ i ].epoch==MAX_EPOCH_CREDITS_HISTORY-2UL+i );
  FD_TEST( vsv->v5.accumulated_lamports[ 4 ].credits==10UL*( MAX_EPOCH_CREDITS_HISTORY+2UL ) );

  make_v4( vsv, 1 );
  deq_fd_vote_epoch_credits_t_pop_head( vsv->v4.epoch_credits );
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) && vsv->v5.accumulated_lamports_len==1U && vsv->v5.accumulated_lamports[ 0 ].epoch==3UL );
  FD_TEST( fd_mem_iszero( (uchar const *)( vsv->v5.accumulated_lamports+1 ), (FD_VOTE_STATE_V5_ACCUMULATED_LAMPORTS_MAX-1UL)*sizeof(fd_vote_epoch_credits_t) ) );

  make_v4( vsv, 1 );
  deq_fd_vote_epoch_credits_t_remove_all( vsv->v4.epoch_credits );
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) && !vsv->v5.accumulated_lamports_len );
  FD_TEST( fd_mem_iszero( (uchar const *)vsv->v5.accumulated_lamports, sizeof(vsv->v5.accumulated_lamports) ) );

  make_v4( vsv, 1 );
  for( ulong e=1UL; e<=5UL; e+=4UL ) {
    fd_vote_authorized_voter_t * v = fd_vote_authorized_voters_pool_ele_acquire( vsv->v4.authorized_voters.pool );
    v->epoch = e;
    v->prio  = (uchar)( 0x70UL+e );
    fd_memset( v->pubkey.uc, (int)( 0x70UL+e ), 32UL );
    fd_vote_authorized_voters_treap_ele_insert( vsv->v4.authorized_voters.treap, v, vsv->v4.authorized_voters.pool );
  }
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) );
  FD_TEST( vsv->v5.authorized_voter.epoch==5UL && vsv->v5.authorized_voter.pubkey.uc[ 0 ]==0x75 );

  make_v4( vsv, 1 );
  fd_vote_authorized_voters_treap_fwd_iter_t iter = fd_vote_authorized_voters_treap_fwd_iter_init( vsv->v4.authorized_voters.treap, vsv->v4.authorized_voters.pool );
  fd_vote_authorized_voters_treap_ele_remove( vsv->v4.authorized_voters.treap, fd_vote_authorized_voters_treap_fwd_iter_ele( iter, vsv->v4.authorized_voters.pool ), vsv->v4.authorized_voters.pool );
  FD_TEST( fd_vsv_try_convert_to_v5( vsv )==FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA );
  FD_TEST( vsv->kind==fd_vote_state_versioned_enum_v4 );

  make_v4( vsv, 1 ); deq_fd_landed_vote_t_remove_all( vsv->v4.votes ); FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) );
  FD_TEST( fd_vsv_try_convert_to_v4( vsv, &vsv->v5.node_pubkey )==FD_EXECUTOR_INSTR_ERR_INVALID_ARG );
  FD_TEST( !fd_vsv_is_uninitialized( vsv ) );
}

static void
test_accessors( void ) {
  static fd_vote_state_versioned_t vsv[1];
  make_v4( vsv, 1 );
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) );

  FD_TEST( fd_vsv_get_authorized_withdrawer( vsv )->uc[ 0 ]==0x22 );
  FD_TEST( fd_vsv_get_commission( vsv )==12 );
  FD_TEST( fd_vsv_get_pending_delegator_rewards( vsv )==999UL );
  FD_TEST( fd_vsv_has_bls_pubkey( vsv ) );
  FD_TEST( fd_vsv_get_last_epoch_credits( vsv )->credits==80UL );

  fd_pubkey_t key = { .ul = { 7UL } };
  fd_vsv_set_node_pubkey( vsv, &key );
  fd_vsv_set_authorized_withdrawer( vsv, &key );
  fd_vsv_set_inflation_rewards_collector( vsv, &key );
  fd_vsv_set_block_revenue_collector( vsv, &key );
  fd_vsv_set_inflation_rewards_commission_bps( vsv, 777 );
  fd_vsv_set_block_revenue_commission_bps( vsv, 888 );
  FD_TEST( vsv->v5.node_pubkey.ul[ 0 ]==7UL && vsv->v5.authorized_withdrawer.ul[ 0 ]==7UL );
  FD_TEST( vsv->v5.inflation_rewards_collector.ul[ 0 ]==7UL && vsv->v5.block_revenue_collector.ul[ 0 ]==7UL );
  FD_TEST( vsv->v5.inflation_rewards_commission_bps==777 && vsv->v5.block_revenue_commission_bps==888 );
  FD_TEST( fd_vsv_get_commission( vsv )==7 );

  fd_vsv_set_commission( vsv, 5 );
  FD_TEST( vsv->v5.inflation_rewards_commission_bps==500 && vsv->v5.block_revenue_commission_bps==888 );
  FD_TEST( fd_vsv_get_commission( vsv )==5 );

  fd_vsv_set_inflation_rewards_commission_bps( vsv, 900 );
  vsv->v5.location = LOC_FRA;
  uchar data[ FD_VOTE_STATE_V5_SZ ];
  FD_TEST( !fd_vote_state_versioned_serialize( vsv, data, sizeof(data) ) );
  ushort bps;
  FD_TEST( !fd_vote_account_commission_bps( data, sizeof(data), 1, &bps ) && bps==900 );
  FD_TEST( !fd_vote_account_block_revenue_commission_bps( data, sizeof(data), &bps ) && bps==888 );

  vsv->v5.accumulated_lamports_len = 0U;
  fd_memset( vsv->v5.accumulated_lamports, 0, sizeof(vsv->v5.accumulated_lamports) );
  FD_TEST( !fd_vsv_get_last_epoch_credits( vsv ) );
}

static void
test_authorized_voters( void ) {
  static fd_vote_state_versioned_t vsv[1];
  make_v4( vsv, 1 );
  FD_TEST( !fd_vsv_try_convert_to_v5( vsv ) );
  fd_vote_state_v5_t * s = &vsv->v5;

  fd_pubkey_t * voter = NULL;
  FD_TEST( !fd_authorized_voters_get_and_update_authorized_voter( vsv, 1UL, &voter ) && voter->uc[ 0 ]==0x66 );
  FD_TEST( !fd_authorized_voters_get_and_update_authorized_voter( vsv, 9UL, &voter ) && voter->uc[ 0 ]==0x66 );
  FD_TEST( s->authorized_voter.epoch==3UL );

  static fd_txn_out_t        txn_out[1];
  static fd_exec_instr_ctx_t ctx[1];
  ctx->txn_out = txn_out;
  fd_pubkey_t new_voter = { .ul = { 9UL } };
  uchar       bls[ FD_BLS_PUBKEY_COMPRESSED_SZ ];
  fd_memset( bls, 0x99, FD_BLS_PUBKEY_COMPRESSED_SZ );

  FD_TEST( fd_vsv_set_new_authorized_voter( ctx, vsv, &new_voter, 5UL, 7UL, bls, 0, NULL, 0UL )==FD_EXECUTOR_INSTR_ERR_MISSING_REQUIRED_SIGNATURE );
  FD_TEST( s->authorized_voter.epoch==3UL && s->bls_pubkey_compressed[ 0 ]==0x55 );

  fd_pubkey_t const * signers[ FD_INSTR_SIGNERS_MAX ] = { &s->authorized_voter.pubkey };
  FD_TEST( !fd_vsv_set_new_authorized_voter( ctx, vsv, &new_voter, 5UL, 7UL, bls, 0, signers, 1UL ) );
  FD_TEST( s->authorized_voter.epoch==7UL && s->authorized_voter.pubkey.ul[ 0 ]==9UL );
  FD_TEST( s->bls_pubkey_compressed[ 0 ]==0x99 );
  FD_TEST( !fd_authorized_voters_get_and_update_authorized_voter( vsv, 5UL, &voter ) && voter->ul[ 0 ]==9UL );

  fd_pubkey_t newer_voter = { .ul = { 10UL } };
  FD_TEST( fd_vsv_set_new_authorized_voter( ctx, vsv, &newer_voter, 5UL, 7UL, NULL, 1, NULL, 0UL )==FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR );
  FD_TEST( txn_out->err.custom_err==FD_VOTE_ERR_TOO_SOON_TO_REAUTHORIZE );
  FD_TEST( fd_vsv_set_new_authorized_voter( ctx, vsv, &newer_voter, 5UL, 6UL, NULL, 1, NULL, 0UL )==FD_EXECUTOR_INSTR_ERR_INVALID_ARG );
  FD_TEST( s->authorized_voter.epoch==7UL && s->authorized_voter.pubkey.ul[ 0 ]==9UL );

  FD_TEST( !fd_vsv_set_new_authorized_voter( ctx, vsv, &newer_voter, 5UL, 8UL, NULL, 1, NULL, 0UL ) );
  FD_TEST( s->authorized_voter.epoch==8UL && s->authorized_voter.pubkey.ul[ 0 ]==10UL );
  FD_TEST( s->bls_pubkey_compressed[ 0 ]==0x99 );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_convert();
  test_accessors();
  test_authorized_voters();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
