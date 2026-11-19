/* test_execrp_tile unit tests replay transaction execution by mocking an
   execrp tile context and using fd_svm_mini for runtime state. */

#define _GNU_SOURCE
#include "fd_execrp_tile.c"
#include "../../ballet/txn/fd_txn_build.h"
#include "../../ballet/txn/fd_compact_u16.h"
#include "../../disco/topo/fd_topob.h"
#include "../../flamenco/accdb/fd_accdb.h"
#include "../../flamenco/runtime/tests/fd_svm_mini.h"
#include "../../flamenco/runtime/fd_alut.h"
#include "../../flamenco/runtime/fd_hashes.h"
#include "../../flamenco/runtime/fd_system_ids.h"
#include "../../flamenco/runtime/fd_system_ids_pp.h"
#include "../../flamenco/runtime/program/fd_system_program.h"
#include "../../flamenco/stakes/fd_vote_stakes.h"
#include "../../choreo/votor/fd_vote_serde.h"
#if FD_HAS_RACESAN
#include "../../util/racesan/fd_racesan.h"
#endif
#include "../../util/tmpl/fd_unit_test.c"
#include <unistd.h>

#define MAX_LIVE_SLOTS   32
#define MAX_TXN_PER_SLOT 32

#define TOPO_TAG 2UL

int volatile const fd_startup_skip_checks = 1; /* fd_startup.c */

static fd_svm_mini_t * mini;
static fd_topo_t       topo[1];
static uchar           metrics_scratch[ FD_METRICS_FOOTPRINT( 0UL ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

static fd_validator_location_t const no_loc = {0};

struct test_env {
  void *             tile_mem;
  fd_svm_mini_t *    mini;
  fd_execrp_tile_t * execrp;
  ulong              bank_idx;

  void *             allocs[ 16 ];
  ulong              alloc_cnt;
};

typedef struct test_env test_env_t;

static fd_topo_obj_t *
test_topo_obj_laddr( fd_topo_t *  topo,
                     char const * obj_type,
                     char const * wksp_name,
                     void *       laddr ) {
  fd_topo_obj_t * obj = fd_topob_obj( topo, obj_type, wksp_name );
  obj->offset = (ulong)fd_wksp_gaddr_fast( topo->workspaces[ obj->wksp_id ].wksp, laddr );
  return obj;
}

static void
test_topo_link_init( test_env_t *     env,
                     fd_topo_t *      topo,
                     fd_topo_link_t * link ) {
  ulong mcache_footprint = fd_mcache_footprint( link->depth, 0UL );
  void * mcache_mem = fd_wksp_alloc_laddr( env->mini->wksp, fd_mcache_align(), mcache_footprint, TOPO_TAG );
  FD_TEST( fd_mcache_new( mcache_mem, link->depth, 0UL, 0UL ) );
  link->mcache = fd_mcache_join( mcache_mem );
  FD_TEST( link->mcache );
  topo->objs[ link->mcache_obj_id ].offset = fd_wksp_gaddr_fast( env->mini->wksp, mcache_mem );

  if( link->mtu ) {
    ulong data_sz = fd_dcache_req_data_sz( link->mtu, link->depth, link->burst, 1 );
    ulong dcache_footprint = fd_dcache_footprint( data_sz, 0UL );
    void * dcache_mem = fd_wksp_alloc_laddr( env->mini->wksp, fd_dcache_align(), dcache_footprint, TOPO_TAG );
    FD_TEST( fd_dcache_new( dcache_mem, data_sz, 0UL ) );
    link->dcache = fd_dcache_join( dcache_mem );
    FD_TEST( link->dcache );
    topo->objs[ link->dcache_obj_id ].offset = fd_wksp_gaddr_fast( env->mini->wksp, dcache_mem );
  }
}

static fd_topo_link_t *
test_topo_link( char const * name ) {
  for( ulong i=0UL; i<topo->link_cnt; i++ ) {
    if( !strcmp( topo->links[i].name, name ) ) return &topo->links[i];
  }
  FD_LOG_ERR(( "missing test topo link %s", name ));
}

static test_env_t *
test_env_create( void ) {
  test_env_t * env = fd_wksp_alloc_laddr( mini->wksp, alignof(test_env_t), sizeof(test_env_t), TOPO_TAG );
  FD_TEST( env );
  memset( env, 0, sizeof(test_env_t) );

  env->mini = mini;

  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( env->mini, params );
  env->bank_idx = fd_svm_mini_attach_child( env->mini, root_idx, 2UL );

  fd_topob_new( topo, "execrp" );
  fd_topo_wksp_t * topo_wksp = fd_topob_wksp( topo, "execrp" );
  topo_wksp->wksp = env->mini->wksp;
  fd_topo_tile_t * topo_tile = fd_topob_tile( topo, "execrp", "execrp", "execrp", 0UL, 0, 0, 0 );
  topo_tile->execrp.max_live_slots = MAX_LIVE_SLOTS;

  void * tile_mem = fd_wksp_alloc_laddr( env->mini->wksp, scratch_align(), scratch_footprint( topo_tile ), TOPO_TAG );
  FD_TEST( tile_mem );
  env->tile_mem = tile_mem;
  topo->objs[ topo_tile->tile_obj_id ].offset = fd_wksp_gaddr_fast( env->mini->wksp, tile_mem );

  fd_topo_link_t * replay_execrp = fd_topob_link( topo, "replay_execrp", "execrp", 4UL, sizeof(fd_execrp_task_msg_t),      1UL );
  fd_topo_link_t * execrp_replay = fd_topob_link( topo, "execrp_replay", "execrp", 4UL, sizeof(fd_execrp_task_done_msg_t), 1UL );
  test_topo_link_init( env, topo, replay_execrp );
  test_topo_link_init( env, topo, execrp_replay );
  fd_topob_tile_in ( topo, "execrp", 0UL, "execrp", "replay_execrp", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_out( topo, "execrp", 0UL, "execrp_replay", 0UL );

  /* Share mini's accounts DB with the tile.  The tile re-joins the same
     accdb shmem (a second writer joiner) and opens it via the well-known
     FD_ACCDB_FD_RW fd, so we dup mini's backing memfd onto it. */
  FD_TEST( dup2( env->mini->accdb_fd, FD_ACCDB_FD_RW )==FD_ACCDB_FD_RW );

  fd_topo_obj_t * accdb_obj      = test_topo_obj_laddr( topo, "accdb_shmem", "execrp", env->mini->accdb_shmem_mem );
  fd_topo_obj_t * progcache_obj  = test_topo_obj_laddr( topo, "progcache",  "execrp", env->mini->progcache->join->shmem );
  fd_topo_obj_t * banks_obj      = test_topo_obj_laddr( topo, "banks",      "execrp", env->mini->banks );
  fd_topo_obj_t * txncache_obj   = test_topo_obj_laddr( topo, "txncache",   "execrp", env->mini->txncache_shmem );
  fd_topo_obj_t * bpf_frames_obj = test_topo_obj_laddr( topo, "bpf_frames", "execrp", env->mini->bpf_frames_shmem );
  FD_TEST( fd_pod_insertf_ulong( topo->props, banks_obj->id, "banks" ) );

  void * result_mem = fd_wksp_alloc_laddr( env->mini->wksp, alignof(fd_execrp_result_t), sizeof(fd_execrp_result_t), TOPO_TAG );
  FD_TEST( result_mem );
  fd_topo_obj_t * result_obj = test_topo_obj_laddr( topo, "execrp_result", "execrp", result_mem );
  FD_TEST( fd_pod_insertf_ulong( topo->props, result_obj->id, "execrp_result" ) );

  topo_tile->execrp.accdb_obj_id     = accdb_obj->id;
  topo_tile->execrp.progcache_obj_id = progcache_obj->id;
  topo_tile->execrp.txncache_obj_id  = txncache_obj->id;
  topo_tile->execrp.bpf_frames_obj_id = bpf_frames_obj->id;

  privileged_init( topo, topo_tile );
  unprivileged_init( topo, topo_tile );

  env->execrp = tile_mem;
  env->execrp->replay_in->mem    = replay_execrp->dcache;
  env->execrp->replay_in->chunk0 = fd_dcache_compact_chunk0( replay_execrp->dcache, replay_execrp->dcache );
  env->execrp->replay_in->wmark  = fd_dcache_compact_wmark ( replay_execrp->dcache, replay_execrp->dcache, replay_execrp->mtu );
  env->execrp->replay_in->chunk  = env->execrp->replay_in->chunk0;

  env->execrp->execrp_replay_out->mem    = execrp_replay->dcache;
  env->execrp->execrp_replay_out->chunk0 = fd_dcache_compact_chunk0( execrp_replay->dcache, execrp_replay->dcache );
  env->execrp->execrp_replay_out->wmark  = fd_dcache_compact_wmark ( execrp_replay->dcache, execrp_replay->dcache, execrp_replay->mtu );
  env->execrp->execrp_replay_out->chunk  = env->execrp->execrp_replay_out->chunk0;
  return env;
}

static void
test_env_destroy( test_env_t * env ) {
  ulong tag = TOPO_TAG;
  fd_wksp_tag_free( env->mini->wksp, &tag, 1UL );
}

#define TEST_CHECKED_ADD_TO_TXN_DATA( _begin, _cur_data, _to_add, _sz ) __extension__({ \
  if( FD_UNLIKELY( (*_cur_data)+(_sz)>(_begin)+FD_TXN_MTU ) ) return ULONG_MAX;         \
  fd_memcpy( *_cur_data, _to_add, (_sz) );                                              \
  *_cur_data += (_sz);                                                                  \
})

#define TEST_CHECKED_ADD_CU16_TO_TXN_DATA( _begin, _cur_data, _to_add ) __extension__({ \
  do {                                                                                  \
    uchar _buf[3];                                                                      \
    ulong _sz = (ulong)fd_cu16_enc( (ushort)(_to_add), _buf );                          \
    TEST_CHECKED_ADD_TO_TXN_DATA( _begin, _cur_data, _buf, _sz );                       \
  } while(0);                                                                           \
})

static ulong
test_txn_serialize_empty( uchar *          txn_raw_begin,
                          fd_signature_t * signature,
                          ulong            readonly_signed_cnt,
                          ulong            readonly_unsigned_cnt,
                          fd_pubkey_t *    account_keys,
                          ulong            account_key_cnt,
                          fd_hash_t const * recent_blockhash ) {
  uchar * txn_raw_cur = txn_raw_begin;

  uchar signature_cnt = 1U;
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &signature_cnt, sizeof(uchar) );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, signature, FD_TXN_SIGNATURE_SZ );

  uchar header_b0 = (uchar)0x80UL;
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &header_b0, sizeof(uchar) );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &signature_cnt,         sizeof(uchar) );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &readonly_signed_cnt,   sizeof(uchar) );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &readonly_unsigned_cnt, sizeof(uchar) );

  TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, account_key_cnt );
  for( ulong i=0UL; i<account_key_cnt; i++ )
    TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &account_keys[i], sizeof(fd_pubkey_t) );

  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, recent_blockhash, sizeof(fd_hash_t) );

  ushort instr_cnt = 0U;
  TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, instr_cnt );

  ushort addr_table_cnt = 0U;
  TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, addr_table_cnt );

  return (ulong)( txn_raw_cur - txn_raw_begin );
}

static void
test_bank_set_last_fee( test_env_t * env,
                        fd_bank_t *  bank,
                        ulong        fee ) {
  fd_bank_t *             root = fd_banks_root( env->mini->banks );
  fd_blockhash_queues_t * bhqs = fd_bank_blockhash_queues( bank );
  fd_hash_t const *       last = fd_blockhash_queues_peek_last_hash( bhqs, bank->blockhash_queues_fork_id );
  FD_TEST( last );
  fd_hash_t               hash = *last;
  fd_blockhash_queues_reset( bhqs );
  root->blockhash_queues_fork_id = fd_blockhash_queues_init( bhqs );
  fd_blockhash_queues_insert( bhqs, root->blockhash_queues_fork_id, &hash, fee );
  bank->blockhash_queues_fork_id = fd_blockhash_queues_new_fork( bhqs, root->blockhash_queues_fork_id );
}

static void
test_build_empty_txn( fd_txn_p_t * out,
                      fd_bank_t *   bank,
                      fd_pubkey_t   fee_payer,
                      fd_pubkey_t   extra_acct,
                      ulong         signature_seed,
                      int           extra_readonly ) {
  fd_signature_t signature = {0};
  signature.ul[0] = signature_seed;

  fd_pubkey_t account_keys[2] = { fee_payer, extra_acct };
  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  fd_hash_t const * recent_blockhash = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( recent_blockhash );
  ulong sz = test_txn_serialize_empty( out->payload, &signature, 0UL, (ulong)!!extra_readonly,
                                       account_keys, 2UL, recent_blockhash );
  FD_TEST( sz!=ULONG_MAX );
  FD_TEST( fd_txn_parse( out->payload, sz, TXN( out ), NULL ) );
  out->payload_sz = (ushort)sz;
  out->pack_cu.non_execution_cus                 = 1000U;
  out->pack_cu.requested_exec_plus_acct_data_cus = 300000U;
}

/* test_txn_serialize_two_alts serializes a v0 transaction with no
   instructions that loads entry 0 of alts[0] and entry 1 of alts[1]
   writable, and the other entry of each read-only. */

static ulong
test_txn_serialize_two_alts( uchar *             txn_raw_begin,
                             fd_signature_t *    signature,
                             fd_pubkey_t const * fee_payer,
                             fd_hash_t const *   recent_blockhash,
                             fd_pubkey_t const * alts ) {
  uchar * txn_raw_cur = txn_raw_begin;

  uchar const signature_cnt = 1U;
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &signature_cnt, sizeof(uchar) );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, signature, FD_TXN_SIGNATURE_SZ );

  /* v0 prefix, one writable signer, no read-only static accounts */
  uchar const header[ 4 ] = { 0x80, 1, 0, 0 };
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, header, sizeof(header) );

  TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, 1 );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, fee_payer, sizeof(fd_pubkey_t) );
  TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, recent_blockhash, sizeof(fd_hash_t) );

  TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, 0 ); /* instructions */

  TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, 2 ); /* address table lookups */
  for( ulong i=0UL; i<2UL; i++ ) {
    uchar const writable_idx = (uchar)i;
    uchar const readonly_idx = (uchar)(1UL-i);
    TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &alts[ i ], sizeof(fd_pubkey_t) );
    TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, 1 );
    TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &writable_idx, sizeof(uchar) );
    TEST_CHECKED_ADD_CU16_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, 1 );
    TEST_CHECKED_ADD_TO_TXN_DATA( txn_raw_begin, &txn_raw_cur, &readonly_idx, sizeof(uchar) );
  }

  return (ulong)( txn_raw_cur - txn_raw_begin );
}

static void
test_build_two_alt_txn( fd_txn_p_t *        out,
                        fd_bank_t *         bank,
                        fd_pubkey_t         fee_payer,
                        fd_pubkey_t const * alts,
                        ulong               signature_seed ) {
  fd_signature_t signature = {0};
  signature.ul[0] = signature_seed;

  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  fd_hash_t const * recent_blockhash = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( recent_blockhash );
  ulong sz = test_txn_serialize_two_alts( out->payload, &signature, &fee_payer, recent_blockhash, alts );
  FD_TEST( sz!=ULONG_MAX );
  FD_TEST( fd_txn_parse( out->payload, sz, TXN( out ), NULL ) );
  out->payload_sz = (ushort)sz;
  out->pack_cu.non_execution_cus                 = 1000U;
  out->pack_cu.requested_exec_plus_acct_data_cus = 300000U;
}

static void
test_build_system_transfer_txn( fd_txn_p_t * out,
                                fd_bank_t *   bank,
                                fd_pubkey_t   from,
                                fd_pubkey_t   to,
                                ulong         lamports ) {
  fd_system_program_instruction_t instr = {
    .discriminant   = FD_SYSTEM_PROGRAM_INSTR_TRANSFER,
    .inner.transfer = lamports
  };
  uchar instr_data[ 16 ];
  ulong instr_data_sz = 0UL;
  FD_TEST( !fd_system_program_instruction_encode( &instr, instr_data, sizeof(instr_data), &instr_data_sz ) );

  fd_hash_t const * recent_blockhash = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( recent_blockhash );

  fd_txn_builder_t builder[1];
  FD_TEST( fd_txn_builder_new( builder, 2UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &from ) );
  fd_txn_builder_blockhash_set( builder, recent_blockhash );
  FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, instr_data, instr_data_sz ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &from, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &to,   FD_TXN_ACCT_CAT_WRITABLE ) );
  fd_txn_builder_instr_close( builder );

  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  out->pack_cu.non_execution_cus                 = 1000U;
  out->pack_cu.requested_exec_plus_acct_data_cus = 300000U;
  fd_txn_builder_delete( builder );
}

static void
test_build_missing_program_txn( fd_txn_p_t * out,
                                fd_bank_t *   bank,
                                fd_pubkey_t   fee_payer,
                                fd_pubkey_t   missing_program ) {
  fd_hash_t const * recent_blockhash = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( recent_blockhash );

  fd_txn_builder_t builder[1];
  FD_TEST( fd_txn_builder_new( builder, 5UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &fee_payer ) );
  fd_txn_builder_blockhash_set( builder, recent_blockhash );
  FD_TEST( fd_txn_builder_instr_open( builder, &missing_program, NULL, 0UL ) );
  fd_txn_builder_instr_close( builder );

  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  out->pack_cu.non_execution_cus                 = 1000U;
  out->pack_cu.requested_exec_plus_acct_data_cus = 300000U;
  fd_txn_builder_delete( builder );
}

/* test_build_alt_transfer_txn builds a v0 transaction with two system
   transfers of lamports out of from, one to alt_addrs[0] and one to
   alt_addrs[1], and passes alt_addrs[2] read-only to the first.  All
   three are referenced through the lookup table at alt, so they are
   the transaction's two writable and one read-only lookup-table
   addresses. */

static void
test_build_alt_transfer_txn( fd_txn_p_t *        out,
                             fd_bank_t *         bank,
                             fd_pubkey_t         from,
                             fd_pubkey_t         alt,
                             fd_pubkey_t const * alt_addrs,
                             ulong               lamports ) {
  fd_system_program_instruction_t instr = {
    .discriminant   = FD_SYSTEM_PROGRAM_INSTR_TRANSFER,
    .inner.transfer = lamports
  };
  uchar instr_data[ 16 ];
  ulong instr_data_sz = 0UL;
  FD_TEST( !fd_system_program_instruction_encode( &instr, instr_data, sizeof(instr_data), &instr_data_sz ) );

  fd_hash_t const * recent_blockhash = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( recent_blockhash );

  fd_txn_builder_t builder[1];
  FD_TEST( fd_txn_builder_new( builder, 6UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &from ) );
  fd_txn_builder_blockhash_set( builder, recent_blockhash );
  FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, instr_data, instr_data_sz ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &from,           FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &alt_addrs[ 0 ], FD_TXN_ACCT_CAT_WRITABLE ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &alt_addrs[ 2 ], FD_TXN_ACCT_CAT_NONE ) );
  fd_txn_builder_instr_close( builder );
  FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, instr_data, instr_data_sz ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &from,           FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &alt_addrs[ 1 ], FD_TXN_ACCT_CAT_WRITABLE ) );
  fd_txn_builder_instr_close( builder );
  FD_TEST( fd_txn_builder_alut_open( builder, &alt ) );
  for( uint j=0U; j<3U; j++ ) fd_txn_builder_alut_address_push( builder, &alt_addrs[ j ], j );
  fd_txn_builder_alut_close( builder );

  fd_memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  out->pack_cu.non_execution_cus                 = 1000U;
  out->pack_cu.requested_exec_plus_acct_data_cus = 300000U;
  fd_txn_builder_delete( builder );
}

static void
test_fund_account( test_env_t *        env,
                   fd_pubkey_t const * pubkey,
                   ulong               lamports ) {
  fd_accdb_fork_id_t fork_id = fd_svm_mini_fork_id( env->mini, env->bank_idx );
  fd_svm_mini_add_lamports( env->mini, fork_id, pubkey, lamports );
}

static ulong
test_read_lamports( test_env_t *        env,
                    fd_pubkey_t const * pubkey ) {
  fd_accdb_fork_id_t fork_id = fd_svm_mini_fork_id( env->mini, env->bank_idx );
  return fd_accdb_lamports( env->mini->runtime->accdb, fork_id, pubkey->uc );
}

static void
test_put_account( test_env_t *        env,
                  fd_accdb_fork_id_t  fork_id,
                  fd_pubkey_t const * pubkey,
                  fd_pubkey_t const * owner,
                  ulong               lamports,
                  int                 executable,
                  uchar const *       data,
                  ulong               data_len ) {
  fd_accdb_t * accdb = env->mini->runtime->accdb;
  fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, pubkey->uc );
  acc.lamports   = lamports;
  acc.executable = executable;
  acc.data_len   = data_len;
  memcpy( acc.owner, owner->uc, sizeof(fd_pubkey_t) );
  if( data_len ) memcpy( acc.data, data, data_len );
  acc.commit = 1;
  fd_accdb_unwrite_one( accdb, &acc );
}

/* test_put_alt writes an active address lookup table holding addr_cnt
   addresses on the test bank's parent fork, which is where the exec
   tile resolves lookup tables. */

static void
test_put_alt( test_env_t *        env,
              fd_pubkey_t const * alt,
              fd_pubkey_t const * addrs,
              ulong               addr_cnt ) {
  uchar data[ FD_LOOKUP_TABLE_META_SIZE + 4UL*sizeof(fd_pubkey_t) ];
  FD_TEST( addr_cnt<=4UL );
  fd_alut_meta_t const meta = {
    .discriminant       = FD_ALUT_STATE_DISC_LOOKUP_TABLE,
    .deactivation_slot  = ULONG_MAX,
    .last_extended_slot = 0UL, /* before the bank's slot, so every address is active */
  };
  FD_TEST( !fd_alut_state_encode( &meta, data, FD_LOOKUP_TABLE_META_SIZE ) );
  memcpy( data+FD_LOOKUP_TABLE_META_SIZE, addrs, addr_cnt*sizeof(fd_pubkey_t) );
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  test_put_account( env, bank->parent_accdb_fork_id, alt, &fd_solana_address_lookup_table_program_id, 1000000000UL, 0, data, FD_LOOKUP_TABLE_META_SIZE+addr_cnt*sizeof(fd_pubkey_t) );
}

static fd_stem_context_t *
test_stem( fd_execrp_tile_t * ctx,
           fd_stem_context_t * stem ) {
  static fd_frag_meta_t * mcaches[FD_TOPO_MAX_LINKS];
  static ulong            seqs[FD_TOPO_MAX_LINKS];
  static ulong            depths[FD_TOPO_MAX_LINKS];
  static ulong            cr_avail[FD_TOPO_MAX_LINKS];
  static ulong            min_cr_avail;
  static int              out_reliable[FD_TOPO_MAX_LINKS];
  static ulong            in_fseq_mem[FD_TOPO_MAX_LINKS];
  static ulong *          in_fseq[FD_TOPO_MAX_LINKS];

  fd_topo_link_t const * execrp_replay = test_topo_link( "execrp_replay" );

  memset( mcaches,      0, sizeof(mcaches)      );
  memset( seqs,         0, sizeof(seqs)         );
  memset( depths,       0, sizeof(depths)       );
  memset( out_reliable, 0, sizeof(out_reliable) );
  for( ulong i=0UL; i<FD_TOPO_MAX_LINKS; i++ ) { cr_avail[i] = ULONG_MAX; in_fseq[i] = &in_fseq_mem[i]; }

  mcaches[ ctx->execrp_replay_out->idx ] = execrp_replay->mcache;
  depths [ ctx->execrp_replay_out->idx ] = execrp_replay->depth;
  seqs   [ ctx->execrp_replay_out->idx ] = fd_mcache_seq_query( fd_mcache_seq_laddr_const( mcaches[ ctx->execrp_replay_out->idx ] ) );
  min_cr_avail = ULONG_MAX;

  *stem = (fd_stem_context_t) {
    .mcaches             = mcaches,
    .seqs                = seqs,
    .depths              = depths,
    .cr_avail            = cr_avail,
    .min_cr_avail        = &min_cr_avail,
    .cr_decrement_amount = 1UL,
    .out_reliable        = out_reliable,
    .in_fseq             = in_fseq,
  };
  return stem;
}

static fd_frag_meta_t const *
test_out_meta( ulong seq ) {
  fd_topo_link_t const * execrp_replay = test_topo_link( "execrp_replay" );
  return execrp_replay->mcache + fd_mcache_line_idx( seq, execrp_replay->depth );
}

static fd_execrp_task_done_msg_t const *
test_assert_out_msg( test_env_t * env,
                     ulong        seq,
                     ulong        task_type ) {
  fd_frag_meta_t const * meta = test_out_meta( seq );
  FD_TEST( fd_frag_meta_seq_query( meta )==seq );
  FD_TEST( meta->sig==((task_type<<32) | env->execrp->tile_idx) );
  FD_TEST( meta->sz==sizeof(fd_execrp_task_done_msg_t) );
  FD_TEST( meta->chunk>=env->execrp->execrp_replay_out->chunk0 );
  FD_TEST( meta->chunk<=env->execrp->execrp_replay_out->wmark );
  fd_execrp_task_done_msg_t const * out_msg = fd_chunk_to_laddr_const( env->execrp->execrp_replay_out->mem, meta->chunk );
  FD_TEST( out_msg->bank_idx==env->bank_idx );
  return out_msg;
}

/* test_poison_out fills the chunk the tile publishes its next done
   message into, so a field the tile does not write cannot pass as a
   stale zero. */

static void
test_poison_out( test_env_t * env ) {
  fd_memset( fd_chunk_to_laddr( env->execrp->execrp_replay_out->mem, env->execrp->execrp_replay_out->chunk ), 0xA5, sizeof(fd_execrp_task_done_msg_t) );
  fd_memset( env->execrp->result, 0xA5, sizeof(fd_execrp_result_t) );
}

/* test_execrp_send hands txn to the tile as replay would and returns
   once the tile has processed the frag. */

static void
test_execrp_send( test_env_t * env,
                  fd_txn_p_t * txn,
                  ulong        txn_idx,
                  int          want_alts ) {
  ulong in_chunk = env->execrp->replay_in->chunk0;
  fd_execrp_txn_exec_msg_t * in_msg = fd_chunk_to_laddr( env->execrp->replay_in->mem, in_chunk );
  fd_memset( in_msg, 0, sizeof(fd_execrp_txn_exec_msg_t) );
  in_msg->bank_idx        = env->bank_idx;
  in_msg->txn_idx         = txn_idx;
  in_msg->capture_txn_idx = txn_idx;
  in_msg->want_alts       = want_alts;
  fd_memcpy( in_msg->txn, txn, sizeof(fd_txn_p_t) );
  test_poison_out( env );

  fd_stem_context_t stem[1];
  ulong const sig = (FD_EXECRP_TT_TXN_EXEC<<32) | env->execrp->tile_idx;
  FD_TEST( !returnable_frag( env->execrp, env->execrp->replay_in->idx, 0UL, sig, in_chunk,
                             sizeof(fd_execrp_txn_exec_msg_t), 0UL, 0UL,
                             fd_frag_meta_ts_comp( fd_tickcount() ), test_stem( env->execrp, stem ) ) );
}

/* test_execrp_run_alts executes txn and checks that the done frag
   reports exactly alt_writable_cnt lookup table accounts, which the
   tile leaves in its result entry. */

static fd_execrp_task_done_msg_t const *
test_execrp_run_alts( test_env_t * env,
                      fd_txn_p_t * txn,
                      ulong        txn_idx,
                      int          want_alts,
                      ulong        alt_writable_cnt ) {
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  FD_TEST( bank );

  test_execrp_send( env, txn, txn_idx, want_alts );
  fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_EXEC );
  FD_TEST( out_msg->txn_exec->txn_idx==txn_idx );
  FD_TEST( out_msg->txn_exec->slot==bank->f.slot );
  FD_TEST( out_msg->txn_exec->alt_writable_cnt==alt_writable_cnt );
  return out_msg;
}

/* test_execrp_run executes txn without asking for lookup table
   accounts. */

static fd_execrp_task_done_msg_t const *
test_execrp_run( test_env_t * env,
                 fd_txn_p_t * txn,
                 ulong        txn_idx ) {
  return test_execrp_run_alts( env, txn, txn_idx, 0, 0UL );
}

/* test_lthash_run sends an LtHash task of task_type for the cnt
   accounts at acct on the test bank and checks that the done message
   echoes the request.  The sum is in the tile's result entry. */

static void
test_lthash_run( test_env_t *        env,
                 ulong               task_type,
                 fd_pubkey_t const * acct,
                 ulong               cnt ) {
  ulong in_chunk = env->execrp->replay_in->chunk0;
  ulong in_sz    = fd_execrp_lthash_msg_sz( cnt );
  fd_execrp_lthash_msg_t * in_msg = fd_chunk_to_laddr( env->execrp->replay_in->mem, in_chunk );
  fd_memset( in_msg, 0, in_sz );
  in_msg->bank_idx = env->bank_idx;
  in_msg->cnt      = cnt;
  for( ulong i=0UL; i<cnt; i++ ) memcpy( in_msg->acct[ i ].b, acct[ i ].uc, sizeof(fd_acct_addr_t) );
  test_poison_out( env );

  fd_stem_context_t stem[1];
  ulong const sig = (task_type<<32) | env->execrp->tile_idx;
  FD_TEST( !returnable_frag( env->execrp, env->execrp->replay_in->idx, 0UL, sig, in_chunk, in_sz, 0UL, 0UL, 0UL, test_stem( env->execrp, stem ) ) );

  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  FD_TEST( bank );
  fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, 0UL, task_type );
  FD_TEST( out_msg->lthash->cnt==cnt );
  FD_TEST( out_msg->lthash->slot==bank->f.slot );
  FD_TEST( out_msg->lthash->tick_start<=out_msg->lthash->tick_end );
}

/* One version of an account on one accdb fork. */

struct test_acct_version {
  int                 present;
  ulong               lamports;   /* 0 hashes as absent. */
  fd_pubkey_t const * owner;
  int                 executable;
  ulong               data_len;
  ulong               data_seed;
};
typedef struct test_acct_version test_acct_version_t;

/* test_version_fill fills data with the version's content.
   test_version_hash returns the version's LtHash as
   fd_hashes_account_lthash_simple computes it, zero if the version is
   absent or has no lamports. */

static void
test_version_fill( test_acct_version_t const * v,
                   uchar *                     data ) {
  for( ulong i=0UL; i<v->data_len; i++ ) data[ i ] = (uchar)(v->data_seed+7UL*i);
}

static void
test_version_hash( fd_pubkey_t const *         key,
                   test_acct_version_t const * v,
                   uchar *                     data,
                   fd_lthash_value_t *         out ) {
  if( !v->present ) {
    fd_lthash_zero( out );
    return;
  }
  test_version_fill( v, data );
  fd_hashes_account_lthash_simple( key->uc, v->owner->uc, v->lamports, v->executable, data, v->data_len, out );
}

FD_UNIT_TEST( execrp_seccomp ) {
  int   out_fds[6];
  ulong nfds = populate_allowed_fds( NULL, NULL, 6UL, out_fds );
  FD_TEST( nfds>=5 && nfds<=6 );
  FD_TEST( out_fds[0]==STDERR_FILENO );
  /* logfile fd is optional; the spill fds are always last */
  FD_TEST( out_fds[ nfds-4UL ]==FD_ACCDB_FD_RW );
  FD_TEST( out_fds[ nfds-3UL ]==FD_STAKE_DELEGATIONS_FD );
  FD_TEST( out_fds[ nfds-2UL ]==FD_VOTE_STAKES_FD );
  FD_TEST( out_fds[ nfds-1UL ]==FD_TXNCACHE_FD );
  if( nfds==6 ) FD_TEST( out_fds[1]==fd_log_private_logfile_fd() );

  struct sock_filter filter[ sock_filter_policy_fd_execrp_tile_instr_cnt ];
  populate_allowed_seccomp( NULL, NULL, sock_filter_policy_fd_execrp_tile_instr_cnt, filter );
}

FD_UNIT_TEST( execrp_metrics_write ) {
  test_env_t * env = test_env_create();

  env->execrp->metrics.sigverify_cnt         = 2UL;
  env->execrp->metrics.poh_hash_cnt          = 3UL;
  env->execrp->metrics.txn_load_cum_ticks    = 5UL;
  env->execrp->metrics.txn_check_cum_ticks   = 7UL;
  env->execrp->metrics.txn_exec_cum_ticks    = 11UL;
  env->execrp->metrics.txn_commit_cum_ticks  = 13UL;
  env->execrp->metrics.txn_result[ FD_METRICS_ENUM_TXN_RESULT_V_SUCCESS_IDX ]         = 1UL;
  env->execrp->metrics.txn_version[ FD_METRICS_ENUM_TXN_VERSION_V_LEGACY_IDX ]        = 1UL;
  env->execrp->runtime->metrics.cu_cum       = 17UL;
  env->execrp->runtime->metrics.instr_cum    = 23UL;
  env->execrp->runtime->metrics.cpi_cum      = 29UL;
  env->execrp->runtime->metrics.vm_exec_cum_ticks = 19UL;

  metrics_write( env->execrp );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_sigverify ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x9191UL } };
  fd_pubkey_t data_acct = { .ul = { 0x9292UL } };

  fd_txn_p_t txn[1];
  test_build_empty_txn( txn, bank, fee_payer, data_acct, 91UL, 0 );

  ulong in_chunk = env->execrp->replay_in->chunk0;
  fd_execrp_txn_sigverify_msg_t * in_msg = fd_chunk_to_laddr( env->execrp->replay_in->mem, in_chunk );
  fd_memset( in_msg, 0, sizeof(fd_execrp_txn_sigverify_msg_t) );
  in_msg->bank_idx   = env->bank_idx;
  in_msg->cnt        = 1UL;
  in_msg->txn_idx[0] = 91UL;
  fd_memcpy( in_msg->txn, txn, sizeof(fd_txn_p_t) );

  fd_stem_context_t stem[1];
  ulong const sig = (FD_EXECRP_TT_TXN_SIGVERIFY<<32) | env->execrp->tile_idx;
  FD_TEST( !returnable_frag( env->execrp, env->execrp->replay_in->idx, 0UL, sig, in_chunk,
                             sizeof(fd_execrp_txn_sigverify_msg_t), 0UL, 0UL, 0UL,
                             test_stem( env->execrp, stem ) ) );

  fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_SIGVERIFY );
  FD_TEST( out_msg->txn_sigverify->cnt==1UL );
  FD_TEST( out_msg->txn_sigverify->txn_idx[0]==91UL );
  FD_TEST( out_msg->txn_sigverify->err );
  FD_TEST( env->execrp->metrics.sigverify_cnt==TXN(txn)->signature_cnt );

  test_env_destroy( env );
}

/* test_build_signed_txn builds an empty transaction whose fee payer is
   the public key of private_key and signs it. */

static void
test_build_signed_txn( fd_txn_p_t * out,
                       fd_bank_t *  bank,
                       uchar const  private_key[ 32 ],
                       fd_pubkey_t  extra_acct ) {
  fd_sha512_t sha_mem[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( sha_mem ) );
  FD_TEST( sha );
  fd_pubkey_t fee_payer;
  fd_ed25519_public_from_private( fee_payer.uc, private_key, sha );
  test_build_empty_txn( out, bank, fee_payer, extra_acct, 0UL, 0 );
  fd_txn_t const * txn = TXN( out );
  fd_ed25519_sign( out->payload+txn->signature_off, out->payload+txn->message_off,
                   fd_txn_msg_sz( txn, out->payload_sz ), fee_payer.uc, private_key, sha );
  fd_sha512_delete( fd_sha512_leave( sha ) );
}

FD_UNIT_TEST( execrp_sigverify_batch ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  /* As many transactions as a task carries, up to 3 */
  ulong const cnt = fd_ulong_min( 3UL, FD_EXECRP_SIGVERIFY_SIG_PARA );
  ulong const bad = cnt/2UL;

  fd_pubkey_t data_acct = { .ul = { 0x9393UL } };
  uchar private_key[ 3 ][ 32 ];
  for( ulong i=0UL; i<cnt; i++ ) fd_memset( private_key[ i ], (int)(0x41UL+i), 32UL );

  fd_txn_p_t txn[ 3 ];
  for( ulong i=0UL; i<cnt; i++ ) test_build_signed_txn( txn+i, bank, private_key[ i ], data_acct );
  ulong sig_cnt = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) sig_cnt += TXN( txn+i )->signature_cnt;
  FD_TEST( sig_cnt<=FD_EXECRP_SIGVERIFY_SIG_PARA );

  /* The task passes with every signature valid and fails once
     transaction bad is corrupted. */
  for( ulong round=0UL; round<2UL; round++ ) {
    if( round==1UL ) txn[ bad ].payload[ TXN( txn+bad )->signature_off ] ^= (uchar)1;

    ulong in_chunk = env->execrp->replay_in->chunk0;
    fd_execrp_txn_sigverify_msg_t * in_msg = fd_chunk_to_laddr( env->execrp->replay_in->mem, in_chunk );
    fd_memset( in_msg, 0, sizeof(fd_execrp_txn_sigverify_msg_t) );
    in_msg->bank_idx = env->bank_idx;
    in_msg->cnt      = cnt;
    for( ulong i=0UL; i<cnt; i++ ) {
      in_msg->txn_idx[ i ] = 100UL+i;
      fd_memcpy( in_msg->txn+i, txn+i, sizeof(fd_txn_p_t) );
    }

    fd_stem_context_t stem[1];
    test_stem( env->execrp, stem );
    ulong seq = stem->seqs[ env->execrp->execrp_replay_out->idx ];
    ulong const sig = (FD_EXECRP_TT_TXN_SIGVERIFY<<32) | env->execrp->tile_idx;
    FD_TEST( !returnable_frag( env->execrp, env->execrp->replay_in->idx, round, sig, in_chunk,
                               offsetof( fd_execrp_txn_sigverify_msg_t, txn )+cnt*sizeof(fd_txn_p_t), 0UL, 0UL, 0UL, stem ) );

    fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, seq, FD_EXECRP_TT_TXN_SIGVERIFY );
    FD_TEST( out_msg->txn_sigverify->cnt==cnt );
    for( ulong i=0UL; i<cnt; i++ ) FD_TEST( out_msg->txn_sigverify->txn_idx[ i ]==100UL+i );
    FD_TEST( !!out_msg->txn_sigverify->err==(int)round );
    FD_TEST( env->execrp->metrics.sigverify_cnt==(round+1UL)*sig_cnt );
  }

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_poh_hash ) {
  test_env_t * env = test_env_create();

  ulong in_chunk = env->execrp->replay_in->chunk0;
  fd_execrp_poh_hash_msg_t * in_msg = fd_chunk_to_laddr( env->execrp->replay_in->mem, in_chunk );
  fd_memset( in_msg, 0, sizeof(fd_execrp_poh_hash_msg_t) );
  in_msg->bank_idx = env->bank_idx;
  in_msg->cnt      = FD_EXECRP_POH_PARA;
  in_msg->hashcnt  = 1UL;
  fd_hash_t expected[ FD_EXECRP_POH_PARA ];
  for( ulong j=0UL; j<in_msg->cnt; j++ ) {
    for( ulong i=0UL; i<sizeof(fd_hash_t); i++ ) in_msg->hash[ j ].uc[ i ] = (uchar)(i+j);
    fd_sha256_hash( in_msg->hash+j, sizeof(fd_hash_t), expected+j );
  }

  fd_stem_context_t stem[1];
  ulong const sig = (FD_EXECRP_TT_POH_HASH<<32) | env->execrp->tile_idx;
  FD_TEST( !returnable_frag( env->execrp, env->execrp->replay_in->idx, 0UL, sig, in_chunk,
                             sizeof(fd_execrp_poh_hash_msg_t), 0UL, 0UL, 0UL,
                             test_stem( env->execrp, stem ) ) );

  fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_POH_HASH );
  FD_TEST( out_msg->poh_hash->cnt==in_msg->cnt );
  for( ulong j=0UL; j<in_msg->cnt; j++ ) {
    FD_TEST( !memcmp( out_msg->poh_hash->hash+j, expected+j, sizeof(fd_hash_t) ) );
  }
  FD_TEST( env->execrp->metrics.poh_hash_cnt==in_msg->hashcnt*in_msg->cnt );

  test_env_destroy( env );
}

/* CERT_VERIFY answers with one done frag for the bank: err set iff
   the cert does not verify. */

#define CERT_VAL_CNT (8UL)

FD_UNIT_TEST( execrp_cert_verify ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  ushort const sv   = 4242;

  /* rank CERT_VAL_CNT real BLS keys in the t-2 set */
  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  ushort             fork_id     = bank->vote_stakes_fork_id;
  fd_bls_sec_t       sec[ CERT_VAL_CNT ];
  for( ulong i=0UL; i<CERT_VAL_CNT; i++ ) {
    uchar ikm[ 32 ] = { 0 };
    FD_STORE( ulong, ikm, 77UL+i );
    fd_bls_sec_derive( sec+i, ikm, sizeof(ikm) );
    fd_bls_pub_t pub[1]; fd_bls_sec_to_pub( sec+i, pub );
    uchar bls[ FD_BLS_PUBKEY_COMPRESSED_SZ ]; fd_bls_pub_compress( pub, bls );
    fd_pubkey_t vote = { .ul = { 0x7000UL+i } };
    fd_pubkey_t node = { .ul = { 0x8000UL+i } };
    fd_vote_stakes_snap_insert_t_2( vote_stakes, fork_id, &vote, &node, 1000UL, 0U, bls, FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &no_loc );
  }
  fd_vote_stakes_finalize( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_2 );

  /* notar(1,bid) by every rank */
  fd_hash_t bid = { .ul = { 1UL, 9UL } };
  uchar msg[ FD_VOTE_SIGNING_SER_MAX ];
  ulong sz = fd_vote_signing_ser( FD_VOTE_KIND_NOTAR, 1UL, fd_type_pun_const( bid.uc ), sv, msg );
  fd_bls_agg_t agg[1]; fd_bls_agg_null( agg );
  for( ulong r=0UL; r<CERT_VAL_CNT; r++ ) {
    fd_bls_sig_t sig[1]; fd_bls_sec_sign( sec+r, msg, sz, sig );
    fd_bls_sig_add( &agg->sig, &agg->sig, sig );
    fd_bls_set_insert( agg->set, r );
  }
  fd_block_footer_cert_t good[1];
  FD_TEST( fd_block_footer_cert_from_agg( good, 1UL, bid.uc, agg ) );

  uchar          pl[ FD_ALPENGLOW_CERT_PAYLOAD_MAX ];
  fd_bls_hash_t hm[ 2 ];
  fd_bls_hash_msg( pl, fd_alpenglow_cert_payload( good, FD_VOTE_SERDE_TAG_NOTAR, sv, pl ), hm+0 );
  good->slot++; fd_bls_hash_msg( pl, fd_alpenglow_cert_payload( good, FD_VOTE_SERDE_TAG_NOTAR, sv, pl ), hm+1 ); good->slot--;

  /* bad 0 malformed sig, 1 signed another slot, 2 good, 3 good with its
     H(m), 4 good with another payload's H(m) */
  for( ulong bad=0UL; bad<=4UL; bad++ ) {
    ulong in_chunk = env->execrp->replay_in->chunk0;
    fd_execrp_cert_verify_msg_t * in_msg = fd_chunk_to_laddr( env->execrp->replay_in->mem, in_chunk );
    in_msg->bank_idx      = env->bank_idx;
    in_msg->quorum        = 0UL; /* reward cert */
    in_msg->tag           = FD_VOTE_SERDE_TAG_NOTAR;
    in_msg->shred_version = sv;
    *in_msg->cert         = *good;
    in_msg->has_hm        = bad>=3UL;
    in_msg->hm            = hm[ bad==4UL ];
    if( bad==0UL ) in_msg->cert->sig[ 9 ] ^= 1; /* malformed */
    if( bad==1UL ) in_msg->cert->slot      = 2UL; /* signed another slot */

    fd_stem_context_t stem[1];
    test_stem( env->execrp, stem );
    ulong seq = stem->seqs[ env->execrp->execrp_replay_out->idx ];
    ulong const sig = (FD_EXECRP_TT_CERT_VERIFY<<32) | env->execrp->tile_idx;
    FD_TEST( !returnable_frag( env->execrp, env->execrp->replay_in->idx, 0UL, sig, in_chunk,
                               sizeof(fd_execrp_cert_verify_msg_t), 0UL, 0UL, 0UL, stem ) );
    FD_TEST( stem->seqs[ env->execrp->execrp_replay_out->idx ]==seq+1UL );
    fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, seq, FD_EXECRP_TT_CERT_VERIFY );
    FD_TEST( out_msg->bank_idx==env->bank_idx );
    FD_TEST( out_msg->cert_verify->err==( bad<2UL || bad==4UL ) );
    FD_TEST( out_msg->cert_verify->has_hm==( bad==2UL ) ); /* hashed here and verified */
    if( bad==2UL ) FD_TEST( fd_bls_hash_eq( &out_msg->cert_verify->hm, hm+0 ) );
  }

  test_env_destroy( env );
}

#define TEST_LTHASH_ACCT_CNT (9UL)

FD_UNIT_TEST( execrp_lthash ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  FD_TEST( bank );
  FD_TEST( bank->parent_accdb_fork_id.val!=bank->accdb_fork_id.val );

  fd_pubkey_t owner0 = { .ul = { 0xD4D4UL } };
  fd_pubkey_t owner1 = { .ul = { 0xE5E5UL } };

  /* Nine accounts in batch order.  A version missing from the child
     fork is inherited from the parent.  Data lengths span blake3
     inputs of one and of several chunks, so a group of four mixes
     tree shapes. */
  fd_pubkey_t key[ TEST_LTHASH_ACCT_CNT ];
  for( ulong i=0UL; i<TEST_LTHASH_ACCT_CNT; i++ ) {
    fd_memset( key[ i ].uc, 0, sizeof(fd_pubkey_t) );
    key[ i ].ul[ 0 ] = 0xA1A1UL + 0x1111UL*i;
  }
  test_acct_version_t const parent[ TEST_LTHASH_ACCT_CNT ] = {
    { 1, 1000UL, &owner0, 0,    3UL,  1UL }, /* modified in the block */
    { 1, 2000UL, &owner0, 0,    3UL,  2UL }, /* closed in the block */
    { 0,    0UL, NULL,    0,    0UL,  0UL }, /* never exists */
    { 1,  500UL, &owner0, 0,    7UL,  3UL }, /* untouched by the block */
    { 0,    0UL, NULL,    0,    0UL,  0UL }, /* created in the block */
    { 1,   11UL, &owner0, 0,    0UL,  0UL }, /* no data */
    { 1,   13UL, &owner1, 0,  300UL,  4UL },
    { 1,   15UL, &owner0, 0, 1500UL,  5UL },
    { 1,   17UL, &owner1, 1, 3000UL,  6UL }, /* closed in the block, alone in the last group of a batch of nine */
  };
  test_acct_version_t const child[ TEST_LTHASH_ACCT_CNT ] = {
    { 1, 3000UL, &owner1, 1,    5UL,  7UL },
    { 1,    0UL, &owner0, 0,    0UL,  0UL },
    { 0,    0UL, NULL,    0,    0UL,  0UL },
    { 0,    0UL, NULL,    0,    0UL,  0UL },
    { 1,    7UL, &owner1, 0,   64UL,  8UL },
    { 1,   12UL, &owner0, 0,    0UL,  0UL },
    { 1,   14UL, &owner1, 0,  300UL,  9UL },
    { 1,   16UL, &owner0, 0, 1500UL, 10UL },
    { 1,    0UL, &owner1, 0,    0UL,  0UL },
  };

  /* Parent versions go in first.  Accdb chains are newest first, so a
     parent version written after the child's would shadow it. */
  static uchar data[ 3000 ];
  for( ulong i=0UL; i<TEST_LTHASH_ACCT_CNT; i++ ) {
    if( !parent[ i ].present ) continue;
    test_version_fill( parent+i, data );
    test_put_account( env, bank->parent_accdb_fork_id, key+i, parent[ i ].owner, parent[ i ].lamports, parent[ i ].executable, data, parent[ i ].data_len );
  }
  for( ulong i=0UL; i<TEST_LTHASH_ACCT_CNT; i++ ) {
    if( !child[ i ].present ) continue;
    test_version_fill( child+i, data );
    test_put_account( env, bank->accdb_fork_id, key+i, child[ i ].owner, child[ i ].lamports, child[ i ].executable, data, child[ i ].data_len );
  }

  fd_lthash_value_t sub_expected[ TEST_LTHASH_ACCT_CNT ];
  fd_lthash_value_t add_expected[ TEST_LTHASH_ACCT_CNT ];
  for( ulong i=0UL; i<TEST_LTHASH_ACCT_CNT; i++ ) {
    test_version_hash( key+i, parent+i, data, sub_expected+i );
    test_version_hash( key+i, child[ i ].present ? child+i : parent+i, data, add_expected+i );
  }
  FD_TEST( !fd_lthash_eq( sub_expected, add_expected ) );
  FD_TEST( fd_lthash_is_zero( add_expected+1 ) && fd_lthash_is_zero( add_expected+8 ) ); /* closed */
  FD_TEST( fd_lthash_is_zero( sub_expected+2 ) && fd_lthash_is_zero( add_expected+2 ) ); /* missing */
  FD_TEST( fd_lthash_eq( sub_expected+3, add_expected+3 ) );                             /* untouched */
  FD_TEST( fd_lthash_is_zero( sub_expected+4 ) && !fd_lthash_is_zero( add_expected+4 ) ); /* created */

  fd_lthash_value_t lthash_before[1];
  *lthash_before   = bank->f.lthash;
  ulong cap_before = bank->f.capitalization;

  /* Each account alone.  SUB reads the parent fork, ADD this bank's. */
  fd_lthash_value_t const * sum = &env->execrp->result->lthash;
  for( ulong i=0UL; i<TEST_LTHASH_ACCT_CNT; i++ ) {
    test_lthash_run( env, FD_EXECRP_TT_LTHASH_SUB, key+i, 1UL );
    FD_TEST( fd_lthash_eq( sum, sub_expected+i ) );
    test_lthash_run( env, FD_EXECRP_TT_LTHASH_ADD, key+i, 1UL );
    FD_TEST( fd_lthash_eq( sum, add_expected+i ) );
  }

  /* Batches of 1, 2, 5 and 9 return the sum of their accounts' hashes.
     Five and nine take a full group of four and a remainder, two a
     partial group, and the zero-lamport and missing accounts sit
     inside the larger batches. */
  ulong const batch_cnt[ 4 ] = { 1UL, 2UL, 5UL, TEST_LTHASH_ACCT_CNT };
  for( ulong b=0UL; b<4UL; b++ ) {
    ulong cnt = batch_cnt[ b ];
    fd_lthash_value_t sub_sum[1]; fd_lthash_zero( sub_sum );
    fd_lthash_value_t add_sum[1]; fd_lthash_zero( add_sum );
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_lthash_add( sub_sum, sub_expected+i );
      fd_lthash_add( add_sum, add_expected+i );
    }
    test_lthash_run( env, FD_EXECRP_TT_LTHASH_SUB, key, cnt );
    FD_TEST( fd_lthash_eq( sum, sub_sum ) );
    test_lthash_run( env, FD_EXECRP_TT_LTHASH_ADD, key, cnt );
    FD_TEST( fd_lthash_eq( sum, add_sum ) );
  }

  /* The exec tile only hashes.  Folding the values in is replay's job. */
  FD_TEST( fd_lthash_eq( &bank->f.lthash, lthash_before ) );
  FD_TEST( bank->f.capitalization==cap_before );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_simple_ok ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x1111UL } };
  fd_pubkey_t recipient = { .ul = { 0x2222UL } };
  ulong const payer_start     = 1000000000UL;
  ulong const recipient_start = 1UL;
  ulong const transfer        = 1234567UL;
  ulong const fee             = 5000UL;

  test_bank_set_last_fee( env, bank, fee );

  test_fund_account( env, &fee_payer, payer_start );
  test_fund_account( env, &recipient, recipient_start );

  fd_txn_p_t txn[1];
  test_build_system_transfer_txn( txn, bank, fee_payer, recipient, transfer );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 18UL );

  FD_TEST( env->execrp->txn_out.err.is_committable );
  FD_TEST( env->execrp->txn_out.err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( out_msg->txn_exec->tick_load_start   !=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_check_start  !=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_exec_start   !=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_start !=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_end>=out_msg->txn_exec->tick_commit_start );
  FD_TEST( out_msg->txn_exec->compute_units_consumed>0U );
  FD_TEST( out_msg->txn_exec->transaction_fee==fee );
  FD_TEST( !out_msg->txn_exec->priority_fee );
  FD_TEST( !out_msg->txn_exec->tips );
  FD_TEST( test_read_lamports( env, &fee_payer )==payer_start-fee-transfer );
  FD_TEST( test_read_lamports( env, &recipient )==recipient_start+transfer );

  FD_TEST( env->execrp->metrics.txn_version[ FD_METRICS_ENUM_TXN_VERSION_V_LEGACY_IDX ]==1UL );
  FD_TEST( env->execrp->runtime->metrics.instr_cum==1UL );
  FD_TEST( env->execrp->runtime->metrics.cpi_cum==0UL );

  test_env_destroy( env );
}

/* While the snapshots behind a fast boot stream are loading, a
   transaction that touches an account with no record yet is handed
   back instead of being run against an empty account. */
FD_UNIT_TEST( execrp_deferred_while_loading ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x1111UL } };
  fd_pubkey_t recipient = { .ul = { 0x2222UL } };
  fd_pubkey_t unseen    = { .ul = { 0x3333UL } };
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = 5000UL;
  test_fund_account( env, &fee_payer, 1000000000UL );
  test_fund_account( env, &recipient, 1UL );

  fd_accdb_snapshot_load_begin( env->execrp->accdb );

  /* Every account has a record: runs as usual. */
  fd_txn_p_t txn[1];
  test_build_system_transfer_txn( txn, bank, fee_payer, recipient, 1234567UL );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 18UL );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_EXECUTE_SUCCESS );

  /* No record for the recipient yet: handed back, nothing changed. */
  test_build_system_transfer_txn( txn, bank, fee_payer, unseen, 1234567UL );
  test_execrp_send( env, txn, 19UL, 0 );
  out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_DEFERRED );
  FD_TEST( out_msg->txn_deferred->txn_idx==19UL );
  FD_TEST( !env->execrp->txn_out.err.is_committable );
  FD_TEST( test_read_lamports( env, &fee_payer )==1000000000UL-5000UL-1234567UL );
  FD_TEST( !test_read_lamports( env, &unseen ) );

  fd_accdb_snapshot_load_end( env->execrp->accdb );

  /* Loading is done: the account is known to be missing, so the
     transfer creates it. */
  test_execrp_send( env, txn, 19UL, 0 );
  out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_EXEC );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( test_read_lamports( env, &unseen )==1234567UL );

  test_env_destroy( env );
}

/* A lookup table the server streamed as a tombstone is missing for
   real, so the transaction fails like it does on the server.  One with
   no record yet is handed back. */

FD_UNIT_TEST( execrp_missing_alt_while_loading ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer  = { .ul = { 0xA1A1UL } };
  fd_pubkey_t dead_alt   = { .ul = { 0xA2A2UL } };
  fd_pubkey_t unseen_alt = { .ul = { 0xA3A3UL } };
  fd_pubkey_t alt_addrs[ 3 ] = { { .ul = { 0xA4A4UL } }, { .ul = { 0xA5A5UL } }, { .ul = { 0xA6A6UL } } };
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = 5000UL;
  test_fund_account( env, &fee_payer, 1000000000UL );
  test_put_account( env, bank->parent_accdb_fork_id, &dead_alt, &fd_solana_system_program_id, 0UL, 0, NULL, 0UL );

  fd_accdb_snapshot_load_begin( env->execrp->accdb );

  fd_txn_p_t txn[1];
  test_build_alt_transfer_txn( txn, bank, fee_payer, dead_alt, alt_addrs, 40UL );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run_alts( env, txn, 40UL, 1, 0UL );
  FD_TEST( !out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_ADDRESS_LOOKUP_TABLE_NOT_FOUND );

  test_build_alt_transfer_txn( txn, bank, fee_payer, unseen_alt, alt_addrs, 41UL );
  test_execrp_send( env, txn, 41UL, 1 );
  out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_DEFERRED );
  FD_TEST( out_msg->txn_deferred->txn_idx==41UL );

  fd_accdb_snapshot_load_end( env->execrp->accdb );
  test_env_destroy( env );
}

/* While loading, every account is checked for a record before the fee
   payer is checked for the fee.  A fee payer short of the fee and a
   recipient with no record yet: handed back, not failed. */

FD_UNIT_TEST( execrp_deferred_before_fee_check ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0xC1C1UL } };
  fd_pubkey_t unseen    = { .ul = { 0xC2C2UL } };
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = 5000UL;
  test_fund_account( env, &fee_payer, 100UL );

  fd_accdb_snapshot_load_begin( env->execrp->accdb );

  fd_txn_p_t txn[1];
  test_build_system_transfer_txn( txn, bank, fee_payer, unseen, 1UL );
  test_execrp_send( env, txn, 42UL, 0 );
  fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_DEFERRED );
  FD_TEST( out_msg->txn_deferred->txn_idx==42UL );
  FD_TEST( test_read_lamports( env, &fee_payer )==100UL );

  fd_accdb_snapshot_load_end( env->execrp->accdb );

  /* Loading is done: the fee payer cannot pay, so the transaction
     fails. */
  out_msg = test_execrp_run( env, txn, 42UL );
  FD_TEST( !out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_INSUFFICIENT_FUNDS_FOR_FEE );
  FD_TEST( test_read_lamports( env, &fee_payer )==100UL );

  test_env_destroy( env );
}

#if FD_HAS_RACESAN

struct test_late_alt {
  test_env_t *        env;
  fd_pubkey_t const * alt;
  fd_pubkey_t const * addrs;
  int                 landed;
};

typedef struct test_late_alt test_late_alt_t;

static void
test_land_alt_at_probe( void * ctx,
                        ulong  name_hash ) {
  (void)name_hash;
  test_late_alt_t * late = ctx;
  if( late->landed ) return;
  late->landed = 1;
  test_put_alt( late->env, late->alt, late->addrs, 3UL );
}

/* The lookup table lands in the account database right as the exec
   tile checks for its record.  The check comes before the read, so
   the table is read and the transaction runs.  Reading first would
   fail the transaction on a table the server has. */

FD_UNIT_TEST( execrp_alt_lands_at_probe_while_loading ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0xD1D1UL } };
  fd_pubkey_t late_alt  = { .ul = { 0xD2D2UL } };
  fd_pubkey_t alt_addrs[ 3 ] = { { .ul = { 0xD3D3UL } }, { .ul = { 0xD4D4UL } }, { .ul = { 0xD5D5UL } } };
  fd_blockhash_info_t * blockhash_info = (fd_blockhash_info_t *)fd_blockhashes_peek_last( &bank->f.block_hash_queue );
  FD_TEST( blockhash_info );
  blockhash_info->lamports_per_signature = 5000UL;
  test_fund_account( env, &fee_payer, 1000000000UL );
  for( ulong i=0UL; i<3UL; i++ ) test_fund_account( env, &alt_addrs[ i ], 1000000000UL );

  fd_accdb_snapshot_load_begin( env->execrp->accdb );

  test_late_alt_t late = { .env = env, .alt = &late_alt, .addrs = alt_addrs };
  fd_racesan_t racesan[1];
  FD_TEST( fd_racesan_new( racesan, &late ) );
  fd_racesan_inject( racesan, "accdb_exists:pre_lookup", test_land_alt_at_probe );

  fd_txn_p_t txn[1];
  test_build_alt_transfer_txn( txn, bank, fee_payer, late_alt, alt_addrs, 40UL );
  FD_RACESAN_INJECT_BEGIN( racesan ) {
    test_execrp_send( env, txn, 43UL, 1 );
  }
  FD_RACESAN_INJECT_END;
  FD_TEST( late.landed );

  fd_execrp_task_done_msg_t const * out_msg = test_assert_out_msg( env, 0UL, FD_EXECRP_TT_TXN_EXEC );
  FD_TEST( out_msg->txn_exec->txn_idx==43UL );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  FD_TEST( out_msg->txn_exec->alt_writable_cnt==2UL );
  FD_TEST( test_read_lamports( env, &alt_addrs[ 0 ] )==1000000000UL+40UL );
  FD_TEST( test_read_lamports( env, &alt_addrs[ 1 ] )==1000000000UL+40UL );

  fd_racesan_delete( racesan );
  fd_accdb_snapshot_load_end( env->execrp->accdb );
  test_env_destroy( env );
}

#endif /* FD_HAS_RACESAN */

FD_UNIT_TEST( execrp_simple_fee_payer_fail ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t missing_fee_payer = { .ul = { 0x3333UL } };
  fd_pubkey_t data_acct         = { .ul = { 0x4444UL } };
  ulong const data_acct_start = 777UL;
  test_fund_account( env, &data_acct, data_acct_start );

  fd_txn_p_t txn[1];
  test_build_empty_txn( txn, bank, missing_fee_payer, data_acct, 12UL, 0 );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 19UL );

  FD_TEST( !env->execrp->txn_out.err.is_committable );
  FD_TEST( env->execrp->txn_out.err.txn_err==FD_RUNTIME_TXN_ERR_INVALID_ACCOUNT_FOR_FEE );
  FD_TEST( !out_msg->txn_exec->is_committable );
  FD_TEST( !out_msg->txn_exec->is_noop );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_INVALID_ACCOUNT_FOR_FEE );
  FD_TEST( out_msg->txn_exec->tick_load_start !=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_start==LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_end  ==LONG_MAX );
  FD_TEST( !out_msg->txn_exec->compute_units_consumed );
  FD_TEST( test_read_lamports( env, &data_acct )==data_acct_start );

  test_env_destroy( env );
}

/* Test for relax_fee_payer_constraint feature: a transaction with
   an invalid fee payer should be classified as a "no-op" transaction,
   have no effect on the account state, not charge any fees, but is
   valid to include in the block. */
FD_UNIT_TEST( execrp_simple_fee_payer_fail_relaxed ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );
  FD_FEATURE_SET_ACTIVE( &bank->f.features, relax_fee_payer_constraint, 0UL );

  fd_pubkey_t missing_fee_payer = { .ul = { 0x3333UL } };
  fd_pubkey_t data_acct         = { .ul = { 0x4444UL } };
  ulong const data_acct_start = 777UL;
  test_fund_account( env, &data_acct, data_acct_start );

  fd_txn_p_t txn[1];
  test_build_empty_txn( txn, bank, missing_fee_payer, data_acct, 12UL, 0 );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 19UL );

  FD_TEST( env->execrp->txn_out.err.is_committable );
  FD_TEST( env->execrp->txn_out.err.is_noop        );
  FD_TEST( !env->execrp->txn_out.err.is_fees_only  );
  FD_TEST( env->execrp->txn_out.err.txn_err==FD_RUNTIME_TXN_ERR_INVALID_ACCOUNT_FOR_FEE );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->is_noop        );
  FD_TEST( !out_msg->txn_exec->is_fees_only  );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_INVALID_ACCOUNT_FOR_FEE );

  /* No fees charged */
  FD_TEST( !bank->f.execution_fees );
  FD_TEST( !bank->f.priority_fees  );

  /* No change on the account state */
  FD_TEST( test_read_lamports( env, &data_acct )==data_acct_start );
  FD_TEST( !test_read_lamports( env, &missing_fee_payer ) );

  /* It does count towards the bank hash signature count */
  FD_TEST( bank->f.txn_count==1UL       );
  FD_TEST( bank->f.signature_count==1UL );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_simple_error ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x5151UL } };
  fd_pubkey_t recipient = { .ul = { 0x6262UL } };
  ulong const payer_start     = 1000000UL;
  ulong const recipient_start = 1234UL;
  ulong const fee             = 5000UL;
  ulong const transfer        = payer_start;

  test_bank_set_last_fee( env, bank, fee );

  test_fund_account( env, &fee_payer, payer_start );
  test_fund_account( env, &recipient, recipient_start );

  fd_txn_p_t txn[1];
  test_build_system_transfer_txn( txn, bank, fee_payer, recipient, transfer );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 20UL );

  FD_TEST( env->execrp->txn_out.err.is_committable );
  FD_TEST( !env->execrp->txn_out.err.is_fees_only );
  FD_TEST( env->execrp->txn_out.err.txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( !out_msg->txn_exec->is_fees_only );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR );
  FD_TEST( test_read_lamports( env, &fee_payer )==payer_start-fee );
  FD_TEST( test_read_lamports( env, &recipient )==recipient_start );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_simple_fees_only ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer       = { .ul = { 0x7171UL } };
  fd_pubkey_t missing_program = { .ul = { 0x7272UL } };
  ulong const payer_start = 1000000UL;
  ulong const fee         = 5000UL;

  test_bank_set_last_fee( env, bank, fee );

  test_fund_account( env, &fee_payer, payer_start );

  fd_txn_p_t txn[1];
  test_build_missing_program_txn( txn, bank, fee_payer, missing_program );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 21UL );

  FD_TEST( env->execrp->txn_out.err.is_committable );
  FD_TEST( env->execrp->txn_out.err.is_fees_only );
  FD_TEST( env->execrp->txn_out.err.txn_err==FD_RUNTIME_TXN_ERR_PROGRAM_ACCOUNT_NOT_FOUND );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->is_fees_only );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_PROGRAM_ACCOUNT_NOT_FOUND );
  FD_TEST( out_msg->txn_exec->tick_exec_start   ==LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_start !=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_end>=out_msg->txn_exec->tick_commit_start );
  FD_TEST( out_msg->txn_exec->compute_units_consumed>0U );
  FD_TEST( out_msg->txn_exec->transaction_fee==fee );
  FD_TEST( test_read_lamports( env, &fee_payer )==payer_start-fee );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_cost_rejection_telemetry ) {
  test_env_t * env = test_env_create();
  fd_bank_t * bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0x8181UL } };
  fd_pubkey_t data_acct = { .ul = { 0x8282UL } };
  test_fund_account( env, &fee_payer, 1000000UL );
  test_fund_account( env, &data_acct, 1UL );

  fd_cost_tracker_t * cost_tracker = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
  cost_tracker->block_cost_limit = 0UL;

  fd_txn_p_t txn[1];
  test_build_empty_txn( txn, bank, fee_payer, data_acct, 81UL, 0 );
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run( env, txn, 22UL );

  FD_TEST( !out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_WOULD_EXCEED_MAX_BLOCK_COST_LIMIT );
  FD_TEST( !out_msg->txn_exec->compute_units_consumed );
  FD_TEST( out_msg->txn_exec->tick_commit_start!=LONG_MAX );
  FD_TEST( out_msg->txn_exec->tick_commit_end>=out_msg->txn_exec->tick_commit_start );
  FD_TEST( env->execrp->metrics.txn_version[ FD_METRICS_ENUM_TXN_VERSION_V_V0_IDX ]==1UL );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_want_alts ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer   = { .ul = { 0xF1F1UL } };
  fd_pubkey_t alt         = { .ul = { 0xF2F2UL } };
  fd_pubkey_t missing_alt = { .ul = { 0xF3F3UL } };
  fd_pubkey_t alt_addrs[ 3 ] = { { .ul = { 0xF4F4UL } }, { .ul = { 0xF5F5UL } }, { .ul = { 0xF6F6UL } } };
  test_fund_account( env, &fee_payer,      1000000000UL );
  test_fund_account( env, &alt_addrs[ 0 ], 1000000000UL );
  test_fund_account( env, &alt_addrs[ 1 ], 1000000000UL );

  test_put_alt( env, &alt, alt_addrs, 3UL );

  fd_txn_p_t txn[1];
  test_build_alt_transfer_txn( txn, bank, fee_payer, alt, alt_addrs, 1UL );
  FD_TEST( TXN( txn )->transaction_version==FD_TXN_V0 );
  FD_TEST( TXN( txn )->addr_table_adtl_writable_cnt==2 );
  FD_TEST( TXN( txn )->addr_table_adtl_cnt==3 );
  fd_txn_acct_addr_lut_t const * lut = fd_txn_get_address_tables_const( TXN( txn ) );
  uchar writable_idx[ 2 ];
  memcpy( writable_idx, txn->payload+lut->writable_off, sizeof(writable_idx) );

  /* Expansion succeeded and replay asked, so the writable lookup-table
     addresses come back in transaction order. */
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run_alts( env, txn, 30UL, 1, 2UL );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  fd_pubkey_t const * alt_writable = env->execrp->result->alt_writable;
  for( ulong j=0UL; j<2UL; j++ ) {
    FD_TEST( writable_idx[ j ]<2 );
    FD_TEST( fd_pubkey_eq( &alt_writable[ j ], &alt_addrs[ writable_idx[ j ] ] ) );
  }

  /* Replay did not ask, so no lookup table accounts come back. */
  test_build_alt_transfer_txn( txn, bank, fee_payer, alt, alt_addrs, 2UL );
  out_msg = test_execrp_run_alts( env, txn, 31UL, 0, 0UL );
  FD_TEST( out_msg->txn_exec->is_committable );

  /* Expansion fails because the lookup table does not exist. */
  test_build_alt_transfer_txn( txn, bank, fee_payer, missing_alt, alt_addrs, 3UL );
  out_msg = test_execrp_run_alts( env, txn, 32UL, 1, 0UL );
  FD_TEST( !out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_TXN_ERR_ADDRESS_LOOKUP_TABLE_NOT_FOUND );

  /* A legacy transaction has no lookup tables. */
  test_build_system_transfer_txn( txn, bank, fee_payer, alt_addrs[ 0 ], 4UL );
  FD_TEST( TXN( txn )->transaction_version==FD_TXN_VLEGACY );
  out_msg = test_execrp_run_alts( env, txn, 33UL, 1, 0UL );
  FD_TEST( out_msg->txn_exec->is_committable );

  test_env_destroy( env );
}

FD_UNIT_TEST( execrp_want_alts_two_tables ) {
  test_env_t * env  = test_env_create();
  fd_bank_t *  bank = fd_svm_mini_bank( env->mini, env->bank_idx );

  fd_pubkey_t fee_payer = { .ul = { 0xE1E1UL } };
  fd_pubkey_t alts[ 2 ] = { { .ul = { 0xE2E2UL } }, { .ul = { 0xE3E3UL } } };
  fd_pubkey_t addrs[ 2 ][ 2 ] = { { { .ul = { 0xE4E4UL } }, { .ul = { 0xE5E5UL } } },
                                  { { .ul = { 0xE6E6UL } }, { .ul = { 0xE7E7UL } } } };
  test_fund_account( env, &fee_payer, 1000000000UL );
  test_put_alt( env, &alts[ 0 ], addrs[ 0 ], 2UL );
  test_put_alt( env, &alts[ 1 ], addrs[ 1 ], 2UL );

  fd_txn_p_t txn[1];
  test_build_two_alt_txn( txn, bank, fee_payer, alts, 41UL );
  FD_TEST( TXN( txn )->addr_table_lookup_cnt==2 );
  FD_TEST( TXN( txn )->addr_table_adtl_writable_cnt==2 );
  FD_TEST( TXN( txn )->addr_table_adtl_cnt==4 );

  /* The expanded keys are addrs[0][0], addrs[1][1] (writable), then
     addrs[0][1], addrs[1][0] (read-only).  Only the writable ones from
     both tables come back, in table order. */
  fd_execrp_task_done_msg_t const * out_msg = test_execrp_run_alts( env, txn, 40UL, 1, 2UL );
  FD_TEST( out_msg->txn_exec->is_committable );
  FD_TEST( out_msg->txn_exec->txn_err==FD_RUNTIME_EXECUTE_SUCCESS );
  fd_pubkey_t const * alt_writable = env->execrp->result->alt_writable;
  FD_TEST( fd_pubkey_eq( &alt_writable[ 0 ], &addrs[ 0 ][ 0 ] ) );
  FD_TEST( fd_pubkey_eq( &alt_writable[ 1 ], &addrs[ 1 ][ 1 ] ) );

  test_env_destroy( env );
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  limits->max_live_slots      = MAX_LIVE_SLOTS;
  limits->max_txn_per_slot    = MAX_TXN_PER_SLOT;
  limits->max_txn_write_locks = MAX_TX_ACCOUNT_LOCKS;
  limits->wksp_addl_sz        = 5UL<<30;
  limits->accdb_joiner_cnt    = 2UL; /* mini's runtime join + the exec tile join */

  mini = fd_svm_test_boot( &argc, &argv, limits );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );

  fd_unit_tests( argc, argv );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
