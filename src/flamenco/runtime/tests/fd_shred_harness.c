#include "fd_solfuzz_private.h"
#include "generated/shred.pb.h"

#include "../fd_executor.h"
#include "../fd_runtime.h"
#include "../../../ballet/shred/fd_shred.h"
#include "../../../disco/shred/fd_fec_resolver.h"
#include "../../../disco/events/generated/fd_event_gen.h"
#include "../../../disco/metrics/fd_metrics.h"
#include "../../../disco/repair/fd_repair.h"
#include "../../../discof/replay/fd_execrp.h"
#include "../../../discof/replay/fd_sched.h"
#include "../../alpenglow/fd_block_marker_serde.h"

/* Resolver sizing.  Production sizing lives in the shred tile setup;
   the values below are much smaller because the harness consumes
   results synchronously, so partial/complete queue depth has no
   consumer-lag to absorb.  See fd_fec_resolver.h for the precise
   semantics of each depth parameter:
     - DEPTH:          max in-flight FEC sets before spill
     - PARTIAL_DEPTH:  out_shred pointer-lifetime guarantee
     - COMPLETE_DEPTH: out_fec_set pointer-lifetime guarantee
     - DONE_DEPTH:     memory of completed (slot, fec_set_idx)
                       pairs used for duplicate detection
     - SLOT_MAX:       max slots tracked by the resolver */
static ulong const RESOLVER_DEPTH          = 32UL;
static ulong const RESOLVER_PARTIAL_DEPTH  = 8UL;
static ulong const RESOLVER_COMPLETE_DEPTH = 8UL;
static ulong const RESOLVER_DONE_DEPTH     = 256UL;
static ulong const RESOLVER_SLOT_MAX       = 4096UL;

/* Scheduler txn/block pool sizes, bounded to the fuzz input so
   fd_sched_new's per-run free-list init stays cheap. */
static ulong const SCHED_DEPTH          = 4096UL;
static ulong const SCHED_BLOCK_CNT_MAX  = 128UL;
static ulong const SCHED_EXEC_CNT       = 4UL;

/* Tick window passed to fd_sched_set_poh_params.  Alpenglow blocks
   carry one tick, so a slot starts at tick_height max_tick_height-1
   (ticks_per_slot=64 to match the Agave harness's reference bank). */
static ulong const SLOT_MAX_TICK_HEIGHT = 64UL;

typedef struct {
  fd_hash_t mr;
  fd_hash_t cmr;
  ulong     slot;
  uint      fec_set_idx;
  ushort    parent_off;
  ushort    num_data_shreds;
  ushort    num_coding_shreds;
  uint      shred_cnt;
  ushort    shred_sz[ FD_FEC_SHRED_CNT ];
  int       data_complete;
  int       slot_complete;
  int       reported; /* in the contiguous prefix from FEC set 0 */
  ulong     shred_idx; /* input shred that completed it */
  ulong     payload_sz;
  uchar *   payload;
  uchar *   data_shreds; /* num_data_shreds copies of FD_SHRED_MIN_SZ bytes */
} fd_shred_completed_fec_t;

/* The first shred the resolver took for a FEC set. */
typedef struct {
  ulong     slot;
  uint      fec_set_idx;
  uchar     sig[ FD_SHRED_SIGNATURE_SZ ];
  fd_hash_t mr;
  uchar     data_variant;   /* variant of the set's data shreds */
  uchar     parity_variant; /* variant of the set's parity shreds */
  int       spilled;        /* the resolver evicted the set unfinished */
  int       done;           /* the resolver completed the set */
  int       refused;        /* Agave refuses one of the set's shreds */
  uint      gave_up;        /* shreds repair gave up at, one bit each */
} fd_shred_set_first_t;

/* What Agave's blockstore knows of a slot from the data shreds it
   stored. */
typedef struct {
  ushort parent_off; /* of the stored shreds, 0 if none */
  uint   received;   /* highest stored index, plus one */
  uint   last_idx;   /* the slot's last shred, UINT_MAX if not stored */
} fd_shred_slot_t;

#define SORT_NAME                sort_completed_fec
#define SORT_KEY_T               fd_shred_completed_fec_t
#define SORT_BEFORE(a,b)         ( (a).slot<(b).slot || ( (a).slot==(b).slot && (a).fec_set_idx<(b).fec_set_idx ) )
#define SORT_QUICK_SWAP_MINIMIZE 1 /* ~240B key; skip no-op swaps */
#include "../../../util/tmpl/fd_sort.c"

/* This is a harness simplification that avoids having to use store.
   Also includes logic from the shred tile to concatenate FEC set
   payloads into a contiguous buffer. */
static void
capture_completed_fec( fd_spad_t *                spad,
                       fd_fec_set_t const *       set,
                       fd_bmtree_node_t const *   mr,
                       fd_shred_completed_fec_t * out ) {
  fd_memset( out, 0, sizeof(fd_shred_completed_fec_t) );

  fd_shred_t const * base_data   = fd_shred_parse( set->data_shreds  [ 0 ].b, FD_SHRED_MIN_SZ, FD_SHRED_PROTOCOL_BLK_MAX );
  fd_shred_t const * base_parity = fd_shred_parse( set->parity_shreds[ 0 ].b, FD_SHRED_MAX_SZ, FD_SHRED_PROTOCOL_BLK_MAX );
  FD_TEST( base_data && base_parity );

  ushort data_cnt = base_parity->code.data_cnt;
  ushort code_cnt = base_parity->code.code_cnt;

  /* Concatenate data-shred payloads into a single buffer. */
  uchar * payload     = fd_spad_alloc( spad, alignof(uchar), (ulong)data_cnt*FD_SHRED_MAX_SZ );
  uchar * data_shreds = fd_spad_alloc( spad, alignof(fd_shred_t), (ulong)data_cnt*FD_SHRED_MIN_SZ );
  ulong   payload_sz  = 0UL;
  for( ushort i=0U; i<data_cnt; i++ ) {
    fd_shred_t const * shred = fd_shred_parse( set->data_shreds[ i ].b, FD_SHRED_MIN_SZ, FD_SHRED_PROTOCOL_BLK_MAX );
    FD_TEST( shred );
    memcpy( data_shreds + (ulong)i*FD_SHRED_MIN_SZ, set->data_shreds[ i ].b, FD_SHRED_MIN_SZ );
    ulong shred_payload_sz = fd_shred_payload_sz( shred );
    if( FD_LIKELY( shred_payload_sz ) ) {
      memcpy( payload + payload_sz, fd_shred_data_payload( shred ), shred_payload_sz );
      payload_sz += shred_payload_sz;
    }
    FD_TEST( shred_payload_sz<=USHORT_MAX );
    out->shred_sz[ i ] = (ushort)shred_payload_sz;
  }

  fd_shred_t const * last = fd_shred_parse( set->data_shreds[ data_cnt-1U ].b, FD_SHRED_MIN_SZ, FD_SHRED_PROTOCOL_BLK_MAX );
  FD_TEST( last );

  memcpy( out->mr.hash, mr->hash, sizeof(out->mr.hash) );
  out->slot              = base_data->slot;
  out->fec_set_idx       = base_data->fec_set_idx;
  out->parent_off        = base_data->data.parent_off;
  out->num_data_shreds   = data_cnt;
  out->num_coding_shreds = code_cnt;
  out->shred_cnt         = data_cnt;
  out->data_complete     = !!(last->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE);
  out->slot_complete     = !!(last->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE);
  out->payload_sz        = payload_sz;
  out->payload           = payload;
  out->data_shreds       = data_shreds;

  /* Shreds are always chained, so the chained root is present. */
  memcpy( out->cmr.hash, (uchar const *)base_data + fd_shred_chain_off( base_data->variant ), FD_SHRED_MERKLE_ROOT_SZ );
}

/* Gives repair a shred with the repair tile's filters and, if the
   shred completes a FEC set, the set's data shreds (some may be
   rebuilt) and its completion.  Outside the first slot of a leader
   window, shred 0 without a block header is kept from repair: repair
   gives up on the slot at it, Agave stores it.  Returns 1 if repair
   gives up on the slot at one of them. */
static int
repair_shred( fd_repair_t *                    repair,
              ulong                            root_slot,
              fd_shred_t const *               in,
              fd_mr32_t const *                mr,
              fd_shred_completed_fec_t const * rec ) {
  ulong                   idx_max     = repair->fec_blk_max*FD_FEC_SHRED_CNT;
  fd_repair_slot_meta_t * meta        = fd_repair_slot_meta( repair, in->slot );
  int                     invalidated = meta->invalidated;

  if( fd_shred_is_data( fd_shred_type( in->variant ) ) && in->idx<idx_max && in->data.parent_off && in->data.parent_off<=in->slot-root_slot ) {
    fd_block_marker_t marker[1];
    if( in->idx || fd_is_start_of_window( in->slot ) || ( !fd_block_marker_de( marker, fd_shred_data_payload( in ), fd_shred_payload_sz( in ) ) && marker->kind==FD_BLOCK_MARKER_KIND_HEADER ) ) {
      fd_repair_shred_insert( repair, in, mr, 0L );
    }
  }

  if( rec && (ulong)rec->fec_set_idx+rec->num_data_shreds<=idx_max ) {
    /* The block marker at the start of the FEC set, if any, goes with
       the completion, as in the shred tile. */
    fd_block_marker_t          marker[1];
    int                        has_marker    = !fd_block_marker_de( marker, rec->payload, rec->shred_sz[ 0 ] );
    fd_block_header_t const *  header        = has_marker && marker->kind==FD_BLOCK_MARKER_KIND_HEADER        ? &marker->header        : NULL;
    fd_update_parent_t const * update_parent = has_marker && marker->kind==FD_BLOCK_MARKER_KIND_UPDATE_PARENT ? &marker->update_parent : NULL;

    fd_shred_t const * shred = NULL;
    int                ok    = 0;
    for( ulong i=0UL; i<rec->num_data_shreds; i++ ) {
      shred = (fd_shred_t const *)( rec->data_shreds + i*FD_SHRED_MIN_SZ );
      ok    = shred->data.parent_off && shred->data.parent_off<=shred->slot-root_slot;
      if( ok && ( shred->idx || header || fd_is_start_of_window( shred->slot ) ) ) fd_repair_shred_insert( repair, shred, fd_type_pun_const( &rec->mr ), 0L );
    }
    if( ok ) fd_repair_fec_complete( repair, shred, fd_type_pun_const( &rec->mr ), header, update_parent, 0, 0U, 0U, 0U, 0U, 0U, 0U, 0L );
  }

  return !invalidated && meta->invalidated;
}

/* Runs the tasks the scheduler has ready, as the replay tile does, and
   sets dead[ bank_idx ] for each block that fails.  Transactions are
   checked but not executed.  Signatures, PoH hashes and certificates
   are not checked. */
static void
run_sched_tasks( fd_sched_t *      sched,
                 fd_bank_t const * bank,
                 fd_txn_out_t *    txn_out,
                 uchar *           dead ) {
  fd_sched_task_t task[1];
  for(;;) {
    while( fd_sched_pruned_block_next( sched )!=ULONG_MAX ) {}
    if( !fd_sched_task_next_ready( sched, task ) ) break;
    switch( task->task_type ) {
      case FD_SCHED_TT_BLOCK_START: {
        ulong bank_idx = task->block_start->bank_idx;
        fd_sched_set_poh_params( sched, bank_idx, SLOT_MAX_TICK_HEIGHT-1UL, SLOT_MAX_TICK_HEIGHT, &(fd_hash_t){0} );
        fd_sched_set_flh_active( sched, bank_idx, FD_FEATURE_ACTIVE_BANK( bank, alpenglow_fast_leader_handover ) );
        if( fd_sched_task_done( sched, FD_SCHED_TT_BLOCK_START, ULONG_MAX, ULONG_MAX, NULL ) ) dead[ bank_idx ] = 1;
        break;
      }
      case FD_SCHED_TT_TXN_EXEC: {
        fd_txn_in_t txn_in = { .txn = fd_sched_get_txn( sched, task->txn_exec->txn_idx ) };
        fd_memset( &txn_out->err, 0, sizeof(txn_out->err) );
        fd_compute_budget_details_new( &txn_out->details.compute_budget );
        if( fd_executor_verify_transaction( bank, &txn_in, txn_out ) ) {
          dead[ task->txn_exec->bank_idx ] = 1;
          fd_sched_block_abandon( sched, task->txn_exec->bank_idx, FD_SCHED_ABANDON_INVALID );
        }
        fd_sched_task_done( sched, FD_SCHED_TT_TXN_EXEC, task->txn_exec->txn_idx, task->txn_exec->exec_idx, NULL );
        break;
      }
      case FD_SCHED_TT_POH_HASH: {
        fd_execrp_poh_hash_done_msg_t msg[1];
        msg->cnt = task->poh_hash->cnt;
        memcpy( msg->hash, task->poh_hash->hash, task->poh_hash->cnt*sizeof(fd_hash_t) );
        if( fd_sched_task_done( sched, FD_SCHED_TT_POH_HASH, ULONG_MAX, task->poh_hash->exec_idx, msg ) ) dead[ task->poh_hash->bank_idx ] = 1;
        break;
      }
      case FD_SCHED_TT_LTHASH_SUB:
      case FD_SCHED_TT_LTHASH_ADD: {
        fd_lthash_value_t lthash[1];
        fd_lthash_zero( lthash );
        fd_sched_task_done( sched, task->task_type, ULONG_MAX, task->lthash->exec_idx, lthash );
        break;
      }
      case FD_SCHED_TT_TXN_SIGVERIFY: fd_sched_task_done( sched, FD_SCHED_TT_TXN_SIGVERIFY, ULONG_MAX, task->txn_sigverify->exec_idx, NULL ); break;
      case FD_SCHED_TT_CERT_VERIFY:   fd_sched_task_done( sched, FD_SCHED_TT_CERT_VERIFY,   ULONG_MAX, task->cert_verify->exec_idx,   NULL ); break;
      case FD_SCHED_TT_BLOCK_END:     fd_sched_task_done( sched, FD_SCHED_TT_BLOCK_END,     ULONG_MAX, ULONG_MAX,                     NULL ); break;
      case FD_SCHED_TT_MARK_DEAD:     dead[ task->mark_dead->bank_idx ] = 1;                                                               break;
      default: FD_LOG_CRIT(( "unexpected task type %lu", task->task_type ));
    }
  }
  FD_TEST( fd_sched_is_drained( sched ) );
}

ulong
fd_solfuzz_pb_shred_run( fd_solfuzz_runner_t * runner,
                         void const *          input_,
                         void **               output_,
                         void *                output_buf,
                         ulong                 output_bufsz ) {
  fd_exec_test_shred_parse_context_t const * input = fd_type_pun_const( input_ );
  fd_exec_test_shred_parse_effects_t **      output = fd_type_pun( output_ );

  /* Initialize output protobuf in the caller-provided buffer.  The
     fixed-size header allocations (effects struct, per-shred result
     array, per-FEC result array) must always fit; the caller is
     responsible for sizing output_buf, and a fit-check failure here
     is a harness wiring bug.  Variable-size payload writes inside the
     pop loop are checked separately and treated as soft failures. */
  ulong output_end = (ulong)output_buf + output_bufsz;
  FD_SCRATCH_ALLOC_INIT( l, output_buf );

  fd_exec_test_shred_parse_effects_t * effects =
    FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_exec_test_shred_parse_effects_t), sizeof(fd_exec_test_shred_parse_effects_t) );
  FD_TEST( _l <= output_end );
  fd_memset( effects, 0, sizeof(*effects) );
  effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_ACCEPTED;

  ulong shred_cnt = (ulong)input->shreds_count;
  effects->shred_results_count = (uint)shred_cnt;
  effects->shred_results =
    FD_SCRATCH_ALLOC_APPEND( l, alignof(bool), sizeof(bool)*shred_cnt );
  FD_TEST( _l <= output_end );
  fd_memset( effects->shred_results, 0, sizeof(bool)*shred_cnt );

  ulong max_fec_results = shred_cnt;
  effects->fec_set_results =
    FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_exec_test_fec_set_parse_result_t), sizeof(fd_exec_test_fec_set_parse_result_t)*max_fec_results );
  FD_TEST( _l <= output_end );
  fd_memset( effects->fec_set_results, 0, sizeof(fd_exec_test_fec_set_parse_result_t)*max_fec_results );
  effects->fec_set_results_count = 0U;

  /* The resolver/sched bump FD_MCNT counters (e.g. reject paths) via a
     per-thread pointer that is NULL outside a tile.  Register a dummy
     write-sink to avoid a NULL deref; the values are never read. */
  static FD_TL uchar harness_metrics[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
  fd_metrics_register( (ulong *)fd_metrics_new( harness_metrics, 0UL ) );

  /* Build a resolver configured for the fixture's shred version/root
     context. */
  ulong const resolver_set_cnt = RESOLVER_DEPTH + RESOLVER_PARTIAL_DEPTH + RESOLVER_COMPLETE_DEPTH;

  fd_fec_set_t * resolver_sets =
      fd_spad_alloc( runner->spad, alignof(fd_fec_set_t), sizeof(fd_fec_set_t)*resolver_set_cnt );

  ulong  resolver_footprint = fd_fec_resolver_footprint( RESOLVER_DEPTH,
                                                         RESOLVER_PARTIAL_DEPTH,
                                                         RESOLVER_COMPLETE_DEPTH,
                                                         RESOLVER_DONE_DEPTH );
  void * resolver_mem       = fd_spad_alloc( runner->spad, fd_fec_resolver_align(), resolver_footprint );

  /* Resolver/repair/sched construction parameters are all compile-time
     constants or sourced from the trusted runner spad -- a NULL return
     from any of these constructors is a harness setup bug. */
  fd_fec_resolver_t * resolver = fd_fec_resolver_join( fd_fec_resolver_new(
      resolver_mem,
      RESOLVER_DEPTH,
      RESOLVER_PARTIAL_DEPTH,
      RESOLVER_COMPLETE_DEPTH,
      RESOLVER_DONE_DEPTH,
      RESOLVER_SLOT_MAX,
      resolver_sets,
      0UL ) );
  FD_TEST( resolver );

  /* Configure resolver behavior for the fuzz run:
       - bypass Merkle proof + Ed25519 signature checks
         (see fd_fec_resolver_set_bypass_verify in fd_fec_resolver.h)
       - drop shreds for slots strictly older than root_slot */
  fd_fec_resolver_set_shred_version( resolver, (ushort)input->shred_version );
  fd_fec_resolver_set_bypass_verify( resolver, 1 );
  fd_fec_resolver_advance_slot_old ( resolver, input->root_slot );

  /* Memory for a second resolver with every depth 1: 3 FEC sets. */
  fd_fec_set_t * probe_sets = fd_spad_alloc( runner->spad, alignof(fd_fec_set_t), sizeof(fd_fec_set_t)*3UL );
  void *         probe_mem  = fd_spad_alloc( runner->spad, fd_fec_resolver_align(), fd_fec_resolver_footprint( 1UL, 1UL, 1UL, 1UL ) );

  /* Initialize sched so completed FEC sets can be replay-ingested in
     order.  Repair is set up below, once the root block id is known. */
  fd_rng_t rng_mem[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( rng_mem, 0U, 0UL ) );
  void * sched_mem = fd_spad_alloc( runner->spad, fd_sched_align(), fd_sched_footprint( SCHED_DEPTH, SCHED_BLOCK_CNT_MAX, FD_SHRED_PROTOCOL_BLK_MAX, FD_MAX_TXN_PER_SLOT ) );
  fd_sched_t * sched = fd_sched_join( fd_sched_new( sched_mem, rng, SCHED_DEPTH, SCHED_BLOCK_CNT_MAX, FD_SHRED_PROTOCOL_BLK_MAX, FD_MAX_TXN_PER_SLOT, SCHED_EXEC_CNT ) );
  FD_TEST( sched );
  fd_sched_set_bypass_poh_verify( sched, 1 ); /* skip PoH end_hash compare */
  fd_sched_set_bypass_alut_resolution( sched, 1 ); /* skip ALUT resolution (no accdb) */
  fd_sched_block_add_done( sched, 0UL, ULONG_MAX, input->root_slot );
  fd_sched_root_notify( sched, 0UL );
  fd_sched_advance_root( sched, 0UL );

  fd_txn_out_t * txn_out = fd_spad_alloc( runner->spad, alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );

  /* Every feature is off but the two below.  Only
     fd_executor_verify_transaction and the fast leader handover flag
     given to the scheduler read the bank. */
  runner->bank->f.slot = 0UL;
  fd_features_disable_all( &runner->bank->f.features );
  FD_FEATURE_SET_ACTIVE( &runner->bank->f.features, enable_tx_v1,                   0UL );
  FD_FEATURE_SET_ACTIVE( &runner->bank->f.features, alpenglow_fast_leader_handover, 0UL );

  /* completed[] caches FEC payloads for sched ingestion.  This is a
     simplified version of store specifically for the harness.  Instead
     of querying store for FEC set data, we just store it in this
     local array. */
  fd_shred_completed_fec_t * completed =
    fd_spad_alloc( runner->spad, alignof(fd_shred_completed_fec_t), sizeof(fd_shred_completed_fec_t)*max_fec_results );
  ulong completed_cnt = 0UL;
  uint next_bank_idx = 1U; /* 0 is the repair/sched root, so start at 1 */

  /* What the shred tile sends repair for each input shred: nothing
     (0), the shred (1), or word that the leader signed a second
     version of the shred's FEC set (2). */
  uchar *                to_repair = fd_spad_alloc( runner->spad, 1UL, shred_cnt );
  uint *                 set_of    = fd_spad_alloc( runner->spad, alignof(uint), sizeof(uint)*shred_cnt );
  fd_shred_set_first_t * sets      = fd_spad_alloc( runner->spad, alignof(fd_shred_set_first_t), sizeof(fd_shred_set_first_t)*shred_cnt );
  ulong                  set_cnt   = 0UL;
  fd_memset( to_repair, 0, shred_cnt );

  /* Parse each shred, feed resolver, and only continue when an FEC
     completes. */
  fd_pubkey_t dummy_leader_pubkey = {0};
  for( ulong i=0UL; i<shred_cnt; i++ ) {
    fd_pb_bytes_array_t const * shred_msg = input->shreds[ i ];
    FD_TEST( shred_msg );

    /* Step 1: fd_shred_parse() */
    fd_shred_t const * shred = fd_shred_parse( shred_msg->bytes, shred_msg->size, FD_SHRED_PROTOCOL_BLK_MAX );

    /* Unchained merkle shreds are dropped in the shred tile. */
    if( !shred || !fd_shred_is_chained( fd_shred_type( shred->variant ) ) ) {
      effects->shred_results[ i ] = false;
      continue;
    }

    /* Parse-level accept, matching Agave; the resolver verdict below is not folded in. */
    effects->shred_results[ i ] = true;

    /* The resolver tells two versions of a FEC set apart by Merkle
       root, which it does not check here.  The fuzzer signs each
       version differently, so compare the signature. */
    ulong s = 0UL;
    while( s<set_cnt && ( sets[ s ].spilled || sets[ s ].slot!=shred->slot || sets[ s ].fec_set_idx!=shred->fec_set_idx ) ) s++;
    set_of[ i ] = (uint)s;
    if( s<set_cnt && memcmp( sets[ s ].sig, shred->signature, FD_SHRED_SIGNATURE_SZ ) ) {
      /* The resolver drops a shred that breaks one of its per-shred
         rules before it compares versions.  A fresh resolver applies
         those rules without adding the shred to the FEC set.  Until
         the set is complete, the resolver also drops a shred whose
         variant is not the set's. */
      fd_fec_resolver_t * probe = fd_fec_resolver_join( fd_fec_resolver_new( probe_mem, 1UL, 1UL, 1UL, 1UL, RESOLVER_SLOT_MAX, probe_sets, 0UL ) );
      fd_fec_resolver_set_shred_version( probe, (ushort)input->shred_version );
      fd_fec_resolver_set_bypass_verify( probe, 1 );
      fd_fec_resolver_advance_slot_old ( probe, input->root_slot );
      fd_fec_set_t const * probe_set;
      fd_shred_t const *   probe_shred;
      int   probe_rc = fd_fec_resolver_add_shred( probe, shred, shred_msg->size, FD_SHRED_PROTOCOL_BLK_MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, dummy_leader_pubkey.uc, &probe_set, &probe_shred, NULL, NULL );
      uchar variant  = fd_shred_is_data( fd_shred_type( shred->variant ) ) ? sets[ s ].data_variant : sets[ s ].parity_variant;
      if( probe_rc==FD_FEC_RESOLVER_SHRED_OKAY && ( sets[ s ].done || shred->variant==variant ) ) to_repair[ i ] = 2;
      continue;
    }

    /* Step 2: fd_fec_resolver_add_shred() */
    fd_fec_set_t const * out_fec_set = NULL;
    fd_shred_t const *   out_shred   = NULL;
    fd_bmtree_node_t     out_merkle_root[1];
    fd_fec_resolver_spilled_t spilled = {0};
    int rc = fd_fec_resolver_add_shred(
      resolver,
      shred,
      shred_msg->size,
      FD_SHRED_PROTOCOL_BLK_MAX,
      FD_FEC_RESOLVER_SHRED_SRC_TURBINE,
      dummy_leader_pubkey.uc,
      &out_fec_set,
      &out_shred,
      out_merkle_root,
      &spilled
    );
    (void)out_shred;

    /* The resolver forgot an unfinished FEC set.  A later shred for it
       starts a new set. */
    for( ulong j=0UL; spilled.slot && j<set_cnt; j++ ) {
      if( sets[ j ].slot==spilled.slot && sets[ j ].fec_set_idx==spilled.fec_set_idx ) sets[ j ].spilled = 1;
    }

    if( s==set_cnt && ( rc==FD_FEC_RESOLVER_SHRED_OKAY || rc==FD_FEC_RESOLVER_SHRED_COMPLETES ) ) {
      uchar type  = fd_shred_type( shred->variant );
      uchar other = fd_shred_variant( fd_shred_swap_type( type ), (uchar)fd_shred_merkle_cnt( shred->variant ) );
      sets[ s ].slot           = shred->slot;
      sets[ s ].fec_set_idx    = shred->fec_set_idx;
      memcpy( sets[ s ].sig,     shred->signature,      FD_SHRED_SIGNATURE_SZ );
      memcpy( sets[ s ].mr.hash, out_merkle_root->hash, sizeof(fd_hash_t)     );
      sets[ s ].data_variant   = fd_shred_is_data( type ) ? shred->variant : other;
      sets[ s ].parity_variant = fd_shred_is_data( type ) ? other : shred->variant;
      sets[ s ].spilled        = 0;
      sets[ s ].done           = 0;
      sets[ s ].gave_up        = 0U;
      set_cnt++;
    }
    to_repair[ i ] = s<set_cnt && ( rc==FD_FEC_RESOLVER_SHRED_OKAY || rc==FD_FEC_RESOLVER_SHRED_COMPLETES || rc==FD_FEC_RESOLVER_SHRED_DUPLICATE );

    /* We only want to replay the FEC set once it's complete. */
    if( rc!=FD_FEC_RESOLVER_SHRED_COMPLETES ) continue;
    sets[ s ].done = 1;

    /* completed[] is sized to shred_cnt, which is a strict upper bound
       on completion count, so overflow here is a harness sizing bug. */
    FD_TEST( completed_cnt<max_fec_results );

    /* Construct the completed FEC set record. */
    fd_shred_completed_fec_t * rec = &completed[ completed_cnt ];
    capture_completed_fec( runner->spad, out_fec_set, out_merkle_root, rec );
    rec->shred_idx = i;

    /* Buffer the completion; repair runs after the shred loop. */
    completed_cnt++;
  }

  /* Sort by (slot, fec_set_idx) to find each slot's contiguous prefix. */
  sort_completed_fec_inplace( completed, completed_cnt );

  /* The FEC set each input shred completed, if any. */
  ulong * rec_of = fd_spad_alloc( runner->spad, alignof(ulong), sizeof(ulong)*shred_cnt );
  for( ulong n=0UL; n<shred_cnt;     n++ ) rec_of[ n ] = ULONG_MAX;
  for( ulong k=0UL; k<completed_cnt; k++ ) rec_of[ completed[ k ].shred_idx ] = k;

  /* Repair window.  Shreds for slots outside (root_slot,
     root_slot+slot_max) are not given to repair, like the repair tile.
     The harness never advances the root, so the window covers every
     completed slot (the resolver bounds these by RESOLVER_SLOT_MAX).
     It is sized to the input since fd_repair_new clears its whole
     footprint on every run. */
  ulong slot_max = 1UL;
  for( ulong s=0UL; s<set_cnt; s++ ) {
    if( sets[ s ].slot>input->root_slot ) slot_max = fd_ulong_max( slot_max, sets[ s ].slot-input->root_slot+1UL );
  }
  FD_TEST( slot_max<=RESOLVER_SLOT_MAX );
  ulong         fec_max     = fd_ulong_max( set_cnt, 1UL );
  ulong         fec_blk_max = FD_SHRED_PROTOCOL_BLK_MAX/FD_FEC_SHRED_CNT;
  void *        repair_mem  = fd_spad_alloc( runner->spad, fd_repair_align(), fd_repair_footprint( slot_max, fec_max, fec_blk_max ) );
  fd_repair_t * repair      = fd_repair_join( fd_repair_new( repair_mem, slot_max, fec_max, fec_blk_max, 0UL ) );
  FD_TEST( repair );

  /* A data shred that Agave's blockstore refuses does not count toward
     its FEC set.  It refuses
       - a shred after the slot's last shred,
       - the slot's last shred, if a higher shred is stored,
       - a shred that names another parent slot than the stored ones,
       - a shred that breaks a block header or UpdateParent rule, which
         repair decides.
     Repair looks at no more shreds of a slot after it gives up, so the
     pass is repeated without the shreds it gave up at.  Which ones
     those are does not depend on the root block id, so none is given.
     Second versions are left out: Agave does not store them. */
  fd_shred_slot_t * slots = fd_spad_alloc( runner->spad, alignof(fd_shred_slot_t), sizeof(fd_shred_slot_t)*slot_max );
  int               again;
  do {
    again = 0;
    for( ulong s=0UL; s<set_cnt;  s++ ) sets[ s ].refused = 0;
    for( ulong j=0UL; j<slot_max; j++ ) slots[ j ] = (fd_shred_slot_t){ .last_idx = UINT_MAX };
    fd_repair_init( repair, input->root_slot, &(fd_mr32_t){0}, NULL, NULL );
    for( ulong n=0UL; n<shred_cnt; n++ ) {
      if( to_repair[ n ]!=1 ) continue;
      fd_shred_set_first_t * set = &sets[ set_of[ n ] ];
      if( set->slot<=input->root_slot || set->slot>=input->root_slot+slot_max ) continue;
      fd_shred_slot_t *                slot = &slots[ set->slot-input->root_slot ];
      fd_shred_completed_fec_t const * rec  = rec_of[ n ]==ULONG_MAX ? NULL : &completed[ rec_of[ n ] ];

      /* The input shred, then the data shreds of the FEC set it
         completed. */
      for( ulong i=0UL; i<=( rec ? rec->num_data_shreds : 0UL ); i++ ) {
        fd_shred_t const * shred = (fd_shred_t const *)( i ? rec->data_shreds + (i-1UL)*FD_SHRED_MIN_SZ : input->shreds[ n ]->bytes );
        if( !fd_shred_is_data( fd_shred_type( shred->variant ) ) ) continue;
        uint bit  = 1U<<( shred->idx%FD_FEC_SHRED_CNT );
        int  last = !!( shred->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE );

        int refused = ( set->gave_up & bit )
                   || shred->idx>slot->last_idx
                   || ( last && shred->idx<slot->received && shred->idx!=slot->last_idx )
                   || ( slot->parent_off && slot->parent_off!=shred->data.parent_off );
        if( !refused && repair_shred( repair, input->root_slot, shred, fd_type_pun_const( &set->mr ), NULL ) ) {
          set->gave_up |= bit;
          refused       = 1;
          again         = 1;
        }
        if( refused ) {
          set->refused = 1;
          continue;
        }
        slot->parent_off = shred->data.parent_off;
        slot->received   = fd_uint_max( slot->received, shred->idx+1U );
        if( last ) slot->last_idx = shred->idx;
      }
    }
    fd_repair_fini( repair );
  } while( again );

  /* Report consecutive complete FEC sets from index 0 through the end
     of the slot, stopping before a set with a refused shred.  Alpenglow
     uses the double Merkle root for block identity (SIMD-0340). */
  for( ulong k=0UL; k<completed_cnt; k++ ) {
    fd_shred_completed_fec_t * rec = &completed[ k ];
    int first_in_slot = ( k==0UL ) || ( completed[ k-1UL ].slot!=rec->slot );
    if( first_in_slot ) {
      rec->reported = rec->fec_set_idx==0U;
    } else {
      fd_shred_completed_fec_t * prev = &completed[ k-1UL ];
      rec->reported = prev->reported && !prev->slot_complete && rec->fec_set_idx==prev->fec_set_idx+FD_FEC_SHRED_CNT;
    }
    if( sets[ set_of[ rec->shred_idx ] ].refused ) rec->reported = 0;
    if( !rec->reported ) continue;
    FD_TEST( effects->fec_set_results_count<max_fec_results );
    fd_exec_test_fec_set_parse_result_t * out_fec = &effects->fec_set_results[ effects->fec_set_results_count++ ];
    fd_memset( out_fec, 0, sizeof(*out_fec) );
    out_fec->completed         = true;
    out_fec->slot              = rec->slot;
    out_fec->fec_set_index     = rec->fec_set_idx;
    out_fec->parent_offset     = rec->parent_off;
    out_fec->shred_version     = input->shred_version;
    out_fec->num_data_shreds   = rec->num_data_shreds;
    out_fec->num_coding_shreds = rec->num_coding_shreds;
    memcpy( out_fec->merkle_root, rec->mr.hash, FD_SHRED_MERKLE_ROOT_SZ );
    memcpy( out_fec->chained_merkle_root, rec->cmr.hash, FD_SHRED_MERKLE_ROOT_SZ );
    out_fec->payload_hash = fd_solfuzz_hash( rec->payload, rec->payload_sz );
  }

  /* The root block id is the parent block id named by the first block
     that builds on the root slot: by the block header in shred 0 if its
     shreds name the root slot, or by an UpdateParent to the root slot,
     whichever comes first by slot, then FEC set.  Without one, nothing
     can link to the root, but repair still invalidates slots with a bad
     block header. */
  fd_mr32_t root_blk_mr = {0};
  for( ulong k=0UL; k<completed_cnt; k++ ) {
    fd_shred_completed_fec_t * rec = &completed[ k ];
    fd_block_marker_t marker[1];
    if( !rec->reported || fd_block_marker_de( marker, rec->payload, rec->shred_sz[ 0 ] ) ) continue;
    if( !rec->fec_set_idx && marker->kind==FD_BLOCK_MARKER_KIND_HEADER && rec->slot-rec->parent_off==input->root_slot ) {
      root_blk_mr = FD_LOAD( fd_mr32_t, marker->header.parent_block_id.uc );
      break;
    }
    if( rec->fec_set_idx && completed[ k-1UL ].data_complete && marker->kind==FD_BLOCK_MARKER_KIND_UPDATE_PARENT && rec->slot>input->root_slot && marker->update_parent.new_parent_slot==input->root_slot ) {
      root_blk_mr = FD_LOAD( fd_mr32_t, marker->update_parent.new_parent_block_id.uc );
      break;
    }
  }

  fd_repair_init( repair, input->root_slot, &root_blk_mr, NULL, NULL );

  /* Bank index of each repair blk, UINT_MAX until its first FEC set
     (FEC set 0, or its UpdateParent's) is ingested.  Repair never frees a blk here, so a blk pool idx names
     one blk for the whole run. */
  ulong  blk_max      = fd_repair_blk_pool_max( repair->blk_pool );
  uint * blk_bank_idx = fd_spad_alloc( runner->spad, alignof(uint), sizeof(uint)*blk_max );
  for( ulong j=0UL; j<blk_max; j++ ) blk_bank_idx[ j ] = UINT_MAX;
  blk_bank_idx[ fd_repair_blk_pool_idx( repair->blk_pool, repair->root_blk ) ] = 0U;

  /* The FEC set each blk's bank started at. */
  uint * blk_bank_fec = fd_spad_alloc( runner->spad, alignof(uint), sizeof(uint)*blk_max );

  /* A block gets a verdict if it has every FEC set and a parent chain
     that reaches the root slot through such blocks.  Its parent may be
     the slot its shreds name, or the slot an UpdateParent at the start
     of one of its later FEC sets names.  whole_at holds, by slot, the
     input shred that gave such a block its last missing FEC set, and
     ULONG_MAX for every other slot. */
  ulong * whole_at = fd_spad_alloc( runner->spad, alignof(ulong), sizeof(ulong)*slot_max );
  for( ulong j=0UL; j<slot_max; j++ ) whole_at[ j ] = ULONG_MAX;
  ulong at     = 0UL;
  int   linked = 0;
  for( ulong k=0UL; k<completed_cnt; k++ ) {
    fd_shred_completed_fec_t const * rec = &completed[ k ];
    if( !rec->reported || rec->slot<=input->root_slot ) continue;
    fd_block_marker_t marker[1];
    ulong             parent = ULONG_MAX;
    if( !rec->fec_set_idx ) parent = rec->slot-rec->parent_off;
    else if( completed[ k-1UL ].data_complete && !fd_block_marker_de( marker, rec->payload, rec->shred_sz[ 0 ] ) && marker->kind==FD_BLOCK_MARKER_KIND_UPDATE_PARENT ) parent = marker->update_parent.new_parent_slot;
    int reaches = parent==input->root_slot || ( parent>input->root_slot && parent<rec->slot && whole_at[ parent-input->root_slot ]!=ULONG_MAX );
    linked = rec->fec_set_idx ? ( linked | reaches ) : reaches;
    at     = rec->fec_set_idx ? fd_ulong_max( at, rec->shred_idx ) : rec->shred_idx;
    if( rec->slot_complete && linked ) whole_at[ rec->slot-input->root_slot ] = at;
  }

  /* By bank index: the banks replay marked dead, and the banks whose
     block gets a verdict, as does every block it is built on.  An
     all-zero block id names no block, so no block builds on a root
     whose id is all zeros. */
  uchar * dead   = fd_spad_alloc( runner->spad, 1UL, SCHED_BLOCK_CNT_MAX );
  uchar * judged = fd_spad_alloc( runner->spad, 1UL, SCHED_BLOCK_CNT_MAX );
  fd_memset( dead, 0, SCHED_BLOCK_CNT_MAX );
  judged[ 0 ] = !!memcmp( &root_blk_mr, &(fd_mr32_t){0}, sizeof(fd_mr32_t) );

  /* Give repair the shreds in the order they arrived, as the shred and
     repair tiles do. */
  for( ulong n=0UL; n<shred_cnt; n++ ) {
    if( !to_repair[ n ] ) continue;
    fd_shred_set_first_t const * set = &sets[ set_of[ n ] ];
    if( set->slot<=input->root_slot || set->slot>=input->root_slot+slot_max ) continue;

    /* Step 3: fd_repair_slot_invalidated() for a second version of a
       FEC set, else the shred.  Either way repair may give up on the
       block.  That rejects the input if the block gets a verdict and
       did not have every FEC set yet. */
    fd_shred_completed_fec_t const * rec      = rec_of[ n ]==ULONG_MAX ? NULL : &completed[ rec_of[ n ] ];
    int                              gives_up = 1;
    if( to_repair[ n ]==2 ) fd_repair_slot_invalidated( repair, set->slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, 0L );
    else                    gives_up = repair_shred( repair, input->root_slot, (fd_shred_t const *)input->shreds[ n ]->bytes, fd_type_pun_const( &set->mr ), rec );
    ulong off = set->slot-input->root_slot;
    if( gives_up && whole_at[ off ]!=ULONG_MAX && n<=whole_at[ off ] ) {
      effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
    }

    /* Step 4: pop repair's reasm deque and fd_sched_fec_ingest() while
       there are delivered FEC sets remaining. */
    while( !fd_repair_deque_empty( repair->reasm_deque ) ) {
      fd_repair_deque_t       out = fd_repair_deque_pop_head( repair->reasm_deque );
      fd_repair_blk_t const * blk = fd_repair_blk_pool_ele_const( repair->blk_pool, out.blk_idx );
      fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( repair->fec_pool, blk->fecs[ out.fec_idx ] );

      /* Query our "store"-adjacent structure (completed) for the FEC
         set payload */
      fd_shred_completed_fec_t * popped_rec = NULL;
      for( ulong j=0UL; j<completed_cnt; j++ ) {
        if( FD_LIKELY( !memcmp( completed[ j ].mr.hash, fec->mr.mr32.uc, sizeof(fd_hash_t) ) ) ) {
          popped_rec = &completed[ j ];
          break;
        }
      }
      FD_TEST( popped_rec );

      /* Bank lineage comes from the repair blk tree.  Repair delivers a
         blk only after its parent blk in full, so the parent's bank_idx
         is known.  The blk's first FEC set starts a new bank, later FEC
         sets reuse the blk's.
         With an UpdateParent the first FEC set is init_fec_cnt, as in
         replay: FEC sets before it are the abandoned prefix, and a bank
         already built on the prefix is given up, not reused.  Replay
         drops the FEC sets of a dead block and of its children. */
      if( out.fec_idx<blk->init_fec_cnt ) continue; /* the prefix, after repair confirmed the UpdateParent */
      uint parent_bank_idx;
      if( out.fec_idx==blk->init_fec_cnt ) {
        parent_bank_idx = blk_bank_idx[ blk->parent ];
        if( parent_bank_idx==UINT_MAX || dead[ parent_bank_idx ] ) continue;
        if( blk_bank_idx[ out.blk_idx ]!=UINT_MAX ) fd_sched_block_abandon( sched, blk_bank_idx[ out.blk_idx ], FD_SCHED_ABANDON_DISCARDED ); /* the optimistic prefix bank */
        FD_TEST( next_bank_idx<SCHED_BLOCK_CNT_MAX );
        blk_bank_idx[ out.blk_idx ] = next_bank_idx++;
        blk_bank_fec[ out.blk_idx ] = out.fec_idx;
        judged[ blk_bank_idx[ out.blk_idx ] ] = judged[ parent_bank_idx ] && whole_at[ blk->slot-input->root_slot ]!=ULONG_MAX;
      } else {
        parent_bank_idx = blk_bank_idx[ out.blk_idx ];
        if( parent_bank_idx==UINT_MAX || dead[ parent_bank_idx ] ) continue;
      }
      uint bank_idx = blk_bank_idx[ out.blk_idx ];

      fd_store_fec_t store_fec[1] = {0};
      store_fec->key = popped_rec->mr;
      FD_TEST( popped_rec->payload_sz<=UINT_MAX );
      store_fec->data_sz = (uint)popped_rec->payload_sz;
      memcpy( store_fec->shred_sz, popped_rec->shred_sz, sizeof(store_fec->shred_sz) );

      fd_sched_fec_t sched_fec = {
        .bank_idx          = bank_idx,
        .parent_bank_idx   = parent_bank_idx,
        .slot              = blk->slot,
        .parent_slot       = blk->parent_slot,
        .fec               = store_fec,
        .data              = popped_rec->payload,
        .shred_cnt         = popped_rec->shred_cnt,
        .is_last_in_batch  = !!popped_rec->data_complete,
        .is_last_in_block  = out.fec_idx+1U==blk->cmpl_fec_cnt,
        .is_first_in_block = out.fec_idx==blk->init_fec_cnt,
        .starts_at_update_parent = out.fec_idx==blk->init_fec_cnt && blk->init_fec_cnt!=0U
      };

      /* Drain abandoned blocks; fd_sched_fec_ingest requires an empty
         ref_q.  The replay tile drains the same queue (to decrement bank
         refcounts); the harness has no banks, so it just discards. */
      while( fd_sched_pruned_block_next( sched )!=ULONG_MAX ) {}

      /* Final step: ingest the completed FEC set, then run the tasks it
         made ready. */
      FD_TEST( fd_sched_fec_can_ingest( sched, &sched_fec ) );
      if( !fd_sched_fec_ingest( sched, &sched_fec ) ) dead[ bank_idx ] = 1;
      run_sched_tasks( sched, runner->bank, txn_out, dead );
    }
  }

  /* A dead bank rejects the input if its block gets a verdict, as does
     every block it is built on.  It does not count if repair has since
     seen the block's UpdateParent: the bank held the FEC sets before
     it, and the block may still replay from the UpdateParent. */
  for( ulong j=0UL; j<blk_max; j++ ) {
    fd_repair_blk_t const * blk = fd_repair_blk_pool_ele_const( repair->blk_pool, j );
    if( blk_bank_idx[ j ]==UINT_MAX || !dead[ blk_bank_idx[ j ] ] || !judged[ blk_bank_idx[ j ] ] || blk_bank_fec[ j ]!=blk->init_fec_cnt ) continue;
    effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
  }

  /* Finalize scratch allocation and return encoded effects span. */
  ulong actual_end = FD_SCRATCH_ALLOC_FINI( l, 1UL );
  *output = effects;
  return actual_end - (ulong)output_buf;
}
