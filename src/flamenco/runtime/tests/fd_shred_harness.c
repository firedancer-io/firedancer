#include "fd_solfuzz_private.h"
#include "generated/shred.pb.h"

#include "../../../ballet/shred/fd_shred.h"
#include "../../../disco/shred/fd_fec_resolver.h"
#include "../../../disco/metrics/fd_metrics.h"
#include "../../../choreo/votor/fd_votor_base.h"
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

/* Tick window passed to fd_sched_block_verify_ticks.  Alpenglow blocks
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
  ushort    shred_sz[ FD_FEC_SHRED_CNT ];
  int       data_complete;
  int       slot_complete;
  int       chained; /* in its slot's contiguous chain from FEC set 0 */
  ulong     payload_sz;
  uchar *   payload;
} fd_shred_completed_fec_t;

/* The first shred the resolver took for a FEC set. */
typedef struct {
  ulong     slot;
  uint      fec_set_idx;
  uchar     sig[ FD_SHRED_SIGNATURE_SZ ];
  int       spilled; /* the resolver evicted the set unfinished */
} fd_shred_set_first_t;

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
  ulong   payload_sz  = 0UL;
  for( ushort i=0U; i<data_cnt; i++ ) {
    fd_shred_t const * shred = fd_shred_parse( set->data_shreds[ i ].b, FD_SHRED_MIN_SZ, FD_SHRED_PROTOCOL_BLK_MAX );
    FD_TEST( shred );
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
  out->data_complete     = !!(last->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE);
  out->slot_complete     = !!(last->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE);
  out->payload_sz        = payload_sz;
  out->payload           = payload;

  /* Shreds are always chained, so the chained root is present. */
  memcpy( out->cmr.hash, (uchar const *)base_data + fd_shred_chain_off( base_data->variant ), FD_SHRED_MERKLE_ROOT_SZ );
}

ulong
fd_solfuzz_pb_shred_run( fd_solfuzz_runner_t * runner,
                         void const *          input_,
                         void **               output_,
                         void *                output_buf,
                         ulong                 output_bufsz ) {
  fd_exec_test_shred_parse_context_t const * input = fd_type_pun_const( input_ );
  fd_exec_test_shred_parse_effects_t **      output = fd_type_pun( output_ );

  /* Allocate the fixed-size results in the caller-provided buffer. */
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

  /* Resolver and scheduler construction parameters are all compile-time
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

  /* Scheduler bank 0 represents the fixture root. */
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

  /* completed[] caches FEC payloads for sched ingestion.  This is a
     simplified version of store specifically for the harness.  Instead
     of querying store for FEC set data, we just store it in this
     local array. */
  fd_shred_completed_fec_t * completed =
    fd_spad_alloc( runner->spad, alignof(fd_shred_completed_fec_t), sizeof(fd_shred_completed_fec_t)*max_fec_results );
  ulong completed_cnt = 0UL;

  fd_shred_set_first_t * sets    = fd_spad_alloc( runner->spad, alignof(fd_shred_set_first_t), sizeof(fd_shred_set_first_t)*shred_cnt );
  ulong                  set_cnt = 0UL;

  /* Parse each shred, feed resolver, and only continue when an FEC
     completes. */
  fd_pubkey_t dummy_leader_pubkey = {0};
  for( ulong i=0UL; i<shred_cnt; i++ ) {
    fd_pb_bytes_array_t const * shred_msg = input->shreds[ i ];
    FD_TEST( shred_msg );
    FD_TEST( shred_msg->size>=FD_SHRED_MIN_SZ && shred_msg->size<=FD_SHRED_MAX_SZ );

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
    if( s<set_cnt && memcmp( sets[ s ].sig, shred->signature, FD_SHRED_SIGNATURE_SZ ) ) {
      if( shred->slot>input->root_slot ) effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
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
      sets[ s ].slot        = shred->slot;
      sets[ s ].fec_set_idx = shred->fec_set_idx;
      memcpy( sets[ s ].sig, shred->signature, FD_SHRED_SIGNATURE_SZ );
      sets[ s ].spilled     = 0;
      set_cnt++;
    }

    /* We only want to replay the FEC set once it's complete. */
    if( rc!=FD_FEC_RESOLVER_SHRED_COMPLETES ) continue;

    /* completed[] is sized to shred_cnt, which is a strict upper bound
       on completion count, so overflow here is a harness sizing bug. */
    FD_TEST( completed_cnt<max_fec_results );

    capture_completed_fec( runner->spad, out_fec_set, out_merkle_root, &completed[ completed_cnt++ ] );
  }

  /* Sort by (slot, fec_set_idx) to find each slot's chain of FEC sets. */
  sort_completed_fec_inplace( completed, completed_cnt );

  /* One result per completed FEC set, as both validators complete sets
     whether or not the slot is connected: per slot, the contiguous run
     from index 0 in which every set chains to the previous one's
     Merkle root. */
  for( ulong k=0UL; k<completed_cnt; k++ ) {
    fd_shred_completed_fec_t * rec = &completed[ k ];
    int first_in_slot = ( k==0UL ) || ( completed[ k-1UL ].slot!=rec->slot );
    if( first_in_slot ) {
      rec->chained = rec->fec_set_idx==0U;
    } else {
      fd_shred_completed_fec_t * prev = &completed[ k-1UL ];
      rec->chained = prev->chained && rec->fec_set_idx==prev->fec_set_idx+FD_FEC_SHRED_CNT && !memcmp( rec->cmr.hash, prev->mr.hash, sizeof(fd_hash_t) );
    }
    if( !rec->chained ) continue;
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

  /* Sorting puts parents before children.  Only a complete slot can
     supply a parent bank.  Stop at the last DATA_COMPLETE in each
     contiguous chain: a trailing partial batch cannot be parsed. */
  uint * banks = fd_spad_alloc( runner->spad, alignof(uint), RESOLVER_SLOT_MAX*sizeof(uint) );
  for( ulong i=0UL; i<RESOLVER_SLOT_MAX; i++ ) banks[ i ] = UINT_MAX;
  banks[ 0 ] = 0U;
  uint next_bank_idx = 1U;
  for( ulong begin=0UL, end; begin<completed_cnt; begin=end ) {
    fd_shred_completed_fec_t const * first = &completed[ begin ];
    ulong slot = first->slot;
    end = begin+1UL;
    while( end<completed_cnt && completed[ end ].slot==slot ) end++;
    if( slot<=input->root_slot || slot-input->root_slot>=RESOLVER_SLOT_MAX || !first->chained ) continue;
    if( !first->parent_off || first->parent_off>slot-input->root_slot ) continue;

    ulong parent_slot = slot-first->parent_off;
    fd_block_marker_t header[1];
    if( fd_block_marker_de( header, first->payload, first->shred_sz[ 0 ] ) ||
        header->kind!=FD_BLOCK_MARKER_KIND_HEADER || header->header.parent_slot!=parent_slot ) {
      effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
      continue;
    }

    ulong start = begin;
    ulong limit = begin;
    for( ulong k=begin; k<end && completed[ k ].chained; k++ ) {
      fd_shred_completed_fec_t const * rec = &completed[ k ];
      if( rec->parent_off!=first->parent_off || ( k>begin && completed[ k-1UL ].slot_complete ) ) {
        effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
        break;
      }
      if( rec->data_complete ) limit = k+1UL;

      /* A new parent at a batch boundary supersedes the prefix. */
      if( k==begin || !completed[ k-1UL ].data_complete ) continue;
      fd_block_marker_t marker[1];
      if( fd_block_marker_de( marker, rec->payload, rec->shred_sz[ 0 ] ) || marker->kind!=FD_BLOCK_MARKER_KIND_UPDATE_PARENT ) continue;
      fd_update_parent_t const * update = &marker->update_parent;
      if( start!=begin || !fd_is_start_of_window( slot ) ||
          update->new_parent_slot<input->root_slot || update->new_parent_slot>parent_slot ||
          fd_hash_eq( &update->new_parent_block_id, &(fd_hash_t){0} ) ||
          ( update->new_parent_slot==parent_slot && fd_hash_eq( &update->new_parent_block_id, &header->header.parent_block_id ) ) ) {
        effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
        break;
      }
      start = k;
      parent_slot = update->new_parent_slot;
    }

    uint parent_bank_idx = banks[ parent_slot-input->root_slot ];
    if( start>=limit || parent_bank_idx==UINT_MAX ) continue;
    FD_TEST( next_bank_idx<SCHED_BLOCK_CNT_MAX );
    uint bank_idx = next_bank_idx++;
    for( ulong k=start; k<limit; k++ ) {
      fd_shred_completed_fec_t const * rec = &completed[ k ];
      fd_store_fec_t store_fec[1] = {0};
      store_fec->key = rec->mr;
      FD_TEST( rec->payload_sz<=UINT_MAX );
      store_fec->data_sz = (uint)rec->payload_sz;
      memcpy( store_fec->shred_sz, rec->shred_sz, sizeof(store_fec->shred_sz) );

      fd_sched_fec_t sched_fec = {
        .bank_idx                = bank_idx,
        .parent_bank_idx         = k==start ? parent_bank_idx : bank_idx,
        .slot                    = slot,
        .parent_slot             = parent_slot,
        .fec                     = store_fec,
        .data                    = rec->payload,
        .shred_cnt               = rec->num_data_shreds,
        .is_last_in_batch        = !!rec->data_complete,
        .is_last_in_block        = !!rec->slot_complete,
        .is_first_in_block       = k==start,
        .starts_at_update_parent = k==start && start!=begin
      };

      while( fd_sched_pruned_block_next( sched )!=ULONG_MAX ) {}
      FD_TEST( fd_sched_fec_can_ingest( sched, &sched_fec ) );
      if( !fd_sched_fec_ingest( sched, &sched_fec ) ||
          fd_sched_block_verify_ticks( sched, bank_idx, SLOT_MAX_TICK_HEIGHT-1UL, SLOT_MAX_TICK_HEIGHT ) ) {
        effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
        break;
      }
      if( rec->slot_complete ) banks[ slot-input->root_slot ] = bank_idx;
    }
  }

  /* Finalize scratch allocation and return encoded effects span. */
  ulong actual_end = FD_SCRATCH_ALLOC_FINI( l, 1UL );
  *output = effects;
  return actual_end - (ulong)output_buf;
}
