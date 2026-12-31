#include "fd_solfuzz_private.h"
#include "generated/shred.pb.h"

#include "../../../ballet/shred/fd_shred.h"
#include "../../../disco/shred/fd_fec_resolver.h"
#include "../../../disco/events/generated/fd_event_gen.h"
#include "../../../disco/metrics/fd_metrics.h"
#include "../../../disco/repair/fd_repair.h"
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
  uint      shred_cnt;
  ushort    shred_sz[ FD_FEC_SHRED_CNT ];
  int       data_complete;
  int       slot_complete;
  int       chained; /* in its slot's contiguous chain from FEC set 0 */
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
  ulong const resolver_complete_cnt = RESOLVER_COMPLETE_DEPTH + 1UL;
  ulong const resolver_pending_cnt  = RESOLVER_DEPTH + RESOLVER_PARTIAL_DEPTH;

  fd_fec_set_t * resolver_sets =
      fd_spad_alloc( runner->spad, alignof(fd_fec_set_t), sizeof(fd_fec_set_t)*resolver_complete_cnt );
  fd_fec_pending_t * resolver_pending =
      fd_spad_alloc( runner->spad, alignof(fd_fec_pending_t), sizeof(fd_fec_pending_t)*resolver_pending_cnt );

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
      resolver_pending,
      0UL ) );
  FD_TEST( resolver );

  /* Configure resolver behavior for the fuzz run:
       - bypass Merkle proof + Ed25519 signature checks
         (see fd_fec_resolver_set_bypass_verify in fd_fec_resolver.h)
       - drop shreds for slots strictly older than root_slot */
  fd_fec_resolver_set_shred_version( resolver, (ushort)input->shred_version );
  fd_fec_resolver_set_bypass_verify( resolver, 1 );
  fd_fec_resolver_advance_slot_old ( resolver, input->root_slot );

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
    set_of[ i ] = (uint)s;
    if( s<set_cnt && memcmp( sets[ s ].sig, shred->signature, FD_SHRED_SIGNATURE_SZ ) ) {
      to_repair[ i ] = 2;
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
      memcpy( sets[ s ].sig,     shred->signature,      FD_SHRED_SIGNATURE_SZ );
      memcpy( sets[ s ].mr.hash, out_merkle_root->hash, sizeof(fd_hash_t)     );
      sets[ s ].spilled     = 0;
      set_cnt++;
    }
    to_repair[ i ] = s<set_cnt && ( rc==FD_FEC_RESOLVER_SHRED_OKAY || rc==FD_FEC_RESOLVER_SHRED_COMPLETES || rc==FD_FEC_RESOLVER_SHRED_DUPLICATE );

    /* We only want to replay the FEC set once it's complete. */
    if( rc!=FD_FEC_RESOLVER_SHRED_COMPLETES ) continue;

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

  /* Sort by (slot, fec_set_idx) to find each slot's chain of FEC sets. */
  sort_completed_fec_inplace( completed, completed_cnt );

  /* One result per completed FEC set, as both validators complete sets
     whether or not the slot is connected: per slot, the contiguous run
     from index 0 in which every set chains to the previous one's
     Merkle root.  Only these sets are given to repair below, which
     drives the block verdict. */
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

  /* The root block id is the parent block id named by the block header
     in shred 0 of the first completed block that builds on the root
     slot.  Without one, nothing can link to the root, but repair still
     invalidates slots with a bad block header. */
  fd_mr32_t root_blk_mr = {0};
  for( ulong k=0UL; k<completed_cnt; k++ ) {
    fd_shred_completed_fec_t * rec = &completed[ k ];
    if( rec->fec_set_idx!=0U || rec->slot<rec->parent_off || rec->slot-rec->parent_off!=input->root_slot ) continue;
    fd_block_marker_t marker[1];
    if( fd_block_marker_de( marker, rec->payload, rec->shred_sz[ 0 ] ) || marker->kind!=FD_BLOCK_MARKER_KIND_HEADER ) continue;
    root_blk_mr = FD_LOAD( fd_mr32_t, marker->header.parent_block_id.uc );
    break;
  }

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
  fd_repair_init( repair, input->root_slot, &root_blk_mr, NULL, NULL );

  /* Bank index of each repair blk, UINT_MAX until its first FEC set
     (FEC set 0, or its UpdateParent's) is ingested.  Repair never frees a blk here, so a blk pool idx names
     one blk for the whole run. */
  ulong  blk_max      = fd_repair_blk_pool_max( repair->blk_pool );
  uint * blk_bank_idx = fd_spad_alloc( runner->spad, alignof(uint), sizeof(uint)*blk_max );
  for( ulong j=0UL; j<blk_max; j++ ) blk_bank_idx[ j ] = UINT_MAX;
  blk_bank_idx[ fd_repair_blk_pool_idx( repair->blk_pool, repair->root_blk ) ] = 0U;

  /* The FEC set each input shred completed, if any. */
  ulong * rec_of = fd_spad_alloc( runner->spad, alignof(ulong), sizeof(ulong)*shred_cnt );
  for( ulong n=0UL; n<shred_cnt;     n++ ) rec_of[ n ] = ULONG_MAX;
  for( ulong k=0UL; k<completed_cnt; k++ ) rec_of[ completed[ k ].shred_idx ] = k;

  /* Give repair the shreds in the order they arrived, as the shred and
     repair tiles do. */
  for( ulong n=0UL; n<shred_cnt; n++ ) {
    if( !to_repair[ n ] ) continue;
    fd_shred_set_first_t const * set = &sets[ set_of[ n ] ];
    if( set->slot<=input->root_slot || set->slot>=input->root_slot+slot_max ) continue;

    /* Whether repair had given up on the slot's block, and whether the
       block had all its FEC sets, before this shred. */
    fd_repair_slot_meta_t * meta        = fd_repair_slot_meta( repair, set->slot );
    fd_repair_blk_t const * eager       = fd_repair_blk_pool_ele_const( repair->blk_pool, meta->eager_blk_idx );
    int                     whole       = eager && eager->cmpl_fec_cnt && eager->buff_fec_cnt==eager->cmpl_fec_cnt;
    int                     invalidated = meta->invalidated;

    /* Step 3: fd_repair_slot_invalidated() or fd_repair_shred_insert(),
       with the repair tile's filters. */
    fd_shred_t const * in = (fd_shred_t const *)input->shreds[ n ]->bytes;
    if( to_repair[ n ]==2 ) {
      fd_repair_slot_invalidated( repair, set->slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, 0L );
    } else if( fd_shred_is_data( fd_shred_type( in->variant ) ) && in->idx<fec_blk_max*FD_FEC_SHRED_CNT &&
               in->data.parent_off && in->data.parent_off<=in->slot-input->root_slot ) {
      fd_repair_shred_insert( repair, in, fd_type_pun_const( &set->mr ), 0L );
    }

    /* When the shred completes a FEC set, give repair the set's data
       shreds (some may be rebuilt) and its completion. */
    fd_shred_completed_fec_t * rec        = rec_of[ n ]==ULONG_MAX ? NULL : &completed[ rec_of[ n ] ];
    int                        bad_header = 0;
    if( rec && (ulong)rec->fec_set_idx+rec->num_data_shreds<=fec_blk_max*FD_FEC_SHRED_CNT ) {
      fd_shred_t const * shred = NULL;
      int                ok    = 0;
      for( ulong i=0UL; i<rec->num_data_shreds; i++ ) {
        shred = (fd_shred_t const *)( rec->data_shreds + i*FD_SHRED_MIN_SZ );
        ok    = shred->data.parent_off && shred->data.parent_off<=shred->slot-input->root_slot;
        if( ok ) fd_repair_shred_insert( repair, shred, fd_type_pun_const( &rec->mr ), 0L );
      }
      if( ok ) fd_repair_fec_complete( repair, shred, fd_type_pun_const( &rec->mr ), NULL, NULL, 0, 0U, 0U, 0U, 0U, 0U, 0U, 0L );

      /* In the first slot of a leader window, a bad block header
         leaves the blk unlinked until an UpdateParent overrides it. */
      fd_shred_t const * shred0 = (fd_shred_t const *)rec->data_shreds;
      fd_block_marker_t  marker[1];
      bad_header = !rec->fec_set_idx && shred0->data.parent_off && shred0->data.parent_off<=shred0->slot-input->root_slot &&
                   ( fd_block_marker_de( marker, fd_shred_data_payload( shred0 ), fd_shred_payload_sz( shred0 ) ) || marker->kind!=FD_BLOCK_MARKER_KIND_HEADER || marker->header.parent_slot!=shred0->slot-shred0->data.parent_off );
    }

    /* Repair gave up on the block before it had all its FEC sets, and
       never delivers the rest. */
    if( ( !invalidated && meta->invalidated && !whole ) || bad_header ) {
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

      /* Match Agave's model of only parsing deshreddable batches.
         Otherwise, Firedancer's eager per-FEC parsing might reject a
         block for a bad FEC set that Agave simply doesn't parse at all.
         A FEC set is deshreddable iff some FEC set at or after it in
         the same slot's chain carries DATA_COMPLETE.  Complete batches
         are still fed one FEC set at a time.  Only the final,
         potentially incomplete batch is held back.  fec_set_results are captured
         from the completed sets above, independent of the scheduler. */
      int deshreddable = 0;
      for( ulong j=0UL; j<completed_cnt; j++ ) {
        if( completed[ j ].chained && completed[ j ].slot==popped_rec->slot && completed[ j ].fec_set_idx>=popped_rec->fec_set_idx && completed[ j ].data_complete ) {
          deshreddable = 1;
          break;
        }
      }
      if( !deshreddable ) continue;

      /* Bank lineage comes from the repair blk tree.  Repair delivers a
         blk only after its parent blk in full, so the parent's bank_idx
         is known unless its batches were held back above.  The blk's
         first FEC set starts a new bank, later FEC sets reuse the blk's.
         With an UpdateParent the first FEC set is init_fec_cnt, as in
         replay: FEC sets before it are the abandoned prefix, and a bank
         already built on the prefix is given up, not reused. */
      if( out.fec_idx<blk->init_fec_cnt ) continue; /* the prefix, after repair confirmed the UpdateParent */
      uint parent_bank_idx;
      if( out.fec_idx==blk->init_fec_cnt ) {
        parent_bank_idx = blk_bank_idx[ blk->parent ];
        if( parent_bank_idx==UINT_MAX ) continue;
        if( blk_bank_idx[ out.blk_idx ]!=UINT_MAX ) fd_sched_block_abandon( sched, blk_bank_idx[ out.blk_idx ], FD_SCHED_ABANDON_DISCARDED ); /* the optimistic prefix bank */
        blk_bank_idx[ out.blk_idx ] = next_bank_idx++;
      } else {
        parent_bank_idx = blk_bank_idx[ out.blk_idx ];
        if( parent_bank_idx==UINT_MAX ) continue;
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

      /* Final step: ingest the completed FEC set. */
      FD_TEST( fd_sched_fec_can_ingest( sched, &sched_fec ) );
      if( !fd_sched_fec_ingest( sched, &sched_fec ) ) {
        effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
      } else {
        /* Harness stops at FEC ingest, so verify this slot's tick
           window here.  Only complete batches reach this point, so
           this matches Agave's model of only verifying deshredded
           batches. */
        if( fd_sched_block_verify_ticks( sched, bank_idx, SLOT_MAX_TICK_HEIGHT-1UL, SLOT_MAX_TICK_HEIGHT ) ) {
          effects->block_parse_result = FD_EXEC_TEST_BLOCK_PARSE_RESULT_REJECTED_INVALID_HEADER;
        }
      }
    }
  }

  /* Finalize scratch allocation and return encoded effects span. */
  ulong actual_end = FD_SCRATCH_ALLOC_FINI( l, 1UL );
  *output = effects;
  return actual_end - (ulong)output_buf;
}
