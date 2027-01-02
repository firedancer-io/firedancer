#include "fd_verify_tile.h"
#include "../fd_txn_m.h"
#include "../metrics/fd_metrics.h"
#include "../../util/pod/fd_pod.h"
#include <linux/futex.h>
#include "generated/fd_verify_tile_seccomp.h"
#include "../../flamenco/gossip/fd_gossip_message.h"

#define IN_KIND_QUIC   (0UL)
#define IN_KIND_BUNDLE (1UL)

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return FD_TCACHE_ALIGN;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_verify_ctx_t ), sizeof( fd_verify_ctx_t ) );
  l = FD_LAYOUT_APPEND( l, fd_tcache_align(), fd_tcache_footprint( tile->verify.tcache_depth, 0UL ) );
  l = FD_LAYOUT_APPEND( l, fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( FD_VERIFY_ED25519_CACHE_ENT_CNT ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
metrics_write( fd_verify_ctx_t * ctx ) {
  FD_MCNT_ENUM_COPY( VERIFY, TXN_PROCESSED, ctx->metrics.verify_tile_result );
}

static int
before_frag( fd_verify_ctx_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig ) {
  /* Bundle tile can produce both "bundles" and "packets", a packet is a
     regular transaction and should be round-robined between verify
     tiles, while bundles need to go through verify:0 currently to
     prevent interleaving of bundle streams. */
  int is_bundle_packet = (ctx->in_kind[ in_idx ]==IN_KIND_BUNDLE && !sig);

  if( FD_LIKELY( is_bundle_packet || ctx->in_kind[ in_idx ]==IN_KIND_QUIC ) ) {
    return (seq % ctx->round_robin_cnt) != ctx->round_robin_idx;
  } else if( FD_LIKELY( ctx->in_kind[ in_idx ]==IN_KIND_BUNDLE ) ) {
    return ctx->round_robin_idx!=0UL;
  }

  return 0;
}

/* Copy the fragment before the stem checks for overruns on unreliable
   inputs. */

static inline void
during_frag( fd_verify_ctx_t * ctx,
             ulong             in_idx,
             ulong             seq FD_PARAM_UNUSED,
             ulong             sig FD_PARAM_UNUSED,
             ulong             chunk,
             ulong             sz,
             ulong             ctl FD_PARAM_UNUSED ) {

  ulong in_kind = ctx->in_kind[ in_idx ];
  ctx->cur_out = 0UL;
  if( FD_UNLIKELY( in_kind==IN_KIND_BUNDLE || in_kind==IN_KIND_QUIC ) ) {
    if( FD_UNLIKELY( chunk<ctx->in[in_idx].chunk0 || chunk>ctx->in[in_idx].wmark || sz>FD_TPU_RAW_MTU ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu,%lu]", chunk, sz, ctx->in[in_idx].chunk0, ctx->in[in_idx].wmark, FD_TPU_RAW_MTU ));

    uchar * src = fd_chunk_to_laddr( ctx->in[in_idx].mem, chunk );

    /* Bundle members go to dedup 0, everything else to the dedup tile
       its bytes route to, whichever input it came from */
    fd_txn_m_t const * m = (fd_txn_m_t const *)src;
    if( FD_LIKELY( ctx->out_cnt>1UL && sz>=sizeof(fd_txn_m_t) && !m->block_engine.bundle_id &&
                   sizeof(fd_txn_m_t)+(ulong)m->payload_sz<=sz ) ) {
      ctx->cur_out = fd_verify_dedup_route( fd_txn_m_payload_const( m ), m->payload_sz, ctx->dedup_route_seed, ctx->out_cnt );
    }
    uchar * dst = fd_chunk_to_laddr( ctx->out_mem, ctx->out[ ctx->cur_out ].chunk );
    fd_memcpy( dst, src, sz );
  }
}

/* Bundles arrive one after another, so only the last one seen can
   still gain members.  Returns whether bundle_id has a failed member. */
static inline int
bundle_peer_failed( fd_verify_ctx_t * ctx,
                    ulong             bundle_id ) {
  if( FD_UNLIKELY( bundle_id!=ctx->bundle_id ) ) {
    ctx->bundle_failed = 0;
    ctx->bundle_id     = bundle_id;
  }
  return ctx->bundle_failed;
}

/* Publish the queued transactions whose signatures are verified, in
   arrival order, compacting them over the rejected ones in each out
   link's dcache.  The pending ones are moved down behind them. */
static void
batch_settle( fd_verify_ctx_t *   ctx,
              fd_stem_context_t * stem ) {
  if( FD_LIKELY( !ctx->batch.txn_cnt ) ) return;

  ulong chunk[ FD_VERIFY_OUT_MAX ];
  for( ulong o=0UL; o<ctx->out_cnt; o++ ) chunk[ o ] = ctx->out[ o ].chunk;
  for( ulong i=ctx->batch.txn_cnt; i; i-- ) {
    fd_verify_batch_txn_t const * t = ctx->batch.txn+(ctx->batch.txn_head+i-1UL)%FD_VERIFY_BATCH_TXN_MAX;
    chunk[ t->out_idx ] = t->chunk;
  }

  while( ctx->batch.txn_cnt ) {
    fd_verify_batch_txn_t * t = ctx->batch.txn+ctx->batch.txn_head;
    if( FD_UNLIKELY( t->lane0+t->sig_cnt>ctx->batch.lane_done ) ) break;

    ctx->batch.txn_head = (ctx->batch.txn_head+1UL)%FD_VERIFY_BATCH_TXN_MAX;
    ctx->batch.txn_cnt--;

    int failed = 0;
    for( ulong j=0UL; j<t->sig_cnt; j++ ) failed |= ctx->batch.result[ (t->lane0+j)%FD_VERIFY_BATCH_LANE_CNT ]!=FD_ED25519_SUCCESS;

    int is_bundle = !!t->bundle_id;
    if( FD_UNLIKELY( is_bundle && bundle_peer_failed( ctx, t->bundle_id ) ) ) {
      ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_BUNDLE_PEER_FAILED_IDX ]++;
      continue;
    }
    if( FD_UNLIKELY( failed ) ) {
      if( FD_UNLIKELY( is_bundle ) ) ctx->bundle_failed = 1;
      ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_SIGNATURE_FAILED_IDX ]++;
      continue;
    }

    /* Catches duplicates that were pending at once */
    if( FD_LIKELY( !is_bundle ) ) {
      int ha_dup;
      FD_TCACHE_INSERT( ha_dup, *ctx->tcache_sync, ctx->tcache_ring, ctx->tcache_depth, ctx->tcache_map, ctx->tcache_map_cnt, t->dedup_tag );
      if( FD_UNLIKELY( ha_dup ) ) {
        ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_DUPLICATE_IDX ]++;
        continue;
      }
    }

    ulong o = t->out_idx;
    if( FD_UNLIKELY( t->chunk!=chunk[ o ] ) ) {
      memmove( fd_chunk_to_laddr( ctx->out_mem, chunk[ o ] ), fd_chunk_to_laddr( ctx->out_mem, t->chunk ), t->realized_sz );
    }
    ulong tspub = (ulong)fd_frag_meta_ts_comp( fd_tickcount() );
    fd_stem_publish( stem, o, 0UL, chunk[ o ], t->realized_sz, 0UL, t->tsorig, tspub );
    chunk[ o ] = fd_dcache_compact_next( chunk[ o ], t->realized_sz, ctx->out[ o ].chunk0, ctx->out[ o ].wmark );
    ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_SUCCESS_IDX ]++;
  }

  for( ulong i=0UL; i<ctx->batch.txn_cnt; i++ ) {
    fd_verify_batch_txn_t * t = ctx->batch.txn+(ctx->batch.txn_head+i)%FD_VERIFY_BATCH_TXN_MAX;
    ulong                   o = t->out_idx;
    if( FD_UNLIKELY( t->chunk!=chunk[ o ] ) ) {
      uchar *       dst = fd_chunk_to_laddr( ctx->out_mem, chunk[ o ] );
      uchar const * src = fd_chunk_to_laddr( ctx->out_mem, t->chunk );
      memmove( dst, src, t->realized_sz );
      for( ulong j=0UL; j<t->sig_cnt; j++ ) {
        ulong lane = (t->lane0+j)%FD_VERIFY_BATCH_LANE_CNT;
        ctx->batch.msg   [ lane ] = dst+(ctx->batch.msg   [ lane ]-src);
        ctx->batch.sig   [ lane ] = dst+(ctx->batch.sig   [ lane ]-src);
        ctx->batch.pubkey[ lane ] = dst+(ctx->batch.pubkey[ lane ]-src);
      }
      t->chunk = chunk[ o ];
    }
    chunk[ o ] = fd_dcache_compact_next( chunk[ o ], t->realized_sz, ctx->out[ o ].chunk0, ctx->out[ o ].wmark );
  }

  for( ulong o=0UL; o<ctx->out_cnt; o++ ) ctx->out[ o ].chunk = chunk[ o ];
  if( FD_LIKELY( !ctx->batch.txn_cnt ) ) {
    /* Empty: realign groups */
    ctx->batch.lane_done = 0UL;
    ctx->batch.lane_tail = 0UL;
  }
}

static void
batch_flush( fd_verify_ctx_t *   ctx,
             fd_stem_context_t * stem,
             int                 partial ) {
  for(;;) {
    ulong cnt = fd_ulong_min( ctx->batch.lane_tail-ctx->batch.lane_done, ctx->batch.sig_max );
    if( FD_UNLIKELY( !cnt || ( cnt<ctx->batch.sig_max && !partial ) ) ) break;

    ulong j = ctx->batch.lane_done%FD_VERIFY_BATCH_LANE_CNT;
    fd_ed25519_verifier_verify_sigs( ctx->verifier, ctx->batch.msg+j, ctx->batch.msg_sz+j, ctx->batch.sig+j, ctx->batch.pubkey+j, ctx->batch.result+j, cnt );
    ctx->batch.lane_done += cnt;
  }
  batch_settle( ctx, stem );
}

/* Queue the transaction staged at the current out's chunk.  Settled,
   the oldest queued transaction has fewer than FD_TXN_SIG_MAX lanes
   before lane_done and fewer than a group after, so with this one the
   lanes fit FD_VERIFY_BATCH_LANE_CNT. */
static inline void
batch_enqueue( fd_verify_ctx_t *   ctx,
               fd_stem_context_t * stem,
               fd_txn_m_t *        txnm,
               ulong               tsorig,
               ulong               dedup_tag,
               ulong               bundle_id ) {
  ulong realized_sz = fd_txn_m_realized_footprint( txnm, 1, 0 );

  fd_txn_t const * txn     = fd_txn_m_txn_t( txnm );
  ulong            lane0   = ctx->batch.lane_tail;
  uchar const *    payload = fd_txn_m_payload( txnm );
  ulong            msg_sz  = fd_txn_msg_sz( txn, (ulong)txnm->payload_sz );
  uchar const *    cur     = payload + txn->signature_off;
  for( ulong j=0UL; j<txn->signature_cnt; j++ ) {
    fd_txn_sig_t sig[1];
    cur = fd_txn_sig_next( txn, cur, sig );
    if( FD_UNLIKELY( sig->scheme!=FD_TXN_SIG_SCHEME_ED25519 ) ) continue; /* verified in after_frag */
    ulong lane = (ctx->batch.lane_tail++)%FD_VERIFY_BATCH_LANE_CNT;
    ctx->batch.msg   [ lane ] = payload + txn->message_off;
    ctx->batch.msg_sz[ lane ] = msg_sz;
    ctx->batch.sig   [ lane ] = sig->sig;
    ctx->batch.pubkey[ lane ] = payload + txn->acct_addr_off + 32UL*j;
  }

  fd_verify_out_ctx_t * out = ctx->out + ctx->cur_out;
  fd_verify_batch_txn_t * t = ctx->batch.txn + (ctx->batch.txn_head+ctx->batch.txn_cnt++)%FD_VERIFY_BATCH_TXN_MAX;
  t->chunk       = out->chunk;
  t->realized_sz = realized_sz;
  t->tsorig      = tsorig;
  t->dedup_tag   = dedup_tag;
  t->bundle_id   = bundle_id;
  t->enq_tick    = stem->now;
  t->lane0       = lane0;
  t->sig_cnt     = (uchar)(ctx->batch.lane_tail-lane0);
  t->out_idx     = (uchar)ctx->cur_out;
  out->chunk = fd_dcache_compact_next( out->chunk, realized_sz, out->chunk0, out->wmark );

  batch_flush( ctx, stem, 0 );
}

/* Verifies the signatures of a V2 transaction that are not Ed25519.
   Returns 1 if all of them are valid. */
static inline int
verify_typed_sigs( fd_txn_m_t *     txnm,
                   fd_txn_t const * txn ) {
  if( FD_LIKELY( txn->transaction_version!=FD_TXN_V2 ) ) return 1;
  uchar const * payload = fd_txn_m_payload( txnm );
  ulong         msg_sz  = fd_txn_msg_sz( txn, (ulong)txnm->payload_sz );
  uchar const * cur     = payload + txn->signature_off;
  for( ulong j=0UL; j<txn->signature_cnt; j++ ) {
    fd_txn_sig_t sig[1];
    cur = fd_txn_sig_next( txn, cur, sig );
    if( FD_LIKELY( sig->scheme==FD_TXN_SIG_SCHEME_ED25519 ) ) continue;
    if( FD_UNLIKELY( !fd_txn_v2_sig_verify( sig, payload + txn->acct_addr_off + 32UL*j, payload + txn->message_off, msg_sz ) ) ) return 0;
  }
  return 1;
}

static inline void
after_credit( fd_verify_ctx_t *   ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  if( FD_LIKELY( !ctx->batch.txn_cnt ) ) return;
  if( FD_LIKELY( stem->now-ctx->batch.txn[ ctx->batch.txn_head ].enq_tick<ctx->batch.max_age_ticks && !stem->caught_up ) ) return;

  batch_flush( ctx, stem, 1 );
  *charge_busy = 1;
}

static inline void
after_frag( fd_verify_ctx_t *   ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               _tspub,
            fd_stem_context_t * stem ) {
  (void)in_idx;
  (void)seq;
  (void)sig;
  (void)sz;
  (void)_tspub;

  fd_verify_out_ctx_t * out = ctx->out + ctx->cur_out;
  fd_txn_m_t * txnm = (fd_txn_m_t *)fd_chunk_to_laddr( ctx->out_mem, out->chunk );
  if( FD_UNLIKELY( txnm->payload_sz>FD_TPU_MTU ) ) {
    FD_LOG_ERR(( "verify: txn payload size %hu exceeds max %lu", txnm->payload_sz, FD_TPU_MTU ));
  }
  fd_txn_t *  txnt = fd_txn_m_txn_t( txnm );
  txnm->txn_t_sz = (ushort)fd_txn_parse( fd_txn_m_payload( txnm ), txnm->payload_sz, txnt, NULL );

  ulong bundle_id = txnm->block_engine.bundle_id;

  /* A member of the bundle that failed last is dropped unverified.
     The bundle state is read only: it moves behind the queued members,
     in batch_flush. */
  if( FD_UNLIKELY( bundle_id && bundle_id==ctx->bundle_id && ctx->bundle_failed ) ) {
    ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_BUNDLE_PEER_FAILED_IDX ]++;
    return;
  }

  int typed_sig_failed = txnm->txn_t_sz && !verify_typed_sigs( txnm, txnt );
  if( FD_UNLIKELY( !txnm->txn_t_sz || typed_sig_failed ) ) {
    /* Members queued ahead go out before the bundle is marked failed */
    if( FD_UNLIKELY( bundle_id ) ) {
      batch_flush( ctx, stem, 1 );
      if( FD_UNLIKELY( bundle_peer_failed( ctx, bundle_id ) ) ) {
        ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_BUNDLE_PEER_FAILED_IDX ]++;
        return;
      }
      ctx->bundle_failed = 1;
    }
    ctx->metrics.verify_tile_result[ typed_sig_failed ? FD_METRICS_ENUM_VERIFY_RESULT_V_SIGNATURE_FAILED_IDX : FD_METRICS_ENUM_VERIFY_RESULT_V_PARSE_FAILED_IDX ]++;
    return;
  }

  /* Users sometimes send transactions as part of a bundle (with a tip)
     and via the normal path (without a tip).  Regardless of which
     arrives first, we want to pack the one with the tip.  Thus, we
     exempt bundles from the normal HA dedup checks.  The dedup tile
     will still do a full-bundle dedup check to make sure to drop any
     identical bundles. */
  ulong dedup_tag = 0UL;
  if( FD_LIKELY( !bundle_id ) ) {
    dedup_tag = fd_hash( ctx->hashmap_seed, fd_txn_sig0( txnt, fd_txn_m_payload( txnm ) ), 64UL );
    int ha_dup;
    FD_FN_UNUSED ulong tcache_map_idx = 0;
    FD_TCACHE_QUERY( ha_dup, tcache_map_idx, ctx->tcache_map, ctx->tcache_map_cnt, dedup_tag );
    if( FD_UNLIKELY( ha_dup ) ) {
      ctx->metrics.verify_tile_result[ FD_METRICS_ENUM_VERIFY_RESULT_V_DUPLICATE_IDX ]++;
      return;
    }
  }
  batch_enqueue( ctx, stem, txnm, tsorig, dedup_tag, bundle_id );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_verify_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_verify_ctx_t ), sizeof( fd_verify_ctx_t ) );
  FD_TEST( fd_rng_secure( &ctx->hashmap_seed, 8U ) );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_verify_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_verify_ctx_t ), sizeof( fd_verify_ctx_t ) );
  fd_tcache_t * tcache = fd_tcache_join( fd_tcache_new( FD_SCRATCH_ALLOC_APPEND( l, fd_tcache_align(), fd_tcache_footprint( tile->verify.tcache_depth, 0UL ) ), tile->verify.tcache_depth, 0UL ) );
  if( FD_UNLIKELY( !tcache ) ) FD_LOG_ERR(( "fd_tcache_join failed" ));

  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, tile->name );
  ctx->round_robin_idx = tile->kind_id;

  void * _verifier = FD_SCRATCH_ALLOC_APPEND( l, fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( FD_VERIFY_ED25519_CACHE_ENT_CNT ) );
  ctx->verifier = fd_ed25519_verifier_join( fd_ed25519_verifier_new( _verifier, FD_VERIFY_ED25519_CACHE_ENT_CNT, ctx->hashmap_seed ) );
  ctx->dedup_route_seed = fd_pod_query_ulong( topo->props, "dedup_route_seed", 0UL );
  if( FD_UNLIKELY( !ctx->verifier ) ) FD_LOG_ERR(( "fd_ed25519_verifier_join failed" ));

  ctx->batch.txn_head      = 0UL;
  ctx->batch.txn_cnt       = 0UL;
  ctx->batch.lane_done     = 0UL;
  ctx->batch.lane_tail     = 0UL;
  ctx->batch.sig_max       = FD_ED25519_VERIFIER_GROUP;
  ctx->batch.max_age_ticks = (long)( fd_tempo_tick_per_ns( NULL ) * (double)FD_VERIFY_BATCH_MAX_AGE_NS );

  ctx->bundle_failed = 0;
  ctx->bundle_id     = 0UL;

  memset( &ctx->metrics, 0, sizeof( ctx->metrics ) );

  ctx->tcache_depth   = fd_tcache_depth       ( tcache );
  ctx->tcache_map_cnt = fd_tcache_map_cnt     ( tcache );
  ctx->tcache_sync    = fd_tcache_oldest_laddr( tcache );
  ctx->tcache_ring    = fd_tcache_ring_laddr  ( tcache );
  ctx->tcache_map     = fd_tcache_map_laddr   ( tcache );

  FD_CHECK_ERR( tile->in_cnt<=sizeof(ctx->in)/sizeof(ctx->in[0]), "too many input links" );

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];

    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];
    ctx->in[i].mem = link_wksp->wksp;
    ctx->in[i].chunk0 = fd_dcache_compact_chunk0( ctx->in[i].mem, link->dcache );
    ctx->in[i].wmark  = fd_dcache_compact_wmark ( ctx->in[i].mem, link->dcache, link->mtu );

    if(      !strcmp( link->name, "quic_verify"  ) ) ctx->in_kind[ i ] = IN_KIND_QUIC;
    else if( !strcmp( link->name, "bundle_verif" ) ) ctx->in_kind[ i ] = IN_KIND_BUNDLE;
    else FD_LOG_ERR(( "unexpected link name %s", link->name ));
  }

  ctx->out_cnt = fd_ulong_max( 1UL, tile->out_cnt );
  FD_CHECK_ERR( ctx->out_cnt<=FD_VERIFY_OUT_MAX, "verify has too many out links" );
  ctx->out_mem = topo->workspaces[ topo->objs[ topo->links[ tile->out_link_id[ 0 ] ].dcache_obj_id ].wksp_id ].wksp;
  for( ulong i=0UL; i<ctx->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    FD_CHECK_ERR( topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp==ctx->out_mem, "verify out links must share a workspace" );
    ctx->out[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->out_mem, link->dcache );
    ctx->out[ i ].wmark  = fd_dcache_compact_wmark ( ctx->out_mem, link->dcache, link->mtu );
    ctx->out[ i ].chunk  = ctx->out[ i ].chunk0;
  }
  ctx->cur_out = 0UL;

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  (void)tile;

  populate_sock_filter_policy_fd_verify_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_verify_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  (void)tile;

  if( FD_UNLIKELY( out_fds_cnt<2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  return out_cnt;
}

/* Fewer than FD_VERIFY_BATCH_TXN_MAX are queued between fragments */
#define STEM_BURST (FD_VERIFY_BATCH_TXN_MAX)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_verify_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_verify_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE metrics_write
#define STEM_CALLBACK_AFTER_CREDIT  after_credit
#define STEM_CALLBACK_BEFORE_FRAG   before_frag
#define STEM_CALLBACK_DURING_FRAG   during_frag
#define STEM_CALLBACK_AFTER_FRAG    after_frag

#include "../stem/fd_stem.c"

#ifndef FD_TILE_TEST
fd_topo_run_tile_t fd_tile_verify = {
  .name                     = "verify",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
#endif
