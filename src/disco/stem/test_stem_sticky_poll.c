/* Two in links preloaded with frags, a stem with STEM_STICKY_POLL_MAX
   16: a frag found by the round robin keeps the stem on its link for
   16 more polls, so consumption comes in runs of 17 alternating between
   the links while both have frags, then runs of what is left.  Every
   frag is consumed exactly once.

   Each consumed frag is republished to an out link through the
   callback's stem context, and the out mcache is compared byte for
   byte with one written directly by fd_mcache_publish in the consumed
   order: the context's seqs stay live across iterations and now never
   runs ahead of the clock. */

#include "fd_stem.h"
#include "../metrics/fd_metrics.h"

#define LINK_CNT  (2UL)
#define DEPTH     (128UL)
#define FRAG_CNT  (40UL)
#define STICKY    (16UL)
#define BURST     (1UL)
#define LAZY      ((long)1e9) /* the maximum: no housekeeping after the first iteration */

struct test_ctx {
  ulong   consumed;
  uchar   order[ LINK_CNT*FRAG_CNT ]; /* link idx of each consumed frag, in order */
  ulong   seen [ LINK_CNT ][ FRAG_CNT ];
  long    now;                        /* stem->now of the previous callback */
  ulong * sync_cons_fseq;             /* optional synchronous consumer fseq */
  ulong   expected_depth;
};
typedef struct test_ctx test_ctx_t;

static int
should_shutdown( test_ctx_t * ctx ) {
  return ctx->consumed>=LINK_CNT*FRAG_CNT;
}

static void
after_frag( test_ctx_t *        ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)sz; (void)tsorig; (void)tspub;
  FD_TEST( in_idx<LINK_CNT && sig==in_idx && seq<FRAG_CNT );
  FD_TEST( ctx->consumed<LINK_CNT*FRAG_CNT );
  FD_TEST( stem->now>=ctx->now && stem->now<=fd_tickcount() );
  if( !ctx->sync_cons_fseq ) {
    FD_TEST( stem->seqs[ 0 ]==ctx->consumed && stem->cr_avail[ 0 ]==DEPTH && !stem->out_reliable[ 0 ] ); /* no consumers: no credit accounting */
  } else {
    FD_TEST( stem->seqs[ 0 ]==ctx->consumed && stem->out_reliable[ 0 ] );
  }
  ctx->now = stem->now;
  ctx->seen[ in_idx ][ seq ]++;
  ctx->order[ ctx->consumed++ ] = (uchar)in_idx;
  FD_TEST( fd_stem_publish( stem, 0UL, (in_idx<<32)|seq, seq, in_idx+1UL, 0UL, 1UL, 2UL )==ctx->consumed-1UL );
  if( ctx->sync_cons_fseq ) fd_fseq_update( ctx->sync_cons_fseq, ctx->consumed );
}

#define STEM_BURST                    BURST
#define STEM_LAZY                     LAZY
#define STEM_STICKY_POLL_MAX          STICKY
#define STEM_CALLBACK_CONTEXT_TYPE    test_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN   alignof(test_ctx_t)
#define STEM_CALLBACK_SHOULD_SHUTDOWN should_shutdown
#define STEM_CALLBACK_AFTER_FRAG      after_frag
#include "fd_stem.c"

static uchar mcache_mem [ LINK_CNT ][ FD_MCACHE_FOOTPRINT( DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar out_mem    [ 2UL ]      [ FD_MCACHE_FOOTPRINT( DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar fseq_mem   [ LINK_CNT ][ FD_FSEQ_FOOTPRINT ]                __attribute__((aligned(FD_FSEQ_ALIGN)));
static uchar metrics_mem[ FD_METRICS_FOOTPRINT( LINK_CNT ) ]             __attribute__((aligned(FD_METRICS_ALIGN)));
static uchar scratch    [ 1UL<<16 ]                                      __attribute__((aligned(128UL)));
static test_ctx_t ctx;

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_metrics_register( fd_metrics_join( fd_metrics_new( metrics_mem, LINK_CNT ) ) );

  fd_frag_meta_t const * in_mcache[ LINK_CNT ];
  ulong *                in_fseq  [ LINK_CNT ];
  for( ulong i=0UL; i<LINK_CNT; i++ ) {
    fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( mcache_mem[ i ], DEPTH, 0UL, 0UL ) );
    FD_TEST( mcache );
    for( ulong seq=0UL; seq<FRAG_CNT; seq++ ) fd_mcache_publish( mcache, DEPTH, seq, i, 0UL, 0UL, 0UL, 0UL, 0UL );
    fd_mcache_seq_update( fd_mcache_seq_laddr( mcache ), FRAG_CNT );
    in_mcache[ i ] = mcache;
    in_fseq  [ i ] = fd_fseq_join( fd_fseq_new( fseq_mem[ i ], 0UL ) );
    FD_TEST( in_fseq[ i ] );
  }

  fd_frag_meta_t * out_mcache[ 1 ] = { fd_mcache_join( fd_mcache_new( out_mem[ 0 ], DEPTH, 0UL, 0UL ) ) };
  fd_frag_meta_t * ref_mcache      =   fd_mcache_join( fd_mcache_new( out_mem[ 1 ], DEPTH, 0UL, 0UL ) );
  FD_TEST( out_mcache[ 0 ] && ref_mcache );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  FD_TEST( stem_scratch_footprint( LINK_CNT, 1UL, 0UL )<=sizeof(scratch) );
  memset( &ctx, 0, sizeof(ctx) );
  fd_stem_sleep_t sleep[ 1 ] = {{ .shmem = NULL }}; /* no sleep object: spin */
  stem_run1( LINK_CNT, in_mcache, in_fseq, 1UL, out_mcache, 0UL, NULL, NULL, NULL, BURST, LAZY, rng, scratch, &ctx, sleep );

  FD_TEST( ctx.consumed==LINK_CNT*FRAG_CNT );
  for( ulong i=0UL; i<LINK_CNT; i++ ) for( ulong seq=0UL; seq<FRAG_CNT; seq++ ) FD_TEST( ctx.seen[ i ][ seq ]==1UL );

  /* The out mcache holds exactly the frags the callbacks published,
     byte for byte, and the run loop published the final seq. */
  ulong per_link[ LINK_CNT ] = { 0UL };
  for( ulong k=0UL; k<LINK_CNT*FRAG_CNT; k++ ) {
    ulong in_idx = ctx.order[ k ];
    ulong seq    = per_link[ in_idx ]++;
    fd_mcache_publish( ref_mcache, DEPTH, k, (in_idx<<32)|seq, seq, in_idx+1UL, 0UL, 1UL, 2UL );
  }
  fd_mcache_seq_update( fd_mcache_seq_laddr( ref_mcache ), LINK_CNT*FRAG_CNT );
  FD_TEST( !memcmp( out_mcache[ 0 ], ref_mcache, DEPTH*sizeof(fd_frag_meta_t) ) );
  FD_TEST( fd_mcache_seq_query( fd_mcache_seq_laddr( out_mcache[ 0 ] ) )==LINK_CNT*FRAG_CNT );

  /* Runs of STICKY+1 while both links have frags (2*(STICKY+1) fit in
     FRAG_CNT twice), then each link's remainder in one run. */
  ulong const full = STICKY+1UL;
  ulong const rem  = FRAG_CNT-2UL*full;
  ulong expected_len[] = { full, full, full, full, rem, rem };
  ulong pos = 0UL;
  for( ulong r=0UL; r<6UL; r++ ) {
    uchar link = ctx.order[ pos ];
    if( r ) FD_TEST( link!=ctx.order[ pos-1UL ] );
    for( ulong k=0UL; k<expected_len[ r ]; k++ ) FD_TEST( ctx.order[ pos+k ]==link );
    pos += expected_len[ r ];
  }
  FD_TEST( pos==LINK_CNT*FRAG_CNT );

  /* Verify strict QoS drain: link 0 is LOW (2), link 1 is HIGH (0).
     All FRAG_CNT=40 frags (< 63 fairness window) on link 1 must be
     drained strictly before link 0 is consumed. */
  for( ulong i=0UL; i<LINK_CNT; i++ ) {
    fd_frag_meta_t * mcache = (fd_frag_meta_t *)in_mcache[ i ];
    for( ulong seq=0UL; seq<FRAG_CNT; seq++ ) fd_mcache_publish( mcache, DEPTH, seq, i, 0UL, 0UL, 0UL, 0UL, 0UL );
    fd_mcache_seq_update( fd_mcache_seq_laddr( mcache ), FRAG_CNT );
    *in_fseq[ i ] = 0UL;
  }
  out_mcache[ 0 ] = fd_mcache_join( fd_mcache_new( out_mem[ 0 ], DEPTH, 0UL, 0UL ) );
  uchar in_qos[ LINK_CNT ] = { 2U, 0U };
  memset( &ctx, 0, sizeof(ctx) );
  stem_run1_qos( LINK_CNT, in_mcache, in_fseq, in_qos, 1UL, out_mcache, 0UL, NULL, NULL, NULL, BURST, LAZY, rng, scratch, &ctx, sleep );
  FD_TEST( ctx.consumed==LINK_CNT*FRAG_CNT );
  for( ulong k=0UL;      k<FRAG_CNT;          k++ ) FD_TEST( ctx.order[ k ]==1U );
  for( ulong k=FRAG_CNT; k<LINK_CNT*FRAG_CNT; k++ ) FD_TEST( ctx.order[ k ]==0U );

  /* Verify immediate stale-credit refresh on shallow out links:
     out_mcache has depth 16 (< 80 published frags) and LAZY = 1s so
     background housekeeping never fires after iteration 0, while the
     consumer returns credits synchronously per frag.  Stem must refresh
     cons_fseq immediately on cached-credit exhaustion with zero spin and
     zero backpressure transitions. */
  static uchar shallow_out_mem[ FD_MCACHE_FOOTPRINT( 16UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
  static uchar cons_fseq_mem  [ FD_FSEQ_FOOTPRINT ]                __attribute__((aligned(FD_FSEQ_ALIGN)));
  for( ulong i=0UL; i<LINK_CNT; i++ ) {
    fd_frag_meta_t * mcache = (fd_frag_meta_t *)in_mcache[ i ];
    for( ulong seq=0UL; seq<FRAG_CNT; seq++ ) fd_mcache_publish( mcache, DEPTH, seq, i, 0UL, 0UL, 0UL, 0UL, 0UL );
    fd_mcache_seq_update( fd_mcache_seq_laddr( mcache ), FRAG_CNT );
    *in_fseq[ i ] = 0UL;
  }
  fd_frag_meta_t * shallow_out[ 1 ] = { fd_mcache_join( fd_mcache_new( shallow_out_mem, 16UL, 0UL, 0UL ) ) };
  ulong *          cons_fseq  [ 1 ] = { fd_fseq_join( fd_fseq_new( cons_fseq_mem, 0UL ) ) };
  ulong            cons_out   [ 1 ] = { 0UL };
  ulong            slow_val         = 0UL;
  volatile ulong * cons_slow  [ 1 ] = { &slow_val };
  memset( &ctx, 0, sizeof(ctx) );
  ctx.sync_cons_fseq = cons_fseq[ 0 ];
  long t0 = fd_log_wallclock();
  stem_run1( LINK_CNT, in_mcache, in_fseq, 1UL, shallow_out, 1UL, cons_out, cons_fseq, cons_slow, 4UL, LAZY, rng, scratch, &ctx, sleep );
  long dt_ns = fd_log_wallclock() - t0;
  FD_TEST( ctx.consumed==LINK_CNT*FRAG_CNT );
  FD_TEST( dt_ns < 100000000L ); /* < 100ms (actual ~us), proving no 1s LAZY spin */
  FD_TEST( fd_metrics_tl[ MIDX( COUNTER, TILE, BACKPRESSURE ) ]==0UL );
  FD_TEST( slow_val==0UL );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
