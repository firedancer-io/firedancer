/* The pfetch tile, see fd_pfetch_tile.h.  It floats: it parks until
   replay sends keys, instead of spinning on a core. */

#include "fd_pfetch_tile.h"

#include <linux/futex.h>
#include "generated/fd_pfetch_tile_seccomp.h"

#include "../../disco/topo/fd_topo.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/sleep/fd_sleep.h"
#include "../../flamenco/accdb/fd_accdb.h"

struct fd_pfetch_tile {
  fd_accdb_t * accdb;

  fd_wksp_t *            in_mem;
  fd_frag_meta_t const * in_mcache;
  ulong                  in_chunk0;
  ulong                  in_wmark;
  ulong                  in_seq; /* next expected */

  int     efficient;
  ulong * word; /* 0 if parked, see fd_sleep.h */

  fd_pubkey_t key[ FD_PFETCH_KEY_MAX ];

  ulong key_cnt;
};
typedef struct fd_pfetch_tile fd_pfetch_tile_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_pfetch_tile_t), sizeof(fd_pfetch_tile_t)                             );
  l = FD_LAYOUT_APPEND( l, fd_accdb_align(),          fd_accdb_footprint( tile->pfetch.max_live_slots, FD_ACCDB_JOIN_READONLY ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static void
metrics_write( fd_pfetch_tile_t * ctx ) {
  FD_MCNT_SET( PFETCH, KEY_RECEIVED, ctx->key_cnt );
}

/* park_wait blocks until replay sends keys, or deadline.  In efficient
   mode a publish wakes the stem's word.  Otherwise replay wakes ours. */

static int
park_wait( fd_pfetch_tile_t * ctx,
           ulong *            word,
           long               deadline,
           double             tick_per_ns ) {
  if( FD_UNLIKELY( ctx->efficient ) ) return fd_sleep_park_wait( word, deadline, tick_per_ns );

  int cause = FD_SLEEP_UNPARK_RING;
  FD_VOLATILE( *ctx->word ) = 0UL;
  FD_HW_MFENCE(); /* parked before checking for keys, so that replay wakes us or we see them */
  fd_frag_meta_t const * mline = ctx->in_mcache+fd_mcache_line_idx( ctx->in_seq, fd_mcache_depth( ctx->in_mcache ) );
  if( FD_LIKELY( fd_seq_gt( ctx->in_seq, fd_frag_meta_seq_query( mline ) ) ) ) cause = fd_sleep_park_wait( ctx->word, deadline, tick_per_ns );
  FD_VOLATILE( *ctx->word ) = 1UL;
  return cause;
}

static inline void
during_frag( fd_pfetch_tile_t * ctx,
             ulong              in_idx FD_PARAM_UNUSED,
             ulong              seq    FD_PARAM_UNUSED,
             ulong              sig    FD_PARAM_UNUSED,
             ulong              chunk,
             ulong              sz,
             ulong              ctl    FD_PARAM_UNUSED ) {
  if( FD_UNLIKELY( chunk<ctx->in_chunk0 || chunk>ctx->in_wmark || sz>FD_PFETCH_MTU ) ) {
    FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in_chunk0, ctx->in_wmark ));
  }
  fd_memcpy( ctx->key, fd_chunk_to_laddr_const( ctx->in_mem, chunk ), sz );
}

static inline void
after_frag( fd_pfetch_tile_t *  ctx,
            ulong               in_idx FD_PARAM_UNUSED,
            ulong               seq,
            ulong               sig    FD_PARAM_UNUSED,
            ulong               sz,
            ulong               tsorig FD_PARAM_UNUSED,
            ulong               tspub  FD_PARAM_UNUSED,
            fd_stem_context_t * stem   FD_PARAM_UNUSED ) {
  ctx->in_seq = fd_seq_inc( seq, 1UL );

  ulong key_cnt = sz/sizeof(fd_pubkey_t);
  fd_accdb_readahead( ctx->accdb, key_cnt, ctx->key );
  ctx->key_cnt += key_cnt;
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_pfetch_tile_t * ctx    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_pfetch_tile_t), sizeof(fd_pfetch_tile_t)                             );
  void *             _accdb = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),          fd_accdb_footprint( tile->pfetch.max_live_slots, FD_ACCDB_JOIN_READONLY ) );
  memset( ctx, 0, sizeof(fd_pfetch_tile_t) );

  fd_accdb_shmem_t * accdb_shmem_ro = fd_accdb_shmem_join( fd_topo_obj_laddr( topo, tile->pfetch.accdb_obj_id ) );
  FD_TEST( accdb_shmem_ro );
  ulong * epoch_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->pfetch.accdb_epoch_fseq_obj_id ) );
  FD_TEST( epoch_fseq );
  ctx->accdb = fd_accdb_join_readonly( _accdb, accdb_shmem_ro, epoch_fseq, FD_ACCDB_FD_RO );
  FD_TEST( ctx->accdb );

  FD_TEST( tile->in_cnt==1UL );
  fd_topo_link_t const * in = &topo->links[ tile->in_link_id[ 0 ] ];
  FD_TEST( !strcmp( in->name, "replay_pfetch" ) && in->mtu==FD_PFETCH_MTU );
  ctx->in_mem    = topo->workspaces[ topo->objs[ in->dcache_obj_id ].wksp_id ].wksp;
  ctx->in_mcache = in->mcache;
  ctx->in_chunk0 = fd_dcache_compact_chunk0( ctx->in_mem, in->dcache );
  ctx->in_wmark  = fd_dcache_compact_wmark( ctx->in_mem, in->dcache, in->mtu );

  ctx->word = fd_fseq_join( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "pfetch_word", ULONG_MAX ) ) );
  FD_TEST( ctx->word );
  ctx->efficient = topo->sleep_obj_id!=ULONG_MAX;

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo FD_PARAM_UNUSED,
                          fd_topo_tile_t const * tile FD_PARAM_UNUSED,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  populate_sock_filter_policy_fd_pfetch_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)FD_ACCDB_FD_RO );
  return sock_filter_policy_fd_pfetch_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo FD_PARAM_UNUSED,
                      fd_topo_tile_t const * tile FD_PARAM_UNUSED,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  if( FD_UNLIKELY( out_fds_cnt<3UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) ) {
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  }
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RO; /* accounts db readonly fd */
  return out_cnt;
}

#define STEM_BURST (1UL)
#define STEM_LAZY  (128000L)
#define STEM_ALWAYS_PARK 1

#define STEM_CALLBACK_CONTEXT_TYPE  fd_pfetch_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_pfetch_tile_t)

#define STEM_CALLBACK_METRICS_WRITE metrics_write
#define STEM_CALLBACK_PARK_WAIT     park_wait
#define STEM_CALLBACK_DURING_FRAG   during_frag
#define STEM_CALLBACK_AFTER_FRAG    after_frag

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_pfetch = {
  .name                     = "pfetch",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
