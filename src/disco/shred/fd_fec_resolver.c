#include "../../ballet/shred/fd_shred.h"
#include "fd_fec_set.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/ed25519/fd_ed25519_verifier.h"
#include "../../ballet/reedsol/fd_reedsol.h"
#include "../metrics/fd_metrics.h"
#include "fd_fec_resolver.h"
#include "fd_fec_samp.h"
#if FD_HAS_AVX512
#include "../../util/simd/fd_avx512.h"
#include <stddef.h>
#endif


typedef struct __attribute__((packed)) {
  ulong slot;
  uint fec_idx;
} slot_fec_pair_t;

struct __attribute__((aligned(32UL))) set_ctx {
  /* The Merkle root.  This is the only unique unforgeable identifier of
     the FEC set. */
  fd_bmtree_node_t      root;

  /* The leader's signature of the root of the Merkle tree of the shreds
     in this FEC set.  If the leader has sent multiple signatures, this
     is the first valid one we received. */
  fd_ed25519_sig_t         sig;

  union {
    /* When allocated, it's in a map_chain by the root and a treap
       by (slot, FEC set idx).  When it's not allocated, it is either
       in the free list or the completed list.  Both of those slists use
       free_next. */
    struct {
      uint              map_next;
      uint              map_prev;
      uint              treap_parent;
      uint              treap_left;
      uint              treap_right;
      uint              treap_prio;
    };
    struct {
      uint              free_next;
    };
  };

  ulong                 slot;
  uint                  fec_set_idx;

  uchar                 data_variant;
  uchar                 parity_variant;

  /* equivoc is set to 1 if at any moment there is a context in the
     map/treap with the same (slot, fec_set_idx) as this one */
  uchar                 equivoc;

  ulong                 total_rx_shred_cnt;

  fd_fec_view_t *       set;
  ulong                 held; /* slab slots held: data bit i, parity bit 32+i */

  union {
    fd_bmtree_commit_t  tree[1];
    uchar               _footprint[ FD_BMTREE_COMMIT_FOOTPRINT( FD_SHRED_MERKLE_LAYER_CNT ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  };
};
typedef struct set_ctx set_ctx_t;

#define MAP_NAME              ctx_map
#define MAP_KEY               root
#define MAP_KEY_T             fd_bmtree_node_t
#define MAP_IDX_T             uint
#define MAP_NEXT              map_next
#define MAP_PREV              map_prev
#define MAP_ELE_T             set_ctx_t
#define MAP_KEY_EQ(k0,k1)    (!memcmp( (k0)->hash, (k1)->hash, 32UL ))
#define MAP_KEY_HASH(key,s)  (fd_hash( s, key->hash, 32UL ))
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"


#define SLIST_NAME  ctx_list
#define SLIST_ELE_T set_ctx_t
#define SLIST_IDX_T uint
#define SLIST_NEXT  free_next
#include "../../util/tmpl/fd_slist.c"


static inline int
slot_fec_pair_compare( slot_fec_pair_t const * q,
                       set_ctx_t       const * e ) {
  /* It seems like
     return (int)( q->slot!=e->slot ?
                   q->slot    - e->slot :
                   q->fec_idx - e->fec_set_idx );
     should work, but I am concerned about overflow since this is all
     attacker controlled input. */
  if( FD_LIKELY( q->slot   !=e->slot        ) ) return fd_int_if( q->slot   <e->slot,        -1, 1 );
  if( FD_LIKELY( q->fec_idx!=e->fec_set_idx ) ) return fd_int_if( q->fec_idx<e->fec_set_idx, -1, 1 );
  return 0;
}

#define TREAP_NAME       ctx_treap
#define TREAP_T          set_ctx_t
#define TREAP_IDX_T      uint
#define TREAP_PARENT     treap_parent
#define TREAP_LEFT       treap_left
#define TREAP_RIGHT      treap_right
#define TREAP_PRIO       treap_prio
#define TREAP_LT(e0,e1)  (((e0)->slot < (e1)->slot) | ( ((e0)->slot==(e1)->slot) & ((e0)->fec_set_idx < (e1)->fec_set_idx)))
#define TREAP_QUERY_T    slot_fec_pair_t const *
#define TREAP_CMP(q,e)   slot_fec_pair_compare( (q), (e) )
#include "../../util/tmpl/fd_treap.c"



/* Once we're done with a FEC set, it goes into a map_chain and heap,
   both keyed by (slot, FEC set idx). */

struct done_ele {
  slot_fec_pair_t key;
  uint            heap_left; /* also used by pool when not allocated */
  uint            heap_right;
  uint            map_next;
  uint            map_prev;
  /* Ideally here we'd store the Merkle root of the one we completed,
     but there are two problems with that.  First of all, the shreds
     don't contain the Merkle root, which means we have to derive it
     with a bunch of mildly expensive hashing (about 1us per shred).
     Second of all, the Merkle root is relatively large (32 bytes).

     Thankfully, we have a key advantage that we can leverage.
     Equivocation detection can be probabilistic.  It's not that big of
     a deal to reject a shred with IGNORED instead of EQUIVOC as long as
     some firedancer node picks up that it is equivoc and produces the
     proof.  This suggests some kind of validator-specific sampling
     solution.  The code is factored nicely to be able to iterate on the
     sampling in the future. */
  fd_fec_samp_t   fec_sample[1];
  /* Low 56 bits of fd_tickcount() at which this FEC set completed.
     Elapsed ticks are computed modulo 2^56, retaining full tick
     precision for intervals shorter than 2^56 ticks (about 278 days at
     3 GHz). */
  ulong complete_ts : 56;
  uchar post_done_turbine_rem; /* decremented after done, but initally set to the number of repair shreds that
                                  contributed to the FEC set. We receive up to 32 unique repair shreds per FEC,
                                  so this number begins maximum at 32.  We decrement this as we receive turbine
                                  shreds post-completion, and by proxy measure how eagerly we repaired for
                                  this FEC set. */
};
typedef struct done_ele done_ele_t;
FD_STATIC_ASSERT( sizeof(done_ele_t)==40UL, done_ele_t );
#define SIG_HASH_EQUIVOC UINT_MAX

#define MAP_NAME              done_map
#define MAP_KEY               key
#define MAP_KEY_T             slot_fec_pair_t
#define MAP_IDX_T             uint
#define MAP_NEXT              map_next
#define MAP_PREV              map_prev
#define MAP_ELE_T             done_ele_t
#define MAP_KEY_EQ(k0,k1)     ( ((k0)->slot==(k1)->slot) & ((k0)->fec_idx==(k1)->fec_idx) )
#define MAP_KEY_HASH(key,s)  ((fd_ulong_hash( (key)->slot ^ (s) ) ^ fd_uint_hash( (key)->fec_idx ^ (uint)(s>>19) )))
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

#define HEAP_NAME             done_heap
#define HEAP_IDX_T            uint
#define HEAP_LEFT             heap_left
#define HEAP_RIGHT            heap_right
#define HEAP_T                done_ele_t
#define HEAP_LT(e0,e1)       (((e0)->key.slot < (e1)->key.slot) | \
                            ( ((e0)->key.slot==(e1)->key.slot) & ((e0)->key.fec_idx < (e1)->key.fec_idx)))
#include "../../util/tmpl/fd_heap.c"

#define POOL_NAME             done_pool
#define POOL_T                done_ele_t
#define POOL_IDX_T            uint
#define POOL_NEXT             heap_left
#include "../../util/tmpl/fd_pool.c"

struct __attribute__((aligned(FD_FEC_RESOLVER_ALIGN))) fd_fec_resolver {
  /* depth stores the number of FEC sets this resolver can track
     simultaneously.  done_depth stores the depth of the done tcache,
     i.e. the number of done FEC set keys that this resolver remembers.
     partial_depth stores the minimum size of the free FEC set list.
     completed_depth stores the size of the completed FEC set list. */
  ulong depth;
  ulong partial_depth;
  ulong complete_depth;
  ulong done_depth;

  /* upper bound on the slot range above the root slot */
  ulong slot_max;

  /* expected_shred_version: discard all shreds with a shred version
     other than the specified value */
  ushort expected_shred_version;

  /* Test/fuzz mode: bypass Merkle+Ed25519 verification in add_shred. */
  uchar  bypass_verify;

  /* ctx_pool: A flat array (not an fd_pool) of the set_ctx_t
     structures used to back ctx_map, ctx_treap, and the ctx
     freelists. */
  set_ctx_t * ctx_pool;

  /* ctx_map: A map (using fd_map_chain) from Merkle roots to
     the context object with its relevant data for in progress FEC sets.
     This map contains at most `depth` elements at any time. */
  ctx_map_t * ctx_map;

  /* ctx_treap: A treap (using fd_treap) of the context objects for in
     progress FEC sets.  They are sorted by (slot, FEC index) from
     smallest to largest.  In the case of equivocation, multiple
     elements with the same key may be present, with no particular
     ordering between them. */
  ctx_treap_t ctx_treap[1];

  /* free_list and complete_list are slists (using fd_slist)
     of FEC set contexts that are not in ctx_map.  See the long comment
     in the header for why there are two.  In order to satisfy the
     invariants, technically we only need to store the FEC set memory,
     not the full context, but it's not that big of a difference
     (especially if partial_depth and complete_depth are small), and it
     simplifies memory management.

     Invariant: at every entry and exit to fd_fec_resolver_add_shred:
     - free_list has between partial_depth and partial_depth+depth
       elements.
     - complete_list has complete_depth elements
       (all these counts are inclusive). */
  ctx_list_t  free_list[1];
  ctx_list_t  complete_list[1];

  /* free_list_cnt: The number of items in free_list. */
  ulong free_list_cnt;

  /* Shred slab: slot_free is a stack of slot_free_cnt free slot
     indices into shred_mem.  A set's slots return to it when the set
     leaves the in progress map without completing, or when it leaves
     the complete list. */
  uchar * shred_mem;
  uint *  slot_free;
  ulong   slot_free_cnt;

  /* completion_lag_hist: histogram of how much earlier repair made a
     FEC set complete.  Completion needs any FD_FEC_SHRED_CNT shreds, so
     a set that completed with R repair shreds would have needed R more
     turbine arrivals to get there on turbine alone.

     Best effort approximation.  It counts turbine *arrivals*, not
     distinct shred indices -- the per-set bitmaps are released at
     completion. */
  fd_histf_t completion_lag_hist[1];

  /* done_pool: A pool (this time using fd_pool) of the done_ele_t
     elements that back done_map and done_heap.  Invariant: each element
     is either (i) released and in the pool, or (ii) in both the
     done_map and done_heap. */
  done_ele_t * done_pool;

  /* done_map: A map (using fd_map_chain) mapping (slot, fec_idx) to an
     element of done_pool.  Even in the presence of equivocation, a
     specific (slot, fec_idx) tuple occurs at most once in the map,
     and the FEC sample is likely set to force_match.  In the presence
     of equivocation, the right shreds are probably being delivered
     using repair, which will bypass reading the done_map, so it doesn't
     really matter. */
  done_map_t * done_map;

  /* done_heap: A min heap (using fd_heap) based on (slot, fec_idx) used
     to stop tracking done elements older than slot_old, and for
     eviction in the unlikely case that we run out of elements in the
     done_map. */
  done_heap_t done_heap[1];

  /* slot_old: slot_old is the lowest slot for which shreds will be
     accepted.  That is any shred with slot<slot_old is rejected by
     add_shred with IGNORED.  slot_old can only increase. */
  ulong slot_old;

  /* seed: done_map uses seed to compute a hash of the FEC set */
  ulong seed;

  /* reedsol is used for calculations while adding a shred.  Its state
     outside a call to add_shred is indeterminate. */
  fd_reedsol_t  reedsol[1];

  /* verifier: verifies the FEC set signatures, with a small per leader
     pubkey cache.  A leader signs every set of its slots, so the few
     keys active at once repeat for hundreds of sets. */
  fd_ed25519_verifier_t * verifier;

  /* The footprint for the objects follows the struct and is in the same
     order as the pointers, namely:
       ctx_pool
       ctx_map
       done_pool
       done_map
       verifier */
};

#define ED25519_CACHE_ENT_CNT (16UL)

typedef struct fd_fec_resolver fd_fec_resolver_t;

static inline ulong
shred_slot_cnt( ulong depth, ulong complete_depth ) {
  return fd_fec_resolver_shred_footprint( depth, complete_depth )/FD_FEC_RESOLVER_SHRED_SLOT_SZ;
}

/* Returns every slab slot ctx holds to the free stack. */

static inline void
set_release_shreds( fd_fec_resolver_t * resolver,
                    set_ctx_t *         ctx ) {
  uint * slot_free = resolver->slot_free;
  ulong  cnt       = resolver->slot_free_cnt;
  for( ulong held=ctx->held; held; held=fd_ulong_pop_lsb( held ) ) {
    ulong   i = (ulong)fd_ulong_find_lsb( held );
    uchar * b = i<FD_FEC_SHRED_CNT ? ctx->set->data_shreds[ i ].b : ctx->set->parity_shreds[ i-FD_FEC_SHRED_CNT ].b;
    slot_free[ cnt++ ] = (uint)((ulong)(b-resolver->shred_mem)/FD_FEC_RESOLVER_SHRED_SLOT_SZ);
  }
  resolver->slot_free_cnt = cnt;
  ctx->held = 0UL;
}

/* Binds a free slab slot to shred i (parity at 32+i) of ctx's set. */

static inline uchar *
slot_acquire( fd_fec_resolver_t * resolver,
              set_ctx_t *         ctx,
              ulong               i ) {
  FD_TEST( resolver->slot_free_cnt && !(ctx->held&(1UL<<i)) );
  uchar * b = resolver->shred_mem + (ulong)resolver->slot_free[ --resolver->slot_free_cnt ]*FD_FEC_RESOLVER_SHRED_SLOT_SZ;
  if( i<FD_FEC_SHRED_CNT ) ctx->set->data_shreds  [ i                  ].b = b;
  else                     ctx->set->parity_shreds[ i-FD_FEC_SHRED_CNT ].b = b;
  ctx->held |= 1UL<<i;
  return b;
}

FD_FN_PURE ulong
fd_fec_resolver_footprint( ulong depth,
                           ulong partial_depth,
                           ulong complete_depth,
                           ulong done_depth ) {
  if( FD_UNLIKELY( (depth==0UL) | (partial_depth==0UL) | (complete_depth==0UL) | (done_depth==0UL) ) ) return 0UL;
  if( FD_UNLIKELY( (depth>UINT_MAX) | (partial_depth>UINT_MAX) | (complete_depth>UINT_MAX)         ) ) return 0UL;

  ulong depth_sum = depth + partial_depth + complete_depth;
  if( FD_UNLIKELY( depth_sum>=UINT_MAX ) ) return 0UL;

  ulong ctx_chain_cnt  = ctx_map_chain_cnt_est ( depth      );
  ulong done_chain_cnt = done_map_chain_cnt_est( done_depth );

  ulong layout = FD_LAYOUT_INIT;
  layout = FD_LAYOUT_APPEND( layout, FD_FEC_RESOLVER_ALIGN,    sizeof(fd_fec_resolver_t)                           );
  layout = FD_LAYOUT_APPEND( layout, alignof(set_ctx_t),       sizeof(set_ctx_t)*depth_sum                         );
  layout = FD_LAYOUT_APPEND( layout, ctx_map_align(),          ctx_map_footprint  ( ctx_chain_cnt  )               );
  layout = FD_LAYOUT_APPEND( layout, done_pool_align(),        done_pool_footprint( done_depth     )               );
  layout = FD_LAYOUT_APPEND( layout, done_map_align(),         done_map_footprint ( done_chain_cnt )               );
  layout = FD_LAYOUT_APPEND( layout, fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( ED25519_CACHE_ENT_CNT ) );
  layout = FD_LAYOUT_APPEND( layout, alignof(uint),            sizeof(uint)*shred_slot_cnt( depth, complete_depth ) );

  return FD_LAYOUT_FINI( layout, FD_FEC_RESOLVER_ALIGN );
}

FD_FN_CONST ulong fd_fec_resolver_align( void ) { return FD_FEC_RESOLVER_ALIGN; }

fd_histf_t const *
fd_fec_resolver_completion_lag_hist( fd_fec_resolver_t const * resolver ) {
  return resolver->completion_lag_hist;
}


void *
fd_fec_resolver_new( void                    * shmem,
                     ulong                     depth,
                     ulong                     partial_depth,
                     ulong                     complete_depth,
                     ulong                     done_depth,
                     ulong                     slot_max,
                     fd_fec_view_t           * views,
                     void                    * shred_mem,
                     ulong                     seed ) {
  if( FD_UNLIKELY( !views || !shred_mem || !fd_ulong_is_aligned( (ulong)shred_mem, 8UL ) ) ) return NULL;
  if( FD_UNLIKELY( (depth==0UL) | (partial_depth==0UL) | (complete_depth==0UL) | (done_depth==0UL) ) ) return NULL;
  if( FD_UNLIKELY( (depth>UINT_MAX) | (partial_depth>UINT_MAX) | (complete_depth>UINT_MAX)         ) ) return NULL;

  ulong depth_sum = depth + partial_depth + complete_depth;
  if( FD_UNLIKELY( depth_sum>=UINT_MAX ) ) return NULL;

  ulong ctx_chain_cnt  = ctx_map_chain_cnt_est ( depth      );
  ulong done_chain_cnt = done_map_chain_cnt_est( done_depth );

                                                              /* round( 2^64 * ... */
  ulong seed0 = fd_ulong_hash( seed +  7640891576956012809UL );  /* sqrt(2)-1 */
  ulong seed1 = fd_ulong_hash( seed + 13503953896175478587UL );  /* sqrt(3)-1 */
  ulong seed2 = fd_ulong_hash( seed +  4354685564936845356UL );  /* sqrt(5)-2 */
  ulong seed3 = fd_ulong_hash( seed + 11912009170470909682UL );  /* sqrt(7)-2 */
  ulong seed4 = fd_ulong_hash( seed +  5883258537300569243UL );  /* sqrt(11)-3 */

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  void * self        = FD_SCRATCH_ALLOC_APPEND( l, FD_FEC_RESOLVER_ALIGN,    sizeof(fd_fec_resolver_t)                           );
  void * _ctx_pool   = FD_SCRATCH_ALLOC_APPEND( l, alignof(set_ctx_t),       sizeof(set_ctx_t)*depth_sum                         );
  void * _ctx_map    = FD_SCRATCH_ALLOC_APPEND( l, ctx_map_align(),          ctx_map_footprint  ( ctx_chain_cnt  )               );
  void * _done_pool  = FD_SCRATCH_ALLOC_APPEND( l, done_pool_align(),        done_pool_footprint( done_depth     )               );
  void * _done_map   = FD_SCRATCH_ALLOC_APPEND( l, done_map_align(),         done_map_footprint ( done_chain_cnt )               );
  void * _verifier   = FD_SCRATCH_ALLOC_APPEND( l, fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( ED25519_CACHE_ENT_CNT ) );
  uint * slot_free   = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),            sizeof(uint)*shred_slot_cnt( depth, complete_depth ) );
  FD_SCRATCH_ALLOC_FINI( l, FD_FEC_RESOLVER_ALIGN );

  fd_fec_resolver_t * resolver = (fd_fec_resolver_t *)self;
  void * _ctx_treap     = resolver->ctx_treap;
  void * _free_list     = resolver->free_list;
  void * _complete_list = resolver->complete_list;
  void * _done_heap     = resolver->done_heap;

  if( FD_UNLIKELY( !ctx_map_new         ( _ctx_map, ctx_chain_cnt, seed0          ) ) ) { FD_LOG_WARNING(( "ctx_map_new fail"       )); return NULL; }
  if( FD_UNLIKELY( !ctx_treap_new       ( _ctx_treap, depth_sum                   ) ) ) { FD_LOG_WARNING(( "ctx_treap_new fail"     )); return NULL; }
  if( FD_UNLIKELY( !ctx_list_new        ( _free_list                              ) ) ) { FD_LOG_WARNING(( "ctx_list_new fail"      )); return NULL; }
  if( FD_UNLIKELY( !ctx_list_new        ( _complete_list                          ) ) ) { FD_LOG_WARNING(( "ctx_list_new fail"      )); return NULL; }
  if( FD_UNLIKELY( !done_pool_new       ( _done_pool, done_depth                  ) ) ) { FD_LOG_WARNING(( "done_pool_new fail"     )); return NULL; }
  if( FD_UNLIKELY( !done_map_new        ( _done_map, done_chain_cnt, seed1        ) ) ) { FD_LOG_WARNING(( "done_map_new fail"      )); return NULL; }
  if( FD_UNLIKELY( !done_heap_new       ( _done_heap, done_depth                  ) ) ) { FD_LOG_WARNING(( "done_heap_new fail"     )); return NULL; }
  if( FD_UNLIKELY( !fd_ed25519_verifier_new( _verifier, ED25519_CACHE_ENT_CNT, seed4 ) ) ) { FD_LOG_WARNING(( "ed25519_verifier_new fail" )); return NULL; }

  fd_histf_join( fd_metrics_histf_new_ns( resolver->completion_lag_hist, FD_MHIST_EDGES_NS( SHRED, REPAIR_LEAD_DELAY_NANOS ) ) );

  set_ctx_t * ctx_pool = (set_ctx_t *)_ctx_pool;
  fd_memset( ctx_pool, '\0', sizeof(set_ctx_t)*depth_sum );
  fd_memset( views, 0, sizeof(fd_fec_view_t)*depth_sum );
  for( ulong i=0UL; i<depth_sum; i++ ) ctx_pool[i].set = views + i;
  ulong slot_cnt = shred_slot_cnt( depth, complete_depth );
  for( ulong i=0UL; i<slot_cnt; i++ ) slot_free[ i ] = (uint)(slot_cnt-1UL-i);
  ctx_treap_seed( ctx_pool, depth_sum, seed2 );

  /* Initialize all the lists */
  ctx_list_t * free_list     = ctx_list_join( _free_list     );    FD_TEST( free_list    ==resolver->free_list     );
  ctx_list_t * complete_list = ctx_list_join( _complete_list );    FD_TEST( complete_list==resolver->complete_list );

  for( ulong i=0UL;                 i<depth+partial_depth; i++ ) { ctx_list_idx_push_tail( free_list,     i, ctx_pool ); }
  for( ulong i=depth+partial_depth; i<depth_sum;           i++ ) { ctx_list_idx_push_tail( complete_list, i, ctx_pool ); }
  ctx_list_leave( complete_list );
  ctx_list_leave( free_list     );

  resolver->depth                  = depth;
  resolver->partial_depth          = partial_depth;
  resolver->complete_depth         = complete_depth;
  resolver->done_depth             = done_depth;
  resolver->slot_max               = slot_max;
  resolver->expected_shred_version = 0;
  resolver->bypass_verify          = 0;
  resolver->free_list_cnt          = depth+partial_depth;
  resolver->slot_old               = 0UL;
  resolver->seed                   = seed3;
  resolver->shred_mem              = (uchar *)shred_mem;
  resolver->slot_free_cnt          = slot_cnt;
  return shmem;
}

fd_fec_resolver_t *
fd_fec_resolver_join( void * shmem ) {
  fd_fec_resolver_t * resolver = (fd_fec_resolver_t *)shmem;
  ulong depth          = resolver->depth;
  ulong partial_depth  = resolver->partial_depth;
  ulong complete_depth = resolver->complete_depth;
  ulong done_depth     = resolver->done_depth;

  ulong depth_sum = depth + partial_depth + complete_depth;
  if( FD_UNLIKELY( depth_sum>=UINT_MAX ) ) return NULL;

  ulong ctx_chain_cnt  = ctx_map_chain_cnt_est ( depth      );
  ulong done_chain_cnt = done_map_chain_cnt_est( done_depth );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  /*     self     */   FD_SCRATCH_ALLOC_APPEND( l, FD_FEC_RESOLVER_ALIGN,    sizeof(fd_fec_resolver_t)                           );
  void * _ctx_pool   = FD_SCRATCH_ALLOC_APPEND( l, alignof(set_ctx_t),       sizeof(set_ctx_t)*depth_sum                         );
  void * _ctx_map    = FD_SCRATCH_ALLOC_APPEND( l, ctx_map_align(),          ctx_map_footprint  ( ctx_chain_cnt  )               );
  void * _done_pool  = FD_SCRATCH_ALLOC_APPEND( l, done_pool_align(),        done_pool_footprint( done_depth     )               );
  void * _done_map   = FD_SCRATCH_ALLOC_APPEND( l, done_map_align(),         done_map_footprint ( done_chain_cnt )               );
  void * _verifier   = FD_SCRATCH_ALLOC_APPEND( l, fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( ED25519_CACHE_ENT_CNT ) );
  void * _slot_free  = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),            sizeof(uint)*shred_slot_cnt( depth, complete_depth ) );
  FD_SCRATCH_ALLOC_FINI( l, FD_FEC_RESOLVER_ALIGN );

  resolver->ctx_pool      = (set_ctx_t *)_ctx_pool;
  resolver->slot_free     = (uint *)_slot_free;
  resolver->ctx_map       = ctx_map_join         ( _ctx_map   );  if( FD_UNLIKELY( !resolver->ctx_map       ) ) return NULL;
  resolver->done_pool     = done_pool_join       ( _done_pool );  if( FD_UNLIKELY( !resolver->done_pool     ) ) return NULL;
  resolver->done_map      = done_map_join        ( _done_map  );  if( FD_UNLIKELY( !resolver->done_map      ) ) return NULL;
  resolver->verifier      = fd_ed25519_verifier_join( _verifier );  if( FD_UNLIKELY( !resolver->verifier   ) ) return NULL;
  if( FD_UNLIKELY(      ctx_treap_join( resolver->ctx_treap     )!=      resolver->ctx_treap     ) ) return NULL;
  if( FD_UNLIKELY(      ctx_list_join ( resolver->free_list     )!=      resolver->free_list     ) ) return NULL;
  if( FD_UNLIKELY(      ctx_list_join ( resolver->complete_list )!=      resolver->complete_list ) ) return NULL;
  if( FD_UNLIKELY(      done_heap_join( resolver->done_heap     )!=      resolver->done_heap     ) ) return NULL;

  return resolver;
}

void
fd_fec_resolver_set_shred_version( fd_fec_resolver_t * resolver,
                                   ushort              expected_shred_version ) {
  resolver->expected_shred_version = expected_shred_version;
}

void
fd_fec_resolver_set_bypass_verify( fd_fec_resolver_t * resolver,
                                   int                 bypass_verify ) {
  resolver->bypass_verify = (uchar)!!bypass_verify;
}

void
fd_fec_resolver_advance_slot_old( fd_fec_resolver_t * resolver,
                                  ulong               slot_old ) {
  if( FD_UNLIKELY( slot_old <= resolver->slot_old ) ) return;
  resolver->slot_old = slot_old;

  /* Remove from done map */
  done_heap_t * done_heap = resolver->done_heap;
  done_map_t  * done_map  = resolver->done_map;
  done_ele_t  * done_pool = resolver->done_pool;

  while( done_heap_ele_cnt( done_heap ) ) {
    done_ele_t * min_ele = done_heap_ele_peek_min( done_heap, done_pool );
    if( FD_UNLIKELY( min_ele->key.slot>=slot_old ) ) break;
    done_map_ele_remove_fast( done_map,  min_ele, done_pool );
    done_heap_idx_remove_min( done_heap,          done_pool );
    done_pool_ele_release   ( done_pool, min_ele            );
  }

  /* Remove from in progress map */
  ctx_map_t   * ctx_map       = resolver->ctx_map;
  ctx_treap_t * ctx_treap     = resolver->ctx_treap;
  set_ctx_t   * ctx_pool      = resolver->ctx_pool;
  ctx_list_t  * free_list     = resolver->free_list;

  ctx_treap_fwd_iter_t next;
  for( ctx_treap_fwd_iter_t iter=ctx_treap_fwd_iter_init( ctx_treap, ctx_pool ); !ctx_treap_fwd_iter_done( iter ); iter=next ) {
    next = ctx_treap_fwd_iter_next( iter, ctx_pool );
    set_ctx_t * min_ele = ctx_treap_fwd_iter_ele( iter, ctx_pool );
    if( FD_UNLIKELY( min_ele->slot>=slot_old ) ) break;

    ctx_treap_ele_remove   ( ctx_treap, min_ele, ctx_pool );
    ctx_map_ele_remove_fast( ctx_map,   min_ele, ctx_pool );
    set_release_shreds( resolver, min_ele );
    ctx_list_ele_push_head ( free_list, min_ele, ctx_pool );
    resolver->free_list_cnt++;
  }
}

static inline void
ensure_done_pool_free( done_ele_t  * done_pool,
                       done_heap_t * done_heap,
                       done_map_t  * done_map ) {
  if( FD_UNLIKELY( !done_pool_free( done_pool ) ) ) {
    /* Done map is full, so we'll forget about the oldest slot */
    ulong worst_idx = done_heap_idx_peek_min( done_heap );
    FD_TEST( worst_idx!=done_heap_idx_null() ); /* Done pool can't be empty and full at the same time */
    done_heap_idx_remove_min( done_heap,            done_pool );
    done_map_idx_remove_fast( done_map,  worst_idx, done_pool );
    done_pool_idx_release( done_pool, worst_idx );
    /* Now it's not empty */
  }
}


int
fd_fec_resolver_add_shred( fd_fec_resolver_t         * resolver,
                           fd_shred_t const          * shred,
                           ulong                       shred_sz,
                           ulong                       max_shred_idx,
                           uint                        source,
                           uchar const               * leader_pubkey,
                           fd_fec_view_t const     * * out_fec_set,
                           fd_shred_t const        * * out_shred,
                           fd_bmtree_node_t          * out_merkle_root,
                           fd_fec_resolver_spilled_t * out_spilled      ) {
  FD_TEST( source<=FD_FEC_RESOLVER_SHRED_SRC_BAD_REPAIR );

  /* Unpack variables */
  ulong partial_depth = resolver->partial_depth;

  ctx_list_t  * free_list     = resolver->free_list;
  ctx_list_t  * complete_list = resolver->complete_list;
  ctx_map_t   * ctx_map       = resolver->ctx_map;
  ctx_treap_t * ctx_treap     = resolver->ctx_treap;
  set_ctx_t   * ctx_pool      = resolver->ctx_pool;
  done_map_t  * done_map      = resolver->done_map;
  done_ele_t  * done_pool     = resolver->done_pool;
  done_heap_t * done_heap     = resolver->done_heap;

  fd_reedsol_t * reedsol       = resolver->reedsol;

  /* Invariants:
      * each set_ctx_t is in exactly one of ctx_map, freelist, or
        complete_list */

  /* Is this shred for a slot we've already rooted or otherwise don't
     care about? */
  if( FD_UNLIKELY( shred->slot<resolver->slot_old ) ) return FD_FEC_RESOLVER_SHRED_IGNORED;
  if( FD_UNLIKELY( resolver->slot_max && shred->slot>=resolver->slot_old+resolver->slot_max ) ) return FD_FEC_RESOLVER_SHRED_IGNORED;

  /* Do a bunch of quick validity checks */
  if( FD_UNLIKELY( shred->version!=resolver->expected_shred_version  ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
  if( FD_UNLIKELY( shred_sz<fd_shred_sz( shred )                     ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
  if( FD_UNLIKELY( shred->idx>=max_shred_idx                         ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
  if( FD_UNLIKELY( shred->fec_set_idx>max_shred_idx-FD_FEC_SHRED_CNT ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
  if( FD_UNLIKELY( shred->idx-shred->fec_set_idx>=FD_FEC_SHRED_CNT   ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
  if( FD_UNLIKELY( shred->fec_set_idx%FD_FEC_SHRED_CNT!=0UL          ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;

  uchar variant    = shred->variant;
  uchar shred_type = fd_shred_type( variant );

  int is_data_shred = fd_shred_is_data( shred_type );

  if( !is_data_shred ) { /* Roughly 50/50 branch */
    if( FD_UNLIKELY( (shred->code.data_cnt!=FD_FEC_SHRED_CNT) | (shred->code.code_cnt!=FD_FEC_SHRED_CNT) ) )
      return FD_FEC_RESOLVER_SHRED_REJECTED;
    if( FD_UNLIKELY( shred->code.idx>=FD_FEC_SHRED_CNT            ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
    if( FD_UNLIKELY( shred->code.idx!=shred->idx%FD_FEC_SHRED_CNT ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
    /* We want to ignore parity shreds corresponding to data shreds for
       which the parent slot is something we've already pruned (see
       below), but the parent offset is only a field in data shreds.  We
       could do it at reconstruction time, but then there's not a good
       return code.  It would be like a FEC_FATAL_REJECT, but returning
       IGNORED.  So instead we just snoop into the parity data and pick
       out the parent_off.  If all data shreds have the same value for
       parent_off, then all parity shreds will have that same value at
       the corresponding bytes.  If the data shreds have different
       values, this comparison is non-sensical, but we'll reject the FEC
       set later. */
    ushort parent_off = FD_LOAD( ushort, fd_shred_code_payload( shred )+0x53UL-0x40UL );
    if( FD_UNLIKELY( shred->slot-parent_off<resolver->slot_old ) ) return FD_FEC_RESOLVER_SHRED_IGNORED;
  } else {
    /* if the shred's parent is for a slot we've already pruned, ignore it. */
    if( FD_UNLIKELY( shred->slot-shred->data.parent_off<resolver->slot_old ) ) return FD_FEC_RESOLVER_SHRED_IGNORED;

    /* if it has slot complete, it must be the last one in the FEC. */
    if( FD_UNLIKELY( (shred->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE) && ((1UL+shred->idx) % FD_FEC_SHRED_CNT) ) ) {
      return FD_FEC_RESOLVER_SHRED_REJECTED;
    }

    /* if it has data complete, it must be the last data shred in the FEC set
       https://github.com/anza-xyz/agave/blob/v4.3.0-beta.0/ledger/src/shred/filter.rs#L346-L354 */
    if( FD_UNLIKELY( ( shred->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE ) &&
                     ( shred->idx != ( shred->fec_set_idx + ( FD_FEC_SHRED_CNT - 1UL ) ) ) ) ) {
      return FD_FEC_RESOLVER_SHRED_REJECTED;
    }
  }

  /* For the purposes of the shred header, tree_depth means the number
     of nodes, counting the leaf but excluding the root.  For bmtree,
     depth means the number of layers, which counts both. */
  ulong tree_depth           = fd_shred_merkle_cnt( variant ); /* In [0, 15] */

  /* in_type_idx is between [0, code.data_cnt) or [0, code.code_cnt),
     where data_cnt <= FD_FEC_SHRED_CNT and code_cnt <= FD_FEC_SHRED_CNT
     On the other hand, shred_idx, goes from [0, code.data_cnt +
     code.code_cnt), with all the data shreds having
     shred_idx < code.data_cnt and all the parity shreds having
     shred_idx >= code.data_cnt. */
  ulong in_type_idx = fd_ulong_if( is_data_shred, shred->idx - shred->fec_set_idx, shred->code.idx );
  ulong shred_idx   = fd_ulong_if( is_data_shred, in_type_idx, in_type_idx + shred->code.data_cnt  );

  if( FD_UNLIKELY( ( shred->fec_set_idx % FD_FEC_SHRED_CNT ) != 0UL ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;
  if( FD_UNLIKELY( in_type_idx >= FD_FEC_SHRED_CNT ) )                  return FD_FEC_RESOLVER_SHRED_REJECTED;

  /* This, combined with the check on shred->code.data_cnt implies that
     shred_idx is in [0, 2*FD_FEC_SHRED_CNT). */

  if( FD_UNLIKELY( tree_depth!=FD_SHRED_MERKLE_LAYER_CNT-1UL ) ) return FD_FEC_RESOLVER_SHRED_REJECTED;

  /* Now we're done with all the simple, quick checks */
  int is_repair = source==FD_FEC_RESOLVER_SHRED_SRC_REPAIR && is_data_shred;

  set_ctx_t * ctx = NULL;

  /* If we detect a different Merkle root for the same (slot, FEC set
     idx), it means either the shred is invalid, or the leader is
     equivocating.  We can't tell which without verifying the shred
     though. */
  int equivoc_or_invalid = 0;

  slot_fec_pair_t const slot_fec_pair[1] = {{ .slot = shred->slot, .fec_idx = shred->fec_set_idx }};

  /* If it's from Turbine, we'll first check if we've already completed
     the FEC set (likely case) or another FEC set for the same (slot,
     FEC set idx) pair (unlikely case).  Either case will lead to
     rejecting the shred, but possibly later via the equivoc_or_invalid
     if we need to validate it. */
  if( FD_LIKELY( !is_repair ) ) {
    /* Most likely, it's just done. */
    done_ele_t * done_ele = done_map_ele_query( done_map, slot_fec_pair, NULL, done_pool );
    if( FD_LIKELY( done_ele ) ) {
      if( FD_LIKELY( fd_fec_samp_matches( done_ele->fec_sample, resolver->seed, shred ) ) ) {
        if( FD_UNLIKELY( (source==FD_FEC_RESOLVER_SHRED_SRC_TURBINE) & (done_ele->post_done_turbine_rem>0L) ) ) {
          /* Turbine has now supplied as many shreds for this set as
             repair contributed, so this is approx. when the set would
             have completed on turbine alone. */
          done_ele->post_done_turbine_rem--;
          if( FD_UNLIKELY( done_ele->post_done_turbine_rem==0 ) ) {
            ulong lag = ((ulong)fd_tickcount() - (ulong)done_ele->complete_ts) & ((1UL<<56)-1UL);
            fd_histf_sample( resolver->completion_lag_hist, lag );
          }
        }
        return FD_FEC_RESOLVER_SHRED_IGNORED;
      }

      equivoc_or_invalid = 1;
    }
    /* There could be 0, 1, or >1 contexts in the treap with this (slot,
       FEC set index).  If there are >1, this sets ctx to an arbitrary
       one, which may or may not have the Merkle root that matches this
       shred.  Regardless, we'll reject it with equivoc_or_invalid. */
    ctx = ctx_treap_ele_query( ctx_treap, slot_fec_pair, ctx_pool );
    if( FD_LIKELY( ctx ) ) equivoc_or_invalid |= ctx->equivoc;
  }


  ulong reedsol_protected_sz = 1115UL + FD_SHRED_DATA_HEADER_SZ - FD_SHRED_SIGNATURE_SZ - FD_SHRED_MERKLE_NODE_SZ*tree_depth
                                      - FD_SHRED_MERKLE_ROOT_SZ*fd_shred_is_chained ( shred_type )
                                      - FD_SHRED_SIGNATURE_SZ  *fd_shred_is_resigned( shred_type); /* In [743, 1139] conservatively*/
  ulong data_merkle_protected_sz   = reedsol_protected_sz + FD_SHRED_MERKLE_ROOT_SZ*fd_shred_is_chained( shred_type );
  ulong parity_merkle_protected_sz = reedsol_protected_sz + FD_SHRED_MERKLE_ROOT_SZ*fd_shred_is_chained( shred_type )
                                                          + FD_SHRED_CODE_HEADER_SZ - FD_ED25519_SIG_SZ;
  ulong merkle_protected_sz  = fd_ulong_if( is_data_shred, data_merkle_protected_sz, parity_merkle_protected_sz );

  fd_bmtree_node_t leaf[1];

  fd_bmtree_hash_leaf( leaf, (uchar const *)shred + sizeof(fd_ed25519_sig_t), merkle_protected_sz, FD_BMTREE_LONG_PREFIX_SZ );


  if( FD_UNLIKELY( is_repair ) ) {
    /* If it's coming from repair, we're willing to do the work to
       compute the Merkle root and lookup the ctx by Merkle root. */
    fd_bmtree_node_t _root[1];
    fd_bmtree_node_t * root = fd_bmtree_from_proof( leaf, shred_idx, _root, (uchar const *)fd_shred_merkle_nodes( shred ),
                                                    tree_depth, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ );

    ctx = ctx_map_ele_query( ctx_map, root, NULL, ctx_pool );
  }

  if( FD_UNLIKELY( !ctx ) ) { /* This is the first shred in the FEC set */

    if( FD_UNLIKELY( resolver->free_list_cnt<=partial_depth ) ) {
      /* Packet loss is really high and we have a lot of in-progress FEC
         sets that we haven't been able to finish.  Evict the context
         with the highest (slot, FEC idx).  This is the one that is the
         farthest away from what we're currently replaying, which means
         we have the longest time to request it via repair if we
         actually need it.  This also handles the case where a leader
         sends some shreds from their slots that are far in the future
         in this epoch. */
      set_ctx_t * victim_ctx = ctx_treap_rev_iter_ele( ctx_treap_rev_iter_init( ctx_treap, ctx_pool ), ctx_pool );

      if( FD_LIKELY( out_spilled ) ) {
        out_spilled->slot         = victim_ctx->slot;
        out_spilled->fec_set_idx  = victim_ctx->fec_set_idx;
        *out_spilled->merkle_root = victim_ctx->root;
      }

      /* Remove from treap and map, then add to free_list */
      ctx_treap_ele_remove   ( ctx_treap, victim_ctx, ctx_pool );
      ctx_map_ele_remove_fast( ctx_map,   victim_ctx, ctx_pool );
      set_release_shreds( resolver, victim_ctx );

      ctx_list_ele_push_tail ( free_list, victim_ctx, ctx_pool );
      resolver->free_list_cnt++;

      FD_MCNT_INC( SHRED, FEC_INCOMPLETE_EVICTED, 1UL );
    }
    /* Now we know |free_list|>partial_depth */

    ctx = ctx_list_ele_pop_head( free_list, ctx_pool );
    resolver->free_list_cnt--;

    /* Now we need to derive the root of the Merkle tree and verify the
       signature to prevent a DOS attack just by sending lots of invalid
       shreds.  If this shred came from repair, we're redoing
       computation, but the code is gross otherwise. */
    fd_bmtree_commit_t * tree;
    tree = fd_bmtree_commit_init( ctx->_footprint, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ, FD_SHRED_MERKLE_LAYER_CNT );
    FD_TEST( tree==ctx->tree );

    fd_bmtree_node_t _root[1] = {0};

    fd_shred_merkle_t const * proof = fd_shred_merkle_nodes( shred );
    int rv = fd_bmtree_commitp_insert_with_proof( tree, shred_idx, leaf, (uchar const *)proof, tree_depth, _root );
    if( FD_UNLIKELY( !rv ) ) {
      ctx_list_ele_push_head( free_list, ctx, ctx_pool );
      resolver->free_list_cnt++;
      FD_MCNT_INC( SHRED, INITIAL_REJECTED, 1UL );
      return FD_FEC_RESOLVER_SHRED_REJECTED;
    }

    if( FD_LIKELY( !resolver->bypass_verify ) ) {
      if( FD_UNLIKELY( FD_ED25519_SUCCESS != fd_ed25519_verifier_verify( resolver->verifier, _root->hash, 32UL, shred->signature, leader_pubkey ) ) ) {
        ctx_list_ele_push_head( free_list, ctx, ctx_pool );
        resolver->free_list_cnt++;
        FD_MCNT_INC( SHRED, INITIAL_REJECTED, 1UL );
        return FD_FEC_RESOLVER_SHRED_REJECTED;
      }
    }

    /* Copy the merkle root into the output arg. */
    if( FD_LIKELY( out_merkle_root ) ) memcpy( out_merkle_root, _root, sizeof(fd_bmtree_node_t) );

    if( FD_UNLIKELY( equivoc_or_invalid ) ) {
      /* It wasn't invalid, so it must be equivoc.  As a reminder, this
         is the case where is_repair==0, we had the (slot, FEC set idx)
         in the done_map, and this shred didn't match the FEC sample. */
      ctx_list_ele_push_head( free_list, ctx, ctx_pool );
      resolver->free_list_cnt++;
      /* We want to record that we've sigverified the shred somewhere so
         that if an attacker sends it to us again, we don't have to
         verify it again.  We do that by inserting it into the done_map
         with force_match. */
      done_ele_t * done = done_map_ele_query( done_map, slot_fec_pair, NULL, done_pool );
      if( FD_LIKELY( done ) ) fd_fec_samp_set_force_match( done->fec_sample );
      else {
        /* This case can't happen right now, but keep it in case some
           code gets added that could evict from the done_map between
           the !is_repair query and here. */
        ensure_done_pool_free( done_pool, done_heap, done_map );

        done = done_pool_ele_acquire( done_pool );

        done->key.slot              = shred->slot;
        done->key.fec_idx           = shred->fec_set_idx;
        done->complete_ts           = 0UL;
        done->post_done_turbine_rem = 0U;
        fd_fec_samp_set_force_match( done->fec_sample );

        done_heap_ele_insert( done_heap, done, done_pool );
        done_map_ele_insert ( done_map,  done, done_pool );
      }

      return FD_FEC_RESOLVER_SHRED_EQUIVOC;
    }
    /* Do we already have something in the treap for the same (slot, FEC
       idx) of this shred?  If so, mark this one and the old one as
       equivocating.  If we have multiple, marking the old one will be a
       no-op, which means we don't care which one query returns. */
    uchar equivoc = 0;
    set_ctx_t * equivoc_ctx = ctx_treap_ele_query( ctx_treap, slot_fec_pair, ctx_pool );
    if( FD_UNLIKELY( equivoc_ctx ) ) {
      equivoc_ctx->equivoc = 1;
      equivoc              = 1;
    }

    /* This seems like a legitimate FEC set, so we populate the rest of
       the fields, then add it to the map and treap. */
    memcpy( ctx->sig, shred->signature, 64UL );
    ctx->slot               = shred->slot;
    ctx->fec_set_idx        = shred->fec_set_idx;
    ctx->data_variant       = fd_uchar_if(  is_data_shred, variant, fd_shred_variant( fd_shred_swap_type( shred_type ), (uchar)tree_depth ) );
    ctx->parity_variant     = fd_uchar_if( !is_data_shred, variant, fd_shred_variant( fd_shred_swap_type( shred_type ), (uchar)tree_depth ) );
    ctx->equivoc            = equivoc;
    ctx->total_rx_shred_cnt = 0UL;
    ctx->root               = *_root;

    /* Reset the FEC set */
    ctx->set->data_shred_rcvd    = 0U;
    ctx->set->parity_shred_rcvd  = 0U;
    ctx->set->turbine_shred_rcvd = 0UL;
    ctx->set->repair_shred_rcvd  = 0UL;

    ctx_map_ele_insert  ( ctx_map,   ctx, ctx_pool );
    ctx_treap_ele_insert( ctx_treap, ctx, ctx_pool );

  } else {
    /* This is not the first shred in the set */

    /* Verify that the shred's slot and fec_set_idx match the context
       established by the first shred. */
    if( FD_UNLIKELY( shred->slot!=ctx->slot || shred->fec_set_idx!=ctx->fec_set_idx ) ) {
      return FD_FEC_RESOLVER_SHRED_REJECTED;
    }

    /* First ensure that all the shreds in the FEC set have consistent
       variants.  They all must have the same tree_depth and the same
       chained/not chained, resigned/not resigned bits. */
    if( FD_UNLIKELY( variant!=fd_uchar_if( is_data_shred, ctx->data_variant, ctx->parity_variant ) ) ) {
      return FD_FEC_RESOLVER_SHRED_REJECTED;
    }

    int matching_root = 1;
    fd_bmtree_node_t _root[1];
    int matching_sig  = fd_memeq( ctx->sig, shred->signature, 64UL );
    if( FD_UNLIKELY( resolver->bypass_verify ) ) {
      *_root = ctx->root;
      matching_sig = 1;
    } else {
      fd_shred_merkle_t const * proof = fd_shred_merkle_nodes( shred );
      int rv = fd_bmtree_commitp_insert_with_proof( ctx->tree, shred_idx, leaf, (uchar const *)proof, tree_depth, _root );
      if( FD_UNLIKELY( !rv ) ) {
        /* This means we've gotten a shred with a different Merkle root
           than ctx.  This can only happen in the Turbine case, because
           otherwise ctx comes from the Merkle-root keyed map.  We need
           to check the signature before we know if it's EQUIVOC or
           REJECTED. */
        fd_bmtree_node_t * root = fd_bmtree_from_proof( leaf, shred_idx, _root, (uchar const *)fd_shred_merkle_nodes( shred ),
                                                        tree_depth, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ );
        (void)root; /* it has to be ==_root.  If it were going to fail,
                       it would have happened earlier. */
        matching_root = 0;
      }
    }

    if( FD_UNLIKELY( !(matching_root & matching_sig ) ) ) {
      /* There are a few things that could be going on here.
         1. A malicious validator could be producing an alternative
            signature for the same Merkle root
         2. A malicious validator could be equivocating (valid
            signature, different Merkle root)
         3. Someone could be sending us a shred from a FEC set the
            leader previously signed, but with a clobbered signature
         4. Someone could be sending us total junk.
         Note: if bypass_verify is true, this branch can't be taken. */
      if( FD_UNLIKELY( FD_ED25519_SUCCESS != fd_ed25519_verifier_verify( resolver->verifier, _root->hash, 32UL, shred->signature, leader_pubkey ) ) ) {
        /* Case 3 or 4, reject it */
        return FD_FEC_RESOLVER_SHRED_REJECTED;
      }
    }

    if( FD_LIKELY( out_merkle_root ) ) *out_merkle_root = *_root;

    if( FD_UNLIKELY( (!matching_root) | equivoc_or_invalid ) ) {
      /* Case 2, or other equivocation. Store it as equivocating and then reject it. */
      done_ele_t * done = done_map_ele_query( done_map, slot_fec_pair, NULL, done_pool );
      if( FD_LIKELY( done ) ) fd_fec_samp_set_force_match( done->fec_sample );
      else {
        ensure_done_pool_free( done_pool, done_heap, done_map );

        done = done_pool_ele_acquire( done_pool );

        done->key.slot              = shred->slot;
        done->key.fec_idx           = shred->fec_set_idx;
        done->complete_ts           = 0UL;
        done->post_done_turbine_rem = 0U;
        fd_fec_samp_set_force_match( done->fec_sample );

        done_heap_ele_insert( done_heap, done, done_pool );
        done_map_ele_insert ( done_map,  done, done_pool );
      }
      return FD_FEC_RESOLVER_SHRED_EQUIVOC;
    }
    /* Otherwise, this must be case 1, which is fine */

    /* Check to make sure this is not a duplicate */
    /* We need to make sure that if repair evicted this set and is
       re-repairing it, we aren't ignoring its shreds, which would keep
       the set from ever completing.  In the old days, we would return
       IGNORED earlier for non-repair shreds, but in order to determine
       if we already have the shred (and so should IGNORE it), we need
       to make sure we have the right ctx, and we don't have a way to
       map shred ctx precisely without deriving the Merkle root, so that
       doesn't make sense anymore. */
    int shred_dup = !!(fd_uint_if( is_data_shred, ctx->set->data_shred_rcvd, ctx->set->parity_shred_rcvd ) & (1U << in_type_idx));

    if( FD_UNLIKELY( shred_dup ) ) {
      *out_shred = is_data_shred ? ctx->set->data_shreds[ in_type_idx ].s : ctx->set->parity_shreds[ in_type_idx ].s;
      return fd_int_if( is_repair, FD_FEC_RESOLVER_SHRED_DUPLICATE, FD_FEC_RESOLVER_SHRED_IGNORED );
    }
  }

  /* At this point, the shred has passed Merkle validation and is new.
     We also know that ctx is a pointer to the set_ctx_t where this
     shred belongs. */

  /* Copy the shred to memory the FEC resolver owns */
  uchar * dst = slot_acquire( resolver, ctx, fd_ulong_if( is_data_shred, in_type_idx, FD_FEC_SHRED_CNT+in_type_idx ) );
  fd_memcpy( dst, shred, fd_shred_sz( shred ) );

  /* Resigned shreds are relayed with a zero retransmitter signature:
     nothing verifies it (verify_retransmitter_signature never activated
     and is superseded by Alpenglow) */
  if( FD_UNLIKELY( fd_shred_is_resigned( shred_type ) ) ) {
    memset( dst + fd_shred_retransmitter_sig_off( (fd_shred_t *)dst ), 0, 64UL );
  }

  ctx->set->data_shred_rcvd   |= (uint)(!!is_data_shred)<<in_type_idx;
  ctx->set->parity_shred_rcvd |= (uint)( !is_data_shred)<<in_type_idx;
  ulong shred_bit = 1UL<<shred_idx;
  if( source==FD_FEC_RESOLVER_SHRED_SRC_TURBINE ) ctx->set->turbine_shred_rcvd |= shred_bit;
  else                                            ctx->set->repair_shred_rcvd  |= shred_bit;
  ctx->total_rx_shred_cnt++;

  /* Do we have enough to begin reconstruction? */
  if( FD_LIKELY( ctx->total_rx_shred_cnt < FD_FEC_SHRED_CNT ) ) {
    *out_shred = (fd_shred_t const *)dst;
    return FD_FEC_RESOLVER_SHRED_OKAY;
  }

  /* At this point, the FEC set is either valid or permanently invalid,
     so we can consider it done either way. */

  done_ele_t * done = NULL;

  /* If it's already in the done map, we don't need to re-insert it.
     It's not very clear what we should do if it's for a different FEC
     set, but this can only happen the second insert was a repair shred,
     and in that case, it gets bypassed anyway, so it doesn't really
     matter.  We'll just keep the existing value in that case. */
  slot_fec_pair_t done_key[1] = {{ .slot = ctx->slot, .fec_idx = ctx->fec_set_idx }};
  if( FD_LIKELY( !done_map_ele_query( done_map, done_key, NULL, done_pool ) ) ) {
    ensure_done_pool_free( done_pool, done_heap, done_map );

    done = done_pool_ele_acquire( done_pool );

    done->key.slot              = ctx->slot;
    done->key.fec_idx           = ctx->fec_set_idx;
    done->complete_ts           = (ulong)fd_tickcount() & ((1UL<<56)-1UL);
    done->post_done_turbine_rem = (uchar)fd_ulong_popcnt( ctx->set->repair_shred_rcvd );

    if( FD_LIKELY( !!ctx->set->repair_shred_rcvd ) ) {
      FD_MCNT_INC( SHRED, REPAIR_COMPLETION_ASSISTED, 1UL );
    }
    /* We need to finish the reedsol_recover and inserting all the
       missing shreds into the tree before we can properly
       derive this, so for now, we'll set it as force match.  If we hit
       one of the FEC_FATAL_REJECTED cases below, which is extremely
       rare, we'll end up rejecting all Turbine shreds for this (slot,
       FEC set idx).  That's not ideal, but the block is going to get
       skipped unless the leader equivocates. */
    fd_fec_samp_set_force_match( done->fec_sample );

    done_heap_ele_insert( done_heap, done, done_pool );
    done_map_ele_insert ( done_map,  done, done_pool );
  }


  ctx_map_ele_remove_fast( ctx_map,   ctx, ctx_pool );
  ctx_treap_ele_remove   ( ctx_treap, ctx, ctx_pool );
  /* At this point, ctx is not in any of the data structures, so we need
     to be sure to add it to one of the lists before exiting. */

  fd_fec_view_t      * set  = ctx->set;
  fd_bmtree_commit_t * tree = ctx->tree;

  /* Recovered shreds take the remaining slab slots */
  for( ulong i=0UL; i<2UL*FD_FEC_SHRED_CNT; i++ ) if( !(ctx->held&(1UL<<i)) ) slot_acquire( resolver, ctx, i );

  reedsol = fd_reedsol_recover_init( (void*)reedsol, reedsol_protected_sz );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    uchar * rs_payload = set->data_shreds[ i ].b + sizeof(fd_ed25519_sig_t);
    if( set->data_shred_rcvd&(1U<<i) ) fd_reedsol_recover_add_rcvd_shred  ( reedsol, 1, rs_payload );
    else                               fd_reedsol_recover_add_erased_shred( reedsol, 1, rs_payload );
  }
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    uchar * rs_payload = set->parity_shreds[ i ].b + FD_SHRED_CODE_HEADER_SZ;
    if( set->parity_shred_rcvd&(1U<<i) ) fd_reedsol_recover_add_rcvd_shred  ( reedsol, 0, rs_payload );
    else                                 fd_reedsol_recover_add_erased_shred( reedsol, 0, rs_payload );
  }

  if( FD_UNLIKELY( FD_REEDSOL_SUCCESS != fd_reedsol_recover_fini( reedsol ) ) ) {
    /* Exactly FD_FEC_SHRED_CNT shreds are present.  Any such subset
       defines a codeword, so recovery cannot detect an inconsistent
       FEC set here.  A malicious leader's inconsistent shreds are caught
       by checking the recovered shreds against the signed Merkle root
       below. */
    set_release_shreds( resolver, ctx );
    ctx_list_ele_push_tail( free_list, ctx, ctx_pool );
    resolver->free_list_cnt++;
    FD_MCNT_INC( SHRED, FEC_FATAL_REJECTED, 1UL );
    return FD_FEC_RESOLVER_SHRED_REJECTED;
  }

  uchar const * chained_root = fd_ptr_if( fd_shred_is_chained( shred_type ), (uchar *)shred+fd_shred_chain_off( variant ), NULL );

  /* Populate the recovered shreds' headers and hash their leaves in
     sha256 batches.  As in the shredder, the leaf prefix sits in the
     unwritten signature tail; the signature is copied in afterwards. */
  ulong const prefix_off = sizeof(fd_ed25519_sig_t)-FD_BMTREE_LONG_PREFIX_SZ;
  fd_bmtree_node_t leaves[ 2UL*FD_FEC_SHRED_CNT ];
  uchar batch_mem[ FD_SHA256_BATCH_FOOTPRINT ] __attribute__((aligned(FD_SHA256_BATCH_ALIGN)));
  fd_sha256_batch_t * batch = fd_sha256_batch_init( batch_mem );

  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    if( !(set->data_shred_rcvd&(1U<<i)) ) {
      if( FD_LIKELY( fd_shred_is_chained( shred_type ) ) ) {
        fd_memcpy( set->data_shreds[i].b+fd_shred_chain_off( ctx->data_variant ), chained_root, FD_SHRED_MERKLE_ROOT_SZ );
      }
      if( FD_LIKELY( !resolver->bypass_verify ) ) {
        fd_memcpy( set->data_shreds[i].b+prefix_off, fd_bmtree_leaf_prefix, FD_BMTREE_LONG_PREFIX_SZ );
        fd_sha256_batch_add( batch, set->data_shreds[i].b+prefix_off, data_merkle_protected_sz+FD_BMTREE_LONG_PREFIX_SZ, leaves[ i ].hash );
      }
    }
  }

  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    if( !(set->parity_shred_rcvd&(1U<<i)) ) {
      fd_shred_t * p_shred = set->parity_shreds[i].s; /* We can't parse because we haven't populated the header */
      p_shred->variant       = ctx->parity_variant;
      p_shred->slot          = shred->slot;
      p_shred->idx           = (uint)(i + ctx->fec_set_idx);
      p_shred->version       = shred->version;
      p_shred->fec_set_idx   = (uint)ctx->fec_set_idx;
      p_shred->code.data_cnt = (ushort)FD_FEC_SHRED_CNT;
      p_shred->code.code_cnt = (ushort)FD_FEC_SHRED_CNT;
      p_shred->code.idx      = (ushort)i;

      if( FD_LIKELY( fd_shred_is_chained( shred_type ) ) ) {
        fd_memcpy( set->parity_shreds[i].b+fd_shred_chain_off( ctx->parity_variant ), chained_root, FD_SHRED_MERKLE_ROOT_SZ );
      }
      if( FD_LIKELY( !resolver->bypass_verify ) ) {
        fd_memcpy( set->parity_shreds[i].b+prefix_off, fd_bmtree_leaf_prefix, FD_BMTREE_LONG_PREFIX_SZ );
        fd_sha256_batch_add( batch, set->parity_shreds[i].b+prefix_off, parity_merkle_protected_sz+FD_BMTREE_LONG_PREFIX_SZ, leaves[ FD_FEC_SHRED_CNT+i ].hash );
      }
    }
  }
  fd_sha256_batch_fini( batch );

  /* Copy the signatures in, then insert the leaves in the same order */
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    if( !(set->data_shred_rcvd&(1U<<i)) ) {
      fd_memcpy( set->data_shreds[i].b, shred, sizeof(fd_ed25519_sig_t) );
      if( FD_LIKELY( !resolver->bypass_verify ) ) {
        if( FD_UNLIKELY( !fd_bmtree_commitp_insert_with_proof( tree, i, leaves+i, NULL, 0, NULL ) ) ) {
          set_release_shreds( resolver, ctx );
          ctx_list_ele_push_tail( free_list, ctx, ctx_pool );
          resolver->free_list_cnt++;
          FD_MCNT_INC( SHRED, FEC_FATAL_REJECTED, 1UL );
          return FD_FEC_RESOLVER_SHRED_REJECTED;
        }
      }
    }
  }

  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    if( !(set->parity_shred_rcvd&(1U<<i)) ) {
      fd_memcpy( set->parity_shreds[i].s->signature, shred->signature, sizeof(fd_ed25519_sig_t) );
      if( FD_LIKELY( !resolver->bypass_verify ) ) {
        if( FD_UNLIKELY( !fd_bmtree_commitp_insert_with_proof( tree, FD_FEC_SHRED_CNT + i, leaves+FD_FEC_SHRED_CNT+i, NULL, 0, NULL ) ) ) {
          set_release_shreds( resolver, ctx );
          ctx_list_ele_push_tail( free_list, ctx, ctx_pool );
          resolver->free_list_cnt++;
          FD_MCNT_INC( SHRED, FEC_FATAL_REJECTED, 1UL );
          return FD_FEC_RESOLVER_SHRED_REJECTED;
        }
      }
    }
  }

  /* Check that the whole Merkle tree is consistent. */
  if( FD_UNLIKELY( !resolver->bypass_verify && !fd_bmtree_commitp_fini( tree, FD_FEC_SHRED_CNT + FD_FEC_SHRED_CNT ) ) ) {
    set_release_shreds( resolver, ctx );
    ctx_list_ele_push_tail( free_list, ctx, ctx_pool );
    resolver->free_list_cnt++;
    FD_MCNT_INC( SHRED, FEC_FATAL_REJECTED, 1UL );
    return FD_FEC_RESOLVER_SHRED_REJECTED;
  }

  /* We now have fully populated the bmtree, so we can derive the
     fec_sample. */
  if( FD_LIKELY( done && !resolver->bypass_verify ) ) fd_fec_samp_derive( done->fec_sample, resolver->seed, ctx->slot, ctx->fec_set_idx, ctx->sig, &ctx->root, tree );

  /* Check that all the fields that are supposed to be consistent across
     an FEC set actually are. */
  fd_shred_t const * base_data_shred   = fd_shred_parse( set->data_shreds  [ 0 ].b, FD_SHRED_MIN_SZ, max_shred_idx );
  fd_shred_t const * base_parity_shred = fd_shred_parse( set->parity_shreds[ 0 ].b, FD_SHRED_MAX_SZ, max_shred_idx );
  int reject = (!base_data_shred) | (!base_parity_shred);

  /* Check idx of base shreds */
  reject = reject || ((base_data_shred->idx!=ctx->fec_set_idx) | (base_parity_shred->idx!=ctx->fec_set_idx) |
                      (base_data_shred->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE));

  for( ulong i=1UL; (!reject) & (i<FD_FEC_SHRED_CNT); i++ ) {
    /* Technically, we only need to re-parse the ones we recovered with
       Reedsol, but parsing is pretty cheap and the rest of the
       validation we need to do on all of them. */
    fd_shred_t const * parsed = fd_shred_parse( set->data_shreds[ i ].b, FD_SHRED_MIN_SZ, max_shred_idx );
    if( FD_UNLIKELY( !parsed ) ) { reject = 1; break; }
    reject |= parsed->variant         != base_data_shred->variant;
    reject |= parsed->slot            != base_data_shred->slot;
    reject |= parsed->version         != base_data_shred->version;
    reject |= parsed->fec_set_idx     != base_data_shred->fec_set_idx;
    reject |= parsed->data.parent_off != base_data_shred->data.parent_off;
    reject |= parsed->idx             != (uint)(ctx->fec_set_idx+i);
    reject |= (i!=FD_FEC_SHRED_CNT-1UL) && (parsed->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE);

    reject |= fd_shred_is_chained( fd_shred_type( parsed->variant ) ) &&
                !fd_memeq( (uchar *)parsed         +fd_shred_chain_off( parsed->variant          ),
                           (uchar *)base_data_shred+fd_shred_chain_off( base_data_shred->variant ), FD_SHRED_MERKLE_ROOT_SZ );
  }

  for( ulong i=0UL; (!reject) & (i<FD_FEC_SHRED_CNT); i++ ) {
    fd_shred_t const * parsed = fd_shred_parse( set->parity_shreds[ i ].b, FD_SHRED_MAX_SZ, max_shred_idx );
    if( FD_UNLIKELY( !parsed ) ) { reject = 1; break; }
    reject |= fd_shred_type( parsed->variant )       != fd_shred_swap_type( fd_shred_type( base_data_shred->variant ) );
    reject |= fd_shred_merkle_cnt( parsed->variant ) != fd_shred_merkle_cnt( base_data_shred->variant );
    reject |= parsed->slot                           != base_data_shred->slot;
    reject |= parsed->version                        != base_data_shred->version;
    reject |= parsed->fec_set_idx                    != base_data_shred->fec_set_idx;
    reject |= parsed->idx                            != (uint)(ctx->fec_set_idx+i);
    reject |= parsed->code.data_cnt                  != base_parity_shred->code.data_cnt;
    reject |= parsed->code.code_cnt                  != base_parity_shred->code.code_cnt;
    reject |= parsed->code.idx                       != (ushort)i;

    reject |= fd_shred_is_chained( fd_shred_type( parsed->variant ) ) &&
                !fd_memeq( (uchar *)parsed         +fd_shred_chain_off( parsed->variant          ),
                           (uchar *)base_data_shred+fd_shred_chain_off( base_data_shred->variant ), FD_SHRED_MERKLE_ROOT_SZ );
  }

  /* SIMD-0504: once a data shred is not filled to capacity, all
     following data shreds must be empty and the last data shred must
     have the batch complete flag.  A data shred's capacity ends where
     its chained Merkle root begins.
     https://github.com/anza-xyz/agave/blob/v4.5.0-rc.0/ledger/src/shred/merkle.rs#L720-L738 */
  if( FD_LIKELY( !reject ) ) {
    ulong full_sz = fd_shred_chain_off( ctx->data_variant );
    int   partial;
#if FD_HAS_AVX512
    /* Gather the 32 size fields (one 32-bit load per shred, low 16 bits
       are the size) into a bit mask of full shreds and a bit mask of
       empty shreds.  Data shreds are scattered over the slab, so the
       size fields are gathered through the view's shred pointers. */
    FD_STATIC_ASSERT( FD_FEC_SHRED_CNT==32UL, simd );
    FD_STATIC_ASSERT( sizeof(set->data_shreds[ 0 ])==sizeof(ulong), simd );
    wwv_t const   off   = wwv_bcast( offsetof( fd_shred_t, data.size ) );
    __m256i const sz0   = _mm512_i64gather_epi32( wwv_add( wwv_ldu( set->data_shreds      ), off ), NULL, 1 );
    __m256i const sz1   = _mm512_i64gather_epi32( wwv_add( wwv_ldu( set->data_shreds+ 8UL ), off ), NULL, 1 );
    __m256i const sz2   = _mm512_i64gather_epi32( wwv_add( wwv_ldu( set->data_shreds+16UL ), off ), NULL, 1 );
    __m256i const sz3   = _mm512_i64gather_epi32( wwv_add( wwv_ldu( set->data_shreds+24UL ), off ), NULL, 1 );
    wwu_t const   lo16  = wwu_bcast( 0xFFFFU );
    wwu_t const   sz_a  = wwu_and( _mm512_inserti64x4( _mm512_castsi256_si512( sz0 ), sz1, 1 ), lo16 );
    wwu_t const   sz_b  = wwu_and( _mm512_inserti64x4( _mm512_castsi256_si512( sz2 ), sz3, 1 ), lo16 );
    wwu_t const   full  = wwu_bcast( full_sz                 );
    wwu_t const   empty = wwu_bcast( FD_SHRED_DATA_HEADER_SZ );
    uint full_m  = (uint)wwu_eq( sz_a, full  ) | ((uint)wwu_eq( sz_b, full  )<<16);
    uint empty_m = (uint)wwu_eq( sz_a, empty ) | ((uint)wwu_eq( sz_b, empty )<<16);
    /* after: shreds strictly after the first non-full one (0 if all are
       full) */
    uint not_full = ~full_m;
    uint after    = ~(not_full ^ (not_full-1U));
    partial  = not_full!=0U;
    reject  |= (after & ~empty_m)!=0U;
#else
    partial = 0;
    for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
      ulong data_sz = set->data_shreds[ i ].s->data.size;
      reject  |= partial & (data_sz!=FD_SHRED_DATA_HEADER_SZ);
      partial |= data_sz!=full_sz;
    }
#endif
    reject |= partial & !(set->data_shreds[ FD_FEC_SHRED_CNT-1UL ].s->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE);
  }

  if( FD_UNLIKELY( reject ) ) {
    set_release_shreds( resolver, ctx );
    ctx_list_ele_push_tail( free_list, ctx, ctx_pool );
    resolver->free_list_cnt++;
    FD_MCNT_INC( SHRED, FEC_FATAL_REJECTED, 1UL );
    return FD_FEC_RESOLVER_SHRED_REJECTED;
  }


  /* Populate missing Merkle proofs */
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++   ) if( !( set->data_shred_rcvd&(1U<<i) ) )
    fd_bmtree_get_proof( tree, set->data_shreds[i].b   + fd_shred_merkle_off( set->data_shreds[i].s   ), i );

  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) if( !( set->parity_shred_rcvd&(1U<<i) ) )
    fd_bmtree_get_proof( tree, set->parity_shreds[i].b + fd_shred_merkle_off( set->parity_shreds[i].s ), FD_FEC_SHRED_CNT+i );

  /* Zero retransmitter signature on the recovered shreds too */
  if( FD_UNLIKELY( fd_shred_is_resigned( shred_type ) ) ) {
    for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++   ) if( !( set->data_shred_rcvd&(1U<<i) ) )
      memset( set->data_shreds[i].b   + fd_shred_retransmitter_sig_off( set->data_shreds[i].s   ), 0, 64UL );

    for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) if( !( set->parity_shred_rcvd&(1U<<i) ) )
      memset( set->parity_shreds[i].b + fd_shred_retransmitter_sig_off( set->parity_shreds[i].s ), 0, 64UL );
  }

  /* Finally... A valid FEC set.  Forward it along. */
  ctx_list_ele_push_tail( complete_list, ctx, ctx_pool );
  set_ctx_t * retired = ctx_list_ele_pop_head( complete_list, ctx_pool );
  set_release_shreds( resolver, retired );
  ctx_list_ele_push_tail( free_list, retired, ctx_pool );
  resolver->free_list_cnt++;

  *out_fec_set = set;
  *out_shred   = (fd_shred_t const *)dst;

  return FD_FEC_RESOLVER_SHRED_COMPLETES;
}


void * fd_fec_resolver_leave( fd_fec_resolver_t * resolver ) {
  fd_ed25519_verifier_leave( resolver->verifier );
  done_heap_leave       ( resolver->done_heap     );
  ctx_list_leave        ( resolver->complete_list );
  ctx_list_leave        ( resolver->free_list     );
  ctx_treap_leave       ( resolver->ctx_treap     );
  done_map_leave        ( resolver->done_map      );
  done_pool_leave       ( resolver->done_pool     );
  ctx_map_leave         ( resolver->ctx_map       );

  return (void *)resolver;
}

void * fd_fec_resolver_delete( void * shmem ) {
  fd_fec_resolver_t * resolver = (fd_fec_resolver_t *)shmem;
  ulong depth          = resolver->depth;
  ulong partial_depth  = resolver->partial_depth;
  ulong complete_depth = resolver->complete_depth;
  ulong done_depth     = resolver->done_depth;

  ulong depth_sum      = depth + partial_depth + complete_depth;
  ulong ctx_chain_cnt  = ctx_map_chain_cnt_est ( depth      );
  ulong done_chain_cnt = done_map_chain_cnt_est( done_depth );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  /*     self      */  FD_SCRATCH_ALLOC_APPEND( l, FD_FEC_RESOLVER_ALIGN,    sizeof(fd_fec_resolver_t)                           );
  /*     _ctx_pool */  FD_SCRATCH_ALLOC_APPEND( l, alignof(set_ctx_t),       sizeof(set_ctx_t)*depth_sum                         );
  void * _ctx_map    = FD_SCRATCH_ALLOC_APPEND( l, ctx_map_align(),          ctx_map_footprint  ( ctx_chain_cnt  )               );
  void * _done_pool  = FD_SCRATCH_ALLOC_APPEND( l, done_pool_align(),        done_pool_footprint( done_depth     )               );
  void * _done_map   = FD_SCRATCH_ALLOC_APPEND( l, done_map_align(),         done_map_footprint ( done_chain_cnt )               );
  void * _verifier   = FD_SCRATCH_ALLOC_APPEND( l, fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( ED25519_CACHE_ENT_CNT ) );
  FD_SCRATCH_ALLOC_FINI( l, FD_FEC_RESOLVER_ALIGN );

  fd_ed25519_verifier_delete( _verifier );
  done_heap_delete       ( resolver->done_heap     );
  done_map_delete        ( _done_map               );
  done_pool_delete       ( _done_pool              );
  ctx_list_delete        ( resolver->complete_list );
  ctx_list_delete        ( resolver->free_list     );
  ctx_treap_delete       ( resolver->ctx_treap     );
  ctx_map_delete         ( _ctx_map                );

  return shmem;
}
