#include "fd_accdb_cache.h"

#include "../../util/bits/fd_bits.h"
#include "../../util/log/fd_log.h"

int
fd_accdb_cache_class_cnt( ulong   cache_footprint,
                          ulong   acquire_acct_max,
                          ulong * class_cnt ) {
  /* Estimated max account population per class on mainnet.  Based on a
     full mainnet snapshot (1.118B accounts, 363.7 GiB, slot 393863972)
     with ~20% headroom. */

  static const ulong pop_max_raw[ FD_ACCDB_CACHE_CLASS_CNT ] = {
     215000000UL,  /* class 0: ~16% of accounts   */
    1041000000UL,  /* class 1: ~77.6% of accounts */
      76000000UL,  /* class 2: ~5.6%              */
       8000000UL,  /* class 3: ~0.6%              */
       4000000UL,  /* class 4: ~0.3%              */
        461000UL,  /* class 5: ~0.03%             */
        244000UL,  /* class 6: ~0.02%             */
          5000UL,  /* class 7: ~0.0003%           */
  };

  /* Hard per-class ceiling: cidx packs only FD_ACCDB_CACHE_LINE_BITS
     bits of line index, so a class with more than
     FD_ACCDB_CACHE_LINE_MAX slots would let two distinct lines pack to
     the same cidx and silently alias on read.  Clamp pop_max[c] to that
     representable bound before any phase of the allocator consults it.  */
  ulong pop_max[ FD_ACCDB_CACHE_CLASS_CNT ];
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    pop_max[c] = fd_ulong_min( pop_max_raw[c], FD_ACCDB_CACHE_LINE_MAX );
  }

  /* Access density weights: total_accesses / slot_size from empirical
     mainnet replay (1000-slot sample at slot 406546575), adjusted for
     64-byte header offset when mapping data_sz to stored_sz cache
     classes.  Higher weight means more cache hits per byte of cache
     spent.  Classes 6, 7 are floored to 1. */

  static const ulong density[ FD_ACCDB_CACHE_CLASS_CNT ] = {
       25UL,  /* class 0 */
       20UL,  /* class 1 */
       12UL,  /* class 2 */
        7UL,  /* class 3 */
        6UL,  /* class 4 */
        3UL,  /* class 5 */
        1UL,  /* class 6 */
        1UL,  /* class 7 */
  };

  /* Per-class working-set targets (slot counts).  Derived from p99 of
     the distinct-pubkey-per-class working set measured over a 32-slot
     sliding window on the same 1000-slot mainnet sample, with ~25-50%
     headroom so allocations cover the typical hot set without wasting
     budget on classes whose live working set is tiny.

     These are floors used by Phase 2: each class is topped up to
     ws_target[c] above the Phase 1 base reservation, before
     density-based distribution.  Phase 3 then distributes any remaining
     budget by density. */

  static const ulong ws_target[ FD_ACCDB_CACHE_CLASS_CNT ] = {
    16384UL,  /* class 0: p99 ~13.4K, ample headroom (small slots) */
    13000UL,  /* class 1: p99 ~10.4K */
     4096UL,  /* class 2: p99  ~3.2K */
     3072UL,  /* class 3: p99  ~2.0K, was undersized at 1.3K */
     1800UL,  /* class 4: p99  ~1.0K, needs headroom for pre-evict to keep up */
      512UL,  /* class 5: p99    ~66, was wastefully sized at 1.3K */
      704UL,  /* class 6: p99   ~212 */
      544UL,  /* class 7: p99   ~179; staging covered by the class minimum */
  };

  ulong slot_sz_sum = ( fd_accdb_cache_slot_sz[ 0UL ] +
                        fd_accdb_cache_slot_sz[ 1UL ] +
                        fd_accdb_cache_slot_sz[ 2UL ] +
                        fd_accdb_cache_slot_sz[ 3UL ] +
                        fd_accdb_cache_slot_sz[ 4UL ] +
                        fd_accdb_cache_slot_sz[ 5UL ] +
                        fd_accdb_cache_slot_sz[ 6UL ] +
                        fd_accdb_cache_slot_sz[ 7UL ] );

  /* acquire_acct_max is a runtime parameter; guard the Phase-1 cost
     multiplication against overflow before it wraps and makes the
     "budget too small" check below misbehave (a wrapped small value
     would pass the check and yield bogus class counts).

     We use (3UL*slot_sz_sum) here because the largest size class can
     get up to 3 x acquire_acct_max slots (for staging). */
  if( FD_UNLIKELY( acquire_acct_max>ULONG_MAX/(3UL*slot_sz_sum) ) ) {
    FD_LOG_WARNING(( "acquire_acct_max %lu too large (overflows minimum cost)", acquire_acct_max ));
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) class_cnt[ c ] = 0UL;
    return 0;
  }

  ulong minimum_cost = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    minimum_cost += fd_accdb_cache_class_min_reserved( acquire_acct_max, c ) * fd_accdb_cache_slot_sz[c];
  }

  if( FD_UNLIKELY( cache_footprint<minimum_cost ) ) {
    /* Budget too small to meet minimum requirement.  Return 0 to
       indicate failure. */
    FD_LOG_WARNING(( "cache_footprint must be at least %lu GiB to meet minimum requirements", (minimum_cost+(1UL<<30UL)-1)/(1UL<<30UL) ));
    FD_LOG_WARNING(( "%lu<%lu", cache_footprint, minimum_cost ));
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) class_cnt[ c ] = 0UL;
    return 0;
  }

  /* Phase 1: Reserve each class's minimum off the top.  This
     guarantees the worst-case batch (96 accounts per transaction,
     tripled to cover staging and programdata, multiplied by max
     simultaneous transactions) can execute fully in memory.  Each
     referenced account reserves one slot in its own class, one
     staging slot, and one slot for its programdata account, which may
     land in any class.  Worst case all referenced accounts, staging
     slots and programdata accounts land in the same class. */

  ulong remaining = cache_footprint;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    class_cnt[c] = fd_accdb_cache_class_min_reserved( acquire_acct_max, c );
    remaining   -= class_cnt[c] * fd_accdb_cache_slot_sz[c];
  }

  /* Phase 2: Reserve up to ws_target[c] slots per class as a floor.
     Phase 1 already gave each class its minimum slots; here we top up
     to ws_target[c] (or as much as remaining budget allows).  This
     keeps tiny working sets (128K/1M/10M classes) from being
     over-allocated and frees budget for hotter classes (8K, 2K) in
     Phase 3. */

  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    if( ws_target[c]<=class_cnt[c] ) continue;
    ulong want = ws_target[c] - class_cnt[c];
    want = fd_ulong_min( want, pop_max[c]>class_cnt[c] ? pop_max[c]-class_cnt[c] : 0UL );
    ulong cost = want * fd_accdb_cache_slot_sz[c];
    if( FD_UNLIKELY( cost>remaining ) ) {
      class_cnt[c] += remaining / fd_accdb_cache_slot_sz[c];
      remaining     = 0UL;
    } else {
      class_cnt[c] += want;
      remaining    -= cost;
    }
  }

  /* Phase 3: Iteratively allocate remaining budget proportional
     to access density.  When a class exceeds its population cap,
     freeze it and redistribute surplus to uncapped classes. */

  int capped[ FD_ACCDB_CACHE_CLASS_CNT ];
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) capped[c] = 0;

  for( ulong iter=0UL; iter<FD_ACCDB_CACHE_CLASS_CNT && remaining; iter++ ) {
    ulong total_w = 0UL;
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ )
      if( !capped[c] ) total_w += density[c];
    if( FD_UNLIKELY( !total_w ) ) break;

    int any_capped = 0;
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
      if( capped[c] ) continue;
      ulong budget = remaining * density[c] / total_w;
      ulong extra  = budget / fd_accdb_cache_slot_sz[c];
      if( class_cnt[c]+extra >= pop_max[c] ) {
        ulong added  = pop_max[c] - class_cnt[c];
        class_cnt[c] = pop_max[c];
        remaining   -= added * fd_accdb_cache_slot_sz[c];
        capped[c]    = 1;
        any_capped   = 1;
      }
    }

    if( !any_capped ) {
      /* No caps hit.  Final proportional allocation. */
      total_w = 0UL;
      for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ )
        if( !capped[c] ) total_w += density[c];
      if( FD_UNLIKELY( !total_w ) ) break;
      for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
        if( capped[c] ) continue;
        ulong budget = remaining * density[c] / total_w;
        class_cnt[c] += budget / fd_accdb_cache_slot_sz[c];
      }
      break;
    }
  }

  /* Phase 4: If all classes hit their population caps, there may
     still be remaining budget.  The accounts database can grow at
     runtime, so distribute excess uncapped, proportional to
     density.  This ensures we always use the full cache budget
     the operator gave us, up to the per-class cidx ceiling
     (FD_ACCDB_CACHE_LINE_MAX, enforced via the capped[] array). */

  remaining = cache_footprint;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ )
    remaining -= class_cnt[c] * fd_accdb_cache_slot_sz[c];

  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) capped[c] = class_cnt[c]>=FD_ACCDB_CACHE_LINE_MAX;

  for( ulong iter=0UL; iter<FD_ACCDB_CACHE_CLASS_CNT && remaining; iter++ ) {
    ulong total_w = 0UL;
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
      if( !capped[c] ) total_w += density[c];
    }
    if( FD_UNLIKELY( !total_w ) ) break;

    int any_capped = 0;
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
      if( capped[c] ) continue;
      ulong budget = remaining * density[c] / total_w;
      ulong extra  = budget / fd_accdb_cache_slot_sz[c];
      if( class_cnt[c]+extra >= FD_ACCDB_CACHE_LINE_MAX ) {
        ulong added  = FD_ACCDB_CACHE_LINE_MAX - class_cnt[c];
        class_cnt[c] = FD_ACCDB_CACHE_LINE_MAX;
        remaining   -= added * fd_accdb_cache_slot_sz[c];
        capped[c]    = 1;
        any_capped   = 1;
      }
    }

    if( !any_capped ) {
      total_w = 0UL;
      for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
        if( !capped[c] ) total_w += density[c];
      }
      if( FD_UNLIKELY( !total_w ) ) break;
      for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
        if( capped[c] ) continue;
        ulong budget = remaining * density[c] / total_w;
        ulong extra  = budget / fd_accdb_cache_slot_sz[c];
        extra        = fd_ulong_min( extra, FD_ACCDB_CACHE_LINE_MAX - class_cnt[c] );
        class_cnt[c] += extra;
        remaining    -= extra * fd_accdb_cache_slot_sz[c];
      }
      break;
    }
  }

  /* Spend any per-class integer-division truncation slack left after
     Phase 4.  Walk uncapped classes in descending density order and
     add as many slots as fit, capped at FD_ACCDB_CACHE_LINE_MAX.  This
     converges in at most one pass per class because each iteration
     either fills the class to LINE_MAX or drains remaining below
     slot_sz[c]. */
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT && remaining; c++ ) {
    if( class_cnt[c]>=FD_ACCDB_CACHE_LINE_MAX ) continue;
    ulong room  = FD_ACCDB_CACHE_LINE_MAX - class_cnt[c];
    ulong extra = fd_ulong_min( room, remaining / fd_accdb_cache_slot_sz[c] );
    class_cnt[c] += extra;
    remaining    -= extra * fd_accdb_cache_slot_sz[c];
  }

  /* Past FD_ACCDB_CACHE_LINE_MAX*slot_sz[c] (~6 TiB) the index space is
     fully saturated and any further budget is unspendable on cache
     lines.  Warn the operator so they can size down. */
  ulong unspent = cache_footprint;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ )
    unspent -= class_cnt[c] * fd_accdb_cache_slot_sz[c];
  if( FD_UNLIKELY( unspent >= fd_accdb_cache_slot_sz[ 0UL ] ) ) {
    FD_LOG_WARNING(( "cache_footprint exceeds per-class index space; %lu GiB will be unused (raise FD_ACCDB_CACHE_LINE_BITS to use more)",
                     (unspent+(1UL<<30UL)-1UL)/(1UL<<30UL) ));
  }

  return 1;
}

ulong
fd_accdb_cache_class( ulong data_sz ) {
  if( FD_LIKELY( data_sz<=128UL ) ) return 0UL;
  else if( FD_LIKELY( data_sz<=512UL ) ) return 1UL;
  else if( FD_LIKELY( data_sz<=2048UL ) ) return 2UL;
  else if( FD_LIKELY( data_sz<=8192UL ) ) return 3UL;
  else if( FD_LIKELY( data_sz<=32768UL ) ) return 4UL;
  else if( FD_LIKELY( data_sz<=131072UL ) ) return 5UL;
  else if( FD_LIKELY( data_sz<=1048576UL ) ) return 6UL;
  return 7UL;
}
