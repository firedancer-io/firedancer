#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_loc_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_loc_h

/* fd_accdb_loc is the location table (L): one 8 byte slot per rooted
   account.  L is the authority for the rooted state; the in-memory
   index (R, acc_map/acc_pool) holds every unrooted version and caches
   accmetas of rooted ones.  L answers "absent" with no I/O and
   otherwise names the accounts.db offset of the account's record,
   whose self-describing header (pubkey, size, generation, lamports,
   owner) rebuilds the accmeta.  accounts.db offsets are unique, so
   (tag, off) identifies a slot exactly.  See accdb_lowmem_2_plan.md.

   Layout.  bkt_cnt buckets of 128 bytes (an adjacent line pair): an
   overflow count and 15 slots.  A key has two candidate buckets b0 and
   b1 (two-choice hashing) and goes into the emptier.  If both are
   full, it walks forward from b0 (b0+1, b0+2, ... mod bkt_cnt) to the
   first other bucket with a free slot, raising the overflow count of
   every bucket it passes ([b0,landing)).  A slot is walked iff its
   bucket is neither of its key's two (a walk never lands in b0 or b1),
   so freeing it knows which counts to lower.  A lookup scans b0 and
   b1, then walks from b0 while the count of the bucket it is at is
   nonzero.  Under any amount of churn
   over 99% of keys sit in b0 or b1 and nearly every walk is empty.
   No key moves once inserted, so a lookup never misses a key that was
   present for the whole lookup, and a slot's address is stable.

   Slot word (ulong):

     bits 63..47  tag     17 hash bits, never 0
     bit  46      alt     the slot is in its key's b1
     bit  45      busy    a promote owns the slot
     bit  44      dirty   the rooted version's bytes are only in a cache
                          line (not written back): off holds the line's
                          cidx instead of a record offset
     bits 43..0   off     accounts.db byte offset of the record (16 TiB)

     FREE     0
     LIVE     busy and dirty clear
     BUSY     busy set, tag/alt/off of the LIVE word it replaced
     DIRTY    dirty set, off = cidx of the line holding the bytes

   The tag comes from the hash's low bits, the buckets from its high
   bits (fastrange), so tags are independent of placement.  alt keeps
   b0's and b1's tag spaces apart: an absent key meets ~30 slots, half
   of them on the wrong alt, so it finds a false candidate with
   probability ~15/2^17 (1.1e-4) at full load (walked slots, rare,
   compare by tag alone).  The caller verifies candidates by the
   record's pubkey.

   Concurrency.  Every slot change is one CAS or store of one word.
   Inserts take a FREE slot; the caller guarantees the key is not
   already present.  A promoter claims LIVE -> BUSY, which excludes
   other promoters and compaction moves of that slot, and ends with
   BUSY -> FREE (fd_accdb_loc_free) or BUSY -> LIVE (abort).
   Compaction moves LIVE(a) -> LIVE(b).

   A walked insert raises the counts on [b0,landing) (locked adds)
   before the CAS that publishes the slot, and a free stores FREE
   before it lowers them, so a lookup that reads a zero count could not
   have missed an entry that was published for the whole lookup.
   Freeing a walked slot needs the key (for b0). */

#include "../../util/fd_util_base.h"
#include "../../util/bits/fd_bits.h"
#include "../../util/fd_hash32.h"
#include "../../util/log/fd_log.h"

#define FD_ACCDB_LOC_ALIGN       (128UL)
#define FD_ACCDB_LOC_BKT_WORDS   (16UL)
#define FD_ACCDB_LOC_BKT_SLOTS   (15UL)  /* word 0 is the overflow count */
#define FD_ACCDB_LOC_WALK_MAX    (4096UL) /* longer: the table is overfull */

#define FD_ACCDB_LOC_TAG_BITS  (17UL)
#define FD_ACCDB_LOC_OFF_BITS  (44UL)
#define FD_ACCDB_LOC_TAG_SHIFT (47UL)
#define FD_ACCDB_LOC_ALT_BIT   (1UL<<46)
#define FD_ACCDB_LOC_BUSY_BIT  (1UL<<45)
#define FD_ACCDB_LOC_DIRTY_BIT (1UL<<44)

#define FD_ACCDB_LOC_TAG_MASK  ((1UL<<FD_ACCDB_LOC_TAG_BITS)-1UL)
#define FD_ACCDB_LOC_OFF_MASK  ((1UL<<FD_ACCDB_LOC_OFF_BITS)-1UL)
#define FD_ACCDB_LOC_TAG_FIELD ( FD_ACCDB_LOC_TAG_MASK<<FD_ACCDB_LOC_TAG_SHIFT )
#define FD_ACCDB_LOC_OFF_MAX   FD_ACCDB_LOC_OFF_MASK

#define FD_ACCDB_LOC_FREE      (0UL)

/* Default fill: keys per slot (test_accdb_loc measures walks at this
   fill under churn). */
#define FD_ACCDB_LOC_LOAD_PCT  (85UL)

#define FD_ACCDB_LOC_FILE_SZ_MAX (1UL<<FD_ACCDB_LOC_OFF_BITS)  /* accounts.db size L can address */

FD_STATIC_ASSERT( FD_ACCDB_LOC_TAG_BITS+3UL+FD_ACCDB_LOC_OFF_BITS==64UL, slot_bits );

struct fd_accdb_loc {
  ulong   bkt_cnt;
  ulong   seed;
  ulong * bkt;       /* bkt_cnt*16 words */
};

typedef struct fd_accdb_loc fd_accdb_loc_t;

/* fd_accdb_loc_key_t is a key's hash, two buckets and tag. */

struct fd_accdb_loc_key {
  ulong hash;
  ulong bkt[ 2 ];
  ulong tag;
};

typedef struct fd_accdb_loc_key fd_accdb_loc_key_t;

FD_PROTOTYPES_BEGIN

/* fd_accdb_loc_bkt_cnt returns the bucket count for key_max keys at the
   default fill.  0 if key_max is 0. */

FD_FN_CONST static inline ulong
fd_accdb_loc_bkt_cnt( ulong key_max ) {
  if( FD_UNLIKELY( !key_max ) ) return 0UL;
  ulong slots = ( key_max*100UL + FD_ACCDB_LOC_LOAD_PCT-1UL ) / FD_ACCDB_LOC_LOAD_PCT;
  return fd_ulong_max( 2UL, ( slots+FD_ACCDB_LOC_BKT_SLOTS-1UL )/FD_ACCDB_LOC_BKT_SLOTS );
}

FD_FN_CONST static inline ulong
fd_accdb_loc_footprint( ulong bkt_cnt ) {
  return bkt_cnt*FD_ACCDB_LOC_BKT_WORDS*sizeof(ulong);
}

/* fd_accdb_loc_init points loc at mem (footprint bytes, ALIGN aligned,
   zeroed: every slot FREE). */

static inline fd_accdb_loc_t *
fd_accdb_loc_init( fd_accdb_loc_t * loc,
                   void *           mem,
                   ulong            bkt_cnt,
                   ulong            seed ) {
  loc->bkt_cnt = bkt_cnt;
  loc->seed    = seed;
  loc->bkt     = (ulong *)mem;
  return loc;
}

static inline int
fd_accdb_loc_enabled( fd_accdb_loc_t const * loc ) {
  return !!loc->bkt_cnt;
}

FD_FN_CONST static inline ulong
fd_accdb_loc_fastrange( ulong h,
                        ulong n ) {
  return (ulong)( ( (uint128)h * (uint128)n )>>64 );
}

/* fd_accdb_loc_key_from_hash rebuilds a key from its hash (as stored
   by a snapshot load's pending list). */

FD_FN_PURE static inline fd_accdb_loc_key_t
fd_accdb_loc_key_from_hash( fd_accdb_loc_t const * loc,
                            ulong                  h ) {
  fd_accdb_loc_key_t k;
  k.hash   = h;
  k.tag    = fd_ulong_max( h & FD_ACCDB_LOC_TAG_MASK, 1UL );
  k.bkt[0] = fd_accdb_loc_fastrange( h,                  loc->bkt_cnt );
  k.bkt[1] = fd_accdb_loc_fastrange( fd_ulong_hash( h ), loc->bkt_cnt );
  k.bkt[1] = fd_ulong_if( k.bkt[1]==k.bkt[0], fd_ulong_if( k.bkt[0]+1UL==loc->bkt_cnt, 0UL, k.bkt[0]+1UL ), k.bkt[1] );
  return k;
}

/* fd_accdb_loc_hash returns pubkey's hash (nonzero), from which
   fd_accdb_loc_key_from_hash rebuilds its key. */

FD_FN_PURE static inline ulong
fd_accdb_loc_hash( fd_accdb_loc_t const * loc,
                   uchar const            pubkey[ 32 ] ) {
  ulong h = fd_hash32( pubkey, loc->seed );
  return fd_ulong_if( !!h, h, 1UL );
}

FD_FN_PURE static inline fd_accdb_loc_key_t
fd_accdb_loc_key( fd_accdb_loc_t const * loc,
                  uchar const            pubkey[ 32 ] ) {
  return fd_accdb_loc_key_from_hash( loc, fd_accdb_loc_hash( loc, pubkey ) );
}

/* Slot word accessors */

FD_FN_CONST static inline ulong fd_accdb_loc_slot_off  ( ulong s ) { return s & FD_ACCDB_LOC_OFF_MASK; }
FD_FN_CONST static inline int   fd_accdb_loc_slot_busy ( ulong s ) { return !!( s & FD_ACCDB_LOC_BUSY_BIT ); }
FD_FN_CONST static inline int   fd_accdb_loc_slot_dirty( ulong s ) { return !!( s & FD_ACCDB_LOC_DIRTY_BIT ); }

/* fd_accdb_loc_slot_with returns word s (tag, alt kept) naming
   payload p instead: a record offset (LIVE) or FD_ACCDB_LOC_DIRTY_BIT
   | cidx (DIRTY). */

FD_FN_CONST static inline ulong
fd_accdb_loc_slot_with( ulong s,
                        ulong p ) {
  return ( s & ( FD_ACCDB_LOC_TAG_FIELD|FD_ACCDB_LOC_ALT_BIT ) ) | p;
}

FD_FN_CONST static inline ulong
fd_accdb_loc_slot_pack( ulong tag,
                        int   alt,
                        ulong off ) {
  return ( tag<<FD_ACCDB_LOC_TAG_SHIFT ) | ( alt ? FD_ACCDB_LOC_ALT_BIT : 0UL ) | off;
}

static inline ulong *
fd_accdb_loc_bkt( fd_accdb_loc_t const * loc,
                  ulong                  b ) {
  return loc->bkt + b*FD_ACCDB_LOC_BKT_WORDS;
}

static inline ulong
fd_accdb_loc_next( fd_accdb_loc_t const * loc,
                   ulong                  b ) {
  return fd_ulong_if( b+1UL==loc->bkt_cnt, 0UL, b+1UL );
}

/* fd_accdb_loc_prefetch prefetches key's two buckets. */

static inline void
fd_accdb_loc_prefetch( fd_accdb_loc_t const * loc,
                       fd_accdb_loc_key_t     key ) {
  if( FD_UNLIKELY( !loc->bkt_cnt ) ) return;
  for( ulong i=0UL; i<2UL; i++ ) {
    ulong const * b = fd_accdb_loc_bkt( loc, key.bkt[i] );
    __builtin_prefetch( b,     0, 3 );
    __builtin_prefetch( b+8UL, 0, 3 );
  }
}

/* fd_accdb_loc_iter_t walks a key's candidates: used slots of b0 and
   b1 whose tag (and alt) match, then slots with the tag along the
   overflow walk from b0.  Usage:

     fd_accdb_loc_iter_t it[1];
     for( ulong * s=fd_accdb_loc_iter_init( loc, key, it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) {
       ulong w = FD_VOLATILE_CONST( *s );
       ... verify the record at fd_accdb_loc_slot_off( w ) ...
     }

   A candidate may be a false positive: verify the record's pubkey.
   The word may change after the iterator returned it; reload it.

   The bucket scan compares all 15 slots of a bucket at once into a
   bitmask (straight-line compares, no branch per slot). */

struct fd_accdb_loc_iter {
  fd_accdb_loc_key_t key;
  ulong              cur;    /* bucket the hit lanes are in */
  ulong              walk;   /* buckets walked past b0 */
  uint               pos;    /* 0: b0, 1: b1, 2: walking */
  uint               hit;    /* cur's unvisited matching lanes */
};

typedef struct fd_accdb_loc_iter fd_accdb_loc_iter_t;

static inline uint
fd_accdb_loc_bkt_match( ulong const * b,
                        ulong         mask,
                        ulong         want ) {
  uint m = 0U;
  for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_SLOTS; l++ ) {
    ulong w = FD_VOLATILE_CONST( b[ 1UL+l ] );
    m |= (uint)( ( w & mask )==want ) << l;   /* want has a nonzero tag, so FREE never matches */
  }
  return m;
}

static inline ulong *
fd_accdb_loc_iter_next( fd_accdb_loc_t const * loc,
                        fd_accdb_loc_iter_t *  it ) {
  for(;;) {
    if( FD_UNLIKELY( it->hit ) ) {
      ulong lane = (ulong)fd_uint_find_lsb( it->hit );
      it->hit &= it->hit-1U;
      return fd_accdb_loc_bkt( loc, it->cur ) + 1UL + lane;
    }
    if( it->pos==0U ) {
      it->pos = 1U;
      it->cur = it->key.bkt[1];
      it->hit = fd_accdb_loc_bkt_match( fd_accdb_loc_bkt( loc, it->cur ), FD_ACCDB_LOC_TAG_FIELD|FD_ACCDB_LOC_ALT_BIT,
                                        ( it->key.tag<<FD_ACCDB_LOC_TAG_SHIFT )|FD_ACCDB_LOC_ALT_BIT );
      continue;
    }
    if( it->pos==1U ) {
      it->pos  = 2U;
      it->cur  = it->key.bkt[0];
      it->walk = 0UL;
    }
    /* Walk: continue past cur only if a walked entry passed it */
    if( FD_LIKELY( !FD_VOLATILE_CONST( fd_accdb_loc_bkt( loc, it->cur )[0] ) ) ) return NULL;
    if( FD_UNLIKELY( it->walk>=FD_ACCDB_LOC_WALK_MAX ) ) return NULL;
    it->cur = fd_accdb_loc_next( loc, it->cur );
    it->walk++;
    if( FD_UNLIKELY( it->cur==it->key.bkt[1] || it->cur==it->key.bkt[0] ) ) continue;   /* already scanned */
    it->hit = fd_accdb_loc_bkt_match( fd_accdb_loc_bkt( loc, it->cur ), FD_ACCDB_LOC_TAG_FIELD, it->key.tag<<FD_ACCDB_LOC_TAG_SHIFT );
  }
}

static inline ulong *
fd_accdb_loc_iter_init( fd_accdb_loc_t const * loc,
                        fd_accdb_loc_key_t     key,
                        fd_accdb_loc_iter_t *  it ) {
  it->key  = key;
  it->walk = 0UL;
  if( FD_UNLIKELY( !loc->bkt_cnt ) ) { it->pos = 2U; it->hit = 0U; it->cur = 0UL; return NULL; }
  /* Start both buckets' misses together (b1 is scanned after b0's
     result is branched on, which would otherwise serialize them) */
  fd_accdb_loc_prefetch( loc, key );
  it->pos = 0U;
  it->cur = key.bkt[0];
  it->hit = fd_accdb_loc_bkt_match( fd_accdb_loc_bkt( loc, key.bkt[0] ), FD_ACCDB_LOC_TAG_FIELD|FD_ACCDB_LOC_ALT_BIT, key.tag<<FD_ACCDB_LOC_TAG_SHIFT );
  return fd_accdb_loc_iter_next( loc, it );
}

static inline uint
fd_accdb_loc_bkt_free_mask( ulong const * b ) {
  uint m = 0U;
  for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_SLOTS; l++ ) m |= (uint)( FD_VOLATILE_CONST( b[ 1UL+l ] )==FD_ACCDB_LOC_FREE ) << l;
  return m;
}

/* fd_accdb_loc_insert stores LIVE(off) for key in a FREE slot of the
   emptier of its two buckets (ties: b0), else along the overflow walk
   from b0.  Returns the slot word's address, or NULL if the walk found
   no room within FD_ACCDB_LOC_WALK_MAX buckets (the table is
   overfull).  The caller guarantees key is not present. */

static inline ulong *
fd_accdb_loc_insert( fd_accdb_loc_t const * loc,
                     fd_accdb_loc_key_t     key,
                     ulong                  off ) {
  ulong * b[2] = { fd_accdb_loc_bkt( loc, key.bkt[0] ), fd_accdb_loc_bkt( loc, key.bkt[1] ) };
  for(;;) {
    uint e0 = fd_accdb_loc_bkt_free_mask( b[0] );
    uint e1 = fd_accdb_loc_bkt_free_mask( b[1] );
    if( FD_UNLIKELY( !( e0|e1 ) ) ) break;
    int  which = fd_uint_popcnt( e1 )>fd_uint_popcnt( e0 );
    uint e     = which ? e1 : e0;
    ulong * s  = b[ which ] + 1UL + (ulong)fd_uint_find_lsb( e );
    if( FD_LIKELY( FD_ATOMIC_CAS( s, FD_ACCDB_LOC_FREE, fd_accdb_loc_slot_pack( key.tag, which, off ) )==FD_ACCDB_LOC_FREE ) ) return s;
    /* lost the race for that lane: rescan both */
  }

  /* Both full: walk from b0, raising each count before moving on.
     Never land in b0 or b1 (a slot there reads as not walked). */
  ulong w = fd_accdb_loc_slot_pack( key.tag, 0, off );
  ulong x = key.bkt[0];
  for( ulong n=0UL; n<FD_ACCDB_LOC_WALK_MAX; n++ ) {
    FD_ATOMIC_FETCH_AND_ADD( fd_accdb_loc_bkt( loc, x ), 1UL );
    x = fd_accdb_loc_next( loc, x );
    if( FD_UNLIKELY( x==key.bkt[0] || x==key.bkt[1] ) ) continue;
    ulong * bx = fd_accdb_loc_bkt( loc, x );
    for( uint e=fd_accdb_loc_bkt_free_mask( bx ); e; e=fd_accdb_loc_bkt_free_mask( bx ) ) {
      ulong * s = bx + 1UL + (ulong)fd_uint_find_lsb( e );
      if( FD_LIKELY( FD_ATOMIC_CAS( s, FD_ACCDB_LOC_FREE, w )==FD_ACCDB_LOC_FREE ) ) return s;
    }
  }
  /* Overfull: undo the counts */
  x = key.bkt[0];
  for( ulong n=0UL; n<FD_ACCDB_LOC_WALK_MAX; n++ ) {
    FD_ATOMIC_FETCH_AND_SUB( fd_accdb_loc_bkt( loc, x ), 1UL );
    x = fd_accdb_loc_next( loc, x );
  }
  return NULL;
}

/* fd_accdb_loc_slot_bkt returns the bucket holding slot. */

static inline ulong
fd_accdb_loc_slot_bkt( fd_accdb_loc_t const * loc,
                       ulong const *          slot ) {
  return (ulong)( slot - loc->bkt )/FD_ACCDB_LOC_BKT_WORDS;
}

/* fd_accdb_loc_free frees a slot its caller owns (claimed BUSY, or a
   LIVE slot of a key the caller alone may remove).  key is the slot's
   key: a walked slot (not in b0 or b1) lowers the counts on [b0,its
   bucket) after it is gone. */

static inline void
fd_accdb_loc_free( fd_accdb_loc_t const * loc,
                   fd_accdb_loc_key_t     key,
                   ulong *                slot ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *slot ) = FD_ACCDB_LOC_FREE;
  FD_COMPILER_MFENCE();
  ulong b = fd_accdb_loc_slot_bkt( loc, slot );
  if( FD_LIKELY( b==key.bkt[0] || b==key.bkt[1] ) ) return;
  ulong x = key.bkt[0];
  for( ulong n=0UL; x!=b; n++ ) {
    FD_TEST( n<FD_ACCDB_LOC_WALK_MAX );   /* else key is not this slot's */
    FD_ATOMIC_FETCH_AND_SUB( fd_accdb_loc_bkt( loc, x ), 1UL );
    x = fd_accdb_loc_next( loc, x );
  }
}

/* fd_accdb_loc_claim tries LIVE w -> BUSY.  Returns 1 on success. */

static inline int
fd_accdb_loc_claim( ulong * slot,
                    ulong   w ) {
  if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE || ( w & ( FD_ACCDB_LOC_BUSY_BIT|FD_ACCDB_LOC_DIRTY_BIT ) ) ) ) return 0;
  return FD_ATOMIC_CAS( slot, w, w|FD_ACCDB_LOC_BUSY_BIT )==w;
}

/* fd_accdb_loc_unclaim returns a claimed slot to LIVE (w: the LIVE word
   that was claimed). */

static inline void
fd_accdb_loc_unclaim( ulong * slot,
                      ulong   w ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *slot ) = w;
  FD_COMPILER_MFENCE();
}

/* fd_accdb_loc_delete tries LIVE w -> FREE (the caller alone removes
   this key, e.g. root dropping a superseded version).  Returns 1 on
   success. */

static inline int
fd_accdb_loc_delete( fd_accdb_loc_t const * loc,
                     fd_accdb_loc_key_t     key,
                     ulong *                slot,
                     ulong                  w ) {
  if( FD_UNLIKELY( !fd_accdb_loc_claim( slot, w ) ) ) return 0;
  fd_accdb_loc_free( loc, key, slot );
  return 1;
}

/* fd_accdb_loc_move tries LIVE(old) -> LIVE(new_off), keeping tag and
   alt (compaction).  Returns 1 on success, 0 if the slot
   changed (claimed, freed or moved). */

static inline int
fd_accdb_loc_move( ulong * slot,
                   ulong   w,
                   ulong   new_off ) {
  if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE || ( w & ( FD_ACCDB_LOC_BUSY_BIT|FD_ACCDB_LOC_DIRTY_BIT ) ) ) ) return 0;
  ulong nw = ( w & ~FD_ACCDB_LOC_OFF_MASK ) | new_off;
  return FD_ATOMIC_CAS( slot, w, nw )==w;
}

/* fd_accdb_loc_find_off returns key's slot that names record offset
   off (LIVE, or BUSY: a promote of it in flight), or NULL.
   accounts.db offsets are unique, so no record header is needed. */

static inline ulong *
fd_accdb_loc_find_off( fd_accdb_loc_t const * loc,
                       fd_accdb_loc_key_t     key,
                       ulong                  off ) {
  fd_accdb_loc_iter_t it[1];
  for( ulong * s=fd_accdb_loc_iter_init( loc, key, it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) {
    ulong w = FD_VOLATILE_CONST( *s );
    if( FD_LIKELY( w!=FD_ACCDB_LOC_FREE && !fd_accdb_loc_slot_dirty( w ) && fd_accdb_loc_slot_off( w )==off ) ) return s;
  }
  return NULL;
}

/* Slot index <-> address (a cache line remembers its version's slot
   by index).  Indices are below fd_accdb_loc_slot_cnt. */

FD_FN_PURE static inline ulong
fd_accdb_loc_slot_cnt( fd_accdb_loc_t const * loc ) {
  return loc->bkt_cnt*FD_ACCDB_LOC_BKT_WORDS;
}

static inline uint
fd_accdb_loc_slot_idx( fd_accdb_loc_t const * loc,
                       ulong const *          slot ) {
  return (uint)( slot - loc->bkt );
}

static inline ulong *
fd_accdb_loc_slot_at( fd_accdb_loc_t const * loc,
                      uint                   idx ) {
  return loc->bkt + idx;
}

/* fd_accdb_loc_find_dirty returns key's slot if it is DIRTY naming
   cache line cidx, or NULL.  hint (the line's slot_idx: may be stale
   or UINT_MAX) is tried first. */

static inline ulong *
fd_accdb_loc_find_dirty( fd_accdb_loc_t const * loc,
                         fd_accdb_loc_key_t     key,
                         uint                   cidx,
                         uint                   hint ) {
  ulong mask = FD_ACCDB_LOC_TAG_FIELD | FD_ACCDB_LOC_DIRTY_BIT | FD_ACCDB_LOC_OFF_MASK;
  ulong want = ( key.tag<<FD_ACCDB_LOC_TAG_SHIFT ) | FD_ACCDB_LOC_DIRTY_BIT | (ulong)cidx;
  if( FD_LIKELY( (ulong)hint<fd_accdb_loc_slot_cnt( loc ) ) ) {
    ulong * s = fd_accdb_loc_slot_at( loc, hint );
    if( FD_LIKELY( ( FD_VOLATILE_CONST( *s ) & mask )==want ) ) return s;
  }
  fd_accdb_loc_iter_t it[1];
  for( ulong * s=fd_accdb_loc_iter_init( loc, key, it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) {
    if( ( FD_VOLATILE_CONST( *s ) & mask )==want ) return s;
  }
  return NULL;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_loc_h */
