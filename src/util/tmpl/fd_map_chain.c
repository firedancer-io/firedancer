/* Generate prototypes, inlines and/or implementations for ultra high
   performance maps based on hash chains.  A map can store a practically
   unbounded number of elements but, if sized on creation for the
   maximum number of mapped elements, typical map operations are a fast
   O(1) time and map element overhead is a small O(1) space.

   This API is designed for ultra tight coupling with pools, treaps,
   heaps, lists, other maps, etc.  Likewise, a map can be persisted
   beyond the lifetime of the creating process, used concurrently in
   many common operations, used inter-process, relocated in memory,
   naively serialized/deserialized, moved between hosts, supports index
   compression for cache and memory bandwidth efficiency, etc.

   Memory efficiency and flexible footprint are prioritized.  Elements
   that are recently queried can be optionally moved to the front of
   hash chains to adaptively optimize the maps for recent queries in
   non-concurrent use cases.

   Typical usage:

     struct myele {
       ulong key;  // Technically "MAP_KEY_T MAP_KEY"  (default is ulong key),  do not modify while the element is in the map
       ulong next; // Technically "MAP_IDX_T MAP_NEXT" (default is ulong next), do not modify while the element is in the map
       ... key and next can be located arbitrarily in the element and
       ... can be reused for other purposes when the element is not in a
       ... map.  The mapping of a key to an element storage index is
       ... arbitrary but an element should not be moved / released while
       ... an element is in a map.

       ... if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL is set to 1, elements
       ... must also have a prev field.  This field is used to optimize
       ... removing elements from a chain quickly, if they are pointed
       ... to by some other index.
       ulong prev; // Technically "MAP_IDX_T MAP_PREV" (default is ulong prev), do not modify while the element is in the map
     };

     typedef struct myele myele_t;

     #define MAP_NAME  mymap
     #define MAP_ELE_T myele_t
     #include "tmpl/fd_map_chain.c"

   will declare the following APIs as a header only style library in the
   compilation unit:

     // mymap_ele_max returns the theoretical maximum number of elements
     // that can be mapped by a mymap.

     ulong mymap_ele_max( void );

     // mymap_chain_max returns the theoretical maximum number possible
     // chains in a mymap.  Will be an integer power-of-two.

     ulong mymap_chain_max( void );

     // mymap_chain_cnt_est returns a reasonable number of chains to use
     // for a map that is expected to hold up to ele_max_est elements.
     // ele_max_est will be clamped to be in [1,mymap_ele_max()] and the
     // return value will be an integer power-of-two in
     // [1,mymap_chain_max()].

     ulong mymap_chain_cnt_est( ulong ele_max_est );

     // mymap_{align,footprint} returns the alignment and footprint
     // needed for a memory region to be used as a mymap.  align will be
     // an integer power-of-two and footprint will be a multiple of
     // align.  footprint returns 0 if chain_cnt is not an integer
     // power-of-two in [1,mymap_chain_max()].
     //
     // mymap_new formats a memory region with the appropriate alignment
     // and footprint whose first byte in the caller's address space is
     // pointed by shmem for use as a mymap.  Returns shmem on success
     // and NULL on failure (logs details).  Caller is not joined on
     // return.  The map will be empty.
     //
     // mymap_join joins a mymap.  Assumes shmap points at a memory
     // region formatted as a mymap in the caller's address space.
     // Returns a handle to the caller's local join on success and NULL
     // on failure (logs details).  Do not assume this is a simple cast
     // of shmap!
     //
     // mymap_leave leaves a mymap.  Assumes join points to a current
     // local join.  Returns shmap used on join.  Do not assume this is
     // a simple cast of join!
     //
     // mymap_delete unformats a memory region used as a mymap.  Assumes
     // shmap points to a memory region in the caller's local address
     // space formatted as a mymap, that there are no joins to the mymap
     // and that any application cleanup of the entries has already been
     // done.  Returns shmap on success and NULL on failure.

     ulong     mymap_align    ( void );
     ulong     mymap_footprint( ulong chain_cnt );
     void *    mymap_new      ( void * shmem, ulong chain_cnt, ulong seed );
     mymap_t * mymap_join     ( void * shmap );
     void *    mymap_leave    ( mymap_t * join  );
     void *    mymap_delete   ( void * shmap );

     // mymap_{chain_cnt,seed} return the values used to construct the
     // map.  They assume join is a current local join.  The values will
     // be constant for the map lifetime.  mymap_seed is the scalar
     // constructor seed; it is not a valid argument to mymap_key_hash.
     // mymap_hash_seed returns the prepared hash state derived from it
     // (pass this to mymap_key_hash) and mymap_seed32 its fixed-32
     // member (for direct fd_hash32 use).

     ulong                    mymap_chain_cnt( mymap_t const * join );
     ulong                    mymap_seed     ( mymap_t const * join );
     fd_hash_seed_t const *   mymap_hash_seed( mymap_t const * join );
     fd_hash32_seed_t const * mymap_seed32   ( mymap_t const * join );

     // mymap_ele_cnt returns the current number of elements in the map.
     // Requires MAP_COUNT.

     ulong mymap_ele_cnt( mymap_t const * join );

     // mymap_key_{eq,hash} expose the provided MAP_KEY_{EQ,HASH} macros
     // as inline functions with strict semantics.  They assume that the
     // provided pointers are in the caller's address space to keys that
     // will not be changed concurrently.  They retain no interest in
     // any keys on return.
     //
     // mymap_key_eq returns 1 if *k0 and *k1 are equal and 0 otherwise.
     //
     // mymap_key_hash hashes *key using borrowed prepared state from
     // mymap_hash_seed( map ).  It never expands a scalar seed.  Should
     // ideally be a random mapping from MAP_KEY_T to ulong, depending
     // on what the user actually passed in for MAP_KEY_HASH.

     int   mymap_key_eq  ( ulong * k0,  ulong * k1 );
     ulong mymap_key_hash( ulong * key, void const * seed );

     // mymap_idx_insert inserts an element into the map.  The caller
     // promises the element is not currently in the map and that
     // element key is not equal to the key of any other element
     // currently in the map, except if MAP_MULTI is enabled.  Assumes
     // there are no concurrent operations on the map.  This always
     // succeeds.

     mymap_t *                            // Returns join
     mymap_idx_insert( mymap_t * join,    // Current local join to element map
                       ulong     ele_idx, // Index of element to insert
                       myele_t * pool );  // Current local join to element storage

     // mymap_idx_remove removes the mapping of a key to an element.
     // Assumes there are no concurrent operations on the map and that
     // *key will not be modified during the remove.  The map retains no
     // interest in key.  On success, the map will no longer have an
     // interest in the returned element.  On failure, the returned
     // index lifetime will be that of the sentinel.

     ulong                                     // Index of removed element on success, sentinel on failure
     mymap_idx_remove( mymap_t *     join,     // Current local join to element map
                       ulong const * key,      // Points to the key to remove in the caller's address space
                       ulong         sentinel, // Value to return if key not in map
                       myele_t *     pool );   // Current local join to element storage

     // mymap_idx_query finds the element corresponding to key.  Assumes
     // there are no concurrent operations on the map and that *key will
     // not be modified during the query.  The map retains no interest
     // in key.  On success, the returned index lifetime will be at
     // least as long as the corresponding element is still in the map.
     // On failure, the returned index lifetime will be that of the
     // sentinel.

     ulong                                    // Index of found element on success, sentinel on failure
     mymap_idx_query( mymap_t *     join,     // Current local join to the element map
                      ulong const * key,      // Points to the key to find in the caller's address space
                      ulong         sentinel, // Value to return on failure
                      myele_t *     pool );   // Current local join to element storage

     // mymap_idx_query_const is the same as mymap_idx_query but
     // supports concurrent queries so long as there no concurrently
     // running insert/remove/query operations.  The value fields of the
     // element returned by this function can be changed by the
     // application but it is up to the application to manage
     // concurrency between different users modifying the same element.

     ulong                                            // Index of found element on success, sentinel on failure
     mymap_idx_query_const( mymap_t const * join,     // Current local join to element map
                            ulong const *   key,      // Points to the key to find in the caller's address space
                            ulong           sentinel, // Value to return on failure
                            myele_t const * pool );   // Current local join to element storage

     // The mymap_ele_{insert,remove,query,query_const} variants are the
     // same as the above but use pointers in the caller's address
     // instead of pool element storage indices.

     mymap_t *                           // Returns join
     mymap_ele_insert( mymap_t * join,   // Current local join to element map
                       myele_t * ele,    // Element to insert (assumed to be in pool)
                       myele_t * pool ); // Current local join to element storage

     myele_t *                                 // Removed element on success (will be from pool), sentinel on failure
     mymap_ele_remove( mymap_t *     join,     // Current local join to element map
                       ulong const * key,      // Points to the key to remove in the caller's address space
                       myele_t *     sentinel, // Value to return if key not in map
                       myele_t *     pool );   // Current local join to element storage

     myele_t *                                // Found element on success (will be from pool), sentinel on failure
     mymap_ele_query( mymap_t *     join,     // Current local join to element map
                      ulong const * key,      // Points to the key to find in the caller's address space
                      myele_t *     sentinel, // Value to return if key not in map
                      myele_t *     pool );   // Current local join to element storage

     myele_t const *                                  // Found element on success (will be from pool), sentinel on failure
     mymap_ele_query_const( mymap_t const * join,     // Current local join to element map
                            ulong const *   key,      // Points to the key to find in the caller's address space
                            myele_t const * sentinel, // Value to return if key not in map
                            myele_t const * pool );   // Current local join to element storage

     // mymap_iter_* support fast iteration over all the elements in a
     // map.  The iteration will be in a random order but the order will
     // be identical if repeated with no insert/remove/query operations
     // done in between.  Assumes no concurrent insert/remove/query
     // operations (query_const is fine).  Example usage:
     //
     //   for( mymap_iter_t iter = mymap_iter_init( join, pool );
     //        !mymap_iter_done( iter, join, pool );
     //        iter = mymap_iter_next( iter, join, pool ) ) {
     //     ulong ele_idx = mymap_iter_idx( iter, join, pool );
     //
     //     ... process element here
     //
     //     ... IMPORTANT!  It is _not_ _safe_ to insert, remove
     //     ... or query here (query_const is fine).
     //   }

     struct mymap_iter_private { ... internal use only ... };
     typedef struct mymap_iter_private mymap_iter_t;

     mymap_iter_t    mymap_iter_init     (                    mymap_t const * join, myele_t const * pool );
     int             mymap_iter_done     ( mymap_iter_t iter, mymap_t const * join, myele_t const * pool );
     mymap_iter_t    mymap_iter_next     ( mymap_iter_t iter, mymap_t const * join, myele_t const * pool ); // assumes not done
     ulong           mymap_iter_idx      ( mymap_iter_t iter, mymap_t const * join, myele_t const * pool ); // assumes not done
     myele_t *       mymap_iter_ele      ( mymap_iter_t iter, mymap_t const * join, myele_t *       pool ); // assumes not done
     myele_t const * mymap_iter_ele_const( mymap_iter_t iter, mymap_t const * join, myele_t const * pool ); // assumes not done

     // mymap_verify returns 0 if the mymap is not obviously corrupt or
     // -1 (i.e. ERR_INVAL) otherwise (logs details).

     int
     mymap_verify( mymap_t const * join,    // Current local join to a mymap.
                   ulong           ele_max, // Element storage size, in [0,mymap_ele_max()]
                   myele_t const * pool );  // Current local join to element storage, indexed [0,ele_max)

   You can do this as often as you like in a compilation unit to get
   different types of maps.  Variants exist for making header prototypes
   only and/or implementations if doing a library with multiple
   compilation units.  Further, options exist to use index compression,
   different hashing functions, comparison functions, etc as detailed
   below.

   If MAP_MULTI is defined to be 1, the map will support multiple
   entries for the same key. In this case, the existing API works as
   is, but new methods are provided:

     ulong                                           // Index of found element on success, sentinel on failure
     mymap_idx_next_const( ulong           prev,     // Previous result of mymap_idx_query_const
                           ulong           sentinel, // Value to return on failure
                           myele_t const * pool );   // Current local join to element storage

     myele_t const *                                 // Found element on success (will be from pool), sentinel on failure
     mymap_ele_next_const( myele_t const * prev,     // Previous result of mymap_ele_query_const
                           myele_t const * sentinel, // Value to return if key not in map
                           myele_t const * pool );   // Current local join to element storage

   These take a previous result from query_const (or next_const) and
   return the next element with the same key in the chain.

  IF MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL is defined to be 1, the map will
  support removing elements with a known index from the chain in O(1)
  time without needing to search for them in the chain.  This requires
  threading a reverse pointer through the elements in the chain.

    void
    mymap_idx_remove_fast( mymap_t * join,    // Current uslocal join to element map
                           ulong     ele_idx, // Index of element to remove in the element storage
                           myele_t * pool );  // Current local join to element storage

*/

#include "fd_map.h"

/* MAP_NAME gives the API prefix to use for map */

#ifndef MAP_NAME
#error "Define MAP_NAME"
#endif

/* MAP_ELE_T is the map element type. */

#ifndef MAP_ELE_T
#error "Define MAP_ELE_T"
#endif

/* MAP_KEY_T is the map key type */

#ifndef MAP_KEY_T
#define MAP_KEY_T ulong
#endif

/* MAP_KEY is the MAP_ELE_T key field */

#ifndef MAP_KEY
#define MAP_KEY key
#endif

/* MAP_IDX_T is the type used for the next field in the MAP_ELE_T.
   Should be a primitive unsigned integer type.  Defaults to ulong.  A
   map can't use element stores with more elements than the maximum
   value that can be represented by a MAP_IDX_T.  (E.g. if ushort, the
   maximum size element store usable by the map is 65535 elements.) */

#ifndef MAP_IDX_T
#define MAP_IDX_T ulong
#endif

/* MAP_NEXT is the MAP_ELE_T next field */

#ifndef MAP_NEXT
#define MAP_NEXT next
#endif

/* If we're using the optimized random access removal, then we also need
   a MAP_ELE_T prev field. */
#if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
#  ifndef MAP_PREV
#    define MAP_PREV prev
#  endif
#endif

/* MAP_KEY_EQ returns 0/1 if *k0 is the same/different as *k1 */

#ifndef MAP_KEY_EQ
#define MAP_KEY_EQ(k0,k1) ((*(k0))==(*(k1)))
#endif

/* Hash macros borrow prepared state cached at construction.  Scalar
   hashes may load its first word with FD_LOAD( ulong, seed ).  Public
   constructors and seed() retain scalar seeds; key_hash() borrows
   prepared state, e.g. from hash_seed(). */
#include "../fd_hash.h"
#define MAP_HASH_SEED(m) ((void const *)&(m)->hash_seed)

/* MAP_KEY_HASH maps *key into ulong uniform pseudo randomly. */

#ifndef MAP_KEY_HASH
#define MAP_KEY_HASH(key,seed) fd_ulong_hash( (*(key)) ^ FD_LOAD( ulong, (seed) ) )
#endif

/* MAP_MAGIC is the magic number to use for the structure to aid in
   persistent and or IPC usage. */

#ifndef MAP_MAGIC
#define MAP_MAGIC (0xf17eda2c37c3ab00UL ^ (FD_HASH32_HAS_AES<<8)) /* firedancer cmap version 2 */
#endif

/* 0 - local use only
   1 - library header declaration
   2 - library implementation */

#ifndef MAP_IMPL_STYLE
#define MAP_IMPL_STYLE 0
#endif

/* 0 - do NOT support multiple values with the same key
   1 - support multiple values with the same key */

#ifndef MAP_MULTI
#define MAP_MULTI 0
#endif

/* MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL controls whether the map supports
   removal of an element in a chain without iterating the whole chain
   from the beginning. */

#ifndef MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 0
#endif

/* MAP_INSERT_FENCE prevents the compiler from reordering the two
   operations: setting the next pointer of the new chain head and
   updating the chain head. */

#ifndef MAP_INSERT_FENCE
#define MAP_INSERT_FENCE 0
#endif

/* MAP_COUNT specifies whether to keep track of map element count. */

#ifndef MAP_COUNT
#define MAP_COUNT 0
#endif

/* Implementation *****************************************************/

/* Constructors and verification log details on failure (rest only needs
   fd_bits.h, consider making logging a compile time option). */

#include "../log/fd_log.h"

#define MAP_(n) FD_EXPAND_THEN_CONCAT3(MAP_NAME,_,n)

#if MAP_IMPL_STYLE==0 || MAP_IMPL_STYLE==1 /* need structures and inlines */

struct MAP_(private) {

  /* join points here */

  /* FIXME: consider having an ele_cnt for number of elements in the
     underlying storage? (probably not) consider having a memo of the
     chain in which an element is stored and/or using doubly linked
     chains?  We could do a faster remove by index then. */

  ulong magic;     /* == MAP_MAGIC */
  ulong seed;      /* Scalar constructor seed */
  ulong chain_cnt; /* Number of chains, positive integer power-of-two */
# if MAP_COUNT
  ulong ele_cnt;   /* Number of elements */
# endif
  fd_hash_seed_t hash_seed; /* Keep hot scalar metadata beside the fixed-32 cache. */

  /* MAP_IDX_T chain[ chain_cnt ] here */

};

typedef struct MAP_(private) MAP_(private_t);

typedef MAP_(private_t) MAP_(t);

typedef struct fd_map_chain_iter MAP_(iter_t);

FD_PROTOTYPES_BEGIN

/* map_private returns the location of the map private for a current
   local join.  Assumes join is a current local join.  map_private_const
   is a const correct version. */

FD_FN_CONST static inline MAP_(private_t) *       MAP_(private)      ( MAP_(t) *       join ) { return join; }
FD_FN_CONST static inline MAP_(private_t) const * MAP_(private_const)( MAP_(t) const * join ) { return join; }

/* map_private_chain returns the location in the caller's address space
   of the map chains.  Assumes map is valid.  map_private_chain_const is
   a const correct version. */

FD_FN_CONST static inline MAP_IDX_T *
MAP_(private_chain)( MAP_(private_t) * map ) {
  return (MAP_IDX_T *)(map+1);
}

FD_FN_CONST static inline MAP_IDX_T const *
MAP_(private_chain_const)( MAP_(private_t) const * map ) {
  return (MAP_IDX_T const *)(map+1);
}

/* map_private_chain_idx returns the index of the chain (in
   [0,chain_cnt) that will contain the element corresponding to key (if
   present at all) for a map with chain_cnt elements and seed.  Assumes
   chain_cnt is an integer power-of-two.  Assumes key points to a key is
   in the caller's address space that will not be changed concurrently.
   Retains no interest in key on return. */

FD_FN_PURE static inline ulong
MAP_(private_chain_idx)( MAP_KEY_T const * key,
                         void const *      seed,
                         ulong             chain_cnt ) {
  return (MAP_KEY_HASH( (key), (seed) )) & (chain_cnt-1UL);
}

/* map_private_{box,unbox} compress / decompress 64-bit in-register
   indices to/from their in-memory representations. */

FD_FN_CONST static inline MAP_IDX_T MAP_(private_box)  ( ulong     idx  ) { return (MAP_IDX_T)idx;  }
FD_FN_CONST static inline ulong     MAP_(private_unbox)( MAP_IDX_T cidx ) { return (ulong)    cidx; }

/* map_private_idx_null returns the element storage index that
   represents NULL. */

FD_FN_CONST static inline ulong MAP_(private_idx_null)( void ) { return (ulong)(MAP_IDX_T)(~0UL); }

/* map_private_idx_is_null returns 1 if idx is the NULL map index
   and 0 otherwise. */

FD_FN_CONST static inline int MAP_(private_idx_is_null)( ulong idx ) { return idx==(ulong)(MAP_IDX_T)(~0UL); }

FD_FN_CONST static inline ulong MAP_(ele_max)( void ) { return (ulong)(MAP_IDX_T)(~0UL); }

FD_FN_CONST static inline ulong
MAP_(chain_max)( void ) {
  return fd_ulong_pow2_dn( (ULONG_MAX + 1UL - alignof(MAP_(t)) - sizeof(MAP_(t))) / sizeof(MAP_IDX_T) );
}

FD_FN_CONST static inline ulong
MAP_(chain_cnt_est)( ulong ele_max_est ) {

  /* Clamp to be in [1,ele_max] (as ele_max_est 0 is degenerate and as
     the map is guaranteed to hold at most ele_max keys). */

  ele_max_est = fd_ulong_min( fd_ulong_max( ele_max_est, 1UL ), MAP_(ele_max)() );

  /* Compute the number of chains as the power of 2 that makes the
     average chain length between ~1 and ~2 when ele_max_est are stored
     in the map and then clamp to the chain max. */

  ulong chain_min = (ele_max_est>>1) + (ele_max_est&1UL); /* chain_min = ceil(ele_max_est/2), in [1,2^63], computed w/o overflow */
  ulong chain_cnt = fd_ulong_pow2_up( chain_min );        /* Power of 2 in [1,2^63] */

  return fd_ulong_min( chain_cnt, MAP_(chain_max)() );
}

FD_FN_PURE static inline ulong MAP_(chain_cnt)( MAP_(t) const * join ) { return MAP_(private_const)( join )->chain_cnt; }
FD_FN_PURE static inline ulong MAP_(seed)     ( MAP_(t) const * join ) { return MAP_(private_const)( join )->seed;      }
FD_FN_PURE static inline fd_hash32_seed_t const * MAP_(seed32)( MAP_(t) const * join ) { return &MAP_(private_const)( join )->hash_seed.seed32; }
FD_FN_PURE static inline fd_hash_seed_t const * MAP_(hash_seed)( MAP_(t) const * join ) { return &MAP_(private_const)( join )->hash_seed; }
#if MAP_COUNT
FD_FN_PURE static inline ulong MAP_(ele_cnt)  ( MAP_(t) const * join ) { return MAP_(private_const)( join )->ele_cnt;   }
#endif

FD_FN_PURE static inline int
MAP_(key_eq)( MAP_KEY_T const * k0,
              MAP_KEY_T const * k1 ) {
  return !!(MAP_KEY_EQ( (k0), (k1) ));
}

FD_FN_PURE static inline ulong
MAP_(key_hash)( MAP_KEY_T const * key,
                void const *      seed ) {
  (void)seed;
  return (MAP_KEY_HASH( (key), (seed) ));
}

FD_FN_PURE static inline MAP_(iter_t)
MAP_(iter_init)( MAP_(t) const *   join,
                 MAP_ELE_T const * pool ) {
  (void)pool;

  MAP_(private_t) const * map   = MAP_(private_const)( join );
  MAP_IDX_T const *       chain = MAP_(private_chain_const)( map );

  /* Find first element.  If the map is empty, chain_rem will be 0 and
     ele_idx will be idx_null. */

  ulong chain_rem = map->chain_cnt; /* At least 1 */
  ulong ele_idx;
  do {
    ele_idx = MAP_(private_unbox)( chain[ chain_rem-1UL ] );
    if( !MAP_(private_idx_is_null)( ele_idx ) ) break;
  } while( --chain_rem );

  MAP_(iter_t) iter;
  iter.chain_rem = chain_rem;
  iter.ele_idx   = ele_idx;
  return iter;
}

FD_FN_CONST static inline int
MAP_(iter_done)( MAP_(iter_t)      iter,
                 MAP_(t) const *   join,
                 MAP_ELE_T const * pool ) {
  (void)join; (void)pool;
  return !iter.chain_rem;
}

__attribute__((warn_unused_result)) FD_FN_PURE static inline MAP_(iter_t)
MAP_(iter_next)( MAP_(iter_t)      iter,
                 MAP_(t) const *   join,
                 MAP_ELE_T const * pool ) {
# if FD_TMPL_USE_HANDHOLDING
  if( FD_UNLIKELY( MAP_(iter_done)( iter, join, pool ) ) ) FD_LOG_CRIT(( "assumes not done" ));
# endif
  ulong chain_rem = iter.chain_rem;
  ulong ele_idx   = iter.ele_idx;

  /* At this point, we are just finished iterating over element ele_idx
     on chain chain_rem-1 and we already iterated over all elements in
     chains (chain_rem,chain_cnt] and all elements in chain chain_rem-1
     before this element.  As such, ele_idx is in [0,ele_cnt) and
     chain_rem is in (0,chain_cnt].  Get the next element in the chain
     chain_rem-1. */

  ele_idx = MAP_(private_unbox)( pool[ ele_idx ].MAP_NEXT );
  if( MAP_(private_idx_is_null)( ele_idx ) ) {

    /* There were no more elements in chain chain_rem-1.  Find the next
       chain to start processing.  If all unprocessed chains are empty,
       then we are done. */

    MAP_IDX_T const * chain = MAP_(private_chain_const)( MAP_(private_const)( join ) );
    while( --chain_rem ) {
      ele_idx = MAP_(private_unbox)( chain[ chain_rem-1UL ] );
      if( !MAP_(private_idx_is_null)( ele_idx ) ) break;
    }

  }

  iter.chain_rem = chain_rem;
  iter.ele_idx   = ele_idx;
  return iter;
}

FD_FN_CONST static inline ulong
MAP_(iter_idx)( MAP_(iter_t)    iter,
                MAP_(t) const * join,
                MAP_ELE_T *     pool ) {
# if FD_TMPL_USE_HANDHOLDING
  if( FD_UNLIKELY( MAP_(iter_done)( iter, join, pool ) ) ) FD_LOG_CRIT(( "assumes not done" ));
# endif
  (void)join; (void)pool;
  return iter.ele_idx;
}

FD_FN_CONST static inline MAP_ELE_T *
MAP_(iter_ele)( MAP_(iter_t)    iter,
                MAP_(t) const * join,
                MAP_ELE_T *     pool ) {
# if FD_TMPL_USE_HANDHOLDING
  if( FD_UNLIKELY( MAP_(iter_done)( iter, join, pool ) ) ) FD_LOG_CRIT(( "assumes not done" ));
# endif
  (void)join;
  return pool + iter.ele_idx;
}

FD_FN_CONST static inline MAP_ELE_T const *
MAP_(iter_ele_const) ( MAP_(iter_t)      iter,
                       MAP_(t) const *   join,
                       MAP_ELE_T const * pool ) {
# if FD_TMPL_USE_HANDHOLDING
  if( FD_UNLIKELY( MAP_(iter_done)( iter, join, pool ) ) ) FD_LOG_CRIT(( "assumes not done" ));
# endif
  (void)join;
  return pool + iter.ele_idx;
}

FD_PROTOTYPES_END

#endif

#if MAP_IMPL_STYLE==1 /* need prototypes */

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong MAP_(align)    ( void );
FD_FN_CONST ulong MAP_(footprint)( ulong chain_cnt );
void *            MAP_(new)      ( void * shmem, ulong chain_cnt, ulong seed );
MAP_(t) *         MAP_(join)     ( void * shmap );
void *            MAP_(leave)    ( MAP_(t) * join );
void *            MAP_(delete)   ( void * shmap );

void              MAP_(reset)    ( MAP_(t) * join );

MAP_(t) *
MAP_(idx_insert)( MAP_(t) *   join,
                  ulong       ele_idx,
                  MAP_ELE_T * pool );

ulong
MAP_(idx_remove)( MAP_(t) *         join,
                  MAP_KEY_T const * key,
                  ulong             sentinel,
                  MAP_ELE_T *       pool );

#if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
void
MAP_(idx_remove_fast)( MAP_(t) *   join,
                       ulong       ele_idx,
                       MAP_ELE_T * pool );

MAP_ELE_T *
MAP_(ele_remove_fast)( MAP_(t) *   join,
                       MAP_ELE_T * ele,
                       MAP_ELE_T * pool  );
#endif

ulong
MAP_(idx_query)( MAP_(t) *         join,
                 MAP_KEY_T const * key,
                 ulong             sentinel,
                 MAP_ELE_T *       pool );

FD_FN_PURE ulong
MAP_(idx_query_const)( MAP_(t) const *   join,
                       MAP_KEY_T const * key,
                       ulong             sentinel,
                       MAP_ELE_T const * pool );

#if MAP_MULTI!=0

FD_FN_PURE ulong
MAP_(idx_next_const)( ulong             prev,     // Previous result of mymap_idx_query_const
                      ulong             sentinel, // Value to return on failure
                      MAP_ELE_T const * pool );   // Current local join to element storage

#endif /* MAP_MULTI!=0 */

int
MAP_(verify)( MAP_(t) const *   join,
              ulong             ele_max,
              MAP_ELE_T const * pool );

FD_PROTOTYPES_END

#else /* need implementations */

#if MAP_IMPL_STYLE==0 /* local only */
#define MAP_IMPL_STATIC FD_FN_UNUSED static
#else
#define MAP_IMPL_STATIC
#endif

FD_FN_CONST MAP_IMPL_STATIC ulong MAP_(align)( void ) { return alignof(MAP_(t)); }

FD_FN_CONST MAP_IMPL_STATIC ulong
MAP_(footprint)( ulong chain_cnt ) {
  if( !(fd_ulong_is_pow2( chain_cnt ) & (chain_cnt<=MAP_(chain_max)())) ) return 0UL;
  return fd_ulong_align_up( sizeof(MAP_(t)) + chain_cnt*sizeof(MAP_IDX_T), alignof(MAP_(t)) ); /* no overflow */
}

MAP_IMPL_STATIC void *
MAP_(new)( void * shmap,
           ulong  chain_cnt,
           ulong  seed ) {

  if( FD_UNLIKELY( !shmap ) ) {
    FD_LOG_WARNING(( "NULL shmap" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmap, MAP_(align)() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmap" ));
    return NULL;
  }

  ulong footprint = MAP_(footprint)( chain_cnt );
  if( FD_UNLIKELY( !footprint ) ) {
    FD_LOG_WARNING(( "bad footprint" ));
    return NULL;
  }

  /* seed is arbitrary */

  /* Init the metadata */

  MAP_(private_t) * map = (MAP_(private_t) *)shmap;

  map->seed      = seed;
  fd_hash_seed_init( &map->hash_seed, seed );
  map->chain_cnt = chain_cnt;
# if MAP_COUNT
  map->ele_cnt   = 0UL;
# endif

  /* Set all the chains to NULL */

  MAP_IDX_T * chain = MAP_(private_chain)( map );
  for( ulong chain_idx=0UL; chain_idx<chain_cnt; chain_idx++ ) chain[ chain_idx ] = MAP_(private_box)( MAP_(private_idx_null)() );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( map->magic ) = MAP_MAGIC;
  FD_COMPILER_MFENCE();

  return shmap;
}

MAP_IMPL_STATIC MAP_(t) *
MAP_(join)( void * shmap ) {
  MAP_(private_t) * map = (MAP_(private_t) *)shmap;

  if( FD_UNLIKELY( !map ) ) {
    FD_LOG_WARNING(( "NULL shmap" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)map, MAP_(align)() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmap" ));
    return NULL;
  }

  if( FD_UNLIKELY( map->magic!=MAP_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return (MAP_(t) *)map;
}

MAP_IMPL_STATIC void *
MAP_(leave)( MAP_(t) * join ) {

  if( FD_UNLIKELY( !join ) ) {
    FD_LOG_WARNING(( "NULL join" ));
    return NULL;
  }

  return (void *)join;
}

MAP_IMPL_STATIC void *
MAP_(delete)( void * shmap ) {
  MAP_(private_t) * map = (MAP_(private_t) *)shmap;

  if( FD_UNLIKELY( !map ) ) {
    FD_LOG_WARNING(( "NULL shmap" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)map, MAP_(align)() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmap" ));
    return NULL;
  }

  if( FD_UNLIKELY( map->magic!=MAP_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( map->magic ) = 0UL;
  FD_COMPILER_MFENCE();

  return shmap;
}

MAP_IMPL_STATIC void
MAP_(reset)( MAP_(t) * join ) {
  MAP_(private_t) * map = MAP_(private)( join );

  MAP_IDX_T * chain = MAP_(private_chain)( map );
  for( ulong chain_idx=0UL; chain_idx<map->chain_cnt; chain_idx++ ) chain[ chain_idx ] = MAP_(private_box)( MAP_(private_idx_null)() );

# if MAP_COUNT
  map->ele_cnt = 0UL;
# endif
}

MAP_IMPL_STATIC ulong
MAP_(idx_query)( MAP_(t) *         join,
                 MAP_KEY_T const * key,
                 ulong             sentinel,
                 MAP_ELE_T *       pool ) {
  MAP_(private_t) * map = MAP_(private)( join );

  /* Find the key */

  MAP_IDX_T * head = MAP_(private_chain)( map ) + MAP_(private_chain_idx)( key, MAP_HASH_SEED(map), map->chain_cnt );
  MAP_IDX_T * cur  = head;
  for(;;) {
    ulong ele_idx = MAP_(private_unbox)( *cur );
    if( FD_UNLIKELY( MAP_(private_idx_is_null)( ele_idx ) ) ) break; /* optimize for found */
    if( FD_LIKELY( MAP_(key_eq)( key, &pool[ ele_idx ].MAP_KEY ) ) ) { /* optimize for found */
      /* Found, move it to the front of the chain */
      if( FD_UNLIKELY( cur!=head ) ) { /* Assume already at head from previous query */
#if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
        if( FD_UNLIKELY( !MAP_(private_idx_is_null)( pool[ ele_idx ].MAP_NEXT ) ) ) pool[ pool[ ele_idx ].MAP_NEXT ].MAP_PREV = pool[ ele_idx ].MAP_PREV;
        pool[ ele_idx ].MAP_PREV = MAP_(private_box)( MAP_(private_idx_null)() );
        pool[ *head   ].MAP_PREV = MAP_(private_box)( ele_idx );
#endif
        *cur = pool[ ele_idx ].MAP_NEXT;
        pool[ ele_idx ].MAP_NEXT = *head;
        *head = MAP_(private_box)( ele_idx );
      }
      return ele_idx;
    }
    cur = &pool[ ele_idx ].MAP_NEXT; /* Retain the pointer to next so we can rewrite it later. */
  }

  /* Not found */

  return sentinel;
}

MAP_IMPL_STATIC MAP_(t) *
MAP_(idx_insert)( MAP_(t) *   join,
                  ulong       ele_idx,
                  MAP_ELE_T * pool ) {
# if FD_TMPL_USE_HANDHOLDING && !MAP_MULTI
  if( FD_UNLIKELY( !MAP_(private_idx_is_null)( MAP_(idx_query)( join, &pool[ ele_idx ].MAP_KEY, MAP_(private_idx_null)(), pool ) ) ) ) {
    FD_LOG_CRIT(( "ele_idx already in map" ));
  }
# endif
  MAP_(private_t) * map = MAP_(private)( join );

  MAP_IDX_T * head = MAP_(private_chain)( map ) + MAP_(private_chain_idx)( &pool[ ele_idx ].MAP_KEY, MAP_HASH_SEED(map), map->chain_cnt );

# if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
  if( FD_UNLIKELY( !MAP_(private_idx_is_null)( *head ) ) ) pool[ *head ].MAP_PREV = MAP_(private_box)( ele_idx );
  pool[ ele_idx ].MAP_PREV = MAP_(private_box)( MAP_(private_idx_null)() );
# endif
  pool[ ele_idx ].MAP_NEXT = *head;
# if MAP_INSERT_FENCE
  FD_COMPILER_MFENCE();
# endif
  *head = MAP_(private_box)( ele_idx );
# if MAP_COUNT
  map->ele_cnt++;
# endif

  return join;
}

MAP_IMPL_STATIC ulong
MAP_(idx_remove)( MAP_(t) *         join,
                  MAP_KEY_T const * key,
                  ulong             sentinel,
                  MAP_ELE_T *       pool ) {
  MAP_(private_t) * map = MAP_(private)( join );

  /* Find the key */

  MAP_IDX_T * cur = MAP_(private_chain)( map ) + MAP_(private_chain_idx)( key, MAP_HASH_SEED(map), map->chain_cnt );
  for(;;) {
    ulong ele_idx = MAP_(private_unbox)( *cur );
    if( FD_UNLIKELY( MAP_(private_idx_is_null)( ele_idx ) ) ) break; /* optimize for found (it is remove after all) */
    if( FD_LIKELY( MAP_(key_eq)( key, &pool[ ele_idx ].MAP_KEY ) ) ) { /* " */
      *cur = pool[ ele_idx ].MAP_NEXT;
#if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
    if( FD_UNLIKELY( !MAP_(private_idx_is_null)( pool[ ele_idx ].MAP_NEXT ) ) ) pool[ pool[ ele_idx ].MAP_NEXT ].MAP_PREV = pool[ ele_idx ].MAP_PREV;
#endif
#if MAP_COUNT
      map->ele_cnt--;
#endif
      return ele_idx;
    }
    cur = &pool[ ele_idx ].MAP_NEXT; /* Retain the pointer to next so we can rewrite it later. */
  }

  /* Not found */

  return sentinel;
}

#if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
MAP_IMPL_STATIC void
MAP_(idx_remove_fast)( MAP_(t) *   join,
                       ulong       ele_idx,
                       MAP_ELE_T * pool ) {
  MAP_(private_t) * map = MAP_(private)( join );

  MAP_ELE_T * ele = pool+ele_idx;

  if( FD_UNLIKELY( !MAP_(private_idx_is_null)( ele->MAP_NEXT ) ) )          pool[ ele->MAP_NEXT ].MAP_PREV = ele->MAP_PREV;

  if( FD_UNLIKELY( !MAP_(private_idx_is_null)( ele->MAP_PREV ) ) )          pool[ ele->MAP_PREV ].MAP_NEXT = ele->MAP_NEXT;
  else { MAP_(private_chain)( map )[ MAP_(private_chain_idx)( &ele->MAP_KEY, MAP_HASH_SEED(map), map->chain_cnt ) ] = ele->MAP_NEXT; }

#if MAP_COUNT
  map->ele_cnt--;
#endif
}

MAP_IMPL_STATIC MAP_ELE_T *
MAP_(ele_remove_fast)( MAP_(t) *   join,
                       MAP_ELE_T * ele,
                       MAP_ELE_T * pool  ) {
  MAP_(idx_remove_fast)( join, (ulong)(ele-pool), pool );
  return ele;
}
#endif

FD_FN_PURE MAP_IMPL_STATIC ulong
MAP_(idx_query_const)( MAP_(t) const *   join,
                       MAP_KEY_T const * key,
                       ulong             sentinel,
                       MAP_ELE_T const * pool ) {
  MAP_(private_t) const * map = MAP_(private_const)( join );

  /* Find the key */

  MAP_IDX_T const * cur = MAP_(private_chain_const)( map ) + MAP_(private_chain_idx)( key, MAP_HASH_SEED(map), map->chain_cnt );
  for(;;) {
    ulong ele_idx = MAP_(private_unbox)( *cur );
    if( FD_UNLIKELY( MAP_(private_idx_is_null)( ele_idx ) ) ) break; /* optimize for found */
    if( FD_LIKELY( MAP_(key_eq)( key, &pool[ ele_idx ].MAP_KEY ) ) ) return ele_idx; /* optimize for found */
    cur = &pool[ ele_idx ].MAP_NEXT;
  }

  /* Not found */

  return sentinel;
}

#if MAP_MULTI!=0

FD_FN_PURE MAP_IMPL_STATIC ulong
MAP_(idx_next_const)( ulong             prev,     // Previous result of mymap_idx_query_const
                      ulong             sentinel, // Value to return on failure
                      MAP_ELE_T const * pool ) {  // Current local join to element storage
  /* Go to next element in chain */

  MAP_ELE_T const * prev_ele = &pool[ prev ];
  MAP_IDX_T const * cur = &prev_ele->MAP_NEXT;
  for(;;) {
    ulong ele_idx = MAP_(private_unbox)( *cur );
    if( FD_UNLIKELY( MAP_(private_idx_is_null)( ele_idx ) ) ) break; /* optimize for found */
    if( FD_LIKELY( MAP_(key_eq)( &prev_ele->MAP_KEY, &pool[ ele_idx ].MAP_KEY ) ) ) return ele_idx; /* optimize for found */
    cur = &pool[ ele_idx ].MAP_NEXT;
  }

  /* Not found */

  return sentinel;
}

#endif /* MAP_MULTI!=0 */

MAP_IMPL_STATIC int
MAP_(verify)( MAP_(t) const *   join,
              ulong             ele_max,
              MAP_ELE_T const * pool ) {

# define MAP_TEST(c) do {                                                        \
    if( FD_UNLIKELY( !(c) ) ) { FD_LOG_WARNING(( "FAIL: %s", #c )); return -1; } \
  } while(0)

  /* Validate input arguments */

  MAP_TEST( join );
  MAP_TEST( ele_max<=MAP_(ele_max)() );
  MAP_TEST( (!!pool) | (!ele_max) );

  /* Validate metadata */

  MAP_(private_t) const * map = MAP_(private_const)( join );

  MAP_TEST( map->magic==MAP_MAGIC );

  void const * seed = MAP_HASH_SEED(map);
  /* seed is arbitrary */

  ulong chain_cnt = map->chain_cnt;
  MAP_TEST( fd_ulong_is_pow2( chain_cnt ) );
  MAP_TEST( chain_cnt<=MAP_(chain_max)()  );

  /* Visit each map entry, doing simple chain integrity checks */

  MAP_IDX_T const * chain = MAP_(private_chain_const)( map );

  ulong ele_cnt = 0UL; (void)ele_cnt;
  ulong rem = ele_max; /* We can visit at most ele_max elements */
  for( ulong chain_idx=0UL; chain_idx<chain_cnt; chain_idx++ ) {
    ulong prev_ele = MAP_(private_idx_null)();
    (void)prev_ele;
    for( ulong ele_idx = MAP_(private_unbox)( chain[ chain_idx ] );
         !MAP_(private_idx_is_null)( ele_idx );
         ele_idx = MAP_(private_unbox)( pool[ ele_idx ].MAP_NEXT ) ) {
      MAP_TEST( rem ); rem--;                                                                      /* Check for cycles */
      MAP_TEST( ele_idx<ele_max );                                                                 /* Check valid element index */
      MAP_TEST( MAP_(private_chain_idx)( &pool[ ele_idx ].MAP_KEY, seed, chain_cnt )==chain_idx ); /* Check in correct chain */
#if MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
      MAP_TEST( pool[ ele_idx ].MAP_PREV==prev_ele );
      prev_ele = ele_idx;
#endif
      ele_cnt++;
    }
  }

# if MAP_COUNT
  MAP_TEST( MAP_(ele_cnt)( join )==ele_cnt );
# endif

  /* At this point, we know that there are no cycles in the map chains,
     all indices are inbounds and elements are in the correct chains for
     probes.  It is possible for there to be keys that have been
     inserted more than once though.  We visit all the nodes a second
     time and make sure each probe resolves to itself to prove the key
     of every element in the map is unique.  (We could do this faster if
     we could tag the elements but this verify is written to not modify
     any memory.) */

  for( ulong chain_idx=0UL; chain_idx<chain_cnt; chain_idx++ )
    for( ulong ele_idx = MAP_(private_unbox)( chain[ chain_idx ] );
         !MAP_(private_idx_is_null)( ele_idx );
         ele_idx = MAP_(private_unbox)( pool[ ele_idx ].MAP_NEXT ) ) {
#if MAP_MULTI==0
      MAP_TEST( MAP_(idx_query_const)( join, &pool[ ele_idx ].MAP_KEY, ULONG_MAX, pool )==ele_idx );
#else
      ulong idx2;
      for (idx2 = MAP_(idx_query_const)( join, &pool[ ele_idx ].MAP_KEY, ULONG_MAX, pool );
           idx2 != ULONG_MAX && idx2 != ele_idx;
           idx2 = MAP_(idx_next_const)( idx2, ULONG_MAX, pool )) ;
      MAP_TEST( idx2 == ele_idx );
#endif
    }

# undef MAP_TEST

  return 0;
}

#undef MAP_IMPL_STATIC

#endif

#if MAP_IMPL_STYLE==0 || MAP_IMPL_STYLE==1 /* need inlines */

FD_PROTOTYPES_BEGIN

static inline MAP_(t) *
MAP_(ele_insert)( MAP_(t) *   join,
                  MAP_ELE_T * ele,
                  MAP_ELE_T * pool ) {
  return MAP_(idx_insert)( join, (ulong)(ele-pool), pool );
}

static inline MAP_ELE_T *
MAP_(ele_remove)( MAP_(t) *         join,
                  MAP_KEY_T const * key,
                  MAP_ELE_T *       sentinel,
                  MAP_ELE_T *       pool ) {
  ulong ele_idx = MAP_(idx_remove)( join, key, MAP_(private_idx_null)(), pool );
  return fd_ptr_if( !MAP_(private_idx_is_null)( ele_idx ), (MAP_ELE_T       *)( (ulong)pool + (ele_idx * sizeof(MAP_ELE_T)) ), sentinel );
}

FD_FN_PURE static inline MAP_ELE_T *
MAP_(ele_query)( MAP_(t) *         join,
                 MAP_KEY_T const * key,
                 MAP_ELE_T *       sentinel,
                 MAP_ELE_T *       pool ) {
  ulong ele_idx = MAP_(idx_query)( join, key, MAP_(private_idx_null)(), pool );
  return fd_ptr_if( !MAP_(private_idx_is_null)( ele_idx ), (MAP_ELE_T       *)( (ulong)pool + (ele_idx * sizeof(MAP_ELE_T)) ), sentinel );
}

FD_FN_PURE static inline MAP_ELE_T const *
MAP_(ele_query_const)( MAP_(t) const *   join,
                       MAP_KEY_T const * key,
                       MAP_ELE_T const * sentinel,
                       MAP_ELE_T const * pool ) {
  ulong ele_idx = MAP_(idx_query_const)( join, key, MAP_(private_idx_null)(), pool );
  return fd_ptr_if( !MAP_(private_idx_is_null)( ele_idx ), (MAP_ELE_T const *)( (ulong)pool + (ele_idx * sizeof(MAP_ELE_T)) ), sentinel );
}

#if MAP_MULTI!=0

FD_FN_PURE static inline MAP_ELE_T const *        // Found element on success (will be from pool), sentinel on failure
MAP_(ele_next_const)( MAP_ELE_T const * prev,     // Previous result of mymap_ele_query_const
                      MAP_ELE_T const * sentinel, // Value to return if key not in map
                      MAP_ELE_T const * pool ) {  // Current local join to element storage
         ulong ele_idx = MAP_(idx_next_const)( (ulong)(prev-pool), MAP_(private_idx_null)(), pool );
  return fd_ptr_if( !MAP_(private_idx_is_null)( ele_idx ), pool + ele_idx, sentinel );
}

#endif /* MAP_MULTI!=0 */

FD_PROTOTYPES_END

#endif

#undef MAP_

#undef MAP_IMPL_STYLE
#undef MAP_MAGIC
#undef MAP_KEY_HASH
#undef MAP_HASH_SEED
#undef MAP_KEY_EQ
#undef MAP_NEXT
#undef MAP_PREV
#undef MAP_IDX_T
#undef MAP_KEY
#undef MAP_KEY_T
#undef MAP_ELE_T
#undef MAP_NAME
#undef MAP_MULTI
#undef MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL
#undef MAP_INSERT_FENCE
#undef MAP_COUNT
