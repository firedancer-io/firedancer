#include "fd_blockhashes.h"

fd_blockhashes_t *
fd_blockhashes_init( fd_blockhashes_t * mem,
                     ulong              seed ) {
  if( FD_UNLIKELY( !mem ) ) {
    FD_LOG_WARNING(( "NULL mem" ));
    return NULL;
  }
  FD_TEST( fd_blockhash_deq_join( fd_blockhash_deq_new( &mem->d ) ) );
  memset( mem->d.deque, 0x5a, sizeof(fd_blockhash_info_t) * FD_BLOCKHASHES_DEQ_MAX );
  mem->seed = seed;
  fd_memset( mem->head, 0xff, sizeof(mem->head) );
  fd_memset( mem->next, 0xff, sizeof(mem->next) );
  return mem;
}

FD_FN_PURE static inline ulong
fd_blockhash_map_chain_idx( fd_blockhashes_t const * blockhashes,
                            fd_hash_t const *        hash ) {
  return fd_hash32( hash->uc, blockhashes->seed ) & (FD_BLOCKHASH_MAP_CHAIN_MAX-1UL);
}

FD_FN_PURE static inline ushort
fd_blockhash_map_idx_query_const( fd_blockhashes_t const * blockhashes,
                                  fd_hash_t const *        hash ) {
  ulong chain_idx = fd_blockhash_map_chain_idx( blockhashes, hash );
  for( ushort idx=blockhashes->head[ chain_idx ]; idx!=USHORT_MAX; idx=blockhashes->next[ idx ] ) {
    if( FD_LIKELY( fd_hash_eq( hash, &blockhashes->d.deque[ idx ].hash ) ) ) return idx;
  }
  return USHORT_MAX;
}

void
fd_blockhash_map_idx_insert( fd_blockhashes_t * blockhashes,
                             ulong              idx ) {
  ulong chain_idx = fd_blockhash_map_chain_idx( blockhashes, &blockhashes->d.deque[ idx ].hash );
  blockhashes->next[ idx       ] = blockhashes->head[ chain_idx ];
  blockhashes->head[ chain_idx ] = (ushort)idx;
}

static inline void
fd_blockhash_map_ele_remove( fd_blockhashes_t *          blockhashes,
                             fd_blockhash_info_t const * info ) {
  ushort idx       = (ushort)(info-blockhashes->d.deque);
  ulong  chain_idx = fd_blockhash_map_chain_idx( blockhashes, &info->hash );
  for( ushort * link=&blockhashes->head[ chain_idx ]; *link!=USHORT_MAX; link=&blockhashes->next[ *link ] ) {
    if( *link==idx ) {
      *link = blockhashes->next[ idx ];
      return;
    }
  }
}

void
fd_blockhashes_pop_new( fd_blockhashes_t * blockhashes ) {
  if( FD_UNLIKELY( fd_blockhash_deq_empty( blockhashes->d.deque ) ) ) return;
  fd_blockhash_info_t * info = fd_blockhash_deq_pop_tail_nocopy( blockhashes->d.deque );
  fd_blockhash_map_ele_remove( blockhashes, info );
}

fd_blockhash_info_t *
fd_blockhashes_push_new( fd_blockhashes_t * blockhashes,
                         fd_hash_t const *  hash ) {
  if( FD_UNLIKELY( fd_blockhash_deq_full( blockhashes->d.deque ) ) ) {
    fd_blockhash_info_t * old = fd_blockhash_deq_pop_head_nocopy( blockhashes->d.deque );
    fd_blockhash_map_ele_remove( blockhashes, old );
  }
  if( FD_UNLIKELY( fd_blockhash_map_idx_query_const( blockhashes, hash )!=USHORT_MAX ) ) {
    char bh_cstr[ FD_BASE58_ENCODED_32_SZ ]; fd_base58_encode_32( hash->uc, NULL, bh_cstr );
    FD_LOG_CRIT(( "Attempted to register duplicate blockhash %s", bh_cstr ));
  }

  ulong hash_index = 0UL;
  if( FD_LIKELY( !fd_blockhash_deq_empty( blockhashes->d.deque ) ) ) {
    hash_index = fd_blockhash_deq_peek_tail_const( blockhashes->d.deque )->hash_index + 1UL;
  }

  fd_blockhash_info_t * info = fd_blockhash_deq_push_tail_nocopy( blockhashes->d.deque );
  *info = (fd_blockhash_info_t) { .hash = *hash, .hash_index = hash_index };

  fd_blockhash_map_idx_insert( blockhashes, (ulong)(info-blockhashes->d.deque) );

  return info;
}

FD_FN_PURE int
fd_blockhashes_check_age( fd_blockhashes_t const * blockhashes,
                          fd_hash_t const *        blockhash,
                          ulong                    max_age ) {
  ushort idx = fd_blockhash_map_idx_query_const( blockhashes, blockhash );
  if( FD_UNLIKELY( idx==USHORT_MAX ) ) return 0;
  return fd_blockhashes_age( blockhashes, &blockhashes->d.deque[ idx ] )<=max_age;
}
