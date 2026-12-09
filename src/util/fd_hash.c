#include "fd_hash.h"
#include "fd_hash_aes.h"

#if !FD_HASH_HAS_AES
#define FD_XXHASH_ENABLE_XXH3
#define XXH_INLINE_ALL
#define XXH_NAMESPACE fd_hash_xxh_
#include "../third_party/zstd/lib/common/xxhash.h"
#endif

/* Public fixed seed for bounded, unseeded tables.  Not private state.
   AES constants are AES128(counter, {0,domain}), counters 0 through 7;
   the initial member also caches fixed-32 length preparation. */
fd_hash_seed_t const fd_hash_seed_zero = {
#if FD_HASH_HAS_AES
  .seed32 = {{ 0x0a88e802128ed889UL, 0xc48f844676486e40UL, 0x50929d63afe57a71UL, 0x8e3546be9ea561ceUL }},
  .key = {
    0xd30f1210b7e01af2UL, 0x5cce158efce12151UL, 0xd85604e915cfee47UL, 0x9ab9fa27e00dd660UL,
    0x90866fa22e157fd2UL, 0xc25a5538c13022f6UL, 0xc0610ceb1af955deUL, 0xf6a8dc612baaa5bbUL,
    0xce1611159e39b9d0UL, 0xad8951613691d721UL, 0x510bff7b6576a855UL, 0x5b11cba1192dda6bUL,
    0xae451890986f0f0fUL, 0x5b103af9f8ff3732UL, 0xbc9c511d1000b204UL, 0xe0d6aec51cd17de0UL
  }
#else
  .seed32 = {{ 0UL, 0UL, 0UL, 0UL }},
  .key = { 0UL }
#endif
};

fd_hash_seed_t *
fd_hash_seed_init( fd_hash_seed_t * seed, ulong scalar ) {
#if FD_HASH_HAS_AES
  /* Eight counter blocks provide distinct lane masks without new
     entropy; the first two also seed the fixed-32 cache, so seed32
     matches fd_hash32_seed_init( scalar ). */
  fd_hash32_private_seed_expand( scalar, seed->key, 8UL );
  fd_hash32_private_seed_prep( &seed->seed32, seed->key );
#else
  fd_hash32_seed_init( &seed->seed32, scalar );
  memset( seed->key, 0, sizeof(seed->key) );
  seed->key[0] = scalar;
#endif
  return seed;
}

ulong
fd_hash( fd_hash_seed_t const * seed, void const * buf, ulong sz ) {
  /* The common context already caches this length's initial round. */
  if( sz==32UL ) return fd_hash32( buf, &seed->seed32 );
#if FD_HASH_HAS_AES
  return fd_hash_private_aes_hash( seed, buf, sz, NULL, 0 );
#else
  /* XXH3 must not perform buffer-relative arithmetic on NULL. */
  static uchar const empty = 0;
  return XXH3_64bits_withSeed( sz ? buf : &empty, sz, seed->key[0] );
#endif
}

ulong
fd_hash_memcpy( fd_hash_seed_t const * seed,
                void *       FD_RESTRICT dst,
                void const * FD_RESTRICT src,
                ulong                    sz ) {
#if FD_HASH_HAS_AES
  return fd_hash_private_aes_hash( seed, src, sz, dst, 1 );
#else
  if( sz ) memcpy( dst, src, sz );
  return fd_hash( seed, src, sz );
#endif
}
