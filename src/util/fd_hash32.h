#ifndef HEADER_fd_src_util_fd_hash32_h
#define HEADER_fd_src_util_fd_hash32_h

#include "bits/fd_uwide.h"

#if FD_HAS_AESNI && defined(__AES__)
#define FD_HASH32_HAS_AES 1
#include <immintrin.h>
/* Names give ulong lane counts.  Alignment one permits unaligned
   FD_LOAD even in direct-access builds.  Declaring the 256-bit type is
   fine without AVX; only passing or returning it changes the ABI. */
typedef ulong fd_hash_u64x2_t __attribute__((vector_size(16),aligned(1),may_alias));
typedef ulong fd_hash_u64x4_t __attribute__((vector_size(32),aligned(1),may_alias));
#else
#define FD_HASH32_HAS_AES 0
#endif

#if FD_HASH32_HAS_AES && defined(__VAES__) && defined(__AVX2__)
#define FD_HASH32_HAS_VAES 1
#else
#define FD_HASH32_HAS_VAES 0
#endif

/* Prepared 32-byte, ulong-aligned hash state, owned by the shared object
   containing its table.
   Initialize once from the object's scalar seed, then borrow by address.
   Derivation does not add entropy: resistance to offline key search is
   limited to 64 bits and requires an unpredictable, private scalar seed.
   The non-AES backend retains XXH3 and has no HashDoS guarantee. */
struct fd_hash32_seed {
  ulong key[4];
};
typedef struct fd_hash32_seed fd_hash32_seed_t;

FD_PROTOTYPES_BEGIN

fd_hash32_seed_t *
fd_hash32_seed_init( fd_hash32_seed_t * seed32,
                     ulong              seed );

#if FD_HASH32_HAS_AES
static inline __m128i
fd_hash32_private_key_expand( __m128i round_key, __m128i assist ) {
  assist = _mm_shuffle_epi32( assist, 0xff );
  round_key = _mm_xor_si128( round_key, _mm_slli_si128( round_key, 4 ) );
  round_key = _mm_xor_si128( round_key, _mm_slli_si128( round_key, 8 ) );
  return _mm_xor_si128( round_key, assist );
}

/* Shared by fd_hash32_seed_init and fd_hash_seed_init.  expand writes
   blk_cnt AES-128 counter blocks (2*blk_cnt ulongs) to out; prep caches
   the fixed-32 initial round from the first two blocks. */
void
fd_hash32_private_seed_expand( ulong scalar, ulong * out, ulong blk_cnt );

void
fd_hash32_private_seed_prep( fd_hash32_seed_t * seed32, ulong const mask[4] );
#endif

static inline ulong
fd_xxh3_mix16b( ulong i0, ulong i1,
                ulong s0, ulong s1,
                ulong seed ) {
  ulong hi, lo;
  fd_uwide_mul( &hi, &lo, i0 ^ (s0 + seed), i1 ^ (s1 - seed) );
  return hi ^ lo;
}

FD_FN_PURE static inline ulong
fd_hash32_private_xxh3( uchar const key[32],
                         ulong       seed ) {
  ulong k0 = FD_LOAD( ulong, key+ 0 );
  ulong k1 = FD_LOAD( ulong, key+ 8 );
  ulong k2 = FD_LOAD( ulong, key+16 );
  ulong k3 = FD_LOAD( ulong, key+24 );
  ulong acc = 32 * 0x9E3779B185EBCA87ULL;
  acc += fd_xxh3_mix16b( k0, k1, 0xbe4ba423396cfeb8UL, 0x1cad21f72c81017cUL, seed );
  acc += fd_xxh3_mix16b( k2, k3, 0xdb979083e96dd4deUL, 0x1f67b3b7a4a44072UL, seed );
  acc = acc ^ (acc >> 37);
  acc *= 0x165667919E3779F9ULL;
  acc = acc ^ (acc >> 32);
  return acc;
}

/* Retain the original fixed-32 mapping for external fixture ordering:
   XXH3 with int128 support, the old four-word XOR hash without it. */
FD_FN_PURE static inline ulong
fd_hash32_legacy( uchar const key[32],
                  ulong       seed ) {
#if FD_HAS_INT128
  return fd_hash32_private_xxh3( key, seed );
#else
  return (fd_ulong_hash( seed ^ (1UL<<0) ^ FD_LOAD( ulong, key+ 0 ) ) ^
          fd_ulong_hash( seed ^ (1UL<<1) ^ FD_LOAD( ulong, key+ 8 ) ) ) ^
         (fd_ulong_hash( seed ^ (1UL<<2) ^ FD_LOAD( ulong, key+16 ) ) ^
          fd_ulong_hash( seed ^ (1UL<<3) ^ FD_LOAD( ulong, key+24 ) ) );
#endif
}

/* Hash exactly 32 readable bytes.  Loads permit unaligned keys.  The
   two AES lanes are independent; only their final low words are folded.
   The three final rounds follow the Go runtime AES hash construction
   (see NOTICE).  Length/key preparation is not on this path. */
FD_FN_PURE __attribute__((nonnull(1,2))) static inline ulong
fd_hash32( void const *             key,
           fd_hash32_seed_t const * seed32 ) {
#if FD_HASH32_HAS_VAES
  fd_hash_u64x4_t state = FD_LOAD( fd_hash_u64x4_t, key ) ^ FD_LOAD( fd_hash_u64x4_t, seed32->key );
  for( uint round=0U; round<3U; round++ ) {
    state = (fd_hash_u64x4_t)_mm256_aesenc_epi128( (__m256i)state, (__m256i)state );
  }
  return state[0] ^ state[2];
#elif FD_HASH32_HAS_AES
  fd_hash_u64x2_t s0 = FD_LOAD( fd_hash_u64x2_t, (uchar const *)key      ) ^ FD_LOAD( fd_hash_u64x2_t, seed32->key   );
  fd_hash_u64x2_t s1 = FD_LOAD( fd_hash_u64x2_t, (uchar const *)key+16UL ) ^ FD_LOAD( fd_hash_u64x2_t, seed32->key+2 );
  for( uint round=0U; round<3U; round++ ) {
    s0 = (fd_hash_u64x2_t)_mm_aesenc_si128( (__m128i)s0, (__m128i)s0 );
    s1 = (fd_hash_u64x2_t)_mm_aesenc_si128( (__m128i)s1, (__m128i)s1 );
  }
  return s0[0] ^ s1[0];
#else
  return fd_hash32_private_xxh3( (uchar const *)key, seed32->key[0] );
#endif
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_util_fd_hash32_h */
