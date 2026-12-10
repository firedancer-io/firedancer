#ifndef HEADER_fd_src_util_fd_hash_aes_h
#define HEADER_fd_src_util_fd_hash_aes_h

#include "bits/fd_bits.h"

#if FD_HASH_HAS_AES
#include <immintrin.h>
/* Go-style AES schedule, with bounded overlapping short gathers.
   Copyright 2009 The Go Authors.  See NOTICE.
   AESENC includes MixColumns; these rounds are not full AES encryption. */

static inline fd_hash_u64x2_t
fd_hash_private_aesenc16( fd_hash_u64x2_t state,
                          fd_hash_u64x2_t round_key ) {
  return (fd_hash_u64x2_t)_mm_aesenc_si128( (__m128i)state, (__m128i)round_key );
}

/* The 32-byte operation applies two independent 128-bit AES rounds.
   A macro, not a function: passing or returning a 256-bit vector
   without AVX changes the ABI (-Wpsabi, fatal under -Werror). */
#if FD_HASH32_HAS_VAES
#define FD_HASH_PRIVATE_AESENC32(state,round_key) \
  ((fd_hash_u64x4_t)_mm256_aesenc_epi128( (__m256i)(state), (__m256i)(round_key) ))
#else
#define FD_HASH_PRIVATE_AESENC32(state,round_key) (__extension__({                                   \
    fd_hash_u64x4_t fd_hash_aes_s = (state);                                                         \
    fd_hash_u64x4_t fd_hash_aes_k = (round_key);                                                     \
    fd_hash_u64x2_t fd_hash_aes_lo = fd_hash_private_aesenc16(                                       \
        (fd_hash_u64x2_t){ fd_hash_aes_s[0], fd_hash_aes_s[1] },                                     \
        (fd_hash_u64x2_t){ fd_hash_aes_k[0], fd_hash_aes_k[1] } );                                   \
    fd_hash_u64x2_t fd_hash_aes_hi = fd_hash_private_aesenc16(                                       \
        (fd_hash_u64x2_t){ fd_hash_aes_s[2], fd_hash_aes_s[3] },                                     \
        (fd_hash_u64x2_t){ fd_hash_aes_k[2], fd_hash_aes_k[3] } );                                   \
    (fd_hash_u64x4_t){ fd_hash_aes_lo[0], fd_hash_aes_lo[1], fd_hash_aes_hi[0], fd_hash_aes_hi[1] }; \
  }))
#endif

/* copy is a compile-time mode at both callers.  Hash-only loads have
   no stores; copy mode writes the original bytes as they are absorbed.
   Source and destination must not overlap in copy mode. */
static inline __attribute__((always_inline)) ulong
fd_hash_private_aes_hash( fd_hash_seed_t const *   seed,
                          void const * FD_RESTRICT buf,
                          ulong                    sz,
                          void *       FD_RESTRICT dst,
                          int                      copy ) {
  uchar const * secret = (uchar const *)seed->key;
  uchar const * data   = (uchar const *)buf;
  uchar *       dest   = (uchar *)dst;

#define FD_HASH_PRIVATE_LOAD_COPY(T,off) (__extension__({   \
    ulong fd_hash_load_off = (off);                       \
    T value = FD_LOAD( T, data+fd_hash_load_off );         \
    if( copy ) FD_STORE( T, dest+fd_hash_load_off, value ); \
    value;                                               \
  }))

  /* Empty input is still keyed, but must not access buf. */
  if( FD_UNLIKELY( !sz ) ) {
    fd_hash_u64x2_t state = FD_LOAD( fd_hash_u64x2_t, secret );
    state = fd_hash_private_aesenc16( state, state );
    state = fd_hash_private_aesenc16( state, state );
    return state[0];
  }

  /* Reuse the fixed-32 cache without reading the source a second time. */
  if( copy && sz==32UL ) {
    fd_hash_u64x4_t message = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 0UL );
    return fd_hash32( &message, &seed->seed32 );
  }

  /* Repeat the low 16 length bits in the high 64 bits of each AES lane.
     For larger inputs, the block count and tail position encode the
     rest of the length. */
  ulong const encoded_len = (sz & 65535UL)*0x0001000100010001UL;

  if( sz<=16UL ) {
    fd_hash_u64x2_t state = FD_LOAD( fd_hash_u64x2_t, secret ) ^ (fd_hash_u64x2_t){ 0UL, encoded_len };
    state = fd_hash_private_aesenc16( state, state );

    /* Bounded gathers include every byte without a temporary buffer.
       Length mixing distinguishes inputs whose gathers are identical. */
    if( sz<4UL ) {
      ulong first  = (ulong)FD_HASH_PRIVATE_LOAD_COPY( uchar, 0UL );
      ulong last   = (ulong)FD_HASH_PRIVATE_LOAD_COPY( uchar, sz-1UL );
      ulong middle = (ulong)FD_HASH_PRIVATE_LOAD_COPY( uchar, sz/2UL );
      state ^= (fd_hash_u64x2_t){ first | (last<<8) | (middle<<16), 0UL };
    } else if( sz<=8UL ) {
      ulong first = (ulong)FD_HASH_PRIVATE_LOAD_COPY( uint, 0UL );
      ulong last  = (ulong)FD_HASH_PRIVATE_LOAD_COPY( uint, sz-4UL );
      state ^= (fd_hash_u64x2_t){ first | (last<<32), 0UL };
    } else {
      state ^= (fd_hash_u64x2_t){ FD_HASH_PRIVATE_LOAD_COPY( ulong, 0UL ), FD_HASH_PRIVATE_LOAD_COPY( ulong, sz-8UL ) };
    }

    for( uint round=0U; round<3U; round++ ) state = fd_hash_private_aesenc16( state, state );
    return state[0];
  }

  fd_hash_u64x4_t const length_tag = { 0UL, encoded_len, 0UL, encoded_len };
  fd_hash_u64x4_t s0 = FD_LOAD( fd_hash_u64x4_t, secret ) ^ length_tag;
  s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );

  if( sz<=32UL ) {
    fd_hash_u64x2_t first = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x2_t, 0UL );
    fd_hash_u64x2_t last  = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x2_t, sz-16UL );
    s0 ^= (fd_hash_u64x4_t){ first[0], first[1], last[0], last[1] };

    for( uint round=0U; round<3U; round++ ) s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );
    return s0[0] ^ s0[2];
  }

  fd_hash_u64x4_t s1 = FD_LOAD( fd_hash_u64x4_t, secret+32UL ) ^ length_tag;
  s1 = FD_HASH_PRIVATE_AESENC32( s1, s1 );

  if( sz<=64UL ) {
    s0 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 0UL );
    s1 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz-32UL );

    for( uint round=0U; round<3U; round++ ) {
      s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );
      s1 = FD_HASH_PRIVATE_AESENC32( s1, s1 );
    }
    s0 ^= s1;
    return s0[0] ^ s0[2];
  }

  fd_hash_u64x4_t s2 = FD_LOAD( fd_hash_u64x4_t, secret+64UL ) ^ length_tag;
  fd_hash_u64x4_t s3 = FD_LOAD( fd_hash_u64x4_t, secret+96UL ) ^ length_tag;
  s2 = FD_HASH_PRIVATE_AESENC32( s2, s2 );
  s3 = FD_HASH_PRIVATE_AESENC32( s3, s3 );

  if( sz<=128UL ) {
    /* First and last 64 bytes; overlapping loads stay within input. */
    s0 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 0UL );
    s1 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 32UL );
    s2 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz-64UL );
    s3 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz-32UL );
  } else {
    /* Start with the final 128 bytes, then absorb the prefix in blocks.
       The last prefix block may overlap the tail. */
    s0 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz-128UL );
    s1 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz- 96UL );
    s2 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz- 64UL );
    s3 ^= FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, sz- 32UL );

    ulong prefix_block_cnt = (sz-1UL)/128UL;
    do {
      s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );
      s1 = FD_HASH_PRIVATE_AESENC32( s1, s1 );
      s2 = FD_HASH_PRIVATE_AESENC32( s2, s2 );
      s3 = FD_HASH_PRIVATE_AESENC32( s3, s3 );

      fd_hash_u64x4_t m0 = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t,  0UL );
      fd_hash_u64x4_t m1 = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 32UL );
      fd_hash_u64x4_t m2 = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 64UL );
      fd_hash_u64x4_t m3 = FD_HASH_PRIVATE_LOAD_COPY( fd_hash_u64x4_t, 96UL );
      s0 = FD_HASH_PRIVATE_AESENC32( s0, m0 );
      s1 = FD_HASH_PRIVATE_AESENC32( s1, m1 );
      s2 = FD_HASH_PRIVATE_AESENC32( s2, m2 );
      s3 = FD_HASH_PRIVATE_AESENC32( s3, m3 );
      data += 128UL;
      if( copy ) dest += 128UL;
    } while( --prefix_block_cnt );
  }

  /* Finalize each state before folding: the last input XOR must pass
     through AES rounds too.  Only inputs >64 bytes reach this epilogue. */
  for( uint round=0U; round<3U; round++ ) {
    s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );
    s1 = FD_HASH_PRIVATE_AESENC32( s1, s1 );
    s2 = FD_HASH_PRIVATE_AESENC32( s2, s2 );
    s3 = FD_HASH_PRIVATE_AESENC32( s3, s3 );
  }
  s0 = (s0 ^ s1) ^ (s2 ^ s3);
  return s0[0] ^ s0[2];
}
#undef FD_HASH_PRIVATE_LOAD_COPY

/* Equal to fd_hash_private_aes_hash( seed, key||tag, 40, NULL, 0 ),
   but builds the 33..64 byte path's two input vectors from registers.
   Staging key||tag in memory and reading back the tail at offset 8
   straddles two stores and defeats store forwarding. */
static inline __attribute__((always_inline)) ulong
fd_hash_private_aes_tagged( fd_hash_seed_t const * seed,
                            void const *           key,
                            ulong                  tag ) {
  uchar const * secret = (uchar const *)seed->key;
  uchar const * k      = (uchar const *)key;
  ulong const   encoded_len = 40UL*0x0001000100010001UL;
  fd_hash_u64x4_t const length_tag = { 0UL, encoded_len, 0UL, encoded_len };

  fd_hash_u64x4_t s0 = FD_LOAD( fd_hash_u64x4_t, secret      ) ^ length_tag;
  fd_hash_u64x4_t s1 = FD_LOAD( fd_hash_u64x4_t, secret+32UL ) ^ length_tag;
  s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );
  s1 = FD_HASH_PRIVATE_AESENC32( s1, s1 );

  s0 ^= FD_LOAD( fd_hash_u64x4_t, k );
  s1 ^= (fd_hash_u64x4_t){ FD_LOAD( ulong, k+8UL ), FD_LOAD( ulong, k+16UL ), FD_LOAD( ulong, k+24UL ), tag };

  for( uint round=0U; round<3U; round++ ) {
    s0 = FD_HASH_PRIVATE_AESENC32( s0, s0 );
    s1 = FD_HASH_PRIVATE_AESENC32( s1, s1 );
  }
  s0 ^= s1;
  return s0[0] ^ s0[2];
}
#undef FD_HASH_PRIVATE_AESENC32
#endif /* FD_HASH_HAS_AES */

#endif /* HEADER_fd_src_util_fd_hash_aes_h */
