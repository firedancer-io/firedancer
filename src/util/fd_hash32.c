#include "fd_hash32.h"

#if FD_HASH32_HAS_AES

void
fd_hash32_private_seed_expand( ulong   scalar,
                               ulong * out,
                               ulong   blk_cnt ) {
  /* Full AES-128 in counter mode under a key containing the scalar seed
     and a fixed domain.  Use all ten rounds: a non-cryptographic
     expansion would not justify treating the masks as private hash
     state.  Done once at object creation, never while hashing.  The key
     still has only 64 bits of entropy. */
  __m128i keys[11];
  keys[0] = _mm_set_epi64x( (long)0x66645f6861736832UL, (long)scalar );
#define FD_HASH32_KEY(i,rcon) keys[i] = fd_hash32_private_key_expand( keys[(i)-1], _mm_aeskeygenassist_si128( keys[(i)-1], rcon ) )
  FD_HASH32_KEY( 1, 0x01 ); FD_HASH32_KEY( 2, 0x02 );
  FD_HASH32_KEY( 3, 0x04 ); FD_HASH32_KEY( 4, 0x08 );
  FD_HASH32_KEY( 5, 0x10 ); FD_HASH32_KEY( 6, 0x20 );
  FD_HASH32_KEY( 7, 0x40 ); FD_HASH32_KEY( 8, 0x80 );
  FD_HASH32_KEY( 9, 0x1b ); FD_HASH32_KEY(10, 0x36 );
#undef FD_HASH32_KEY
  for( ulong ctr=0UL; ctr<blk_cnt; ctr++ ) {
    __m128i state = _mm_xor_si128( _mm_set_epi64x( 0L, (long)ctr ), keys[0] );
    for( uint round=1U; round<10U; round++ ) state = _mm_aesenc_si128( state, keys[round] );
    state = _mm_aesenclast_si128( state, keys[10] );
    _mm_storeu_si128( (__m128i *)(out+2UL*ctr), state );
  }
}

void
fd_hash32_private_seed_prep( fd_hash32_seed_t * seed32,
                             ulong const        mask[4] ) {
  /* Cache the fixed-length initial round for both independent lanes. */
  __m128i length_tag = _mm_set_epi64x( (long)(32UL*0x0001000100010001UL), 0L );
  for( ulong lane=0UL; lane<2UL; lane++ ) {
    __m128i state = _mm_loadu_si128( (__m128i const *)(mask+2UL*lane) );
    state = _mm_xor_si128( state, length_tag );
    state = _mm_aesenc_si128( state, state );
    _mm_storeu_si128( (__m128i *)(seed32->key+2UL*lane), state );
  }
}

#endif /* FD_HASH32_HAS_AES */

fd_hash32_seed_t *
fd_hash32_seed_init( fd_hash32_seed_t * seed32,
                     ulong              seed ) {
#if FD_HASH32_HAS_AES
  ulong mask[4];
  fd_hash32_private_seed_expand( seed, mask, 2UL );
  fd_hash32_private_seed_prep( seed32, mask );
#else
  seed32->key[0] = seed;
  seed32->key[1] = 0UL;
  seed32->key[2] = 0UL;
  seed32->key[3] = 0UL;
#endif
  return seed32;
}
