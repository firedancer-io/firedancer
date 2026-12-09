/* fd_aes_base_x86.c provides the AES-NI implementation of fd_aes_base
   (key expansion and single-block encrypt/decrypt). */

#include "fd_aes_base.h"
#include "../../util/simd/fd_sse.h"

/* expand_encrypt_key expands a 16-, 24-, or 32-byte AES key into
   11, 13, or 15 16-byte encryption round keys at out_enc.  Returns the
   round count (10, 12, or 14). */

FD_FN_SENSITIVE static ulong
expand_encrypt_key( uchar *       out_enc,
                    uchar const * keyp,
                    ulong         key_sz ) {
  vb_t v0   = vb_ldu( keyp );
  vb_t rcon = vu_one();

# define EXPAND_PREFIX( v ) do {                   \
    (v) = vu_xor( (v), _mm_slli_si128( (v), 4 ) ); \
    (v) = vu_xor( (v), _mm_slli_si128( (v), 8 ) ); \
  } while(0)

  switch( key_sz ) {
  case 16UL: {
    vb_t rot = vu_bcast( 0x0c0f0e0dU );
    vb_stu( out_enc, v0 );
    for( ulong i=1UL; i<=8UL; i++ ) {
      vb_t v2 = _mm_aesenclast_si128( _mm_shuffle_epi8( v0, rot ), rcon );
      rcon = vu_shl( rcon, 1 );
      EXPAND_PREFIX( v0 );
      v0 = vu_xor( v0, v2 );
      vb_stu( out_enc + i*16UL, v0 );
    }
    rcon = vu_bcast( 0x1bU );
    for( ulong i=9UL; i<=10UL; i++ ) {
      vb_t v2 = _mm_aesenclast_si128( _mm_shuffle_epi8( v0, rot ), rcon );
      rcon = vu_shl( rcon, 1 );
      EXPAND_PREFIX( v0 );
      v0 = vu_xor( v0, v2 );
      vb_stu( out_enc + i*16UL, v0 );
    }
    return 10UL;
  }
  case 24UL: {
    vb_t rot = vu_bcast( 0x04070605U );
    vb_t v1  = _mm_loadl_epi64( (__m128i_u const *)(keyp+16) );
    vb_stu( out_enc, v0 );
    _mm_storel_epi64( (__m128i_u *)(out_enc+16), v1 );
    for( ulong off=24UL; off<=168UL; off+=24UL ) {
      vb_t v2 = _mm_aesenclast_si128( _mm_shuffle_epi8( v1, rot ), rcon );
      rcon = vu_shl( rcon, 1 );
      EXPAND_PREFIX( v0 );
      v0 = vu_xor( v0, v2 );
      v1 = vu_xor( v1, _mm_slli_si128( v1, 4 ) );
      v1 = vu_xor( v1, _mm_shuffle_epi32( v0, 0xff ) );
      vb_stu( out_enc + off, v0 );
      _mm_storel_epi64( (__m128i_u *)(out_enc + off + 16UL), v1 );
    }
    vb_t v2 = _mm_aesenclast_si128( _mm_shuffle_epi8( v1, rot ), rcon );
    EXPAND_PREFIX( v0 );
    v0 = vu_xor( v0, v2 );
    vb_stu( out_enc + 192UL, v0 );
    return 12UL;
  }
  case 32UL: {
    vb_t rot  = vu_bcast( 0x0c0f0e0dU );
    vb_t zero = vb_zero();
    vb_t v1   = vb_ldu( keyp+16 );
    vb_stu( out_enc,      v0 );
    vb_stu( out_enc+16UL, v1 );
    for( ulong off=32UL; off<=192UL; off+=32UL ) {
      vb_t v2 = _mm_aesenclast_si128( _mm_shuffle_epi8( v1, rot ), rcon );
      rcon = vu_shl( rcon, 1 );
      EXPAND_PREFIX( v0 );
      v0 = vu_xor( v0, v2 );
      vb_stu( out_enc + off, v0 );

      vb_t v3 = _mm_aesenclast_si128( _mm_shuffle_epi32( v0, 0xff ), zero );
      EXPAND_PREFIX( v1 );
      v1 = vu_xor( v1, v3 );
      vb_stu( out_enc + off + 16UL, v1 );
    }
    vb_t v2 = _mm_aesenclast_si128( _mm_shuffle_epi8( v1, rot ), rcon );
    EXPAND_PREFIX( v0 );
    v0 = vu_xor( v0, v2 );
    vb_stu( out_enc + 224UL, v0 );
    return 14UL;
  }
  default:
    FD_LOG_CRIT(( "invalid key_sz %lu", key_sz ));
  }
# undef EXPAND_PREFIX
}

FD_FN_SENSITIVE void
fd_aesni_set_encrypt_key( uchar const *  user_key,
                          ulong          bits,
                          fd_aes_key_t * key ) {
  if( FD_UNLIKELY( bits!=128UL && bits!=192UL && bits!=256UL ) ) {
    FD_LOG_CRIT(( "invalid AES key size %lu bits", bits ));
  }
  ulong key_sz = bits >> 3;
  expand_encrypt_key( key->rd_key[ 0 ], user_key, key_sz );
  key->key_sz = (uint)key_sz;
}

FD_FN_SENSITIVE void
fd_aesni_set_decrypt_key( uchar const *  user_key,
                          ulong          bits,
                          fd_aes_key_t * key ) {
  if( FD_UNLIKELY( bits!=128UL && bits!=192UL && bits!=256UL ) ) {
    FD_LOG_CRIT(( "invalid AES key size %lu bits", bits ));
  }
  ulong key_sz = bits >> 3;
  ulong nr     = expand_encrypt_key( key->rd_key[ 0 ], user_key, key_sz );

  /* Convert encryption round keys to the equivalent inverse cipher
     schedule in-place: reverse round key order and apply InvMixColumns
     to all intermediate round keys. */
  vb_t first = vb_ldu( key->rd_key[ 0  ] );
  vb_t last  = vb_ldu( key->rd_key[ nr ] );
  vb_stu( key->rd_key[ 0  ], last  );
  vb_stu( key->rd_key[ nr ], first );
  for( ulong i=1UL; i<nr/2UL; i++ ) {
    vb_t lo = _mm_aesimc_si128( vb_ldu( key->rd_key[ i    ] ) );
    vb_t hi = _mm_aesimc_si128( vb_ldu( key->rd_key[ nr-i ] ) );
    vb_stu( key->rd_key[ i    ], hi );
    vb_stu( key->rd_key[ nr-i ], lo );
  }
  vb_stu( key->rd_key[ nr/2UL ], _mm_aesimc_si128( vb_ldu( key->rd_key[ nr/2UL ] ) ) );

  key->key_sz = (uint)key_sz;
}

#if __has_attribute(zero_call_used_regs)
#define FD_AES_ZERO_REGS __attribute__((zero_call_used_regs("used")))
#else
#define FD_AES_ZERO_REGS
#endif

FD_AES_ZERO_REGS void
fd_aesni_encrypt( uchar const *        in,
                  uchar *              out,
                  fd_aes_key_t const * key ) {
  vb_t s = vu_xor( vb_ldu( in ), vb_ldu( key->rd_key[ 0 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 1 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 2 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 3 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 4 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 5 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 6 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 7 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 8 ] ) );
  s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 9 ] ) );
  if( FD_LIKELY( key->key_sz==16U ) ) {
    s = _mm_aesenclast_si128( s, vb_ldu( key->rd_key[ 10 ] ) );
  } else {
    s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 10 ] ) );
    s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 11 ] ) );
    if( key->key_sz==24U ) {
      s = _mm_aesenclast_si128( s, vb_ldu( key->rd_key[ 12 ] ) );
    } else {
      s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 12 ] ) );
      s = _mm_aesenc_si128( s, vb_ldu( key->rd_key[ 13 ] ) );
      s = _mm_aesenclast_si128( s, vb_ldu( key->rd_key[ 14 ] ) );
    }
  }
  vb_stu( out, s );
}

FD_AES_ZERO_REGS void
fd_aesni_decrypt( uchar const *        in,
                  uchar *              out,
                  fd_aes_key_t const * key ) {
  vb_t s = vu_xor( vb_ldu( in ), vb_ldu( key->rd_key[ 0 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 1 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 2 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 3 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 4 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 5 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 6 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 7 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 8 ] ) );
  s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 9 ] ) );
  if( FD_LIKELY( key->key_sz==16U ) ) {
    s = _mm_aesdeclast_si128( s, vb_ldu( key->rd_key[ 10 ] ) );
  } else {
    s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 10 ] ) );
    s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 11 ] ) );
    if( key->key_sz==24U ) {
      s = _mm_aesdeclast_si128( s, vb_ldu( key->rd_key[ 12 ] ) );
    } else {
      s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 12 ] ) );
      s = _mm_aesdec_si128( s, vb_ldu( key->rd_key[ 13 ] ) );
      s = _mm_aesdeclast_si128( s, vb_ldu( key->rd_key[ 14 ] ) );
    }
  }
  vb_stu( out, s );
}
