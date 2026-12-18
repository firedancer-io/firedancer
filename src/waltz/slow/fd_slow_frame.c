#include "fd_slow_frame.h"

#if (defined(__AVX512BW__) || defined(__AVX2__)) && !defined(CBMC)
#include <immintrin.h>
#endif

#define FD_SLOW_MAX_STREAMS_LIMIT (1UL << 60)

/* Verify encryption level numbering for compact single-compare checks */
FD_STATIC_ASSERT( FD_SLOW_ENC_INITIAL   == 0U, enc_level_order );
FD_STATIC_ASSERT( FD_SLOW_ENC_HANDSHAKE == 1U, enc_level_order );
FD_STATIC_ASSERT( FD_SLOW_ENC_APP       == 2U, enc_level_order );
FD_STATIC_ASSERT( FD_SLOW_ENC_ZERO_RTT  == 3U, enc_level_order );

/* Single-compare RFC 9000 Table 3 encryption level legality predicates */
#define ENC_ALLOW_ALL(lvl)   ( (lvl) <= 3U )
#define ENC_ALLOW_IH1(lvl)   ( (lvl) <= 2U )
#define ENC_ALLOW_01(lvl)    ( ((lvl) - 2U) <= 1U )
#define ENC_ALLOW_1ONLY(lvl) ( (lvl) == 2U )

static inline ulong
fail_err( uint * err_out,
          uint   err ) {
  if( err_out ) *err_out = err;
  return 0UL;
}

/* Unchecked varint encoder; requires v <= FD_SLOW_VARINT_MAX and
   fd_slow_varint_sz(v) writable bytes at out (enforced under CBMC). */

static inline ulong
frame_varint_enc_unchecked( uchar * out,
                            ulong   v ) {
  __CPROVER_assert( v <= FD_SLOW_VARINT_MAX, "varint value <= FD_SLOW_VARINT_MAX" );
  __CPROVER_assert( __CPROVER_w_ok( out, fd_slow_varint_sz( v ) ), "frame varint out writable" );
  if( FD_LIKELY( v < (1UL << 6) ) ) {
    out[ 0 ] = (uchar)v;
    return 1UL;
  }
  if( FD_LIKELY( v < (1UL << 14) ) ) {
    FD_STORE( ushort, out, fd_ushort_bswap( (ushort)( 0x4000U | (uint)v ) ) );
    return 2UL;
  }
  if( FD_LIKELY( v < (1UL << 30) ) ) {
    FD_STORE( uint, out, fd_uint_bswap( 0x80000000U | (uint)v ) );
    return 4UL;
  }
  FD_STORE( ulong, out, fd_ulong_bswap( 0xc000000000000000UL | v ) );
  return 8UL;
}

/* SIMD PADDING coalescing scanners ***********************************/

/* Out-of-line SIMD scanner for exact-bounds buffers of size >= 64B (or
   >= 32B on AVX2).  Kept out-of-line to avoid vzeroupper on the 1-RTT
   STREAM/DATAGRAM/ACK paths.  Uses an overlapping final vector load
   within [0..sz) with no out-of-bounds reads. */

#if defined(__AVX512BW__) && defined(__AVX512VL__) && !defined(CBMC)
static __attribute__((noinline)) ulong
scan_padding_simd_exact( uchar const * buf,
                         ulong         sz ) {
  __CPROVER_assert( sz >= 64UL, "avx512 exact scan sz >= 64" );
  __CPROVER_assert( __CPROVER_r_ok( buf, sz ), "avx512 exact scan buf readable" );
  ulong n = 0UL;
  while( n + 64UL <= sz ) {
    __m512i v = _mm512_loadu_si512( (void const *)(buf + n) );
    ulong   m = (ulong)_mm512_test_epi8_mask( v, v );
    if( m ) return n + (ulong)fd_ulong_find_lsb( m );
    n += 64UL;
  }
  if( n < sz ) {
    ulong   rem = sz - n;
    __m512i v   = _mm512_loadu_si512( (void const *)(buf + sz - 64UL) );
    ulong   m   = (ulong)_mm512_test_epi8_mask( v, v ) >> (64UL - rem);
    if( m ) return n + (ulong)fd_ulong_find_lsb( m );
  }
  return sz;
}

/* AVX-512 PADDING scanner requiring FD_SLOW_BUF_PAD (64) tail slack. */

static __attribute__((noinline)) ulong
scan_padding_simd_padded( uchar const * buf,
                          ulong         sz ) {
  __CPROVER_assert( sz <= ULONG_MAX - FD_SLOW_BUF_PAD, "padded scan sz overflow" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( buf, sz + FD_SLOW_BUF_PAD ), "padded scan buf readable" );
  ulong n = 0UL;
  while( n < sz ) {
    __m512i v = _mm512_loadu_si512( (void const *)(buf + n) );
    ulong   m = (ulong)_mm512_test_epi8_mask( v, v );
    if( m ) {
      n += (ulong)fd_ulong_find_lsb( m );
      return n < sz ? n : sz;
    }
    n += 64UL;
  }
  return sz;
}
#elif defined(__AVX2__) && !defined(CBMC)
static __attribute__((noinline)) ulong
scan_padding_simd_exact( uchar const * buf,
                         ulong         sz ) {
  __CPROVER_assert( sz >= 32UL, "avx2 exact scan sz >= 32" );
  __CPROVER_assert( __CPROVER_r_ok( buf, sz ), "avx2 exact scan buf readable" );
  __m256i z = _mm256_setzero_si256();
  ulong   n = 0UL;
  while( n + 32UL <= sz ) {
    __m256i v = _mm256_loadu_si256( (__m256i const *)(buf + n) );
    uint    m = (uint)(~_mm256_movemask_epi8( _mm256_cmpeq_epi8( v, z ) ));
    if( m ) return n + (ulong)fd_uint_find_lsb( m );
    n += 32UL;
  }
  if( n < sz ) {
    ulong   rem = sz - n;
    __m256i v   = _mm256_loadu_si256( (__m256i const *)(buf + sz - 32UL) );
    uint    m   = (uint)(~_mm256_movemask_epi8( _mm256_cmpeq_epi8( v, z ) )) >> (32UL - rem);
    if( m ) return n + (ulong)fd_uint_find_lsb( m );
  }
  return sz;
}

static __attribute__((noinline)) ulong
scan_padding_simd_padded( uchar const * buf,
                          ulong         sz ) {
  __CPROVER_assert( sz <= ULONG_MAX - FD_SLOW_BUF_PAD, "padded scan sz overflow" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( buf, sz + FD_SLOW_BUF_PAD ), "padded scan buf readable" );
  __m256i z = _mm256_setzero_si256();
  ulong   n = 0UL;
  while( n < sz ) {
    __m256i v = _mm256_loadu_si256( (__m256i const *)(buf + n) );
    uint    m = (uint)(~_mm256_movemask_epi8( _mm256_cmpeq_epi8( v, z ) ));
    if( m ) {
      n += (ulong)fd_uint_find_lsb( m );
      return n < sz ? n : sz;
    }
    n += 32UL;
  }
  return sz;
}
#endif

static inline ulong
scan_padding_exact( uchar const * buf,
                    ulong         sz ) {
  __CPROVER_assert( !sz || __CPROVER_r_ok( buf, sz ), "scan_padding_exact buf readable" );
#if defined(__AVX512BW__) && defined(__AVX512VL__) && !defined(CBMC)
  if( sz >= 64UL ) return scan_padding_simd_exact( buf, sz );
#elif defined(__AVX2__) && !defined(CBMC)
  if( sz >= 32UL ) return scan_padding_simd_exact( buf, sz );
#endif
  ulong n = 0UL;
#if defined(CBMC) && defined(FD_SLOW_CBMC_MAX_SZ)
  __CPROVER_assert( sz <= FD_SLOW_CBMC_MAX_SZ, "cbmc scan_padding_exact sz bound" );
  for( ulong _c = 0UL; _c < (FD_SLOW_CBMC_MAX_SZ >> 3) && n + 8UL <= sz; _c++ ) {
    ulong w = FD_LOAD( ulong, buf + n );
    if( w ) return n + (ulong)( fd_ulong_find_lsb( w ) >> 3 );
    n += 8UL;
  }
  __CPROVER_assert( sz - n < 8UL, "cbmc scan_padding_exact tail < 8" );
  for( ulong _c = 0UL; _c < 7UL && n < sz && buf[ n ] == 0U; _c++ ) n++;
#else
  while( n + 8UL <= sz ) {
    ulong w = FD_LOAD( ulong, buf + n );
    if( w ) return n + (ulong)( fd_ulong_find_lsb( w ) >> 3 );
    n += 8UL;
  }
  while( n < sz && buf[ n ] == 0U ) n++;
#endif
  return n;
}

static inline ulong
scan_padding_padded( uchar const * buf,
                     ulong         sz ) {
  __CPROVER_assert( sz <= ULONG_MAX - FD_SLOW_BUF_PAD, "padded scan sz overflow" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( buf, sz + FD_SLOW_BUF_PAD ), "padded scan buf readable" );
#if ((defined(__AVX512BW__) && defined(__AVX512VL__)) || defined(__AVX2__)) && !defined(CBMC)
  return scan_padding_simd_padded( buf, sz );
#else
  ulong n = 0UL;
#if defined(CBMC) && defined(FD_SLOW_CBMC_MAX_SZ)
  __CPROVER_assert( sz <= FD_SLOW_CBMC_MAX_SZ, "cbmc scan_padding_padded sz bound" );
  for( ulong _c = 0UL; _c < ((FD_SLOW_CBMC_MAX_SZ + 7UL) >> 3) && n < sz; _c++ ) {
#else
  while( n < sz ) {
#endif
    ulong w = FD_LOAD( ulong, buf + n );
    if( w ) {
      n += (ulong)( fd_ulong_find_lsb( w ) >> 3 );
      return n < sz ? n : sz;
    }
    n += 8UL;
  }
  return sz;
#endif
}

/* Out-of-line decoder for infrequent control and handshake frames. */

static __attribute__((noinline)) ulong
fd_slow_frame_dec_slow( fd_slow_frame_t * out,
                        uchar const *     buf,
                        ulong             sz,
                        ulong             off,
                        ulong             ftype,
                        uint              enc_level,
                        uint *            err_out ) {
  switch( ftype ) {
  case 0x01UL: /* PING */
    if( FD_UNLIKELY( !ENC_ALLOW_ALL( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    out->type = FD_SLOW_FRAME_PING;
    return off;

  case 0x04UL: /* RESET_STREAM */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong sid  = 0UL;
    ulong errc = 0UL;
    ulong fsz  = 0UL;
    ulong n;
    n = fd_slow_varint_dec( buf + off, sz - off, &sid );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    n = fd_slow_varint_dec( buf + off, sz - off, &errc );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    n = fd_slow_varint_dec( buf + off, sz - off, &fsz );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    out->type                      = FD_SLOW_FRAME_RESET_STREAM;
    out->reset_stream.stream_id    = sid;
    out->reset_stream.app_err_code = errc;
    out->reset_stream.final_size   = fsz;
    return off;
  }

  case 0x05UL: /* STOP_SENDING */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong sid  = 0UL;
    ulong errc = 0UL;
    ulong n;
    n = fd_slow_varint_dec( buf + off, sz - off, &sid );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    n = fd_slow_varint_dec( buf + off, sz - off, &errc );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    out->type                      = FD_SLOW_FRAME_STOP_SENDING;
    out->stop_sending.stream_id    = sid;
    out->stop_sending.app_err_code = errc;
    return off;
  }

  case 0x06UL: /* CRYPTO */ {
    if( FD_UNLIKELY( !ENC_ALLOW_IH1( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong c_off = 0UL;
    ulong c_len = 0UL;
    ulong n;
    n = fd_slow_varint_dec( buf + off, sz - off, &c_off );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    n = fd_slow_varint_dec( buf + off, sz - off, &c_len );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    if( FD_UNLIKELY( c_len > sz - off ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    if( FD_UNLIKELY( c_off > FD_SLOW_VARINT_MAX - c_len ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    out->type        = FD_SLOW_FRAME_CRYPTO;
    out->crypto.off  = c_off;
    out->crypto.sz   = c_len;
    out->crypto.data = buf + off;
    return off + c_len;
  }

  case 0x07UL: /* NEW_TOKEN */ {
    if( FD_UNLIKELY( !ENC_ALLOW_1ONLY( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong t_len = 0UL;
    ulong n = fd_slow_varint_dec( buf + off, sz - off, &t_len );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    /* RFC 9000 §19.7: zero-length token is FRAME_ENCODING_ERROR */
    if( FD_UNLIKELY( !t_len || t_len > sz - off ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    out->type            = FD_SLOW_FRAME_NEW_TOKEN;
    out->new_token.sz    = t_len;
    out->new_token.token = buf + off;
    return off + t_len;
  }

  case 0x10UL: /* MAX_DATA */
  case 0x14UL: /* DATA_BLOCKED */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong v = 0UL;
    ulong n = fd_slow_varint_dec( buf + off, sz - off, &v );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    out->type              = (uchar)ftype;
    out->max_data.max_data = v;
    return off;
  }

  case 0x11UL: /* MAX_STREAM_DATA */
  case 0x15UL: /* STREAM_DATA_BLOCKED */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong sid = 0UL;
    ulong v   = 0UL;
    ulong n;
    n = fd_slow_varint_dec( buf + off, sz - off, &sid );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    n = fd_slow_varint_dec( buf + off, sz - off, &v );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    out->type                            = (uchar)ftype;
    out->max_stream_data.stream_id       = sid;
    out->max_stream_data.max_stream_data = v;
    return off;
  }

  case 0x12UL: /* MAX_STREAMS (bidi) */
  case 0x13UL: /* MAX_STREAMS (uni) */
  case 0x16UL: /* STREAMS_BLOCKED (bidi) */
  case 0x17UL: /* STREAMS_BLOCKED (uni) */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong v = 0UL;
    ulong n = fd_slow_varint_dec( buf + off, sz - off, &v );
    /* RFC 9000 §19.11 / §19.14: max_streams MUST NOT exceed 2^60 */
    if( FD_UNLIKELY( !n || v > FD_SLOW_MAX_STREAMS_LIMIT ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    off += n;
    out->type                    = (uchar)ftype;
    out->max_streams.max_streams = v;
    return off;
  }

  case 0x18UL: /* NEW_CONNECTION_ID */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong seq    = 0UL;
    ulong retire = 0UL;
    ulong n;
    n = fd_slow_varint_dec( buf + off, sz - off, &seq );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    n = fd_slow_varint_dec( buf + off, sz - off, &retire );
    if( FD_UNLIKELY( !n || retire > seq ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    off += n;

    if( FD_UNLIKELY( off >= sz ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    uchar cid_len = buf[ off++ ];
    /* RFC 9000 §19.15: CID length MUST be in [1, 20] */
    if( FD_UNLIKELY( cid_len < 1U || cid_len > FD_SLOW_CID_SZ_MAX ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    if( FD_UNLIKELY( sz - off < (ulong)cid_len + 16UL ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }

    out->type                    = FD_SLOW_FRAME_NEW_CID;
    out->new_cid.seq             = seq;
    out->new_cid.retire_prior_to = retire;
    out->new_cid.cid_len         = (uint)cid_len & 31U;
    out->new_cid._rsvd           = 0U;
    fd_memcpy( out->new_cid.cid, buf + off, cid_len );
    off += cid_len;
    fd_memcpy( out->new_cid.reset_token, buf + off, 16UL );
    off += 16UL;
    return off;
  }

  case 0x19UL: /* RETIRE_CONNECTION_ID */ {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong seq = 0UL;
    ulong n = fd_slow_varint_dec( buf + off, sz - off, &seq );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    out->type           = FD_SLOW_FRAME_RETIRE_CID;
    out->retire_cid.seq = seq;
    return off;
  }

  case 0x1aUL: /* PATH_CHALLENGE */
  case 0x1bUL: /* PATH_RESPONSE */ {
    int ok = (ftype == 0x1aUL) ? ENC_ALLOW_01( enc_level ) : ENC_ALLOW_1ONLY( enc_level );
    if( FD_UNLIKELY( !ok ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    if( FD_UNLIKELY( sz - off < 8UL ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    out->type = (uchar)ftype;
    FD_STORE( ulong, out->path.data, FD_LOAD( ulong, buf + off ) );
    return off + 8UL;
  }

  case 0x1cUL: /* CONNECTION_CLOSE (QUIC transport) */
  case 0x1dUL: /* CONNECTION_CLOSE (Application) */ {
    int ok = (ftype == 0x1cUL) ? ENC_ALLOW_ALL( enc_level ) : ENC_ALLOW_01( enc_level );
    if( FD_UNLIKELY( !ok ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong err_code   = 0UL;
    ulong frame_type = 0UL;
    ulong reason_sz  = 0UL;
    ulong n;
    n = fd_slow_varint_dec( buf + off, sz - off, &err_code );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    if( ftype == 0x1cUL ) {
      n = fd_slow_varint_dec( buf + off, sz - off, &frame_type );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
    }
    n = fd_slow_varint_dec( buf + off, sz - off, &reason_sz );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;
    if( FD_UNLIKELY( reason_sz > sz - off ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
    out->type                  = (uchar)ftype;
    out->conn_close.err_code   = err_code;
    out->conn_close.frame_type = frame_type;
    out->conn_close.reason_sz  = reason_sz;
    out->conn_close.reason     = buf + off;
    return off + reason_sz;
  }

  case 0x1eUL: /* HANDSHAKE_DONE */
    if( FD_UNLIKELY( !ENC_ALLOW_1ONLY( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    out->type = FD_SLOW_FRAME_HANDSHAKE_DONE;
    return off;

  default:
    return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
  }
}

/* 1-RTT frame decoder template specialized for exact-bounds vs
   FD_SLOW_BUF_PAD tail-slack buffers.  Handles STREAM, DATAGRAM, ACK,
   and PADDING inline and tail-calls fd_slow_frame_dec_slow otherwise. */

static inline __attribute__((always_inline)) ulong
fd_slow_frame_dec_impl( fd_slow_frame_t * out,
                        uchar const *     buf,
                        ulong             sz,
                        uint              enc_level,
                        uint *            err_out,
                        int const         is_padded ) {
#define DEC_VARINT(p, rem, dst) \
  ( is_padded ? fd_slow_varint_dec_padded( (p), (rem), (dst) ) \
              : fd_slow_varint_dec( (p), (rem), (dst) ) )

  if( err_out ) *err_out = FD_SLOW_ERR_NO_ERROR;
  if( FD_UNLIKELY( !sz ) ) {
    return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
  }

  /* Every legal RFC 9000 / RFC 9221 frame type is <= 0x31 (< 0x40), so
     minimally encoded types are always 1 byte.  Non-minimal varint
     encodings (buf[0] >= 0x40) fall back to full varint decode. */
  ulong ftype = (ulong)buf[ 0 ];
  ulong off   = 1UL;
  if( FD_UNLIKELY( ftype >= 0x40UL ) ) {
    off = DEC_VARINT( buf, sz, &ftype );
    if( FD_UNLIKELY( !off ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }
  }

  /* 1. STREAM frames: 0x08 .. 0x0f */
  if( FD_LIKELY( (ftype & ~7UL) == 0x08UL ) ) {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong stream_id = 0UL;
    ulong s_off     = 0UL;
    ulong s_len     = 0UL;
    ulong n;

    n = DEC_VARINT( buf + off, sz - off, &stream_id );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;

    if( ftype & 0x04UL ) {
      n = DEC_VARINT( buf + off, sz - off, &s_off );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
    }

    if( ftype & 0x02UL ) {
      n = DEC_VARINT( buf + off, sz - off, &s_len );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
      if( FD_UNLIKELY( s_len > sz - off ) ) {
        return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      }
    } else {
      s_len = sz - off;
    }

    /* RFC 9000 §19.8: offset + length MUST NOT exceed 2^62 - 1 */
    if( FD_UNLIKELY( s_off > FD_SLOW_VARINT_MAX - s_len ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }

    out->type             = FD_SLOW_FRAME_STREAM;
    out->stream.stream_id = stream_id;
    out->stream.off       = s_off;
    out->stream.sz        = s_len;
    out->stream.data      = buf + off;
    out->stream.fin       = (uint)( ftype & 0x01UL );
    out->stream._rsvd     = 0U;
    return off + s_len;
  }

  /* 2. DATAGRAM frames: 0x30 (no length) and 0x31 (with length), RFC 9221 */
  if( (ftype & ~1UL) == 0x30UL ) {
    if( FD_UNLIKELY( !ENC_ALLOW_01( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong d_len = 0UL;
    if( ftype == 0x31UL ) {
      ulong n = DEC_VARINT( buf + off, sz - off, &d_len );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
      if( FD_UNLIKELY( d_len > sz - off ) ) {
        return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      }
    } else {
      d_len = sz - off;
    }
    out->type       = FD_SLOW_FRAME_DATAGRAM;
    out->dgram.sz   = d_len;
    out->dgram.data = buf + off;
    return off + d_len;
  }

  /* 3. ACK / ACK_ECN frames: 0x02 and 0x03 */
  if( (ftype & ~1UL) == 0x02UL ) {
    if( FD_UNLIKELY( !ENC_ALLOW_IH1( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong largest_acked = 0UL;
    ulong ack_delay     = 0UL;
    ulong range_cnt     = 0UL;
    ulong first_range   = 0UL;
    ulong n;

    n = DEC_VARINT( buf + off, sz - off, &largest_acked );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;

    n = DEC_VARINT( buf + off, sz - off, &ack_delay );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;

    n = DEC_VARINT( buf + off, sz - off, &range_cnt );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;

    n = DEC_VARINT( buf + off, sz - off, &first_range );
    if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    off += n;

    if( FD_UNLIKELY( first_range > largest_acked ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }

    /* Early reject impossible range counts (each pair needs >= 2 bytes) */
    if( FD_UNLIKELY( range_cnt > ((sz - off) >> 1) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
    }

    uchar const * ranges_ptr = buf + off;
    ulong         smallest   = largest_acked - first_range;

#if defined(CBMC) && defined(FD_SLOW_CBMC_MAX_SZ)
    /* Header already consumed >= 5 bytes (1B type + 4 header varints). */
    ulong cbmc_max_ranges = (FD_SLOW_CBMC_MAX_SZ > 5UL) ? ((FD_SLOW_CBMC_MAX_SZ - 5UL) >> 1) : 0UL;
    __CPROVER_assert( range_cnt <= cbmc_max_ranges, "cbmc ack range_cnt bound" );
    for( ulong i=0UL; i<range_cnt && i<cbmc_max_ranges; i++ ) {
#else
    for( ulong i=0UL; i<range_cnt; i++ ) {
#endif
      ulong gap  = 0UL;
      ulong rlen = 0UL;
      if( FD_LIKELY( off + 2UL <= sz &&
                     ((buf[ off ] | buf[ off + 1UL ]) & 0xc0U) == 0U ) ) {
        /* Common case: both gap and rlen are 1-byte varints (< 64). */
        gap  = (ulong)buf[ off ];
        rlen = (ulong)buf[ off + 1UL ];
        off += 2UL;
      } else {
        n = DEC_VARINT( buf + off, sz - off, &gap );
        if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
        off += n;

        n = DEC_VARINT( buf + off, sz - off, &rlen );
        if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
        off += n;
      }

      if( FD_UNLIKELY( smallest < 2UL || gap > smallest - 2UL ) ) {
        return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      }
      ulong hi = smallest - gap - 2UL;
      if( FD_UNLIKELY( rlen > hi ) ) {
        return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      }
      smallest = hi - rlen;
    }

    ulong ranges_sz = (ulong)( (buf + off) - ranges_ptr );
    ulong ect0   = 0UL;
    ulong ect1   = 0UL;
    ulong ecn_ce = 0UL;
    if( FD_UNLIKELY( ftype == 0x03UL ) ) {
      n = DEC_VARINT( buf + off, sz - off, &ect0 );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
      n = DEC_VARINT( buf + off, sz - off, &ect1 );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
      n = DEC_VARINT( buf + off, sz - off, &ecn_ce );
      if( FD_UNLIKELY( !n ) ) return fail_err( err_out, FD_SLOW_ERR_FRAME_ENCODING_ERROR );
      off += n;
    }

    out->type              = FD_SLOW_FRAME_ACK;
    out->ack.largest_acked = largest_acked;
    out->ack.ack_delay     = ack_delay;
    out->ack.range_cnt     = range_cnt;
    out->ack.first_range   = first_range;
    out->ack.ranges_ptr    = ranges_ptr;
    out->ack.ranges_sz     = ranges_sz;
    out->ack.ect0          = ect0;
    out->ack.ect1          = ect1;
    out->ack.ecn_ce        = ecn_ce;
    out->ack.has_ecn       = (uint)( ftype == 0x03UL );
    out->ack._rsvd         = 0U;
    return off;
  }

  /* 4. PADDING (0x00, including non-minimal varint encodings) */
  if( ftype == 0x00UL ) {
    if( FD_UNLIKELY( !ENC_ALLOW_ALL( enc_level ) ) ) {
      return fail_err( err_out, FD_SLOW_ERR_PROTOCOL_VIOLATION );
    }
    ulong pad_sz;
    if( FD_LIKELY( off == 1UL ) ) {
      pad_sz = is_padded ? scan_padding_padded( buf, sz )
                         : scan_padding_exact( buf, sz );
    } else {
      ulong extra = is_padded ? scan_padding_padded( buf + off, sz - off )
                              : scan_padding_exact( buf + off, sz - off );
      pad_sz = off + extra;
    }
    out->type       = FD_SLOW_FRAME_PADDING;
    out->padding.sz = pad_sz;
    return pad_sz;
  }

  return fd_slow_frame_dec_slow( out, buf, sz, off, ftype, enc_level, err_out );
#undef DEC_VARINT
}

ulong
fd_slow_frame_dec( fd_slow_frame_t * out,
                   uchar const *     buf,
                   ulong             sz,
                   uint              enc_level,
                   uint *            err_out ) {
  return fd_slow_frame_dec_impl( out, buf, sz, enc_level, err_out, 0 );
}

ulong
fd_slow_frame_dec_padded( fd_slow_frame_t * out,
                          uchar const *     buf,
                          ulong             sz,
                          uint              enc_level,
                          uint *            err_out ) {
  __CPROVER_assert( __CPROVER_w_ok( out, sizeof(fd_slow_frame_t) ), "frame_dec_padded out writable" );
  __CPROVER_assert( sz <= ULONG_MAX - FD_SLOW_BUF_PAD, "padded frame sz overflow" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( buf, sz + FD_SLOW_BUF_PAD ), "frame_dec_padded buf readable" );
  return fd_slow_frame_dec_impl( out, buf, sz, enc_level, err_out, 1 );
}

/* Frame Encoders *****************************************************/

ulong
fd_slow_enc_padding( uchar * out,
                     ulong   out_max,
                     ulong   pad_sz ) {
  if( FD_UNLIKELY( pad_sz > out_max ) ) return 0UL;
  if( pad_sz ) fd_memset( out, 0, pad_sz );
  return pad_sz;
}

ulong
fd_slow_enc_ping( uchar * out,
                  ulong   out_max ) {
  if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_PING;
  return 1UL;
}

ulong
fd_slow_enc_ack( uchar *                     out,
                 ulong                       out_max,
                 fd_slow_ack_range_t const * ranges,
                 ulong                       range_cnt,
                 ulong                       ack_delay ) {
  if( FD_UNLIKELY( !ranges || !range_cnt ) ) return 0UL;
  ulong largest_acked = ranges[ 0 ].hi;
  ulong prev_lo       = ranges[ 0 ].lo;
  if( FD_UNLIKELY( prev_lo > largest_acked || largest_acked > FD_SLOW_PN_MAX ) ) return 0UL;

  ulong first_range = largest_acked - prev_lo;
  ulong addl_cnt    = range_cnt - 1UL;
  if( FD_UNLIKELY( ack_delay > FD_SLOW_VARINT_MAX || addl_cnt > FD_SLOW_VARINT_MAX ) ) return 0UL;

  ulong off = 0UL;
  if( FD_LIKELY( out_max >= 33UL ) ) {
    /* Encode directly when room exists for max 4-varint header (33B). */
    out[ 0 ] = FD_SLOW_FRAME_ACK;
    off = 1UL;
    off += frame_varint_enc_unchecked( out + off, largest_acked );
    off += frame_varint_enc_unchecked( out + off, ack_delay );
    off += frame_varint_enc_unchecked( out + off, addl_cnt );
    off += frame_varint_enc_unchecked( out + off, first_range );
  } else {
    ulong hdr_sz = 1UL + fd_slow_varint_sz( largest_acked )
                       + fd_slow_varint_sz( ack_delay )
                       + fd_slow_varint_sz( addl_cnt )
                       + fd_slow_varint_sz( first_range );
    if( FD_UNLIKELY( hdr_sz > out_max ) ) return 0UL;
    out[ 0 ] = FD_SLOW_FRAME_ACK;
    off = 1UL;
    off += frame_varint_enc_unchecked( out + off, largest_acked );
    off += frame_varint_enc_unchecked( out + off, ack_delay );
    off += frame_varint_enc_unchecked( out + off, addl_cnt );
    off += frame_varint_enc_unchecked( out + off, first_range );
  }

#if defined(CBMC) && defined(FD_SLOW_CBMC_MAX_ACK_RANGES)
  __CPROVER_assert( range_cnt <= FD_SLOW_CBMC_MAX_ACK_RANGES, "cbmc enc_ack range_cnt bound" );
  for( ulong i=1UL; i<range_cnt && i<FD_SLOW_CBMC_MAX_ACK_RANGES; i++ ) {
#else
  for( ulong i=1UL; i<range_cnt; i++ ) {
#endif
    ulong lo = ranges[ i ].lo;
    ulong hi = ranges[ i ].hi;
    if( FD_UNLIKELY( lo > hi || prev_lo < 2UL || hi > prev_lo - 2UL ) ) return 0UL;
    ulong gap  = prev_lo - hi - 2UL;
    ulong rlen = hi - lo;

    if( FD_LIKELY( out_max - off >= 16UL ) ) {
      off += frame_varint_enc_unchecked( out + off, gap );
      off += frame_varint_enc_unchecked( out + off, rlen );
    } else {
      ulong g_sz = fd_slow_varint_sz( gap );
      ulong r_sz = fd_slow_varint_sz( rlen );
      if( FD_UNLIKELY( g_sz + r_sz > out_max - off ) ) return 0UL;
      off += frame_varint_enc_unchecked( out + off, gap );
      off += frame_varint_enc_unchecked( out + off, rlen );
    }
    prev_lo = lo;
  }
  return off;
}

ulong
fd_slow_enc_reset_stream( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code,
                          ulong   final_size ) {
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong e_sz = fd_slow_varint_sz( app_err_code );
  ulong f_sz = fd_slow_varint_sz( final_size );
  if( FD_UNLIKELY( !s_sz || !e_sz || !f_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + e_sz + f_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_RESET_STREAM;
  off += frame_varint_enc_unchecked( out + off, stream_id );
  off += frame_varint_enc_unchecked( out + off, app_err_code );
  off += frame_varint_enc_unchecked( out + off, final_size );
  return off;
}

ulong
fd_slow_enc_stop_sending( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code ) {
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong e_sz = fd_slow_varint_sz( app_err_code );
  if( FD_UNLIKELY( !s_sz || !e_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + e_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_STOP_SENDING;
  off += frame_varint_enc_unchecked( out + off, stream_id );
  off += frame_varint_enc_unchecked( out + off, app_err_code );
  return off;
}

ulong
fd_slow_enc_crypto( uchar *       out,
                    ulong         out_max,
                    ulong         c_off,
                    uchar const * data,
                    ulong         data_sz ) {
  if( FD_UNLIKELY( data_sz && !data ) ) return 0UL;
  if( FD_UNLIKELY( c_off > FD_SLOW_VARINT_MAX || data_sz > FD_SLOW_VARINT_MAX - c_off ) ) return 0UL;

  ulong hdr_sz = 1UL + fd_slow_varint_sz( c_off ) + fd_slow_varint_sz( data_sz );
  if( FD_UNLIKELY( hdr_sz > out_max || data_sz > out_max - hdr_sz ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_CRYPTO;
  off += frame_varint_enc_unchecked( out + off, c_off );
  off += frame_varint_enc_unchecked( out + off, data_sz );
  if( data_sz ) {
    fd_memcpy( out + off, data, data_sz );
    off += data_sz;
  }
  return off;
}

ulong
fd_slow_enc_stream( uchar *       out,
                    ulong         out_max,
                    ulong         stream_id,
                    ulong         s_off,
                    uchar const * data,
                    ulong         data_sz,
                    int           fin,
                    int           with_len ) {
  if( FD_UNLIKELY( data_sz && !data ) ) return 0UL;
  if( FD_UNLIKELY( stream_id > FD_SLOW_VARINT_MAX ||
                   s_off > FD_SLOW_VARINT_MAX ||
                   data_sz > FD_SLOW_VARINT_MAX - s_off ) ) return 0UL;

  uchar ftype = (uchar)( 0x08U
                       | ( s_off    ? 0x04U : 0U )
                       | ( with_len ? 0x02U : 0U )
                       | ( fin      ? 0x01U : 0U ) );

  if( FD_LIKELY( out_max >= 25UL && data_sz <= out_max - 25UL ) ) {
    /* Encode directly when room exists for max STREAM header (25B). */
    out[ 0 ] = ftype;
    ulong off = 1UL;
    off += frame_varint_enc_unchecked( out + off, stream_id );
    if( s_off )    off += frame_varint_enc_unchecked( out + off, s_off );
    if( with_len ) off += frame_varint_enc_unchecked( out + off, data_sz );
    if( data_sz ) {
      fd_memcpy( out + off, data, data_sz );
      off += data_sz;
    }
    return off;
  }

  ulong hdr_sz = 1UL
               + fd_slow_varint_sz( stream_id )
               + ( s_off    ? fd_slow_varint_sz( s_off )   : 0UL )
               + ( with_len ? fd_slow_varint_sz( data_sz ) : 0UL );
  if( FD_UNLIKELY( hdr_sz > out_max || data_sz > out_max - hdr_sz ) ) return 0UL;

  out[ 0 ] = ftype;
  ulong off = 1UL;
  off += frame_varint_enc_unchecked( out + off, stream_id );
  if( s_off )    off += frame_varint_enc_unchecked( out + off, s_off );
  if( with_len ) off += frame_varint_enc_unchecked( out + off, data_sz );
  if( data_sz ) {
    fd_memcpy( out + off, data, data_sz );
    off += data_sz;
  }
  return off;
}

ulong
fd_slow_enc_max_data( uchar * out,
                      ulong   out_max,
                      ulong   max_data ) {
  if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_MAX_DATA;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, max_data );
  return n ? (1UL + n) : 0UL;
}

ulong
fd_slow_enc_max_stream_data( uchar * out,
                             ulong   out_max,
                             ulong   stream_id,
                             ulong   max_stream_data ) {
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong m_sz = fd_slow_varint_sz( max_stream_data );
  if( FD_UNLIKELY( !s_sz || !m_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + m_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_MAX_STREAM_DATA;
  off += frame_varint_enc_unchecked( out + off, stream_id );
  off += frame_varint_enc_unchecked( out + off, max_stream_data );
  return off;
}

ulong
fd_slow_enc_max_streams( uchar * out,
                         ulong   out_max,
                         int     is_uni,
                         ulong   max_streams ) {
  if( FD_UNLIKELY( out_max < 1UL || max_streams > FD_SLOW_MAX_STREAMS_LIMIT ) ) return 0UL;
  out[ 0 ] = is_uni ? FD_SLOW_FRAME_MAX_STREAMS_UNI : FD_SLOW_FRAME_MAX_STREAMS_BIDI;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, max_streams );
  return n ? (1UL + n) : 0UL;
}

ulong
fd_slow_enc_data_blocked( uchar * out,
                          ulong   out_max,
                          ulong   max_data ) {
  if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_DATA_BLOCKED;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, max_data );
  return n ? (1UL + n) : 0UL;
}

ulong
fd_slow_enc_stream_data_blocked( uchar * out,
                                 ulong   out_max,
                                 ulong   stream_id,
                                 ulong   max_stream_data ) {
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong m_sz = fd_slow_varint_sz( max_stream_data );
  if( FD_UNLIKELY( !s_sz || !m_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + m_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_STREAM_DATA_BLOCKED;
  off += frame_varint_enc_unchecked( out + off, stream_id );
  off += frame_varint_enc_unchecked( out + off, max_stream_data );
  return off;
}

ulong
fd_slow_enc_streams_blocked( uchar * out,
                             ulong   out_max,
                             int     is_uni,
                             ulong   max_streams ) {
  if( FD_UNLIKELY( out_max < 1UL || max_streams > FD_SLOW_MAX_STREAMS_LIMIT ) ) return 0UL;
  out[ 0 ] = is_uni ? FD_SLOW_FRAME_STREAMS_BLOCKED_UNI : FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, max_streams );
  return n ? (1UL + n) : 0UL;
}

ulong
fd_slow_enc_new_cid( uchar *       out,
                     ulong         out_max,
                     ulong         seq,
                     ulong         retire_prior_to,
                     uchar const * cid,
                     ulong         cid_len,
                     uchar const   reset_token[ 16 ] ) {
  if( FD_UNLIKELY( retire_prior_to > seq ) ) return 0UL;
  if( FD_UNLIKELY( cid_len < 1UL || cid_len > FD_SLOW_CID_SZ_MAX || !cid ) ) return 0UL;

  ulong sq_sz = fd_slow_varint_sz( seq );
  ulong rt_sz = fd_slow_varint_sz( retire_prior_to );
  if( FD_UNLIKELY( !sq_sz || !rt_sz ) ) return 0UL;
  ulong need = 1UL + sq_sz + rt_sz + 1UL + cid_len + 16UL;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_NEW_CID;
  off += frame_varint_enc_unchecked( out + off, seq );
  off += frame_varint_enc_unchecked( out + off, retire_prior_to );
  out[ off++ ] = (uchar)cid_len;
  fd_memcpy( out + off, cid, cid_len );
  off += cid_len;
  fd_memcpy( out + off, reset_token, 16UL );
  return off + 16UL;
}

ulong
fd_slow_enc_retire_cid( uchar * out,
                        ulong   out_max,
                        ulong   seq ) {
  if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_RETIRE_CID;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, seq );
  return n ? (1UL + n) : 0UL;
}

ulong
fd_slow_enc_path_challenge( uchar *     out,
                            ulong       out_max,
                            uchar const data[ 8 ] ) {
  if( FD_UNLIKELY( out_max < 9UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_PATH_CHALLENGE;
  FD_STORE( ulong, out + 1UL, FD_LOAD( ulong, data ) );
  return 9UL;
}

ulong
fd_slow_enc_path_response( uchar *     out,
                           ulong       out_max,
                           uchar const data[ 8 ] ) {
  if( FD_UNLIKELY( out_max < 9UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_PATH_RESPONSE;
  FD_STORE( ulong, out + 1UL, FD_LOAD( ulong, data ) );
  return 9UL;
}

ulong
fd_slow_enc_conn_close_quic( uchar *       out,
                             ulong         out_max,
                             ulong         err_code,
                             ulong         frame_type,
                             uchar const * reason,
                             ulong         reason_sz ) {
  if( FD_UNLIKELY( reason_sz && !reason ) ) return 0UL;
  ulong e_sz = fd_slow_varint_sz( err_code );
  ulong f_sz = fd_slow_varint_sz( frame_type );
  ulong r_sz = fd_slow_varint_sz( reason_sz );
  if( FD_UNLIKELY( !e_sz || !f_sz || !r_sz ) ) return 0UL;
  ulong hdr_sz = 1UL + e_sz + f_sz + r_sz;
  if( FD_UNLIKELY( hdr_sz > out_max || reason_sz > out_max - hdr_sz ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_CONN_CLOSE_QUIC;
  off += frame_varint_enc_unchecked( out + off, err_code );
  off += frame_varint_enc_unchecked( out + off, frame_type );
  off += frame_varint_enc_unchecked( out + off, reason_sz );
  if( reason_sz ) {
    fd_memcpy( out + off, reason, reason_sz );
    off += reason_sz;
  }
  return off;
}

ulong
fd_slow_enc_conn_close_app( uchar *       out,
                            ulong         out_max,
                            ulong         err_code,
                            uchar const * reason,
                            ulong         reason_sz ) {
  if( FD_UNLIKELY( reason_sz && !reason ) ) return 0UL;
  ulong e_sz = fd_slow_varint_sz( err_code );
  ulong r_sz = fd_slow_varint_sz( reason_sz );
  if( FD_UNLIKELY( !e_sz || !r_sz ) ) return 0UL;
  ulong hdr_sz = 1UL + e_sz + r_sz;
  if( FD_UNLIKELY( hdr_sz > out_max || reason_sz > out_max - hdr_sz ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_CONN_CLOSE_APP;
  off += frame_varint_enc_unchecked( out + off, err_code );
  off += frame_varint_enc_unchecked( out + off, reason_sz );
  if( reason_sz ) {
    fd_memcpy( out + off, reason, reason_sz );
    off += reason_sz;
  }
  return off;
}

ulong
fd_slow_enc_hs_done( uchar * out,
                     ulong   out_max ) {
  if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_HANDSHAKE_DONE;
  return 1UL;
}

ulong
fd_slow_enc_dgram( uchar *       out,
                   ulong         out_max,
                   uchar const * data,
                   ulong         data_sz,
                   int           with_len ) {
  if( FD_UNLIKELY( data_sz && !data ) ) return 0UL;
  ulong len_sz = with_len ? fd_slow_varint_sz( data_sz ) : 0UL;
  if( FD_UNLIKELY( with_len && !len_sz ) ) return 0UL;
  ulong hdr_sz = 1UL + len_sz;
  if( FD_UNLIKELY( hdr_sz > out_max || data_sz > out_max - hdr_sz ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = with_len ? 0x31U : 0x30U;
  if( with_len ) off += frame_varint_enc_unchecked( out + off, data_sz );
  if( data_sz ) {
    fd_memcpy( out + off, data, data_sz );
    off += data_sz;
  }
  return off;
}
