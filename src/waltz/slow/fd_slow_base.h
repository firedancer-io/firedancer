#ifndef HEADER_fd_src_waltz_slow_fd_slow_base_h
#define HEADER_fd_src_waltz_slow_fd_slow_base_h

/* fd_slow_base.h -- QUIC v1 core constants, varints, and packet numbers */

#include "../../util/fd_util_base.h"
#include "../../util/bits/fd_bits.h"
#include "../../util/sanitize/fd_cbmc.h"

/* QUIC v1 core constants (RFC 9000 / RFC 9001) */

#define FD_SLOW_QUIC_V1         (0x00000001U)

#define FD_SLOW_CID_SZ          (8UL)     /* Default local CID length */
#define FD_SLOW_CID_SZ_MAX      (20UL)    /* RFC 9000 max CID length */
#define FD_QUICv1_CID_SZ_MAX    (20)      /* Legacy alias */

#define FD_SLOW_MTU_MIN         (1200UL)  /* RFC 9000 §14.1 Initial min datagram */
#define FD_SLOW_UDP_PAYLOAD_MAX (1472UL)  /* Standard Ethernet IPv4 UDP payload */
#define FD_SLOW_PKT_SZ_MAX      (65535UL) /* Max QUIC packet size supported */

/* Buffer tail-slack (bytes) for *_padded variants.  Padded decode/scan/
   encode functions require at least FD_SLOW_BUF_PAD readable or writable
   bytes past buf + sz (enforced by __CPROVER_* under CBMC).
   Exact-bounds functions never access past buf + sz. */

#define FD_SLOW_BUF_PAD         (64UL)

#define FD_SLOW_VARINT_MAX      ((1UL<<62)-1UL)
#define FD_SLOW_PN_MAX          ((1UL<<62)-1UL)
#define FD_SLOW_PN_NONE         (ULONG_MAX)

/* RFC 9001 §6.6 AES-128-GCM AEAD usage limits */

#define FD_SLOW_AEAD_CONF_LIMIT (1UL<<23) /* Max packets encrypted per 1-RTT key */
#define FD_SLOW_AEAD_INTG_LIMIT (1UL<<52) /* Max failed decryptions per conn */

/* Encryption levels (matches PN spaces for Initial/Handshake/App) */

#define FD_SLOW_ENC_INITIAL     (0U)
#define FD_SLOW_ENC_HANDSHAKE   (1U)
#define FD_SLOW_ENC_APP         (2U)
#define FD_SLOW_ENC_CNT         (3U)
#define FD_SLOW_ENC_ZERO_RTT    (3U)      /* Frame-legality level only */

/* QUIC v1 long packet types (RFC 9000 §17.2) */

#define FD_QUICv1_LPKT_INITIAL   (0U)
#define FD_QUICv1_LPKT_ZERO_RTT  (1U)
#define FD_QUICv1_LPKT_HANDSHAKE (2U)
#define FD_QUICv1_LPKT_RETRY     (3U)

#define FD_SLOW_PKT_INITIAL      FD_QUICv1_LPKT_INITIAL   /* 0 */
#define FD_SLOW_PKT_ZERO_RTT     FD_QUICv1_LPKT_ZERO_RTT  /* 1 */
#define FD_SLOW_PKT_HANDSHAKE    FD_QUICv1_LPKT_HANDSHAKE /* 2 */
#define FD_SLOW_PKT_RETRY        FD_QUICv1_LPKT_RETRY     /* 3 */
#define FD_SLOW_PKT_ONE_RTT      (4U)

/* RFC 9000 §20.1 QUIC transport error codes */

#define FD_SLOW_ERR_NO_ERROR                  (0x00U)
#define FD_SLOW_ERR_INTERNAL_ERROR            (0x01U)
#define FD_SLOW_ERR_CONNECTION_REFUSED        (0x02U)
#define FD_SLOW_ERR_FLOW_CONTROL_ERROR        (0x03U)
#define FD_SLOW_ERR_STREAM_LIMIT_ERROR        (0x04U)
#define FD_SLOW_ERR_STREAM_STATE_ERROR        (0x05U)
#define FD_SLOW_ERR_FINAL_SIZE_ERROR          (0x06U)
#define FD_SLOW_ERR_FRAME_ENCODING_ERROR      (0x07U)
#define FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR (0x08U)
#define FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR (0x09U)
#define FD_SLOW_ERR_PROTOCOL_VIOLATION        (0x0aU)
#define FD_SLOW_ERR_INVALID_TOKEN             (0x0bU)
#define FD_SLOW_ERR_APPLICATION_ERROR         (0x0cU)
#define FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED    (0x0dU)
#define FD_SLOW_ERR_KEY_UPDATE_ERROR          (0x0eU)
#define FD_SLOW_ERR_AEAD_LIMIT_REACHED        (0x0fU)
#define FD_SLOW_ERR_NO_VIABLE_PATH            (0x10U)
#define FD_SLOW_ERR_CRYPTO_BASE               (0x100U)

/* Variable-length QUIC Connection ID */

struct fd_slow_cid {
  uchar len;
  uchar buf[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_cid fd_slow_cid_t;

/* Inclusive QUIC packet-number ACK range [lo, hi] (shared by
   fd_slow_ack, fd_slow_frame, and fd_slow_inflight). */

#define FD_SLOW_ACK_RANGE_MAX (128U)

struct fd_slow_ack_range {
  ulong lo;
  ulong hi;
};

typedef struct fd_slow_ack_range fd_slow_ack_range_t;

FD_PROTOTYPES_BEGIN

/* QUIC Variable-Length Integer Encoding (RFC 9000 §16) ***************/

/* 64-byte LUT indexed by clz(v | 1UL) in [0..63] -> minimal varint
   encoded byte size (1, 2, 4, 8, or 0 for v >= 2^62). */

static uchar const fd_slow_varint_sz_lut[ 64 ] = {
  0, 0,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
  2, 2, 2, 2, 2, 2, 2, 2,
  1, 1, 1, 1, 1, 1
};

static uchar const fd_slow_varint_tag_lut[ 64 ] = {
  0, 0,
  3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
  3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
  2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
  1, 1, 1, 1, 1, 1, 1, 1,
  0, 0, 0, 0, 0, 0
};

/* fd_slow_varint_sz returns the minimal encoded byte size of v
   (1, 2, 4, or 8), or 0 if v > FD_SLOW_VARINT_MAX. */

FD_FN_CONST static inline ulong
fd_slow_varint_sz( ulong v ) {
  return (ulong)fd_slow_varint_sz_lut[ (uint)__builtin_clzl( v | 1UL ) ];
}

/* fd_slow_varint_enc encodes v into out[0..out_max), touching only the
   exact encoded byte count.  Returns bytes written (1, 2, 4, or 8), or
   0 if v > FD_SLOW_VARINT_MAX or out_max is insufficient. */

static inline ulong
fd_slow_varint_enc( uchar * out,
                    ulong   out_max,
                    ulong   v ) {
  if( v < (1UL << 6) ) {
    if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
    out[ 0 ] = (uchar)v;
    return 1UL;
  }
  if( v < (1UL << 14) ) {
    if( FD_UNLIKELY( out_max < 2UL ) ) return 0UL;
    ushort enc = fd_ushort_bswap( (ushort)( 0x4000U | (uint)v ) );
    FD_STORE( ushort, out, enc );
    return 2UL;
  }
  if( v < (1UL << 30) ) {
    if( FD_UNLIKELY( out_max < 4UL ) ) return 0UL;
    uint enc = fd_uint_bswap( 0x80000000U | (uint)v );
    FD_STORE( uint, out, enc );
    return 4UL;
  }
  if( FD_UNLIKELY( v > FD_SLOW_VARINT_MAX || out_max < 8UL ) ) return 0UL;
  ulong enc = fd_ulong_bswap( 0xc000000000000000UL | v );
  FD_STORE( ulong, out, enc );
  return 8UL;
}

/* fd_slow_varint_enc_padded encodes v using an 8-byte store that may
   clobber up to 8 bytes at out (requires FD_SLOW_BUF_PAD tail slack).
   Returns logical bytes written (1, 2, 4, or 8), or 0 on error. */

static inline ulong
fd_slow_varint_enc_padded( uchar * out,
                           ulong   out_max,
                           ulong   v ) {
  if( FD_UNLIKELY( v > FD_SLOW_VARINT_MAX ) ) return 0UL;
  uint  tag = (uint)fd_slow_varint_tag_lut[ (uint)__builtin_clzl( v | 1UL ) ];
  __CPROVER_assert( tag <= 3U, "varint enc tag in [0, 3]" );
  ulong sz  = 1UL << tag;
  if( FD_UNLIKELY( out_max < sz ) ) return 0UL;
  __CPROVER_assert( __CPROVER_w_ok( out, 8UL ), "varint enc padded out writable" );
  uint  shift = 64U - (8U << tag);
  __CPROVER_assert( shift < 64U, "varint enc shift < 64" );
  ulong word  = ((ulong)tag << 62) | (v << shift);
  FD_STORE( ulong, out, fd_ulong_bswap( word ) );
  return sz;
}

/* fd_slow_varint_dec_padded decodes a QUIC varint into *out_v using an
   8-byte load (requires 8 readable bytes at in when in_sz > 0).
   Returns bytes consumed (1, 2, 4, or 8), or 0 if truncated. */

static inline __attribute__((always_inline)) ulong
fd_slow_varint_dec_padded( uchar const * in,
                           ulong         in_sz,
                           ulong *       out_v ) {
  if( FD_UNLIKELY( !in_sz ) ) return 0UL;
  __CPROVER_assert( __CPROVER_r_ok( in, 8UL ), "varint dec padded in readable" );
  __CPROVER_assert( __CPROVER_w_ok( out_v, sizeof(ulong) ), "varint dec padded out_v writable" );
  ulong raw = fd_ulong_bswap( FD_LOAD( ulong, in ) );
  uint  tag = (uint)( raw >> 62 );
  ulong sz  = 1UL << tag;
  if( FD_UNLIKELY( in_sz < sz ) ) return 0UL;
  uint shift = 66U - (8U << tag);
  __CPROVER_assert( shift < 64U, "varint dec shift < 64" );
  *out_v = (raw << 2) >> shift;
  return sz;
}

/* fd_slow_varint_res_t holds the value and consumed byte count from an
   exact-bounds short-tail varint decode. */

struct fd_slow_varint_res {
  ulong v;
  ulong sz;
};

typedef struct fd_slow_varint_res fd_slow_varint_res_t;

/* fd_slow_varint_dec_tail decodes a QUIC varint from a short tail
   buffer (in_sz < 8) without over-reading.  Returns {v, sz} with
   sz == 0 on truncation. */

static inline fd_slow_varint_res_t
fd_slow_varint_dec_tail( uchar const * in,
                         ulong         in_sz ) {
  fd_slow_varint_res_t r = { 0UL, 0UL };
  if( FD_UNLIKELY( !in_sz ) ) return r;
  uchar b0 = in[ 0 ];
  if( FD_LIKELY( b0 < 0x40U ) ) {
    r.v  = (ulong)b0;
    r.sz = 1UL;
    return r;
  }
  if( FD_LIKELY( b0 < 0x80U ) ) {
    if( FD_UNLIKELY( in_sz < 2UL ) ) return r;
    r.v  = (ulong)( fd_ushort_bswap( FD_LOAD( ushort, in ) ) & 0x3fffU );
    r.sz = 2UL;
    return r;
  }
  if( FD_LIKELY( b0 < 0xc0U ) ) {
    if( FD_UNLIKELY( in_sz < 4UL ) ) return r;
    r.v  = (ulong)( fd_uint_bswap( FD_LOAD( uint, in ) ) & 0x3fffffffU );
    r.sz = 4UL;
    return r;
  }
  return r;
}

/* fd_slow_varint_dec decodes a QUIC varint from in[0..in_sz) into
   *out_v.  Bounds-checked with no over-reads.  Uses a 64-bit load and
   shift when in_sz >= 8.  Returns bytes consumed (1, 2, 4, or 8), or 0
   if in_sz is truncated. */

static inline __attribute__((always_inline)) ulong
fd_slow_varint_dec( uchar const * in,
                    ulong         in_sz,
                    ulong *       out_v ) {
  if( FD_LIKELY( in_sz >= 8UL ) ) {
    __CPROVER_assert( __CPROVER_r_ok( in, 8UL ), "varint dec in readable" );
    __CPROVER_assert( __CPROVER_w_ok( out_v, sizeof(ulong) ), "varint dec out_v writable" );
    ulong raw   = fd_ulong_bswap( FD_LOAD( ulong, in ) );
    uint  tag   = (uint)( raw >> 62 );
    uint  shift = 66U - (8U << tag);
    __CPROVER_assert( shift < 64U, "varint dec shift < 64" );
    *out_v = (raw << 2) >> shift;
    return 1UL << tag;
  }
  fd_slow_varint_res_t r = fd_slow_varint_dec_tail( in, in_sz );
  if( FD_LIKELY( r.sz ) ) {
    __CPROVER_assert( __CPROVER_w_ok( out_v, sizeof(ulong) ), "varint dec tail out_v writable" );
    *out_v = r.v;
  }
  return r.sz;
}

/* QUIC Packet Number Encoding & Reconstruction (RFC 9000 App. A) *****/

/* fd_slow_pn_decode reconstructs a 62-bit packet number per RFC 9000
   Appendix A.3 (pass largest_pn == FD_SLOW_PN_NONE if none seen yet;
   pn_nbits in {8, 16, 24, 32}).  Returns PN or FD_SLOW_PN_NONE on
   invalid arguments or overflow. */

static inline ulong
fd_slow_pn_decode( ulong largest_pn,
                   ulong trunc_pn,
                   uint  pn_nbits ) {
  if( FD_UNLIKELY( pn_nbits < 8U || pn_nbits > 32U || (pn_nbits & 7U) ) ) {
    return FD_SLOW_PN_NONE;
  }
  if( FD_UNLIKELY( largest_pn != FD_SLOW_PN_NONE && largest_pn > FD_SLOW_PN_MAX ) ) {
    return FD_SLOW_PN_NONE;
  }
  ulong expected_pn  = largest_pn + 1UL; /* wraps ULONG_MAX -> 0 */
  ulong pn_win       = 1UL << pn_nbits;
  ulong pn_hwin      = pn_win >> 1;
  ulong pn_mask      = pn_win - 1UL;
  ulong candidate_pn = ( expected_pn & ~pn_mask ) | ( trunc_pn & pn_mask );

  if( expected_pn >= pn_hwin &&
      candidate_pn <= expected_pn - pn_hwin &&
      candidate_pn < (1UL << 62) - pn_win ) {
    candidate_pn += pn_win;
  } else if( candidate_pn > expected_pn + pn_hwin &&
             candidate_pn >= pn_win ) {
    candidate_pn -= pn_win;
  }

  if( FD_UNLIKELY( candidate_pn > FD_SLOW_PN_MAX ) ) {
    return FD_SLOW_PN_NONE;
  }
  return candidate_pn;
}

/* fd_slow_pn_enc_len returns the RFC 9000 Appendix A.2 encoded byte
   length (1..4) for pn given largest_acked (or FD_SLOW_PN_NONE). */

FD_FN_CONST static inline uint
fd_slow_pn_enc_len( ulong pn,
                    ulong largest_acked ) {
  ulong num_unacked = ( largest_acked == FD_SLOW_PN_NONE )
                    ? ( pn + 1UL )
                    : ( pn > largest_acked ? (pn - largest_acked) : 1UL );
  return 1U + (uint)( num_unacked >= (1UL <<  7) )
            + (uint)( num_unacked >= (1UL << 15) )
            + (uint)( num_unacked >= (1UL << 23) );
}

/* fd_slow_pn_read reads a 1..4 byte big-endian truncated packet number
   with exact bounds (never reads past p + pn_len). */

static inline ulong
fd_slow_pn_read( uchar const * p,
                 uint          pn_len ) {
  if( pn_len >= 1U && pn_len <= 4U ) {
    __CPROVER_assert( __CPROVER_r_ok( p, pn_len ), "pn_read p readable" );
  }
  if( pn_len == 1U ) return (ulong)p[ 0 ];
  if( pn_len == 2U ) return (ulong)fd_ushort_bswap( FD_LOAD( ushort, p ) );
  if( pn_len == 3U ) return ((ulong)p[ 0 ] << 16) | (ulong)fd_ushort_bswap( FD_LOAD( ushort, p + 1UL ) );
  if( pn_len == 4U ) return (ulong)fd_uint_bswap( FD_LOAD( uint, p ) );
  return 0UL;
}

/* fd_slow_pn_read_padded reads a 1..4 byte big-endian truncated packet
   number via a 4-byte load.  Requires 4 readable bytes at p and pn_len
   in [1, 4]. */

static inline ulong
fd_slow_pn_read_padded( uchar const * p,
                        uint          pn_len ) {
  __CPROVER_assert( pn_len >= 1U && pn_len <= 4U, "pn_len in [1, 4]" );
  __CPROVER_assert( __CPROVER_r_ok( p, 4UL ), "pn_read_padded p readable" );
  uint raw = fd_uint_bswap( FD_LOAD( uint, p ) );
  return (ulong)( raw >> ((4U - pn_len) * 8U) );
}

/* fd_slow_pn_write writes a 1..4 byte big-endian truncated packet
   number with exact bounds (never writes past p + pn_len). */

static inline void
fd_slow_pn_write( uchar * p,
                  ulong   pn,
                  uint    pn_len ) {
  if( pn_len >= 1U && pn_len <= 4U ) {
    __CPROVER_assert( __CPROVER_w_ok( p, pn_len ), "pn_write p writable" );
  }
  if( pn_len == 1U ) {
    p[ 0 ] = (uchar)pn;
  } else if( pn_len == 2U ) {
    FD_STORE( ushort, p, fd_ushort_bswap( (ushort)pn ) );
  } else if( pn_len == 3U ) {
    p[ 0 ] = (uchar)( pn >> 16 );
    FD_STORE( ushort, p + 1UL, fd_ushort_bswap( (ushort)pn ) );
  } else if( pn_len == 4U ) {
    FD_STORE( uint, p, fd_uint_bswap( (uint)pn ) );
  }
}

/* fd_slow_pn_write_padded writes a 1..4 byte big-endian truncated
   packet number via a 4-byte store.  Requires 4 writable bytes at p
   and pn_len in [1, 4]. */

static inline void
fd_slow_pn_write_padded( uchar * p,
                         ulong   pn,
                         uint    pn_len ) {
  __CPROVER_assert( pn_len >= 1U && pn_len <= 4U, "pn_len in [1, 4]" );
  __CPROVER_assert( __CPROVER_w_ok( p, 4UL ), "pn_write_padded p writable" );
  uint w = (uint)pn << ((4U - pn_len) * 8U);
  FD_STORE( uint, p, fd_uint_bswap( w ) );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_base_h */
