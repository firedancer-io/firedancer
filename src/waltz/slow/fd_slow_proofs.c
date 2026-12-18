/* Bounded CBMC proof harness for waltz/slow parse/encode memory safety:
   scalar paths only (no SIMD), inputs <= FD_SLOW_CBMC_MAX_SZ, nondet crypto stubs. */

#include <stdlib.h>

#if !defined(CBMC)
#error "Intended to only be used from CBMC"
#endif

#define FD_SLOW_CBMC_MAX_SZ         (8UL)
#define FD_SLOW_CBMC_MAX_ACK_RANGES (2UL)

#include "../../util/bits/fd_bits.h"
#include "../../util/sanitize/fd_cbmc.h"

/* Replace memcpy-based FD_LOAD/FD_STORE inside this CBMC harness with
   aligned(1) typed pointer accesses.  Preserves full byte-level pointer
   bounds checking while avoiding per-invocation stack temporaries that
   exhaust CBMC's default 8-bit object-id budget (256 objects). */

typedef ushort __attribute__((aligned(1))) cbmc_u16_t;
typedef uint   __attribute__((aligned(1))) cbmc_u32_t;
typedef ulong  __attribute__((aligned(1))) cbmc_u64_t;

static inline ushort
cbmc_load_ushort( void const * p ) {
  return *(cbmc_u16_t const *)p;
}

static inline uint
cbmc_load_uint( void const * p ) {
  return *(cbmc_u32_t const *)p;
}

static inline ulong
cbmc_load_ulong( void const * p ) {
  return *(cbmc_u64_t const *)p;
}

static inline ushort *
cbmc_store_ushort( void * p,
                   ushort v ) {
  *(cbmc_u16_t *)p = v;
  return (ushort *)p;
}

static inline uint *
cbmc_store_uint( void * p,
                 uint   v ) {
  *(cbmc_u32_t *)p = v;
  return (uint *)p;
}

static inline ulong *
cbmc_store_ulong( void * p,
                  ulong  v ) {
  *(cbmc_u64_t *)p = v;
  return (ulong *)p;
}

#undef FD_LOAD
#define FD_LOAD( T, src ) _Generic( (T)0, \
  ushort: cbmc_load_ushort( (src) ),      \
  uint:   cbmc_load_uint  ( (src) ),      \
  ulong:  cbmc_load_ulong ( (src) ) )

#undef FD_STORE
#define FD_STORE( T, dst, val ) _Generic( (T)0,     \
  ushort: cbmc_store_ushort( (dst), (ushort)(val) ),\
  uint:   cbmc_store_uint  ( (dst), (uint  )(val) ),\
  ulong:  cbmc_store_ulong ( (dst), (ulong )(val) ) )

/* Check full memory-safety bounds on bulk copy/zero operations without
   bit-blasting multi-kilobyte byte-array mux chains in SAT. */

static inline void *
cbmc_memcpy( void *       dst,
             void const * src,
             ulong        sz ) {
  __CPROVER_assert( !sz || __CPROVER_w_ok( dst, sz ), "fd_memcpy dst writable" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( src, sz ), "fd_memcpy src readable" );
  return dst;
}

static inline void *
cbmc_memset( void * dst,
             int    c,
             ulong  sz ) {
  (void)c;
  __CPROVER_assert( !sz || __CPROVER_w_ok( dst, sz ), "fd_memset dst writable" );
  return dst;
}

static inline void
cbmc_memzero_explicit( void * dst,
                       ulong  sz ) {
  __CPROVER_assert( !sz || __CPROVER_w_ok( dst, sz ), "fd_memzero_explicit dst writable" );
}

#define fd_memcpy           cbmc_memcpy
#define fd_memset           cbmc_memset
#define fd_memzero_explicit cbmc_memzero_explicit

#include "fd_slow_frame.c"
#include "fd_slow_pkt.c"
#include "fd_slow_crypto.c"
#include "fd_slow_qos.c"

/* Lightweight CBMC stubs for external AES/AES-GCM/Retry primitives.
   Check pointer readability/writability on all arguments and return
   symbolic outputs so CBMC proves framing/bounds contracts without
   unrolling AES S-boxes. */

int
fd_aes_ref_set_encrypt_key( uchar const *  user_key,
                            ulong          bits,
                            fd_aes_key_t * key ) {
  __CPROVER_assert( bits == 128UL || bits == 192UL || bits == 256UL, "aes key bits" );
  __CPROVER_assert( __CPROVER_r_ok( user_key, bits / 8UL ), "aes user_key readable" );
  __CPROVER_assert( __CPROVER_w_ok( key, sizeof(fd_aes_key_t) ), "aes key writable" );
  key->key_sz = (uint)( bits / 8UL );
  return 0;
}

void
fd_aes_ref_encrypt_core( uchar const *        in,
                         uchar *              out,
                         fd_aes_key_t const * key ) {
  __CPROVER_assert( __CPROVER_r_ok( in,  FD_AES_BLOCK_SZ ), "aes in readable" );
  __CPROVER_assert( __CPROVER_w_ok( out, FD_AES_BLOCK_SZ ), "aes out writable" );
  __CPROVER_assert( __CPROVER_r_ok( key, sizeof(fd_aes_key_t) ), "aes key readable" );
  uchar nondet_block[ FD_AES_BLOCK_SZ ];
  fd_memcpy( out, nondet_block, FD_AES_BLOCK_SZ );
}

void
fd_aes_gcm_init_ref( fd_aes_gcm_ref_t * aes_gcm,
                     uchar const *      key,
                     ulong              key_sz,
                     uchar const        iv[ 12 ] ) {
  __CPROVER_assert( key_sz == 16UL || key_sz == 24UL || key_sz == 32UL, "gcm key_sz" );
  __CPROVER_assert( __CPROVER_w_ok( aes_gcm, sizeof(fd_aes_gcm_ref_t) ), "gcm state writable" );
  __CPROVER_assert( __CPROVER_r_ok( key, key_sz ), "gcm key readable" );
  __CPROVER_assert( __CPROVER_r_ok( iv, 12UL ), "gcm iv readable" );
  (void)aes_gcm;
}

void
fd_aes_gcm_encrypt_ref( fd_aes_gcm_ref_t * aes_gcm,
                        uchar *            c,
                        uchar const *      p,
                        ulong              sz,
                        uchar const *      aad,
                        ulong              aad_sz,
                        uchar              tag[ 16 ] ) {
  __CPROVER_assert( __CPROVER_r_ok( aes_gcm, sizeof(fd_aes_gcm_ref_t) ), "gcm state readable" );
  __CPROVER_assert( !sz || __CPROVER_w_ok( c, sz ), "gcm enc c writable" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( p, sz ), "gcm enc p readable" );
  __CPROVER_assert( !aad_sz || __CPROVER_r_ok( aad, aad_sz ), "gcm enc aad readable" );
  __CPROVER_assert( __CPROVER_w_ok( tag, 16UL ), "gcm enc tag writable" );
  (void)aes_gcm;
  (void)c;
  (void)p;
  (void)aad;
  (void)tag;
}

int
fd_aes_gcm_decrypt_ref( fd_aes_gcm_ref_t * aes_gcm,
                        uchar const *      c,
                        uchar *            p,
                        ulong              sz,
                        uchar const *      aad,
                        ulong              aad_sz,
                        uchar const        tag[ 16 ] ) {
  __CPROVER_assert( __CPROVER_r_ok( aes_gcm, sizeof(fd_aes_gcm_ref_t) ), "gcm state readable" );
  __CPROVER_assert( !sz || __CPROVER_r_ok( c, sz ), "gcm dec c readable" );
  __CPROVER_assert( !sz || __CPROVER_w_ok( p, sz ), "gcm dec p writable" );
  __CPROVER_assert( !aad_sz || __CPROVER_r_ok( aad, aad_sz ), "gcm dec aad readable" );
  __CPROVER_assert( __CPROVER_r_ok( tag, 16UL ), "gcm dec tag readable" );
  (void)aes_gcm;
  (void)c;
  (void)p;
  (void)aad;
  (void)tag;
  int ok;
  return ok ? 1 : 0;
}

void
fd_slow_retry_integrity_tag( uchar         tag_out[ 16 ],
                             uchar const * pseudo_pkt,
                             ulong         pseudo_pkt_sz ) {
  __CPROVER_assert( __CPROVER_w_ok( tag_out, 16UL ), "retry tag writable" );
  __CPROVER_assert( !pseudo_pkt_sz || __CPROVER_r_ok( pseudo_pkt, pseudo_pkt_sz ), "retry pseudo readable" );
  uchar nondet_tag[ 16 ];
  fd_memcpy( tag_out, nondet_tag, 16UL );
}

/* Proof 1: Exact and padded QUIC varint codecs ***********************/

static void
proof_varint( void ) {
  ulong v;
  ulong out_max;
  __CPROVER_assume( out_max <= 16UL );

  ulong expect_sz = fd_slow_varint_sz( v );
  if( v > FD_SLOW_VARINT_MAX ) {
    __CPROVER_assert( expect_sz == 0UL, "varint_sz rejects > VARINT_MAX" );
  } else {
    __CPROVER_assert( expect_sz == 1UL || expect_sz == 2UL ||
                      expect_sz == 4UL || expect_sz == 8UL,
                      "varint_sz in {1,2,4,8}" );
  }

  uchar exact_buf[ 16 ];
  uchar pad_buf  [ 16UL + FD_SLOW_BUF_PAD ];

  ulong n_ex  = fd_slow_varint_enc       ( exact_buf, out_max, v );
  ulong n_pad = fd_slow_varint_enc_padded( pad_buf,   out_max, v );
  __CPROVER_assert( n_ex == n_pad, "varint enc exact == padded size" );

  if( expect_sz && out_max >= expect_sz ) {
    __CPROVER_assert( n_ex == expect_sz, "varint enc returns minimal size" );
    for( ulong i = 0UL; i < 8UL; i++ ) {
      if( i < expect_sz ) {
        __CPROVER_assert( exact_buf[ i ] == pad_buf[ i ], "varint enc exact == padded bytes" );
      }
    }

    ulong dec_ex  = 0UL;
    ulong dec_pad = 0UL;
    __CPROVER_assert( fd_slow_varint_dec       ( exact_buf, expect_sz, &dec_ex  ) == expect_sz, "varint dec exact roundtrip sz" );
    __CPROVER_assert( fd_slow_varint_dec_padded( pad_buf,   expect_sz, &dec_pad ) == expect_sz, "varint dec padded roundtrip sz" );
    __CPROVER_assert( dec_ex == v && dec_pad == v, "varint roundtrip value" );

    ulong trunc_sz;
    __CPROVER_assume( trunc_sz < expect_sz );
    __CPROVER_assert( fd_slow_varint_dec       ( exact_buf, trunc_sz, &dec_ex  ) == 0UL, "varint dec exact rejects truncated" );
    __CPROVER_assert( fd_slow_varint_dec_padded( pad_buf,   trunc_sz, &dec_pad ) == 0UL, "varint dec padded rejects truncated" );
  } else {
    __CPROVER_assert( n_ex == 0UL, "varint enc rejects invalid/short" );
  }

  /* Symbolic raw wire bytes: exact vs padded equivalence */
  uchar raw[ 8UL + FD_SLOW_BUF_PAD ];
  ulong in_sz;
  __CPROVER_assume( in_sz <= 8UL );
  ulong v1 = 0UL;
  ulong v2 = 0UL;
  ulong r1 = fd_slow_varint_dec       ( raw, in_sz, &v1 );
  ulong r2 = fd_slow_varint_dec_padded( raw, in_sz, &v2 );
  __CPROVER_assert( r1 == r2, "varint dec exact == padded on symbolic wire" );
  __CPROVER_assert( r1 <= in_sz, "varint dec consumed <= in_sz" );
  if( r1 ) {
    __CPROVER_assert( v1 == v2, "varint dec values match" );
    __CPROVER_assert( v1 <= FD_SLOW_VARINT_MAX, "varint dec <= VARINT_MAX" );
  }
}

/* Proof 2: Exact and padded QUIC Packet Number codecs ****************/

static void
proof_pn( void ) {
  ulong pn;
  uint  pn_len;
  __CPROVER_assume( pn_len >= 1U && pn_len <= 4U );

  uchar exact_buf[ 4 ];
  uchar pad_buf  [ 4UL + FD_SLOW_BUF_PAD ];

  fd_slow_pn_write       ( exact_buf, pn, pn_len );
  fd_slow_pn_write_padded( pad_buf,   pn, pn_len );

  ulong r_ex  = fd_slow_pn_read       ( exact_buf, pn_len );
  ulong r_pad = fd_slow_pn_read_padded( pad_buf,   pn_len );
  ulong mask  = (1UL << (pn_len * 8U)) - 1UL;
  __CPROVER_assert( r_ex  == (pn & mask), "pn exact roundtrip" );
  __CPROVER_assert( r_pad == (pn & mask), "pn padded roundtrip" );

  ulong largest_pn;
  ulong trunc_pn;
  uint  pn_nbits;
  ulong full = fd_slow_pn_decode( largest_pn, trunc_pn, pn_nbits );
  __CPROVER_assert( full == FD_SLOW_PN_NONE || full <= FD_SLOW_PN_MAX, "pn_decode range" );

  ulong largest_acked;
  uint  enc_len = fd_slow_pn_enc_len( pn, largest_acked );
  __CPROVER_assert( enc_len >= 1U && enc_len <= 4U, "pn_enc_len in [1, 4]" );
}

/* Proof 3: Padded vs exact frame decode, iterator & encoders *********/

static void
proof_frame( void ) {
  uchar buf[ FD_SLOW_CBMC_MAX_SZ + FD_SLOW_BUF_PAD ];
  uchar out[ 40 ];
  uchar data[ 8 ];
  fd_slow_frame_t f_ex;
  fd_slow_frame_t f_pad;
  ulong sz;
  uint  enc_level;
  __CPROVER_assume( sz <= FD_SLOW_CBMC_MAX_SZ );

  uint sub;
  switch( sub ) {
  case 0U: {
    /* Exact vs padded PADDING scanner equivalence (varint exact vs
       padded equivalence is proven in proof_varint). */
    ulong p_ex  = scan_padding_exact ( buf, sz );
    ulong p_pad = scan_padding_padded( buf, sz );
    __CPROVER_assert( p_ex == p_pad, "scan_padding exact == padded" );
    __CPROVER_assert( p_ex <= sz,    "scan_padding <= sz" );
    break;
  }
  case 1U: {
    /* Exact-bounds frame decode on an exact-sized buffer (verifies zero
       over-reads across all frame types and ACK range iterator). */
    uchar ex_buf[ FD_SLOW_CBMC_MAX_SZ ];
    uint err_ex = 0U;
    ulong n_ex = fd_slow_frame_dec( &f_ex, ex_buf, sz, enc_level, &err_ex );
    __CPROVER_assert( n_ex <= sz, "frame_dec consumed <= sz" );
    if( n_ex && f_ex.type == FD_SLOW_FRAME_ACK ) {
      __CPROVER_assert( f_ex.ack.first_range <= f_ex.ack.largest_acked, "ack first_range <= largest" );
      fd_slow_ack_range_iter_t riter;
      fd_slow_ack_range_iter_init( &riter, &f_ex.ack, 4UL );
      ulong lo = 0UL;
      ulong hi = 0UL;
      int ok = fd_slow_ack_range_iter_next( &riter, &lo, &hi );
      __CPROVER_assert( ok == 1 && lo <= hi, "ack first range valid" );
    }
    break;
  }
  case 2U: {
    /* Padded frame iterator step over all frame types, enforcing
       FD_SLOW_BUF_PAD tail slack. */
    fd_slow_frame_iter_t iter;
    fd_slow_frame_iter_init( &iter, buf, sz, enc_level, 4U );
    int rc = fd_slow_frame_iter_next_padded( &iter, &f_pad );
    __CPROVER_assert( rc == -1 || rc == 0 || rc == 1, "frame_iter rc in {-1,0,1}" );
    __CPROVER_assert( iter.off <= iter.sz, "frame_iter off <= sz" );
    break;
  }
  case 3U: {
    ulong out_max;
    ulong sid;
    ulong off;
    ulong data_sz;
    __CPROVER_assume( out_max <= sizeof(out) );
    __CPROVER_assume( data_sz <= sizeof(data) );
    int fin;
    int with_len;
    ulong w_stream = fd_slow_enc_stream( out, out_max, sid, off, data, data_sz, fin, with_len );
    __CPROVER_assert( w_stream <= out_max, "enc_stream <= out_max" );
    break;
  }
  case 4U: {
    ulong out_max;
    ulong off;
    ulong data_sz;
    __CPROVER_assume( out_max <= sizeof(out) );
    __CPROVER_assume( data_sz <= sizeof(data) );
    int with_len;
    ulong w_crypto = fd_slow_enc_crypto( out, out_max, off, data, data_sz );
    __CPROVER_assert( w_crypto <= out_max, "enc_crypto <= out_max" );
    ulong w_dgram = fd_slow_enc_dgram( out, out_max, data, data_sz, with_len );
    __CPROVER_assert( w_dgram <= out_max, "enc_dgram <= out_max" );
    break;
  }
  case 5U: {
    ulong out_max;
    ulong range_cnt;
    ulong ack_delay;
    __CPROVER_assume( out_max <= sizeof(out) );
    __CPROVER_assume( range_cnt <= 2UL );
    fd_slow_ack_range_t ranges[ 2 ];
    ulong w_ack = fd_slow_enc_ack( out, out_max, ranges, range_cnt, ack_delay );
    __CPROVER_assert( w_ack <= out_max, "enc_ack <= out_max" );
    break;
  }
  case 6U: {
    ulong out_max;
    ulong sid;
    ulong err_code;
    ulong final_sz;
    __CPROVER_assume( out_max <= sizeof(out) );
    ulong w_rs = fd_slow_enc_reset_stream( out, out_max, sid, err_code, final_sz );
    __CPROVER_assert( w_rs <= out_max, "enc_reset_stream <= out_max" );
    break;
  }
  default:
    break;
  }
}

/* Proof 4: Packet header parsers, coalescing & encoders **************/

static void
proof_pkt( void ) {
  uchar buf[ 32 ];
  uchar out[ 44 ];
  ulong sz;
  ulong short_dcid_sz;
  __CPROVER_assume( sz <= sizeof(buf) );

  uint sub;
  switch( sub ) {
  case 0U: {
    fd_slow_hdr_t peek;
    if( fd_slow_peek_hdr_dcid( &peek, buf, sz, short_dcid_sz ) ) {
      __CPROVER_assert( peek.dcid_sz <= FD_SLOW_CID_SZ_MAX, "peek dcid_sz <= max" );
    }
    break;
  }
  case 1U: {
    fd_slow_initial_pkt_t ipkt;
    ulong ni = fd_slow_parse_initial( &ipkt, buf, sz );
    __CPROVER_assert( ni <= sz, "parse_initial <= sz" );
    if( ni ) {
      __CPROVER_assert( ipkt.dcid_len <= FD_SLOW_CID_SZ_MAX && ipkt.scid_len <= FD_SLOW_CID_SZ_MAX, "initial cid bounds" );
      __CPROVER_assert( ipkt.payload_len >= 20UL, "initial payload >= 20" );
    }
    break;
  }
  case 2U: {
    fd_slow_handshake_pkt_t hpkt;
    ulong nh = fd_slow_parse_handshake( &hpkt, buf, sz );
    __CPROVER_assert( nh <= sz, "parse_handshake <= sz" );
    break;
  }
  case 3U: {
    ulong pn_off = 0UL;
    ulong n1 = fd_slow_parse_1rtt( buf, sz, short_dcid_sz, &pn_off );
    __CPROVER_assert( n1 <= sz, "parse_1rtt <= sz" );
    break;
  }
  case 4U: {
    fd_slow_coalesce_t citer;
    fd_slow_coalesce_init( &citer, buf, sz, short_dcid_sz );
    uchar const * pkt_p = NULL;
    ulong pkt_sz = 0UL;
    uint  pkt_ty = 0U;
    int rc = fd_slow_coalesce_next( &citer, &pkt_p, &pkt_sz, &pkt_ty );
    __CPROVER_assert( citer.off <= citer.sz, "coalesce off <= sz" );
    if( rc > 0 ) __CPROVER_assert( pkt_sz <= sz, "coalesce pkt_sz <= sz" );
    break;
  }
  case 5U: {
    ulong out_max;
    ulong dcid_len;
    ulong scid_len;
    ulong token_len;
    ulong payload_len;
    ulong pktnum;
    uint  pn_len;
    uchar dcid[ FD_SLOW_CID_SZ_MAX ];
    uchar scid[ FD_SLOW_CID_SZ_MAX ];
    uchar tok[ 8 ];
    __CPROVER_assume( out_max   <= sizeof(out) );
    __CPROVER_assume( dcid_len  <= FD_SLOW_CID_SZ_MAX );
    __CPROVER_assume( scid_len  <= FD_SLOW_CID_SZ_MAX );
    __CPROVER_assume( token_len <= sizeof(tok) );
    ulong wi = fd_slow_enc_initial_hdr( out, out_max, dcid, dcid_len, scid, scid_len,
                                        tok, token_len, payload_len, pktnum, pn_len );
    __CPROVER_assert( wi <= out_max, "enc_initial_hdr <= out_max" );
    break;
  }
  case 6U: {
    ulong out_max;
    ulong dcid_len;
    ulong scid_len;
    ulong payload_len;
    ulong pktnum;
    uint  pn_len;
    uchar dcid[ FD_SLOW_CID_SZ_MAX ];
    uchar scid[ FD_SLOW_CID_SZ_MAX ];
    __CPROVER_assume( out_max  <= sizeof(out) );
    __CPROVER_assume( dcid_len <= FD_SLOW_CID_SZ_MAX );
    __CPROVER_assume( scid_len <= FD_SLOW_CID_SZ_MAX );
    ulong wh = fd_slow_enc_handshake_hdr( out, out_max, dcid, dcid_len, scid, scid_len,
                                          payload_len, pktnum, pn_len );
    __CPROVER_assert( wh <= out_max, "enc_handshake_hdr <= out_max" );
    break;
  }
  case 7U: {
    ulong out_max;
    ulong dcid_len;
    ulong pktnum;
    uint  pn_len;
    int   kp;
    int   spin;
    uchar dcid[ FD_SLOW_CID_SZ_MAX ];
    __CPROVER_assume( out_max  <= sizeof(out) );
    __CPROVER_assume( dcid_len <= FD_SLOW_CID_SZ_MAX );
    ulong w1 = fd_slow_enc_1rtt_hdr( out, out_max, dcid, dcid_len, pktnum, pn_len, kp, spin );
    __CPROVER_assert( w1 <= out_max, "enc_1rtt_hdr <= out_max" );
    break;
  }
  default:
    break;
  }
}

/* Proof 5: Crypto framing, nonce & header protection contracts *******/

static void
proof_crypto( void ) {
  uchar pkt[ 28 ];
  uchar out[ 44 ];
  uchar hp_key [ FD_SLOW_KEY_SZ ];
  uchar pkt_key[ FD_SLOW_KEY_SZ ];
  uchar pkt_iv [ FD_SLOW_IV_SZ  ];
  ulong pkt_sz;
  ulong out_max;
  ulong hdr_sz;
  ulong pktnum_off;
  ulong pktnum;

  __CPROVER_assume( pkt_sz  <= sizeof(pkt) );
  __CPROVER_assume( out_max <= sizeof(out) );

  uint sub;
  switch( sub ) {
  case 0U: {
    ulong enc_sz = fd_slow_pkt_encrypt( pkt, pkt_sz, out, out_max, hdr_sz, pktnum,
                                        hp_key, pkt_key, pkt_iv );
    __CPROVER_assert( enc_sz <= out_max, "pkt_encrypt <= out_max" );
    break;
  }
  case 1U: {
    ulong uhdr = fd_slow_pkt_decrypt_hdr( pkt, pkt_sz, pktnum_off, hp_key );
    __CPROVER_assert( uhdr <= pkt_sz, "pkt_decrypt_hdr <= pkt_sz" );
    break;
  }
  case 2U: {
    ulong dec_in = fd_slow_pkt_decrypt( pkt, pkt_sz, pktnum_off, pktnum, pkt_key, pkt_iv );
    __CPROVER_assert( dec_in <= pkt_sz, "pkt_decrypt <= pkt_sz" );
    break;
  }
  case 3U: {
    ulong dec_out = fd_slow_pkt_decrypt_out( out, out_max, pkt, pkt_sz, pktnum_off, pktnum,
                                             pkt_key, pkt_iv );
    __CPROVER_assert( dec_out <= out_max, "pkt_decrypt_out <= out_max" );
    break;
  }
  default:
    break;
  }
}

/* Proof 6: Three-tier RX QoS classifier & ring contracts *************/

static void
proof_qos( void ) {
  uchar pkt[ 32 ];
  ulong sz;
  int   is_server;
  __CPROVER_assume( sz <= sizeof(pkt) );

  uint cls = fd_slow_qos_classify( pkt, sz, is_server );
  __CPROVER_assert( cls <= FD_SLOW_QOS_TIER_INITIAL, "qos_classify tier in [0, 3]" );

  ulong hs_cnt;
  ulong init_cnt;
  ulong fp = fd_slow_qos_footprint( hs_cnt, init_cnt );
  if( valid_ring_cnt( hs_cnt ) && valid_ring_cnt( init_cnt ) ) {
    __CPROVER_assert( fp >= sizeof(fd_slow_qos_t), "qos footprint valid" );
  } else {
    __CPROVER_assert( fp == 0UL, "qos footprint rejects invalid counts" );
  }

  /* Verify write_slot, ring occupancy helpers, and consume_lh contracts */
  fd_slow_qos_slot_t slot;
  if( cls == FD_SLOW_QOS_TIER_HANDSHAKE || cls == FD_SLOW_QOS_TIER_INITIAL ) {
    write_slot( &slot, 1U, 2U, 3U, 4U, pkt, sz, 100L, cls );
    __CPROVER_assert( slot.tier == cls && slot.sz == sz, "qos slot fields match" );

    fd_slow_qos_t q;
    q.hs_cap               = 4UL;
    q.hs_mask              = 3UL;
    q.init_cap             = 4UL;
    q.init_mask            = 3UL;
    q.hs_head              = 0UL;
    q.hs_tail              = (cls == FD_SLOW_QOS_TIER_HANDSHAKE) ? 1UL : 0UL;
    q.init_head            = 0UL;
    q.init_tail            = (cls == FD_SLOW_QOS_TIER_INITIAL  ) ? 1UL : 0UL;
    q.metrics.hs_deq_cnt   = 0UL;
    q.metrics.init_deq_cnt = 0UL;

    __CPROVER_assert( fd_slow_qos_hs_cnt( &q )   <= q.hs_cap,   "hs_cnt <= cap" );
    __CPROVER_assert( fd_slow_qos_init_cnt( &q ) <= q.init_cap, "init_cnt <= cap" );
    __CPROVER_assert( fd_slow_qos_has_pending_lh( &q ) == 1,    "pending LH before consume" );

    fd_slow_qos_consume_lh( &q, slot.tier );
    __CPROVER_assert( !fd_slow_qos_has_pending_lh( &q ), "drained after consume" );
  }
}

void
cbmc_main( void ) {
  uint which;
  switch( which ) {
  case 0U:
    proof_varint();
    break;
  case 1U:
    proof_pn();
    break;
  case 2U:
    proof_frame();
    break;
  case 3U:
    proof_pkt();
    break;
  case 4U:
    proof_crypto();
    break;
  case 5U:
    proof_qos();
    break;
  default:
    break;
  }
}
