/* fd_slow_proofs.c -- Bounded formal memory-safety proofs for slow

   Exercises the scalar parsing, encoding, crypto framing, and QoS
   paths on small symbolic inputs with bounds-checking stubs for bulk
   memory and external AES primitives. */

#include <stdlib.h>

#if !defined(CBMC)
#error "Intended to only be used from CBMC"
#endif

#define FD_SLOW_CBMC_MAX_SZ         (8UL)

#include "../../util/bits/fd_bits.h"
#include "../../util/sanitize/fd_cbmc.h"

/* Replace memcpy-based FD_LOAD and FD_STORE with unaligned typed
   pointer accesses to preserve byte-level bounds checking without
   exhausting the solver's object-id budget on stack temporaries. */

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

/* Verify buffer bounds on bulk memory helpers without unrolling large
   byte copies in the solver. */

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
#include "fd_slow_tx.c"

/* Bounds-checking stubs for external AES primitives that return
   symbolic outputs so proofs check framing without unrolling cipher
   internals. */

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
fd_aes_gcm_set_iv_ref( fd_aes_gcm_ref_t * aes_gcm,
                       uchar const        iv[ 12 ] ) {
  __CPROVER_assert( __CPROVER_w_ok( aes_gcm, sizeof(fd_aes_gcm_ref_t) ), "gcm state writable" );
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

/* Proof 1: QUIC varint codecs ****************************************/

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

  uchar buf[ 16 ];

  ulong n_ex = fd_slow_varint_enc( buf, out_max, v );

  if( expect_sz && out_max >= expect_sz ) {
    __CPROVER_assert( n_ex == expect_sz, "varint enc returns minimal size" );

    ulong dec = 0UL;
    __CPROVER_assert( fd_slow_varint_dec( buf, expect_sz, &dec ) == expect_sz, "varint dec roundtrip sz" );
    __CPROVER_assert( dec == v, "varint roundtrip value" );

    ulong trunc_sz;
    __CPROVER_assume( trunc_sz < expect_sz );
    __CPROVER_assert( fd_slow_varint_dec( buf, trunc_sz, &dec ) == 0UL, "varint dec rejects truncated" );
  } else {
    __CPROVER_assert( n_ex == 0UL, "varint enc rejects invalid/short" );
  }

  /* Decode symbolic wire bytes */
  uchar raw[ 8 ];
  ulong in_sz;
  __CPROVER_assume( in_sz <= 8UL );
  ulong v1 = 0UL;
  ulong r1 = fd_slow_varint_dec( raw, in_sz, &v1 );
  __CPROVER_assert( r1 <= in_sz, "varint dec consumed <= in_sz" );
  if( r1 ) __CPROVER_assert( v1 <= FD_SLOW_VARINT_MAX, "varint dec <= VARINT_MAX" );
}

/* Proof 2: QUIC Packet Number codec **********************************/

static void
proof_pn( void ) {
  ulong pn;
  uint  pn_len;
  __CPROVER_assume( pn_len >= 1U && pn_len <= 4U );

  uchar buf[ 4 ] = { 0 };
  fd_slow_pn_write( buf, pn, pn_len );

  ulong r_ex  = fd_slow_pn_read( buf, pn_len );
  ulong mask  = (1UL << (pn_len * 8U)) - 1UL;
  __CPROVER_assert( r_ex  == (pn & mask), "pn exact roundtrip" );

  ulong largest_pn;
  ulong trunc_pn;
  uint  dec_len;
  ulong full = fd_slow_pn_decode( largest_pn, trunc_pn, dec_len );
  __CPROVER_assert( full == FD_SLOW_PN_NONE || full <= FD_SLOW_PN_MAX, "pn_decode range" );

  ulong largest_acked;
  uint  enc_len = fd_slow_pn_enc_len( pn, largest_acked );
  __CPROVER_assert( enc_len >= 1U && enc_len <= 4U, "pn_enc_len in [1, 4]" );
}

/* Proof 3: Frame decode, iterator, and encoders **********************/

static void
proof_frame( void ) {
  uchar buf[ FD_SLOW_CBMC_MAX_SZ ];
  uchar out[ 40 ];
  uchar data[ 8 ];
  fd_slow_frame_t f;
  ulong sz;
  uint  enc_level;
  __CPROVER_assume( sz <= FD_SLOW_CBMC_MAX_SZ );

  uint sub;
  switch( sub ) {
  case 0U: {
    __CPROVER_assume( sz );
    ulong n = dec_padding( &f, buf, sz, 1UL );
    __CPROVER_assert( n >= 1UL && n <= sz, "dec_padding in [1, sz]" );
    break;
  }
  case 1U: {
    uint  err = 0U;
    ulong n   = fd_slow_frame_dec( &f, buf, sz, enc_level, &err );
    __CPROVER_assert( n <= sz, "frame_dec consumed <= sz" );
    if( n && f.type == FD_SLOW_FRAME_ACK ) {
      __CPROVER_assert( f.ack.first_range <= f.ack.largest_acked, "ack first_range <= largest" );
      fd_slow_ack_range_iter_t riter;
      fd_slow_ack_range_iter_init( &riter, &f.ack, 4UL );
      ulong lo = 0UL;
      ulong hi = 0UL;
      int ok = fd_slow_ack_range_iter_next( &riter, &lo, &hi );
      __CPROVER_assert( ok == 1 && lo <= hi, "ack first range valid" );
    }
    break;
  }
  case 2U: {
    fd_slow_frame_iter_t iter;
    fd_slow_frame_iter_init( &iter, buf, sz, enc_level, 4U );
    int rc = fd_slow_frame_iter_next( &iter, &f );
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
  default:
    break;
  }
}

/* Proof 4: Packet header parsers, coalescing, and encoders ***********/

static void
proof_pkt( void ) {
  uchar buf[ 32 ];
  uchar out[ 44 ];
  ulong sz;
  ulong short_dcid_sz;
  __CPROVER_assume( sz <= sizeof(buf) );

  uint sub;
  switch( sub ) {
  case 1U: {
    fd_slow_long_pkt_t ipkt;
    ulong ni = fd_slow_parse_initial( &ipkt, buf, sz );
    __CPROVER_assert( ni <= sz, "parse_initial <= sz" );
    if( ni ) {
      __CPROVER_assert( ipkt.dcid.len <= FD_SLOW_CID_SZ_MAX && ipkt.scid.len <= FD_SLOW_CID_SZ_MAX, "initial cid bounds" );
      __CPROVER_assert( ipkt.total_sz <= sz && ipkt.pktnum_off <= sz && ipkt.pktnum_off + 20UL <= ipkt.total_sz, "initial payload >= 20" );
    }
    break;
  }
  case 2U: {
    fd_slow_long_pkt_t hpkt;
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
    ulong pkt_off = 0UL;
    ulong pkt_sz = 0UL;
    uint  pkt_ty = 0U;
    int rc = fd_slow_coalesce_next( &citer, &pkt_off, &pkt_sz, &pkt_ty );
    __CPROVER_assert( citer.off <= citer.sz, "coalesce off <= sz" );
    if( rc > 0 ) __CPROVER_assert( pkt_off <= sz && pkt_sz <= sz - pkt_off, "coalesce pkt in datagram" );
    break;
  }
  case 5U: {
    ulong out_max;
    ulong dcid_len;
    ulong scid_len;
    uint  pkt_type;
    uint  pn_len;
    uchar dcid[ FD_SLOW_CID_SZ_MAX ];
    uchar scid[ FD_SLOW_CID_SZ_MAX ];
    __CPROVER_assume( out_max   <= sizeof(out) );
    __CPROVER_assume( dcid_len  <= FD_SLOW_CID_SZ_MAX );
    __CPROVER_assume( scid_len  <= FD_SLOW_CID_SZ_MAX );
    __CPROVER_assume( pkt_type  <= 3U );
    __CPROVER_assume( pn_len >= 1U && pn_len <= 4U );
    ulong wi = fd_slow_enc_lh_prefix( out, out_max, pkt_type, pn_len, dcid, dcid_len, scid, scid_len );
    __CPROVER_assert( wi <= out_max, "enc_lh_prefix <= out_max" );
    break;
  }
  case 6U: {
    ulong            out_max;
    uint             enc_level;
    fd_slow_conn_t   conn;
    fd_slow_hs_t     hs;
    fd_slow_tx_pkt_t pkt;
    __CPROVER_assume( out_max            <= sizeof(out)             );
    __CPROVER_assume( enc_level          <= FD_SLOW_ENC_HANDSHAKE   );
    __CPROVER_assume( hs.retry_token_len <= FD_SLOW_RETRY_TOKEN_CAP );
    if( fd_slow_tx_pkt_begin( &pkt, out, out_max, &conn, &hs, enc_level ) ) {
      __CPROVER_assert( pkt.hdr_sz + 4UL + FD_SLOW_TAG_SZ <= out_max, "tx header leaves room for payload and tag" );
    }
    break;
  }
  default:
    break;
  }
}

/* Proof 5: Crypto framing, nonce, and header protection **************/

static void
proof_crypto( void ) {
  uchar pkt[ 28 ];
  uchar out[ 44 ];
  fd_slow_key_t key;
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
    ulong enc_sz = fd_slow_pkt_encrypt_key( pkt, pkt_sz, out, out_max, hdr_sz, pktnum, &key );
    __CPROVER_assert( enc_sz <= out_max, "pkt_encrypt <= out_max" );
    break;
  }
  case 1U: {
    ulong uhdr = fd_slow_pkt_decrypt_hdr( pkt, pkt_sz, pktnum_off, key.hp );
    __CPROVER_assert( uhdr <= pkt_sz, "pkt_decrypt_hdr <= pkt_sz" );
    break;
  }
  case 2U: {
    ulong dec_in = fd_slow_pkt_decrypt( pkt, pkt_sz, pktnum_off, pktnum, key.pkt, key.iv );
    __CPROVER_assert( dec_in <= pkt_sz, "pkt_decrypt <= pkt_sz" );
    break;
  }
  default:
    break;
  }
}

/* Proof 6: Three-tier RX QoS classifier and ring contracts ***********/

static void
proof_qos( void ) {
  uchar pkt[ 32 ];
  ulong sz;
  int   is_server;
  __CPROVER_assume( sz <= sizeof(pkt) );

  uint cls = fd_slow_qos_classify( pkt, sz, is_server );
  __CPROVER_assert( cls <= FD_SLOW_QOS_TIER_DROP, "qos_classify tier in [0, 3]" );

  ulong hs_cnt;
  ulong init_cnt;
  ulong fp = fd_slow_qos_footprint( hs_cnt, init_cnt );
  if( valid_ring_cnt( hs_cnt ) && valid_ring_cnt( init_cnt ) ) {
    __CPROVER_assert( fp >= sizeof(fd_slow_qos_t), "qos footprint valid" );
  } else {
    __CPROVER_assert( fp == 0UL, "qos footprint rejects invalid counts" );
  }

  /* At most one ring is used, so both can share a slot */
  fd_slow_qos_slot_t slot;
  fd_slow_qos_t      q = { .is_server = is_server };
  q.ring[ FD_SLOW_QOS_TIER_HANDSHAKE ] = (fd_slow_qos_ring_t){ .slot = &slot, .slot_cnt = 1UL };
  q.ring[ FD_SLOW_QOS_TIER_INITIAL   ] = (fd_slow_qos_ring_t){ .slot = &slot, .slot_cnt = 1UL };

  uint tier = fd_slow_qos_ingest( &q, 1U, 2U, 3U, 4U, pkt, sz, 100L );
  __CPROVER_assert( tier == cls, "ingest returns the classified tier" );
  if( tier < FD_SLOW_QOS_RING_CNT ) {
    __CPROVER_assert( slot.tier == tier && slot.sz == sz,       "qos slot fields match" );
    __CPROVER_assert( fd_slow_qos_cnt( &q, tier ) == 1UL,       "slot queued" );
    __CPROVER_assert( fd_slow_qos_peek_lh( &q ) == &slot,       "peek returns the queued slot" );
    __CPROVER_assert( fd_slow_qos_has_pending_lh( &q ),         "pending LH before consume" );
    fd_slow_qos_consume_lh( &q, tier );
  }
  __CPROVER_assert( !fd_slow_qos_has_pending_lh( &q ), "drained after consume" );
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
