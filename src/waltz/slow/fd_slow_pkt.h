#ifndef HEADER_fd_src_waltz_slow_fd_slow_pkt_h
#define HEADER_fd_src_waltz_slow_fd_slow_pkt_h

/* fd_slow_pkt.h -- QUIC v1 Long and Short Header packet codecs */

#include "fd_slow_base.h"

/* fd_slow_hdr_t describes the common header of an incoming QUIC packet
   prior to decryption. */

struct fd_slow_hdr {
  union {
    uchar dcid_long[ FD_SLOW_CID_SZ_MAX ];
    ulong dcid;
  };
  uint version;      /* Long Header version (host byte order); 0 for Short Header */
  uint dcid_sz : 5;  /* in [0, FD_SLOW_CID_SZ_MAX] */
  uint h0      : 8;  /* first byte (partially encrypted) */
  uint _rsvd   : 19;
};

typedef struct fd_slow_hdr fd_slow_hdr_t;

struct fd_slow_initial_pkt {
  ulong  pktnum_off;  /* offset of PN field from start of packet */
  ulong  payload_len; /* QUIC Length field (PN + payload + 16B tag) */
  ulong  total_sz;    /* pktnum_off + payload_len */
  uint   h0       : 8;
  uint   dcid_len : 5;
  uint   scid_len : 5;
  uint   _rsvd    : 14;
  ushort token_len;
  ushort token_off;
  uchar  dcid[ FD_SLOW_CID_SZ_MAX ];
  uchar  scid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_initial_pkt fd_slow_initial_pkt_t;

struct fd_slow_handshake_pkt {
  ulong pktnum_off;
  ulong payload_len;
  ulong total_sz;
  uint  h0       : 8;
  uint  dcid_len : 5;
  uint  scid_len : 5;
  uint  _rsvd    : 14;
  uchar dcid[ FD_SLOW_CID_SZ_MAX ];
  uchar scid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_handshake_pkt fd_slow_handshake_pkt_t;
typedef struct fd_slow_handshake_pkt fd_slow_zero_rtt_pkt_t;

struct fd_slow_retry_pkt {
  ulong  total_sz;
  uint   h0       : 8;
  uint   dcid_len : 5;
  uint   scid_len : 5;
  uint   _rsvd    : 14;
  ushort token_len;
  ushort token_off;
  ushort integrity_tag_off;
  uchar  dcid[ FD_SLOW_CID_SZ_MAX ];
  uchar  scid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_retry_pkt fd_slow_retry_pkt_t;

#define FD_SLOW_COALESCE_MAX (8U) /* Max coalesced QUIC packets per UDP datagram */

/* fd_slow_coalesce_t steps through coalesced QUIC packets inside a
   single UDP datagram (RFC 9000 §12.2), enforcing the single-DCID
   invariant and a hard packet-count cap across coalesced packets. */

struct fd_slow_coalesce {
  uchar const * buf;
  ulong         sz;
  ulong         off;
  uint          short_dcid_sz : 5; /* clamped to 21 if > 20 */
  uint          dcid_len      : 5;
  uint          pkt_cnt       : 4;
  uint          has_dcid      : 1;
  uint          _rsvd         : 17;
  uchar         dcid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_coalesce fd_slow_coalesce_t;

FD_PROTOTYPES_BEGIN

/* Header byte 0 bit extractors ***************************************/

/* fd_slow_h0_hdr_form returns 1 for Long Header, 0 for Short Header.
   Safe on protected h0. */

static inline uchar
fd_slow_h0_hdr_form( uchar h0 ) {
  return (uchar)( h0 >> 7 );
}

/* fd_slow_h0_fixed_bit returns the QUIC Fixed Bit (0x40).
   Safe on protected h0. */

static inline uchar
fd_slow_h0_fixed_bit( uchar h0 ) {
  return (uchar)( (h0 >> 6) & 1U );
}

/* fd_slow_h0_long_packet_type extracts Long Packet Type in [0, 4).
   Safe on protected h0. */

static inline uchar
fd_slow_h0_long_packet_type( uchar h0 ) {
  return (uchar)( (h0 >> 4) & 3U );
}

/* fd_slow_h0_spin extracts the Short Header Spin Bit (0x20).
   Safe on protected h0. */

static inline uchar
fd_slow_h0_spin( uchar h0 ) {
  return (uchar)( (h0 >> 5) & 1U );
}

/* fd_slow_h0_key_phase extracts the Short Header Key Phase bit (0x04).
   Requires unprotected h0. */

static inline uchar
fd_slow_h0_key_phase( uchar h0 ) {
  return (uchar)( (h0 >> 2) & 1U );
}

/* fd_slow_h0_pktnum_len extracts the compressed Packet Number length
   (in [0, 3]; add 1 for byte count).  Requires unprotected h0. */

static inline uchar
fd_slow_h0_pktnum_len( uint h0 ) {
  return (uchar)( h0 & 0x03U );
}

/* fd_slow_h0_reserved_bits_ok returns 1 iff the QUIC reserved bits are
   zero (0x0c for Long Header, 0x18 for Short Header).  MUST be called
   ONLY AFTER AEAD decryption succeeds (RFC 9000 §17.2 / §17.3). */

static inline int
fd_slow_h0_reserved_bits_ok( uchar h0 ) {
  return !( h0 & ( fd_slow_h0_hdr_form( h0 ) ? 0x0cU : 0x18U ) );
}

/* fd_slow_cid_copy copies a QUIC connection ID of length len in
   [0, FD_SLOW_CID_SZ_MAX] from src to dst with exact bounds. */

static inline __attribute__((always_inline)) void
fd_slow_cid_copy( uchar *       dst,
                  uchar const * src,
                  ulong         len ) {
  __CPROVER_assert( len <= FD_SLOW_CID_SZ_MAX, "cid len <= FD_SLOW_CID_SZ_MAX" );
  __CPROVER_assert( !len || __CPROVER_w_ok( dst, len ), "cid_copy dst writable" );
  __CPROVER_assert( !len || __CPROVER_r_ok( src, len ), "cid_copy src readable" );
  if( FD_LIKELY( len == 8UL ) ) {
    FD_STORE( ulong, dst, FD_LOAD( ulong, src ) );
    return;
  }
  if( !len ) return;
  if( len >= 8UL ) {
    FD_STORE( ulong, dst, FD_LOAD( ulong, src ) );
    if( len >= 16UL ) {
      FD_STORE( ulong, dst + 8UL, FD_LOAD( ulong, src + 8UL ) );
    }
    FD_STORE( ulong, dst + len - 8UL, FD_LOAD( ulong, src + len - 8UL ) );
    return;
  }
  if( len >= 4UL ) {
    FD_STORE( uint, dst, FD_LOAD( uint, src ) );
    FD_STORE( uint, dst + len - 4UL, FD_LOAD( uint, src + len - 4UL ) );
    return;
  }
  if( len >= 2UL ) {
    FD_STORE( ushort, dst, FD_LOAD( ushort, src ) );
    dst[ len - 1UL ] = src[ len - 1UL ];
    return;
  }
  dst[ 0 ] = src[ 0 ];
}

/* Header Peek ********************************************************/

/* fd_slow_peek_hdr_dcid inspects the leading QUIC header in
   payload[0..payload_sz) using short_dcid_sz for Short Header packets.
   Accepts QUIC v1 and Version Negotiation; returns peek or NULL. */

static inline fd_slow_hdr_t *
fd_slow_peek_hdr_dcid( fd_slow_hdr_t * peek,
                       uchar const *   payload,
                       ulong           payload_sz,
                       ulong           short_dcid_sz ) {
  if( FD_UNLIKELY( !payload_sz || payload_sz > FD_SLOW_PKT_SZ_MAX ) ) return NULL;
  uchar h0 = payload[ 0 ];

  if( FD_LIKELY( !(h0 & 0x80U) ) ) {
    /* Short Header (1-RTT): require Fixed Bit == 1 */
    if( FD_UNLIKELY( !(h0 & 0x40U) ) ) return NULL;
    if( FD_UNLIKELY( short_dcid_sz > FD_SLOW_CID_SZ_MAX ) ) return NULL;
    if( FD_UNLIKELY( payload_sz < 21UL + short_dcid_sz ) ) return NULL;
    if( FD_UNLIKELY( short_dcid_sz < 8UL ) ) peek->dcid = 0UL;
    fd_slow_cid_copy( peek->dcid_long, payload + 1UL, short_dcid_sz );
    peek->version = 0U;
    peek->dcid_sz = (uint)short_dcid_sz & 31U;
    peek->h0      = (uint)h0;
    peek->_rsvd   = 0U;
    return peek;
  }

  /* Long Header */
  if( FD_UNLIKELY( payload_sz < 7UL ) ) return NULL;
  uint version = fd_uint_bswap( FD_LOAD( uint, payload + 1UL ) );
  if( FD_LIKELY( version == FD_SLOW_QUIC_V1 ) ) {
    if( FD_UNLIKELY( !(h0 & 0x40U) ) ) return NULL;
  } else if( FD_UNLIKELY( version != 0U ) ) {
    return NULL;
  }

  ulong dcid_sz = (ulong)payload[ 5 ];
  if( FD_UNLIKELY( dcid_sz > FD_SLOW_CID_SZ_MAX ) ) return NULL;
  if( FD_UNLIKELY( payload_sz < 7UL + dcid_sz ) ) return NULL;

  if( FD_UNLIKELY( dcid_sz < 8UL ) ) peek->dcid = 0UL;
  fd_slow_cid_copy( peek->dcid_long, payload + 6UL, dcid_sz );
  peek->version = version;
  peek->dcid_sz = (uint)dcid_sz & 31U;
  peek->h0      = (uint)h0;
  peek->_rsvd   = 0U;
  return peek;
}

/* fd_slow_peek_hdr is fd_slow_peek_hdr_dcid with default 8-byte local
   CID length (FD_SLOW_CID_SZ). */

static inline fd_slow_hdr_t *
fd_slow_peek_hdr( fd_slow_hdr_t * peek,
                  uchar const *   payload,
                  ulong           payload_sz ) {
  return fd_slow_peek_hdr_dcid( peek, payload, payload_sz, FD_SLOW_CID_SZ );
}

/* Packet Parsers *****************************************************/

/* fd_slow_parse_initial parses a QUIC v1 Initial packet header from
   buf[0..sz) into *out.  Returns total packet bytes consumed, or 0 on
   error. */

ulong
fd_slow_parse_initial( fd_slow_initial_pkt_t * out,
                       uchar const *           buf,
                       ulong                   sz );

/* fd_slow_parse_handshake parses a QUIC v1 Handshake packet header from
   buf[0..sz) into *out.  Returns total packet bytes consumed, or 0 on
   error. */

ulong
fd_slow_parse_handshake( fd_slow_handshake_pkt_t * out,
                         uchar const *             buf,
                         ulong                     sz );

/* fd_slow_parse_zero_rtt parses a QUIC v1 0-RTT packet header from
   buf[0..sz) into *out.  Returns total packet bytes consumed, or 0 on
   error. */

ulong
fd_slow_parse_zero_rtt( fd_slow_zero_rtt_pkt_t * out,
                        uchar const *            buf,
                        ulong                    sz );

/* fd_slow_parse_retry parses a QUIC v1 Retry packet from buf[0..sz)
   into *out.  Returns total packet bytes consumed, or 0 on error. */

ulong
fd_slow_parse_retry( fd_slow_retry_pkt_t * out,
                     uchar const *         buf,
                     ulong                 sz );

/* fd_slow_parse_1rtt validates a QUIC v1 Short Header packet of length
   sz with expected local dcid_sz and writes the packet number offset to
   *out_pktnum_off.  Returns sz on success, or 0 on error. */

ulong
fd_slow_parse_1rtt( uchar const * buf,
                    ulong         sz,
                    ulong         dcid_sz,
                    ulong *       out_pktnum_off );

/* Coalesced Packet Iterator ******************************************/

/* fd_slow_coalesce_init initializes a coalesced-datagram iterator over
   buf[0..sz) using short_dcid_sz for Short Header packets. */

static inline void
fd_slow_coalesce_init( fd_slow_coalesce_t * iter,
                       uchar const *        buf,
                       ulong                sz,
                       ulong                short_dcid_sz ) {
  uint clamped_sz = (short_dcid_sz > FD_SLOW_CID_SZ_MAX)
                  ? (uint)(FD_SLOW_CID_SZ_MAX + 1UL)
                  : (uint)short_dcid_sz;
  iter->buf           = buf;
  iter->sz            = sz;
  iter->off           = 0UL;
  iter->short_dcid_sz = clamped_sz & 31U;
  iter->dcid_len      = 0U;
  iter->pkt_cnt       = 0U;
  iter->has_dcid      = 0U;
  iter->_rsvd         = 0U;
}

/* fd_slow_coalesce_next yields the next packet in a coalesced UDP
   datagram.  Returns 1 if a valid packet was yielded, 0 if all bytes
   were consumed, or -1 on malformed packet or DCID mismatch. */

int
fd_slow_coalesce_next( fd_slow_coalesce_t * iter,
                       uchar const **       out_pkt,
                       ulong *              out_pkt_sz,
                       uint *               out_pkt_type );

/* Packet Encoders ****************************************************/

/* fd_slow_enc_initial_hdr encodes an unprotected QUIC v1 Initial header
   into out[0..out_max).  Returns header bytes written, or 0 on error. */

ulong
fd_slow_enc_initial_hdr( uchar *       out,
                         ulong         out_max,
                         uchar const * dcid,
                         ulong         dcid_len,
                         uchar const * scid,
                         ulong         scid_len,
                         uchar const * token,
                         ulong         token_len,
                         ulong         payload_len,
                         ulong         pktnum,
                         uint          pn_len );

/* fd_slow_enc_handshake_hdr encodes an unprotected QUIC v1 Handshake
   header into out[0..out_max).  Returns header bytes written, or 0 on
   error. */

ulong
fd_slow_enc_handshake_hdr( uchar *       out,
                           ulong         out_max,
                           uchar const * dcid,
                           ulong         dcid_len,
                           uchar const * scid,
                           ulong         scid_len,
                           ulong         payload_len,
                           ulong         pktnum,
                           uint          pn_len );

/* fd_slow_enc_zero_rtt_hdr encodes an unprotected QUIC v1 0-RTT header
   into out[0..out_max).  Returns header bytes written, or 0 on error. */

ulong
fd_slow_enc_zero_rtt_hdr( uchar *       out,
                          ulong         out_max,
                          uchar const * dcid,
                          ulong         dcid_len,
                          uchar const * scid,
                          ulong         scid_len,
                          ulong         payload_len,
                          ulong         pktnum,
                          uint          pn_len );

/* fd_slow_enc_1rtt_hdr encodes an unprotected QUIC v1 Short Header into
   out[0..out_max).  Returns header bytes written, or 0 on error. */

ulong
fd_slow_enc_1rtt_hdr( uchar *       out,
                      ulong         out_max,
                      uchar const * dcid,
                      ulong         dcid_len,
                      ulong         pktnum,
                      uint          pn_len,
                      int           key_phase,
                      int           spin );

/* fd_slow_enc_retry_pkt encodes a complete QUIC v1 Retry packet
   including the 16-byte RFC 9001 §5.8 Retry Integrity Tag computed
   using odcid[0..odcid_len).  Returns total packet size or 0. */

ulong
fd_slow_enc_retry_pkt( uchar *       out,
                       ulong         out_max,
                       uchar const * odcid,
                       ulong         odcid_len,
                       uchar const * dcid,
                       ulong         dcid_len,
                       uchar const * scid,
                       ulong         scid_len,
                       uchar const * token,
                       ulong         token_len );

/* fd_slow_verify_retry_tag verifies the RFC 9001 §5.8 Retry Integrity
   Tag of retry_pkt[0..retry_pkt_sz) against odcid[0..odcid_len) in
   constant time.  Returns 1 if valid, 0 otherwise. */

int
fd_slow_verify_retry_tag( uchar const * odcid,
                          ulong         odcid_len,
                          uchar const * retry_pkt,
                          ulong         retry_pkt_sz );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_pkt_h */
