#ifndef HEADER_fd_src_waltz_slow_fd_slow_pkt_h
#define HEADER_fd_src_waltz_slow_fd_slow_pkt_h

/* fd_slow_pkt.h -- QUIC v1 Long and Short Header packet codecs

   Parses and encodes QUIC v1 packet headers, peeks incoming headers
   for routing, and iterates over coalesced packets within a UDP
   datagram. */

#include "fd_slow_base.h"

/* fd_slow_hdr_t holds the unencrypted routing fields peeked from an
   incoming QUIC packet header. */

struct fd_slow_hdr {
  union {
    uchar dcid_long[ FD_SLOW_CID_SZ_MAX ];
    ulong dcid;
  };
  uint version;      /* Long Header version in host byte order, or 0 for Short Header */
  uint dcid_sz : 5;  /* Destination connection ID length in bytes */
  uint h0      : 8;  /* First header byte, still header-protected */
  uint _rsvd   : 19;
};

typedef struct fd_slow_hdr fd_slow_hdr_t;

/* fd_slow_initial_pkt_t describes a parsed QUIC v1 Initial packet header. */

struct fd_slow_initial_pkt {
  ulong  pktnum_off;  /* Byte offset of the packet number field */
  ulong  payload_len; /* Length field covering packet number, payload, and tag */
  ulong  total_sz;    /* Total packet size in bytes */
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

/* fd_slow_handshake_pkt_t describes a parsed QUIC v1 Handshake packet header. */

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

/* fd_slow_retry_pkt_t describes a parsed QUIC v1 Retry packet. */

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

/* fd_slow_coalesce_t iterates over coalesced QUIC packets in a UDP
   datagram, enforcing a single destination connection ID and packet cap
   per RFC 9000 Section 12.2. */

struct fd_slow_coalesce {
  uchar const * buf;
  ulong         sz;
  ulong         off;
  uint          short_dcid_sz : 5; /* Expected Short Header DCID length; 21 means invalid */
  uint          dcid_len      : 5;
  uint          pkt_cnt       : 4;
  uint          has_dcid      : 1;
  uint          _rsvd         : 17;
  uchar         dcid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_coalesce fd_slow_coalesce_t;

FD_PROTOTYPES_BEGIN

/* Header byte 0 bit extractors ***************************************/

/* fd_slow_h0_hdr_form returns 1 for a Long Header or 0 for a Short
   Header.  Safe to call before removing header protection. */

static inline uchar
fd_slow_h0_hdr_form( uchar h0 ) {
  return (uchar)( h0 >> 7 );
}

/* fd_slow_h0_fixed_bit returns the QUIC Fixed Bit from the first header
   byte.  Safe to call before removing header protection. */

static inline uchar
fd_slow_h0_fixed_bit( uchar h0 ) {
  return (uchar)( (h0 >> 6) & 1U );
}

/* fd_slow_h0_long_packet_type returns the Long Header packet type code.
   Safe to call before removing header protection. */

static inline uchar
fd_slow_h0_long_packet_type( uchar h0 ) {
  return (uchar)( (h0 >> 4) & 3U );
}

/* fd_slow_h0_spin returns the Short Header Spin Bit.  Safe to call
   before removing header protection. */

static inline uchar
fd_slow_h0_spin( uchar h0 ) {
  return (uchar)( (h0 >> 5) & 1U );
}

/* fd_slow_h0_key_phase returns the Short Header Key Phase bit.
   Requires an unprotected first header byte. */

static inline uchar
fd_slow_h0_key_phase( uchar h0 ) {
  return (uchar)( (h0 >> 2) & 1U );
}

/* fd_slow_h0_pktnum_len returns the encoded packet number length minus
   one.  Requires an unprotected first header byte. */

static inline uchar
fd_slow_h0_pktnum_len( uint h0 ) {
  return (uchar)( h0 & 0x03U );
}

/* fd_slow_h0_reserved_bits_ok returns 1 if the reserved header bits are
   zero.  Call only after AEAD decryption succeeds (RFC 9000 Section 17.2). */

static inline int
fd_slow_h0_reserved_bits_ok( uchar h0 ) {
  return !( h0 & ( fd_slow_h0_hdr_form( h0 ) ? 0x0cU : 0x18U ) );
}

/* fd_slow_cid_copy copies a connection ID of length len from src to dst
   without reading or writing past the end. */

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

/* fd_slow_peek_hdr_dcid peeks the leading QUIC header using
   short_dcid_sz for Short Headers.  Accepts QUIC v1 and Version
   Negotiation; returns peek or NULL. */

static inline fd_slow_hdr_t *
fd_slow_peek_hdr_dcid( fd_slow_hdr_t * peek,
                       uchar const *   payload,
                       ulong           payload_sz,
                       ulong           short_dcid_sz ) {
  if( FD_UNLIKELY( !payload_sz || payload_sz > FD_SLOW_PKT_SZ_MAX ) ) return NULL;
  uchar h0 = payload[ 0 ];

  if( FD_LIKELY( !(h0 & 0x80U) ) ) {
    /* Short Header */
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

/* fd_slow_peek_hdr peeks the leading QUIC header assuming the default
   8-byte local connection ID length. */

static inline fd_slow_hdr_t *
fd_slow_peek_hdr( fd_slow_hdr_t * peek,
                  uchar const *   payload,
                  ulong           payload_sz ) {
  return fd_slow_peek_hdr_dcid( peek, payload, payload_sz, FD_SLOW_CID_SZ );
}

/* Packet Parsers *****************************************************/

/* fd_slow_parse_initial parses a QUIC v1 Initial packet header into
   out.  Returns the total packet size in bytes, or 0 on error. */

ulong
fd_slow_parse_initial( fd_slow_initial_pkt_t * out,
                       uchar const *           buf,
                       ulong                   sz );

/* fd_slow_parse_handshake parses a QUIC v1 Handshake packet header into
   out.  Returns the total packet size in bytes, or 0 on error. */

ulong
fd_slow_parse_handshake( fd_slow_handshake_pkt_t * out,
                         uchar const *             buf,
                         ulong                     sz );

/* fd_slow_parse_retry parses a QUIC v1 Retry packet into out.  Returns
   the total packet size in bytes, or 0 on error. */

ulong
fd_slow_parse_retry( fd_slow_retry_pkt_t * out,
                     uchar const *         buf,
                     ulong                 sz );

/* fd_slow_parse_1rtt validates a QUIC v1 Short Header packet and
   records its packet number offset.  Returns sz on success, or 0 on
   error. */

static inline ulong
fd_slow_parse_1rtt( uchar const * buf,
                    ulong         sz,
                    ulong         dcid_sz,
                    ulong *       out_pktnum_off ) {
  if( FD_UNLIKELY( sz > FD_SLOW_PKT_SZ_MAX || dcid_sz > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( sz < 21UL + dcid_sz ) ) return 0UL;
  if( FD_UNLIKELY( (buf[ 0 ] & 0xc0U) != 0x40U ) ) return 0UL;
  if( out_pktnum_off ) *out_pktnum_off = 1UL + dcid_sz;
  return sz;
}

/* Coalesced Packet Iterator ******************************************/

/* fd_slow_coalesce_init initializes iter to step through coalesced QUIC
   packets in a UDP datagram. */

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

/* fd_slow_coalesce_next yields the next packet from a coalesced
   datagram.  Returns 1 on a packet, 0 at end of datagram, or -1 on
   error. */

int
fd_slow_coalesce_next( fd_slow_coalesce_t * iter,
                       uchar const **       out_pkt,
                       ulong *              out_pkt_sz,
                       uint *               out_pkt_type );

/* Packet Encoders ****************************************************/

/* fd_slow_enc_initial_hdr encodes an unprotected QUIC v1 Initial packet
   header into out.  Returns header bytes written, or 0 on error. */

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

/* fd_slow_enc_retry_pkt encodes a complete QUIC v1 Retry packet
   including its RFC 9001 Section 5.8 integrity tag.  Returns packet
   size, or 0 on error. */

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

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_pkt_h */
