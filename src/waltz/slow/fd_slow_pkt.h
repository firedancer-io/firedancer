#ifndef HEADER_fd_src_waltz_slow_fd_slow_pkt_h
#define HEADER_fd_src_waltz_slow_fd_slow_pkt_h

/* fd_slow_pkt.h -- QUIC v1 Long and Short Header packet codecs

   Parses and encodes QUIC v1 packet headers, and iterates over
   coalesced packets within a UDP datagram. */

#include "fd_slow_base.h"

/* fd_slow_long_pkt_t describes a parsed QUIC v1 Long Header packet.
   Offsets are in bytes from the start of the packet. */

struct fd_slow_long_pkt {
  ulong         total_sz;          /* Total packet size in bytes */
  fd_slow_cid_t dcid;
  fd_slow_cid_t scid;
  ulong         pktnum_off;        /* Initial and Handshake only */

  /* Initial and Retry only */
  ushort        token_len;
  ushort        token_off;
  ushort        integrity_tag_off; /* Retry only */
};

typedef struct fd_slow_long_pkt fd_slow_long_pkt_t;

#define FD_SLOW_COALESCE_MAX (8U) /* Max coalesced QUIC packets per UDP datagram */

/* fd_slow_coalesce_t iterates over coalesced QUIC packets in a UDP
   datagram, enforcing a single destination connection ID and packet cap
   per RFC 9000 Section 12.2. */

struct fd_slow_coalesce {
  uchar const * buf;
  ulong         sz;
  ulong         off;
  ulong         short_dcid_sz; /* Expected Short Header DCID length */
  ulong         pkt_cnt;       /* Packets yielded so far */
  fd_slow_cid_t dcid;          /* DCID of the first packet */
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

/* fd_slow_h0_key_phase returns the Short Header Key Phase bit.
   Requires an unprotected first header byte. */

static inline uchar
fd_slow_h0_key_phase( uchar h0 ) {
  return (uchar)( (h0 >> 2) & 1U );
}

/* fd_slow_h0_pktnum_len returns the encoded packet number length in
   [1,4].  Requires an unprotected first header byte. */

static inline uint
fd_slow_h0_pktnum_len( uchar h0 ) {
  return ( h0 & 3U ) + 1U;
}

/* fd_slow_h0_reserved_bits_ok returns 1 if the reserved header bits are
   zero.  Call only after AEAD decryption succeeds (RFC 9000 Section 17.2). */

static inline int
fd_slow_h0_reserved_bits_ok( uchar h0 ) {
  return !( h0 & ( fd_slow_h0_hdr_form( h0 ) ? 0x0cU : 0x18U ) );
}

/* fd_slow_cid_copy copies a connection ID of length len from src to
   dst. */

static inline __attribute__((always_inline)) void
fd_slow_cid_copy( uchar *       dst,
                  uchar const * src,
                  ulong         len ) {
  if( FD_LIKELY( len == 8UL ) ) FD_STORE( ulong, dst, FD_LOAD( ulong, src ) );
  else                          fd_memcpy( dst, src, len );
}

/* Packet Parsers *****************************************************/

/* fd_slow_parse_initial parses a QUIC v1 Initial packet header into
   out.  Returns the total packet size in bytes, or 0 on error. */

ulong
fd_slow_parse_initial( fd_slow_long_pkt_t * out,
                       uchar const *        buf,
                       ulong                sz );

/* fd_slow_parse_handshake parses a QUIC v1 Handshake packet header into
   out.  Returns the total packet size in bytes, or 0 on error. */

ulong
fd_slow_parse_handshake( fd_slow_long_pkt_t * out,
                         uchar const *        buf,
                         ulong                sz );

/* fd_slow_parse_retry parses a QUIC v1 Retry packet into out.  Returns
   the total packet size in bytes, or 0 on error. */

ulong
fd_slow_parse_retry( fd_slow_long_pkt_t * out,
                     uchar const *        buf,
                     ulong                sz );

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
  iter->buf           = buf;
  iter->sz            = sz;
  iter->off           = 0UL;
  iter->short_dcid_sz = short_dcid_sz;
  iter->pkt_cnt       = 0UL;
}

/* fd_slow_coalesce_next yields the next packet from a coalesced
   datagram.  Returns 1 on a packet (at byte offset out_pkt_off of the
   datagram), 0 at end of datagram, or -1 on error. */

int
fd_slow_coalesce_next( fd_slow_coalesce_t * iter,
                       ulong *              out_pkt_off,
                       ulong *              out_pkt_sz,
                       uint *               out_pkt_type );

/* Packet Encoders ****************************************************/

/* fd_slow_enc_lh_prefix encodes an unprotected QUIC v1 Long Header of
   type pkt_type (FD_SLOW_PKT_*) through the SCID into out.  Returns
   bytes written, or 0 on error. */

ulong
fd_slow_enc_lh_prefix( uchar *       out,
                       ulong         out_max,
                       uint          pkt_type,
                       uint          pn_len,
                       uchar const * dcid,
                       ulong         dcid_len,
                       uchar const * scid,
                       ulong         scid_len );

/* fd_slow_enc_retry_pkt encodes a complete QUIC v1 Retry packet
   responding to ipkt, including its RFC 9001 Section 5.8 integrity tag.
   scid is the CID the client must send its next Initial to.  Returns
   packet size, or 0 on error. */

ulong
fd_slow_enc_retry_pkt( uchar *                    out,
                       ulong                      out_max,
                       fd_slow_long_pkt_t const * ipkt,
                       uchar const *              scid,
                       ulong                      scid_len,
                       uchar const *              token,
                       ulong                      token_len );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_pkt_h */
