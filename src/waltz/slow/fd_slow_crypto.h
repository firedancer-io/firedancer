#ifndef HEADER_fd_src_waltz_slow_fd_slow_crypto_h
#define HEADER_fd_src_waltz_slow_fd_slow_crypto_h

/* fd_slow_crypto.h -- QUIC v1 packet and header protection (RFC 9001)

   Provides AES-128-GCM packet protection, AES-128-ECB header
   protection, and the Retry integrity tag.  Expanded schedules of
   secret keys live on the stack and are wiped before each call returns.
   That of the public Retry key is cached per thread. */

#include "fd_slow_key.h"
#include "../../ballet/aes/fd_aes_gcm.h"

#define FD_SLOW_TAG_SZ (16UL)

/* Max sizes of a Retry token and of a Retry packet without its tag */

#define FD_SLOW_RETRY_TOKEN_MAX (2048UL)
#define FD_SLOW_RETRY_PKT_MAX   (7UL + 2UL*FD_SLOW_CID_SZ_MAX + FD_SLOW_RETRY_TOKEN_MAX)

FD_PROTOTYPES_BEGIN

/* fd_slow_pkt_encrypt_key encrypts a packet in-place or into a disjoint
   output buffer and appends the authentication tag, while enforcing the
   RFC 9001 Section 6.6 encryption limit of key.  Returns the encrypted
   packet size, or 0 on invalid bounds, bad packet number, or limit
   reached. */

ulong
fd_slow_pkt_encrypt_key( uchar const *   pkt,
                         ulong           pkt_sz,
                         uchar *         out,
                         ulong           out_max,
                         ulong           hdr_sz,
                         ulong           pktnum,
                         fd_slow_key_t * key );

/* fd_slow_pkt_decrypt_hdr removes QUIC header protection in-place.
   Returns the unprotected header length, or 0 on bounds failure. */

ulong
fd_slow_pkt_decrypt_hdr( uchar *     pkt,
                         ulong       pkt_sz,
                         ulong       pktnum_off,
                         uchar const hp_key[ FD_SLOW_KEY_SZ ] );

/* fd_slow_pkt_decrypt authenticates and decrypts a packet in-place,
   wiping the payload on authentication failure.  Returns the decrypted
   packet size, or 0 on error.  Callers must count failures to enforce
   the RFC 9001 Section 6.6 integrity limit. */

ulong
fd_slow_pkt_decrypt( uchar *     pkt,
                     ulong       pkt_sz,
                     ulong       pktnum_off,
                     ulong       pktnum,
                     uchar const pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const pkt_iv [ FD_SLOW_IV_SZ  ] );

/* fd_slow_retry_integrity_tag computes the 16-byte QUIC v1 Retry
   integrity tag (RFC 9001 Section 5.8).  retry_pkt is the Retry packet
   without its tag, odcid the DCID of the Initial it responds to. */

void
fd_slow_retry_integrity_tag( uchar         tag_out[ FD_SLOW_TAG_SZ ],
                             uchar const * odcid,
                             ulong         odcid_len,       /* in [0,FD_SLOW_CID_SZ_MAX] */
                             uchar const * retry_pkt,
                             ulong         retry_pkt_sz );  /* in [0,FD_SLOW_RETRY_PKT_MAX] */

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_crypto_h */
