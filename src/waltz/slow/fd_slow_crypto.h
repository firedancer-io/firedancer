#ifndef HEADER_fd_src_waltz_slow_fd_slow_crypto_h
#define HEADER_fd_src_waltz_slow_fd_slow_crypto_h

/* fd_slow_crypto.h -- QUIC v1 packet and header protection (RFC 9001)

   Provides AES-128-GCM packet protection, AES-128-ECB header
   protection, and the Retry integrity tag.  Expanded key schedules
   live on the stack and are wiped before each call returns. */

#include "fd_slow_key.h"
#include "../../ballet/aes/fd_aes_gcm.h"

#define FD_SLOW_TAG_SZ (16UL)

FD_PROTOTYPES_BEGIN

/* fd_slow_pkt_encrypt encrypts a QUIC packet in-place or into a
   disjoint output buffer and appends the authentication tag.  Returns
   the encrypted packet size, or 0 on invalid bounds or packet number. */

ulong
fd_slow_pkt_encrypt( uchar const * pkt,
                     ulong         pkt_sz,
                     uchar *       out,
                     ulong         out_max,
                     ulong         hdr_sz,
                     ulong         pktnum,
                     uchar const   hp_key [ FD_SLOW_KEY_SZ ],
                     uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const   pkt_iv [ FD_SLOW_IV_SZ  ] );

/* fd_slow_pkt_encrypt_key encrypts a packet using key while enforcing
   the RFC 9001 Section 6.6 encryption limit.  Returns the encrypted
   packet size, or 0 on error or limit reached. */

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
   packet size, or 0 on error. */

ulong
fd_slow_pkt_decrypt( uchar *     pkt,
                     ulong       pkt_sz,
                     ulong       pktnum_off,
                     ulong       pktnum,
                     uchar const pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const pkt_iv [ FD_SLOW_IV_SZ  ] );

/* fd_slow_pkt_decrypt_out authenticates and decrypts a packet into out
   without modifying pkt, wiping out on failure.  Returns the decrypted
   packet size, or 0 on error. */

ulong
fd_slow_pkt_decrypt_out( uchar *       out,
                         ulong         out_max,
                         uchar const * pkt,
                         ulong         pkt_sz,
                         ulong         pktnum_off,
                         ulong         pktnum,
                         uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                         uchar const   pkt_iv [ FD_SLOW_IV_SZ  ] );

/* fd_slow_pkt_decrypt_key decrypts a packet in-place using key and
   counts authentication failures.  Callers must also sum failures
   across key updates to enforce RFC 9001 Section 6.6 connection-wide. */

ulong
fd_slow_pkt_decrypt_key( uchar *         pkt,
                         ulong           pkt_sz,
                         ulong           pktnum_off,
                         ulong           pktnum,
                         fd_slow_key_t * key );

/* fd_slow_retry_integrity_tag computes the 16-byte QUIC v1 Retry
   integrity tag over a Retry pseudo-packet (RFC 9001 Section 5.8). */

void
fd_slow_retry_integrity_tag( uchar         tag_out[ FD_SLOW_TAG_SZ ],
                             uchar const * pseudo_pkt,
                             ulong         pseudo_pkt_sz );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_crypto_h */
