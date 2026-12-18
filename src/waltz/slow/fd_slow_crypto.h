#ifndef HEADER_fd_src_waltz_slow_fd_slow_crypto_h
#define HEADER_fd_src_waltz_slow_fd_slow_crypto_h

/* fd_slow_crypto.h -- QUIC v1 packet and header protection (RFC 9001)

   AES-128-GCM and AES-128-ECB key schedules are expanded transiently on
   the stack and explicitly zeroized before returning. */

#include "fd_slow_key.h"
#include "../../ballet/aes/fd_aes_gcm.h"

#define FD_SLOW_TAG_SZ (16UL)

FD_PROTOTYPES_BEGIN

/* fd_slow_pkt_encrypt applies AEAD and header protection in-place
   (out == pkt) or out-of-place (disjoint buffers), appending the 16-byte
   tag.  Returns encrypted byte count, or 0 on invalid bounds or pktnum. */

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

/* fd_slow_pkt_encrypt_key wraps fd_slow_pkt_encrypt with RFC 9001
   Section 6.6 confidentiality-limit checks and increments
   key->aead_cnt on success. */

ulong
fd_slow_pkt_encrypt_key( uchar const *   pkt,
                         ulong           pkt_sz,
                         uchar *         out,
                         ulong           out_max,
                         ulong           hdr_sz,
                         ulong           pktnum,
                         fd_slow_key_t * key );

/* fd_slow_pkt_decrypt_hdr removes QUIC header protection in-place.
   Returns unprotected header size (pktnum_off + pktnum_sz), or 0 on
   bounds failure. */

ulong
fd_slow_pkt_decrypt_hdr( uchar *     pkt,
                         ulong       pkt_sz,
                         ulong       pktnum_off,
                         uchar const hp_key[ FD_SLOW_KEY_SZ ] );

/* fd_slow_pkt_decrypt authenticates and decrypts a packet in-place
   after header protection removal without clobbering pkt on auth
   failure.  Returns decrypted size (pkt_sz - FD_SLOW_TAG_SZ), or 0 on
   failure; caller must check reserved bits only after success. */

ulong
fd_slow_pkt_decrypt( uchar *     pkt,
                     ulong       pkt_sz,
                     ulong       pktnum_off,
                     ulong       pktnum,
                     uchar const pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const pkt_iv [ FD_SLOW_IV_SZ  ] );

/* fd_slow_pkt_decrypt_out is the out-of-place variant of
   fd_slow_pkt_decrypt, leaving pkt read-only and wiping out on auth
   failure. */

ulong
fd_slow_pkt_decrypt_out( uchar *       out,
                         ulong         out_max,
                         uchar const * pkt,
                         ulong         pkt_sz,
                         ulong         pktnum_off,
                         ulong         pktnum,
                         uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                         uchar const   pkt_iv [ FD_SLOW_IV_SZ  ] );

/* fd_slow_pkt_decrypt_key wraps fd_slow_pkt_decrypt with per-key AEAD
   failure counting.  Callers must also aggregate failures across key
   updates to enforce RFC 9001 Section 6.6 connection-wide. */

ulong
fd_slow_pkt_decrypt_key( uchar *         pkt,
                         ulong           pkt_sz,
                         ulong           pktnum_off,
                         ulong           pktnum,
                         fd_slow_key_t * key );

/* fd_slow_pkt_decrypt_key_out is the out-of-place variant of
   fd_slow_pkt_decrypt_key for non-clobbering key-phase trial
   decryption. */

ulong
fd_slow_pkt_decrypt_key_out( uchar *         out,
                             ulong           out_max,
                             uchar const *   pkt,
                             ulong           pkt_sz,
                             ulong           pktnum_off,
                             ulong           pktnum,
                             fd_slow_key_t * key );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_crypto_h */
