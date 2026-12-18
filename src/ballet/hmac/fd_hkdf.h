#ifndef HEADER_fd_src_ballet_hmac_fd_hkdf_h
#define HEADER_fd_src_ballet_hmac_fd_hkdf_h

/* fd_hkdf.h -- HMAC-based Extract-and-Expand KDF (RFC 5869) */

#include "../../util/fd_util_base.h"

FD_PROTOTYPES_BEGIN

/* fd_hkdf_extract derives a 32-byte pseudorandom key into output from
   salt and input keying material ikm using HMAC-SHA256. */

void
fd_hkdf_extract( uchar        output[ 32 ],
                 void const * salt,
                 ulong        salt_sz,
                 void const * ikm,
                 ulong        ikm_sz );

/* fd_hkdf_expand_label_tls expands a 32-byte secret with a TLS 1.3
   label and context into out, returning out.  Callers must never pass
   untrusted wire lengths (out-of-range sizes abort via FD_CHECK_CRIT). */

uchar *
fd_hkdf_expand_label_tls( uchar *       out,
                          ulong         out_sz,       /* in [1,32] */
                          uchar const   secret[ 32 ],
                          char const *  label,
                          ulong         label_sz,     /* in [0,64] */
                          uchar const * context,
                          ulong         context_sz ); /* in [0,64] */

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_hmac_fd_hkdf_h */
