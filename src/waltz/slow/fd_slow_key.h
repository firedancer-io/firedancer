#ifndef HEADER_fd_src_waltz_slow_fd_slow_key_h
#define HEADER_fd_src_waltz_slow_fd_slow_key_h

/* fd_slow_key.h -- QUIC v1 encryption keys and traffic secrets

   Each key holds the AES-128-GCM packet key, initialization vector,
   AES-128-ECB header protection key, and an AEAD usage counter for
   enforcing RFC 9001 Section 6.6 limits.  Because Key Update resets
   the per-key counter, connections must also track failed decryptions
   across key updates to enforce the connection-wide integrity limit. */

#include "fd_slow_base.h"

#define FD_SLOW_KEY_SZ     16
#define FD_SLOW_IV_SZ      12
#define FD_SLOW_SECRET_SZ  32

/* fd_slow_key_t holds packet protection key material and an AEAD usage
   counter. */

struct fd_slow_key {
  uchar pkt[ FD_SLOW_KEY_SZ ]; /* AES-128-GCM packet key */
  uchar iv [ FD_SLOW_IV_SZ  ]; /* AEAD initialization vector */
  uchar hp [ FD_SLOW_KEY_SZ ]; /* AES-128-ECB header protection key */
  uint  _pad;
  ulong aead_cnt;              /* RFC 9001 Section 6.6 AEAD usage counter */
};

typedef struct fd_slow_key fd_slow_key_t;

FD_STATIC_ASSERT( sizeof(fd_slow_key_t) == 56UL, layout );

FD_PROTOTYPES_BEGIN

/* fd_slow_initial_secret derives the QUIC v1 initial secret from the
   client's original destination connection ID (RFC 9001 Section 5.2). */

void
fd_slow_initial_secret( uchar         secret_out[ FD_SLOW_SECRET_SZ ],
                        uchar const * conn_id,
                        ulong         conn_id_sz );

/* fd_slow_initial_client_secret derives the client Initial traffic
   secret from initial_secret (RFC 9001 Section 5.2). */

void
fd_slow_initial_client_secret( uchar       secret_out    [ FD_SLOW_SECRET_SZ ],
                               uchar const initial_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_initial_server_secret derives the server Initial traffic
   secret from initial_secret (RFC 9001 Section 5.2). */

void
fd_slow_initial_server_secret( uchar       secret_out    [ FD_SLOW_SECRET_SZ ],
                               uchar const initial_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_secret_update derives the next 1-RTT traffic secret for a
   Key Update (RFC 9001 Section 6.1). */

void
fd_slow_secret_update( uchar       secret_out[ FD_SLOW_SECRET_SZ ],
                       uchar const secret_in [ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_derive derives the packet key, IV, and optional header
   protection key from secret_in. */

void
fd_slow_key_derive( uchar       key_out  [ FD_SLOW_KEY_SZ    ],
                    uchar       iv_out   [ FD_SLOW_IV_SZ     ],
                    uchar *     hp_out,
                    uchar const secret_in[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_derive_update derives only the packet key and IV for a
   1-RTT Key Update, leaving header protection unchanged. */

void
fd_slow_key_derive_update( uchar       key_out  [ FD_SLOW_KEY_SZ    ],
                           uchar       iv_out   [ FD_SLOW_IV_SZ     ],
                           uchar const secret_in[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_init populates k with keys derived from secret and
   resets its AEAD usage counter. */

void
fd_slow_key_init( fd_slow_key_t * k,
                  uchar const     secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_update_pkt updates dst's packet key and IV from
   next_secret, copies hp_key if given, and resets its usage counter. */

void
fd_slow_key_update_pkt( fd_slow_key_t * dst,
                        uchar const     next_secret[ FD_SLOW_SECRET_SZ ],
                        uchar const *   hp_key );

/* fd_slow_key_zero securely wipes sz bytes starting at ptr. */

static inline void
fd_slow_key_zero( void * ptr,
                  ulong  sz ) {
  if( FD_LIKELY( ptr && sz ) ) fd_memzero_explicit( ptr, sz );
}

/* fd_slow_key_fini securely wipes all key material in k. */

static inline void
fd_slow_key_fini( fd_slow_key_t * k ) {
  if( FD_LIKELY( k ) ) fd_memzero_explicit( k, sizeof(fd_slow_key_t) );
}

/* fd_slow_key_conf_limit_reached returns 1 if k has reached the
   RFC 9001 Section 6.6 encryption limit. */

static inline int
fd_slow_key_conf_limit_reached( fd_slow_key_t const * k ) {
  return k->aead_cnt >= FD_SLOW_AEAD_CONF_LIMIT;
}

/* fd_slow_key_intg_limit_reached returns 1 if fail_cnt has reached the
   RFC 9001 Section 6.6 decryption failure limit. */

static inline int
fd_slow_key_intg_limit_reached( ulong fail_cnt ) {
  return fail_cnt >= FD_SLOW_AEAD_INTG_LIMIT;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_key_h */
