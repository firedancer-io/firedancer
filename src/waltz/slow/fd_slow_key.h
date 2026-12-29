#ifndef HEADER_fd_src_waltz_slow_fd_slow_key_h
#define HEADER_fd_src_waltz_slow_fd_slow_key_h

/* fd_slow_key.h -- QUIC v1 encryption keys and traffic secrets

   Each key holds the AES-128-GCM packet key, initialization vector,
   AES-128-ECB header protection key, and a count of encryptions for
   enforcing the RFC 9001 Section 6.6 confidentiality limit.  The
   integrity limit spans key updates, so connections count failed
   decryptions themselves. */

#include "fd_slow_base.h"

#define FD_SLOW_KEY_SZ     16
#define FD_SLOW_IV_SZ      12
#define FD_SLOW_SECRET_SZ  32

/* fd_slow_key_t holds packet protection key material. */

struct fd_slow_key {
  uchar pkt[ FD_SLOW_KEY_SZ ]; /* AES-128-GCM packet key */
  uchar iv [ FD_SLOW_IV_SZ  ]; /* AEAD initialization vector */
  uchar hp [ FD_SLOW_KEY_SZ ]; /* AES-128-ECB header protection key */
  ulong aead_cnt;              /* packets encrypted, at most FD_SLOW_AEAD_CONF_LIMIT */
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

/* fd_slow_key_derive derives the packet key, IV, and header protection
   key from secret_in.  hp_out is NULL for a Key Update. */

void
fd_slow_key_derive( uchar       key_out  [ FD_SLOW_KEY_SZ    ],
                    uchar       iv_out   [ FD_SLOW_IV_SZ     ],
                    uchar *     hp_out,
                    uchar const secret_in[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_init populates k with keys derived from secret and
   resets its encryption count. */

void
fd_slow_key_init( fd_slow_key_t * k,
                  uchar const     secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_update replaces the packet key and IV of k with keys
   derived from next_secret and resets its encryption count.  The
   header protection key stays (RFC 9001 Section 6.1). */

void
fd_slow_key_update( fd_slow_key_t * k,
                    uchar const     next_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_key_fini securely wipes all key material in k. */

static inline void
fd_slow_key_fini( fd_slow_key_t * k ) {
  if( FD_LIKELY( k ) ) fd_memzero_explicit( k, sizeof(fd_slow_key_t) );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_key_h */
