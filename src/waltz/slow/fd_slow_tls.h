#ifndef HEADER_fd_src_waltz_slow_fd_slow_tls_h
#define HEADER_fd_src_waltz_slow_fd_slow_tls_h

/* fd_slow_tls.h -- TLS 1.3 handshake adapter over fd_tls for QUIC v1

   Drives TLS 1.3 handshakes using bounded 4 KiB per-level CRYPTO RX/TX
   buffers embedded inside fd_slow_tls_hs_t.  Derived Handshake and
   Application secrets, decoded peer transport parameters, and
   completion state are latched on the handshake object for caller
   inspection, and all secrets are explicitly zeroized on teardown. */

#include "fd_slow_base.h"
#include "fd_slow_key.h"
#include "fd_slow_tp.h"
#include "../tls/fd_tls.h"
#include "../tls/fd_tls_proto.h"

#define FD_SLOW_CRYPTO_RX_MAX  (4096UL)
#define FD_SLOW_CRYPTO_TX_MAX  (4096UL)
#define FD_SLOW_CRYPTO_OOO_MAX (4U)

/* Return codes for fd_slow_tls_hs_rx */
#define FD_SLOW_TLS_RX_SKIP_ACK ( 1) /* dropped because OOO table is full; do not ACK */

struct fd_slow_tls_cfg {
  fd_chacha_rng_t * rng;
  fd_tls_sign_t     signer;
  uchar             cert_public_key[ 32 ];
  uchar const *     alpn;                /* length-prefixed wire ALPN */
  ulong             alpn_sz;
  uint              has_cert        : 1; /* install a mock X.509 certificate (required for servers) */
  uint              req_client_cert : 1; /* server requires mTLS client certificate */
  uint              keylog_enabled  : 1; /* retain staging secrets for keylog drain */
};

typedef struct fd_slow_tls_cfg fd_slow_tls_cfg_t;

struct fd_slow_tls {
  fd_tls_t tls;
  uint     keylog_enabled : 1;
};

typedef struct fd_slow_tls fd_slow_tls_t;

/* fd_slow_crypto_ranges_t is the set of CRYPTO stream bytes received or
   acknowledged: [0,end) and up to FD_SLOW_CRYPTO_OOO_MAX ranges after it.
   Ranges neither overlap nor touch. */

struct fd_slow_crypto_ranges {
  ushort end;
  ushort lo[ FD_SLOW_CRYPTO_OOO_MAX ];
  ushort hi[ FD_SLOW_CRYPTO_OOO_MAX ];
  uint   cnt : 4;
};

typedef struct fd_slow_crypto_ranges fd_slow_crypto_ranges_t;

/* Per-level CRYPTO stream RX reassembler */

struct fd_slow_crypto_rx_buf {
  uchar                   buf[ FD_SLOW_CRYPTO_RX_MAX ];
  ushort                  read_off;
  fd_slow_crypto_ranges_t rcvd;
};

typedef struct fd_slow_crypto_rx_buf fd_slow_crypto_rx_buf_t;

/* Per-level CRYPTO stream TX and retransmit buffer */

struct fd_slow_crypto_tx_buf {
  uchar                   buf[ FD_SLOW_CRYPTO_TX_MAX ];
  ushort                  len;
  ushort                  sent_off;
  ushort                  retx_lo;
  ushort                  retx_hi;
  fd_slow_crypto_ranges_t acked;
};

typedef struct fd_slow_crypto_tx_buf fd_slow_crypto_tx_buf_t;

/* Per-connection TLS handshake object.  estate must be the first field
   so internal fd_tls callbacks can cast directly from it. */

struct fd_slow_tls_hs {
  fd_tls_estate_t         estate; /* must be first */
  fd_slow_tls_t const *   slow_tls;
  fd_slow_tp_t            self_tp;
  fd_slow_tp_t            peer_tp;

  uint                    err_code;          /* FD_SLOW_ERR_*, nonzero once the handshake failed */
  uint                    is_server       : 1;
  uint                    has_peer_tp     : 1; /* peer_tp waits to be applied */
  uint                    hs_complete     : 1;

  /* Traffic secrets waiting to be installed, indexed by encryption level
     (none for Initial).  Bit i of has_secrets is set for level i. */
  uint                    has_secrets;
  uchar                   rx_secret[ FD_SLOW_ENC_CNT ][ FD_SLOW_SECRET_SZ ];
  uchar                   tx_secret[ FD_SLOW_ENC_CNT ][ FD_SLOW_SECRET_SZ ];

  fd_slow_crypto_rx_buf_t rx[ 2 ];     /* Initial, Handshake */
  fd_slow_crypto_tx_buf_t tx[ 2 ];     /* Initial, Handshake */
};

typedef struct fd_slow_tls_hs fd_slow_tls_hs_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_alpn_from_cstr encodes an ASCII ALPN name into wire format.
   Returns the encoded byte count, or 0 if invalid or too large. */

static inline ulong
fd_slow_alpn_from_cstr( uchar *      out,
                        ulong        out_max,
                        char const * cstr ) {
  if( FD_UNLIKELY( !out || !cstr ) ) return 0UL;
  ulong slen = 0UL;
  while( cstr[ slen ] ) {
    slen++;
    if( FD_UNLIKELY( slen > 31UL ) ) return 0UL;
  }
  if( FD_UNLIKELY( !slen || slen + 1UL > out_max ) ) return 0UL;
  out[ 0 ] = (uchar)slen;
  fd_memcpy( out + 1UL, cstr, slen );
  return slen + 1UL;
}

/* fd_slow_tls_init initializes a shared TLS endpoint configuration and
   generates its X25519 key pair.  cfg->alpn is required.  Returns self
   on success, or NULL. */

fd_slow_tls_t *
fd_slow_tls_init( fd_slow_tls_t *           self,
                  fd_slow_tls_cfg_t const * cfg );

/* fd_slow_tls_fini explicitly zeroizes private X25519 key material. */

void
fd_slow_tls_fini( fd_slow_tls_t * self );

/* fd_slow_tls_set_identity_pubkey updates the identity public key and
   optionally regenerates the mock X.509 certificate. */

void
fd_slow_tls_set_identity_pubkey( fd_slow_tls_t * self,
                                 uchar const     pubkey[ 32 ],
                                 int             regen_mock_cert );

/* fd_slow_tls_hs_init initializes a TLS handshake, generating a client
   ClientHello and optional server key pin.  Returns 0 or -1 on error. */

int
fd_slow_tls_hs_init( fd_slow_tls_hs_t *    hs,
                     fd_slow_tls_t const * slow_tls,
                     int                   is_server,
                     fd_slow_tp_t const *  self_tp,
                     uchar const *         opt_pin_pubkey );

/* fd_slow_tls_hs_fini explicitly zeroizes all TLS handshake state,
   secrets, and CRYPTO buffers. */

void
fd_slow_tls_hs_fini( fd_slow_tls_hs_t * hs );

/* fd_slow_tls_hs_fail fails the handshake with err_code and zeroizes the
   traffic secrets in hs.  Returns -1. */

int
fd_slow_tls_hs_fail( fd_slow_tls_hs_t * hs,
                     uint               err_code );

/* fd_slow_tls_hs_rx feeds an Initial or Handshake CRYPTO slice into TLS
   and latches derived secrets and peer parameters.  Returns 0 on
   success, FD_SLOW_TLS_RX_SKIP_ACK if the data was dropped, or -1 if the
   handshake failed with hs->err_code. */

int
fd_slow_tls_hs_rx( fd_slow_tls_hs_t * hs,
                   uint               enc_level,
                   ulong              off,
                   uchar const *      data,
                   ulong              sz );

/* Post-handshake 1-RTT CRYPTO stream validator state */

struct fd_slow_post_hs {
  ulong rx_off;
  uint  hdr;          /* message header bytes received so far */
  uint  hdr_used : 2; /* number of header bytes in hdr */
  uint  remaining;    /* message body bytes still to skip */
};

typedef struct fd_slow_post_hs fd_slow_post_hs_t;

/* fd_slow_tls_rx_1rtt_crypto validates post-handshake 1-RTT CRYPTO data
   and flags out-of-order gaps.  Returns 0 or a crypto alert error. */

uint
fd_slow_tls_rx_1rtt_crypto( fd_slow_post_hs_t * state,
                            int                 is_server,
                            ulong               off,
                            uchar const *       data,
                            ulong               sz,
                            int *               out_skip_ack );

/* CRYPTO TX buffer helpers *******************************************/

/* fd_slow_tls_tx_has_pending returns 1 if hs has unsent or retransmit
   CRYPTO bytes queued at enc_level (Initial or Handshake), 0 otherwise. */

FD_FN_PURE static inline int
fd_slow_tls_tx_has_pending( fd_slow_tls_hs_t const * hs,
                            uint                     enc_level ) {
  if( FD_UNLIKELY( enc_level >= 2U ) ) return 0;
  fd_slow_crypto_tx_buf_t const * tx = &hs->tx[ enc_level ];
  return (tx->retx_lo < tx->retx_hi) || (tx->sent_off < tx->len);
}

/* fd_slow_tls_tx_retx_rem returns the number of CRYPTO bytes queued for
   retransmission at enc_level (Initial or Handshake), or 0 if none. */

FD_FN_PURE static inline ulong
fd_slow_tls_tx_retx_rem( fd_slow_tls_hs_t const * hs,
                         uint                     enc_level ) {
  if( FD_UNLIKELY( enc_level >= 2U ) ) return 0UL;
  fd_slow_crypto_tx_buf_t const * tx = &hs->tx[ enc_level ];
  return (tx->retx_lo < tx->retx_hi) ? (ulong)(tx->retx_hi - tx->retx_lo) : 0UL;
}

/* fd_slow_tls_tx_peek peeks up to max_sz pending CRYPTO TX bytes at
   enc_level.  Returns 1 if data is available, or 0 otherwise. */

int
fd_slow_tls_tx_peek( fd_slow_tls_hs_t const * hs,
                     uint                     enc_level,
                     ulong                    max_sz,
                     ulong *                  out_off,
                     uchar const **           out_data,
                     ulong *                  out_sz );

/* fd_slow_tls_tx_advance advances the CRYPTO TX or retransmit cursor at
   enc_level after transmitting sz bytes at off. */

void
fd_slow_tls_tx_advance( fd_slow_tls_hs_t * hs,
                        uint               enc_level,
                        ulong              off,
                        ulong              sz );

/* fd_slow_tls_tx_mark_acked marks a sent CRYPTO byte range as
   acknowledged and trims any overlapping pending retransmission. */

void
fd_slow_tls_tx_mark_acked( fd_slow_tls_hs_t * hs,
                           uint               enc_level,
                           ulong              off,
                           ulong              sz );

/* fd_slow_tls_tx_mark_lost queues unacknowledged previously-sent CRYPTO
   bytes at enc_level for retransmission. */

void
fd_slow_tls_tx_mark_lost( fd_slow_tls_hs_t * hs,
                          uint               enc_level,
                          ulong              off,
                          ulong              sz );

/* fd_slow_tls_tx_reset_for_retry resets the Initial CRYPTO TX cursor to
   0 so the ClientHello is resent after a Retry packet. */

static inline void
fd_slow_tls_tx_reset_for_retry( fd_slow_tls_hs_t * hs ) {
  hs->tx[ FD_SLOW_ENC_INITIAL ].sent_off    = 0U;
  hs->tx[ FD_SLOW_ENC_INITIAL ].retx_lo     = 0U;
  hs->tx[ FD_SLOW_ENC_INITIAL ].retx_hi     = 0U;
  hs->tx[ FD_SLOW_ENC_INITIAL ].acked.end   = 0U;
  hs->tx[ FD_SLOW_ENC_INITIAL ].acked.cnt   = 0U;
}

/* fd_slow_tls_hs_peer_pubkey copies the verified peer Ed25519 public
   key after handshake completion.  Returns 1 if present, or 0. */

int
fd_slow_tls_hs_peer_pubkey( fd_slow_tls_hs_t const * hs,
                            uchar                    out_pubkey[ 32 ] );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_tls_h */
