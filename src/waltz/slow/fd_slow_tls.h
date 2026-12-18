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

/* Return codes for fd_slow_tls_hs_rx() */
#define FD_SLOW_TLS_RX_OK       ( 0) /* accepted; handshake in progress or complete */
#define FD_SLOW_TLS_RX_SKIP_ACK ( 1) /* dropped due to OOO table full; do not ACK packet */
#define FD_SLOW_TLS_RX_ERR      (-1) /* fatal error (hs->err_code set) */

struct fd_slow_tls_cfg {
  fd_chacha_rng_t * rng;
  fd_tls_sign_t     signer;
  uchar             cert_public_key[ 32 ];
  uchar const *     cert_x509;           /* optional DER; NULL => mock X.509 if has_cert */
  ulong             cert_x509_sz;
  uchar const *     alpn;                /* length-prefixed wire ALPN, e.g. "\x0asolana-tpu" */
  ulong             alpn_sz;
  uint              has_cert        : 1; /* 1 to install cert_x509 (always 1 for server) */
  uint              req_client_cert : 1; /* 1 on server to require mTLS client cert */
};

typedef struct fd_slow_tls_cfg fd_slow_tls_cfg_t;

struct fd_slow_tls {
  fd_tls_t tls;
};

typedef struct fd_slow_tls fd_slow_tls_t;

/* Bounded per-level CRYPTO stream RX reassembler (4 KiB + 4 OOO ranges) */

struct fd_slow_crypto_rx_buf {
  uchar  buf[ FD_SLOW_CRYPTO_RX_MAX ];
  ushort read_off;
  ushort contig_end;
  ushort ooo_lo[ FD_SLOW_CRYPTO_OOO_MAX ];
  ushort ooo_hi[ FD_SLOW_CRYPTO_OOO_MAX ];
  uint   ooo_cnt : 4;
};

typedef struct fd_slow_crypto_rx_buf fd_slow_crypto_rx_buf_t;

/* Bounded per-level CRYPTO stream TX & retransmit buffer */

struct fd_slow_crypto_tx_buf {
  uchar  buf[ FD_SLOW_CRYPTO_TX_MAX ];
  ushort len;
  ushort sent_off;
  ushort retx_lo;
  ushort retx_hi;
};

typedef struct fd_slow_crypto_tx_buf fd_slow_crypto_tx_buf_t;

/* Per-connection TLS handshake object.
   estate MUST be the first field for container casting from internal
   fd_tls hooks. */

struct fd_slow_tls_hs {
  fd_tls_estate_t         estate; /* MUST BE FIRST */
  fd_slow_tls_t const *   slow_tls;
  fd_slow_tp_t            self_tp;
  fd_slow_tp_t            peer_tp;

  uint                    err_code;          /* FD_SLOW_ERR_* on failure */
  uint                    is_server       : 1;
  uint                    has_peer_tp     : 1;
  uint                    tp_err          : 1;
  uint                    hs_complete     : 1;
  uint                    hs_failed       : 1;
  uint                    has_hs_secrets  : 1; /* pending HS secrets ready to install */
  uint                    has_app_secrets : 1; /* pending 1-RTT secrets ready to install */

  uchar                   hs_rx_secret [ FD_SLOW_SECRET_SZ ];
  uchar                   hs_tx_secret [ FD_SLOW_SECRET_SZ ];
  uchar                   app_rx_secret[ FD_SLOW_SECRET_SZ ];
  uchar                   app_tx_secret[ FD_SLOW_SECRET_SZ ];

  fd_slow_crypto_rx_buf_t rx[ 2 ];     /* 0=Initial, 1=Handshake */
  fd_slow_crypto_tx_buf_t tx[ 2 ];     /* 0=Initial, 1=Handshake */
};

typedef struct fd_slow_tls_hs fd_slow_tls_hs_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_alpn_from_cstr encodes an ASCII ALPN string (e.g. "solana-tpu")
   into TLS length-prefixed wire format in out[0..out_max).  Returns
   encoded length (> 0) or 0 on invalid/oversized input. */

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

/* fd_slow_tls_init initializes a shared fd_slow_tls_t endpoint config.
   Generates an X25519 key pair using cfg->rng (no runtime syscalls).
   Returns self on success, NULL on invalid cfg. */

fd_slow_tls_t *
fd_slow_tls_init( fd_slow_tls_t *           self,
                  fd_slow_tls_cfg_t const * cfg );

/* fd_slow_tls_fini explicitly zeroizes private X25519 key material. */

void
fd_slow_tls_fini( fd_slow_tls_t * self );

/* fd_slow_tls_set_identity_pubkey updates cert_public_key and, if
   regen_mock_cert is non-zero, regenerates the mock X.509 certificate. */

void
fd_slow_tls_set_identity_pubkey( fd_slow_tls_t * self,
                                 uchar const     pubkey[ 32 ],
                                 int             regen_mock_cert );

/* fd_slow_tls_hs_init initializes a per-connection TLS handshake.
   For clients (is_server == 0), immediately generates the ClientHello
   into hs->tx[FD_SLOW_ENC_INITIAL].  If opt_pin_pubkey is non-NULL
   (client only), pins the server's Ed25519 public key.
   Returns 0 on success, -1 on failure (with hs->err_code set). */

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

/* fd_slow_tls_hs_rx feeds a CRYPTO frame slice at enc_level (Initial
   or Handshake) into the reassembler, drives fd_tls_handshake, and
   latches derived secrets, peer transport parameters, and completion.
   Returns FD_SLOW_TLS_RX_OK, FD_SLOW_TLS_RX_SKIP_ACK, or
   FD_SLOW_TLS_RX_ERR (with hs->err_code set). */

int
fd_slow_tls_hs_rx( fd_slow_tls_hs_t * hs,
                   uint               enc_level,
                   ulong              off,
                   uchar const *      data,
                   ulong              sz );

/* Post-handshake 1-RTT CRYPTO stream validator state (RFC 9001 §6) */

struct fd_slow_post_hs {
  ulong rx_off;
  uint  length;
  uint  remaining;
  uint  hdr_used : 3;
};

typedef struct fd_slow_post_hs fd_slow_post_hs_t;

/* fd_slow_tls_rx_1rtt_crypto validates a post-handshake 1-RTT CRYPTO
   slice per RFC 9001 Sections 4.1.3 and 6 (rejecting all server 1-RTT
   CRYPTO and non-NewSessionTicket client messages, setting
   *out_skip_ack = 1 on out-of-order gaps).  Returns 0 or an RFC 9001
   crypto alert error code. */

uint
fd_slow_tls_rx_1rtt_crypto( fd_slow_post_hs_t * state,
                            int                 is_server,
                            ulong               off,
                            uchar const *       data,
                            ulong               sz,
                            int *               out_skip_ack );

/* fd_slow_tls_check_1rtt_crypto validates a single offset-0 1-RTT
   CRYPTO frame using fresh state.  Returns 0 or a crypto alert error. */

uint
fd_slow_tls_check_1rtt_crypto( int           is_server,
                               uchar const * data,
                               ulong         sz );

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

/* fd_slow_tls_tx_peek peeks up to max_sz pending CRYPTO TX bytes at
   enc_level, writing offset, pointer, and length to out_*.  Returns 1
   if data is available, 0 otherwise. */

int
fd_slow_tls_tx_peek( fd_slow_tls_hs_t const * hs,
                     uint                     enc_level,
                     ulong                    max_sz,
                     ulong *                  out_off,
                     uchar const **           out_data,
                     ulong *                  out_sz );

/* fd_slow_tls_tx_advance advances the CRYPTO TX or retransmit cursor at
   enc_level after [off, off + sz) has been transmitted. */

void
fd_slow_tls_tx_advance( fd_slow_tls_hs_t * hs,
                        uint               enc_level,
                        ulong              off,
                        ulong              sz );

/* fd_slow_tls_tx_mark_lost schedules CRYPTO range [off, off + sz) at
   enc_level for retransmission. */

void
fd_slow_tls_tx_mark_lost( fd_slow_tls_hs_t * hs,
                          uint               enc_level,
                          ulong              off,
                          ulong              sz );

/* fd_slow_tls_tx_reset_for_retry resets the Initial CRYPTO TX cursor to
   0 so the ClientHello is resent after a Retry packet. */

static inline void
fd_slow_tls_tx_reset_for_retry( fd_slow_tls_hs_t * hs ) {
  hs->tx[ FD_SLOW_ENC_INITIAL ].sent_off = 0U;
  hs->tx[ FD_SLOW_ENC_INITIAL ].retx_lo  = 0U;
  hs->tx[ FD_SLOW_ENC_INITIAL ].retx_hi  = 0U;
}

/* fd_slow_tls_hs_peer_pubkey extracts the verified peer Ed25519 32-byte
   public key after handshake completion.  Returns 1 if present, 0 if
   no peer Ed25519 cert was presented. */

int
fd_slow_tls_hs_peer_pubkey( fd_slow_tls_hs_t const * hs,
                            uchar                    out_pubkey[ 32 ] );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_tls_h */
