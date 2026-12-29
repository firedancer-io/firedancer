#ifndef HEADER_fd_src_waltz_slow_fd_slow_retry_h
#define HEADER_fd_src_waltz_slow_fd_slow_retry_h

/* fd_slow_retry.h -- Stateless QUIC Retry tokens

   Implements RFC 9000 Section 8.1 Retry token minting and verification
   with two-slot secret rotation and keyed anti-replay Bloom filtering,
   and client verification of Retry packets.  Retry packets are encoded
   by fd_slow_enc_retry_pkt. */

#include "fd_slow_pkt.h"
#include "fd_slow_crypto.h"
#include "../../ballet/chacha/fd_chacha_rng.h"

/* Constants **********************************************************/

#define FD_SLOW_RETRY_SECRET_SZ       (16UL)
#define FD_SLOW_RETRY_IV_SZ           (12UL)
#define FD_SLOW_RETRY_NONCE_SZ        (12UL)

#define FD_SLOW_RETRY_TOKEN_VERSION   (1U)
#define FD_SLOW_RETRY_TOKEN_AAD_SZ    (14UL)
#define FD_SLOW_RETRY_TOKEN_PLAIN_SZ  (52UL)
/* 82-byte Retry token: 14 B AAD + 52 B plaintext + 16 B tag */
#define FD_SLOW_RETRY_TOKEN_SZ        (FD_SLOW_RETRY_TOKEN_AAD_SZ + \
                                       FD_SLOW_RETRY_TOKEN_PLAIN_SZ + FD_SLOW_TAG_SZ)

/* Rotating anti-replay Bloom filters: 2 x 64 KiB = 128 KiB total */
#define FD_SLOW_RETRY_BLOOM_WORDS          (8192UL) /* 64 KiB per slot */
#define FD_SLOW_RETRY_BLOOM_BITS           (FD_SLOW_RETRY_BLOOM_WORDS * 64UL)
#define FD_SLOW_RETRY_BLOOM_MASK           (FD_SLOW_RETRY_BLOOM_BITS - 1UL)
#define FD_SLOW_RETRY_BLOOM_ROTATE_THRES   (32768UL) /* ~0.25% false-positive rate with 4 probes */
#define FD_SLOW_RETRY_COUNTER_ROTATE_THRES (1UL << 23) /* RFC 9001 Section 6.6 AES-GCM limit */
#define FD_SLOW_RETRY_MIN_ROTATE_NS        (2000000000L) /* 2 s minimum interval before Bloom rotation */

/* Verification return codes */
#define FD_SLOW_RETRY_OK              ( 0)
#define FD_SLOW_RETRY_ERR_INVALID     (-1)
#define FD_SLOW_RETRY_ERR_EXPIRED     (-2)
#define FD_SLOW_RETRY_ERR_REPLAY      (-3)

/* Structures *********************************************************/

/* fd_slow_retry_secret_t is the key material of one slot.  Every slot
   needs fresh random key material, since the nonce counter of a slot
   starts at zero. */

struct fd_slow_retry_secret {
  uchar key    [ FD_SLOW_RETRY_SECRET_SZ ]; /* AES-128-GCM key */
  uchar iv_mask[ FD_SLOW_RETRY_IV_SZ     ]; /* XORed with the wire nonce to get the IV */
  uint  instance_id;                        /* nonce salt */
  ulong bloom_k0;                           /* SipHash-1-3 Bloom key */
  ulong bloom_k1;
};

typedef struct fd_slow_retry_secret fd_slow_retry_secret_t;

FD_STATIC_ASSERT( sizeof(fd_slow_retry_secret_t) == 48UL, layout );

struct __attribute__((aligned(64))) fd_slow_retry_slot {
  fd_aes_gcm_t aead;                                 /* AES-128-GCM key schedule */
  uchar        iv_mask[ FD_SLOW_RETRY_IV_SZ ];       /* see fd_slow_retry_secret_t */
  uint         instance_id;
  ulong        counter;                              /* next nonce, never reused under one key */
  ulong        bloom_cnt;                            /* tokens recorded in bloom */
  ulong        bloom_k0;
  ulong        bloom_k1;
  uchar        epoch;                                /* key epoch identifier */
  uchar        valid;                                /* 1 if slot is active */
  ulong        bloom[ FD_SLOW_RETRY_BLOOM_WORDS ];   /* keyed anti-replay Bloom filter */
};

typedef struct fd_slow_retry_slot fd_slow_retry_slot_t;

struct __attribute__((aligned(64))) fd_slow_retry {
  uint                 cur_slot;       /* slot that mints tokens, in [0,2) */
  long                 last_rotate_ts; /* time the current slot was keyed */
  fd_slow_retry_slot_t slots[ 2 ];
};

typedef struct fd_slow_retry fd_slow_retry_t;

/* fd_slow_retry_bind_t is what a token is bound to.  The client address
   is in the byte order the caller uses. */

struct fd_slow_retry_bind {
  uint   ip4;   /* client address */
  ushort port;
  ulong  rscid; /* Retry SCID, which the client's next Initial must use as DCID */
};

typedef struct fd_slow_retry_bind fd_slow_retry_bind_t;

FD_STATIC_ASSERT( FD_SLOW_RETRY_TOKEN_SZ == 82UL, layout );

FD_PROTOTYPES_BEGIN

/* Lifecycle **********************************************************/

/* fd_slow_retry_secret_gen fills secret from rng.  The caller zeroizes
   secret after use. */

void
fd_slow_retry_secret_gen( fd_slow_retry_secret_t * secret,
                          fd_chacha_rng_t *        rng );

/* fd_slow_retry_init initializes retry in place at time now, with secret
   as the key material of slot 0. */

void
fd_slow_retry_init( fd_slow_retry_t *              retry,
                    fd_slow_retry_secret_t const * secret,
                    long                           now );

/* fd_slow_retry_fini explicitly zeroizes all secret state in retry. */

void
fd_slow_retry_fini( fd_slow_retry_t * retry );

/* fd_slow_retry_rotate zeroizes the older slot, rekeys it with secret,
   and makes it current at time now.  Tokens of the prior slot stay
   valid until the next rotation. */

void
fd_slow_retry_rotate( fd_slow_retry_t *              retry,
                      fd_slow_retry_secret_t const * secret,
                      long                           now );

/* fd_slow_retry_needs_rotate returns 1 if the current slot reached its
   nonce or Bloom threshold and is eligible to rotate at now. */

FD_FN_PURE int
fd_slow_retry_needs_rotate( fd_slow_retry_t const * retry,
                            long                    now );

/* Stateless Retry Tokens *********************************************/

/* fd_slow_retry_token_mint mints an authenticated Retry token bound to
   bind that carries odcid.  Returns token size, or 0 on error. */

ulong
fd_slow_retry_token_mint( fd_slow_retry_t *            retry,
                          uchar                        out_token[ FD_SLOW_RETRY_TOKEN_SZ ],
                          fd_slow_retry_bind_t const * bind,
                          uchar const *                odcid,
                          ulong                        odcid_len,
                          long                         now,
                          long                         ttl_ns );

/* fd_slow_retry_token_check validates token AEAD, expiry, binding to
   bind, and replay without mutating Bloom state.  Returns OK and stores
   the original DCID in out_odcid, or returns an error code. */

int
fd_slow_retry_token_check( fd_slow_retry_t *            retry,
                           uchar const *                token,
                           ulong                        token_sz,
                           fd_slow_retry_bind_t const * bind,
                           long                         now,
                           long                         max_ttl_ns,
                           fd_slow_cid_t *              out_odcid );

/* fd_slow_retry_token_commit records a token that passed
   fd_slow_retry_token_check in the anti-replay Bloom filter once
   admission checks succeed. */

void
fd_slow_retry_token_commit( fd_slow_retry_t * retry,
                            uchar const       token[ FD_SLOW_RETRY_TOKEN_SZ ] );

/* fd_slow_retry_pkt_client_verify parses a Retry packet received in
   response to an Initial sent to odcid and checks its integrity tag in
   constant time.  Returns OK or an error code.  out is only valid on
   success. */

int
fd_slow_retry_pkt_client_verify( fd_slow_long_pkt_t * out,
                                 uchar const *        pkt,
                                 ulong                pkt_sz,
                                 uchar const *        odcid,
                                 ulong                odcid_len );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_retry_h */
