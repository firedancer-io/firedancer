#ifndef HEADER_fd_src_waltz_slow_fd_slow_retry_h
#define HEADER_fd_src_waltz_slow_fd_slow_retry_h

/* fd_slow_retry.h -- Stateless QUIC Retry tokens and integrity tags

   Implements RFC 9000 Section 8.1 Retry token minting and verification,
   RFC 9001 Section 5.8 Retry Integrity Tags, two-slot secret rotation,
   and keyed anti-replay Bloom filtering. */

#include "fd_slow_base.h"
#include "../../ballet/aes/fd_aes_gcm.h"

/* Constants **********************************************************/

#define FD_SLOW_RETRY_TAG_SZ          (16UL)
#define FD_SLOW_RETRY_SECRET_SZ       (16UL)
#define FD_SLOW_RETRY_IV_SZ           (12UL)
#define FD_SLOW_RETRY_NONCE_SZ        (12UL)
#define FD_SLOW_RETRY_CID_MAX         (20UL)
#define FD_SLOW_RETRY_LOCAL_CID_SZ    ( 8UL)

#define FD_SLOW_RETRY_TOKEN_VERSION   (1U)
#define FD_SLOW_RETRY_TOKEN_AAD_SZ    (14UL)
#define FD_SLOW_RETRY_TOKEN_PLAIN_SZ  (52UL)
/* 82-byte Retry token: 14 B AAD + 52 B plaintext + 16 B tag */
#define FD_SLOW_RETRY_TOKEN_SZ        (FD_SLOW_RETRY_TOKEN_AAD_SZ + \
                                       FD_SLOW_RETRY_TOKEN_PLAIN_SZ + FD_SLOW_RETRY_TAG_SZ)

/* Max wire sizes for RFC 9000 Section 17.2.5 Retry packets (47 B hdr, 145 B local) */
#define FD_SLOW_RETRY_PKT_HDR_MAX     (1UL + 4UL + 1UL + FD_SLOW_RETRY_CID_MAX + 1UL + FD_SLOW_RETRY_CID_MAX)
#define FD_SLOW_RETRY_PKT_LOCAL_MAX   (FD_SLOW_RETRY_PKT_HDR_MAX + \
                                       FD_SLOW_RETRY_TOKEN_SZ + FD_SLOW_RETRY_TAG_SZ)
#define FD_SLOW_RETRY_PSEUDO_MAX      (1UL + FD_SLOW_RETRY_CID_MAX + 1500UL)

/* Rotating anti-replay Bloom filters: 2 x 64 KiB = 128 KiB total */
#define FD_SLOW_RETRY_BLOOM_WORDS          (8192UL) /* 8192 * 8 = 65536 B = 524288 bits */
#define FD_SLOW_RETRY_BLOOM_BITS           (FD_SLOW_RETRY_BLOOM_WORDS * 64UL)
#define FD_SLOW_RETRY_BLOOM_MASK           (FD_SLOW_RETRY_BLOOM_BITS - 1UL)
#define FD_SLOW_RETRY_BLOOM_ROTATE_THRES   (32768UL) /* <= ~0.25% FP rate at k=4 */
#define FD_SLOW_RETRY_COUNTER_ROTATE_THRES (1UL << 23) /* RFC 9001 §6.6 AES-GCM hygiene */
#define FD_SLOW_RETRY_MIN_ROTATE_NS        (2000000000L) /* 2s min interval before Bloom rotation */

/* Verification return codes */
#define FD_SLOW_RETRY_OK              ( 0)
#define FD_SLOW_RETRY_ERR_INVALID     (-1)
#define FD_SLOW_RETRY_ERR_EXPIRED     (-2)
#define FD_SLOW_RETRY_ERR_REPLAY      (-3)

/* Structures *********************************************************/

struct __attribute__((aligned(64))) fd_slow_retry_slot {
  fd_aes_gcm_t aead;                                 /* AES-128-GCM schedule (2 slots/tile) */
  uchar        iv_mask[ FD_SLOW_RETRY_IV_SZ ];       /* secret IV mask XORed with wire nonce */
  uint         instance_id;                          /* 32-bit epoch/instance nonce salt */
  ulong        counter;                              /* 64-bit strictly monotonic nonce counter */
  ulong        bloom_cnt;                            /* number of tokens inserted into bloom */
  ulong        bloom_k0;                             /* 128-bit SipHash-1-3 Bloom key (lo) */
  ulong        bloom_k1;                             /* 128-bit SipHash-1-3 Bloom key (hi) */
  uint         epoch     : 8;                        /* 8-bit key epoch identifier */
  uint         valid     : 1;                        /* 1 if slot is active, 0 if uninitialized */
  uint         exhausted : 1;                        /* 1 if 64-bit counter reached ULONG_MAX */
  ulong        bloom[ FD_SLOW_RETRY_BLOOM_WORDS ];   /* 64 KiB keyed anti-replay Bloom filter */
};

typedef struct fd_slow_retry_slot fd_slow_retry_slot_t;

struct __attribute__((aligned(64))) fd_slow_retry {
  uint                 cur_slot : 1; /* 0 or 1 */
  ulong                mint_cnt;
  ulong                verify_ok_cnt;
  ulong                verify_invalid_cnt;
  ulong                verify_expired_cnt;
  ulong                verify_replay_cnt;
  ulong                rotate_cnt;
  long                 last_rotate_ts;
  fd_slow_retry_slot_t slots[ 2 ];
};

typedef struct fd_slow_retry fd_slow_retry_t;

FD_STATIC_ASSERT( FD_SLOW_RETRY_TOKEN_SZ == 82UL, layout );

FD_PROTOTYPES_BEGIN

/* Lifecycle **********************************************************/

/* fd_slow_retry_init initializes *retry in-place with CSPRNG key
   material in slot 0.  Returns retry on success, NULL on invalid args. */

fd_slow_retry_t *
fd_slow_retry_init( fd_slow_retry_t * retry,
                    uchar const       secret[ FD_SLOW_RETRY_SECRET_SZ ],
                    uchar const       iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                    uint              instance_id,
                    ulong             bloom_k0,
                    ulong             bloom_k1 );

/* fd_slow_retry_fini explicitly zeroizes all secret key material in
   *retry. */

void
fd_slow_retry_fini( fd_slow_retry_t * retry );

/* fd_slow_retry_rotate_at retires and zeroizes the older key slot,
   clears its Bloom filter, and promotes it as the new current slot at
   timestamp now while keeping the previous current slot valid. */

void
fd_slow_retry_rotate_at( fd_slow_retry_t * retry,
                         uchar const       secret[ FD_SLOW_RETRY_SECRET_SZ ],
                         uchar const       iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                         uint              instance_id,
                         ulong             bloom_k0,
                         ulong             bloom_k1,
                         long              now );

/* fd_slow_retry_needs_rotate_at returns 1 when the current key slot
   reached its nonce or Bloom threshold and is eligible to rotate at
   timestamp now. */

FD_FN_PURE int
fd_slow_retry_needs_rotate_at( fd_slow_retry_t const * retry,
                               long                    now );

/* RFC 9001 Section 5.8 Retry Integrity Tag ***************************/

/* fd_slow_retry_pseudo builds the RFC 9001 Section 5.8 Retry
   pseudo-packet into out[0..out_max).  Returns bytes written, or 0 on
   error. */

ulong
fd_slow_retry_pseudo( uchar *       out,
                      ulong         out_max,
                      uchar const * odcid,
                      ulong         odcid_len,
                      uchar const * retry_pkt_no_tag,
                      ulong         retry_pkt_no_tag_sz );

/* fd_slow_retry_integrity_tag computes the 16-byte RFC 9001 Section
   5.8 Retry Integrity Tag over pseudo_pkt into tag_out. */

void
fd_slow_retry_integrity_tag( uchar         tag_out[ FD_SLOW_RETRY_TAG_SZ ],
                             uchar const * pseudo_pkt,
                             ulong         pseudo_pkt_sz );

/* fd_slow_retry_integrity_tag_verify verifies tag against pseudo_pkt
   in constant time.  Returns 1 if valid, 0 otherwise. */

int
fd_slow_retry_integrity_tag_verify( uchar const   tag[ FD_SLOW_RETRY_TAG_SZ ],
                                    uchar const * pseudo_pkt,
                                    ulong         pseudo_pkt_sz );

/* Stateless Retry Tokens *********************************************/

/* fd_slow_retry_token_mint mints an 82-byte authenticated Retry token
   bound to (client_ip4, client_port, rscid, odcid) into out_token.
   Returns FD_SLOW_RETRY_TOKEN_SZ on success, or 0 on error. */

ulong
fd_slow_retry_token_mint( fd_slow_retry_t * retry,
                          uchar             out_token[ FD_SLOW_RETRY_TOKEN_SZ ],
                          uint              client_ip4,
                          ushort            client_port,
                          ulong             rscid,
                          uchar const *     odcid,
                          ulong             odcid_len,
                          long              now,
                          long              ttl_ns );

/* fd_slow_retry_token_check performs read-only AEAD, expiry, binding,
   and Bloom replay checks on token without mutating the Bloom filter.
   Returns FD_SLOW_RETRY_OK or FD_SLOW_RETRY_ERR_*. */

int
fd_slow_retry_token_check( fd_slow_retry_t * retry,
                           uchar const *     token,
                           ulong             token_sz,
                           uint              client_ip4,
                           ushort            client_port,
                           ulong             pkt_dcid,
                           long              now,
                           long              max_ttl_ns,
                           uchar             out_odcid[ FD_SLOW_RETRY_CID_MAX ],
                           ulong *           out_odcid_len,
                           ulong *           out_rscid );

/* fd_slow_retry_token_commit records token in the anti-replay Bloom
   filter after fd_slow_retry_token_check and admission checks succeed. */

void
fd_slow_retry_token_commit( fd_slow_retry_t * retry,
                            uchar const *     token,
                            ulong             token_sz );

/* fd_slow_retry_token_verify verifies and immediately commits token by
   calling fd_slow_retry_token_check followed by
   fd_slow_retry_token_commit.  Returns FD_SLOW_RETRY_OK or error. */

int
fd_slow_retry_token_verify( fd_slow_retry_t * retry,
                            uchar const *     token,
                            ulong             token_sz,
                            uint              client_ip4,
                            ushort            client_port,
                            ulong             pkt_dcid,
                            long              now,
                            long              max_ttl_ns,
                            uchar             out_odcid[ FD_SLOW_RETRY_CID_MAX ],
                            ulong *           out_odcid_len,
                            ulong *           out_rscid );

/* Full RFC 9000/9001 Retry Packets ***********************************/

/* fd_slow_retry_pkt_create mints a Retry token and encodes a complete
   QUIC v1 Retry packet with integrity tag into out[0..out_max).
   Returns packet size in bytes, or 0 on error. */

ulong
fd_slow_retry_pkt_create( fd_slow_retry_t * retry,
                          uchar *           out,
                          ulong             out_max,
                          uint              client_ip4,
                          ushort            client_port,
                          uchar const *     client_scid,
                          ulong             client_scid_len,
                          uchar const *     odcid,
                          ulong             odcid_len,
                          ulong             rscid,
                          long              now,
                          long              ttl_ns );

/* fd_slow_retry_pkt_client_verify verifies a received Retry packet's
   RFC 9001 Section 5.8 integrity tag against odcid and extracts the
   Retry SCID and token.  Returns 1 if valid, 0 otherwise. */

int
fd_slow_retry_pkt_client_verify( uchar const *  retry_pkt,
                                 ulong          retry_pkt_sz,
                                 uchar const *  odcid,
                                 ulong          odcid_len,
                                 uchar          out_rscid[ FD_SLOW_RETRY_CID_MAX ],
                                 ulong *        out_rscid_len,
                                 uchar const ** out_token,
                                 ulong *        out_token_sz );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_retry_h */
