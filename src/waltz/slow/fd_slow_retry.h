#ifndef HEADER_fd_src_waltz_slow_fd_slow_retry_h
#define HEADER_fd_src_waltz_slow_fd_slow_retry_h

/* fd_slow_retry.h -- Stateless QUIC Retry tokens and integrity tags

   Implements RFC 9000 Section 8.1 Retry token minting and verification,
   RFC 9001 Section 5.8 Retry Integrity Tags, two-slot secret rotation,
   and keyed anti-replay Bloom filtering. */

#include "fd_slow_base.h"
#include "fd_slow_crypto.h"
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

struct __attribute__((aligned(64))) fd_slow_retry_slot {
  fd_aes_gcm_t aead;                                 /* AES-128-GCM key schedule */
  uchar        iv_mask[ FD_SLOW_RETRY_IV_SZ ];       /* secret IV mask XORed with wire nonce */
  uint         instance_id;                          /* per-instance nonce salt */
  ulong        counter;                              /* monotonic nonce counter */
  ulong        bloom_cnt;                            /* tokens recorded in bloom */
  ulong        bloom_k0;                             /* SipHash-1-3 Bloom key (low word) */
  ulong        bloom_k1;                             /* SipHash-1-3 Bloom key (high word) */
  uint         epoch     : 8;                        /* key epoch identifier */
  uint         valid     : 1;                        /* 1 if slot is active */
  uint         exhausted : 1;                        /* 1 if counter reached maximum */
  ulong        bloom[ FD_SLOW_RETRY_BLOOM_WORDS ];   /* keyed anti-replay Bloom filter */
};

typedef struct fd_slow_retry_slot fd_slow_retry_slot_t;

struct __attribute__((aligned(64))) fd_slow_retry {
  uint                 cur_slot : 1;
  long                 last_rotate_ts;
  fd_slow_retry_slot_t slots[ 2 ];
};

typedef struct fd_slow_retry fd_slow_retry_t;

FD_STATIC_ASSERT( FD_SLOW_RETRY_TOKEN_SZ == 82UL, layout );

FD_PROTOTYPES_BEGIN

/* Lifecycle **********************************************************/

/* fd_slow_retry_init initializes retry in place with key material in
   slot 0.  Returns retry on success, or NULL on invalid arguments. */

fd_slow_retry_t *
fd_slow_retry_init( fd_slow_retry_t * retry,
                    uchar const       secret[ FD_SLOW_RETRY_SECRET_SZ ],
                    uchar const       iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                    uint              instance_id,
                    ulong             bloom_k0,
                    ulong             bloom_k1 );

/* fd_slow_retry_fini explicitly zeroizes all secret state in retry. */

void
fd_slow_retry_fini( fd_slow_retry_t * retry );

/* fd_slow_retry_rotate_at zeroizes and replaces the older slot with
   fresh key material at timestamp now, keeping the prior slot valid. */

void
fd_slow_retry_rotate_at( fd_slow_retry_t * retry,
                         uchar const       secret[ FD_SLOW_RETRY_SECRET_SZ ],
                         uchar const       iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                         uint              instance_id,
                         ulong             bloom_k0,
                         ulong             bloom_k1,
                         long              now );

/* fd_slow_retry_needs_rotate_at returns 1 if the current slot reached
   its nonce or Bloom threshold and is eligible to rotate at now. */

FD_FN_PURE int
fd_slow_retry_needs_rotate_at( fd_slow_retry_t const * retry,
                               long                    now );

/* RFC 9001 Section 5.8 Retry Integrity Tag ***************************/

/* fd_slow_retry_pseudo writes the RFC 9001 Section 5.8 Retry
   pseudo-packet into out.  Returns bytes written, or 0 on error. */

ulong
fd_slow_retry_pseudo( uchar *       out,
                      ulong         out_max,
                      uchar const * odcid,
                      ulong         odcid_len,
                      uchar const * retry_pkt_no_tag,
                      ulong         retry_pkt_no_tag_sz );

/* fd_slow_retry_integrity_tag_verify checks tag against pseudo_pkt in
   constant time.  Returns FD_SLOW_RETRY_OK or an error code. */

int
fd_slow_retry_integrity_tag_verify( uchar const   tag[ FD_SLOW_RETRY_TAG_SZ ],
                                    uchar const * pseudo_pkt,
                                    ulong         pseudo_pkt_sz );

/* Stateless Retry Tokens *********************************************/

/* fd_slow_retry_token_mint mints an authenticated Retry token bound to
   the client tuple and CIDs.  Returns token size, or 0 on error. */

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

/* fd_slow_retry_token_check validates token AEAD, expiry, binding, and
   replay without mutating Bloom state.  Returns OK or an error code. */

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

/* fd_slow_retry_token_commit records a validated token in the
   anti-replay Bloom filter once admission checks succeed. */

void
fd_slow_retry_token_commit( fd_slow_retry_t * retry,
                            uchar const *     token,
                            ulong             token_sz );

/* fd_slow_retry_token_verify validates token and commits it to the
   anti-replay Bloom filter on success.  Returns OK or an error code. */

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

/* fd_slow_retry_pkt_create mints a Retry token and writes a complete
   QUIC v1 Retry packet into out.  Returns packet size, or 0 on error. */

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

/* fd_slow_retry_pkt_client_verify checks a Retry packet's integrity
   tag and extracts its SCID and token.  Returns OK or an error code. */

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
