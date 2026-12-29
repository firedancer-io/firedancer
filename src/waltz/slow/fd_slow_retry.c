#include "fd_slow_retry.h"
#include "../../ballet/siphash13/fd_siphash13.h"

/* Packed wire structs for token AAD and plaintext */

struct __attribute__((packed)) fd_slow_retry_token_aad {
  uchar version;
  uchar key_epoch;
  uchar nonce[ FD_SLOW_RETRY_NONCE_SZ ];
};

typedef struct fd_slow_retry_token_aad fd_slow_retry_token_aad_t;

struct __attribute__((packed)) fd_slow_retry_token_plain {
  uint   client_ip4;
  ushort client_port;
  uchar  odcid_len;
  uchar  reserved;
  long   issued_ts_ns;
  long   expire_ts_ns;
  ulong  rscid;
  uchar  odcid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_retry_token_plain fd_slow_retry_token_plain_t;

FD_STATIC_ASSERT( sizeof(fd_slow_retry_token_aad_t)   == FD_SLOW_RETRY_TOKEN_AAD_SZ,   layout );
FD_STATIC_ASSERT( sizeof(fd_slow_retry_token_plain_t) == FD_SLOW_RETRY_TOKEN_PLAIN_SZ, layout );

static inline int
ct_eq_16( uchar const a[ 16 ],
          uchar const b[ 16 ] ) {
  uint diff = 0U;
  for( ulong i=0UL; i<16UL; i++ ) diff |= (uint)( a[ i ] ^ b[ i ] );
  FD_COMPILER_FORGET( diff );
  return diff == 0U;
}

static void
slot_init( fd_slow_retry_slot_t *         slot,
           fd_slow_retry_secret_t const * secret,
           uchar                          epoch ) {
  fd_memzero_explicit( slot, sizeof(fd_slow_retry_slot_t) );
  uchar zero_iv[ FD_SLOW_RETRY_IV_SZ ] = {0};
  fd_aes_128_gcm_init( &slot->aead, secret->key, zero_iv );
  fd_memcpy( slot->iv_mask, secret->iv_mask, FD_SLOW_RETRY_IV_SZ );
  slot->instance_id = secret->instance_id;
  slot->bloom_k0    = secret->bloom_k0;
  slot->bloom_k1    = secret->bloom_k1;
  slot->epoch       = epoch;
  slot->valid       = 1;
}

/* slot_set_nonce sets the AEAD IV of slot for the token with the given
   wire nonce. */

static void
slot_set_nonce( fd_slow_retry_slot_t * slot,
                uchar const            nonce[ FD_SLOW_RETRY_NONCE_SZ ] ) {
  uchar iv[ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<FD_SLOW_RETRY_IV_SZ; i++ ) iv[ i ] = (uchar)( slot->iv_mask[ i ] ^ nonce[ i ] );
  fd_aes_gcm_set_iv( &slot->aead, iv );
  fd_memzero_explicit( iv, sizeof(iv) );
}

/* Keyed anti-replay Bloom filter (4 19-bit probes via double hashing) */

static inline void
bloom_probes( fd_slow_retry_slot_t const * slot,
              uchar const                  nonce[ FD_SLOW_RETRY_NONCE_SZ ],
              ulong                        bit[ 4 ] ) {
  ulong h    = fd_siphash13_hash( nonce, FD_SLOW_RETRY_NONCE_SZ, slot->bloom_k0, slot->bloom_k1 );
  ulong h_lo = (ulong)(uint)h;
  ulong h_hi = (ulong)( (uint)( h >> 32 ) | 1U );
  for( ulong i=0UL; i<4UL; i++ ) bit[ i ] = ( h_lo + i*h_hi ) & FD_SLOW_RETRY_BLOOM_MASK;
}

static inline int
bloom_test( fd_slow_retry_slot_t const * slot,
            uchar const                  nonce[ FD_SLOW_RETRY_NONCE_SZ ] ) {
  ulong bit[ 4 ];
  bloom_probes( slot, nonce, bit );
  int hit = 1;
  for( ulong i=0UL; i<4UL; i++ ) hit &= fd_ulong_extract_bit( slot->bloom[ bit[ i ]>>6 ], (int)( bit[ i ]&63UL ) );
  return hit;
}

static inline void
bloom_set( fd_slow_retry_slot_t * slot,
           uchar const            nonce[ FD_SLOW_RETRY_NONCE_SZ ] ) {
  ulong bit[ 4 ];
  bloom_probes( slot, nonce, bit );
  for( ulong i=0UL; i<4UL; i++ ) slot->bloom[ bit[ i ]>>6 ] |= 1UL<<( bit[ i ]&63UL );
}

/* Lifecycle **********************************************************/

void
fd_slow_retry_secret_gen( fd_slow_retry_secret_t * secret,
                          fd_chacha_rng_t *        rng ) {
  for( ulong off=0UL; off<sizeof(*secret); off+=sizeof(ulong) ) {
    FD_STORE( ulong, (uchar *)secret + off, fd_chacha_rng_ulong( rng ) );
  }
}

void
fd_slow_retry_init( fd_slow_retry_t *              retry,
                    fd_slow_retry_secret_t const * secret,
                    long                           now ) {
  fd_memset( retry, 0, sizeof(fd_slow_retry_t) );
  slot_init( &retry->slots[ 0 ], secret, 0 );
  retry->last_rotate_ts = now;
}

void
fd_slow_retry_fini( fd_slow_retry_t * retry ) {
  fd_memzero_explicit( retry, sizeof(fd_slow_retry_t) );
}

void
fd_slow_retry_rotate( fd_slow_retry_t *              retry,
                      fd_slow_retry_secret_t const * secret,
                      long                           now ) {
  uchar epoch = retry->slots[ retry->cur_slot ].epoch;
  retry->cur_slot ^= 1U;
  slot_init( &retry->slots[ retry->cur_slot ], secret, (uchar)( epoch + 1U ) );
  retry->last_rotate_ts = now;
}

int
fd_slow_retry_needs_rotate( fd_slow_retry_t const * retry,
                            long                    now ) {
  fd_slow_retry_slot_t const * cur  = &retry->slots[ retry->cur_slot      ];
  fd_slow_retry_slot_t const * prev = &retry->slots[ retry->cur_slot ^ 1U ];
  if( cur->counter   >= FD_SLOW_RETRY_COUNTER_ROTATE_THRES ) return 1;
  if( cur->bloom_cnt <  FD_SLOW_RETRY_BLOOM_ROTATE_THRES   ) return 0;
  return !prev->valid || now >= fd_long_sat_add( retry->last_rotate_ts, FD_SLOW_RETRY_MIN_ROTATE_NS );
}

/* Stateless Retry Tokens *********************************************/

ulong
fd_slow_retry_token_mint( fd_slow_retry_t *            retry,
                          uchar                        out_token[ FD_SLOW_RETRY_TOKEN_SZ ],
                          fd_slow_retry_bind_t const * bind,
                          uchar const *                odcid,
                          ulong                        odcid_len,
                          long                         now,
                          long                         ttl_ns ) {
  if( FD_UNLIKELY( odcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( ttl_ns <= 0L || now > LONG_MAX - ttl_ns ) ) return 0UL;

  fd_slow_retry_slot_t * slot = &retry->slots[ retry->cur_slot ];
  if( FD_UNLIKELY( !slot->valid || slot->counter == ULONG_MAX ) ) return 0UL;
  ulong ctr = slot->counter++;

  /* Build clear AAD header with 96-bit nonce (counter and instance ID) */
  fd_slow_retry_token_aad_t aad;
  aad.version   = (uchar)FD_SLOW_RETRY_TOKEN_VERSION;
  aad.key_epoch = slot->epoch;
  FD_STORE( ulong, aad.nonce + 0, ctr               );
  FD_STORE( uint,  aad.nonce + 8, slot->instance_id );

  fd_slow_retry_token_plain_t plain;
  fd_memset( &plain, 0, sizeof(plain) );
  plain.client_ip4   = bind->ip4;
  plain.client_port  = bind->port;
  plain.odcid_len    = (uchar)odcid_len;
  plain.issued_ts_ns = now;
  plain.expire_ts_ns = now + ttl_ns;
  plain.rscid        = bind->rscid;
  if( odcid_len ) fd_memcpy( plain.odcid, odcid, odcid_len );

  fd_memcpy( out_token, &aad, FD_SLOW_RETRY_TOKEN_AAD_SZ );
  uchar * out_ct  = out_token + FD_SLOW_RETRY_TOKEN_AAD_SZ;
  uchar * out_tag = out_ct    + FD_SLOW_RETRY_TOKEN_PLAIN_SZ;

  slot_set_nonce( slot, aad.nonce );
  fd_aes_gcm_encrypt( &slot->aead,
                      out_ct,
                      (uchar const *)&plain,
                      FD_SLOW_RETRY_TOKEN_PLAIN_SZ,
                      (uchar const *)&aad,
                      FD_SLOW_RETRY_TOKEN_AAD_SZ,
                      out_tag );
  fd_memzero_explicit( &plain, sizeof(plain) );
  return FD_SLOW_RETRY_TOKEN_SZ;
}

/* token_slot returns the slot holding the key that sealed the token with
   header aad, or NULL if there is none. */

static fd_slow_retry_slot_t *
token_slot( fd_slow_retry_t *                 retry,
            fd_slow_retry_token_aad_t const * aad ) {
  if( FD_UNLIKELY( aad->version != FD_SLOW_RETRY_TOKEN_VERSION ) ) return NULL;
  for( uint i=0U; i<2U; i++ ) {
    fd_slow_retry_slot_t * slot = &retry->slots[ retry->cur_slot ^ i ];
    if( slot->valid && slot->epoch == aad->key_epoch ) return slot;
  }
  return NULL;
}

/* token_validate checks the format, client binding and lifetime of a
   decrypted token.  Returns OK or an error code. */

static int
token_validate( fd_slow_retry_token_plain_t const * plain,
                fd_slow_retry_bind_t const *        bind,
                long                                now,
                long                                max_ttl_ns ) {
  if( FD_UNLIKELY( plain->reserved || plain->odcid_len > FD_SLOW_CID_SZ_MAX ) ) return FD_SLOW_RETRY_ERR_INVALID;
  for( ulong i=plain->odcid_len; i<FD_SLOW_CID_SZ_MAX; i++ ) {
    if( FD_UNLIKELY( plain->odcid[ i ] ) ) return FD_SLOW_RETRY_ERR_INVALID;
  }

  if( FD_UNLIKELY( plain->client_ip4  != bind->ip4  ||
                   plain->client_port != bind->port ||
                   plain->rscid       != bind->rscid ) ) return FD_SLOW_RETRY_ERR_INVALID;

  /* Unsigned difference avoids signed overflow on malformed timestamps */
  long issued = plain->issued_ts_ns;
  long expire = plain->expire_ts_ns;
  if( FD_UNLIKELY( issued >= expire || now < issued ||
                   (ulong)expire - (ulong)issued > (ulong)max_ttl_ns ) ) return FD_SLOW_RETRY_ERR_INVALID;
  return now < expire ? FD_SLOW_RETRY_OK : FD_SLOW_RETRY_ERR_EXPIRED;
}

int
fd_slow_retry_token_check( fd_slow_retry_t *            retry,
                           uchar const *                token,
                           ulong                        token_sz,
                           fd_slow_retry_bind_t const * bind,
                           long                         now,
                           long                         max_ttl_ns,
                           fd_slow_cid_t *              out_odcid ) {
  if( FD_UNLIKELY( token_sz != FD_SLOW_RETRY_TOKEN_SZ || max_ttl_ns <= 0L ) ) return FD_SLOW_RETRY_ERR_INVALID;

  fd_slow_retry_token_aad_t aad = FD_LOAD( fd_slow_retry_token_aad_t, token );
  fd_slow_retry_slot_t * slot = token_slot( retry, &aad );
  if( FD_UNLIKELY( !slot ) ) return FD_SLOW_RETRY_ERR_INVALID;

  uchar const * ct  = token + FD_SLOW_RETRY_TOKEN_AAD_SZ;
  uchar const * tag = ct    + FD_SLOW_RETRY_TOKEN_PLAIN_SZ;
  fd_slow_retry_token_plain_t plain;
  slot_set_nonce( slot, aad.nonce );
  int rc = FD_SLOW_RETRY_ERR_INVALID;
  if( FD_LIKELY( fd_aes_gcm_decrypt( &slot->aead, ct, (uchar *)&plain, FD_SLOW_RETRY_TOKEN_PLAIN_SZ,
                                     token, FD_SLOW_RETRY_TOKEN_AAD_SZ, tag ) == FD_AES_GCM_DECRYPT_OK ) ) {
    rc = token_validate( &plain, bind, now, max_ttl_ns );
  }

  /* Read-only replay test; caller commits after admission succeeds */
  if( FD_LIKELY( rc == FD_SLOW_RETRY_OK ) && FD_UNLIKELY( bloom_test( slot, aad.nonce ) ) ) {
    rc = FD_SLOW_RETRY_ERR_REPLAY;
  }

  if( FD_LIKELY( rc == FD_SLOW_RETRY_OK ) ) {
    out_odcid->len = plain.odcid_len;
    fd_memcpy( out_odcid->buf, plain.odcid, FD_SLOW_CID_SZ_MAX );
  }
  fd_memzero_explicit( &plain, sizeof(plain) );
  return rc;
}

void
fd_slow_retry_token_commit( fd_slow_retry_t * retry,
                            uchar const       token[ FD_SLOW_RETRY_TOKEN_SZ ] ) {
  fd_slow_retry_token_aad_t aad = FD_LOAD( fd_slow_retry_token_aad_t, token );
  fd_slow_retry_slot_t * slot = token_slot( retry, &aad );
  if( FD_UNLIKELY( !slot ) ) return;
  bloom_set( slot, aad.nonce );
  slot->bloom_cnt++;
}

/* Client-side Retry packets ******************************************/

int
fd_slow_retry_pkt_client_verify( fd_slow_long_pkt_t * out,
                                 uchar const *        pkt,
                                 ulong                pkt_sz,
                                 uchar const *        odcid,
                                 ulong                odcid_len ) {
  if( FD_UNLIKELY( odcid_len > FD_SLOW_CID_SZ_MAX || pkt_sz > FD_SLOW_RETRY_PKT_MAX + FD_SLOW_TAG_SZ ) ) return FD_SLOW_RETRY_ERR_INVALID;
  if( FD_UNLIKELY( !fd_slow_parse_retry( out, pkt, pkt_sz ) ) ) return FD_SLOW_RETRY_ERR_INVALID;

  /* RFC 9000 Section 17.2.5.2 forbids Retry SCID equal to ODCID */
  if( FD_UNLIKELY( out->scid.len == odcid_len &&
                   ( !odcid_len || fd_memeq( out->scid.buf, odcid, odcid_len ) ) ) ) return FD_SLOW_RETRY_ERR_INVALID;

  uchar expected[ FD_SLOW_TAG_SZ ];
  fd_slow_retry_integrity_tag( expected, odcid, odcid_len, pkt, out->integrity_tag_off );
  int ok = ct_eq_16( expected, pkt + out->integrity_tag_off );
  fd_memzero_explicit( expected, sizeof(expected) );
  return ok ? FD_SLOW_RETRY_OK : FD_SLOW_RETRY_ERR_INVALID;
}
