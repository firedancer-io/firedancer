#include "fd_slow_retry.h"
#include "../../ballet/siphash13/fd_siphash13.h"
#include "../../util/bits/fd_bits.h"
#include "../../util/log/fd_log.h"

/* RFC 9001 Section 5.8 QUIC v1 Retry Integrity Tag constants */

static uchar const fd_slow_retry_v1_key[ 16 ] = {
  0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
  0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
};

static uchar const fd_slow_retry_v1_nonce[ 12 ] = {
  0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
  0x23, 0x98, 0x25, 0xbb
};

static FD_TL fd_aes_gcm_t fd_slow_retry_v1_aead[ 1 ];
static FD_TL int          fd_slow_retry_v1_aead_init = 0;

static inline fd_aes_gcm_t *
fd_slow_retry_v1_aead_get( void ) {
  if( FD_UNLIKELY( !fd_slow_retry_v1_aead_init ) ) {
    fd_aes_128_gcm_init( fd_slow_retry_v1_aead, fd_slow_retry_v1_key, fd_slow_retry_v1_nonce );
    fd_slow_retry_v1_aead_init = 1;
  }
  return fd_slow_retry_v1_aead;
}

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
  uchar  odcid[ FD_SLOW_RETRY_CID_MAX ];
};

typedef struct fd_slow_retry_token_plain fd_slow_retry_token_plain_t;

FD_STATIC_ASSERT( sizeof(fd_slow_retry_token_aad_t)   == FD_SLOW_RETRY_TOKEN_AAD_SZ,   layout );
FD_STATIC_ASSERT( sizeof(fd_slow_retry_token_plain_t) == FD_SLOW_RETRY_TOKEN_PLAIN_SZ, layout );

/* Constant-time 16-byte equality */

static inline int
fd_slow_retry_ct_eq_16( uchar const a[ 16 ],
                        uchar const b[ 16 ] ) {
  uint diff = 0U;
  for( ulong i=0UL; i<16UL; i++ ) diff |= (uint)( a[ i ] ^ b[ i ] );
  FD_COMPILER_FORGET( diff );
  return diff == 0U;
}

/* Slot initialization and zeroization */

static void
fd_slow_retry_slot_zero( fd_slow_retry_slot_t * slot ) {
  fd_memzero_explicit( slot, sizeof(fd_slow_retry_slot_t) );
}

static void
fd_slow_retry_slot_init( fd_slow_retry_slot_t * slot,
                         uchar const            secret[ FD_SLOW_RETRY_SECRET_SZ ],
                         uchar const            iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                         uint                   instance_id,
                         uchar                  epoch,
                         ulong                  bloom_k0,
                         ulong                  bloom_k1 ) {
  fd_slow_retry_slot_zero( slot );
  uchar zero_iv[ 12 ] = {0};
  fd_aes_128_gcm_init( &slot->aead, secret, zero_iv );
  fd_memcpy( slot->iv_mask, iv_mask, FD_SLOW_RETRY_IV_SZ );
  slot->instance_id = instance_id;
  slot->counter     = 0UL;
  slot->bloom_cnt   = 0UL;
  slot->bloom_k0    = bloom_k0;
  slot->bloom_k1    = bloom_k1;
  slot->epoch       = epoch;
  slot->valid       = 1U;
  slot->exhausted   = 0U;
}

/* Keyed anti-replay Bloom filter (4 19-bit probes via double hashing) */

static inline void
fd_slow_retry_bloom_probes( fd_slow_retry_slot_t const * slot,
                            uchar const                  nonce[ FD_SLOW_RETRY_NONCE_SZ ],
                            ulong                        w[ 4 ],
                            ulong                        m[ 4 ] ) {
  ulong h    = fd_siphash13_hash( nonce, FD_SLOW_RETRY_NONCE_SZ, slot->bloom_k0, slot->bloom_k1 );
  ulong h_lo = (ulong)(uint)h;
  ulong h_hi = (ulong)( (uint)( h >> 32 ) | 1U );

  ulong b0 = ( h_lo              ) & FD_SLOW_RETRY_BLOOM_MASK;
  ulong b1 = ( h_lo +       h_hi ) & FD_SLOW_RETRY_BLOOM_MASK;
  ulong b2 = ( h_lo + 2UL * h_hi ) & FD_SLOW_RETRY_BLOOM_MASK;
  ulong b3 = ( h_lo + 3UL * h_hi ) & FD_SLOW_RETRY_BLOOM_MASK;

  m[ 0 ] = 1UL << ( b0 & 63UL );
  m[ 1 ] = 1UL << ( b1 & 63UL );
  m[ 2 ] = 1UL << ( b2 & 63UL );
  m[ 3 ] = 1UL << ( b3 & 63UL );

  w[ 0 ] = b0 >> 6;
  w[ 1 ] = b1 >> 6;
  w[ 2 ] = b2 >> 6;
  w[ 3 ] = b3 >> 6;
}

static inline int
fd_slow_retry_bloom_test( fd_slow_retry_slot_t const * slot,
                          uchar const                  nonce[ FD_SLOW_RETRY_NONCE_SZ ] ) {
  ulong w[ 4 ];
  ulong m[ 4 ];
  fd_slow_retry_bloom_probes( slot, nonce, w, m );
  return ( ( slot->bloom[ w[ 0 ] ] & m[ 0 ] ) != 0UL ) &
         ( ( slot->bloom[ w[ 1 ] ] & m[ 1 ] ) != 0UL ) &
         ( ( slot->bloom[ w[ 2 ] ] & m[ 2 ] ) != 0UL ) &
         ( ( slot->bloom[ w[ 3 ] ] & m[ 3 ] ) != 0UL );
}

static inline void
fd_slow_retry_bloom_set( fd_slow_retry_slot_t * slot,
                         uchar const            nonce[ FD_SLOW_RETRY_NONCE_SZ ] ) {
  ulong w[ 4 ];
  ulong m[ 4 ];
  fd_slow_retry_bloom_probes( slot, nonce, w, m );
  slot->bloom[ w[ 0 ] ] |= m[ 0 ];
  slot->bloom[ w[ 1 ] ] |= m[ 1 ];
  slot->bloom[ w[ 2 ] ] |= m[ 2 ];
  slot->bloom[ w[ 3 ] ] |= m[ 3 ];
}

/* Lifecycle **********************************************************/

fd_slow_retry_t *
fd_slow_retry_init( fd_slow_retry_t * retry,
                    uchar const       secret[ FD_SLOW_RETRY_SECRET_SZ ],
                    uchar const       iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                    uint              instance_id,
                    ulong             bloom_k0,
                    ulong             bloom_k1 ) {
  if( FD_UNLIKELY( !retry || !secret || !iv_mask ) ) return NULL;

  fd_memset( retry, 0, sizeof(fd_slow_retry_t) );
  (void)fd_slow_retry_v1_aead_get();

  fd_slow_retry_slot_init( &retry->slots[ 0 ], secret, iv_mask, instance_id, 0U, bloom_k0, bloom_k1 );
  retry->cur_slot       = 0U;
  retry->last_rotate_ts = LONG_MIN;

  return retry;
}

void
fd_slow_retry_fini( fd_slow_retry_t * retry ) {
  if( FD_UNLIKELY( !retry ) ) return;
  fd_memzero_explicit( retry, sizeof(fd_slow_retry_t) );
}

void
fd_slow_retry_rotate_at( fd_slow_retry_t * retry,
                         uchar const       secret[ FD_SLOW_RETRY_SECRET_SZ ],
                         uchar const       iv_mask[ FD_SLOW_RETRY_IV_SZ ],
                         uint              instance_id,
                         ulong             bloom_k0,
                         ulong             bloom_k1,
                         long              now ) {
  FD_CHECK_CRIT( retry && secret && iv_mask, "null argument to fd_slow_retry_rotate" );

  uint  old_cur   = retry->cur_slot;
  uint  new_slot  = old_cur ^ 1U;
  uchar new_epoch = (uchar)( (retry->slots[ old_cur ].epoch + 1U) & 0xffU );

  /* Explicitly zeroize retiring slot and install fresh key + clean Bloom */
  fd_slow_retry_slot_init( &retry->slots[ new_slot ],
                           secret, iv_mask, instance_id, new_epoch,
                           bloom_k0, bloom_k1 );
  retry->cur_slot       = new_slot & 1U;
  retry->rotate_cnt++;
  retry->last_rotate_ts = now;
}

int
fd_slow_retry_needs_rotate_at( fd_slow_retry_t const * retry,
                               long                    now ) {
  if( FD_UNLIKELY( !retry ) ) return 1;
  fd_slow_retry_slot_t const * slot = &retry->slots[ retry->cur_slot ];
  if( !slot->valid ||
      slot->exhausted != 0U ||
      slot->counter >= FD_SLOW_RETRY_COUNTER_ROTATE_THRES ) {
    return 1;
  }
  if( slot->bloom_cnt >= FD_SLOW_RETRY_BLOOM_ROTATE_THRES ) {
    uint prev_idx = (retry->cur_slot ^ 1U) & 1U;
    if( retry->slots[ prev_idx ].valid &&
        retry->last_rotate_ts != LONG_MIN &&
        (now < retry->last_rotate_ts ||
         (ulong)now - (ulong)retry->last_rotate_ts < (ulong)FD_SLOW_RETRY_MIN_ROTATE_NS) ) {
      return 0;
    }
    return 1;
  }
  return 0;
}

/* RFC 9001 Section 5.8 Retry Integrity Tag ***************************/

ulong
fd_slow_retry_pseudo( uchar *       out,
                      ulong         out_max,
                      uchar const * odcid,
                      ulong         odcid_len,
                      uchar const * retry_pkt_no_tag,
                      ulong         retry_pkt_no_tag_sz ) {
  if( FD_UNLIKELY( !out || !retry_pkt_no_tag ) ) return 0UL;
  if( FD_UNLIKELY( odcid_len > FD_SLOW_RETRY_CID_MAX ) ) return 0UL;
  if( FD_UNLIKELY( odcid_len && !odcid ) ) return 0UL;
  if( FD_UNLIKELY( retry_pkt_no_tag_sz == 0UL || retry_pkt_no_tag_sz > 65535UL ) ) return 0UL;

  ulong total_sz = 1UL + odcid_len + retry_pkt_no_tag_sz;
  if( FD_UNLIKELY( total_sz > out_max ) ) return 0UL;

  uchar * p = out;
  *p++ = (uchar)odcid_len;
  if( odcid_len ) {
    fd_memcpy( p, odcid, odcid_len );
    p += odcid_len;
  }
  fd_memcpy( p, retry_pkt_no_tag, retry_pkt_no_tag_sz );
  return total_sz;
}

void
fd_slow_retry_integrity_tag( uchar         tag_out[ FD_SLOW_RETRY_TAG_SZ ],
                             uchar const * pseudo_pkt,
                             ulong         pseudo_pkt_sz ) {
  FD_CHECK_CRIT( tag_out && pseudo_pkt && pseudo_pkt_sz <= 65535UL, "invalid retry integrity tag args" );

  fd_aes_gcm_t * aead = fd_slow_retry_v1_aead_get();
  uchar dummy[ 1 ] = { 0 };
  fd_aes_gcm_set_iv( aead, fd_slow_retry_v1_nonce );
  fd_aes_gcm_encrypt( aead, dummy, dummy, 0UL, pseudo_pkt, pseudo_pkt_sz, tag_out );
}

int
fd_slow_retry_integrity_tag_verify( uchar const   tag[ FD_SLOW_RETRY_TAG_SZ ],
                                    uchar const * pseudo_pkt,
                                    ulong         pseudo_pkt_sz ) {
  if( FD_UNLIKELY( !tag || !pseudo_pkt || pseudo_pkt_sz == 0UL || pseudo_pkt_sz > 65535UL ) ) {
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  uchar expected[ FD_SLOW_RETRY_TAG_SZ ];
  fd_slow_retry_integrity_tag( expected, pseudo_pkt, pseudo_pkt_sz );
  int ok = fd_slow_retry_ct_eq_16( expected, tag );
  fd_memzero_explicit( expected, sizeof(expected) );
  return ok ? FD_SLOW_RETRY_OK : FD_SLOW_RETRY_ERR_INVALID;
}

/* Stateless Retry Tokens *********************************************/

ulong
fd_slow_retry_token_mint( fd_slow_retry_t * retry,
                          uchar             out_token[ FD_SLOW_RETRY_TOKEN_SZ ],
                          uint              client_ip4,
                          ushort            client_port,
                          ulong             rscid,
                          uchar const *     odcid,
                          ulong             odcid_len,
                          long              now,
                          long              ttl_ns ) {
  if( FD_UNLIKELY( !retry || !out_token ) ) return 0UL;
  if( FD_UNLIKELY( odcid_len > FD_SLOW_RETRY_CID_MAX ) ) return 0UL;
  if( FD_UNLIKELY( odcid_len && !odcid ) ) return 0UL;
  if( FD_UNLIKELY( ttl_ns <= 0L ) ) return 0UL;
  if( FD_UNLIKELY( now > LONG_MAX - ttl_ns ) ) return 0UL;

  fd_slow_retry_slot_t * slot = &retry->slots[ retry->cur_slot & 1U ];
  if( FD_UNLIKELY( !slot->valid || slot->exhausted ) ) return 0UL;

  ulong ctr = slot->counter;
  if( FD_UNLIKELY( ctr == ULONG_MAX ) ) {
    slot->exhausted = 1U;
  } else {
    slot->counter = ctr + 1UL;
  }

  /* Construct clear AAD header with unique 96-bit nonce (64b ctr || 32b instance_id) */
  fd_slow_retry_token_aad_t aad;
  aad.version   = (uchar)FD_SLOW_RETRY_TOKEN_VERSION;
  aad.key_epoch = slot->epoch;
  FD_STORE( ulong, aad.nonce + 0, ctr               );
  FD_STORE( uint,  aad.nonce + 8, slot->instance_id );

  /* Construct plaintext claims */
  fd_slow_retry_token_plain_t plain;
  fd_memset( &plain, 0, sizeof(plain) );
  plain.client_ip4   = client_ip4;
  plain.client_port  = client_port;
  plain.odcid_len    = (uchar)odcid_len;
  plain.reserved     = 0U;
  plain.issued_ts_ns = now;
  plain.expire_ts_ns = now + ttl_ns;
  plain.rscid        = rscid;
  if( odcid_len ) fd_memcpy( plain.odcid, odcid, odcid_len );

  /* Derive effective AES-GCM IV = iv_mask XOR wire_nonce */
  uchar iv[ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<FD_SLOW_RETRY_IV_SZ; i++ ) {
    iv[ i ] = (uchar)( slot->iv_mask[ i ] ^ aad.nonce[ i ] );
  }

  fd_memcpy( out_token, &aad, FD_SLOW_RETRY_TOKEN_AAD_SZ );
  uchar * out_ct  = out_token + FD_SLOW_RETRY_TOKEN_AAD_SZ;
  uchar * out_tag = out_ct    + FD_SLOW_RETRY_TOKEN_PLAIN_SZ;

  fd_aes_gcm_set_iv( &slot->aead, iv );
  fd_aes_gcm_encrypt( &slot->aead,
                      out_ct,
                      (uchar const *)&plain,
                      FD_SLOW_RETRY_TOKEN_PLAIN_SZ,
                      (uchar const *)&aad,
                      FD_SLOW_RETRY_TOKEN_AAD_SZ,
                      out_tag );

  fd_memzero_explicit( iv,     sizeof(iv)    );
  fd_memzero_explicit( &plain, sizeof(plain) );

  retry->mint_cnt++;
  return FD_SLOW_RETRY_TOKEN_SZ;
}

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
                           ulong *           out_rscid ) {
  if( FD_UNLIKELY( !retry || !token ) ) return FD_SLOW_RETRY_ERR_INVALID;
  if( FD_UNLIKELY( token_sz != FD_SLOW_RETRY_TOKEN_SZ || max_ttl_ns <= 0L ) ) {
    retry->verify_invalid_cnt++;
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  fd_slow_retry_token_aad_t aad;
  fd_memcpy( &aad, token, FD_SLOW_RETRY_TOKEN_AAD_SZ );
  if( FD_UNLIKELY( aad.version != FD_SLOW_RETRY_TOKEN_VERSION ) ) {
    retry->verify_invalid_cnt++;
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  /* Select matching key slot (current or previous) */
  uchar cur_idx  = retry->cur_slot & 1U;
  uchar prev_idx = (uchar)( cur_idx ^ 1U );
  fd_slow_retry_slot_t * slot = NULL;
  if( retry->slots[ cur_idx ].valid && retry->slots[ cur_idx ].epoch == aad.key_epoch ) {
    slot = &retry->slots[ cur_idx ];
  } else if( retry->slots[ prev_idx ].valid && retry->slots[ prev_idx ].epoch == aad.key_epoch ) {
    slot = &retry->slots[ prev_idx ];
  } else {
    retry->verify_invalid_cnt++;
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  uchar iv[ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<FD_SLOW_RETRY_IV_SZ; i++ ) {
    iv[ i ] = (uchar)( slot->iv_mask[ i ] ^ aad.nonce[ i ] );
  }

  uchar const * ct  = token + FD_SLOW_RETRY_TOKEN_AAD_SZ;
  uchar const * tag = ct    + FD_SLOW_RETRY_TOKEN_PLAIN_SZ;

  fd_slow_retry_token_plain_t plain;
  fd_aes_gcm_set_iv( &slot->aead, iv );
  int dec_ok = fd_aes_gcm_decrypt( &slot->aead,
                                   ct,
                                   (uchar *)&plain,
                                   FD_SLOW_RETRY_TOKEN_PLAIN_SZ,
                                   (uchar const *)&aad,
                                   FD_SLOW_RETRY_TOKEN_AAD_SZ,
                                   tag );
  fd_memzero_explicit( iv, sizeof(iv) );

  if( FD_UNLIKELY( dec_ok != FD_AES_GCM_DECRYPT_OK ) ) {
    fd_memzero_explicit( &plain, sizeof(plain) );
    retry->verify_invalid_cnt++;
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  /* Validate structural invariants inside decrypted payload */
  int struct_ok = ( plain.reserved == 0U ) &&
                  ( plain.odcid_len <= FD_SLOW_RETRY_CID_MAX ) &&
                  ( plain.issued_ts_ns < plain.expire_ts_ns );
  if( struct_ok ) {
    uint tail_nz = 0U;
    for( ulong i=(ulong)plain.odcid_len; i<FD_SLOW_RETRY_CID_MAX; i++ ) {
      tail_nz |= (uint)plain.odcid[ i ];
    }
    if( tail_nz != 0U ) struct_ok = 0;
  }

  /* Validate tuple and DCID binding */
  int bind_ok = struct_ok &&
                ( plain.client_ip4  == client_ip4  ) &&
                ( plain.client_port == client_port ) &&
                ( plain.rscid       == pkt_dcid    );

  if( FD_UNLIKELY( !bind_ok ) ) {
    fd_memzero_explicit( &plain, sizeof(plain) );
    retry->verify_invalid_cnt++;
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  /* Overflow-safe TTL & timestamp checks */
  ulong token_ttl = (ulong)plain.expire_ts_ns - (ulong)plain.issued_ts_ns;
  if( FD_UNLIKELY( token_ttl > (ulong)max_ttl_ns || now < plain.issued_ts_ns ) ) {
    fd_memzero_explicit( &plain, sizeof(plain) );
    retry->verify_invalid_cnt++;
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  if( FD_UNLIKELY( now >= plain.expire_ts_ns ) ) {
    fd_memzero_explicit( &plain, sizeof(plain) );
    retry->verify_expired_cnt++;
    return FD_SLOW_RETRY_ERR_EXPIRED;
  }

  /* Read-only Bloom replay test; caller calls fd_slow_retry_token_commit()
     after ip_guard and trial_initial succeed. */
  if( FD_UNLIKELY( fd_slow_retry_bloom_test( slot, aad.nonce ) ) ) {
    fd_memzero_explicit( &plain, sizeof(plain) );
    retry->verify_replay_cnt++;
    return FD_SLOW_RETRY_ERR_REPLAY;
  }

  if( out_odcid ) {
    fd_memset( out_odcid, 0, FD_SLOW_RETRY_CID_MAX );
    if( plain.odcid_len ) fd_memcpy( out_odcid, plain.odcid, plain.odcid_len );
  }
  if( out_odcid_len ) *out_odcid_len = (ulong)plain.odcid_len;
  if( out_rscid     ) *out_rscid     = plain.rscid;

  fd_memzero_explicit( &plain, sizeof(plain) );
  return FD_SLOW_RETRY_OK;
}

void
fd_slow_retry_token_commit( fd_slow_retry_t * retry,
                            uchar const *     token,
                            ulong             token_sz ) {
  if( FD_UNLIKELY( !retry || !token || token_sz != FD_SLOW_RETRY_TOKEN_SZ ) ) return;

  fd_slow_retry_token_aad_t aad;
  fd_memcpy( &aad, token, FD_SLOW_RETRY_TOKEN_AAD_SZ );
  if( FD_UNLIKELY( aad.version != FD_SLOW_RETRY_TOKEN_VERSION ) ) return;

  uchar cur_idx  = retry->cur_slot & 1U;
  uchar prev_idx = (uchar)( cur_idx ^ 1U );
  fd_slow_retry_slot_t * slot = NULL;
  if( retry->slots[ cur_idx ].valid && retry->slots[ cur_idx ].epoch == aad.key_epoch ) {
    slot = &retry->slots[ cur_idx ];
  } else if( retry->slots[ prev_idx ].valid && retry->slots[ prev_idx ].epoch == aad.key_epoch ) {
    slot = &retry->slots[ prev_idx ];
  } else {
    return;
  }

  fd_slow_retry_bloom_set( slot, aad.nonce );
  slot->bloom_cnt++;
  retry->verify_ok_cnt++;
}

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
                            ulong *           out_rscid ) {
  int rc = fd_slow_retry_token_check( retry, token, token_sz,
                                      client_ip4, client_port, pkt_dcid,
                                      now, max_ttl_ns,
                                      out_odcid, out_odcid_len, out_rscid );
  if( FD_LIKELY( rc == FD_SLOW_RETRY_OK ) ) {
    fd_slow_retry_token_commit( retry, token, token_sz );
  }
  return rc;
}

/* Full RFC 9000/9001 Retry Packets ***********************************/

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
                          long              ttl_ns ) {
  if( FD_UNLIKELY( !retry || !out ) ) return 0UL;
  if( FD_UNLIKELY( client_scid_len > FD_SLOW_RETRY_CID_MAX || odcid_len > FD_SLOW_RETRY_CID_MAX ) ) return 0UL;
  if( FD_UNLIKELY( client_scid_len && !client_scid ) ) return 0UL;
  if( FD_UNLIKELY( odcid_len && !odcid ) ) return 0UL;

  ulong hdr_sz    = 1UL + 4UL + 1UL + client_scid_len + 1UL + FD_SLOW_RETRY_LOCAL_CID_SZ;
  ulong no_tag_sz = hdr_sz + FD_SLOW_RETRY_TOKEN_SZ;
  ulong total_sz  = no_tag_sz + FD_SLOW_RETRY_TAG_SZ;
  if( FD_UNLIKELY( total_sz > out_max ) ) return 0UL;

  /* Encode QUIC v1 Retry Long Header */
  uchar * p = out;
  *p++ = 0xf0U; /* Header Form=1, Fixed Bit=1, Long Packet Type=3 (Retry), Unused=0 */
  FD_STORE( uint, p, fd_uint_bswap( 0x00000001U ) );
  p += 4UL;
  *p++ = (uchar)client_scid_len;
  if( client_scid_len ) {
    fd_memcpy( p, client_scid, client_scid_len );
    p += client_scid_len;
  }
  *p++ = (uchar)FD_SLOW_RETRY_LOCAL_CID_SZ;
  FD_STORE( ulong, p, rscid );
  p += FD_SLOW_RETRY_LOCAL_CID_SZ;

  /* Mint encrypted stateless Retry token */
  ulong tok_sz = fd_slow_retry_token_mint( retry, p, client_ip4, client_port,
                                           rscid, odcid, odcid_len, now, ttl_ns );
  if( FD_UNLIKELY( tok_sz != FD_SLOW_RETRY_TOKEN_SZ ) ) return 0UL;
  p += tok_sz;

  /* Compute RFC 9001 Section 5.8 Retry Integrity Tag */
  uchar pseudo_buf[ 1UL + FD_SLOW_RETRY_CID_MAX + FD_SLOW_RETRY_PKT_LOCAL_MAX ];
  ulong pseudo_sz = fd_slow_retry_pseudo( pseudo_buf, sizeof(pseudo_buf),
                                          odcid, odcid_len, out, no_tag_sz );
  if( FD_UNLIKELY( pseudo_sz == 0UL ) ) return 0UL;

  fd_slow_retry_integrity_tag( p, pseudo_buf, pseudo_sz );
  return total_sz;
}

int
fd_slow_retry_pkt_client_verify( uchar const *  retry_pkt,
                                 ulong          retry_pkt_sz,
                                 uchar const *  odcid,
                                 ulong          odcid_len,
                                 uchar          out_rscid[ FD_SLOW_RETRY_CID_MAX ],
                                 ulong *        out_rscid_len,
                                 uchar const ** out_token,
                                 ulong *        out_token_sz ) {
  if( FD_UNLIKELY( !retry_pkt ) ) return FD_SLOW_RETRY_ERR_INVALID;
  if( FD_UNLIKELY( odcid_len > FD_SLOW_RETRY_CID_MAX ) ) return FD_SLOW_RETRY_ERR_INVALID;
  if( FD_UNLIKELY( odcid_len && !odcid ) ) return FD_SLOW_RETRY_ERR_INVALID;

  /* Minimum valid Retry packet: 7B header + >=1B token + 16B tag */
  if( FD_UNLIKELY( retry_pkt_sz < 7UL + 1UL + FD_SLOW_RETRY_TAG_SZ ) ) {
    return FD_SLOW_RETRY_ERR_INVALID;
  }
  if( FD_UNLIKELY( retry_pkt_sz > 1500UL + FD_SLOW_RETRY_TAG_SZ ) ) {
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  /* Header Form=1, Fixed Bit=1, Long Packet Type=3 (Retry); low 4 bits ignored */
  if( FD_UNLIKELY( ( retry_pkt[ 0 ] & 0xf0U ) != 0xf0U ) ) {
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  uint version = fd_uint_bswap( FD_LOAD( uint, retry_pkt + 1 ) );
  if( FD_UNLIKELY( version != 0x00000001U ) ) {
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  ulong no_tag_sz = retry_pkt_sz - FD_SLOW_RETRY_TAG_SZ;

  ulong dcid_len = (ulong)retry_pkt[ 5 ];
  if( FD_UNLIKELY( dcid_len > FD_SLOW_RETRY_CID_MAX ) ) return FD_SLOW_RETRY_ERR_INVALID;
  if( FD_UNLIKELY( 6UL + dcid_len >= no_tag_sz ) )      return FD_SLOW_RETRY_ERR_INVALID;

  ulong scid_off = 7UL + dcid_len;
  ulong scid_len = (ulong)retry_pkt[ 6UL + dcid_len ];
  if( FD_UNLIKELY( scid_len > FD_SLOW_RETRY_CID_MAX ) ) return FD_SLOW_RETRY_ERR_INVALID;

  ulong hdr_sz = scid_off + scid_len;
  /* RFC 9000 Section 17.2.5: client MUST discard Retry with zero-length token */
  if( FD_UNLIKELY( hdr_sz >= no_tag_sz ) ) return FD_SLOW_RETRY_ERR_INVALID;

  /* RFC 9000 Section 17.2.5.2: client MUST discard Retry if SCID == ODCID */
  if( FD_UNLIKELY( scid_len == odcid_len &&
                   ( scid_len == 0UL || 0 == memcmp( retry_pkt + scid_off, odcid, scid_len ) ) ) ) {
    return FD_SLOW_RETRY_ERR_INVALID;
  }

  ulong token_sz = no_tag_sz - hdr_sz;

  uchar pseudo_buf[ FD_SLOW_RETRY_PSEUDO_MAX ];
  ulong pseudo_sz = fd_slow_retry_pseudo( pseudo_buf, sizeof(pseudo_buf),
                                          odcid, odcid_len, retry_pkt, no_tag_sz );
  if( FD_UNLIKELY( pseudo_sz == 0UL ) ) return FD_SLOW_RETRY_ERR_INVALID;

  uchar const * tag = retry_pkt + no_tag_sz;
  int rc = fd_slow_retry_integrity_tag_verify( tag, pseudo_buf, pseudo_sz );
  if( FD_UNLIKELY( rc != FD_SLOW_RETRY_OK ) ) return FD_SLOW_RETRY_ERR_INVALID;

  if( out_rscid ) {
    fd_memset( out_rscid, 0, FD_SLOW_RETRY_CID_MAX );
    if( scid_len ) fd_memcpy( out_rscid, retry_pkt + scid_off, scid_len );
  }
  if( out_rscid_len ) *out_rscid_len = scid_len;
  if( out_token     ) *out_token     = retry_pkt + hdr_sz;
  if( out_token_sz  ) *out_token_sz  = token_sz;

  return FD_SLOW_RETRY_OK;
}
