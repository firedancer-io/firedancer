#include "fuzz_slow_common.h"
#include "fd_slow_retry.h"
#include "fd_slow_ip_guard.h"
#include "fd_slow_qos.h"

static fd_slow_retry_t g_retry[ 1 ];
static uchar g_guard_mem[ 65536UL ]  __attribute__((aligned(FD_SLOW_IP_GUARD_ALIGN)));
static uchar g_qos_mem  [ 262144UL ] __attribute__((aligned(64)));

/* Part 1: fd_slow_retry **********************************************/

struct minted_tok {
  int                  valid;
  uchar                tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  fd_slow_retry_bind_t bind;
  fd_slow_cid_t        odcid;
  long                 expire_ts;
  ulong                rot_epoch;
  int                  redeemed;
};

typedef struct minted_tok minted_tok_t;

#define RETRY_MAX_TTL (10000000000L)

/* verify_token checks a token and commits it on success.  The check
   must not count anything in the Bloom filters. */

static int
verify_token( fd_slow_retry_t *            retry,
              uchar const *                tok,
              ulong                        tok_sz,
              fd_slow_retry_bind_t const * bind,
              long                         now,
              fd_slow_cid_t *              odcid ) {
  ulong b0 = retry->slots[ 0 ].bloom_cnt;
  ulong b1 = retry->slots[ 1 ].bloom_cnt;
  int   rc = fd_slow_retry_token_check( retry, tok, tok_sz, bind, now, RETRY_MAX_TTL, odcid );
  FD_TEST( retry->slots[ 0 ].bloom_cnt == b0 );
  FD_TEST( retry->slots[ 1 ].bloom_cnt == b1 );
  if( rc == FD_SLOW_RETRY_OK ) {
    fd_slow_retry_token_commit( retry, tok );
    FD_TEST( retry->slots[ 0 ].bloom_cnt + retry->slots[ 1 ].bloom_cnt == b0 + b1 + 1UL );
  }
  return rc;
}

/* fuzz_retry_mint fills m with a new token for a client derived from
   the operation arguments. */

static void
fuzz_retry_mint( fd_slow_retry_t * retry,
                 minted_tok_t *    m,
                 uchar             a1,
                 ushort            a2,
                 uint              a3,
                 long              now,
                 ulong             epoch ) {
  *m = (minted_tok_t){
    .valid     = 1,
    .bind      = { .ip4 = a3, .port = a2, .rscid = ((ulong)a3 << 32) | (ulong)a2 | 1UL },
    .odcid     = { .len = (uchar)( a1 % 21U ) },
    .expire_ts = now + (long)( 1U + (a2 % 5000U) ) * 1000000L,
    .rot_epoch = epoch
  };
  for( ulong i=0UL; i<m->odcid.len; i++ ) m->odcid.buf[ i ] = (uchar)( a1 + i );
  ulong n = fd_slow_retry_token_mint( retry, m->tok, &m->bind, m->odcid.buf, m->odcid.len, now, m->expire_ts - now );
  FD_TEST( n == FD_SLOW_RETRY_TOKEN_SZ );
  FD_FUZZ_MUST_BE_COVERED;
}

/* fuzz_retry_pkt sends the token m in a Retry packet through the
   client. */

static void
fuzz_retry_pkt( minted_tok_t const * m,
                uchar                a1,
                uint                 a3 ) {
  fd_slow_long_pkt_t ipkt = { .dcid = m->odcid, .scid.len = (uchar)( (a1 >> 3) % 21U ) };
  for( ulong i=0UL; i<ipkt.scid.len; i++ ) ipkt.scid.buf[ i ] = (uchar)( 0x30U + i + a1 );

  uchar pkt[ 256 ];
  ulong pkt_sz = fd_slow_enc_retry_pkt( pkt, sizeof(pkt), &ipkt, (uchar const *)&m->bind.rscid, 8UL, m->tok, FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( pkt_sz == 7UL + ipkt.scid.len + 8UL + FD_SLOW_RETRY_TOKEN_SZ + FD_SLOW_TAG_SZ );

  /* The client rejects an SCID that equals the ODCID */
  int expected = m->odcid.len == 8U && FD_LOAD( ulong, m->odcid.buf ) == m->bind.rscid ? FD_SLOW_RETRY_ERR_INVALID
                                                                                    : FD_SLOW_RETRY_OK;
  fd_slow_long_pkt_t rpkt;
  FD_TEST( fd_slow_retry_pkt_client_verify( &rpkt, pkt, pkt_sz, m->odcid.buf, m->odcid.len ) == expected );
  if( expected == FD_SLOW_RETRY_OK ) {
    FD_TEST( rpkt.scid.len == 8U );
    FD_TEST( FD_LOAD( ulong, rpkt.scid.buf ) == m->bind.rscid );
    FD_TEST( rpkt.token_len == FD_SLOW_RETRY_TOKEN_SZ );
    FD_TEST( memcmp( pkt + rpkt.token_off, m->tok, FD_SLOW_RETRY_TOKEN_SZ ) == 0 );
  }

  pkt[ a3 % pkt_sz ] ^= 0x01U;
  FD_TEST( fd_slow_retry_pkt_client_verify( &rpkt, pkt, pkt_sz, m->odcid.buf, m->odcid.len ) == FD_SLOW_RETRY_ERR_INVALID );
  FD_FUZZ_MUST_BE_COVERED;
}

/* fuzz_retry_redeem verifies the unmodified token m. */

static void
fuzz_retry_redeem( fd_slow_retry_t * retry,
                   minted_tok_t *    m,
                   long              now,
                   ulong             epoch ) {
  ulong committed = retry->slots[ 0 ].bloom_cnt + retry->slots[ 1 ].bloom_cnt;
  fd_slow_cid_t odcid;
  int rc = verify_token( retry, m->tok, FD_SLOW_RETRY_TOKEN_SZ, &m->bind, now, &odcid );
  if( epoch - m->rot_epoch >= 2UL ) {
    FD_TEST( rc == FD_SLOW_RETRY_ERR_INVALID ); /* key was replaced by two rotations */
  } else if( now >= m->expire_ts ) {
    FD_TEST( rc == FD_SLOW_RETRY_ERR_EXPIRED );
  } else if( m->redeemed ) {
    FD_TEST( rc == FD_SLOW_RETRY_ERR_REPLAY );
  } else if( rc == FD_SLOW_RETRY_OK ) {
    FD_TEST( odcid.len == m->odcid.len );
    FD_TEST( memcmp( odcid.buf, m->odcid.buf, FD_SLOW_CID_SZ_MAX ) == 0 );
    m->redeemed = 1;
  } else {
    /* Bloom false positive is possible only after at least one commit */
    FD_TEST( rc == FD_SLOW_RETRY_ERR_REPLAY );
    FD_TEST( committed );
  }
  FD_FUZZ_MUST_BE_COVERED;
}

/* fuzz_retry_mismatch verifies the token m after corrupting it or
   changing one field of the client it is bound to. */

static void
fuzz_retry_mismatch( fd_slow_retry_t *    retry,
                     minted_tok_t const * m,
                     uchar                a1,
                     uint                 a3,
                     long                 now ) {
  minted_tok_t bad = *m;
  switch( (a1 >> 3) & 3U ) {
  case 0U: bad.tok[ a3 % FD_SLOW_RETRY_TOKEN_SZ ] ^= 0x80U; break;
  case 1U: bad.bind.ip4   ^= 1U;  break;
  case 2U: bad.bind.port  ^= 1U;  break;
  default: bad.bind.rscid ^= 1UL; break;
  }
  fd_slow_cid_t odcid;
  FD_TEST( verify_token( retry, bad.tok, FD_SLOW_RETRY_TOKEN_SZ, &bad.bind, now, &odcid ) == FD_SLOW_RETRY_ERR_INVALID );
  FD_FUZZ_MUST_BE_COVERED;
}

static void
fuzz_retry( uchar const * data,
            ulong         size ) {
  if( size < 48UL ) return;

  long now = 1000000000L; /* 1 s */
  fd_slow_retry_secret_t secret = FD_LOAD( fd_slow_retry_secret_t, data );
  fd_slow_retry_t *      retry  = g_retry;
  fd_slow_retry_init( retry, &secret, now );

  uchar const * p   = data + 48UL;
  ulong         rem = size - 48UL;

  /* Raw input as a token and as a Retry packet */
  fd_slow_retry_bind_t bind = { .ip4 = secret.instance_id, .port = (ushort)secret.bloom_k0, .rscid = secret.bloom_k1 };
  fd_slow_cid_t        odcid;
  fd_slow_long_pkt_t   rpkt;
  (void)verify_token( retry, p, rem, &bind, 1000000L, &odcid );
  if( fd_slow_retry_pkt_client_verify( &rpkt, p, rem, data, (ulong)(secret.instance_id % 21U) ) == FD_SLOW_RETRY_OK ) {
    FD_TEST( rpkt.scid.len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( rpkt.token_len > 0U );
    FD_TEST( (ulong)rpkt.token_off + rpkt.token_len + FD_SLOW_TAG_SZ == rem );
  }

  minted_tok_t saved[ 8 ] = { 0 };
  ulong epoch = 0UL;

  for( uint ops=0U; rem >= 8UL && ops < 64U; ops++ ) {
    uchar  op = p[ 0 ] % 6U;
    uchar  a1 = p[ 1 ];
    ushort a2 = FD_LOAD( ushort, p + 2UL );
    uint   a3 = FD_LOAD( uint, p + 4UL );
    p   += 8UL;
    rem -= 8UL;

    if( a1 & 0x80U ) now += (long)(a2 & 0xfffU) * 1000000L;
    minted_tok_t * m = &saved[ a1 & 7U ];

    switch( op ) {
    case 0U:
      fuzz_retry_mint( retry, m, a1, a2, a3, now, epoch );
      break;
    case 1U:
      fuzz_retry_mint( retry, m, a1, a2, a3, now, epoch );
      fuzz_retry_pkt( m, a1, a3 );
      break;
    case 2U:
      if( m->valid ) fuzz_retry_redeem( retry, m, now, epoch );
      break;
    case 3U:
      if( m->valid ) fuzz_retry_mismatch( retry, m, a1, a3, now );
      break;
    case 4U: { /* Rotate server secret */
      secret.key    [ a2 % FD_SLOW_RETRY_SECRET_SZ ] ^= (uchar)( a1 | 1U );
      secret.iv_mask[ a2 % FD_SLOW_RETRY_IV_SZ     ] ^= (uchar)a3;
      secret.instance_id = a3;
      secret.bloom_k0   ^= (ulong)a3;
      secret.bloom_k1   ^= (ulong)a2;
      fd_slow_retry_rotate( retry, &secret, now );
      epoch++;
      (void)fd_slow_retry_needs_rotate( retry, now );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }
    default: { /* Invalid arguments */
      uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
      FD_TEST( fd_slow_retry_token_mint( retry, tok, &bind, data, 21UL, now, 1000L ) == 0UL );
      FD_TEST( fd_slow_retry_token_mint( retry, tok, &bind, data, 8UL,  now, 0L    ) == 0UL );
      break;
    }
    }
  }

  fd_slow_retry_fini( retry );
}

/* Part 2: fd_slow_ip_guard *******************************************/

static void
fuzz_ip_guard( uchar const * data,
               ulong         size ) {
  if( size < 24UL ) return;

  uint max_hs = 1U + (data[ 0 ] & 31U);
  fd_slow_ip_guard_cfg_t cfg = {
    .max_hs                  = max_hs,
    .max_hs_per_ip           = data[ 1 ] % 9U,  /* 0 uses default */
    .max_hs_per_slash24      = data[ 2 ] % 17U, /* 0 disables subnet cap */
    .per_ip_evict_min_age_ns = (long)(data[ 4 ] & 15U) * 10000000L,
    .unverified_ttl_ns       = (long)(data[ 5 ] & 15U) * 10000000L,
    .hs_ttl_ns               = (long)(data[ 6 ] & 15U) * 20000000L,
  };

  ulong sip_k0 = FD_LOAD( ulong, data + 8UL );
  ulong sip_k1 = FD_LOAD( ulong, data + 16UL );

  ulong fp = fd_slow_ip_guard_footprint( max_hs );
  FD_TEST( fp > 0UL );
  FD_TEST( fp <= sizeof(g_guard_mem) );
  fd_slow_ip_guard_t * guard = fd_slow_ip_guard_new( g_guard_mem, &cfg, sip_k0, sip_k1 );
  FD_TEST( guard );
  FD_TEST( fd_slow_ip_guard_verify( guard ) == 0 );

  uint eff_per_ip = cfg.max_hs_per_ip ? cfg.max_hs_per_ip : FD_SLOW_IP_GUARD_DEFAULT_PER_IP;

  uchar sh_active  [ 32 ];
  uchar sh_verified[ 32 ];
  uint  sh_ip4     [ 32 ];
  fd_memset( sh_active,   0, sizeof(sh_active)   );
  fd_memset( sh_verified, 0, sizeof(sh_verified) );
  fd_memset( sh_ip4,      0, sizeof(sh_ip4)      );
  uint sh_cnt = 0U;

  long now = 1000000000L;
  uchar const * p   = data + 24UL;
  ulong         rem = size - 24UL;
  uint          ops = 0U;

  while( rem >= 4UL && ops < 128U ) {
    uchar op   = p[ 0 ] & 3U;
    uchar a1   = p[ 1 ];
    uchar a2   = p[ 2 ];
    uchar a3   = p[ 3 ];
    p   += 4UL;
    rem -= 4UL;
    ops++;

    now += (long)( a3 & 31U ) * 10000000L;

    /* Small pool of /24 subnets and hosts to force quota contention */
    uint subnet_id = (uint)( a1 & 3U );
    uint host_id   = (uint)( (a1 >> 2) & 7U );
    uint ip4       = fd_uint_bswap( 0x0a000001U | (subnet_id << 8) | host_id );

    switch( op ) {
    case 0U:
    case 1U: { /* evict_victim + admit */
      int verified = (a2 & 1U) ? 1 : 0;

      uint pred_victim = FD_SLOW_IP_GUARD_IDX_NULL;
      int  pred_rc     = fd_slow_ip_guard_evict_victim( guard, ip4, verified, now, &pred_victim );

      uint hs_idx      = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evicted_idx = FD_SLOW_IP_GUARD_IDX_NULL;
      int  rc          = fd_slow_ip_guard_admit( guard, ip4, verified, now, &hs_idx, &evicted_idx );

      if( pred_rc >= 0 ) {
        FD_TEST( rc == FD_SLOW_IP_GUARD_OK );
        FD_TEST( hs_idx < max_hs );
        if( pred_rc == FD_SLOW_IP_GUARD_OK ) {
          FD_TEST( evicted_idx == FD_SLOW_IP_GUARD_IDX_NULL );
          FD_TEST( !sh_active[ hs_idx ] );
        } else {
          FD_TEST( evicted_idx == pred_victim );
          FD_TEST( evicted_idx < max_hs );
          FD_TEST( sh_active[ evicted_idx ] );
          /* Unverified Initial never evicts a verified slot */
          if( pred_rc == FD_SLOW_IP_GUARD_EVICT_GLOBAL && !verified ) {
            FD_TEST( !sh_verified[ evicted_idx ] );
          }
          if( pred_rc == FD_SLOW_IP_GUARD_EVICT_SAME_IP ) {
            FD_TEST( sh_ip4[ evicted_idx ] == ip4 );
          }
          sh_active  [ evicted_idx ] = 0;
          sh_verified[ evicted_idx ] = 0;
          sh_cnt--;
        }
        /* Free stack is LIFO, so hs_idx may reuse evicted_idx */
        FD_TEST( !sh_active[ hs_idx ] );
        sh_active  [ hs_idx ] = 1;
        sh_verified[ hs_idx ] = (uchar)verified;
        sh_ip4     [ hs_idx ] = ip4;
        sh_cnt++;
      } else {
        FD_TEST( rc == pred_rc );
      }

      FD_TEST( fd_slow_ip_guard_ip_cnt( guard, ip4 ) <= eff_per_ip );
      if( cfg.max_hs_per_slash24 ) {
        FD_TEST( fd_slow_ip_guard_slash24_cnt( guard, ip4 ) <= cfg.max_hs_per_slash24 );
      }
      FD_TEST( fd_slow_ip_guard_active_cnt( guard ) == sh_cnt );
      break;
    }

    case 2U: { /* mark_verified */
      uint idx = (a2 & 64U) ? (max_hs + (a2 & 3U)) : (a2 % max_hs);
      int  rc  = fd_slow_ip_guard_mark_verified( guard, idx, now );
      if( idx < max_hs && sh_active[ idx ] ) {
        FD_TEST( rc == FD_SLOW_IP_GUARD_OK );
        sh_verified[ idx ] = 1;
      } else {
        FD_TEST( rc == FD_SLOW_IP_GUARD_ERR_INVAL );
      }
      break;
    }

    default: { /* release */
      uint idx = (a2 & 64U) ? (max_hs + (a2 & 3U)) : (a2 % max_hs);
      int  rc  = fd_slow_ip_guard_release( guard, idx );
      if( idx < max_hs && sh_active[ idx ] ) {
        FD_TEST( rc == FD_SLOW_IP_GUARD_OK );
        sh_active  [ idx ] = 0;
        sh_verified[ idx ] = 0;
        sh_cnt--;
      } else {
        FD_TEST( rc == FD_SLOW_IP_GUARD_ERR_INVAL );
      }
      FD_TEST( fd_slow_ip_guard_active_cnt( guard ) == sh_cnt );
      break;
    }
    }

    FD_TEST( fd_slow_ip_guard_verify( guard ) == 0 );
    FD_FUZZ_MUST_BE_COVERED;
  }

  FD_TEST( fd_slow_ip_guard_delete( guard ) == g_guard_mem );
}

/* Part 3: fd_slow_qos ************************************************/

static ulong
synth_long_hdr_pkt( uchar * out,
                    uchar   h0,
                    uchar   seed,
                    ulong   sz ) {
  fd_memset( out, (int)seed, sz );
  out[ 0 ] = h0;
  FD_STORE( uint, out + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  out[  5 ] = 8U; /* DCID length */
  out[ 14 ] = 8U; /* SCID length */
  return sz;
}

static ulong
synth_quic_pkt( uchar * out,
                ulong   out_max,
                uchar   kind,
                uchar   seed ) {
  if( out_max < 1500UL ) return 0UL;
  switch( kind % 6U ) {
  case 0U: { /* Valid 1-RTT Short Header */
    ulong sz = FD_SLOW_QOS_1RTT_MIN_SZ + (ulong)( seed & 63U );
    fd_memset( out, (int)seed, sz );
    out[ 0 ] = (uchar)( 0x40U | (seed & 0x3fU) ); /* Short header with Fixed Bit set */
    return sz;
  }
  /* Valid Handshake, valid 1200-byte Initial, undersized Initial, Retry */
  case 1U: return synth_long_hdr_pkt( out, 0xe0U, seed,   48UL + (ulong)( seed & 63U ) );
  case 2U: return synth_long_hdr_pkt( out, 0xc0U, seed, 1200UL + (ulong)( seed & 63U ) );
  case 3U: return synth_long_hdr_pkt( out, 0xc0U, seed,   64UL + (ulong)( seed & 63U ) );
  case 4U: return synth_long_hdr_pkt( out, 0xf0U, seed,   64UL );
  default: { /* Malformed or oversize packet */
    ulong sz = (seed & 1U) ? 1600UL : (ulong)( seed & 31U );
    if( sz > out_max ) sz = out_max;
    fd_memset( out, (int)(seed & ~0x40U), sz );
    return sz;
  }
  }
}

static void
fuzz_qos( uchar const * data,
          ulong         size ) {
  if( size < 8UL ) return;

  (void)fd_slow_qos_classify( data, size, 0 );
  (void)fd_slow_qos_classify( data, size, 1 );

  ulong hs_cap   = 1UL << ( data[ 0 ] & 4U );
  ulong init_cap = 1UL << ( data[ 1 ] & 4U );
  ulong budget   = 1UL + (ulong)( data[ 2 ] & 15U );
  int   is_srv   = (data[ 3 ] & 1U) ? 1 : 0;

  ulong fp = fd_slow_qos_footprint( hs_cap, init_cap );
  FD_TEST( fp > 0UL );
  FD_TEST( fp <= sizeof(g_qos_mem) );
  fd_slow_qos_t * qos = fd_slow_qos_new( g_qos_mem, hs_cap, init_cap, is_srv );
  FD_TEST( qos );

  static uchar pkt_buf[ 8 ][ 1600 ];
  uchar const * p   = data + 4UL;
  ulong         rem = size - 4UL;
  uint          ops = 0U;

  while( rem >= 3UL && ops < 64U ) {
    uchar op   = p[ 0 ] % 5U;
    uchar a1   = p[ 1 ];
    uchar a2   = p[ 2 ];
    p   += 3UL;
    rem -= 3UL;
    ops++;

    switch( op ) {
    case 0U: { /* Ingest synthetic packet */
      ulong sz = synth_quic_pkt( pkt_buf[ 0 ], sizeof(pkt_buf[ 0 ]), a1, a2 );
      uint tier = fd_slow_qos_ingest(
          qos, 0x01020304U, 4433U, 0x05060708U, 8000U,
          pkt_buf[ 0 ], sz, (long)ops * 1000L );
      if( tier == FD_SLOW_QOS_TIER_1RTT ) {
        FD_TEST( sz >= FD_SLOW_QOS_1RTT_MIN_SZ );
        FD_TEST( sz <= FD_SLOW_QOS_SLOT_MTU );
      }
      break;
    }

    case 1U: { /* Ingest raw slice from fuzzer input */
      ulong rsz = rem > 1600UL ? 1600UL : rem;
      (void)fd_slow_qos_ingest(
          qos, 0x01020304U, 4433U, 0x05060708U, 8000U,
          p, rsz, (long)ops * 1000L );
      break;
    }

    case 2U: { /* Peek and consume Long Header */
      fd_slow_qos_slot_t const * slot = fd_slow_qos_peek_lh( qos );
      if( slot ) {
        if( fd_slow_qos_cnt( qos, FD_SLOW_QOS_TIER_HANDSHAKE ) > 0UL ) {
          FD_TEST( slot->tier == FD_SLOW_QOS_TIER_HANDSHAKE );
        } else {
          FD_TEST( slot->tier == FD_SLOW_QOS_TIER_INITIAL );
        }
        FD_TEST( slot->sz > 0U );
        FD_TEST( slot->sz <= FD_SLOW_QOS_SLOT_MTU );
        fd_slow_qos_consume_lh( qos, slot->tier );
      } else {
        FD_TEST( !fd_slow_qos_has_pending_lh( qos ) );
      }
      break;
    }

    case 3U: { /* Budgeted drain (Handshake before Initial) */
      ulong b = (a2 & 1U) ? (ulong)(a1 & 15U) : budget;
      int seen_t3 = 0;
      ulong drained = 0UL;
      while( drained < b ) {
        fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_lh( qos );
        if( !sl ) break;
        if( sl->tier == FD_SLOW_QOS_TIER_INITIAL ) seen_t3 = 1;
        else FD_TEST( !seen_t3 );
        fd_slow_qos_consume_lh( qos, sl->tier );
        drained++;
      }
      FD_TEST( drained <= b );
      break;
    }

    default: { /* Peek specific tier */
      uint want = (a1 & 1U) ? FD_SLOW_QOS_TIER_INITIAL : FD_SLOW_QOS_TIER_HANDSHAKE;
      fd_slow_qos_slot_t const * sl = fd_slow_qos_peek_tier( qos, want );
      if( sl ) {
        FD_TEST( sl->tier == want );
        fd_slow_qos_consume_lh( qos, want );
      }
      break;
    }
    }

    FD_TEST( fd_slow_qos_cnt( qos, FD_SLOW_QOS_TIER_HANDSHAKE ) <= hs_cap );
    FD_TEST( fd_slow_qos_cnt( qos, FD_SLOW_QOS_TIER_INITIAL )   <= init_cap );
    FD_FUZZ_MUST_BE_COVERED;
  }

  FD_TEST( fd_slow_qos_delete( qos ) == g_qos_mem );
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( !size ) return 0;

  uchar mode = data[ 0 ] & 3U;
  uchar const * sub    = data + 1UL;
  ulong         sub_sz = size - 1UL;

  switch( mode ) {
  case 0U:
    fuzz_retry( sub, sub_sz );
    break;
  case 1U:
    fuzz_ip_guard( sub, sub_sz );
    break;
  case 2U:
    fuzz_qos( sub, sub_sz );
    break;
  default:
    fuzz_retry( sub, sub_sz );
    fuzz_ip_guard( sub, sub_sz );
    fuzz_qos( sub, sub_sz );
    break;
  }

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
