#include "fuzz_slow_common.h"
#include "fd_slow_retry.h"
#include "fd_slow_ip_guard.h"
#include "fd_slow_qos.h"

static fd_slow_retry_t g_retry[ 1 ];
static uchar g_guard_mem[ 65536UL ]  __attribute__((aligned(64)));
static uchar g_qos_mem  [ 262144UL ] __attribute__((aligned(64)));

/* Part 1: fd_slow_retry **********************************************/

struct minted_tok {
  int    valid;
  uchar  tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  uint   ip4;
  ushort port;
  ulong  rscid;
  uchar  odcid[ FD_SLOW_RETRY_CID_MAX ];
  ulong  odcid_len;
  long   issued_ts;
  long   expire_ts;
  ulong  rot_epoch;
  int    redeemed;
};

static void
fuzz_retry( uchar const * data,
            ulong         size ) {
  if( size < 48UL ) return;

  uchar secret[ FD_SLOW_RETRY_SECRET_SZ ];
  uchar iv_mask[ FD_SLOW_RETRY_IV_SZ ];
  fd_memcpy( secret,  data,      FD_SLOW_RETRY_SECRET_SZ );
  fd_memcpy( iv_mask, data + 16, FD_SLOW_RETRY_IV_SZ );
  uint  inst_id  = read_u32_le( data + 28UL );
  ulong bloom_k0 = read_u64_le( data + 32UL );
  ulong bloom_k1 = read_u64_le( data + 40UL );

  fd_slow_retry_t * retry = fd_slow_retry_init( g_retry, secret, iv_mask, inst_id, bloom_k0, bloom_k1 );
  FD_TEST( retry == g_retry );

  uchar const * p   = data + 48UL;
  ulong         rem = size - 48UL;

  /* Raw untrusted input checks first */
  {
    uchar out_odcid[ FD_SLOW_RETRY_CID_MAX ];
    ulong out_odcid_len = 0UL;
    ulong out_rscid     = 0UL;
    ulong b0 = retry->slots[ 0 ].bloom_cnt;
    ulong b1 = retry->slots[ 1 ].bloom_cnt;

    int rc = fd_slow_retry_token_verify(
        retry, p, rem, inst_id, (ushort)bloom_k0, bloom_k1, 1000000L, 60000000000L,
        out_odcid, &out_odcid_len, &out_rscid );
    if( rc != FD_SLOW_RETRY_OK ) {
      /* Failed verify must NEVER pollute Bloom filter */
      FD_TEST( retry->slots[ 0 ].bloom_cnt == b0 );
      FD_TEST( retry->slots[ 1 ].bloom_cnt == b1 );
    }

    uchar         cli_rscid[ FD_SLOW_RETRY_CID_MAX ];
    ulong         cli_rscid_len = 0UL;
    uchar const * cli_tok       = NULL;
    ulong         cli_tok_sz    = 0UL;
    int prc = fd_slow_retry_pkt_client_verify(
        p, rem, data, (ulong)(inst_id % 21U),
        cli_rscid, &cli_rscid_len, &cli_tok, &cli_tok_sz );
    if( prc == FD_SLOW_RETRY_OK ) {
      FD_TEST( cli_rscid_len <= FD_SLOW_RETRY_CID_MAX );
      FD_TEST( cli_tok >= p );
      FD_TEST( cli_tok <= p + rem );
      FD_TEST( cli_tok_sz > 0UL );
      FD_TEST( cli_tok_sz <= (ulong)((p + rem) - cli_tok) );
    }
  }

  /* Stateful op-sequence */
  struct minted_tok saved[ 8 ];
  fd_memset( saved, 0, sizeof(saved) );
  long  now       = 1000000000L; /* 1 s */
  ulong cur_epoch = 0UL;

  uint ops = 0U;
  while( rem >= 8UL && ops < 64U ) {
    uchar op = p[ 0 ] % 6U;
    uchar a1 = p[ 1 ];
    ushort a2 = read_u16_le( p + 2UL );
    uint   a3 = read_u32_le( p + 4UL );
    p   += 8UL;
    rem -= 8UL;
    ops++;

    /* Advance or slightly jitter clock */
    if( a1 & 0x80U ) {
      now += (long)(a2 & 0xfffU) * 1000000L; /* up to ~4s */
    }

    switch( op ) {
    case 0U: { /* Mint token directly */
      uint slot = a1 & 7U;
      uint   ip4       = a3;
      ushort port      = a2;
      ulong  rscid     = ((ulong)a3 << 32) | (ulong)a2 | 1UL;
      ulong  odcid_len = (ulong)( a1 % 21U );
      uchar  odcid[ FD_SLOW_RETRY_CID_MAX ];
      for( ulong i=0UL; i<odcid_len; i++ ) odcid[ i ] = (uchar)( a1 + i );
      long ttl_ns = (long)( 1U + (a2 % 5000U) ) * 1000000L;

      ulong n = fd_slow_retry_token_mint(
          retry, saved[ slot ].tok, ip4, port, rscid, odcid, odcid_len, now, ttl_ns );
      FD_TEST( n == FD_SLOW_RETRY_TOKEN_SZ );
      saved[ slot ].valid     = 1;
      saved[ slot ].ip4       = ip4;
      saved[ slot ].port      = port;
      saved[ slot ].rscid     = rscid;
      saved[ slot ].odcid_len = odcid_len;
      if( odcid_len ) fd_memcpy( saved[ slot ].odcid, odcid, odcid_len );
      saved[ slot ].issued_ts = now;
      saved[ slot ].expire_ts = now + ttl_ns;
      saved[ slot ].rot_epoch = cur_epoch;
      saved[ slot ].redeemed  = 0;
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 1U: { /* Create full Retry packet + client verify + save token */
      uint   slot      = a1 & 7U;
      uint   ip4       = a3;
      ushort port      = a2;
      ulong  rscid     = ((ulong)a3 << 32) ^ ((ulong)a2 * 0x9e3779b97f4a7c15UL);
      ulong  scid_len  = (ulong)( (a1 >> 3) % 21U );
      ulong  odcid_len = (ulong)( a2 % 21U );
      uchar  scid [ FD_SLOW_RETRY_CID_MAX ];
      uchar  odcid[ FD_SLOW_RETRY_CID_MAX ];
      for( ulong i=0UL; i<scid_len;  i++ ) scid [ i ] = (uchar)( 0x30U + i + a1 );
      for( ulong i=0UL; i<odcid_len; i++ ) odcid[ i ] = (uchar)( 0x70U + i + a1 );
      long ttl_ns = (long)( 1U + (a2 % 5000U) ) * 1000000L;

      uchar pkt[ FD_SLOW_RETRY_PKT_LOCAL_MAX + 16UL ];
      ulong pkt_sz = fd_slow_retry_pkt_create(
          retry, pkt, sizeof(pkt), ip4, port, scid, scid_len, odcid, odcid_len, rscid, now, ttl_ns );
      FD_TEST( pkt_sz > 0UL );
      FD_TEST( pkt_sz <= FD_SLOW_RETRY_PKT_LOCAL_MAX );

      /* Client verifies authentic Retry packet */
      uchar         out_rscid[ FD_SLOW_RETRY_CID_MAX ];
      ulong         out_rscid_len = 0UL;
      uchar const * out_tok       = NULL;
      ulong         out_tok_sz    = 0UL;
      int vrc = fd_slow_retry_pkt_client_verify(
          pkt, pkt_sz, odcid, odcid_len, out_rscid, &out_rscid_len, &out_tok, &out_tok_sz );
      FD_TEST( vrc == FD_SLOW_RETRY_OK );
      FD_TEST( out_rscid_len == FD_SLOW_RETRY_LOCAL_CID_SZ );
      FD_TEST( out_tok_sz == FD_SLOW_RETRY_TOKEN_SZ );

      /* Tampering with any byte in Retry packet must fail tag verify */
      uchar bad_pkt[ FD_SLOW_RETRY_PKT_LOCAL_MAX + 16UL ];
      fd_memcpy( bad_pkt, pkt, pkt_sz );
      bad_pkt[ a3 % pkt_sz ] ^= 0x01U;
      FD_TEST( fd_slow_retry_pkt_client_verify(
          bad_pkt, pkt_sz, odcid, odcid_len, out_rscid, &out_rscid_len, &out_tok, &out_tok_sz )
          == FD_SLOW_RETRY_ERR_INVALID );

      /* Save extracted token for server-side verification */
      fd_memcpy( saved[ slot ].tok, out_tok, FD_SLOW_RETRY_TOKEN_SZ );
      saved[ slot ].valid     = 1;
      saved[ slot ].ip4       = ip4;
      saved[ slot ].port      = port;
      saved[ slot ].rscid     = rscid;
      saved[ slot ].odcid_len = odcid_len;
      if( odcid_len ) fd_memcpy( saved[ slot ].odcid, odcid, odcid_len );
      saved[ slot ].issued_ts = now;
      saved[ slot ].expire_ts = now + ttl_ns;
      saved[ slot ].rot_epoch = cur_epoch;
      saved[ slot ].redeemed  = 0;
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 2U: { /* Verify saved token (exact tuple) */
      uint slot = a1 & 7U;
      if( !saved[ slot ].valid ) break;
      struct minted_tok * m = &saved[ slot ];

      uchar out_odcid[ FD_SLOW_RETRY_CID_MAX ];
      ulong out_odcid_len = 0UL;
      ulong out_rscid     = 0UL;
      ulong b0 = retry->slots[ 0 ].bloom_cnt;
      ulong b1 = retry->slots[ 1 ].bloom_cnt;

      int rc = fd_slow_retry_token_verify(
          retry, m->tok, FD_SLOW_RETRY_TOKEN_SZ,
          m->ip4, m->port, m->rscid, now, 10000000000L,
          out_odcid, &out_odcid_len, &out_rscid );

      if( cur_epoch - m->rot_epoch >= 2UL ) {
        /* Evicted after 2 rotations -> MUST be invalid & not pollute Bloom */
        FD_TEST( rc == FD_SLOW_RETRY_ERR_INVALID );
        FD_TEST( retry->slots[ 0 ].bloom_cnt == b0 );
        FD_TEST( retry->slots[ 1 ].bloom_cnt == b1 );
      } else if( now < m->issued_ts ) {
        FD_TEST( rc == FD_SLOW_RETRY_ERR_INVALID );
      } else if( now >= m->expire_ts ) {
        FD_TEST( rc == FD_SLOW_RETRY_ERR_EXPIRED );
        FD_TEST( retry->slots[ 0 ].bloom_cnt == b0 );
        FD_TEST( retry->slots[ 1 ].bloom_cnt == b1 );
      } else if( m->redeemed ) {
        FD_TEST( rc == FD_SLOW_RETRY_ERR_REPLAY );
      } else {
        /* Fresh valid token (Bloom FP theoretically possible only if bloom_cnt > 0) */
        if( b0 == 0UL && b1 == 0UL ) {
          FD_TEST( rc == FD_SLOW_RETRY_OK );
        } else {
          FD_TEST( rc == FD_SLOW_RETRY_OK || rc == FD_SLOW_RETRY_ERR_REPLAY );
        }
        if( rc == FD_SLOW_RETRY_OK ) {
          FD_TEST( out_odcid_len == m->odcid_len );
          if( m->odcid_len ) FD_TEST( memcmp( out_odcid, m->odcid, m->odcid_len ) == 0 );
          FD_TEST( out_rscid == m->rscid );
          m->redeemed = 1;
        }
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 3U: { /* Verify saved token with mutated byte or mismatched tuple */
      uint slot = a1 & 7U;
      if( !saved[ slot ].valid ) break;
      struct minted_tok * m = &saved[ slot ];

      uchar bad_tok[ FD_SLOW_RETRY_TOKEN_SZ ];
      fd_memcpy( bad_tok, m->tok, FD_SLOW_RETRY_TOKEN_SZ );
      uint   ip4   = m->ip4;
      ushort port  = m->port;
      ulong  rscid = m->rscid;
      switch( (a1 >> 3) & 3U ) {
      case 0U:
        bad_tok[ a3 % FD_SLOW_RETRY_TOKEN_SZ ] ^= 0x80U;
        break;
      case 1U:
        ip4 ^= 1U;
        break;
      case 2U:
        port ^= 1U;
        break;
      default:
        rscid ^= 1UL;
        break;
      }

      ulong b0 = retry->slots[ 0 ].bloom_cnt;
      ulong b1 = retry->slots[ 1 ].bloom_cnt;
      int rc = fd_slow_retry_token_verify(
          retry, bad_tok, FD_SLOW_RETRY_TOKEN_SZ,
          ip4, port, rscid, now, 10000000000L, NULL, NULL, NULL );
      FD_TEST( rc == FD_SLOW_RETRY_ERR_INVALID );
      FD_TEST( retry->slots[ 0 ].bloom_cnt == b0 );
      FD_TEST( retry->slots[ 1 ].bloom_cnt == b1 );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    case 4U: { /* Rotate server secret */
      uchar new_sec[ FD_SLOW_RETRY_SECRET_SZ ];
      uchar new_iv [ FD_SLOW_RETRY_IV_SZ ];
      for( ulong i=0UL; i<FD_SLOW_RETRY_SECRET_SZ; i++ ) new_sec[ i ] = (uchar)( a1 ^ a3 ^ (uint)i );
      for( ulong i=0UL; i<FD_SLOW_RETRY_IV_SZ;     i++ ) new_iv [ i ] = (uchar)( a2 ^ (uint)(i * 13UL) );
      fd_slow_retry_rotate_at( retry, new_sec, new_iv, a3, bloom_k0 ^ (ulong)a3, bloom_k1 ^ (ulong)a2, now );
      cur_epoch++;
      (void)fd_slow_retry_needs_rotate_at( retry, now );
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }

    default: { /* Test bad args & pseudo/tag helpers */
      FD_TEST( fd_slow_retry_token_mint( retry, saved[ 0 ].tok, a3, a2, 1UL, data, 21UL, now, 1000L ) == 0UL );
      FD_TEST( fd_slow_retry_token_mint( retry, saved[ 0 ].tok, a3, a2, 1UL, data, 8UL,  now, 0L    ) == 0UL );
      uchar pseudo[ 128 ];
      ulong od_len = (ulong)( a1 % 21U );
      ulong ps = fd_slow_retry_pseudo( pseudo, sizeof(pseudo), data, od_len, iv_mask, FD_SLOW_RETRY_IV_SZ );
      FD_TEST( ps == 1UL + od_len + FD_SLOW_RETRY_IV_SZ );
      uchar tag[ FD_SLOW_RETRY_TAG_SZ ];
      fd_slow_retry_integrity_tag( tag, pseudo, ps );
      FD_TEST( fd_slow_retry_integrity_tag_verify( tag, pseudo, ps ) == FD_SLOW_RETRY_OK );
      tag[ a1 % FD_SLOW_RETRY_TAG_SZ ] ^= 0x04U;
      FD_TEST( fd_slow_retry_integrity_tag_verify( tag, pseudo, ps ) == FD_SLOW_RETRY_ERR_INVALID );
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

  uint max_hs = 1U + (data[ 0 ] & 31U); /* 1..32 */
  fd_slow_ip_guard_cfg_t cfg = {
    .max_hs                  = max_hs,
    .max_hs_per_ip           = data[ 1 ] % 9U,  /* 0(=default 4)..8 */
    .max_hs_per_slash24      = data[ 2 ] % 17U, /* 0(=disabled)..16 */
    .per_ip_evict_min_age_ns = (long)(data[ 4 ] & 15U) * 10000000L,
    .unverified_ttl_ns       = (long)(data[ 5 ] & 15U) * 10000000L,
    .hs_ttl_ns               = (long)(data[ 6 ] & 15U) * 20000000L,
  };

  ulong sip_k0 = read_u64_le( data + 8UL );
  ulong sip_k1 = read_u64_le( data + 16UL );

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

    /* Keep clock non-decreasing, with occasional 0-step or large jumps */
    now += (long)( a3 & 31U ) * 10000000L;

    /* Construct IPv4 from small pool of /24 subnets + hosts to trigger
       both per-IP and per-/24 contention frequently */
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
        /* LIFO reuse contract: hs_idx may equal evicted_idx after teardown */
        FD_TEST( !sh_active[ hs_idx ] );
        sh_active  [ hs_idx ] = 1;
        sh_verified[ hs_idx ] = (uchar)verified;
        sh_ip4     [ hs_idx ] = ip4;
        sh_cnt++;
      } else {
        FD_TEST( rc == pred_rc );
      }

      /* Quota invariants */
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

    /* Verify structural invariants on every step */
    FD_TEST( fd_slow_ip_guard_verify( guard ) == 0 );
    FD_FUZZ_MUST_BE_COVERED;
  }

  FD_TEST( fd_slow_ip_guard_delete( guard ) == g_guard_mem );
}

/* Part 3: fd_slow_qos ************************************************/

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
    out[ 0 ] = (uchar)( 0x40U | (seed & 0x3fU) ); /* hdr_form=0, fixed=1 */
    return sz;
  }
  case 1U: { /* Valid Handshake Long Header */
    ulong sz = 48UL + (ulong)( seed & 63U );
    fd_memset( out, (int)seed, sz );
    out[ 0 ] = 0xe0U; /* long, fixed=1, type=2 (Handshake) */
    out[ 1 ] = 0;
    out[ 2 ] = 0;
    out[ 3 ] = 0;
    out[ 4 ] = 1;
    out[ 5 ] = 8; /* dcid_len */
    out[ 14 ] = 8; /* scid_len */
    return sz;
  }
  case 2U: { /* Valid 1200B Initial Long Header */
    ulong sz = 1200UL + (ulong)( seed & 63U );
    fd_memset( out, (int)seed, sz );
    out[ 0 ] = 0xc0U; /* long, fixed=1, type=0 (Initial) */
    out[ 1 ] = 0;
    out[ 2 ] = 0;
    out[ 3 ] = 0;
    out[ 4 ] = 1;
    out[ 5 ] = 8;
    out[ 14 ] = 8;
    return sz;
  }
  case 3U: { /* Short Initial (< 1200B, dropped by server, accepted by client) */
    ulong sz = 64UL + (ulong)( seed & 63U );
    fd_memset( out, (int)seed, sz );
    out[ 0 ] = 0xc0U;
    out[ 1 ] = 0;
    out[ 2 ] = 0;
    out[ 3 ] = 0;
    out[ 4 ] = 1;
    out[ 5 ] = 8;
    out[ 14 ] = 8;
    return sz;
  }
  case 4U: { /* Retry Long Header (dropped by server, Tier 2 on client) */
    ulong sz = 64UL;
    fd_memset( out, (int)seed, sz );
    out[ 0 ] = 0xf0U; /* long, fixed=1, type=3 (Retry) */
    out[ 1 ] = 0;
    out[ 2 ] = 0;
    out[ 3 ] = 0;
    out[ 4 ] = 1;
    out[ 5 ] = 8;
    out[ 14 ] = 8;
    return sz;
  }
  default: { /* Garbage / drop (bad fixed bit or 0-RTT or oversize) */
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

  /* Raw classifier fuzz on input buffer */
  (void)fd_slow_qos_classify( data, size, 0 );
  (void)fd_slow_qos_classify( data, size, 1 );

  ulong hs_cap   = 1UL << ( data[ 0 ] & 4U ); /* 1, 2, 4, 8, 16 */
  ulong init_cap = 1UL << ( data[ 1 ] & 4U ); /* 1, 2, 4, 8, 16 */
  ulong budget   = 1UL + (ulong)( data[ 2 ] & 15U );
  int   is_srv   = (data[ 3 ] & 1U) ? 1 : 0;

  ulong fp = fd_slow_qos_footprint( hs_cap, init_cap );
  FD_TEST( fp > 0UL );
  FD_TEST( fp <= sizeof(g_qos_mem) );
  fd_slow_qos_t * qos = fd_slow_qos_new( g_qos_mem, hs_cap, init_cap, budget, is_srv );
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

    case 2U: { /* Peek + consume LH */
      fd_slow_qos_slot_t const * slot = fd_slow_qos_peek_lh( qos );
      if( slot ) {
        if( fd_slow_qos_hs_cnt( qos ) > 0UL ) {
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

    case 3U: { /* Inline budgeted drain (Tier 2 strictly before Tier 3) */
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

    /* Ring accounting invariants on EVERY step */
    FD_TEST( fd_slow_qos_hs_cnt( qos )   <= hs_cap );
    FD_TEST( fd_slow_qos_init_cnt( qos ) <= init_cap );
    FD_TEST( qos->metrics.hs_enq_cnt   - qos->metrics.hs_deq_cnt   == fd_slow_qos_hs_cnt( qos ) );
    FD_TEST( qos->metrics.init_enq_cnt - qos->metrics.init_deq_cnt == fd_slow_qos_init_cnt( qos ) );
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
