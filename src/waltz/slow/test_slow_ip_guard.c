#include "fd_slow_ip_guard.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

static inline uint
make_ip4( uchar a,
          uchar b,
          uchar c,
          uchar d ) {
  uchar bytes[ 4 ] = { a, b, c, d };
  return FD_LOAD( uint, bytes );
}

#define MAX_TEST_MEM (2UL * 1024UL * 1024UL)
static uchar __attribute__((aligned(FD_SLOW_IP_GUARD_ALIGN))) g_guard_mem[ MAX_TEST_MEM ];

static fd_slow_ip_guard_t *
create_guard( fd_slow_ip_guard_cfg_t const * cfg,
              ulong                          k0,
              ulong                          k1 ) {
  ulong fp = fd_slow_ip_guard_footprint( cfg->max_hs );
  FD_TEST( fp > 0UL );
  FD_TEST( fp <= sizeof(g_guard_mem) );
  fd_slow_ip_guard_t * g = fd_slow_ip_guard_new( g_guard_mem, cfg, k0, k1 );
  FD_TEST( (void *)g == (void *)g_guard_mem );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );
  return g;
}

FD_UNIT_TEST( lifecycle_and_zeroization ) {
  FD_TEST( fd_slow_ip_guard_align() == 64UL );
  FD_TEST( fd_slow_ip_guard_footprint( 0U ) == 0UL );
  FD_TEST( fd_slow_ip_guard_footprint( FD_SLOW_IP_GUARD_MAX_HS_LIMIT + 1U ) == 0UL );

  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 64U );
  FD_TEST( fd_slow_ip_guard_new( NULL, &cfg, 1UL, 2UL ) == NULL );
  FD_TEST( fd_slow_ip_guard_new( g_guard_mem + 1, &cfg, 1UL, 2UL ) == NULL );
  FD_TEST( fd_slow_ip_guard_new( g_guard_mem, NULL, 1UL, 2UL ) == NULL );
  FD_TEST( fd_slow_ip_guard_delete( NULL ) == NULL );

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0x1122334455667788UL, 0x99aabbccddeeff00UL );
  FD_TEST( g->sip_k0 == 0x1122334455667788UL );
  FD_TEST( g->sip_k1 == 0x99aabbccddeeff00UL );

  FD_TEST( fd_slow_ip_guard_delete( g ) == g_guard_mem );
  FD_TEST( g->sip_k0 == 0UL );
  FD_TEST( g->sip_k1 == 0UL );

  /* Verify /24 endianness helper */
  FD_TEST( fd_slow_ip4_slash24( make_ip4( 192, 168, 42, 99 ) ) == make_ip4( 192, 168, 42, 0 ) );
  FD_TEST( fd_slow_ip4_slash24( make_ip4(  10,  20, 30, 255 ) ) == make_ip4(  10,  20, 30, 0 ) );
}

FD_UNIT_TEST( single_ip4_flood_honest_ips_preserved ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 128U );
  cfg.max_hs_per_ip           = 4U;
  cfg.max_hs_per_slash24      = 32U;
  cfg.per_ip_evict_min_age_ns = 100000000L; /* 100 ms */

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0xdeadbeefcafebabeUL, 0x0123456789abcdefUL );

  /* 20 honest IPs open 1 handshake each */
  uint honest_slots[ 20 ];
  uint honest_ips[ 20 ];
  for( uint i=0U; i<20U; i++ ) {
    honest_ips[ i ] = make_ip4( 10, 1, (uchar)(i + 1U), 1 );
    uint evicted = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, honest_ips[ i ], 0, 1000L, &honest_slots[ i ], &evicted ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( evicted == FD_SLOW_IP_GUARD_IDX_NULL );
  }
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 20U );

  /* Adversarial single IP floods 10,000 Initials (fast burst + slow aged wave) */
  uint attacker = make_ip4( 203, 0, 113, 66 );
  long now      = 2000L;
  for( uint k=0U; k<10000U; k++ ) {
    if( k >= 5000U ) now += 50000000L; /* advance 50ms per packet to trigger same-IP self-evictions */
    uint hs_idx  = 0U;
    uint evicted = 0U;
    int  verified = ( k & 1U ) ? 1 : 0;
    int  rc = fd_slow_ip_guard_admit( g, attacker, verified, now, &hs_idx, &evicted );
    FD_TEST( rc == FD_SLOW_IP_GUARD_OK || rc == FD_SLOW_IP_GUARD_ERR_IP_LIMIT );
    FD_TEST( fd_slow_ip_guard_ip_cnt( g, attacker ) <= 4U );

    /* If an eviction occurred, it MUST NEVER be one of the 20 honest slots */
    if( evicted != FD_SLOW_IP_GUARD_IDX_NULL ) {
      for( uint i=0U; i<20U; i++ ) FD_TEST( evicted != honest_slots[ i ] );
    }
  }

  /* Verify all 20 honest IPs kept 100% of their slots untouched */
  FD_TEST( fd_slow_ip_guard_ip_cnt( g, attacker ) == 4U );
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 24U );
  for( uint i=0U; i<20U; i++ ) {
    FD_TEST( fd_slow_ip_guard_ip_cnt( g, honest_ips[ i ] ) == 1U );
  }
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( same_ip_fifo_self_eviction ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 32U );
  cfg.max_hs_per_ip           = 4U;
  cfg.per_ip_evict_min_age_ns = 100L;

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0xaaaUL, 0xbbbUL );
  uint ip = make_ip4( 192, 0, 2, 10 );

  uint s[ 4 ];
  uint ev = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0,  0L, &s[ 0 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == FD_SLOW_IP_GUARD_IDX_NULL );
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 10L, &s[ 1 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == FD_SLOW_IP_GUARD_IDX_NULL );
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 20L, &s[ 2 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == FD_SLOW_IP_GUARD_IDX_NULL );
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 30L, &s[ 3 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == FD_SLOW_IP_GUARD_IDX_NULL );

  /* Too young (< 100L): must reject */
  uint s4 = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 99L, &s4, &ev ) == FD_SLOW_IP_GUARD_ERR_IP_LIMIT );

  /* At t=100L: evicts oldest slot s[0] */
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 100L, &s4, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == s[ 0 ] );
  FD_TEST( fd_slow_ip_guard_ip_cnt( g, ip ) == 4U );

  /* At t=110L: evicts next oldest slot s[1] */
  uint s5 = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 110L, &s5, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == s[ 1 ] );

  /* Promote s[2] (now oldest) to verified: unverified Initial must not evict it */
  FD_TEST( fd_slow_ip_guard_mark_verified( g, s[ 2 ], 200L ) == FD_SLOW_IP_GUARD_OK );
  uint s6 = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 500L, &s6, &ev ) == FD_SLOW_IP_GUARD_ERR_IP_LIMIT );

  /* Verified Initial from same IP CAN self-evict aged s[2] */
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 1, 500L, &s6, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == s[ 2 ] );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( slash24_subnet_flood ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 128U );
  cfg.max_hs_per_ip      = 4U;
  cfg.max_hs_per_slash24 = 32U;

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0x1234UL, 0x5678UL );

  /* 200 distinct IPs in 198.51.100.0/24 each try to open 1 slot */
  uint bot_slots[ 32 ];
  uint admitted = 0U;
  uint rejected = 0U;
  for( uint d=1U; d<=200U; d++ ) {
    uint ip = make_ip4( 198, 51, 100, (uchar)d );
    uint hs = 0U;
    uint ev = 0U;
    int rc = fd_slow_ip_guard_admit( g, ip, 1, 1000L, &hs, &ev );
    if( rc == FD_SLOW_IP_GUARD_OK ) {
      FD_TEST( admitted < 32U );
      bot_slots[ admitted++ ] = hs;
    } else {
      FD_TEST( rc == FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT );
      rejected++;
    }
  }
  FD_TEST( admitted == 32U );
  FD_TEST( rejected == 168U );
  FD_TEST( fd_slow_ip_guard_slash24_cnt( g, make_ip4( 198, 51, 100, 1 ) ) == 32U );

  /* Honest IPs in a different /24 are completely unaffected */
  for( uint d=1U; d<=10U; d++ ) {
    uint ip = make_ip4( 203, 0, 113, (uchar)d );
    uint hs = 0U;
    uint ev = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, ip, 1, 1000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  }
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 42U );

  /* Releasing 5 bot slots allows 5 new IPs from that /24 */
  for( uint i=0U; i<5U; i++ ) {
    FD_TEST( fd_slow_ip_guard_release( g, bot_slots[ i ] ) == FD_SLOW_IP_GUARD_OK );
  }
  for( uint d=201U; d<=205U; d++ ) {
    uint hs = 0U;
    uint ev = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 198, 51, 100, (uchar)d ), 1, 1000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  }
  uint hs = 0U;
  uint ev = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 198, 51, 100, 206 ), 1, 1000L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( verified_vs_unverified_priority ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 16U );
  cfg.max_hs_per_ip      = 4U;
  cfg.max_hs_per_slash24 = 0U; /* disabled */
  cfg.unverified_ttl_ns  = 500L;
  cfg.hs_ttl_ns          = 3000L;

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0x777UL, 0x888UL );

  uint ver_slots[ 8 ];
  uint unv_slots[ 8 ];
  uint ev = 0U;
  for( uint i=0U; i<8U; i++ ) {
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 1, (uchar)i ), 1, 100L, &ver_slots[ i ], &ev ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 2, (uchar)i ), 0, 100L, &unv_slots[ i ], &ev ) == FD_SLOW_IP_GUARD_OK );
  }
  FD_TEST( g->active_cnt == 16U );
  FD_TEST( g->verified_cnt == 8U );
  FD_TEST( g->unverified_cnt == 8U );

  /* Pool full: young unverified Initial rejected before unverified_ttl_ns */
  uint victim = 0U;
  FD_TEST( fd_slow_ip_guard_evict_victim( g, make_ip4( 10, 0, 3, 1 ), 0, 599L, &victim ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  /* Verified Initial immediately evicts oldest unverified slot (never verified) */
  for( uint i=0U; i<8U; i++ ) {
    uint hs = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 4, (uchar)i ), 1, 200L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( ev == unv_slots[ i ] );
  }
  FD_TEST( g->verified_cnt == 16U );
  FD_TEST( g->unverified_cnt == 0U );

  /* All 16 slots are now verified: unverified Initial NEVER evicts verified, even at t=100000L */
  uint hs = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 5, 1 ), 0, 100000L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  /* Verified Initial rejected before hs_ttl_ns (100 + 3000 = 3100) */
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 5, 2 ), 1, 3099L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  /* Verified Initial succeeds at t=3100L and evicts oldest verified slot ver_slots[0] */
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 5, 2 ), 1, 3100L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == ver_slots[ 0 ] );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( hash_collision_stress_siphash13 ) {
  uint max_hs = 1024U;
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( max_hs );
  cfg.max_hs_per_ip      = 4U;
  cfg.max_hs_per_slash24 = 0U; /* allow arbitrary IPs */

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0x0f1e2d3c4b5a6978UL, 0x8796a5b4c3d2e1f0UL );

  /* Adversarial keys: all multiples of chain_cnt (would all land in bucket 0 under unkeyed hash) */
  uint step = g->chain_cnt;
  for( uint i=0U; i<max_hs; i++ ) {
    uint ip = i * step;
    uint hs = 0U;
    uint ev = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, ip, 1, 1000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  }

  /* Inspect hash-chain distribution: SipHash-1-3 bounds max chain length */
  uint const *                     buckets = (uint const *)( (uchar const *)g + g->ip_buckets_off );
  fd_slow_ip_guard_entry_t const * entries = (fd_slow_ip_guard_entry_t const *)( (uchar const *)g + g->ip_entries_off );
  uint max_chain = 0U;
  for( uint b=0U; b<g->chain_cnt; b++ ) {
    uint len = 0U;
    for( uint idx=buckets[ b ]; idx!=FD_SLOW_IP_GUARD_IDX_NULL; idx=entries[ idx ].chain_next ) len++;
    if( len > max_chain ) max_chain = len;
  }
  FD_LOG_NOTICE(( "SipHash-1-3 adversarial 1024-key max chain len = %u (buckets=%u)", max_chain, g->chain_cnt ));
  FD_TEST( max_chain <= 12U );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( randomized_stress_and_invariants ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 64U );
  cfg.max_hs_per_ip           = 4U;
  cfg.max_hs_per_slash24      = 16U;
  cfg.per_ip_evict_min_age_ns = 50L;
  cfg.unverified_ttl_ns       = 100L;
  cfg.hs_ttl_ns               = 300L;

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0xabcdef0123456789UL, 0x13579bdf2468ace0UL );

  fd_rng_t _rng[ 1 ];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 42U, 0UL ) );

  uchar active_shadow[ 64 ] = {0};
  long  now = 1000L;

  for( uint iter=0U; iter<5000U; iter++ ) {
    now += (long)( fd_rng_uint( rng ) % 20U );
    uint op = fd_rng_uint( rng ) % 10U;

    if( op < 6U ) {
      /* Admit */
      uchar subnet = (uchar)( fd_rng_uint( rng ) % 8U );
      uchar host   = (uchar)( fd_rng_uint( rng ) % 30U );
      uint  ip     = make_ip4( 172, 16, subnet, host );
      int   ver    = (int)( fd_rng_uint( rng ) & 1U );
      uint  hs     = 0U;
      uint  ev     = 0U;
      int   rc     = fd_slow_ip_guard_admit( g, ip, ver, now, &hs, &ev );
      if( rc == FD_SLOW_IP_GUARD_OK ) {
        if( ev != FD_SLOW_IP_GUARD_IDX_NULL ) {
          FD_TEST( active_shadow[ ev ] == 1U );
          active_shadow[ ev ] = 0U;
        }
        FD_TEST( hs < 64U );
        FD_TEST( active_shadow[ hs ] == 0U );
        active_shadow[ hs ] = 1U;
      }
    } else if( op < 8U ) {
      /* Mark verified */
      uint hs = fd_rng_uint( rng ) % 64U;
      int  rc = fd_slow_ip_guard_mark_verified( g, hs, now );
      if( active_shadow[ hs ] ) FD_TEST( rc == FD_SLOW_IP_GUARD_OK );
      else                      FD_TEST( rc == FD_SLOW_IP_GUARD_ERR_INVAL );
    } else {
      /* Release */
      uint hs = fd_rng_uint( rng ) % 64U;
      int  rc = fd_slow_ip_guard_release( g, hs );
      if( active_shadow[ hs ] ) {
        FD_TEST( rc == FD_SLOW_IP_GUARD_OK );
        active_shadow[ hs ] = 0U;
      } else {
        FD_TEST( rc == FD_SLOW_IP_GUARD_ERR_INVAL );
      }
    }

    if( ( iter & 63U ) == 0U ) {
      FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );
    }
  }

  /* Release all remaining slots and verify zero leaks */
  for( uint i=0U; i<64U; i++ ) {
    if( active_shadow[ i ] ) {
      FD_TEST( fd_slow_ip_guard_release( g, i ) == FD_SLOW_IP_GUARD_OK );
      active_shadow[ i ] = 0U;
    }
  }
  FD_TEST( g->active_cnt == 0U );
  FD_TEST( g->ip_used_cnt == 0U );
  FD_TEST( g->s24_used_cnt == 0U );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_rng_delete( fd_rng_leave( rng ) );
  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( mark_verified_monotonic_verified_ts ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 4U );
  cfg.max_hs_per_ip      = 4U;
  cfg.max_hs_per_slash24 = 0U;
  cfg.hs_ttl_ns          = 3000L;

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0x555UL, 0x666UL );

  /* Slot 0 admitted unverified at t=100; slots 1..3 admitted verified at t=1000 */
  uint s[ 4 ];
  uint ev = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 1 ), 0,  100L, &s[ 0 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 2 ), 1, 1000L, &s[ 1 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 3 ), 1, 1000L, &s[ 2 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 4 ), 1, 1000L, &s[ 3 ], &ev ) == FD_SLOW_IP_GUARD_OK );

  /* Promote slot 0 to verified at t=2500 -> placed at tail with verified_ts=2500 */
  FD_TEST( fd_slow_ip_guard_mark_verified( g, s[ 0 ], 2500L ) == FD_SLOW_IP_GUARD_OK );

  /* At t=4000, slots 1..3 (verified_ts=1000, age=3000) evict in order; LIFO reuse may return hs == ev */
  for( uint i=1U; i<=3U; i++ ) {
    uint hs = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 1, (uchar)i ), 1, 4000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( ev == s[ i ] );
    FD_TEST( hs == ev ); /* verify documented LIFO reuse contract */
  }

  /* Now slot 0 is at verified_head: birthtime=100 (age=3900 >= 3000),
     but verified_ts=2500 (age=1500 < 3000), so it must not be evicted yet */
  uint hs = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 2, 1 ), 1, 4000L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 2, 1 ), 1, 5499L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  /* At t=5500 (verified_ts + hs_ttl_ns), slot 0 is evicted */
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 2, 1 ), 1, 5500L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == s[ 0 ] );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
