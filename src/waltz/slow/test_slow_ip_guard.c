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

static uint
verified_cnt( fd_slow_ip_guard_t const * g ) {
  uint cnt = 0U;
  for( uint i=0U; i<g->cfg.max_hs; i++ ) cnt += g->slots[ i ].active && g->slots[ i ].verified;
  return cnt;
}

FD_UNIT_TEST( lifecycle_and_zeroization ) {
  FD_TEST( fd_slow_ip_guard_align() == 128UL );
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

  FD_TEST( fd_slow_ip4_slash24( make_ip4( 192, 168, 42, 99 ) ) == make_ip4( 192, 168, 42, 0 ) );
  FD_TEST( fd_slow_ip4_slash24( make_ip4(  10,  20, 30, 255 ) ) == make_ip4(  10,  20, 30, 0 ) );
}

FD_UNIT_TEST( single_ip4_flood_honest_ips_preserved ) {
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( 128U );
  cfg.max_hs_per_ip           = 4U;
  cfg.max_hs_per_slash24      = 32U;
  cfg.per_ip_evict_min_age_ns = 100000000L; /* 100 ms */

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0xdeadbeefcafebabeUL, 0x0123456789abcdefUL );

  uint honest_slots[ 20 ];
  uint honest_ips[ 20 ];
  for( uint i=0U; i<20U; i++ ) {
    honest_ips[ i ] = make_ip4( 10, 1, (uchar)(i + 1U), 1 );
    uint evicted = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, honest_ips[ i ], 0, 1000L, &honest_slots[ i ], &evicted ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( evicted == FD_SLOW_IP_GUARD_IDX_NULL );
  }
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 20U );

  /* Single attacker floods 10,000 Initials across burst and aged phases */
  uint attacker = make_ip4( 203, 0, 113, 66 );
  long now      = 2000L;
  for( uint k=0U; k<10000U; k++ ) {
    if( k >= 5000U ) now += 50000000L; /* Trigger same-IP self-eviction */
    uint hs_idx  = 0U;
    uint evicted = 0U;
    int  verified = ( k & 1U ) ? 1 : 0;
    int  rc = fd_slow_ip_guard_admit( g, attacker, verified, now, &hs_idx, &evicted );
    FD_TEST( rc == FD_SLOW_IP_GUARD_OK || rc == FD_SLOW_IP_GUARD_ERR_IP_LIMIT );
    FD_TEST( fd_slow_ip_guard_ip_cnt( g, attacker ) <= 4U );

    /* Evictions must never touch any honest slot */
    if( evicted != FD_SLOW_IP_GUARD_IDX_NULL ) {
      for( uint i=0U; i<20U; i++ ) FD_TEST( evicted != honest_slots[ i ] );
    }
  }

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

  /* Reject before min eviction age */
  uint s4 = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 99L, &s4, &ev ) == FD_SLOW_IP_GUARD_ERR_IP_LIMIT );

  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 100L, &s4, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == s[ 0 ] );
  FD_TEST( fd_slow_ip_guard_ip_cnt( g, ip ) == 4U );

  uint s5 = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 110L, &s5, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == s[ 1 ] );

  /* Promoted verified slot must resist unverified eviction */
  FD_TEST( fd_slow_ip_guard_mark_verified( g, s[ 2 ], 200L ) == FD_SLOW_IP_GUARD_OK );
  uint s6 = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, ip, 0, 500L, &s6, &ev ) == FD_SLOW_IP_GUARD_ERR_IP_LIMIT );

  /* Verified Initial from the same IP can self-evict aged slot */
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

  /* Distinct /24 subnet remains unaffected */
  for( uint d=1U; d<=10U; d++ ) {
    uint ip = make_ip4( 203, 0, 113, (uchar)d );
    uint hs = 0U;
    uint ev = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, ip, 1, 1000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  }
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 42U );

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
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 16U );
  FD_TEST( verified_cnt( g ) == 8U );

  /* Unverified Initial rejected while existing unverified slots are fresh */
  uint victim = 0U;
  FD_TEST( fd_slow_ip_guard_evict_victim( g, make_ip4( 10, 0, 3, 1 ), 0, 599L, &victim ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  /* Verified Initials evict unverified slots in FIFO order */
  for( uint i=0U; i<8U; i++ ) {
    uint hs = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 4, (uchar)i ), 1, 200L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( ev == unv_slots[ i ] );
  }
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 16U );
  FD_TEST( verified_cnt( g ) == 16U );

  /* Unverified Initial cannot evict verified slots regardless of age */
  uint hs = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 5, 1 ), 0, 100000L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  /* Verified slots resist eviction until hs_ttl_ns elapses */
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 5, 2 ), 1, 3099L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 5, 2 ), 1, 3100L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( ev == ver_slots[ 0 ] );
  FD_TEST( fd_slow_ip_guard_verify( g ) == 0 );

  fd_slow_ip_guard_delete( g );
}

FD_UNIT_TEST( hash_collision_stress_siphash13 ) {
  uint max_hs = 1024U;
  fd_slow_ip_guard_cfg_t cfg = fd_slow_ip_guard_cfg_default( max_hs );
  cfg.max_hs_per_ip      = 4U;
  cfg.max_hs_per_slash24 = 0U; /* disabled */

  fd_slow_ip_guard_t * g = create_guard( &cfg, 0x0f1e2d3c4b5a6978UL, 0x8796a5b4c3d2e1f0UL );

  /* Multiples of chain_cnt would collide in chain 0 under an unkeyed hash */
  ulong chain_cnt = fd_slow_ip_guard_map_chain_cnt( g->map );
  uint  step      = (uint)chain_cnt;
  for( uint i=0U; i<max_hs; i++ ) {
    uint ip = i * step;
    uint hs = 0U;
    uint ev = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, ip, 1, 1000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
  }

  /* SipHash-1-3 keeps maximum chain length bounded */
  uint const * chains    = fd_slow_ip_guard_map_private_chain_const( g->map );
  uint         max_chain = 0U;
  for( ulong c=0UL; c<chain_cnt; c++ ) {
    uint len = 0U;
    for( uint idx=chains[ c ]; idx!=FD_SLOW_IP_GUARD_IDX_NULL; idx=g->entries[ idx ].next ) len++;
    if( len > max_chain ) max_chain = len;
  }
  FD_LOG_NOTICE(( "SipHash-1-3 adversarial 1024-key max chain len = %u (chains=%lu)", max_chain, chain_cnt ));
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
      uint hs = fd_rng_uint( rng ) % 64U;
      int  rc = fd_slow_ip_guard_mark_verified( g, hs, now );
      if( active_shadow[ hs ] ) FD_TEST( rc == FD_SLOW_IP_GUARD_OK );
      else                      FD_TEST( rc == FD_SLOW_IP_GUARD_ERR_INVAL );
    } else {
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

  for( uint i=0U; i<64U; i++ ) {
    if( active_shadow[ i ] ) {
      FD_TEST( fd_slow_ip_guard_release( g, i ) == FD_SLOW_IP_GUARD_OK );
      active_shadow[ i ] = 0U;
    }
  }
  FD_TEST( fd_slow_ip_guard_active_cnt( g ) == 0U );
  FD_TEST( fd_slow_ip_guard_entry_pool_used( g->entries ) == 0UL );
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

  uint s[ 4 ];
  uint ev = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 1 ), 0,  100L, &s[ 0 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 2 ), 1, 1000L, &s[ 1 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 3 ), 1, 1000L, &s[ 2 ], &ev ) == FD_SLOW_IP_GUARD_OK );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 0, 4 ), 1, 1000L, &s[ 3 ], &ev ) == FD_SLOW_IP_GUARD_OK );

  /* Promoting slot 0 moves it to the verified tail with timestamp 2500 */
  FD_TEST( fd_slow_ip_guard_mark_verified( g, s[ 0 ], 2500L ) == FD_SLOW_IP_GUARD_OK );

  /* Slots 1..3 reach hs_ttl_ns at t=4000; free stack reuses evicted index */
  for( uint i=1U; i<=3U; i++ ) {
    uint hs = 0U;
    FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 1, (uchar)i ), 1, 4000L, &hs, &ev ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( ev == s[ i ] );
    FD_TEST( hs == ev );
  }

  /* Slot 0 eviction age is measured from verified_ts, not birthtime */
  uint hs = 0U;
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 2, 1 ), 1, 4000L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );
  FD_TEST( fd_slow_ip_guard_admit( g, make_ip4( 10, 0, 2, 1 ), 1, 5499L, &hs, &ev ) == FD_SLOW_IP_GUARD_ERR_POOL_FULL );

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
