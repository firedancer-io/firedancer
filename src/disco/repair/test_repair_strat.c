#include "fd_repair_strat.h"
#include "fd_repair_serde.h"
#include "../../util/net/fd_ip4.h"
#include "../../util/rng/fd_rng.h"

/* Enough for full FD_REPAIR_STRAT_PEER_MAX (32768) footprint (~10.6 MiB). */
static uchar wksp_mem[ 16UL << 20 ] __attribute__((aligned(128UL)));

static fd_pubkey_t
mk_pk( ulong id ) {
  fd_pubkey_t pk;
  FD_STORE( ulong, pk.uc +  0UL, id );
  FD_STORE( ulong, pk.uc +  8UL, fd_ulong_hash( id ^ 0x9e3779b97f4a7c15UL ) );
  FD_STORE( ulong, pk.uc + 16UL, fd_ulong_hash( id ^ 0xbf58476d1ce4e5b9UL ) );
  FD_STORE( ulong, pk.uc + 24UL, fd_ulong_hash( id ^ 0x94d049bb133111ebUL ) );
  return pk;
}

static uint
pub_ip( uchar c,
        uchar d ) {
  return FD_IP4_ADDR( 8, 9, c, d );
}

static ushort
net_port( ushort host_port ) {
  return fd_ushort_bswap( host_port );
}

static fd_gossip_contact_info_t
mk_ci( uint   ip4,
       ushort port_h,
       ushort shred_ver,
       uint   is_ipv6 ) {
  fd_gossip_contact_info_t ci;
  fd_memset( &ci, 0, sizeof(ci) );
  ci.shred_version = shred_ver;
  ci.sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_SERVE_REPAIR ] = (fd_gossip_socket_t){
    .port    = net_port( port_h ),
    .is_ipv6 = is_ipv6,
    .ip4     = ip4,
  };
  return ci;
}

static fd_repair_strat_t *
open_strat( ulong               peer_max,
            ulong               seed,
            fd_pubkey_t const * self_pk,
            int                 allow_priv ) {
  ulong fp = fd_repair_strat_footprint( peer_max );
  FD_TEST( fp > 0UL && fp <= sizeof(wksp_mem) );
  void * sh = fd_repair_strat_new( wksp_mem, peer_max, seed, self_pk, allow_priv );
  FD_TEST( sh == wksp_mem );
  fd_repair_strat_t * strat = fd_repair_strat_join( sh );
  FD_TEST( strat != NULL );
  return strat;
}

static void
close_strat( fd_repair_strat_t * strat ) {
  void * sh = fd_repair_strat_leave( strat );
  FD_TEST( sh == (void *)strat );
  FD_TEST( fd_repair_strat_delete( sh ) == wksp_mem );
}

static void
check_invariants( fd_repair_strat_t const * strat ) {
  FD_TEST( strat->staked_cnt <= strat->peer_max );
  FD_TEST( strat->free_cnt   <= strat->peer_max - strat->staked_cnt );

  ulong unstaked_used = 0UL;
  ulong exp_unmeas    = 0UL;
  ulong exp_meas      = 0UL;
  ulong exp_ping_q    = 0UL;

  if( strat->self_staked_slot != UINT_MAX ) {
    FD_TEST( strat->self_staked_slot < strat->staked_cnt );
    fd_repair_strat_peer_t const * sp = &strat->cur.peers[ strat->self_staked_slot ];
    FD_TEST( fd_pubkey_eq( &sp->id_key, &strat->identity_key ) );
    FD_TEST( !sp->in_use && !sp->ip4 && !sp->out_cnt && sp->lru_kind == 0U && !sp->in_ping_q );
  }

  for( ulong idx=0UL; idx<strat->peer_max; idx++ ) {
    fd_repair_strat_peer_t const * p = &strat->cur.peers[ idx ];
    if( idx < strat->staked_cnt ) {
      FD_TEST( p->stake > 0UL );
      if( idx > 0UL ) FD_TEST( strat->cur.peers[ idx - 1UL ].stake >= p->stake );
      FD_TEST( p->in_use == ( idx != strat->self_staked_slot ) );
    }
    if( !p->in_use ) {
      FD_TEST( p->lru_kind == 0U );
      FD_TEST( !p->in_ping_q );
      for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
        FD_TEST( !fd_repair_strat_set_test( strat->buckets[ b ], idx ) );
      }
      continue;
    }

    FD_TEST( !fd_pubkey_eq( &p->id_key, &strat->identity_key ) );
    FD_TEST( fd_repair_strat_query_const( strat, &p->id_key ) == p );

    if( p->ip4 ) {
      FD_TEST( p->port_net != 0U );
      FD_TEST( !fd_ip4_addr_is_mcast( p->ip4 ) );
      FD_TEST( !fd_ip4_addr_is_bcast( p->ip4 ) );
      if( !strat->allow_private_address ) {
        FD_TEST( fd_ip4_addr_is_public( p->ip4 ) );
      }
      if( strat->expected_shred_version ) {
        FD_TEST( p->shred_version == strat->expected_shred_version );
      }
    }

    if( idx < strat->staked_cnt ) {
      FD_TEST( p->stake > 0UL );
      if( idx > 0UL && strat->cur.peers[ idx - 1UL ].in_use ) {
        FD_TEST( strat->cur.peers[ idx - 1UL ].stake >= p->stake );
      }
      FD_TEST( p->lru_kind == 0U );
    } else {
      unstaked_used++;
      FD_TEST( p->ip4 != 0U );
      if( p->out_cnt > 0U ) {
        FD_TEST( p->lru_kind == 0U );
      } else if( !p->srtt_ns ) {
        FD_TEST( p->lru_kind == 1U );
        exp_unmeas++;
      } else {
        FD_TEST( p->lru_kind == 2U );
        exp_meas++;
      }
    }

    if( p->in_ping_q ) {
      FD_TEST( p->ip4 != 0U );
      exp_ping_q++;
    }

    int should_bucket = p->ip4 != 0U && p->out_cnt < FD_REPAIR_STRAT_INFLIGHT_MAX;
    for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
      int in_b = fd_repair_strat_set_test( strat->buckets[ b ], idx );
      FD_TEST( in_b == ( should_bucket && b == p->bucket ) );
    }
  }

  for( ulong idx=strat->peer_max; idx<FD_REPAIR_STRAT_PEER_MAX; idx++ ) {
    for( ulong b=0UL; b<FD_REPAIR_STRAT_BUCKET_CNT; b++ ) {
      FD_TEST( !fd_repair_strat_set_test( strat->buckets[ b ], idx ) );
    }
  }

  FD_TEST( unstaked_used + strat->free_cnt == strat->peer_max - strat->staked_cnt );
  for( ulong i=0UL; i<strat->free_cnt; i++ ) {
    ulong fidx = strat->free[ i ];
    FD_TEST( fidx >= strat->staked_cnt && fidx < strat->peer_max );
    FD_TEST( !strat->cur.peers[ fidx ].in_use );
  }

  /* Verify map element count equals active in_use count. */
  ulong map_cnt = 0UL;
  for( fd_repair_strat_peer_map_iter_t it = fd_repair_strat_peer_map_iter_init( strat->cur.map, strat->cur.peers );
       !fd_repair_strat_peer_map_iter_done( it, strat->cur.map, strat->cur.peers );
       it = fd_repair_strat_peer_map_iter_next( it, strat->cur.map, strat->cur.peers ) ) {
    fd_repair_strat_peer_t const * mp = fd_repair_strat_peer_map_iter_ele_const( it, strat->cur.map, strat->cur.peers );
    FD_TEST( mp->in_use );
    map_cnt++;
  }
  ulong in_use_cnt = unstaked_used;
  for( ulong i=0UL; i<strat->staked_cnt; i++ ) {
    if( strat->cur.peers[ i ].in_use ) in_use_cnt++;
  }
  FD_TEST( map_cnt == in_use_cnt );
  (void)exp_unmeas;
  (void)exp_meas;
  (void)exp_ping_q;
}

static void
test_lifecycle_and_full_footprint( void ) {
  FD_TEST( fd_repair_strat_align() == 128UL );
  FD_TEST( fd_repair_strat_footprint( 0UL ) == 0UL );
  FD_TEST( fd_repair_strat_footprint( FD_REPAIR_STRAT_PEER_MAX + 1UL ) == 0UL );

  ulong full_fp = fd_repair_strat_footprint( FD_REPAIR_STRAT_PEER_MAX );
  FD_TEST( full_fp > 0UL && full_fp <= sizeof(wksp_mem) );
  FD_TEST( fd_ulong_is_aligned( full_fp, 128UL ) );

  fd_pubkey_t self = mk_pk( 1UL );
  FD_TEST( !fd_repair_strat_new( NULL,              64UL,                        42UL, &self, 0 ) );
  FD_TEST( !fd_repair_strat_new( wksp_mem + 1UL,    64UL,                        42UL, &self, 0 ) );
  FD_TEST( !fd_repair_strat_new( wksp_mem,          0UL,                         42UL, &self, 0 ) );
  FD_TEST( !fd_repair_strat_new( wksp_mem,          FD_REPAIR_STRAT_PEER_MAX+1UL, 42UL, &self, 0 ) );
  FD_TEST( !fd_repair_strat_join( NULL ) );
  FD_TEST( !fd_repair_strat_join( wksp_mem + 1UL ) );

  /* Full 32768-peer lifecycle + re-join across odd/even epoch swaps. */
  fd_repair_strat_t * strat = open_strat( FD_REPAIR_STRAT_PEER_MAX, 99UL, &self, 0 );
  check_invariants( strat );

  fd_pubkey_t p1 = mk_pk( 2UL );
  fd_stake_weight_t w = { .key = p1, .stake = 500UL };
  fd_repair_strat_epoch_advanced( strat, &w, 1UL );
  void * sh = fd_repair_strat_leave( strat );
  strat = fd_repair_strat_join( sh );
  FD_TEST( strat != NULL );
  FD_TEST( fd_repair_strat_peer_rank( strat, &p1 ) == 0U );
  check_invariants( strat );
  close_strat( strat );
}

static void
test_buckets_jitter_and_inflight_cap( void ) {
  fd_pubkey_t self = mk_pk( 10UL );
  fd_repair_strat_t * strat = open_strat( 64UL, 42UL, &self, 0 );

  fd_pubkey_t u = mk_pk( 19UL );
  fd_pubkey_t a = mk_pk( 11UL );
  fd_pubkey_t b = mk_pk( 12UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &u, pub_ip( 0, 1 ), net_port( 8701 ), 100U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &a, pub_ip( 0, 2 ), net_port( 8701 ), 100U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &b, pub_ip( 0, 3 ), net_port( 8701 ), 100U ) );

  fd_stake_weight_t ids[ 2 ] = {
    { .key = b, .stake = 20UL },
    { .key = a, .stake = 10UL },
  };
  fd_repair_strat_epoch_advanced( strat, ids, 2UL );
  FD_TEST( fd_repair_strat_peer_rank( strat, &b ) == 0U );
  FD_TEST( fd_repair_strat_peer_rank( strat, &a ) == 1U );
  FD_TEST( fd_repair_strat_peer_rank( strat, &u ) == FD_REPAIR_STRAT_RANK_UNSTAKED );
  FD_TEST( fd_repair_strat_hedge_ns( fd_repair_strat_query( strat, &a ) ) == FD_REPAIR_STRAT_HEDGE_MAX_NS );

  for( ulong i=0UL; i<32UL; i++ ) {
    fd_repair_strat_peer_t * p = fd_repair_strat_pick( strat, 1000L, 1, ULONG_MAX );
    FD_TEST( p && !fd_pubkey_eq( &p->id_key, &u ) );
    fd_repair_strat_request_done( strat, &p->id_key, 150L*1000000L, 0 );
  }

  /* Fast unstaked peer in <25ms bucket beats 150ms staked peers; hedge clamps to 1L<<24. */
  for( ulong i=0UL; i<16UL; i++ ) {
    fd_repair_strat_request_done( strat, &u, 5L*1000000L, 0 );
  }
  fd_repair_strat_peer_t * up = fd_repair_strat_query( strat, &u );
  FD_TEST( up->bucket == FD_REPAIR_STRAT_BUCKET_25MS );
  FD_TEST( fd_repair_strat_uncapped_hedge_ns( up ) < FD_REPAIR_STRAT_HEDGE_MIN_NS );
  FD_TEST( fd_repair_strat_hedge_ns( up ) == FD_REPAIR_STRAT_HEDGE_MIN_NS );
  FD_TEST( fd_repair_strat_pick( strat, 2000L, 0, ULONG_MAX ) == up );
  fd_repair_strat_request_done( strat, &u, 5L*1000000L, 0 );

  /* High jitter demotes peer to 200ms / SLOW; consistent fast replies restore <25ms. */
  for( ulong i=0UL; i<32UL; i++ ) {
    long sample = ( i & 1UL ) ? 190L*1000000L : 10L*1000000L;
    fd_repair_strat_request_done( strat, &u, sample, 0 );
  }
  FD_TEST( up->bucket == FD_REPAIR_STRAT_BUCKET_200MS );
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_repair_strat_request_done( strat, &u, 1000L*1000000L, 0 );
  }
  FD_TEST( up->bucket == FD_REPAIR_STRAT_BUCKET_SLOW );
  FD_TEST( fd_repair_strat_hedge_ns( up ) == FD_REPAIR_STRAT_HEDGE_MAX_NS );
  for( ulong i=0UL; i<40UL; i++ ) {
    fd_repair_strat_request_done( strat, &u, 10L*1000000L, 0 );
  }
  FD_TEST( up->bucket == FD_REPAIR_STRAT_BUCKET_25MS );

  /* INFLIGHT_MAX cap removes peer from bucket at 64 in-flight, restores on completion. */
  FD_TEST( FD_REPAIR_STRAT_INFLIGHT_MAX == 64U );
  fd_repair_strat_contact_info_removed( strat, &a );
  fd_repair_strat_contact_info_removed( strat, &b );
  for( uint i=0U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    FD_TEST( fd_repair_strat_pick( strat, 3000L, 0, ULONG_MAX ) == up );
  }
  FD_TEST( up->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );
  FD_TEST( !fd_repair_strat_pick( strat, 3000L, 0, ULONG_MAX ) );
  fd_repair_strat_request_done( strat, &u, 10L*1000000L, 0 );
  FD_TEST( fd_repair_strat_pick( strat, 3000L, 0, ULONG_MAX ) == up );
  for( uint i=0U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    fd_repair_strat_request_failed( strat, &u, 0L );
  }

  check_invariants( strat );
  close_strat( strat );
}

static void
test_shifting_cursor_load_balancing_and_explore( void ) {
  fd_pubkey_t self = mk_pk( 20UL );
  fd_repair_strat_t * strat = open_strat( 64UL, 42UL, &self, 0 );

  fd_stake_weight_t ids[ 4 ];
  for( uchar i=0; i<4; i++ ) {
    ids[ i ] = (fd_stake_weight_t){ .key = mk_pk( 21UL + i ), .stake = 40UL - i };
    FD_TEST( fd_repair_strat_contact_info_set( strat, &ids[ i ].key, pub_ip( 1, (uchar)(i + 1U) ), net_port( 8701 ), 100U ) );
  }
  fd_repair_strat_epoch_advanced( strat, ids, 4UL );
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_repair_strat_request_done( strat, &ids[ i ].key, 10L*1000000L, 0 );
  }

  /* Concurrent bursts spread across peers via (srtt+1)*(out_cnt+1) rather than herding onto peer 0. */
  for( ulong i=0UL; i<8UL; i++ ) {
    FD_TEST( fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, 1000L, ULONG_MAX, 0UL ) );
  }
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( strat->cur.peers[ i ].out_cnt > 0U );
    FD_TEST( strat->cur.peers[ i ].out_cnt < FD_REPAIR_STRAT_INFLIGHT_MAX );
    while( strat->cur.peers[ i ].out_cnt ) {
      fd_repair_strat_request_failed( strat, &ids[ i ].key, 0L );
    }
  }

  /* Retries with avoid visit all 4 peers, and unequal RTTs still shift cursor by 1. */
  ulong seen = 0UL;
  ulong last = ULONG_MAX;
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_repair_strat_peer_t * p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_STAKED_HEDGE, 1000L, last, 0UL );
    ulong slot = fd_repair_strat_peer_slot( strat, p );
    FD_TEST( p && slot != last );
    seen |= 1UL << slot;
    last  = slot;
    fd_repair_strat_request_failed( strat, &p->id_key, 0L );
  }
  FD_TEST( seen == 0xfUL );

  for( ulong i=0UL; i<4UL; i++ ) {
    fd_repair_strat_peer_t * p = fd_repair_strat_query( strat, &ids[ i ].key );
    p->srtt_ns   = 0L;
    p->rttvar_ns = 0L;
    long rtt = (long)( 151UL - ( i & 1UL )*2UL + ( i >> 1 )*2UL ) * 1000000L;
    fd_repair_strat_request_done( strat, &ids[ i ].key, rtt, 0 );
  }
  ulong b = fd_repair_strat_query( strat, &ids[ 0 ].key )->bucket;
  strat->cursor[ b ] = strat->peer_max - 1UL;
  seen = 0UL;
  last = ULONG_MAX;
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_repair_strat_peer_t * p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_STAKED_HEDGE, 1000L, last, 0UL );
    FD_TEST( strat->cursor[ b ] == i % 4UL );
    last  = fd_repair_strat_peer_slot( strat, p );
    seen |= 1UL << last;
    fd_repair_strat_request_failed( strat, &p->id_key, 0L );
  }
  FD_TEST( fd_ulong_popcnt( seen ) >= 3 );

  /* 1-in-16 PICK_FIRST explores an unmeasured peer; PICK_HEDGE stays on fastest measured. */
  fd_pubkey_t unmeas = mk_pk( 99UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &unmeas, pub_ip( 2, 1 ), net_port( 8701 ), 100U ) );
  strat->pick_cnt = 0UL;
  for( ulong i=0UL; i<15UL; i++ ) {
    fd_repair_strat_peer_t * p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, 2000L, ULONG_MAX, 0UL );
    FD_TEST( p && p->srtt_ns > 0L );
    fd_repair_strat_request_failed( strat, &p->id_key, 0L );
  }
  fd_repair_strat_peer_t * h = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_HEDGE, 2000L, ULONG_MAX, 0UL );
  FD_TEST( h && h->srtt_ns > 0L );
  fd_repair_strat_request_failed( strat, &h->id_key, 0L );

  fd_repair_strat_peer_t * exp = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, 2000L, ULONG_MAX, 0UL );
  FD_TEST( exp && fd_pubkey_eq( &exp->id_key, &unmeas ) );
  fd_repair_strat_request_failed( strat, &exp->id_key, 0L );

  /* Sole eligible peer is still returned even when passed as avoid. */
  for( ulong i=1UL; i<4UL; i++ ) {
    fd_repair_strat_request_failed( strat, &ids[ i ].key, 5000L );
  }
  fd_repair_strat_contact_info_removed( strat, &unmeas );
  fd_repair_strat_peer_t * sole = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_STAKED_HEDGE, 2000L, 0UL, 0UL );
  FD_TEST( sole == &strat->cur.peers[ 0 ] );
  fd_repair_strat_request_failed( strat, &sole->id_key, 0L );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_pick_escape_stake_weighting_and_fallback( void ) {
  fd_pubkey_t self = mk_pk( 300UL );
  fd_repair_strat_t * strat = open_strat( 256UL, 17UL, &self, 0 );

  fd_stake_weight_t ws[ 140 ];
  for( ulong i=0UL; i<140UL; i++ ) {
    ws[ i ] = (fd_stake_weight_t){ .key = mk_pk( 301UL + i ), .stake = ( 140UL - i )*1000UL };
  }
  fd_repair_strat_epoch_advanced( strat, ws, 140UL );
  for( ulong i=0UL; i<140UL; i++ ) {
    FD_TEST( fd_repair_strat_contact_info_set( strat, &ws[ i ].key, pub_ip( 3, (uchar)(i + 1UL) ), net_port( 8800 ), 100U ) );
  }
  fd_pubkey_t unstaked = mk_pk( 499UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &unstaked, pub_ip( 4, 1 ), net_port( 8800 ), 100U ) );

  ulong hi = 0UL;
  ulong lo = 0UL;
  for( ulong i=0UL; i<6000UL; i++ ) {
    fd_repair_strat_peer_t * p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, 1000L, 0UL, fd_ulong_hash( i + 1UL ) );
    ulong slot = fd_repair_strat_peer_slot( strat, p );
    FD_TEST( p && slot > 0UL && slot < FD_REPAIR_STRAT_ESCAPE_TOP );
    if( slot <= 10UL ) hi++;
    if( slot >= 90UL ) lo++;
    fd_repair_strat_request_failed( strat, &p->id_key, 0L );
  }
  FD_TEST( hi > lo * 4UL );

  /* Ban top-100 -> escape falls back to staked ranks 100..139, never unstaked. */
  for( ulong i=0UL; i<100UL; i++ ) {
    fd_repair_strat_request_failed( strat, &ws[ i ].key, 5000L );
  }
  fd_repair_strat_peer_t * tail = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, 1000L, ULONG_MAX, 77UL );
  ulong tail_slot = fd_repair_strat_peer_slot( strat, tail );
  FD_TEST( tail && tail_slot >= 100UL && tail_slot < 140UL );
  fd_repair_strat_request_failed( strat, &tail->id_key, 0L );

  /* Ban 100..138 -> sole unbanned staked peer 139 returned even if avoid==139. */
  for( ulong i=100UL; i<139UL; i++ ) {
    fd_repair_strat_request_failed( strat, &ws[ i ].key, 5000L );
  }
  fd_repair_strat_peer_t * fb = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, 1000L, 139UL, 9UL );
  FD_TEST( fb == &strat->cur.peers[ 139 ] );

  /* Ban 139 with earlier expiry (4000L < 5000L) -> all-staked-banned fallback picks 139 (never unstaked!). */
  fd_repair_strat_request_failed( strat, &ws[ 139 ].key, 4000L );
  fd_repair_strat_peer_t * bfb = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, 1000L, ULONG_MAX, 9UL );
  FD_TEST( bfb == &strat->cur.peers[ 139 ] );
  fd_repair_strat_request_failed( strat, &ws[ 139 ].key, 0L );

  /* Deactivate all staked peers -> escape returns NULL even with active unstaked peer. */
  for( ulong i=0UL; i<140UL; i++ ) {
    fd_repair_strat_contact_info_removed( strat, &ws[ i ].key );
  }
  FD_TEST( !fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, 1000L, ULONG_MAX, 9UL ) );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_turbine_dispersion_isolation( void ) {
  fd_pubkey_t self = mk_pk( 500UL );
  fd_repair_strat_t * strat = open_strat( 64UL, 42UL, &self, 0 );

  fd_pubkey_t a = mk_pk( 501UL );
  fd_pubkey_t b = mk_pk( 502UL );
  fd_stake_weight_t ids[ 2 ] = { { a, 20UL }, { b, 10UL } };
  fd_repair_strat_epoch_advanced( strat, ids, 2UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &a, pub_ip( 5, 1 ), net_port( 8701 ), 100U ) );

  FD_TEST( fd_repair_strat_eager_ns( strat, &a   ) == FD_REPAIR_STRAT_EAGER_MAX_NS );
  FD_TEST( fd_repair_strat_eager_ns( strat, NULL ) == FD_REPAIR_STRAT_EAGER_MAX_NS );

  /* Fast unicast repair RTTs MUST NEVER pollute eager_ns! */
  for( ulong i=0UL; i<128UL; i++ ) {
    fd_repair_strat_request_done( strat, &a, 2L*1000000L, 0 );
  }
  FD_TEST( fd_repair_strat_eager_ns( strat, &a   ) == FD_REPAIR_STRAT_EAGER_MAX_NS );
  FD_TEST( fd_repair_strat_eager_ns( strat, NULL ) == FD_REPAIR_STRAT_EAGER_MAX_NS );

  /* Until leader a has TURBINE_MIN (8) samples, eager_ns uses global Turbine EWMA. */
  for( ulong i=0UL; i<FD_REPAIR_STRAT_TURBINE_MIN - 1UL; i++ ) {
    fd_repair_strat_turbine_done( strat, &a, 80L*1000000L );
  }
  fd_repair_strat_turbine_done( strat, &b, 180L*1000000L );
  FD_TEST( fd_repair_strat_eager_ns( strat, &a ) == fd_repair_strat_eager_ns( strat, NULL ) );

  /* 8th sample activates leader a's own dispersion estimate, surviving addr & epoch updates. */
  fd_repair_strat_turbine_done( strat, &a, 80L*1000000L );
  long own = fd_repair_strat_eager_ns( strat, &a );
  FD_TEST( own < fd_repair_strat_eager_ns( strat, NULL ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &a, pub_ip( 5, 9 ), net_port( 8709 ), 100U ) );
  fd_repair_strat_epoch_advanced( strat, ids, 2UL );
  FD_TEST( fd_repair_strat_eager_ns( strat, &a ) == own );

  /* 0ns and negative (out-of-order clock) dispersion clamp cleanly to EAGER_MIN_NS; huge clamps to MAX. */
  for( ulong i=0UL; i<64UL; i++ ) {
    fd_repair_strat_turbine_done( strat, &a, ( i & 1UL ) ? 0L : -5000L );
  }
  FD_TEST( fd_repair_strat_eager_ns( strat, &a ) == FD_REPAIR_STRAT_EAGER_MIN_NS );
  for( ulong i=0UL; i<64UL; i++ ) {
    fd_repair_strat_turbine_done( strat, &a, 2000L*1000000L );
  }
  FD_TEST( fd_repair_strat_eager_ns( strat, &a ) == FD_REPAIR_STRAT_EAGER_MAX_NS );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_epoch_rotation_sort_and_slot_remap( void ) {
  fd_pubkey_t self = mk_pk( 600UL );
  fd_repair_strat_t * strat = open_strat( 8UL, 55UL, &self, 0 );

  /* Pre-epoch slot_remap returns ULONG_MAX cleanly. */
  FD_TEST( fd_repair_strat_slot_remap( strat, 0UL )       == ULONG_MAX );
  FD_TEST( fd_repair_strat_slot_remap( strat, ULONG_MAX ) == ULONG_MAX );

  fd_pubkey_t pk[ 6 ];
  for( ulong i=0UL; i<6UL; i++ ) pk[ i ] = mk_pk( 601UL + i );
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( fd_repair_strat_contact_info_set( strat, &pk[ i ], pub_ip( 6, (uchar)(i + 1UL) ), net_port( 8701 ), 100U ) );
  }

  /* Unsorted stakes + additive multi-vote duplicates (pk[2]=500+250=750 > pk[3]=650) + zero-stake + true cluster rank when self is staked at rank 0. */
  fd_stake_weight_t ws[ 7 ] = {
    { pk[ 0 ], 100UL },
    { self,    999UL },
    { pk[ 5 ],   0UL },
    { pk[ 2 ], 500UL },
    { pk[ 1 ], 300UL },
    { pk[ 2 ], 250UL },
    { pk[ 3 ], 650UL },
  };
  fd_repair_strat_epoch_advanced( strat, ws, 7UL );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 1 );
  FD_TEST( strat->self_staked_slot == 0U );
  FD_TEST( !fd_repair_strat_query( strat, &self ) );
  FD_TEST( fd_repair_strat_peer_rank( strat, &pk[ 2 ] ) == 1U );
  FD_TEST( fd_repair_strat_query( strat, &pk[ 2 ] )->stake == 750UL );
  FD_TEST( fd_repair_strat_peer_rank( strat, &pk[ 3 ] ) == 2U );
  FD_TEST( fd_repair_strat_peer_rank( strat, &pk[ 1 ] ) == 3U );
  FD_TEST( fd_repair_strat_peer_rank( strat, &pk[ 0 ] ) == 4U );
  FD_TEST( !fd_repair_strat_query( strat, &pk[ 5 ] ) );
  check_invariants( strat );

  /* Next epoch: swap pk[2] and pk[3], drop pk[0] (has addr -> unstaked) and pk[1] (remove addr -> gone). */
  fd_repair_strat_contact_info_removed( strat, &pk[ 1 ] );
  fd_stake_weight_t ws2[ 2 ] = {
    { pk[ 3 ], 800UL },
    { pk[ 2 ], 600UL },
  };
  fd_repair_strat_epoch_advanced( strat, ws2, 2UL );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 0 );
  FD_TEST( fd_repair_strat_slot_remap( strat, 0UL ) == ULONG_MAX ); /* old self_staked_slot */
  FD_TEST( fd_repair_strat_slot_remap( strat, 1UL ) == 1UL );       /* pk[2]: 1 -> 1 */
  FD_TEST( fd_repair_strat_slot_remap( strat, 2UL ) == 0UL );       /* pk[3]: 2 -> 0 */
  FD_TEST( fd_repair_strat_slot_remap( strat, 3UL ) == ULONG_MAX ); /* pk[1]: no addr, dropped */
  FD_TEST( fd_repair_strat_slot_remap( strat, 4UL ) == 2UL );       /* pk[0]: demoted to unstaked slot 2 */
  FD_TEST( fd_repair_strat_slot_remap( strat, 7UL ) == ULONG_MAX ); /* unused slot */

  check_invariants( strat );
  close_strat( strat );
}

static void
test_gossip_filtering_and_shred_version_pruning( void ) {
  fd_pubkey_t self = mk_pk( 700UL );
  fd_repair_strat_t * strat = open_strat( 64UL, 7UL, &self, 0 );

  fd_pubkey_t pks[ 6 ];
  for( ulong i=0UL; i<6UL; i++ ) pks[ i ] = mk_pk( 701UL + i );

  uint const bad_ips[] = {
    0U,
    FD_IP4_ADDR(  10,   0,   0,   1 ),
    FD_IP4_ADDR( 172,  16,   0,   1 ),
    FD_IP4_ADDR( 192, 168,   1,   1 ),
    FD_IP4_ADDR( 127,   0,   0,   1 ),
    FD_IP4_ADDR( 169, 254,   1,   1 ),
    FD_IP4_ADDR( 100,  64,   0,   1 ),
    FD_IP4_ADDR( 224,   0,   0,   1 ),
    FD_IP4_ADDR( 240,   0,   0,   1 ),
    FD_IP4_ADDR( 255, 255, 255, 255 ),
  };
  for( ulong i=0UL; i<sizeof(bad_ips)/sizeof(bad_ips[ 0 ]); i++ ) {
    FD_TEST( !fd_repair_strat_contact_info_set( strat, &pks[ 0 ], bad_ips[ i ], net_port( 8701 ), 500U ) );
  }
  FD_TEST( !fd_repair_strat_contact_info_set( strat, &pks[ 0 ], pub_ip( 7, 1 ), 0U, 500U ) );
  fd_gossip_contact_info_t ci6 = mk_ci( pub_ip( 7, 1 ), 8701, 500U, 1U );
  FD_TEST( !fd_repair_strat_contact_info( strat, &pks[ 0 ], &ci6 ) );

  /* Staked + unstaked peers accepted at boot (expected_shred_version == 0), then pruned on set_shred_version. */
  fd_stake_weight_t ws[ 2 ] = { { pks[ 0 ], 500UL }, { pks[ 3 ], 300UL } };
  fd_repair_strat_epoch_advanced( strat, ws, 2UL );
  for( ulong i=0UL; i<6UL; i++ ) {
    ushort ver = i < 3UL ? 1234U : 9999U;
    fd_gossip_update_message_t gmsg;
    fd_memset( &gmsg, 0, sizeof(gmsg) );
    fd_memcpy( gmsg.origin, pks[ i ].uc, 32UL );
    gmsg.tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO;
    *gmsg.contact_info->value = mk_ci( pub_ip( 7, (uchar)(i + 1UL) ), (ushort)(8701U + i), ver, 0U );
    FD_TEST( fd_repair_strat_handle_gossip( strat, &gmsg ) != NULL );
  }

  fd_repair_strat_set_shred_version( strat, 1234U );
  FD_TEST(  fd_repair_strat_query( strat, &pks[ 0 ] )->ip4 != 0U );
  FD_TEST(  fd_repair_strat_query( strat, &pks[ 1 ] ) != NULL );
  FD_TEST(  fd_repair_strat_query( strat, &pks[ 2 ] ) != NULL );
  FD_TEST(  fd_repair_strat_query( strat, &pks[ 3 ] ) != NULL );
  FD_TEST( !fd_repair_strat_query( strat, &pks[ 3 ] )->ip4 );   /* staked keeps slot, loses addr */
  FD_TEST( !fd_repair_strat_query( strat, &pks[ 4 ] ) );        /* unstaked freed */
  FD_TEST( !fd_repair_strat_query( strat, &pks[ 5 ] ) );
  FD_TEST( !fd_repair_strat_contact_info_set( strat, &pks[ 4 ], pub_ip( 7, 9 ), net_port( 8709 ), 9999U ) );
  FD_TEST(  fd_repair_strat_contact_info_set( strat, &pks[ 3 ], pub_ip( 7, 4 ), net_port( 8704 ), 1234U ) );

  check_invariants( strat );
  close_strat( strat );

  /* allow_private_address == 1 permits loopback/RFC1918, still blocks mcast/bcast/IPv6. */
  strat = open_strat( 16UL, 8UL, &self, 1 );
  FD_TEST(  fd_repair_strat_contact_info_set( strat, &pks[ 0 ], FD_IP4_ADDR( 127, 0, 0, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST(  fd_repair_strat_contact_info_set( strat, &pks[ 1 ], FD_IP4_ADDR(  10, 0, 0, 2 ), net_port( 8701 ), 1U ) );
  FD_TEST( !fd_repair_strat_contact_info_set( strat, &pks[ 2 ], FD_IP4_ADDR( 224, 0, 0, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST( !fd_repair_strat_contact_info_set( strat, &pks[ 2 ], FD_IP4_ADDR( 255, 255, 255, 255 ), net_port( 8701 ), 1U ) );
  check_invariants( strat );
  close_strat( strat );
}

static void
test_unstaked_lru_eviction( void ) {
  fd_pubkey_t self = mk_pk( 800UL );
  fd_repair_strat_t * strat = open_strat( 8UL, 29UL, &self, 0 );

  fd_pubkey_t spk[ 2 ] = { mk_pk( 801UL ), mk_pk( 802UL ) };
  fd_stake_weight_t ws[ 2 ] = { { spk[ 0 ], 200UL }, { spk[ 1 ], 100UL } };
  fd_repair_strat_epoch_advanced( strat, ws, 2UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &spk[ 0 ], pub_ip( 8, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &spk[ 1 ], pub_ip( 8, 2 ), net_port( 8702 ), 1U ) );

  /* Fill all 6 unstaked slots: 3 measured (mpk[0..2]) + 3 unmeasured (upk[0..2]). */
  fd_pubkey_t mpk[ 3 ];
  fd_pubkey_t upk[ 3 ];
  for( ulong i=0UL; i<3UL; i++ ) {
    mpk[ i ] = mk_pk( 810UL + i );
    FD_TEST( fd_repair_strat_contact_info_set( strat, &mpk[ i ], pub_ip( 9, (uchar)(i + 1UL) ), net_port( 8701 ), 1U ) );
    fd_repair_strat_request_done( strat, &mpk[ i ], 15L*1000000L, 0 );
  }
  for( ulong i=0UL; i<3UL; i++ ) {
    upk[ i ] = mk_pk( 820UL + i );
    FD_TEST( fd_repair_strat_contact_info_set( strat, &upk[ i ], pub_ip( 10, (uchar)(i + 1UL) ), net_port( 8701 ), 1U ) );
  }
  FD_TEST( strat->free_cnt == 0UL );

  /* 3 new unstaked peers evict unmeasured upk[0..2] in FIFO order, preserving mpk[0..2] and staked! */
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_pubkey_t npk = mk_pk( 830UL + i );
    FD_TEST( fd_repair_strat_contact_info_set( strat, &npk, pub_ip( 11, (uchar)(i + 1UL) ), net_port( 8701 ), 1U ) );
    fd_repair_strat_request_done( strat, &npk, 20L*1000000L, 0 );
    FD_TEST( !fd_repair_strat_query( strat, &upk[ i ] ) );
  }
  for( ulong i=0UL; i<3UL; i++ ) {
    FD_TEST( fd_repair_strat_query( strat, &mpk[ i ] ) != NULL );
  }

  /* Touch mpk[0] via request_done so mpk[1] becomes oldest measured idle peer and gets evicted next. */
  fd_repair_strat_request_done( strat, &mpk[ 0 ], 15L*1000000L, 0 );
  fd_pubkey_t fresh = mk_pk( 840UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &fresh, pub_ip( 12, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST(  fd_repair_strat_query( strat, &mpk[ 0 ] ) != NULL );
  FD_TEST( !fd_repair_strat_query( strat, &mpk[ 1 ] ) );

  /* Mark every unstaked peer in-flight (out_cnt > 0) -> newcomer rejected, never evicting staked or in-flight! */
  for( ulong idx=strat->staked_cnt; idx<strat->peer_max; idx++ ) {
    strat->cur.peers[ idx ].out_cnt = 1U;
    /* Re-sync via dummy failed(0) after bumping to 2 so out_cnt lands at 1 and leaves LRU. */
    strat->cur.peers[ idx ].out_cnt = 2U;
    fd_repair_strat_request_failed( strat, &strat->cur.peers[ idx ].id_key, 0L );
    FD_TEST( strat->cur.peers[ idx ].out_cnt == 1U );
  }
  fd_pubkey_t blocked = mk_pk( 899UL );
  FD_TEST( !fd_repair_strat_contact_info_set( strat, &blocked, pub_ip( 13, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST( fd_repair_strat_peer_rank( strat, &spk[ 0 ] ) == 0U );
  FD_TEST( fd_repair_strat_peer_rank( strat, &spk[ 1 ] ) == 1U );

  /* Drain one unstaked peer's out_cnt -> newcomer now succeeds! */
  fd_pubkey_t drain_key = strat->cur.peers[ strat->staked_cnt ].id_key;
  fd_repair_strat_request_failed( strat, &drain_key, 0L );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &blocked, pub_ip( 13, 1 ), net_port( 8701 ), 1U ) );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_self_exclusion_keyswitch_and_ping_rewarm( void ) {
  fd_pubkey_t self = mk_pk( 900UL );
  fd_pubkey_t s1   = mk_pk( 901UL );
  fd_pubkey_t s2   = mk_pk( 902UL );
  fd_pubkey_t u1   = mk_pk( 903UL );
  fd_repair_strat_t * strat = open_strat( 16UL, 33UL, &self, 0 );

  FD_TEST( !fd_repair_strat_contact_info_set( strat, &self, pub_ip( 14, 1 ), net_port( 8701 ), 1U ) );

  fd_stake_weight_t ws[ 2 ] = { { s1, 500UL }, { s2, 300UL } };
  fd_repair_strat_epoch_advanced( strat, ws, 2UL );

  /* Staked address updates push once onto ping_q (flapping same peer does not duplicate); unstaked does not. */
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s1, pub_ip( 14, 2 ), net_port( 8701 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s1, pub_ip( 14, 3 ), net_port( 8702 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s2, pub_ip( 14, 4 ), net_port( 8701 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &u1, pub_ip( 14, 5 ), net_port( 8701 ), 1U ) );

  fd_repair_strat_peer_t * p = fd_repair_strat_ping_pop( strat, 5000L );
  FD_TEST( p && fd_pubkey_eq( &p->id_key, &s1 ) && p->ping_armed && !p->out_cnt );
  p = fd_repair_strat_ping_pop( strat, 5000L );
  FD_TEST( p && fd_pubkey_eq( &p->id_key, &s2 ) && p->ping_armed );
  FD_TEST( !fd_repair_strat_ping_pop( strat, 5000L ) );

  /* Keyswitch to staked s1 excludes s1 immediately, sets self_staked=1, and rewarm_pings queues s2 then u1. */
  fd_repair_strat_set_identity( strat, &s1 );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 1 );
  FD_TEST( !fd_repair_strat_query( strat, &s1 ) );
  FD_TEST( !fd_repair_strat_contact_info_set( strat, &s1, pub_ip( 14, 3 ), net_port( 8702 ), 1U ) );

  fd_repair_strat_rewarm_pings( strat );
  p = fd_repair_strat_ping_pop( strat, 9000L );
  FD_TEST( p && fd_pubkey_eq( &p->id_key, &s2 ) && p->ping_ts == 9000L );
  p = fd_repair_strat_ping_pop( strat, 9000L );
  FD_TEST( p && fd_pubkey_eq( &p->id_key, &u1 ) && p->ping_ts == 9000L );
  FD_TEST( !fd_repair_strat_ping_pop( strat, 9000L ) );

  /* Keyswitch failover to unstaked u1 frees u1's slot, clears self_staked, AND re-enables s1 at staked rank 0! */
  fd_repair_strat_set_identity( strat, &u1 );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 0 );
  FD_TEST( !fd_repair_strat_query( strat, &u1 ) );
  FD_TEST( fd_repair_strat_query( strat, &s1 ) == &strat->cur.peers[ 0 ] );
  FD_TEST( fd_repair_strat_peer_rank( strat, &s1 ) == 0U );

  /* While on spare u1, s1's ContactInfo lands at staked rank 0 (NOT unstaked!) and queues onto ping_q. */
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s1, pub_ip( 14, 9 ), net_port( 8709 ), 1U ) == &strat->cur.peers[ 0 ] );
  FD_TEST( fd_repair_strat_peer_rank( strat, &s1 ) == 0U );
  p = fd_repair_strat_ping_pop( strat, 12000L );
  FD_TEST( p == &strat->cur.peers[ 0 ] );
  for( ulong i=0UL; i<FD_REPAIR_STRAT_TURBINE_MIN; i++ ) {
    fd_repair_strat_turbine_done( strat, &s1, 60L*1000000L );
  }
  long s1_eager = fd_repair_strat_eager_ns( strat, &s1 );

  /* Hot-spare failback (u1 -> s1) within the same epoch restores self_staked == 1 and excludes s1! */
  fd_repair_strat_set_identity( strat, &s1 );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 1 );
  FD_TEST( strat->self_staked_slot == 0U );
  FD_TEST( !fd_repair_strat_query( strat, &s1 ) );
  check_invariants( strat );

  /* Direct staked-to-staked keyswitch (s1 -> s2 -> u1) preserves s1's Turbine stats across epochs. */
  fd_repair_strat_set_identity( strat, &s2 );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 1 );
  FD_TEST( strat->self_staked_slot == 1U );
  FD_TEST( fd_repair_strat_peer_rank( strat, &s1 ) == 0U );
  FD_TEST( fd_repair_strat_eager_ns( strat, &s1 ) == s1_eager );
  fd_repair_strat_epoch_advanced( strat, ws, 2UL );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 1 );
  FD_TEST( fd_repair_strat_eager_ns( strat, &s1 ) == s1_eager );
  fd_repair_strat_set_identity( strat, &u1 );
  FD_TEST( fd_repair_strat_self_staked( strat ) == 0 );
  FD_TEST( fd_repair_strat_peer_rank( strat, &s2 ) == 1U );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_ban_policies_and_backward_clock_guard( void ) {
  fd_pubkey_t self = mk_pk( 1000UL );
  fd_pubkey_t p1   = mk_pk( 1001UL );
  fd_pubkey_t p2   = mk_pk( 1002UL );
  fd_pubkey_t p3   = mk_pk( 1003UL );
  fd_repair_strat_t * strat = open_strat( 16UL, 19UL, &self, 0 );

  FD_TEST( fd_repair_strat_contact_info_set( strat, &p1, pub_ip( 15, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &p2, pub_ip( 15, 2 ), net_port( 8702 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &p3, pub_ip( 15, 3 ), net_port( 8703 ), 1U ) );

  long t0     = 1000000000L;
  long ban_until = fd_repair_strat_ban_until( t0 );

  /* 1. BAN_STREAK at 32 unanswered; unanswerable request_failed(..., 0) does not reset streak. */
  for( uint i=0U; i<FD_REPAIR_STRAT_EXPIRED_MAX - 1U; i++ ) {
    FD_TEST( fd_repair_strat_request_expired( strat, &p1, ban_until, 0 ) == FD_REPAIR_STRAT_BAN_NONE );
  }
  FD_TEST( fd_repair_strat_request_failed( strat, &p1, 0L ) == FD_REPAIR_STRAT_BAN_NONE );
  FD_TEST( fd_repair_strat_request_expired( strat, &p1, ban_until, 1 ) == FD_REPAIR_STRAT_BAN_STREAK );
  FD_TEST( fd_repair_strat_query( strat, &p1 )->ban_ts == ban_until );

  /* 2. BAN_BY_ID at 4 even when positional replies clear expired_cnt; by-id reply clears byid_expired_cnt. */
  for( uint i=0U; i<FD_REPAIR_STRAT_BYID_MAX - 1U; i++ ) {
    FD_TEST( fd_repair_strat_request_expired( strat, &p2, ban_until, 1 ) == FD_REPAIR_STRAT_BAN_NONE );
    fd_repair_strat_request_done( strat, &p2, 20L*1000000L, 0 );
    FD_TEST( fd_repair_strat_query( strat, &p2 )->expired_cnt == 0U );
    FD_TEST( fd_repair_strat_query( strat, &p2 )->byid_expired_cnt == i + 1U );
  }
  FD_TEST( fd_repair_strat_request_expired( strat, &p2, ban_until, 1 ) == FD_REPAIR_STRAT_BAN_BY_ID );
  FD_TEST( fd_repair_strat_query( strat, &p2 )->ban_ts == ban_until );

  FD_TEST( fd_repair_strat_request_expired( strat, &p2, ban_until + 500L, 1 ) == FD_REPAIR_STRAT_BAN_NONE );
  fd_repair_strat_request_done( strat, &p2, 20L*1000000L, 1 );
  FD_TEST( fd_repair_strat_query( strat, &p2 )->byid_expired_cnt == 0U );

  /* While p3 is unbanned and p1/p2 are banned, unbanned p3 is strictly chosen. */
  fd_repair_strat_peer_t * unb = fd_repair_strat_pick( strat, ban_until - 1L, 0, ULONG_MAX );
  FD_TEST( unb && fd_pubkey_eq( &unb->id_key, &p3 ) );
  fd_repair_strat_request_failed( strat, &p3, 0L );

  /* 3. BAN_BAD_PROOF immediate ban, monotonic ban_ts. */
  FD_TEST( fd_repair_strat_request_failed( strat, &p3, ban_until + 1000L ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  FD_TEST( fd_repair_strat_request_failed( strat, &p3, ban_until         ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  FD_TEST( fd_repair_strat_query( strat, &p3 )->ban_ts == ban_until + 1000L );

  /* All 3 banned: pick_hint rejects banned peers, while pick falls back to non-BAD_PROOF (p1/p2, never p3). */
  FD_TEST( !fd_repair_strat_pick_hint( strat, ban_until - 1L, fd_repair_strat_find_peer( strat, &p1 ), NULL ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, ban_until - 1L, fd_repair_strat_find_peer( strat, &p2 ), NULL ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, ban_until - 1L, fd_repair_strat_find_peer( strat, &p3 ), NULL ) );
  fd_repair_strat_peer_t * bpick = fd_repair_strat_pick( strat, ban_until - 1L, 0, ULONG_MAX );
  FD_TEST( bpick && !fd_pubkey_eq( &bpick->id_key, &p3 ) );
  fd_repair_strat_request_failed( strat, &bpick->id_key, 0L );

  fd_repair_strat_peer_t * apick = fd_repair_strat_pick( strat, ban_until, 0, ULONG_MAX );
  FD_TEST( apick && !fd_pubkey_eq( &apick->id_key, &p3 ) );
  fd_repair_strat_request_failed( strat, &apick->id_key, 0L );

  /* Backward clock guard: negative rtt_ns skips EWMA corruption while clearing expired_cnt; dt_ns/ban_until safe. */
  long saved_srtt = fd_repair_strat_query( strat, &p2 )->srtt_ns;
  fd_repair_strat_request_expired( strat, &p2, ban_until, 0 );
  FD_TEST( fd_repair_strat_query( strat, &p2 )->expired_cnt == 1U );
  fd_repair_strat_request_done( strat, &p2, -5000000L, 0 );
  FD_TEST( fd_repair_strat_query( strat, &p2 )->srtt_ns     == saved_srtt );
  FD_TEST( fd_repair_strat_query( strat, &p2 )->expired_cnt == 0U );
  FD_TEST( fd_repair_strat_dt_ns( 100L, 200L )      == 0L );
  FD_TEST( fd_repair_strat_dt_ns( -100L, LONG_MAX ) == 0L );
  FD_TEST( fd_repair_strat_ban_until( LONG_MAX )    == LONG_MAX );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_ping_anti_dos_500ms_one_verify( void ) {
  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  uchar priv_s[ 32 ] = { 11 };
  uchar priv_p[ 32 ] = { 22 };
  uchar priv_o[ 32 ] = { 33 };
  fd_pubkey_t self_pk;
  fd_pubkey_t peer_pk;
  fd_pubkey_t other_pk;
  fd_ed25519_public_from_private( self_pk.uc,  priv_s, sha );
  fd_ed25519_public_from_private( peer_pk.uc,  priv_p, sha );
  fd_ed25519_public_from_private( other_pk.uc, priv_o, sha );

  fd_repair_strat_t * strat = open_strat( 16UL, 23UL, &self_pk, 0 );
  uint   ip     = pub_ip( 16, 1 );
  ushort port_h = 8701U;
  ushort port_n = net_port( port_h );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &peer_pk, ip, port_n, 555U ) );

  fd_hash_t tok;
  for( ulong i=0UL; i<32UL; i++ ) tok.uc[ i ] = (uchar)( 0xB0U + i );
  fd_ed25519_sig_t sig_p;
  fd_ed25519_sig_t sig_o;
  fd_ed25519_sign( sig_p, tok.uc, 32UL, peer_pk.uc,  priv_p, sha );
  fd_ed25519_sign( sig_o, tok.uc, 32UL, other_pk.uc, priv_o, sha );

  uchar ping    [ FD_REPAIR_PING_DE_SZ ];
  uchar bid_ping[ FD_REPAIR_PING_DE_SZ ];
  uchar bad_tag [ FD_REPAIR_PING_DE_SZ ];
  uchar bad_sig [ FD_REPAIR_PING_DE_SZ ];
  uchar unk_ping[ FD_REPAIR_PING_DE_SZ ];
  uchar slf_ping[ FD_REPAIR_PING_DE_SZ ];
  FD_TEST( fd_repair_ping_ser         ( &peer_pk,  &tok, sig_p, ping     ) == FD_REPAIR_PING_DE_SZ );
  FD_TEST( fd_repair_block_id_ping_ser( &peer_pk,  &tok, sig_p, bid_ping ) == FD_REPAIR_PING_DE_SZ );
  FD_TEST( fd_repair_ping_ser         ( &other_pk, &tok, sig_o, unk_ping ) == FD_REPAIR_PING_DE_SZ );
  FD_TEST( fd_repair_ping_ser         ( &self_pk,  &tok, sig_p, slf_ping ) == FD_REPAIR_PING_DE_SZ );
  fd_memcpy( bad_tag, ping, FD_REPAIR_PING_DE_SZ );
  FD_STORE( uint, bad_tag, 1U );
  fd_memcpy( bad_sig, ping, FD_REPAIR_PING_DE_SZ );
  bad_sig[ 90 ] ^= 1U;

  /* Reject malformed, unknown/self, address/port mismatch, and unprobed even at small boot clock (now=2000 < 500ms)! */
  FD_TEST( fd_repair_strat_validate_ping( strat, NULL,     132UL, ip, port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX        );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping,     131UL, ip, port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX        );
  FD_TEST( fd_repair_strat_validate_ping( strat, bad_tag,  132UL, ip, port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX        );
  FD_TEST( fd_repair_strat_validate_ping( strat, unk_ping, 132UL, ip, port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_UNKNOWN_PEER_IDX     );
  FD_TEST( fd_repair_strat_validate_ping( strat, slf_ping, 132UL, ip, port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_UNKNOWN_PEER_IDX     );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping,     132UL, pub_ip( 16, 9 ), port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_ADDRESS_MISMATCH_IDX );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping,     132UL, ip, port_h, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_ADDRESS_MISMATCH_IDX );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping,     132UL, ip, port_n, 2000L, 1, sha, NULL ) == FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX      );

  /* Arm via pick at tx_t = 5000L: >500ms rejected as UNSOLICITED. */
  fd_repair_strat_peer_t * picked = fd_repair_strat_pick( strat, 5000L, 0, ULONG_MAX );
  FD_TEST( picked != NULL );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping, 132UL, ip, port_n, 5000L + FD_REPAIR_STRAT_PING_TTL_NS + 1L, 1, sha, NULL )
           == FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX );

  /* Re-arm: sign_available==0 returns SIGN_UNAVAILABLE without burning the 1-verify budget. */
  fd_repair_strat_arm_ping( picked, 10000L );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping, 132UL, ip, port_n, 11000L, 0, sha, NULL )
           == FD_METRICS_ENUM_PING_REJECT_REASON_V_SIGN_UNAVAILABLE_IDX );

  /* Bad signature burns the 1-verify budget -> immediate follow-up ping is dropped UNSOLICITED! */
  FD_TEST( fd_repair_strat_validate_ping( strat, bad_sig, 132UL, ip, port_n, 11000L, 1, sha, NULL )
           == FD_METRICS_ENUM_PING_REJECT_REASON_V_SIGNATURE_FAILED_IDX );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping, 132UL, ip, port_n, 11001L, 1, sha, NULL )
           == FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX );

  /* Re-arm: valid PING accepted at boundary (tx_t + 500ms), then 2nd replay rejected UNSOLICITED! */
  fd_repair_strat_arm_ping( picked, 20000L );
  fd_hash_t out_tok;
  FD_TEST( fd_repair_strat_validate_ping( strat, ping, 132UL, ip, port_n, 20000L + FD_REPAIR_STRAT_PING_TTL_NS, 1, sha, &out_tok )
           == FD_REPAIR_STRAT_PING_OK );
  FD_TEST( fd_hash_eq( &out_tok, &tok ) );
  FD_TEST( fd_repair_strat_validate_ping( strat, ping, 132UL, ip, port_n, 20001L, 1, sha, NULL )
           == FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX );

  /* Re-arm: valid BLOCK_ID_PING also accepted once. */
  fd_repair_strat_arm_ping( picked, 30000L );
  fd_memset( &out_tok, 0, sizeof(out_tok) );
  FD_TEST( fd_repair_strat_validate_ping( strat, bid_ping, 132UL, ip, port_n, 35000L, 1, sha, &out_tok )
           == FD_REPAIR_STRAT_PING_OK );
  FD_TEST( fd_hash_eq( &out_tok, &tok ) );
  fd_repair_strat_request_failed( strat, &peer_pk, 0L );

  check_invariants( strat );
  close_strat( strat );
  fd_sha512_delete( fd_sha512_leave( sha ) );
}

static void
test_pick_hint_find_peer_and_epoch_gen( void ) {
  fd_pubkey_t self = mk_pk( 1100UL );
  fd_pubkey_t s1   = mk_pk( 1101UL );
  fd_pubkey_t s2   = mk_pk( 1102UL );
  fd_pubkey_t s3   = mk_pk( 1103UL );
  fd_pubkey_t u1   = mk_pk( 1104UL );
  fd_pubkey_t unk  = mk_pk( 1105UL );

  FD_TEST( fd_repair_strat_epoch_gen( NULL ) == 0U );
  FD_TEST( fd_repair_strat_find_peer( NULL, &s1 ) == UINT_MAX );
  FD_TEST( !fd_repair_strat_pick_hint( NULL, 1000L, 0U, NULL ) );

  fd_repair_strat_t * strat = open_strat( 16UL, 61UL, &self, 0 );
  FD_TEST( fd_repair_strat_epoch_gen( strat ) == 0U );
  FD_TEST( fd_repair_strat_find_peer( strat, NULL  ) == UINT_MAX );
  FD_TEST( fd_repair_strat_find_peer( strat, &self ) == UINT_MAX );
  FD_TEST( fd_repair_strat_find_peer( strat, &unk  ) == UINT_MAX );

  /* Epoch 1: self at rank 0, s1 at rank 1, s2 at rank 2, s3 at rank 3. */
  fd_stake_weight_t ws1[ 4 ] = {
    { .key = self, .stake = 900UL },
    { .key = s1,   .stake = 700UL },
    { .key = s2,   .stake = 500UL },
    { .key = s3,   .stake = 300UL },
  };
  fd_repair_strat_epoch_advanced( strat, ws1, 4UL );
  FD_TEST( fd_repair_strat_epoch_gen( strat ) == 1U );
  FD_TEST( strat->self_staked_slot == 0U );

  /* Staked peers with no ContactInfo are inactive: find_peer == UINT_MAX, pick_hint == NULL. */
  FD_TEST( fd_repair_strat_find_peer( strat, &self ) == UINT_MAX );
  FD_TEST( fd_repair_strat_find_peer( strat, &s1   ) == UINT_MAX );
  uint out_slot = 0xCAFEU;
  FD_TEST( !fd_repair_strat_pick_hint( strat, 1000L, 0U,       &out_slot ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, 1000L, 1U,       &out_slot ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, 1000L, 15U,      &out_slot ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, 1000L, 16U,      &out_slot ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, 1000L, UINT_MAX, &out_slot ) );
  FD_TEST( out_slot == 0xCAFEU );

  /* Activate s1 (ver 100), s2 (ver 200), u1 (ver 100); leave s3 without ContactInfo. */
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s1, pub_ip( 17, 1 ), net_port( 8701 ), 100U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s2, pub_ip( 17, 2 ), net_port( 8702 ), 200U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &u1, pub_ip( 17, 3 ), net_port( 8703 ), 100U ) );

  uint s1_slot = fd_repair_strat_find_peer( strat, &s1 );
  uint s2_slot = fd_repair_strat_find_peer( strat, &s2 );
  uint u1_slot = fd_repair_strat_find_peer( strat, &u1 );
  FD_TEST( s1_slot == 1U );
  FD_TEST( s2_slot == 2U );
  FD_TEST( u1_slot >= strat->staked_cnt && u1_slot < strat->peer_max );
  FD_TEST( fd_repair_strat_find_peer( strat, &s3 ) == UINT_MAX );

  /* Eligible pick_hint commits out_cnt++, arms 500ms ping_ts, sets *opt_peer_slot, leaves pick_cnt/cursors intact. */
  ulong saved_pick_cnt = strat->pick_cnt;
  ulong saved_cursor[ FD_REPAIR_STRAT_BUCKET_CNT ];
  fd_memcpy( saved_cursor, strat->cursor, sizeof(saved_cursor) );

  long t0 = 5000000000L;
  fd_repair_strat_peer_t const * hp = fd_repair_strat_pick_hint( strat, t0, s1_slot, &out_slot );
  FD_TEST( hp == &strat->cur.peers[ s1_slot ] );
  FD_TEST( out_slot == s1_slot );
  FD_TEST( hp->out_cnt == 1U );
  FD_TEST( hp->ping_ts == t0 );
  FD_TEST( hp->ping_armed == 1U && hp->ping_probed == 1U );
  FD_TEST( strat->pick_cnt == saved_pick_cnt );
  FD_TEST( !memcmp( strat->cursor, saved_cursor, sizeof(saved_cursor) ) );
  check_invariants( strat );

  /* Unstaked pick_hint with NULL opt_peer_slot commits and unlinks from idle LRU cleanly. */
  fd_repair_strat_peer_t const * up = fd_repair_strat_pick_hint( strat, t0 + 10L, u1_slot, NULL );
  FD_TEST( up == &strat->cur.peers[ u1_slot ] );
  FD_TEST( up->out_cnt == 1U && up->ping_ts == t0 + 10L && up->lru_kind == 0U );
  check_invariants( strat );
  fd_repair_strat_request_done( strat, &u1, 12L*1000000L, 0 );
  check_invariants( strat );

  /* INFLIGHT_MAX rejection: fill s1 to cap (currently out_cnt == 1 -> 64), then 65th fails with zero mutation. */
  for( uint i=1U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    FD_TEST( fd_repair_strat_pick_hint( strat, t0 + (long)i, s1_slot, &out_slot ) == hp );
    FD_TEST( out_slot == s1_slot );
  }
  FD_TEST( hp->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );
  long last_ping_ts = hp->ping_ts;
  out_slot = 0xBEEFU;
  FD_TEST( !fd_repair_strat_pick_hint( strat, t0 + 999L, s1_slot, &out_slot ) );
  FD_TEST( out_slot == 0xBEEFU );
  FD_TEST( hp->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );
  FD_TEST( hp->ping_ts == last_ping_ts );
  check_invariants( strat );

  /* Settling 1 request allows pick_hint again. */
  fd_repair_strat_request_done( strat, &s1, 15L*1000000L, 0 );
  FD_TEST( fd_repair_strat_pick_hint( strat, t0 + 1000L, s1_slot, &out_slot ) == hp );
  FD_TEST( hp->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX && hp->ping_ts == t0 + 1000L );
  for( uint i=0U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    fd_repair_strat_request_failed( strat, &s1, 0L );
  }
  FD_TEST( hp->out_cnt == 0U );

  /* Banned peer rejection: mutates nothing while now < ban_ts, succeeds at now == ban_ts. */
  long ban_ts = fd_repair_strat_ban_until( t0 + 2000L );
  FD_TEST( fd_repair_strat_request_failed( strat, &s1, ban_ts ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  last_ping_ts = hp->ping_ts;
  out_slot = 0x1234U;
  FD_TEST( !fd_repair_strat_pick_hint( strat, ban_ts - 1L, s1_slot, &out_slot ) );
  FD_TEST( out_slot == 0x1234U && hp->out_cnt == 0U && hp->ping_ts == last_ping_ts );
  FD_TEST( fd_repair_strat_pick_hint( strat, ban_ts, s1_slot, &out_slot ) == hp );
  FD_TEST( out_slot == s1_slot && hp->out_cnt == 1U && hp->ping_ts == ban_ts );
  fd_repair_strat_request_failed( strat, &s1, 0L );

  /* Stale shred_version rejection: set_shred_version deactivates s2 (ver 200); defensive guard also rejects in-place mismatch. */
  fd_repair_strat_set_shred_version( strat, 100U );
  FD_TEST( fd_repair_strat_find_peer( strat, &s2 ) == UINT_MAX );
  out_slot = 0x5678U;
  FD_TEST( !fd_repair_strat_pick_hint( strat, ban_ts + 1L, s2_slot, &out_slot ) );
  FD_TEST( out_slot == 0x5678U );

  strat->cur.peers[ s1_slot ].shred_version = 999U;
  FD_TEST( fd_repair_strat_find_peer( strat, &s1 ) == UINT_MAX );
  FD_TEST( !fd_repair_strat_pick_hint( strat, ban_ts + 2L, s1_slot, &out_slot ) );
  FD_TEST( out_slot == 0x5678U && hp->out_cnt == 0U );
  strat->cur.peers[ s1_slot ].shred_version = 100U;
  FD_TEST( fd_repair_strat_find_peer( strat, &s1 ) == s1_slot );

  /* Epoch 2 rotation increments epoch_gen and remaps s1/u1 slots; survives leave/join. */
  fd_stake_weight_t ws2[ 2 ] = {
    { .key = u1, .stake = 800UL },
    { .key = s1, .stake = 600UL },
  };
  fd_repair_strat_epoch_advanced( strat, ws2, 2UL );
  FD_TEST( fd_repair_strat_epoch_gen( strat ) == 2U );
  FD_TEST( fd_repair_strat_find_peer( strat, &u1 ) == 0U );
  FD_TEST( fd_repair_strat_find_peer( strat, &s1 ) == 1U );

  void * sh = fd_repair_strat_leave( strat );
  strat = fd_repair_strat_join( sh );
  FD_TEST( strat != NULL );
  FD_TEST( fd_repair_strat_epoch_gen( strat ) == 2U );
  FD_TEST( fd_repair_strat_find_peer( strat, &u1 ) == 0U );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_all_peers_banned_liveness_fallback( void ) {
  FD_TEST( FD_REPAIR_STRAT_INFLIGHT_MAX == 64U );

  fd_pubkey_t self = mk_pk( 1200UL );
  fd_pubkey_t s0   = mk_pk( 1201UL );
  fd_pubkey_t s1   = mk_pk( 1202UL );
  fd_pubkey_t s2   = mk_pk( 1203UL );
  fd_pubkey_t u0   = mk_pk( 1204UL );
  fd_repair_strat_t * strat = open_strat( 16UL, 71UL, &self, 0 );

  fd_stake_weight_t ws[ 3 ] = {
    { .key = s0, .stake = 300UL },
    { .key = s1, .stake = 200UL },
    { .key = s2, .stake = 100UL },
  };
  fd_repair_strat_epoch_advanced( strat, ws, 3UL );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s0, pub_ip( 18, 1 ), net_port( 8701 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s1, pub_ip( 18, 2 ), net_port( 8702 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &s2, pub_ip( 18, 3 ), net_port( 8703 ), 1U ) );
  FD_TEST( fd_repair_strat_contact_info_set( strat, &u0, pub_ip( 18, 4 ), net_port( 8704 ), 1U ) );

  uint s0_slot = fd_repair_strat_find_peer( strat, &s0 );
  uint s1_slot = fd_repair_strat_find_peer( strat, &s1 );
  uint s2_slot = fd_repair_strat_find_peer( strat, &s2 );
  uint u0_slot = fd_repair_strat_find_peer( strat, &u0 );

  long t0 = 10L * 1000000000L;

  /* Ban all 3 staked peers:
     - s0: BAD_PROOF until t0 + 2s (earliest expiry, but BAD_PROOF!)
     - s1: STREAK    until t0 + 8s
     - s2: BY_ID     until t0 + 5s (earliest non-BAD_PROOF!) */
  FD_TEST( fd_repair_strat_request_failed( strat, &s0, t0 + 2L*1000000000L ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  for( uint i=0U; i<FD_REPAIR_STRAT_EXPIRED_MAX - 1U; i++ ) {
    FD_TEST( fd_repair_strat_request_expired( strat, &s1, t0 + 8L*1000000000L, 0 ) == FD_REPAIR_STRAT_BAN_NONE );
  }
  FD_TEST( fd_repair_strat_request_expired( strat, &s1, t0 + 8L*1000000000L, 0 ) == FD_REPAIR_STRAT_BAN_STREAK );
  for( uint i=0U; i<FD_REPAIR_STRAT_BYID_MAX - 1U; i++ ) {
    FD_TEST( fd_repair_strat_request_expired( strat, &s2, t0 + 5L*1000000000L, 1 ) == FD_REPAIR_STRAT_BAN_NONE );
  }
  FD_TEST( fd_repair_strat_request_expired( strat, &s2, t0 + 5L*1000000000L, 1 ) == FD_REPAIR_STRAT_BAN_BY_ID );

  /* 1. u0 is unbanned: PICK_FIRST & PICK_HEDGE (even with avoid==u0) strictly prefer unbanned u0. */
  fd_repair_strat_peer_t * p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t0, ULONG_MAX, 0UL );
  FD_TEST( p == &strat->cur.peers[ u0_slot ] );
  fd_repair_strat_request_failed( strat, &u0, 0L );

  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_HEDGE, t0, (ulong)u0_slot, 0UL );
  FD_TEST( p == &strat->cur.peers[ u0_slot ] );
  fd_repair_strat_request_failed( strat, &u0, 0L );

  /* Staked-only modes have zero unbanned staked peers: fall back to earliest non-BAD_PROOF staked (s2), never u0! */
  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_STAKED_HEDGE, t0, ULONG_MAX, 0UL );
  FD_TEST( p == &strat->cur.peers[ s2_slot ] );
  fd_repair_strat_request_failed( strat, &s2, 0L );

  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, t0, ULONG_MAX, 123UL );
  FD_TEST( p == &strat->cur.peers[ s2_slot ] );
  fd_repair_strat_request_failed( strat, &s2, 0L );

  /* 2. Ban u0 with BAD_PROOF until t0 + 1s (earliest overall, but BAD_PROOF):
        non-BAD_PROOF s2 (t0+5s) strictly beats BAD_PROOF u0 (t0+1s) and s0 (t0+2s) and later s1 (t0+8s). */
  FD_TEST( fd_repair_strat_request_failed( strat, &u0, t0 + 1L*1000000000L ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );

  /* pick_hint MUST still reject every banned peer even when all peers are banned. */
  FD_TEST( !fd_repair_strat_pick_hint( strat, t0, s0_slot, NULL ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, t0, s1_slot, NULL ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, t0, s2_slot, NULL ) );
  FD_TEST( !fd_repair_strat_pick_hint( strat, t0, u0_slot, NULL ) );

  /* pick_leader_hint bypasses BAN_STREAK (s1) and BAN_BY_ID (s2) without clearing ban_ts,
     while still rejecting BAD_PROOF (s0, u0), INFLIGHT_MAX, and out-of-range slots. */
  FD_TEST( !fd_repair_strat_pick_leader_hint( strat, t0, s0_slot, NULL ) );
  FD_TEST( !fd_repair_strat_pick_leader_hint( strat, t0, u0_slot, NULL ) );
  FD_TEST( !fd_repair_strat_pick_leader_hint( strat, t0, UINT_MAX, NULL ) );

  uint picked_slot = UINT_MAX;
  long s1_ban_pre  = strat->cur.peers[ s1_slot ].ban_ts;
  fd_repair_strat_peer_t const * lp = fd_repair_strat_pick_leader_hint( strat, t0, s1_slot, &picked_slot );
  FD_TEST( lp == &strat->cur.peers[ s1_slot ] );
  FD_TEST( picked_slot == s1_slot );
  FD_TEST( strat->cur.peers[ s1_slot ].ban_ts == s1_ban_pre );
  fd_repair_strat_request_failed( strat, &s1, 0L );

  long s2_ban_pre = strat->cur.peers[ s2_slot ].ban_ts;
  lp = fd_repair_strat_pick_leader_hint( strat, t0, s2_slot, &picked_slot );
  FD_TEST( lp == &strat->cur.peers[ s2_slot ] );
  FD_TEST( picked_slot == s2_slot );
  FD_TEST( strat->cur.peers[ s2_slot ].ban_ts == s2_ban_pre );
  fd_repair_strat_request_failed( strat, &s2, 0L );

  strat->cur.peers[ s1_slot ].out_cnt = FD_REPAIR_STRAT_INFLIGHT_MAX;
  FD_TEST( !fd_repair_strat_pick_leader_hint( strat, t0, s1_slot, NULL ) );
  strat->cur.peers[ s1_slot ].out_cnt = 0U;

  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t0, ULONG_MAX, 0UL );
  FD_TEST( p == &strat->cur.peers[ s2_slot ] );
  fd_repair_strat_request_failed( strat, &s2, 0L );

  /* With avoid==s2, hedge picks the other non-BAD_PROOF peer s1 rather than BAD_PROOF u0/s0. */
  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_HEDGE, t0, (ulong)s2_slot, 0UL );
  FD_TEST( p == &strat->cur.peers[ s1_slot ] );
  fd_repair_strat_request_failed( strat, &s1, 0L );

  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, t0, (ulong)s2_slot, 55UL );
  FD_TEST( p == &strat->cur.peers[ s1_slot ] );
  fd_repair_strat_request_failed( strat, &s1, 0L );

  /* 3. Saturate non-BAD_PROOF peers s2 and s1 to INFLIGHT_MAX -> falls back to earliest BAD_PROOF (u0 for FIRST, s0 for ESCAPE). */
  for( uint i=0U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    FD_TEST( fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t0, ULONG_MAX, 0UL ) == &strat->cur.peers[ s2_slot ] );
  }
  for( uint i=0U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    FD_TEST( fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t0, ULONG_MAX, 0UL ) == &strat->cur.peers[ s1_slot ] );
  }
  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t0, ULONG_MAX, 0UL );
  FD_TEST( p == &strat->cur.peers[ u0_slot ] );
  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, t0, ULONG_MAX, 99UL );
  FD_TEST( p == &strat->cur.peers[ s0_slot ] );

  /* 4. Saturate remaining peers u0 and s0 to INFLIGHT_MAX -> ALL modes return NULL! */
  for( uint i=1U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    FD_TEST( fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t0, ULONG_MAX, 0UL ) == &strat->cur.peers[ u0_slot ] );
  }
  for( uint i=1U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    FD_TEST( fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, t0, ULONG_MAX, 99UL ) == &strat->cur.peers[ s0_slot ] );
  }
  FD_TEST( !fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST,        t0, ULONG_MAX, 0UL ) );
  FD_TEST( !fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_HEDGE,        t0, ULONG_MAX, 0UL ) );
  FD_TEST( !fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_STAKED_HEDGE, t0, ULONG_MAX, 0UL ) );
  FD_TEST( !fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE,       t0, ULONG_MAX, 0UL ) );

  /* Drain all in-flight slots cleanly. */
  for( uint i=0U; i<FD_REPAIR_STRAT_INFLIGHT_MAX; i++ ) {
    fd_repair_strat_request_failed( strat, &s0, 0L );
    fd_repair_strat_request_failed( strat, &s1, 0L );
    fd_repair_strat_request_failed( strat, &s2, 0L );
    fd_repair_strat_request_failed( strat, &u0, 0L );
  }

  /* 5. BAD_PROOF expiry hygiene: at t1 = t0 + 3s, s0's BAD_PROOF (t0+2s) has expired.
        Applying a fresh STREAK ban to s0 until t0+15s must NOT inherit BAD_PROOF status,
        so s0 (non-BAD_PROOF, t0+15s) strictly beats s1/s2/u0 once they are BAD_PROOF banned! */
  long t1 = t0 + 3L*1000000000L;
  FD_TEST( fd_repair_strat_request_failed( strat, &u0, t0 + 10L*1000000000L ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  FD_TEST( fd_repair_strat_request_failed( strat, &s1, t0 + 11L*1000000000L ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  FD_TEST( fd_repair_strat_request_failed( strat, &s2, t0 + 12L*1000000000L ) == FD_REPAIR_STRAT_BAN_BAD_PROOF );
  for( uint i=0U; i<FD_REPAIR_STRAT_EXPIRED_MAX - 1U; i++ ) {
    FD_TEST( fd_repair_strat_request_expired( strat, &s0, t0 + 15L*1000000000L, 0 ) == FD_REPAIR_STRAT_BAN_NONE );
  }
  FD_TEST( fd_repair_strat_request_expired( strat, &s0, t0 + 15L*1000000000L, 0 ) == FD_REPAIR_STRAT_BAN_STREAK );

  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_FIRST, t1, ULONG_MAX, 0UL );
  FD_TEST( p == &strat->cur.peers[ s0_slot ] );
  fd_repair_strat_request_failed( strat, &s0, 0L );

  p = fd_repair_strat_pick_mode( strat, FD_REPAIR_STRAT_PICK_ESCAPE, t1, ULONG_MAX, 7UL );
  FD_TEST( p == &strat->cur.peers[ s0_slot ] );
  fd_repair_strat_request_failed( strat, &s0, 0L );

  check_invariants( strat );
  close_strat( strat );
}

static void
test_randomized_stress( void ) {
  fd_rng_t _rng[ 1 ];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0xCAFEBABEU, 0UL ) );

  fd_pubkey_t univ[ 64 ];
  for( ulong i=0UL; i<64UL; i++ ) univ[ i ] = mk_pk( 2000UL + i );

  fd_pubkey_t self = mk_pk( 1999UL );
  fd_repair_strat_t * strat = open_strat( 24UL, 77UL, &self, 0 );

  int const modes[ 4 ] = {
    FD_REPAIR_STRAT_PICK_FIRST,
    FD_REPAIR_STRAT_PICK_HEDGE,
    FD_REPAIR_STRAT_PICK_STAKED_HEDGE,
    FD_REPAIR_STRAT_PICK_ESCAPE,
  };
  long now = 1000000000L;

  for( ulong step=0UL; step<5000UL; step++ ) {
    now += (long)( fd_rng_ulong_roll( rng, 40000000UL ) + 100000UL );
    ulong op = fd_rng_ulong_roll( rng, 12UL );
    ulong id = fd_rng_ulong_roll( rng, 64UL );

    if( op <= 2UL ) {
      ushort ver = fd_rng_ulong_roll( rng, 4UL ) ? 100U : 200U;
      fd_repair_strat_contact_info_set( strat, &univ[ id ], pub_ip( (uchar)(step & 3U), (uchar)(id + 1UL) ),
                                        net_port( (ushort)(8000U + (step & 15U)) ), ver );
    } else if( op == 3UL ) {
      fd_repair_strat_contact_info_removed( strat, &univ[ id ] );
    } else if( op == 4UL ) {
      fd_stake_weight_t ws[ 32 ];
      ulong cnt = fd_rng_ulong_roll( rng, 33UL );
      for( ulong j=0UL; j<cnt; j++ ) {
        ws[ j ] = (fd_stake_weight_t){
          .key   = univ[ fd_rng_ulong_roll( rng, 64UL ) ],
          .stake = fd_rng_ulong_roll( rng, 50000UL ),
        };
      }
      fd_repair_strat_epoch_advanced( strat, ws, cnt );
      FD_TEST( fd_repair_strat_epoch_gen( strat ) == (uint)strat->epoch_cnt );
      for( ulong s=0UL; s<strat->peer_max; s++ ) {
        ulong rm = fd_repair_strat_slot_remap( strat, s );
        FD_TEST( rm == ULONG_MAX || rm < strat->peer_max );
      }
    } else if( op == 5UL || op == 6UL || op == 7UL ) {
      if( op == 7UL && ( step & 1UL ) ) {
        uint hint_slot = fd_repair_strat_find_peer( strat, &univ[ id ] );
        uint picked    = UINT_MAX;
        fd_repair_strat_peer_t const * hp = fd_repair_strat_pick_hint( strat, now, hint_slot, &picked );
        if( hp ) {
          FD_TEST( picked == hint_slot && hp == &strat->cur.peers[ hint_slot ] );
          FD_TEST( hp->in_use && hp->ip4 && hp->ban_ts <= now && hp->out_cnt <= FD_REPAIR_STRAT_INFLIGHT_MAX );
        }
      } else {
        int   mode   = modes[ fd_rng_ulong_roll( rng, 4UL ) ];
        int   staked = ( mode == FD_REPAIR_STRAT_PICK_STAKED_HEDGE || mode == FD_REPAIR_STRAT_PICK_ESCAPE );
        ulong end    = staked ? strat->staked_cnt : strat->peer_max;
        ulong avoid  = fd_rng_ulong_roll( rng, 2UL ) ? fd_rng_ulong_roll( rng, strat->peer_max ) : ULONG_MAX;
        fd_repair_strat_peer_t * p = fd_repair_strat_pick_mode( strat, mode, now, avoid, fd_rng_ulong( rng ) );
        if( p ) {
          ulong slot = fd_repair_strat_peer_slot( strat, p );
          FD_TEST( p->in_use && p->ip4 && p->out_cnt <= FD_REPAIR_STRAT_INFLIGHT_MAX );
          if( staked ) FD_TEST( slot < strat->staked_cnt );
          if( p->ban_ts > now ) {
            /* Banned fallback is ONLY allowed when zero unbanned eligible peers existed. */
            for( ulong k=0UL; k<end; k++ ) {
              if( k == slot ) continue;
              fd_repair_strat_peer_t const * q = &strat->cur.peers[ k ];
              FD_TEST( !q->in_use || !q->ip4 || q->out_cnt >= FD_REPAIR_STRAT_INFLIGHT_MAX || q->ban_ts > now );
            }
          }
        } else {
          /* NULL is ONLY allowed when zero eligible peers (banned or unbanned) existed. */
          for( ulong k=0UL; k<end; k++ ) {
            fd_repair_strat_peer_t const * q = &strat->cur.peers[ k ];
            FD_TEST( !q->in_use || !q->ip4 || q->out_cnt >= FD_REPAIR_STRAT_INFLIGHT_MAX );
          }
        }
      }
    } else if( op == 8UL || op == 9UL ) {
      ulong slot = fd_rng_ulong_roll( rng, strat->peer_max );
      fd_repair_strat_peer_t * p = &strat->cur.peers[ slot ];
      if( p->in_use && p->out_cnt > 0U ) {
        ulong settle = fd_rng_ulong_roll( rng, 4UL );
        if( settle == 0UL ) {
          long rtt = (long)fd_rng_ulong_roll( rng, 250000000UL ) - 10000000L;
          fd_repair_strat_request_done( strat, &p->id_key, rtt, (int)( step & 1UL ) );
        } else if( settle == 1UL ) {
          fd_repair_strat_request_expired( strat, &p->id_key, fd_repair_strat_ban_until( now ), (int)( step & 1UL ) );
        } else if( settle == 2UL ) {
          fd_repair_strat_request_failed( strat, &p->id_key, fd_repair_strat_ban_until( now ) );
        } else {
          fd_repair_strat_request_failed( strat, &p->id_key, 0L );
        }
      }
    } else if( op == 10UL ) {
      long disp = (long)fd_rng_ulong_roll( rng, 300000000UL ) - 5000000L;
      fd_repair_strat_turbine_done( strat, &univ[ id ], disp );
      long eager = fd_repair_strat_eager_ns( strat, &univ[ id ] );
      FD_TEST( eager >= FD_REPAIR_STRAT_EAGER_MIN_NS && eager <= FD_REPAIR_STRAT_EAGER_MAX_NS );
    } else {
      (void)fd_repair_strat_ping_pop( strat, now );
    }

    if( step == 800UL ) {
      fd_repair_strat_set_shred_version( strat, 100U );
    }
    if( step == 1600UL || step == 3200UL ) {
      fd_repair_strat_set_identity( strat, &univ[ id ] );
      fd_repair_strat_rewarm_pings( strat );
    }

    if( !( step & 7UL ) ) check_invariants( strat );
  }

  check_invariants( strat );
  close_strat( strat );
  fd_rng_delete( fd_rng_leave( rng ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_lifecycle_and_full_footprint();
  test_buckets_jitter_and_inflight_cap();
  test_shifting_cursor_load_balancing_and_explore();
  test_pick_escape_stake_weighting_and_fallback();
  test_turbine_dispersion_isolation();
  test_epoch_rotation_sort_and_slot_remap();
  test_gossip_filtering_and_shred_version_pruning();
  test_unstaked_lru_eviction();
  test_self_exclusion_keyswitch_and_ping_rewarm();
  test_ban_policies_and_backward_clock_guard();
  test_ping_anti_dos_500ms_one_verify();
  test_pick_hint_find_peer_and_epoch_gen();
  test_all_peers_banned_liveness_fallback();
  test_randomized_stress();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
