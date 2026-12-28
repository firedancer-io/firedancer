#include "fd_wheel.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

FD_STATIC_ASSERT( FD_WHEEL_SHIFT( 0 ) == 11, wheel );
FD_STATIC_ASSERT( FD_WHEEL_SHIFT( 1 ) == 15, wheel );
FD_STATIC_ASSERT( FD_WHEEL_SHIFT( 2 ) == 19, wheel );
FD_STATIC_ASSERT( FD_WHEEL_SHIFT( 3 ) == 23, wheel );

FD_STATIC_ASSERT( FD_WHEEL_BUCKET( 0 ) ==    2048L, wheel );
FD_STATIC_ASSERT( FD_WHEEL_BUCKET( 1 ) ==   32768L, wheel );
FD_STATIC_ASSERT( FD_WHEEL_BUCKET( 2 ) ==  524288L, wheel );
FD_STATIC_ASSERT( FD_WHEEL_BUCKET( 3 ) == 8388608L, wheel );

FD_STATIC_ASSERT( FD_WHEEL_RANGE( 0 ) ==    1048576L, wheel );
FD_STATIC_ASSERT( FD_WHEEL_RANGE( 1 ) ==   16777216L, wheel );
FD_STATIC_ASSERT( FD_WHEEL_RANGE( 2 ) ==  268435456L, wheel );
FD_STATIC_ASSERT( FD_WHEEL_RANGE( 3 ) == 4294967296L, wheel );

FD_STATIC_ASSERT( alignof(fd_wheel_timer_t) == 16UL, layout );
FD_STATIC_ASSERT( sizeof(fd_wheel_timer_t)  == 16UL, layout );

#define TEST_POOL_CNT 64U

static fd_wheel_t       wheel[1];
static fd_wheel_timer_t pool[ TEST_POOL_CNT ];

static void
insert_timer( uint idx,
              long deadline ) {
  FD_TEST( idx<TEST_POOL_CNT );
  pool[ idx ].prev     = 0x11111111U;
  pool[ idx ].next     = 0x22222222U;
  pool[ idx ].deadline = deadline;
  pool[ idx ].level    = 0x3U;
  fd_wheel_insert( wheel, &pool[ idx ] );
}

static void
assert_singleton_bucket( uint idx ) {
  fd_wheel_timer_t const * timer = &pool[ idx ];
  FD_TEST( timer->level<FD_WHEEL_LEVEL_CNT );
  uint slot = FD_WHEEL_SLOT( timer->level, timer->deadline );
  FD_TEST( wheel->map[ timer->level ][ slot ]==idx );
  FD_TEST( (wheel->non_empty[ timer->level ][ slot>>6 ] >> (slot & 63U)) & 1UL );
  FD_TEST( timer->prev==FD_WHEEL_IDX_NULL );
  FD_TEST( timer->next==FD_WHEEL_IDX_NULL );
}

static void
new_wheel( long now ) {
  fd_memset( pool, 0, sizeof(pool) );
  FD_TEST( fd_wheel_new( wheel, pool, now )==wheel );
}

static void
assert_empty_map( fd_wheel_t const * w ) {
  FD_TEST( fd_wheel_is_empty( w ) );
  FD_TEST( fd_wheel_cnt( w )==0UL );
  FD_TEST( fd_wheel_next_deadline( w )==LONG_MAX );
  for( uint lvl=0U; lvl<FD_WHEEL_LEVEL_CNT; lvl++ ) {
    for( uint slot=0U; slot<FD_WHEEL_BUCKET_CNT; slot++ ) {
      FD_TEST( w->map[ lvl ][ slot ]==FD_WHEEL_IDX_NULL );
    }
    for( uint wd=0U; wd<FD_WHEEL_BITMAP_WORDS; wd++ ) {
      FD_TEST( w->non_empty[ lvl ][ wd ]==0UL );
    }
  }
}

FD_UNIT_TEST( lifecycle ) {
  long now  = 123456789L;
  long base = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );
  new_wheel( now );

  FD_TEST( wheel->pool==pool );
  FD_TEST( wheel->base==base );
  FD_TEST( fd_wheel_range()==FD_WHEEL_RANGE( FD_WHEEL_LEVEL_CNT-1 ) );
  assert_empty_map( wheel );

  long top_base = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( FD_WHEEL_LEVEL_CNT-1 ) );
  FD_TEST( !fd_wheel_insert_is_safe( wheel, base-1L ) );
  FD_TEST(  fd_wheel_insert_is_safe( wheel, base ) );
  FD_TEST(  fd_wheel_insert_is_safe( wheel, top_base+fd_wheel_range()-1L ) );
  FD_TEST( !fd_wheel_insert_is_safe( wheel, top_base+fd_wheel_range() ) );
  FD_TEST( !fd_wheel_insert_is_safe( wheel, LONG_MAX ) );
  FD_TEST( !fd_wheel_insert_is_safe( wheel, LONG_MIN ) );

  FD_TEST( fd_wheel_delete( wheel )==wheel );
  FD_TEST( wheel->pool==NULL );
  FD_TEST( wheel->base==LONG_MAX );
  FD_TEST( !fd_wheel_insert_is_safe( wheel, LONG_MAX-1L ) );
  FD_TEST(  fd_wheel_insert_is_safe( wheel, LONG_MAX ) );
}

FD_UNIT_TEST( insert_levels ) {
  new_wheel( 987654321L );
  long base = wheel->base;
  long b0 = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( 0 ) );
  long b1 = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( 1 ) );
  long b2 = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( 2 ) );
  long b3 = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( 3 ) );

  struct {
    long deadline;
    uint level;
  } cases[] = {
    { base,                         0U },
    { base + 1L,                    0U },
    { base + FD_WHEEL_BUCKET(0)-1L, 0U },
    { base + FD_WHEEL_BUCKET(0),    0U },
    { b0   + FD_WHEEL_RANGE (0)-1L, 0U },
    { b0   + FD_WHEEL_RANGE (0),    1U },
    { b1   + FD_WHEEL_RANGE (1)-1L, 1U },
    { b1   + FD_WHEEL_RANGE (1),    2U },
    { b2   + FD_WHEEL_RANGE (2)-1L, 2U },
    { b2   + FD_WHEEL_RANGE (2),    3U },
    { b3   + FD_WHEEL_RANGE (3)-1L, 3U }
  };

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    new_wheel( 987654321L );
    long deadline = cases[ i ].deadline;
    uint level    = cases[ i ].level;
    uint slot     = FD_WHEEL_SLOT( level, deadline );

    insert_timer( 0U, deadline );

    FD_TEST( pool[ 0 ].deadline==deadline );
    FD_TEST( pool[ 0 ].level==level );
    FD_TEST( wheel->map[ level ][ slot ]==0U );
    FD_TEST( fd_wheel_cnt( wheel )==1UL );
    assert_singleton_bucket( 0U );
  }
}

FD_UNIT_TEST( insert_clamps ) {
  new_wheel( 7777777L );
  long base     = wheel->base;
  long top_base = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( FD_WHEEL_LEVEL_CNT-1 ) );
  long max_dead = top_base + fd_wheel_range() - 1L;

  struct {
    uint idx;
    long deadline;
    long clamped;
    uint level;
  } cases[] = {
    { 0U, LONG_MIN,                   base,     0U },
    { 1U, base-1234L,                 base,     0U },
    { 2U, top_base+fd_wheel_range(),  max_dead, FD_WHEEL_LEVEL_CNT-1U },
    { 3U, LONG_MAX,                   max_dead, FD_WHEEL_LEVEL_CNT-1U }
  };

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    new_wheel( 7777777L );
    insert_timer( cases[ i ].idx, cases[ i ].deadline );
    FD_TEST( pool[ cases[ i ].idx ].deadline==cases[ i ].clamped );
    FD_TEST( pool[ cases[ i ].idx ].level==cases[ i ].level );
    assert_singleton_bucket( cases[ i ].idx );
    /* Clamped top-level timer must not wrap onto the current slot. */
    if( cases[ i ].level==FD_WHEEL_LEVEL_CNT-1U ) {
      FD_TEST( fd_wheel_next_deadline( wheel )==top_base + fd_wheel_range() );
    }
  }
}

FD_UNIT_TEST( insert_lifo ) {
  new_wheel( 0L );
  long deadline = 1234L;
  uint level    = 0U;
  uint slot     = FD_WHEEL_SLOT( level, deadline );

  insert_timer( 0U, deadline );
  insert_timer( 1U, deadline );
  insert_timer( 2U, deadline );

  FD_TEST( wheel->map[ level ][ slot ]==2U );
  FD_TEST( fd_wheel_cnt( wheel )==3UL );
  FD_TEST( pool[ 2 ].prev==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 2 ].next==1U );
  FD_TEST( pool[ 1 ].prev==2U );
  FD_TEST( pool[ 1 ].next==0U );
  FD_TEST( pool[ 0 ].prev==1U );
  FD_TEST( pool[ 0 ].next==FD_WHEEL_IDX_NULL );
}

FD_UNIT_TEST( remove_links ) {
  new_wheel( 0L );
  long deadline = 1234L;
  uint level    = 0U;
  uint slot     = FD_WHEEL_SLOT( level, deadline );

  insert_timer( 0U, deadline );
  insert_timer( 1U, deadline );
  insert_timer( 2U, deadline );

  FD_TEST( fd_wheel_remove( wheel, &pool[ 1 ] )==&pool[ 1 ] );
  FD_TEST( wheel->map[ level ][ slot ]==2U );
  FD_TEST( fd_wheel_cnt( wheel )==2UL );
  FD_TEST( pool[ 2 ].prev==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 2 ].next==0U );
  FD_TEST( pool[ 0 ].prev==2U );
  FD_TEST( pool[ 0 ].next==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 1 ].prev==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 1 ].next==FD_WHEEL_IDX_NULL );

  FD_TEST( fd_wheel_remove( wheel, &pool[ 2 ] )==&pool[ 2 ] );
  FD_TEST( wheel->map[ level ][ slot ]==0U );
  FD_TEST( fd_wheel_cnt( wheel )==1UL );
  FD_TEST( pool[ 0 ].prev==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 0 ].next==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 2 ].prev==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 2 ].next==FD_WHEEL_IDX_NULL );

  FD_TEST( fd_wheel_remove( wheel, &pool[ 0 ] )==&pool[ 0 ] );
  assert_empty_map( wheel );
  FD_TEST( pool[ 0 ].prev==FD_WHEEL_IDX_NULL );
  FD_TEST( pool[ 0 ].next==FD_WHEEL_IDX_NULL );

  insert_timer( 1U, FD_WHEEL_RANGE( 0 ) );
  FD_TEST( pool[ 1 ].level==1U );
  assert_singleton_bucket( 1U );
}

struct callback_log {
  uint cnt;
  uint idx[ TEST_POOL_CNT ];
  long deadline[ TEST_POOL_CNT ];
};

static uint
drain_wheel_budget( fd_wheel_t *          w,
                    long                  now,
                    uint                  budget,
                    struct callback_log * log ) {
  uint fired = 0U;
  while( fired < budget ) {
    fd_wheel_timer_t * timer = fd_wheel_pop_expired( w, now );
    if( !timer ) break;
    FD_TEST( log->cnt<TEST_POOL_CNT );
    FD_TEST( timer->prev==FD_WHEEL_IDX_NULL );
    FD_TEST( timer->next==FD_WHEEL_IDX_NULL );
    log->idx     [ log->cnt ] = (uint)( timer - pool );
    log->deadline[ log->cnt ] = timer->deadline;
    log->cnt++;
    fired++;
  }
  return fired;
}

static void
drain_wheel( fd_wheel_t *          w,
             long                  now,
             struct callback_log * log ) {
  (void)drain_wheel_budget( w, now, UINT_MAX, log );
}

FD_UNIT_TEST( advance_timing ) {
  new_wheel( 0L );
  insert_timer( 0U, 0L );
  insert_timer( 1U, FD_WHEEL_BUCKET( 0 ) );
  insert_timer( 2U, FD_WHEEL_RANGE( 0 )+123L );

  struct callback_log log[1] = {{0}};

  drain_wheel( wheel, FD_WHEEL_BUCKET( 0 )-1L, log );
  FD_TEST( log->cnt==0U );
  FD_TEST( wheel->base==0L );

  drain_wheel( wheel, FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( wheel->base==FD_WHEEL_BUCKET( 0 ) );
  FD_TEST( log->cnt==1U );
  FD_TEST( log->idx[ 0 ]==0U );

  drain_wheel( wheel, 2L*FD_WHEEL_BUCKET( 0 )-1L, log );
  FD_TEST( log->cnt==1U );

  drain_wheel( wheel, 2L*FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( log->cnt==2U );
  FD_TEST( log->idx[ 1 ]==1U );

  long lvl1_bucket_end = FD_WHEEL_RANGE( 0 ) + FD_WHEEL_BUCKET( 1 );
  drain_wheel( wheel, lvl1_bucket_end-1L, log );
  FD_TEST( log->cnt==2U );

  drain_wheel( wheel, lvl1_bucket_end, log );
  FD_TEST( log->cnt==3U );
  FD_TEST( log->idx[ 2 ]==2U );
  assert_empty_map( wheel );
}

FD_UNIT_TEST( advance_buckets ) {
  new_wheel( 0L );
  insert_timer( 0U, 42L );
  insert_timer( 1U, 42L );
  insert_timer( 2U, FD_WHEEL_BUCKET( 0 ) );

  uint level0 = 0U;
  uint slot0  = FD_WHEEL_SLOT( level0, 42L );
  uint slot1  = FD_WHEEL_SLOT( level0, FD_WHEEL_BUCKET( 0 ) );
  FD_TEST( wheel->map[ level0 ][ slot0 ]==1U );
  FD_TEST( wheel->map[ level0 ][ slot1 ]==2U );

  struct callback_log log[1] = {{0}};
  drain_wheel( wheel, FD_WHEEL_BUCKET( 0 ), log );

  FD_TEST( log->cnt==2U );
  FD_TEST( log->idx[ 0 ]==1U );
  FD_TEST( log->idx[ 1 ]==0U );
  FD_TEST( wheel->map[ level0 ][ slot0 ]==FD_WHEEL_IDX_NULL );
  FD_TEST( wheel->map[ level0 ][ slot1 ]==2U );

  drain_wheel( wheel, 2L*FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( log->cnt==3U );
  FD_TEST( log->idx[ 2 ]==2U );
  assert_empty_map( wheel );
}

FD_UNIT_TEST( advance_nonzero_base ) {
  new_wheel( 987654321L );
  long base = wheel->base;

  insert_timer( 0U, base+42L );
  insert_timer( 1U, base+FD_WHEEL_RANGE( 0 )+123L );

  uint level0 = 0U;
  uint slot0  = FD_WHEEL_SLOT( level0, base+42L );
  FD_TEST( wheel->map[ level0 ][ slot0 ]==0U );
  FD_TEST( pool[ 1 ].level==1U );

  struct callback_log log[1] = {{0}};
  drain_wheel( wheel, base+FD_WHEEL_BUCKET( 0 )-1L, log );
  FD_TEST( log->cnt==0U );
  FD_TEST( wheel->base==base );

  drain_wheel( wheel, base+FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( wheel->base==base+FD_WHEEL_BUCKET( 0 ) );
  FD_TEST( log->cnt==1U );
  FD_TEST( log->idx[ 0 ]==0U );
  FD_TEST( wheel->map[ level0 ][ slot0 ]==FD_WHEEL_IDX_NULL );

  long lvl1_deadline   = pool[ 1 ].deadline;
  long lvl1_bucket_end = (long)fd_ulong_align_up( (ulong)lvl1_deadline, (ulong)FD_WHEEL_BUCKET( 1 ) );
  drain_wheel( wheel, lvl1_bucket_end-1L, log );
  FD_TEST( log->cnt==1U );

  drain_wheel( wheel, lvl1_bucket_end, log );
  FD_TEST( log->cnt==2U );
  FD_TEST( log->idx[ 1 ]==1U );
  assert_empty_map( wheel );
}

FD_UNIT_TEST( advance_large_jump ) {
  new_wheel( 0L );
  insert_timer( 0U, FD_WHEEL_RANGE( 0 )-1L );
  insert_timer( 1U, FD_WHEEL_RANGE( 0 ) );
  insert_timer( 2U, FD_WHEEL_RANGE( 1 ) );
  insert_timer( 3U, FD_WHEEL_RANGE( 2 ) );

  FD_TEST( pool[ 0 ].level==0U );
  FD_TEST( pool[ 1 ].level==1U );
  FD_TEST( pool[ 2 ].level==2U );
  FD_TEST( pool[ 3 ].level==3U );

  struct callback_log log[1] = {{0}};
  drain_wheel( wheel, 2L*fd_wheel_range(), log );

  FD_TEST( log->cnt==4U );
  uint seen[ 4 ] = {0};
  for( uint i=0U; i<log->cnt; i++ ) {
    FD_TEST( log->idx[ i ]<4U );
    seen[ log->idx[ i ] ]++;
  }
  for( uint i=0U; i<4U; i++ ) FD_TEST( seen[ i ]==1 );
  assert_empty_map( wheel );
}

/* Huge forward jumps that wrap 32-bit step counts must still drain every timer. */
FD_UNIT_TEST( advance_epoch_nano_jump ) {
  long jumps[] = {
    (1L << 43),
    (1L << 47),
    (1L << 51),
    (1L << 55),
    1800000000000000000L
  };

  for( ulong j=0UL; j<sizeof(jumps)/sizeof(jumps[0]); j++ ) {
    new_wheel( 0L );
    insert_timer( 0U, 100L );
    insert_timer( 1U, FD_WHEEL_RANGE( 0 ) + 100L );
    insert_timer( 2U, FD_WHEEL_RANGE( 1 ) + 100L );
    insert_timer( 3U, FD_WHEEL_RANGE( 2 ) + 100L );

    struct callback_log log[1] = {{0}};
    drain_wheel( wheel, jumps[ j ], log );
    FD_TEST( log->cnt==4U );
    FD_TEST( wheel->base==(long)fd_ulong_align_dn( (ulong)jumps[ j ], (ulong)FD_WHEEL_BUCKET( 0 ) ) );
    assert_empty_map( wheel );
  }
}

/* Backward clock jumps must leave the wheel base and timers untouched. */
FD_UNIT_TEST( advance_backward_clock ) {
  long start = 1700000000000000000L;
  new_wheel( start );
  long base = wheel->base;

  insert_timer( 0U, base + 100000L );
  insert_timer( 1U, base + 5000000L );

  struct callback_log log[1] = {{0}};
  drain_wheel( wheel, base - 10000000000L, log );
  FD_TEST( log->cnt==0U );
  FD_TEST( wheel->base==base );

  drain_wheel( wheel, base - 1L, log );
  FD_TEST( log->cnt==0U );
  FD_TEST( wheel->base==base );

  drain_wheel( wheel, LONG_MIN, log );
  FD_TEST( log->cnt==0U );
  FD_TEST( wheel->base==base );
  FD_TEST( fd_wheel_cnt( wheel )==2UL );

  drain_wheel( wheel, base + 10000000L, log );
  FD_TEST( log->cnt==2U );
  assert_empty_map( wheel );
}

/* Cancelling a sibling in the same bucket and re-arming during a sweep. */
struct reentrant_ctx {
  uint fired_mask;
  uint cancel_idx;
  uint rearm_idx;
  long rearm_deadline;
  uint fired_cnt;
};

static void
reentrant_cb( void *             vctx,
              fd_wheel_timer_t * timer ) {
  struct reentrant_ctx * ctx = (struct reentrant_ctx *)vctx;
  uint idx = (uint)( timer - pool );
  FD_TEST( !(ctx->fired_mask & (1U << idx)) );
  ctx->fired_mask |= (1U << idx);
  ctx->fired_cnt++;

  if( ctx->cancel_idx!=UINT_MAX ) {
    uint c = ctx->cancel_idx;
    ctx->cancel_idx = UINT_MAX;
    FD_TEST( fd_wheel_remove( wheel, &pool[ c ] )==&pool[ c ] );
  }
  if( ctx->rearm_idx!=UINT_MAX ) {
    uint r = ctx->rearm_idx;
    ctx->rearm_idx = UINT_MAX;
    pool[ r ].deadline = ctx->rearm_deadline;
    fd_wheel_insert( wheel, &pool[ r ] );
  }
}

FD_UNIT_TEST( advance_reentrant_sibling_cancel ) {
  /* Four timers share a bucket; firing the head cancels its neighbor and
     re-arms a future timer without disturbing the remaining siblings. */
  new_wheel( 1000000L );
  long base = wheel->base;
  insert_timer( 0U, base + 100L );
  insert_timer( 1U, base + 200L );
  insert_timer( 2U, base + 300L );
  insert_timer( 3U, base + 400L );

  struct reentrant_ctx ctx = {
    .fired_mask     = 0U,
    .cancel_idx     = 2U,
    .rearm_idx      = 4U,
    .rearm_deadline = base + 5L * FD_WHEEL_BUCKET( 0 ),
    .fired_cnt      = 0U
  };

  fd_wheel_timer_t * t;
  while( (t = fd_wheel_pop_expired( wheel, base + FD_WHEEL_BUCKET( 0 ) )) ) {
    reentrant_cb( &ctx, t );
  }
  FD_TEST( ctx.fired_cnt==3U );
  FD_TEST( ctx.fired_mask==( (1U<<3) | (1U<<1) | (1U<<0) ) );
  FD_TEST( fd_wheel_cnt( wheel )==1UL );

  while( (t = fd_wheel_pop_expired( wheel, base + 6L * FD_WHEEL_BUCKET( 0 ) )) ) {
    reentrant_cb( &ctx, t );
  }
  FD_TEST( ctx.fired_cnt==4U );
  FD_TEST( ctx.fired_mask==( (1U<<4) | (1U<<3) | (1U<<1) | (1U<<0) ) );
  assert_empty_map( wheel );

  /* Also exercise cancelling the last timer in a two-timer bucket. */
  new_wheel( 2000000L );
  base = wheel->base;
  insert_timer( 0U, base + 10L );
  insert_timer( 1U, base + 20L );
  ctx = (struct reentrant_ctx){
    .fired_mask = 0U,
    .cancel_idx = 0U,
    .rearm_idx  = UINT_MAX,
    .fired_cnt  = 0U
  };
  while( (t = fd_wheel_pop_expired( wheel, base + FD_WHEEL_BUCKET( 0 ) )) ) {
    reentrant_cb( &ctx, t );
  }
  FD_TEST( ctx.fired_cnt==1U );
  FD_TEST( ctx.fired_mask==(1U<<1) );
  assert_empty_map( wheel );
}

FD_UNIT_TEST( advance_budget_cap ) {
  new_wheel( 5000000L );
  long base = wheel->base;

  for( uint i=0U; i<10U; i++ ) insert_timer( i,      base + 100L );
  for( uint i=10U; i<15U; i++ ) insert_timer( i,     base + FD_WHEEL_BUCKET( 0 ) + 100L );
  for( uint i=15U; i<20U; i++ ) insert_timer( i,     base + FD_WHEEL_RANGE( 0 ) + 100L );

  long target = base + FD_WHEEL_RANGE( 0 ) + FD_WHEEL_BUCKET( 1 ) + 100000L;
  struct callback_log log[1] = {{0}};

  FD_TEST( drain_wheel_budget( wheel, target, 0U, log )==0U );
  FD_TEST( wheel->base==base );
  FD_TEST( fd_wheel_cnt( wheel )==20UL );

  FD_TEST( drain_wheel_budget( wheel, target, 6U, log )==6U );
  FD_TEST( fd_wheel_cnt( wheel )==14UL );
  FD_TEST( fd_wheel_next_deadline( wheel )<=target );

  FD_TEST( drain_wheel_budget( wheel, target, 6U, log )==6U );
  FD_TEST( fd_wheel_cnt( wheel )==8UL );
  FD_TEST( fd_wheel_next_deadline( wheel )<=target );

  FD_TEST( drain_wheel_budget( wheel, target, 6U, log )==6U );
  FD_TEST( fd_wheel_cnt( wheel )==2UL );
  FD_TEST( fd_wheel_next_deadline( wheel )<=target );

  FD_TEST( drain_wheel_budget( wheel, target, 6U, log )==2U );
  FD_TEST( log->cnt==20U );
  FD_TEST( wheel->base==(long)fd_ulong_align_dn( (ulong)target, (ulong)FD_WHEEL_BUCKET( 0 ) ) );
  assert_empty_map( wheel );

  uint seen[ 20 ] = {0};
  for( uint i=0U; i<20U; i++ ) {
    FD_TEST( log->idx[ i ]<20U );
    seen[ log->idx[ i ] ]++;
  }
  for( uint i=0U; i<20U; i++ ) FD_TEST( seen[ i ]==1U );
}

/* Advancing just before next_deadline fires nothing; advancing to it fires. */
FD_UNIT_TEST( next_deadline_exact ) {
  long start = 1700000000123456789L;
  new_wheel( start );
  long base = wheel->base;

  FD_TEST( fd_wheel_next_deadline( wheel )==LONG_MAX );

  insert_timer( 3U, base + FD_WHEEL_RANGE( 2 ) + 1000000L );
  insert_timer( 2U, base + FD_WHEEL_RANGE( 1 ) + 100000L  );
  insert_timer( 1U, base + FD_WHEEL_RANGE( 0 ) + 10000L   );
  insert_timer( 0U, base + 500000L                        );

  struct callback_log log[1] = {{0}};
  for( uint step=0U; step<4U; step++ ) {
    long nd = fd_wheel_next_deadline( wheel );
    FD_TEST( nd!=LONG_MAX );
    FD_TEST( nd > wheel->base );

    uint before = log->cnt;
    drain_wheel( wheel, nd - 1L, log );
    FD_TEST( log->cnt==before );

    drain_wheel( wheel, nd, log );
    FD_TEST( log->cnt==before + 1U );
    FD_TEST( log->idx[ before ]==step );
  }
  assert_empty_map( wheel );

  /* Removing the earliest timer immediately shifts next_deadline forward. */
  new_wheel( start );
  base = wheel->base;
  insert_timer( 0U, base + 10000L );
  insert_timer( 1U, base + 2000000L );
  long nd0 = fd_wheel_next_deadline( wheel );
  fd_wheel_remove( wheel, &pool[ 0 ] );
  long nd1 = fd_wheel_next_deadline( wheel );
  FD_TEST( nd1 > nd0 );
  fd_wheel_remove( wheel, &pool[ 1 ] );
  FD_TEST( fd_wheel_next_deadline( wheel )==LONG_MAX );
  assert_empty_map( wheel );
}

struct rearm_jump_ctx {
  uint fire_cnt[ 4 ];
  long jump_now;
  uint rearm_idx;
  int  rearmed;
};

static void
rearm_jump_cb( void *             vctx,
               fd_wheel_timer_t * timer ) {
  struct rearm_jump_ctx * ctx = (struct rearm_jump_ctx *)vctx;
  uint idx = (uint)( timer - pool );
  FD_TEST( idx < 4U );
  ctx->fire_cnt[ idx ]++;
  /* On first firing of rearm_idx, re-arm it for jump_now + 100ms */
  if( idx==ctx->rearm_idx && !ctx->rearmed ) {
    ctx->rearmed = 1;
    timer->deadline = ctx->jump_now + 100000000L;
    fd_wheel_insert( wheel, timer );
  }
}

/* Re-arming into the future during a multi-second jump must not refire early. */
FD_UNIT_TEST( advance_reentrant_rearm_large_jump ) {
  new_wheel( 0L );
  insert_timer( 0U, 100L );
  insert_timer( 1U, FD_WHEEL_RANGE( 0 ) + 100L );

  long jump_now = 5000000000L;
  struct rearm_jump_ctx ctx = {
    .jump_now  = jump_now,
    .rearm_idx = 0U,
    .rearmed   = 0
  };

  fd_wheel_timer_t * t;
  while( (t = fd_wheel_pop_expired( wheel, jump_now )) ) {
    rearm_jump_cb( &ctx, t );
  }
  FD_TEST( ctx.fire_cnt[ 0 ]==1U );
  FD_TEST( ctx.fire_cnt[ 1 ]==1U );
  FD_TEST( fd_wheel_cnt( wheel )==1UL );
  FD_TEST( wheel->base==(long)fd_ulong_align_dn( (ulong)jump_now, (ulong)FD_WHEEL_BUCKET( 0 ) ) );
  FD_TEST( wheel->insert_base==wheel->base );
  FD_TEST( pool[ 0 ].deadline==jump_now + 100000000L );

  long nd = fd_wheel_next_deadline( wheel );
  FD_TEST( nd >= jump_now + 100000000L );
  while( (t = fd_wheel_pop_expired( wheel, nd - 1L )) ) {
    rearm_jump_cb( &ctx, t );
  }
  FD_TEST( ctx.fire_cnt[ 0 ]==1U );

  while( (t = fd_wheel_pop_expired( wheel, nd )) ) {
    rearm_jump_cb( &ctx, t );
  }
  FD_TEST( ctx.fire_cnt[ 0 ]==2U );
  assert_empty_map( wheel );

  /* Also verify an external future insert midway through a budgeted jump. */
  new_wheel( 0L );
  insert_timer( 0U, 100L );
  insert_timer( 1U, FD_WHEEL_RANGE( 0 ) + 100L );
  ctx = (struct rearm_jump_ctx){ .jump_now = jump_now, .rearm_idx = UINT_MAX, .rearmed = 0 };

  t = fd_wheel_pop_expired( wheel, jump_now );
  FD_TEST( t != NULL );
  rearm_jump_cb( &ctx, t );
  FD_TEST( ctx.fire_cnt[ 0 ]==1U );
  FD_TEST( ctx.fire_cnt[ 1 ]==0U );
  insert_timer( 2U, jump_now + 100000000L );
  FD_TEST( pool[ 2 ].deadline==jump_now + 100000000L );
  uint rem_fired = 0U;
  while( rem_fired < 8U && (t = fd_wheel_pop_expired( wheel, jump_now )) ) {
    rearm_jump_cb( &ctx, t );
    rem_fired++;
  }
  FD_TEST( rem_fired==1U );
  FD_TEST( ctx.fire_cnt[ 1 ]==1U );
  FD_TEST( ctx.fire_cnt[ 2 ]==0U );
  FD_TEST( fd_wheel_cnt( wheel )==1UL );

  nd = fd_wheel_next_deadline( wheel );
  FD_TEST( nd >= jump_now + 100000000L );
  while( (t = fd_wheel_pop_expired( wheel, nd )) ) {
    rearm_jump_cb( &ctx, t );
  }
  FD_TEST( ctx.fire_cnt[ 2 ]==1U );
  assert_empty_map( wheel );
}

/* Cross-checks random inserts, removes, and advances against a flat oracle. */
struct oracle_state {
  uchar active[ TEST_POOL_CNT ];
  long  exp_end[ TEST_POOL_CNT ];
  uint  fired_cnt;
};

static void
oracle_cb( void *             vctx,
           fd_wheel_timer_t * timer ) {
  struct oracle_state * st = (struct oracle_state *)vctx;
  uint idx = (uint)( timer - pool );
  FD_TEST( idx < TEST_POOL_CNT );
  FD_TEST( st->active[ idx ]==1 );
  FD_TEST( timer->prev==FD_WHEEL_IDX_NULL );
  FD_TEST( timer->next==FD_WHEEL_IDX_NULL );
  st->active[ idx ] = 0;
  st->fired_cnt++;
}

FD_UNIT_TEST( randomized_oracle ) {
  fd_rng_t _rng[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0x510CAFEU, 0UL ) );

  long now = 1700000000000000000L;
  new_wheel( now );

  struct oracle_state st[1];
  fd_memset( st, 0, sizeof(st) );
  ulong active_cnt = 0UL;

  for( uint iter=0U; iter<5000U; iter++ ) {
    uint op = fd_rng_uint( rng ) % 10U;
    if( op < 4U ) {
      uint idx = fd_rng_uint( rng ) % TEST_POOL_CNT;
      if( !st->active[ idx ] ) {
        long off;
        uint bucket_pick = fd_rng_uint( rng ) % 5U;
        if( bucket_pick==0U )      off = (long)(fd_rng_ulong( rng ) % (ulong)FD_WHEEL_RANGE( 0 ));
        else if( bucket_pick==1U ) off = (long)(fd_rng_ulong( rng ) % (ulong)FD_WHEEL_RANGE( 1 ));
        else if( bucket_pick==2U ) off = (long)(fd_rng_ulong( rng ) % (ulong)FD_WHEEL_RANGE( 2 ));
        else if( bucket_pick==3U ) off = (long)(fd_rng_ulong( rng ) % (ulong)FD_WHEEL_RANGE( 3 ));
        else                       off = (long)(fd_rng_ulong( rng ) % (2UL * (ulong)FD_WHEEL_RANGE( 3 ))) - 100000L;

        insert_timer( idx, wheel->base + off );
        uint lvl = (uint)pool[ idx ].level;
        ulong b  = (ulong)FD_WHEEL_BUCKET( lvl );
        st->exp_end[ idx ] = (long)(((ulong)pool[ idx ].deadline & ~(b - 1UL)) + b);
        st->active[ idx ]  = 1;
        active_cnt++;
      }
    } else if( op < 6U ) {
      uint idx = fd_rng_uint( rng ) % TEST_POOL_CNT;
      if( st->active[ idx ] ) {
        FD_TEST( fd_wheel_remove( wheel, &pool[ idx ] )==&pool[ idx ] );
        st->active[ idx ] = 0;
        active_cnt--;
      }
    } else if( op == 6U ) {
      long old_base = wheel->base;
      st->fired_cnt = 0U;
      FD_TEST( fd_wheel_pop_expired( wheel, old_base - (long)(fd_rng_uint( rng ) % 1000000U) )==NULL );
      FD_TEST( wheel->base==old_base );
      FD_TEST( st->fired_cnt==0U );
    } else {
      long step = (long)(fd_rng_ulong( rng ) % 50000000UL);
      now += step;
      uint budget = 1U + (fd_rng_uint( rng ) % 8U);
      st->fired_cnt = 0U;
      uint n = 0U;
      fd_wheel_timer_t * t;
      while( n < budget && (t = fd_wheel_pop_expired( wheel, now )) ) {
        oracle_cb( st, t );
        n++;
      }
      FD_TEST( n==st->fired_cnt );
      FD_TEST( n<=budget );
      active_cnt -= n;
      long aligned_now = (long)fd_ulong_align_dn( (ulong)now, (ulong)FD_WHEEL_BUCKET( 0 ) );
      if( n < budget ) {
        FD_TEST( wheel->base >= aligned_now || active_cnt==0UL );
        for( uint i=0U; i<TEST_POOL_CNT; i++ ) {
          if( st->active[ i ] ) FD_TEST( st->exp_end[ i ] > aligned_now );
        }
      }
    }

    FD_TEST( fd_wheel_cnt( wheel )==active_cnt );
    long min_exp = LONG_MAX;
    for( uint i=0U; i<TEST_POOL_CNT; i++ ) {
      if( st->active[ i ] && st->exp_end[ i ] < min_exp ) min_exp = st->exp_end[ i ];
    }
    if( wheel->base==wheel->insert_base ) {
      FD_TEST( fd_wheel_next_deadline( wheel )==min_exp );
    } else if( active_cnt > 0UL ) {
      FD_TEST( fd_wheel_next_deadline( wheel )<=wheel->insert_base );
    }
  }

  fd_wheel_timer_t * t;
  while( (t = fd_wheel_pop_expired( wheel, now + 2L * fd_wheel_range() )) ) {
    oracle_cb( st, t );
  }
  assert_empty_map( wheel );
  for( uint i=0U; i<TEST_POOL_CNT; i++ ) FD_TEST( !st->active[ i ] );

  fd_rng_delete( fd_rng_leave( rng ) );
}

FD_UNIT_TEST( persistent_cursor_o1_rearm_and_sibling_remove ) {
  enum { N_FUT = 512, N_EXP = 512, N_TOT = N_FUT + N_EXP };
  static fd_wheel_timer_t big_pool[ N_TOT ];
  static uchar            tag[ N_TOT ];
  fd_wheel_t wheel[ 1 ];
  long t0 = 1000000000L;
  fd_wheel_new( wheel, big_pool, t0 );

  /* Drain expired timers in small chunks while re-arming each into the future. */
  for( uint i=0U; i<N_EXP; i++ ) {
    big_pool[ i ].deadline = t0 + 100000000L + (long)(i & 15U) * 10000L;
    tag[ i ]               = 0U;
    fd_wheel_insert( wheel, &big_pool[ i ] );
  }
  for( uint i=0U; i<N_FUT; i++ ) {
    big_pool[ N_EXP + i ].deadline = t0 + 200000000L + (long)i * 10000L;
    tag[ N_EXP + i ]               = 1U;
    fd_wheel_insert( wheel, &big_pool[ N_EXP + i ] );
  }

  long now = t0 + 150000000L;
  uint popped_exp = 0U;
  for( uint batch=0U; batch<200U; batch++ ) {
    uint got = 0U;
    fd_wheel_timer_t * t;
    while( got < 8U && (t = fd_wheel_pop_expired( wheel, now )) != NULL ) {
      uint idx = (uint)( t - big_pool );
      FD_TEST( tag[ idx ] == 0U );
      FD_TEST( t->deadline < now );
      popped_exp++;
      got++;
      t->deadline = now + 50000000L + (long)(popped_exp & 31U) * 1000L;
      tag[ idx ]  = 2U;
      fd_wheel_insert( wheel, t );
    }
    if( !got ) break;
    now += 100000L;
  }
  FD_TEST( popped_exp == N_EXP );
  FD_TEST( fd_wheel_cnt( wheel ) == (ulong)N_TOT );

  uint drained_rest = 0U;
  fd_wheel_timer_t * t;
  while( (t = fd_wheel_pop_expired( wheel, t0 + 2000000000L )) != NULL ) {
    uint idx = (uint)( t - big_pool );
    FD_TEST( tag[ idx ] == 1U || tag[ idx ] == 2U );
    drained_rest++;
  }
  FD_TEST( drained_rest == N_TOT );
  assert_empty_map( wheel );
}

/* Checks level selection on bucket-borrow edges and bitmap drain wraparound. */
FD_UNIT_TEST( ctz_drain_and_branchless_level ) {
  long base_cases[] = {
    0L,
    FD_WHEEL_BUCKET( 1 ) - FD_WHEEL_BUCKET( 0 ),
    FD_WHEEL_BUCKET( 2 ) - FD_WHEEL_BUCKET( 0 ),
    FD_WHEEL_BUCKET( 3 ) - FD_WHEEL_BUCKET( 0 ),
    1700000000000000000L
  };
  for( ulong bi=0UL; bi<sizeof(base_cases)/sizeof(base_cases[0]); bi++ ) {
    new_wheel( base_cases[ bi ] );
    long base = wheel->base;
    for( uint lvl=0U; lvl<FD_WHEEL_LEVEL_CNT-1U; lvl++ ) {
      long lb   = (long)fd_ulong_align_dn( (ulong)base, (ulong)FD_WHEEL_BUCKET( lvl ) );
      long edge = lb + FD_WHEEL_RANGE( lvl );
      long probes[ 4 ] = { edge - FD_WHEEL_BUCKET( lvl ), edge - 1L, edge, edge + 1L };
      for( uint k=0U; k<4U; k++ ) {
        long dl = probes[ k ];
        if( dl < base ) continue;
        uint ref_lvl = FD_WHEEL_LEVEL_CNT - 1U;
        for( uint r=0U; r<FD_WHEEL_LEVEL_CNT-1U; r++ ) {
          ulong bb = (ulong)base >> FD_WHEEL_SHIFT( r );
          ulong db = (ulong)dl   >> FD_WHEEL_SHIFT( r );
          if( (db - bb) < (ulong)FD_WHEEL_BUCKET_CNT ) {
            ref_lvl = r;
            break;
          }
        }
        new_wheel( base );
        insert_timer( 0U, dl );
        FD_TEST( pool[ 0 ].level == ref_lvl );
      }
    }
  }

  /* Sparse timers spanning word boundaries and slot wraparound. */
  long start_slot_500 = 500L * FD_WHEEL_BUCKET( 0 );
  new_wheel( start_slot_500 );
  long base = wheel->base;

  uint offs[ 6 ] = { 0U, 11U, 12U, 75U, 76U, 200U };
  for( uint i=0U; i<6U; i++ ) {
    insert_timer( i, base + (long)offs[ i ] * FD_WHEEL_BUCKET( 0 ) + 17L );
  }

  struct callback_log log[1] = {{0}};
  drain_wheel( wheel, base + 76L * FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( log->cnt == 4U );
  FD_TEST( log->idx[ 0 ] == 0U );
  FD_TEST( log->idx[ 1 ] == 1U );
  FD_TEST( log->idx[ 2 ] == 2U );
  FD_TEST( log->idx[ 3 ] == 3U );
  FD_TEST( fd_wheel_cnt( wheel ) == 2UL );

  drain_wheel( wheel, base + 77L * FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( log->cnt == 5U );
  FD_TEST( log->idx[ 4 ] == 4U );
  FD_TEST( fd_wheel_cnt( wheel ) == 1UL );

  drain_wheel( wheel, base + 201L * FD_WHEEL_BUCKET( 0 ), log );
  FD_TEST( log->cnt == 6U );
  FD_TEST( log->idx[ 5 ] == 5U );
  assert_empty_map( wheel );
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
