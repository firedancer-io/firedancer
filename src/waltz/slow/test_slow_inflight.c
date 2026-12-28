#include "fd_slow_inflight.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

#define TEST_POOL_MAX 64UL

static uchar __attribute__((aligned(128)))
pool_mem[ 64UL * 1024UL + 4096UL ];

static fd_slow_inflight_page_t *
make_pool( void ) {
  FD_TEST( fd_slow_inflight_pool_align() <= 128UL );
  FD_TEST( fd_slow_inflight_pool_footprint( TEST_POOL_MAX ) <= sizeof(pool_mem) );
  void * shpool = fd_slow_inflight_pool_new( pool_mem, TEST_POOL_MAX );
  FD_TEST( shpool );
  fd_slow_inflight_page_t * pool = fd_slow_inflight_pool_join( shpool );
  FD_TEST( pool );
  return pool;
}

struct cb_log {
  ulong cnt;
  ulong sum_bytes;
  ulong pns[ 512 ];
  ulong tags[ 512 ];
};

static void
record_ele( struct cb_log *            log,
            fd_slow_inflight_t const * ele ) {
  FD_TEST( log->cnt < 512UL );
  log->pns [ log->cnt ] = ele->pktnum;
  log->tags[ log->cnt ] = ele->app.tag;
  log->sum_bytes += ele->pkt_bytes;
  log->cnt++;
}

static void
ack_ranges( fd_slow_inflight_list_t *    list,
            fd_slow_inflight_page_t *    pool,
            uint *                       page_cnt,
            fd_slow_ack_range_t const *  ranges,
            uint                         range_cnt,
            fd_slow_inflight_ack_res_t * res ) {
  fd_slow_inflight_ack_res_init( res );
  fd_slow_inflight_ack_cursor_t cursor[1];
  fd_slow_inflight_ack_cursor_init( cursor, list );
  for( uint i=0U; i<range_cnt; i++ ) {
    while( fd_slow_inflight_ack_range_pop( cursor, list, pool, page_cnt, ranges[ i ].lo, ranges[ i ].hi, res, NULL ) ) {}
  }
}

FD_UNIT_TEST( insert_monotonic_and_page_cap ) {
  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint page_cnt = 0U;
  uint const max_pages = 3U;

  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
  FD_TEST( fd_slow_inflight_next_sent_ts( list, pool )==-1L );

  for( ulong i=0UL; i<3UL * FD_SLOW_INFLIGHT_PAGE_ELE_CNT; i++ ) {
    fd_slow_inflight_t * ele = fd_slow_inflight_insert(
        list, pool, &page_cnt, max_pages,
        i, 1000L + (long)i * 10L, 1200U,
        FD_SLOW_INFLIGHT_TYPE_STREAM,
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
    FD_TEST( ele!=NULL );
    ele->stream.stream_id = i * 4UL;
  }
  FD_TEST( page_cnt==3U );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX - 3UL );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  /* Per-connection page quota blocks insert even while pool has free pages. */
  FD_TEST( fd_slow_inflight_insert(
      list, pool, &page_cnt, max_pages,
      72UL, 2000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT )==NULL );
  FD_TEST( page_cnt==3U );

  /* Freeing the first page advances list head and next_sent_ts. */
  fd_slow_inflight_remove( list, pool, &page_cnt, 0UL, FD_SLOW_INFLIGHT_PAGE_ELE_CNT );
  FD_TEST( page_cnt==2U );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX - 2UL );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
  FD_TEST( fd_slow_inflight_next_sent_ts( list, pool )==1000L + (long)FD_SLOW_INFLIGHT_PAGE_ELE_CNT * 10L );

  /* Cleared tail slots are never backfilled, so next insert allocates a page. */
  ulong tail_first_pn = 2UL * FD_SLOW_INFLIGHT_PAGE_ELE_CNT;
  fd_slow_inflight_remove( list, pool, &page_cnt, tail_first_pn, tail_first_pn + 1UL );
  FD_TEST( page_cnt==2U );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
  fd_slow_inflight_t * next_ele = fd_slow_inflight_insert(
      list, pool, &page_cnt, max_pages,
      100UL, 5000L, 100U, FD_SLOW_INFLIGHT_TYPE_PING,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT );
  FD_TEST( next_ele!=NULL );
  FD_TEST( page_cnt==3U );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
  FD_TEST( fd_slow_inflight_verify( list, pool, UINT_MAX )!=0 );

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( page_cnt==0U );
  FD_TEST( fd_slow_inflight_list_is_empty( list, pool ) );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
}

FD_UNIT_TEST( giant_pktnum_skip_and_high_pn ) {
  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint page_cnt = 0U;

  /* A jump wider than UINT_MAX must start a new page rather than truncate. */
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 0UL, 100L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_PING, FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT )!=NULL );
  FD_TEST( page_cnt==1U );

  ulong high_pn = (1UL << 33) + 7UL;
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, high_pn, 200L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_PING, FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT )!=NULL );
  FD_TEST( page_cnt==2U );

  /* Accept maximum 62-bit packet number and reject anything larger. */
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, FD_SLOW_INFLIGHT_PKTNUM_MAX, 300L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_PING, FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT )!=NULL );
  FD_TEST( page_cnt==3U );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, FD_SLOW_INFLIGHT_PKTNUM_MAX + 1UL, 400L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_PING, FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT )==NULL );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX );
}

FD_UNIT_TEST( backward_ack_ranges_single_pass ) {
  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint page_cnt = 0U;

  /* Insert 100 packets across five pages, with a secondary frame on PN 50. */
  for( ulong pn=0UL; pn<100UL; pn++ ) {
    fd_slow_inflight_t * e = fd_slow_inflight_insert(
        list, pool, &page_cnt, 16U,
        pn, 10000L + (long)pn * 100L, (ushort)(1000UL + pn),
        FD_SLOW_INFLIGHT_TYPE_APP,
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
    FD_TEST( e!=NULL );
    e->app.tag = 0xAA0000UL + pn;
    if( pn==50UL ) {
      fd_slow_inflight_t * e2 = fd_slow_inflight_insert(
          list, pool, &page_cnt, 16U,
          pn, 10000L + (long)pn * 100L, 0U,
          FD_SLOW_INFLIGHT_TYPE_PING,
          FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
      FD_TEST( e2!=NULL );
      e2->app.tag = 0xBB0050UL;
    }
  }
  FD_TEST( page_cnt==5U );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  fd_slow_ack_range_t ranges[] = {
    { 95UL, 99UL },
    { 70UL, 90UL },
    { 50UL, 50UL },
    { 20UL, 48UL },
    {  0UL,  5UL }
  };

  struct cb_log log[1] = {{0}};
  fd_slow_inflight_ack_res_t res[1];
  fd_slow_inflight_ack_res_init( res );
  fd_slow_inflight_ack_cursor_t cur[1];
  fd_slow_inflight_ack_cursor_init( cur, list );
  for( uint r=0U; r<5U; r++ ) {
    fd_slow_inflight_t ele;
    while( fd_slow_inflight_ack_range_pop( cur, list, pool, &page_cnt,
                                           ranges[ r ].lo, ranges[ r ].hi, res, &ele ) ) {
      record_ele( log, &ele );
    }
  }

  FD_TEST( res->acked_cnt==63UL );
  FD_TEST( res->ack_eliciting_cnt==63UL );
  FD_TEST( log->cnt==63UL );
  FD_TEST( res->largest_acked_pn==99UL );
  FD_TEST( res->largest_acked_sent_ts==10000L + 99L * 100L );
  FD_TEST( res->acked_bytes==log->sum_bytes );
  /* Two fully acknowledged pages must be released back to the pool. */
  FD_TEST( page_cnt==3U );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX - 3UL );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  /* Duplicate ACK ranges acknowledge nothing. */
  ack_ranges( list, pool, &page_cnt, ranges, 5U, res );
  FD_TEST( res->acked_cnt==0UL );
  FD_TEST( res->acked_bytes==0UL );
  FD_TEST( res->largest_acked_pn==ULONG_MAX );

  fd_slow_ack_range_t all_range = { 0UL, 99UL };
  ack_ranges( list, pool, &page_cnt, &all_range, 1U, res );
  FD_TEST( res->acked_cnt==38UL );
  FD_TEST( page_cnt==0U );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
}

FD_UNIT_TEST( loss_detection_packet_and_time_threshold ) {
  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint page_cnt = 0U;

  /* Insert ten packets sent 1 ms apart starting at 10 ms. */
  for( ulong pn=0UL; pn<10UL; pn++ ) {
    fd_slow_inflight_t * e = fd_slow_inflight_insert(
        list, pool, &page_cnt, 8U,
        pn, 10000000L + (long)pn * 1000000L, 1200U,
        FD_SLOW_INFLIGHT_TYPE_STREAM,
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
    FD_TEST( e!=NULL );
    e->app.tag = pn;
  }

  /* Acknowledging PN 5 triggers packet-threshold loss on PNs 0 through 2. */
  fd_slow_ack_range_t r5 = { 5UL, 5UL };
  fd_slow_inflight_ack_res_t ares[1];
  ack_ranges( list, pool, &page_cnt, &r5, 1U, ares );
  FD_TEST( ares->acked_cnt==1UL );

  struct cb_log llog[1] = {{0}};
  fd_slow_inflight_loss_res_t lres[1];
  long loss_delay = 10000000L;
  fd_slow_inflight_loss_res_init( lres );
  fd_slow_inflight_t lost_ele;
  while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, 5UL, 16000000L, loss_delay, lres, &lost_ele ) ) {
    record_ele( llog, &lost_ele );
  }

  FD_TEST( lres->lost_cnt==3UL );
  FD_TEST( lres->lost_bytes==3UL * 1200UL );
  FD_TEST( lres->largest_lost_pn==2UL );
  FD_TEST( lres->earliest_lost_sent_ts==10000000L );
  FD_TEST( lres->largest_lost_sent_ts==12000000L );
  FD_TEST( lres->next_loss_ts==23000000L );
  FD_TEST( llog->cnt==3UL );
  FD_TEST( llog->pns[ 0 ]==0UL );
  FD_TEST( llog->pns[ 1 ]==1UL );
  FD_TEST( llog->pns[ 2 ]==2UL );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  /* At 23 ms, PN 3 hits the time threshold while PN 4 waits until 24 ms. */
  llog->cnt = 0UL;
  fd_slow_inflight_loss_res_init( lres );
  while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, 5UL, 23000000L, loss_delay, lres, &lost_ele ) ) {
    record_ele( llog, &lost_ele );
  }
  FD_TEST( lres->lost_cnt==1UL );
  FD_TEST( lres->largest_lost_pn==3UL );
  FD_TEST( lres->next_loss_ts==24000000L );

  /* At 100 ms, PN 4 is lost while packets above largest_acked stay live. */
  llog->cnt = 0UL;
  fd_slow_inflight_loss_res_init( lres );
  while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, 5UL, 100000000L, loss_delay, lres, &lost_ele ) ) {
    record_ele( llog, &lost_ele );
  }
  FD_TEST( lres->lost_cnt==1UL );
  FD_TEST( lres->largest_lost_pn==4UL );
  FD_TEST( lres->next_loss_ts==LONG_MAX );
  FD_TEST( fd_slow_inflight_next_sent_ts( list, pool )==16000000L );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX );
}

/* Cross-checks insert, ACK, and loss scans against a flat reference array. */
struct oracle_ele {
  ulong  pktnum;
  long   sent_ts;
  ushort pkt_bytes;
  uchar  live;
};

FD_UNIT_TEST( randomized_oracle ) {
  fd_rng_t _rng[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0x1AF11647U, 0UL ) );

  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint page_cnt  = 0U;
  uint max_pages = 16U;

  static struct oracle_ele ref[ 4096 ];
  ulong ref_cnt       = 0UL;
  ulong next_pn       = 0UL;
  long  now           = 1000000L;
  ulong largest_acked = ULONG_MAX;
  long  loss_delay    = 5000000L;

  for( uint step=0U; step<2000U && ref_cnt < 4000UL; step++ ) {
    uint op = fd_rng_uint( rng ) % 10U;
    if( op < 5U ) {
      uint burst = 1U + (fd_rng_uint( rng ) % 4U);
      for( uint b=0U; b<burst && ref_cnt < 4000UL; b++ ) {
        int new_pkt = (ref_cnt==0UL) || ((fd_rng_uint( rng ) % 5U) != 0U);
        if( new_pkt ) {
          if( ref_cnt > 0UL ) next_pn += 1UL + (fd_rng_uint( rng ) % 3U);
          now += (long)(fd_rng_uint( rng ) % 200000U);
        }
        ulong pn = next_pn;
        ushort sz = (ushort)(100U + (fd_rng_uint( rng ) % 1300U));
        fd_slow_inflight_t * e = fd_slow_inflight_insert(
            list, pool, &page_cnt, max_pages,
            pn, now, sz, FD_SLOW_INFLIGHT_TYPE_STREAM,
            FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
        if( e ) {
          ref[ ref_cnt++ ] = (struct oracle_ele){
            .pktnum = pn, .sent_ts = now, .pkt_bytes = sz, .live = 1
          };
        }
      }
    } else if( op < 8U && next_pn > 0UL ) {
      fd_slow_ack_range_t ranges[ 6 ];
      uint rcnt = 0U;
      ulong hi_bound = next_pn;
      for( uint r=0U; r<6U && hi_bound > 0UL; r++ ) {
        ulong gap = 1UL + (fd_rng_uint( rng ) % 12U);
        if( hi_bound <= gap ) break;
        ulong hi  = hi_bound - gap;
        ulong len = fd_rng_uint( rng ) % 8U;
        ulong lo  = (hi > len) ? (hi - len) : 0UL;
        ranges[ rcnt++ ] = (fd_slow_ack_range_t){ .lo = lo, .hi = hi };
        hi_bound = lo;
      }

      ulong exp_cnt   = 0UL;
      ulong exp_bytes = 0UL;
      ulong exp_hi_pn = ULONG_MAX;
      long  exp_hi_ts = 0L;
      for( ulong i=0UL; i<ref_cnt; i++ ) {
        if( !ref[ i ].live ) continue;
        for( uint r=0U; r<rcnt; r++ ) {
          if( ref[ i ].pktnum >= ranges[ r ].lo && ref[ i ].pktnum <= ranges[ r ].hi ) {
            ref[ i ].live = 0;
            exp_cnt++;
            exp_bytes += ref[ i ].pkt_bytes;
            if( exp_hi_pn==ULONG_MAX || ref[ i ].pktnum > exp_hi_pn ) {
              exp_hi_pn = ref[ i ].pktnum;
              exp_hi_ts = ref[ i ].sent_ts;
            }
            break;
          }
        }
      }
      if( rcnt > 0U && (largest_acked==ULONG_MAX || ranges[ 0 ].hi > largest_acked) ) {
        largest_acked = ranges[ 0 ].hi;
      }

      fd_slow_inflight_ack_res_t res[1];
      ack_ranges( list, pool, &page_cnt, ranges, rcnt, res );
      FD_TEST( res->acked_cnt==exp_cnt );
      FD_TEST( res->acked_bytes==exp_bytes );
      FD_TEST( res->largest_acked_pn==exp_hi_pn );
      if( exp_cnt ) FD_TEST( res->largest_acked_sent_ts==exp_hi_ts );
    } else if( largest_acked != ULONG_MAX ) {
      now += (long)(fd_rng_uint( rng ) % 3000000U);
      ulong exp_lost  = 0UL;
      ulong exp_bytes = 0UL;
      ulong exp_hi_pn = ULONG_MAX;
      long  exp_next_ts = LONG_MAX;
      for( ulong i=0UL; i<ref_cnt; i++ ) {
        if( !ref[ i ].live ) continue;
        if( ref[ i ].pktnum >= largest_acked ) break;
        int pkt_lost  = (largest_acked - ref[ i ].pktnum) >= FD_SLOW_INFLIGHT_PKT_THRESHOLD;
        int time_lost = (now >= ref[ i ].sent_ts) &&
                        ((ulong)(now - ref[ i ].sent_ts) >= (ulong)loss_delay);
        if( pkt_lost || time_lost ) {
          ref[ i ].live = 0;
          exp_lost++;
          exp_bytes += ref[ i ].pkt_bytes;
          exp_hi_pn  = ref[ i ].pktnum;
        } else {
          exp_next_ts = ref[ i ].sent_ts + loss_delay;
          break;
        }
      }

      fd_slow_inflight_loss_res_t lres[1];
      fd_slow_inflight_loss_res_init( lres );
      while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, largest_acked, now, loss_delay, lres, NULL ) ) {}
      FD_TEST( lres->lost_cnt==exp_lost );
      FD_TEST( lres->lost_bytes==exp_bytes );
      FD_TEST( lres->largest_lost_pn==exp_hi_pn );
      FD_TEST( lres->next_loss_ts==exp_next_ts );
    }

    FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );
    long exp_oldest = -1L;
    for( ulong i=0UL; i<ref_cnt; i++ ) {
      if( ref[ i ].live ) {
        exp_oldest = ref[ i ].sent_ts;
        break;
      }
    }
    FD_TEST( fd_slow_inflight_next_sent_ts( list, pool )==exp_oldest );
  }

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( page_cnt==0U );
  FD_TEST( fd_slow_inflight_pool_free( pool )==TEST_POOL_MAX );
  FD_TEST( fd_slow_inflight_verify( list, pool, page_cnt )==0 );

  fd_rng_delete( fd_rng_leave( rng ) );
}

FD_UNIT_TEST( ack_range_fast_exit_and_loss_gate ) {
  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint page_cnt = 0U;

  for( ulong pn=100UL; pn<150UL; pn++ ) {
    FD_TEST( fd_slow_inflight_insert(
        list, pool, &page_cnt, 16U, pn, (long)(1000L + (long)(pn - 100UL) * 100L), 1200U,
        FD_SLOW_INFLIGHT_TYPE_STREAM,
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING ) != NULL );
  }
  FD_TEST( page_cnt == 3U );

  /* A stale range below the head page exits without walking the list. */
  fd_slow_inflight_ack_cursor_t cur[1];
  fd_slow_inflight_ack_cursor_init( cur, list );
  uint tail_before = cur->page_idx;
  fd_slow_inflight_ack_res_t res[1];
  fd_slow_inflight_ack_res_init( res );
  FD_TEST( fd_slow_inflight_ack_range_pop( cur, list, pool, &page_cnt, 0UL, 99UL, res, NULL ) == 0 );
  FD_TEST( cur->page_idx == tail_before );
  FD_TEST( res->acked_cnt == 0UL );
  FD_TEST( page_cnt == 3U );

  /* Time loss applies only when the head packet is older than largest_acked. */
  FD_TEST( fd_slow_inflight_next_loss_ts( list, pool, FD_SLOW_PN_NONE, 500L ) == LONG_MAX );
  FD_TEST( fd_slow_inflight_next_loss_ts( list, pool, 99UL,            500L ) == LONG_MAX );
  FD_TEST( fd_slow_inflight_next_loss_ts( list, pool, 100UL,           500L ) == LONG_MAX );
  FD_TEST( fd_slow_inflight_next_loss_ts( list, pool, 101UL,           500L ) == 1500L );

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( fd_slow_inflight_next_loss_ts( list, pool, 200UL, 500L ) == LONG_MAX );
  FD_TEST( page_cnt == 0U );
}

FD_UNIT_TEST( persistent_congestion_contiguous_run ) {
  fd_slow_inflight_page_t * pool = make_pool();
  fd_slow_inflight_list_t   list[1];
  fd_slow_inflight_list_new( list );
  uint  page_cnt = 0U;
  uchar ae_flags = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;

  /* An acknowledged packet in the middle breaks the contiguous lost run. */
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 0UL, 1000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 1UL, 2000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 2UL, 5000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 5UL, 6000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );

  fd_slow_ack_range_t acks[ 2 ] = { { 5UL, 5UL }, { 1UL, 1UL } };
  fd_slow_inflight_ack_res_t ares[1];
  ack_ranges( list, pool, &page_cnt, acks, 2U, ares );
  FD_TEST( ares->acked_cnt == 2UL );

  fd_slow_inflight_loss_res_t lres[1];
  fd_slow_inflight_loss_res_init( lres );
  while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, 5UL, 7000000000L, 100000000L, lres, NULL ) ) {}
  FD_TEST( lres->lost_cnt == 2UL );
  FD_TEST( lres->earliest_lost_sent_ts == 1000000000L );
  FD_TEST( lres->largest_lost_sent_ts  == 5000000000L );
  FD_TEST( lres->pc_earliest_ts == LONG_MAX );
  FD_TEST( lres->pc_latest_ts   == LONG_MIN );

  /* Multiple frames in one lost packet do not form a multi-packet run. */
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 10UL, 10000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 10UL, 10000000000L, 0U,
                                    FD_SLOW_INFLIGHT_TYPE_PING,   FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING ) != NULL );
  fd_slow_inflight_loss_res_init( lres );
  while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, 15UL, 12000000000L, 100000000L, lres, NULL ) ) {}
  FD_TEST( lres->lost_cnt == 2UL );
  FD_TEST( lres->pc_earliest_ts == LONG_MAX );
  FD_TEST( lres->pc_latest_ts   == LONG_MIN );

  /* Between two contiguous lost runs, the wider time span is recorded. */
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 20UL, 20000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 21UL, 20500000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 23UL, 21000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 24UL, 22000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 24UL, 22000000000L, 0U,
                                    FD_SLOW_INFLIGHT_TYPE_PING,   FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING ) != NULL );
  FD_TEST( fd_slow_inflight_insert( list, pool, &page_cnt, 8U, 25UL, 24000000000L, 1200U,
                                    FD_SLOW_INFLIGHT_TYPE_STREAM, ae_flags ) != NULL );

  fd_slow_inflight_loss_res_init( lres );
  while( fd_slow_inflight_loss_pop( list, pool, &page_cnt, 30UL, 25000000000L, 100000000L, lres, NULL ) ) {}
  FD_TEST( lres->lost_cnt == 6UL );
  FD_TEST( lres->pc_earliest_ts == 21000000000L );
  FD_TEST( lres->pc_latest_ts   == 24000000000L );

  fd_slow_inflight_remove_all( list, pool, &page_cnt );
  FD_TEST( page_cnt == 0U );
  FD_TEST( fd_slow_inflight_pool_free( pool ) == TEST_POOL_MAX );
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
