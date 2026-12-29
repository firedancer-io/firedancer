#include "fd_slow_inflight.h"

fd_slow_inflight_t *
fd_slow_inflight_insert( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         uint                      max_pages,
                         ulong                     pktnum,
                         long                      sent_ts,
                         ushort                    pkt_bytes,
                         uchar                     type ) {
  if( FD_UNLIKELY( !fd_slow_inflight_avail( list, pool, *page_cnt, max_pages, pktnum ) ) ) return NULL;

  fd_slow_inflight_page_t * tail = NULL;
  if( !fd_slow_inflight_list_is_empty( list, pool ) ) {
    tail = fd_slow_inflight_list_ele_peek_tail( list, pool );
    fd_slow_inflight_t const * last = &tail->ele[ tail->used_cnt - 1U ];
    FD_CHECK_CRIT( pktnum >= last->pktnum, "pktnum moved backwards" );
    sent_ts = fd_long_max( sent_ts, last->sent_ts );
  }

  if( FD_UNLIKELY( !tail || tail->used_cnt == FD_SLOW_INFLIGHT_PAGE_ELE_CNT ) ) {
    tail = fd_slow_inflight_pool_ele_acquire( pool );
    tail->pktnum_base = pktnum;
    tail->live_set    = 0U;
    tail->used_cnt    = 0U;
    fd_slow_inflight_list_ele_push_tail( list, tail, pool );
    (*page_cnt)++;
  }

  uint slot = tail->used_cnt++;
  tail->live_set |= 1U << slot;

  fd_slow_inflight_t * ele = &tail->ele[ slot ];
  fd_memset( ele, 0, sizeof(*ele) );
  ele->pktnum    = pktnum;
  ele->sent_ts   = sent_ts;
  ele->pkt_bytes = pkt_bytes;
  ele->type      = type;
  return ele;
}

/* slot_free clears a live slot of page and releases the page
   once it has none left. */

static inline void
slot_free( fd_slow_inflight_list_t * list,
           fd_slow_inflight_page_t * pool,
           uint *                    page_cnt,
           fd_slow_inflight_page_t * page,
           int                       slot ) {
  page->live_set = fd_uint_clear_bit( page->live_set, slot );
  if( page->live_set ) return;
  FD_CHECK_CRIT( *page_cnt > 0U, "inflight page_cnt underflow" );
  fd_slow_inflight_list_ele_remove( list, page, pool );
  fd_slow_inflight_pool_ele_release( pool, page );
  (*page_cnt)--;
}

int
fd_slow_inflight_ack_range_pop( fd_slow_inflight_ack_cursor_t * cursor,
                                fd_slow_inflight_list_t *       list,
                                fd_slow_inflight_page_t *       pool,
                                uint *                          page_cnt,
                                ulong                           lo,
                                ulong                           hi,
                                fd_slow_inflight_ack_res_t *    res,
                                fd_slow_inflight_t *            out_ele ) {
  if( FD_UNLIKELY( lo > hi || fd_slow_inflight_list_is_empty( list, pool ) ) ) return 0;
  if( FD_UNLIKELY( hi < pool[ list->head ].pktnum_base ) ) return 0;

  while( cursor->page_idx != UINT_MAX ) {
    fd_slow_inflight_page_t * page = &pool[ cursor->page_idx ];

    /* Move on once the rest of the page is above the range */
    if( !cursor->rem_live || page->pktnum_base > hi ) {
      fd_slow_inflight_ack_cursor_seek( cursor, pool, page->prev );
      continue;
    }

    int                        slot = fd_uint_find_msb( cursor->rem_live );
    fd_slow_inflight_t const * ele  = &page->ele[ slot ];
    if( ele->pktnum < lo ) return 0; /* left for lower ranges */
    cursor->rem_live = fd_uint_clear_bit( cursor->rem_live, slot );
    if( ele->pktnum > hi ) continue;

    if( !res->acked_cnt || ele->pktnum == res->largest_acked_pn ) { /* oldest frame of the newest packet */
      res->largest_acked_pn      = ele->pktnum;
      res->largest_acked_sent_ts = ele->sent_ts;
    }
    res->acked_cnt++;
    res->acked_bytes       += (ulong)ele->pkt_bytes;
    res->ack_eliciting_cnt += (ulong)( ele->type != FD_SLOW_INFLIGHT_TYPE_PADDING );
    if( out_ele ) *out_ele = *ele;

    /* Leave the page before it can be released */
    if( !cursor->rem_live ) fd_slow_inflight_ack_cursor_seek( cursor, pool, page->prev );
    slot_free( list, pool, page_cnt, page, slot );
    return 1;
  }
  return 0;
}

void
fd_slow_inflight_remove( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         ulong                     pktnum0,
                         ulong                     pktnum1 ) {
  if( FD_UNLIKELY( pktnum0 >= pktnum1 ) ) return;
  fd_slow_inflight_ack_res_t    res[1];
  fd_slow_inflight_ack_cursor_t cursor[1];
  fd_slow_inflight_ack_res_init( res );
  fd_slow_inflight_ack_cursor_seek( cursor, pool, list->tail );
  while( fd_slow_inflight_ack_range_pop( cursor, list, pool, page_cnt, pktnum0, pktnum1 - 1UL, res, NULL ) ) {}
}

ulong
fd_slow_inflight_remove_all( fd_slow_inflight_list_t * list,
                             fd_slow_inflight_page_t * pool,
                             uint *                    page_cnt ) {
  ulong bytes = 0UL;
  while( !fd_slow_inflight_list_is_empty( list, pool ) ) {
    fd_slow_inflight_page_t * page = fd_slow_inflight_list_ele_pop_head( list, pool );
    for( uint live=page->live_set; live; live=fd_uint_pop_lsb( live ) ) {
      fd_slow_inflight_t const * ele = &page->ele[ fd_uint_find_lsb( live ) ];
      bytes += (ulong)ele->pkt_bytes;
    }
    fd_slow_inflight_pool_ele_release( pool, page );
  }
  *page_cnt = 0U;
  return bytes;
}

/* track_lost_run extends or restarts the run of lost packets in
   res, and records the run that spans the most time.  It feeds the RFC
   9002 Section 7.6.2 persistent congestion check. */

static inline void
track_lost_run( fd_slow_inflight_loss_res_t * res,
                ulong                         pktnum,
                long                          sent_ts ) {
  if( pktnum + 1UL == res->run_next_pn ) return; /* another frame of the same packet */
  if( pktnum != res->run_next_pn ) res->run_earliest_ts = sent_ts;
  res->run_next_pn = pktnum + 1UL;
  if( sent_ts - res->run_earliest_ts > res->pc_latest_ts - res->pc_earliest_ts ) {
    res->pc_earliest_ts = res->run_earliest_ts;
    res->pc_latest_ts   = sent_ts;
  }
}

int
fd_slow_inflight_loss_pop( fd_slow_inflight_list_t *     list,
                           fd_slow_inflight_page_t *     pool,
                           uint *                        page_cnt,
                           ulong                         largest_acked,
                           long                          now,
                           long                          loss_delay,
                           fd_slow_inflight_loss_res_t * res,
                           fd_slow_inflight_t *          out_ele ) {
  fd_slow_inflight_t const * ele = fd_slow_inflight_peek_head( list, pool );
  if( !ele || !fd_slow_inflight_is_lost( ele->pktnum, ele->sent_ts, largest_acked, now, loss_delay ) ) return 0;

  res->lost_cnt++;
  res->lost_bytes          += (ulong)ele->pkt_bytes;
  res->largest_lost_sent_ts = ele->sent_ts;
  if( ele->type != FD_SLOW_INFLIGHT_TYPE_PADDING ) track_lost_run( res, ele->pktnum, ele->sent_ts );
  if( out_ele ) *out_ele = *ele;

  fd_slow_inflight_page_t * page = fd_slow_inflight_list_ele_peek_head( list, pool );
  slot_free( list, pool, page_cnt, page, (int)( ele - page->ele ) );
  return 1;
}

int
fd_slow_inflight_verify( fd_slow_inflight_list_t const * list,
                         fd_slow_inflight_page_t const * pool,
                         uint                            expected_page_cnt ) {

# define TEST(c) do {                                                            \
    if( FD_UNLIKELY( !(c) ) ) { FD_LOG_WARNING(( "FAIL: %s", #c )); return -1; } \
  } while(0)

  TEST( !fd_slow_inflight_list_verify( list, fd_slow_inflight_pool_max( pool ), pool ) );

  uint  cnt     = 0U;
  ulong prev_pn = 0UL;
  long  prev_ts = LONG_MIN;
  for( fd_slow_inflight_list_iter_t iter = fd_slow_inflight_list_iter_fwd_init( list, pool );
       !fd_slow_inflight_list_iter_done( iter, list, pool );
       iter = fd_slow_inflight_list_iter_fwd_next( iter, list, pool ) ) {
    fd_slow_inflight_page_t const * page = fd_slow_inflight_list_iter_ele_const( iter, list, pool );
    TEST( page->used_cnt && page->used_cnt <= FD_SLOW_INFLIGHT_PAGE_ELE_CNT );
    TEST( page->live_set && !(page->live_set >> page->used_cnt) );
    TEST( page->ele[ 0 ].pktnum == page->pktnum_base );
    for( uint i=0U; i<page->used_cnt; i++ ) {
      TEST( page->ele[ i ].pktnum  >= prev_pn && page->ele[ i ].pktnum <= FD_SLOW_PN_MAX );
      TEST( page->ele[ i ].sent_ts >= prev_ts );
      prev_pn = page->ele[ i ].pktnum;
      prev_ts = page->ele[ i ].sent_ts;
    }
    cnt++;
  }
  TEST( cnt == expected_page_cnt );

# undef TEST
  return 0;
}
