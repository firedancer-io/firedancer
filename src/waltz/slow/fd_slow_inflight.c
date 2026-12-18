#include "fd_slow_inflight.h"

fd_slow_inflight_t *
fd_slow_inflight_insert( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         uint                      max_pages,
                         ulong                     pktnum,
                         long                      sent_ts,
                         ushort                    pkt_bytes,
                         uchar                     type,
                         uchar                     flags ) {
  if( FD_UNLIKELY( pktnum > FD_SLOW_INFLIGHT_PKTNUM_MAX ) ) return NULL;

  fd_slow_inflight_page_t * tail = NULL;

  if( !fd_slow_inflight_list_is_empty( list, pool ) ) {
    fd_slow_inflight_page_t * cur = fd_slow_inflight_list_ele_peek_tail( list, pool );
    FD_DCHECK_CRIT( cur->used_cnt >= 1U && cur->used_cnt <= FD_SLOW_INFLIGHT_PAGE_ELE_CNT,
                    "inflight page used_cnt corrupt" );

    ulong last_pn = cur->pktnum_base + (ulong)cur->pktnum_range;
    FD_CHECK_CRIT( pktnum >= last_pn, "pktnum moved backwards" );

    long last_ts = cur->ele[ cur->used_cnt - 1U ].sent_ts;
    if( FD_UNLIKELY( sent_ts < last_ts ) ) sent_ts = last_ts;

    if( cur->used_cnt < FD_SLOW_INFLIGHT_PAGE_ELE_CNT &&
        (pktnum - cur->pktnum_base) <= (ulong)UINT_MAX ) {
      tail = cur;
    }
  }

  if( FD_UNLIKELY( !tail ) ) {
    if( FD_UNLIKELY( (page_cnt && *page_cnt >= max_pages) ||
                     !fd_slow_inflight_pool_free( pool ) ) ) {
      return NULL;
    }
    tail = fd_slow_inflight_pool_ele_acquire( pool );
    tail->pktnum_base  = pktnum;
    tail->pktnum_range = 0U;
    tail->live_set     = 0U;
    tail->used_cnt     = 0U;
    fd_slow_inflight_list_ele_push_tail( list, tail, pool );
    if( page_cnt ) (*page_cnt)++;
  }

  /* Strictly monotonic append; never backfill cleared bits. */
  uint slot = tail->used_cnt++;
  tail->live_set     |= (1U << slot);
  tail->pktnum_range  = (uint)( pktnum - tail->pktnum_base );

  fd_slow_inflight_t * ele = &tail->ele[ slot ];
  fd_memset( ele, 0, sizeof(*ele) );
  ele->pktnum    = pktnum;
  ele->sent_ts   = sent_ts;
  ele->pkt_bytes = pkt_bytes;
  ele->type      = type;
  ele->flags     = flags;
  return ele;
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
    ulong p_lo = page->pktnum_base;
    ulong p_hi = p_lo + (ulong)page->pktnum_range;

    if( !cursor->in_range ) {
      /* Page lies completely above [lo, hi]: step backward */
      if( p_lo > hi ) {
        cursor->page_idx = page->prev;
        continue;
      }
      /* Page lies completely below [lo, hi]: pause cursor here for lower ranges */
      if( p_hi < lo ) {
        return 0;
      }
      cursor->rem_live = page->live_set;
      cursor->in_range = 1U;
    }

    while( cursor->rem_live ) {
      uint i = (uint)fd_uint_find_lsb( cursor->rem_live );
      cursor->rem_live &= cursor->rem_live - 1U;
      fd_slow_inflight_t * ele = &page->ele[ i ];
      ulong pn = ele->pktnum;
      if( pn < lo ) continue;
      if( pn > hi ) {
        cursor->rem_live = 0U;
        break;
      }

      if( out_ele ) *out_ele = *ele;

      if( res ) {
        res->acked_cnt++;
        if( ele->flags & FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) {
          res->acked_bytes += (ulong)ele->pkt_bytes;
        }
        if( ele->flags & FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING ) {
          res->ack_eliciting_cnt++;
        }
        if( res->largest_acked_pn == ULONG_MAX || pn > res->largest_acked_pn ) {
          res->largest_acked_pn      = pn;
          res->largest_acked_sent_ts = ele->sent_ts;
        }
      }

      page->live_set &= ~(1U << i);
      if( page->live_set == 0U ) {
        uint cur_idx  = cursor->page_idx;
        uint prev_idx = page->prev;
        fd_slow_inflight_list_idx_remove( list, cur_idx, pool );
        fd_slow_inflight_pool_idx_release( pool, cur_idx );
        if( page_cnt ) {
          FD_CHECK_CRIT( *page_cnt > 0U, "inflight page_cnt underflow" );
          (*page_cnt)--;
        }
        cursor->page_idx = prev_idx;
        cursor->rem_live = 0U;
        cursor->in_range = 0U;
      }
      return 1;
    }

    /* Finished scanning this page for [lo, hi] */
    cursor->in_range = 0U;
    if( p_lo >= lo ) {
      /* All elements in page are >= lo, so no lower descending range can hit it */
      cursor->page_idx = page->prev;
    } else {
      /* Page still has live elements < lo; keep cursor on this page */
      return 0;
    }
  }

  return 0;
}

void
fd_slow_inflight_ack_ranges( fd_slow_inflight_list_t *    list,
                             fd_slow_inflight_page_t *    pool,
                             uint *                       page_cnt,
                             fd_slow_ack_range_t const *  ranges,
                             uint                         range_cnt,
                             fd_slow_inflight_ack_res_t * res ) {
  if( res ) fd_slow_inflight_ack_res_init( res );
  if( FD_UNLIKELY( !ranges || !range_cnt || fd_slow_inflight_list_is_empty( list, pool ) ) ) {
    return;
  }

  uint cap = fd_uint_min( range_cnt, FD_SLOW_INFLIGHT_ACK_RANGES_MAX );
  fd_slow_inflight_ack_cursor_t cursor[1];
  fd_slow_inflight_ack_cursor_init( cursor, list );

  ulong prev_lo = ULONG_MAX;
  for( uint r=0U; r<cap && cursor->page_idx != UINT_MAX; r++ ) {
    ulong lo = ranges[ r ].lo;
    ulong hi = ranges[ r ].hi;
    if( FD_UNLIKELY( lo > hi ) ) continue;
    if( r > 0U && FD_UNLIKELY( hi >= prev_lo ) ) {
      if( prev_lo == 0UL ) break;
      hi = prev_lo - 1UL;
      if( lo > hi ) continue;
    }
    while( fd_slow_inflight_ack_range_pop( cursor, list, pool, page_cnt, lo, hi, res, NULL ) ) {
    }
    prev_lo = lo;
  }
}

void
fd_slow_inflight_remove( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         ulong                     pktnum0,
                         ulong                     pktnum1 ) {
  if( FD_UNLIKELY( pktnum0 >= pktnum1 || fd_slow_inflight_list_is_empty( list, pool ) ) ) {
    return;
  }
  fd_slow_inflight_ack_cursor_t cursor[1];
  fd_slow_inflight_ack_cursor_init( cursor, list );
  while( fd_slow_inflight_ack_range_pop( cursor, list, pool, page_cnt,
                                         pktnum0, pktnum1 - 1UL, NULL, NULL ) ) {
  }
}

void
fd_slow_inflight_remove_all( fd_slow_inflight_list_t * list,
                             fd_slow_inflight_page_t * pool,
                             uint *                    page_cnt ) {
  while( !fd_slow_inflight_list_is_empty( list, pool ) ) {
    uint page_idx = (uint)fd_slow_inflight_list_idx_pop_head( list, pool );
    fd_slow_inflight_pool_idx_release( pool, page_idx );
  }
  if( page_cnt ) *page_cnt = 0U;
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
  if( FD_UNLIKELY( largest_acked == ULONG_MAX || fd_slow_inflight_list_is_empty( list, pool ) ) ) {
    return 0;
  }
  if( loss_delay < 0L ) loss_delay = 0L;

  uint                      page_idx = list->head;
  fd_slow_inflight_page_t * page     = &pool[ page_idx ];
  FD_DCHECK_CRIT( page->live_set != 0U, "invariant violation: empty inflight page" );

  uint                 i   = (uint)fd_uint_find_lsb( page->live_set );
  fd_slow_inflight_t * ele = &page->ele[ i ];

  if( ele->pktnum >= largest_acked ) {
    return 0;
  }

  int pkt_lost  = (largest_acked - ele->pktnum) >= FD_SLOW_INFLIGHT_PKT_THRESHOLD;
  int time_lost = (now >= ele->sent_ts) &&
                  (((ulong)now - (ulong)ele->sent_ts) >= (ulong)loss_delay);

  if( !(pkt_lost || time_lost) ) {
    if( res ) {
      ulong nl_u = (ulong)ele->sent_ts + (ulong)loss_delay;
      res->next_loss_ts = (nl_u < (ulong)ele->sent_ts || nl_u > (ulong)LONG_MAX)
                        ? LONG_MAX : (long)nl_u;
    }
    return 0;
  }

  if( out_ele ) *out_ele = *ele;

  if( res ) {
    res->lost_cnt++;
    if( ele->flags & FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) {
      res->lost_bytes += (ulong)ele->pkt_bytes;
    }
    if( res->earliest_lost_sent_ts == LONG_MAX || ele->sent_ts < res->earliest_lost_sent_ts ) {
      res->earliest_lost_sent_ts = ele->sent_ts;
    }
    res->largest_lost_sent_ts = ele->sent_ts;
    res->largest_lost_pn      = ele->pktnum;
  }

  page->live_set &= ~(1U << i);
  if( page->live_set == 0U ) {
    fd_slow_inflight_list_idx_remove( list, page_idx, pool );
    fd_slow_inflight_pool_idx_release( pool, page_idx );
    if( page_cnt ) {
      FD_CHECK_CRIT( *page_cnt > 0U, "inflight page_cnt underflow" );
      (*page_cnt)--;
    }
  }
  return 1;
}

void
fd_slow_inflight_detect_lost( fd_slow_inflight_list_t *     list,
                              fd_slow_inflight_page_t *     pool,
                              uint *                        page_cnt,
                              ulong                         largest_acked,
                              long                          now,
                              long                          loss_delay,
                              fd_slow_inflight_loss_res_t * res ) {
  if( res ) fd_slow_inflight_loss_res_init( res );
  while( fd_slow_inflight_loss_pop( list, pool, page_cnt, largest_acked, now, loss_delay, res, NULL ) ) {
  }
}

int
fd_slow_inflight_verify( fd_slow_inflight_list_t const * list,
                         fd_slow_inflight_page_t const * pool,
                         uint                            expected_page_cnt ) {
  if( fd_slow_inflight_list_is_empty( list, pool ) ) {
    if( list->head != UINT_MAX || list->tail != UINT_MAX ) return -1;
    if( expected_page_cnt != 0U ) return -2;
    return 0;
  }

  if( list->head == UINT_MAX || list->tail == UINT_MAX ) return -3;

  ulong pool_max  = fd_slow_inflight_pool_max( pool );
  uint  cnt       = 0U;
  uint  prev_idx  = UINT_MAX;
  uint  cur_idx   = list->head;
  ulong prev_pn   = 0UL;
  long  prev_ts   = LONG_MIN;
  int   have_prev = 0;

  while( cur_idx != UINT_MAX ) {
    if( (ulong)cur_idx >= pool_max ) return -4;
    if( cnt >= expected_page_cnt ) return -5;

    fd_slow_inflight_page_t const * page = &pool[ cur_idx ];
    if( page->prev != prev_idx ) return -6;
    if( page->used_cnt == 0U || page->used_cnt > FD_SLOW_INFLIGHT_PAGE_ELE_CNT ) return -7;
    if( page->live_set == 0U ) return -8;
    if( (page->live_set >> page->used_cnt) != 0U ) return -9;

    if( page->ele[ 0 ].pktnum != page->pktnum_base ) return -10;
    if( page->ele[ page->used_cnt - 1U ].pktnum !=
        page->pktnum_base + (ulong)page->pktnum_range ) return -11;

    for( uint i=0U; i<page->used_cnt; i++ ) {
      fd_slow_inflight_t const * ele = &page->ele[ i ];
      if( ele->pktnum > FD_SLOW_INFLIGHT_PKTNUM_MAX ) return -12;
      if( have_prev ) {
        if( ele->pktnum  < prev_pn ) return -13;
        if( ele->sent_ts < prev_ts ) return -14;
      }
      prev_pn   = ele->pktnum;
      prev_ts   = ele->sent_ts;
      have_prev = 1;
    }

    prev_idx = cur_idx;
    cur_idx  = page->next;
    cnt++;
  }

  if( prev_idx != list->tail ) return -15;
  if( cnt != expected_page_cnt ) return -16;
  return 0;
}
