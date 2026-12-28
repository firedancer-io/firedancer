#ifndef HEADER_fd_src_waltz_slow_fd_slow_inflight_h
#define HEADER_fd_src_waltz_slow_fd_slow_inflight_h

/* fd_slow_inflight.h -- Per-connection in-flight QUIC frame ledger

   Stores unacknowledged frames in fixed-size pages drawn from a shared
   pool.  Appends are strictly monotonic within each page without
   backfilling cleared slots, preserving packet number and send-time
   order across the list.  Emptied pages return immediately to the pool,
   and a per-connection quota bounds memory use. */

#include "fd_slow_base.h"
#include "fd_slow_ack.h"
#include "../../util/bits/fd_bits.h"
#include "../../util/log/fd_log.h"

#define FD_SLOW_INFLIGHT_TYPE_CRYPTO           ((uchar)1) /* handshake data */
#define FD_SLOW_INFLIGHT_TYPE_STREAM           ((uchar)3) /* stream data */
#define FD_SLOW_INFLIGHT_TYPE_PING             ((uchar)7) /* ping frame */
#define FD_SLOW_INFLIGHT_TYPE_DGRAM            ((uchar)8) /* RFC 9221 datagram */
#define FD_SLOW_INFLIGHT_TYPE_APP              ((uchar)9) /* app-tracked metadata */

#define FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT        ((uchar)(1U<<0)) /* counts toward bytes_in_flight */
#define FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING    ((uchar)(1U<<1)) /* elicits ACK */

#define FD_SLOW_INFLIGHT_PKTNUM_MAX            ((1UL<<62)-1UL)
#define FD_SLOW_INFLIGHT_PKT_THRESHOLD         (3UL)            /* RFC 9002 kPacketThreshold */

/* fd_slow_inflight_t records one transmitted frame until it is
   acknowledged or declared lost. */

struct fd_slow_inflight {
  ulong  pktnum;      /* full 62-bit QUIC packet number */
  long   sent_ts;     /* TX timestamp (ns) */
  ushort pkt_bytes;   /* bytes counted toward bytes_in_flight */
  uchar  type;        /* FD_SLOW_INFLIGHT_TYPE_* */
  uchar  flags;       /* FD_SLOW_INFLIGHT_FLAG_* */
  uint   _pad;

  union {
    struct {
      uint off;           /* 32-bit (4 GiB) offset keeps entry at 40B; bounded messages only */
      uint sz;
    } crypto;

    struct {
      ulong stream_id;
      uint  off;          /* 32-bit (4 GiB) offset keeps entry at 40B; bounded messages only */
      uint  sz  : 16;
      uint  fin :  1;
      uint  _r  : 15;
    } stream;

    struct {
      ulong tag;
      uint  aux0;
      uint  aux1;
    } app;
  };
};

typedef struct fd_slow_inflight fd_slow_inflight_t;

FD_STATIC_ASSERT( sizeof(fd_slow_inflight_t) == 40UL, fengshui );

/* fd_slow_inflight_page_t holds up to 24 in-flight frames for a single
   connection in a cache-aligned slab. */

#define FD_SLOW_INFLIGHT_PAGE_ELE_CNT (24U)

struct __attribute__((aligned(64))) fd_slow_inflight_page {
  uint  prev;
  uint  next;
  ulong pktnum_base;   /* packet number of first slot; fixed for page lifetime */
  uint  pktnum_range;  /* offset from pktnum_base to last appended slot */
  uint  live_set;      /* bitmask of slots still awaiting ACK or loss */
  uint  used_cnt;      /* monotonic count of slots appended to this page */
  uint  _pad[ 9 ];

  fd_slow_inflight_t ele[ FD_SLOW_INFLIGHT_PAGE_ELE_CNT ];
};

typedef struct fd_slow_inflight_page fd_slow_inflight_page_t;

FD_STATIC_ASSERT( sizeof (fd_slow_inflight_page_t) == 1024UL, fengshui );
FD_STATIC_ASSERT( alignof(fd_slow_inflight_page_t) ==   64UL, fengshui );

#define DLIST_NAME  fd_slow_inflight_list
#define DLIST_ELE_T fd_slow_inflight_page_t
#define DLIST_IDX_T uint
#include "../../util/tmpl/fd_dlist.c"

#define POOL_NAME  fd_slow_inflight_pool
#define POOL_T     fd_slow_inflight_page_t
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

/* fd_slow_inflight_ack_res_t summarizes an ACK processing pass. */

struct fd_slow_inflight_ack_res {
  ulong acked_bytes;           /* newly acknowledged in-flight bytes */
  ulong acked_cnt;             /* newly acknowledged frame count */
  ulong ack_eliciting_cnt;     /* newly acknowledged ACK-eliciting frame count */
  ulong largest_acked_pn;      /* highest newly acknowledged packet number, or ULONG_MAX */
  long  largest_acked_sent_ts; /* send timestamp of largest_acked_pn, or 0 */
};

typedef struct fd_slow_inflight_ack_res fd_slow_inflight_ack_res_t;

/* fd_slow_inflight_ack_cursor_t tracks backward iteration across
   descending ACK ranges within one ACK frame. */

struct fd_slow_inflight_ack_cursor {
  uint page_idx;
  uint rem_live;
  uint in_range : 1;
};

typedef struct fd_slow_inflight_ack_cursor fd_slow_inflight_ack_cursor_t;

/* fd_slow_inflight_loss_res_t summarizes a loss detection scan. */

struct fd_slow_inflight_loss_res {
  ulong lost_bytes;            /* newly lost in-flight bytes */
  ulong lost_cnt;              /* newly lost frame count */
  ulong largest_lost_pn;       /* highest newly lost packet number, or ULONG_MAX */
  long  earliest_lost_sent_ts; /* oldest newly lost send timestamp, or LONG_MAX */
  long  largest_lost_sent_ts;  /* newest newly lost send timestamp, or LONG_MIN */
  long  next_loss_ts;          /* next time-loss deadline, or LONG_MAX */
  ulong prev_lost_pn;          /* previous ACK-eliciting lost packet number */
  long  run_earliest_ts;       /* first send timestamp of active contiguous lost run */
  long  run_latest_ts;         /* last send timestamp of active contiguous lost run */
  long  pc_earliest_ts;        /* start of widest multi-packet contiguous lost run */
  long  pc_latest_ts;          /* end of widest multi-packet contiguous lost run */
};

typedef struct fd_slow_inflight_loss_res fd_slow_inflight_loss_res_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_inflight_ack_res_init resets an ACK summary accumulator. */

static inline void
fd_slow_inflight_ack_res_init( fd_slow_inflight_ack_res_t * res ) {
  res->acked_bytes           = 0UL;
  res->acked_cnt             = 0UL;
  res->ack_eliciting_cnt     = 0UL;
  res->largest_acked_pn      = ULONG_MAX;
  res->largest_acked_sent_ts = 0L;
}

/* fd_slow_inflight_loss_res_init resets a loss scan accumulator to
   empty sentinel values. */

static inline void
fd_slow_inflight_loss_res_init( fd_slow_inflight_loss_res_t * res ) {
  res->lost_bytes            = 0UL;
  res->lost_cnt              = 0UL;
  res->largest_lost_pn       = ULONG_MAX;
  res->earliest_lost_sent_ts = LONG_MAX;
  res->largest_lost_sent_ts  = LONG_MIN;
  res->next_loss_ts          = LONG_MAX;
  res->prev_lost_pn          = FD_SLOW_PN_NONE;
  res->run_earliest_ts       = LONG_MAX;
  res->run_latest_ts         = LONG_MIN;
  res->pc_earliest_ts        = LONG_MAX;
  res->pc_latest_ts          = LONG_MIN;
}

/* fd_slow_inflight_ack_cursor_init starts cursor at the tail of list
   for backward traversal across descending ACK ranges. */

static inline void
fd_slow_inflight_ack_cursor_init( fd_slow_inflight_ack_cursor_t * cursor,
                                  fd_slow_inflight_list_t const * list ) {
  cursor->page_idx = list->tail;
  cursor->rem_live = 0U;
  cursor->in_range = 0U;
}

/* fd_slow_inflight_avail returns 1 if another frame with pktnum can be
   appended within the page quota and pool capacity, 0 otherwise. */

FD_FN_PURE static inline int
fd_slow_inflight_avail( fd_slow_inflight_list_t const * list,
                        fd_slow_inflight_page_t const * pool,
                        uint                            page_cnt,
                        uint                            max_pages,
                        ulong                           pktnum ) {
  if( FD_UNLIKELY( pktnum > FD_SLOW_INFLIGHT_PKTNUM_MAX ) ) return 0;
  if( !fd_slow_inflight_list_is_empty( list, pool ) ) {
    fd_slow_inflight_page_t const * tail = fd_slow_inflight_list_ele_peek_tail_const( list, pool );
    if( tail->used_cnt < FD_SLOW_INFLIGHT_PAGE_ELE_CNT &&
        pktnum - tail->pktnum_base <= (ulong)UINT_MAX ) return 1;
  }
  return page_cnt < max_pages && fd_slow_inflight_pool_free( pool );
}

/* fd_slow_inflight_insert appends a frame with non-decreasing pktnum
   to list, returning NULL if pktnum is invalid or pages are exhausted. */

fd_slow_inflight_t *
fd_slow_inflight_insert( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         uint                      max_pages,
                         ulong                     pktnum,
                         long                      sent_ts,
                         ushort                    pkt_bytes,
                         uchar                     type,
                         uchar                     flags );

/* fd_slow_inflight_ack_range_pop pops the next newly acknowledged
   frame in the inclusive range, freeing emptied pages.  Returns 1 or 0. */

int
fd_slow_inflight_ack_range_pop( fd_slow_inflight_ack_cursor_t * cursor,
                                fd_slow_inflight_list_t *       list,
                                fd_slow_inflight_page_t *       pool,
                                uint *                          page_cnt,
                                ulong                           lo,
                                ulong                           hi,
                                fd_slow_inflight_ack_res_t *    res,
                                fd_slow_inflight_t *            out_ele );

/* fd_slow_inflight_remove discards all frames from pktnum0 up to
   pktnum1 exclusive, returning emptied pages to pool. */

void
fd_slow_inflight_remove( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         ulong                     pktnum0,
                         ulong                     pktnum1 );

/* fd_slow_inflight_remove_all clears list, returns all pages to pool,
   and resets the page count to zero. */

void
fd_slow_inflight_remove_all( fd_slow_inflight_list_t * list,
                             fd_slow_inflight_page_t * pool,
                             uint *                    page_cnt );

/* fd_slow_inflight_loss_pop pops the next frame declared lost under
   RFC 9002 Section 6.1, freeing emptied pages.  Returns 1 or 0. */

int
fd_slow_inflight_loss_pop( fd_slow_inflight_list_t *     list,
                           fd_slow_inflight_page_t *     pool,
                           uint *                        page_cnt,
                           ulong                         largest_acked,
                           long                          now,
                           long                          loss_delay,
                           fd_slow_inflight_loss_res_t * res,
                           fd_slow_inflight_t *          out_ele );

/* fd_slow_inflight_verify checks structural and ordering invariants of
   list.  Returns 0 when valid, or a negative error code. */

int
fd_slow_inflight_verify( fd_slow_inflight_list_t const * list,
                         fd_slow_inflight_page_t const * pool,
                         uint                            expected_page_cnt );

/* fd_slow_inflight_peek_head returns the oldest live in-flight frame,
   or NULL when list is empty. */

FD_FN_PURE static inline fd_slow_inflight_t const *
fd_slow_inflight_peek_head( fd_slow_inflight_list_t const * list,
                            fd_slow_inflight_page_t const * pool ) {
  if( fd_slow_inflight_list_is_empty( list, pool ) ) return NULL;

  fd_slow_inflight_page_t const * head =
      fd_slow_inflight_list_ele_peek_head_const( list, pool );
  FD_CHECK_CRIT( head->live_set, "invariant violation: inflight page has no elements" );

  uint ele_idx = (uint)fd_uint_find_lsb( head->live_set );
  FD_DCHECK_CRIT( ele_idx < head->used_cnt && head->used_cnt <= FD_SLOW_INFLIGHT_PAGE_ELE_CNT,
                  "inflight page bit set corrupt" );
  return &head->ele[ ele_idx ];
}

/* fd_slow_inflight_next_sent_ts returns the send timestamp of the
   oldest live frame, or -1 if list is empty. */

FD_FN_PURE static inline long
fd_slow_inflight_next_sent_ts( fd_slow_inflight_list_t const * list,
                               fd_slow_inflight_page_t const * pool ) {
  fd_slow_inflight_t const * head = fd_slow_inflight_peek_head( list, pool );
  return head ? head->sent_ts : -1L;
}

/* fd_slow_inflight_next_loss_ts returns the RFC 9002 Section 6.1.2
   time-loss deadline for the oldest unacknowledged frame, or LONG_MAX. */

FD_FN_PURE static inline long
fd_slow_inflight_next_loss_ts( fd_slow_inflight_list_t const * list,
                               fd_slow_inflight_page_t const * pool,
                               ulong                           largest_acked,
                               long                            loss_delay ) {
  if( largest_acked == FD_SLOW_PN_NONE ) return LONG_MAX;
  fd_slow_inflight_t const * head = fd_slow_inflight_peek_head( list, pool );
  if( !head || head->pktnum >= largest_acked ) return LONG_MAX;
  if( loss_delay <= 0L ) return head->sent_ts;
  ulong u = (ulong)head->sent_ts + (ulong)loss_delay;
  return (u < (ulong)head->sent_ts || u > (ulong)LONG_MAX) ? LONG_MAX : (long)u;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_inflight_h */
