#ifndef HEADER_fd_src_waltz_slow_fd_slow_inflight_h
#define HEADER_fd_src_waltz_slow_fd_slow_inflight_h

/* fd_slow_inflight.h -- Per-connection in-flight QUIC frame tracking

   Stores in-flight frames in 1024-byte pages backed by a shared pool.
   Appends are strictly monotonic within each page (cleared slots are
   never backfilled), preserving ascending packet number and send-time
   order across the connection list.  Emptied pages are immediately
   returned to the pool, and a per-connection page quota bounds pool
   usage. */

#include "fd_slow_base.h"
#include "fd_slow_ack.h"
#include "../../util/bits/fd_bits.h"
#include "../../util/log/fd_log.h"

#define FD_SLOW_INFLIGHT_TYPE_NULL             ((uchar)0) /* not used */
#define FD_SLOW_INFLIGHT_TYPE_CRYPTO           ((uchar)1) /* handshake data */
#define FD_SLOW_INFLIGHT_TYPE_HS_DONE          ((uchar)2) /* handshake done */
#define FD_SLOW_INFLIGHT_TYPE_STREAM           ((uchar)3) /* stream data */
#define FD_SLOW_INFLIGHT_TYPE_RST_STREAM       ((uchar)4) /* reset stream */
#define FD_SLOW_INFLIGHT_TYPE_CONN_QUOTA       ((uchar)5) /* quota: max streams, max data */
#define FD_SLOW_INFLIGHT_TYPE_MAX_STREAM_DATA  ((uchar)6) /* quota: max stream data */
#define FD_SLOW_INFLIGHT_TYPE_PING             ((uchar)7) /* ping frame */
#define FD_SLOW_INFLIGHT_TYPE_DGRAM            ((uchar)8) /* RFC 9221 datagram */
#define FD_SLOW_INFLIGHT_TYPE_APP              ((uchar)9) /* app-tracked metadata */

#define FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT        ((uchar)(1U<<0)) /* counts toward bytes_in_flight */
#define FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING    ((uchar)(1U<<1)) /* elicits ACK */

#define FD_SLOW_INFLIGHT_PKTNUM_MAX            ((1UL<<62)-1UL)
#define FD_SLOW_INFLIGHT_ACK_RANGES_MAX        (64U)
#define FD_SLOW_INFLIGHT_PKT_THRESHOLD         (3UL)            /* RFC 9002 kPacketThreshold */

/* fd_slow_inflight_t represents a single inflight frame.  Created when
   transmitting a frame, popped by value when acknowledged or declared
   lost. */

struct fd_slow_inflight {
  ulong  pktnum;      /* full 62-bit QUIC packet number */
  long   sent_ts;     /* TX timestamp (ns) */
  ushort pkt_bytes;   /* bytes counted toward bytes_in_flight */
  uchar  type;        /* FD_SLOW_INFLIGHT_TYPE_* */
  uchar  flags;       /* FD_SLOW_INFLIGHT_FLAG_* */
  uint   _pad;

  union {
    struct {
      uint off;
      uint sz;
    } crypto;

    struct {
      ulong stream_id;
      uint  off;
      uint  sz  : 16;
      uint  fin :  1;
      uint  _r  : 15;
    } stream;

    struct {
      ulong stream_id;
    } rst_stream;

    struct {
      ulong stream_id;
    } max_stream_data;

    struct {
      ulong tag;
      uint  aux0;
      uint  aux1;
    } app;
  };
};

typedef struct fd_slow_inflight fd_slow_inflight_t;

FD_STATIC_ASSERT( sizeof(fd_slow_inflight_t) == 40UL, fengshui );

/* fd_slow_inflight_page_t holds up to 24 in-flight frames on the same
   connection in a 64B-aligned 1024B slab. */

#define FD_SLOW_INFLIGHT_PAGE_ELE_CNT (24U)

struct __attribute__((aligned(64))) fd_slow_inflight_page {
  uint  prev;
  uint  next;
  ulong pktnum_base;   /* pktnum of ele[0]; immutable for page lifetime */
  uint  pktnum_range;  /* pktnum_base + pktnum_range == pktnum of ele[used_cnt-1] */
  uint  live_set;      /* bit i (0..used_cnt-1) == 1 iff ele[i] is still in-flight */
  uint  used_cnt;      /* monotonic high-water slot count in [1, 24] */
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
  ulong acked_bytes;           /* sum of pkt_bytes for newly-ACKed IN_FLIGHT frames */
  ulong acked_cnt;             /* count of newly-ACKed frames */
  ulong ack_eliciting_cnt;     /* count of newly-ACKed ACK_ELICITING frames */
  ulong largest_acked_pn;      /* highest newly-ACKed pktnum (ULONG_MAX if none) */
  long  largest_acked_sent_ts; /* sent_ts of largest_acked_pn (0 if none) */
};

typedef struct fd_slow_inflight_ack_res fd_slow_inflight_ack_res_t;

/* fd_slow_inflight_ack_cursor_t holds the backward pull-iterator state
   across descending ACK ranges within a single ACK frame. */

struct fd_slow_inflight_ack_cursor {
  uint page_idx;
  uint rem_live;
  uint in_range : 1;
};

typedef struct fd_slow_inflight_ack_cursor fd_slow_inflight_ack_cursor_t;

/* fd_slow_inflight_loss_res_t summarizes a loss detection scan. */

struct fd_slow_inflight_loss_res {
  ulong lost_bytes;            /* sum of pkt_bytes for newly-lost IN_FLIGHT frames */
  ulong lost_cnt;              /* count of newly-lost frames */
  ulong largest_lost_pn;       /* highest newly-lost pktnum (ULONG_MAX if none) */
  long  earliest_lost_sent_ts; /* sent_ts of oldest newly-lost frame (LONG_MAX if none) */
  long  largest_lost_sent_ts;  /* sent_ts of newest newly-lost frame (LONG_MIN if none) */
  long  next_loss_ts;          /* earliest loss deadline < largest_acked, or LONG_MAX */
};

typedef struct fd_slow_inflight_loss_res fd_slow_inflight_loss_res_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_inflight_ack_res_init zeroes an ACK summary accumulator. */

static inline void
fd_slow_inflight_ack_res_init( fd_slow_inflight_ack_res_t * res ) {
  res->acked_bytes           = 0UL;
  res->acked_cnt             = 0UL;
  res->ack_eliciting_cnt     = 0UL;
  res->largest_acked_pn      = ULONG_MAX;
  res->largest_acked_sent_ts = 0L;
}

/* fd_slow_inflight_loss_res_init initializes a loss scan accumulator to
   empty sentinel values. */

static inline void
fd_slow_inflight_loss_res_init( fd_slow_inflight_loss_res_t * res ) {
  res->lost_bytes            = 0UL;
  res->lost_cnt              = 0UL;
  res->largest_lost_pn       = ULONG_MAX;
  res->earliest_lost_sent_ts = LONG_MAX;
  res->largest_lost_sent_ts  = LONG_MIN;
  res->next_loss_ts          = LONG_MAX;
}

/* fd_slow_inflight_ack_cursor_init positions cursor at the tail of list
   for backward traversal across descending ACK ranges. */

static inline void
fd_slow_inflight_ack_cursor_init( fd_slow_inflight_ack_cursor_t * cursor,
                                  fd_slow_inflight_list_t const * list ) {
  cursor->page_idx = list->tail;
  cursor->rem_live = 0U;
  cursor->in_range = 0U;
}

/* fd_slow_inflight_insert appends a frame with non-decreasing pktnum to
   the tail of list.  Returns NULL if pktnum > 2^62 - 1, max_pages is
   reached, or pool is exhausted. */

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

/* fd_slow_inflight_ack_range_pop pops the next newly-ACKed frame in
   [lo, hi] walking backward from cursor, optionally copying it into
   *out_ele and accumulating into *res, and releases emptied pages.
   Returns 1 if a frame was popped, 0 when [lo, hi] is exhausted. */

int
fd_slow_inflight_ack_range_pop( fd_slow_inflight_ack_cursor_t * cursor,
                                fd_slow_inflight_list_t *       list,
                                fd_slow_inflight_page_t *       pool,
                                uint *                          page_cnt,
                                ulong                           lo,
                                ulong                           hi,
                                fd_slow_inflight_ack_res_t *    res,
                                fd_slow_inflight_t *            out_ele );

/* fd_slow_inflight_ack_ranges processes up to min(range_cnt, 64)
   descending inclusive ACK ranges in a single backward pass, writing
   summary statistics to *res. */

void
fd_slow_inflight_ack_ranges( fd_slow_inflight_list_t *    list,
                             fd_slow_inflight_page_t *    pool,
                             uint *                       page_cnt,
                             fd_slow_ack_range_t const *  ranges,
                             uint                         range_cnt,
                             fd_slow_inflight_ack_res_t * res );

/* fd_slow_inflight_remove removes all frames with pktnum in the
   half-open range [pktnum0, pktnum1), returning emptied pages to pool. */

void
fd_slow_inflight_remove( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         ulong                     pktnum0,
                         ulong                     pktnum1 );

/* fd_slow_inflight_remove_all removes all frames and returns every page
   in list back to pool, resetting *page_cnt to 0. */

void
fd_slow_inflight_remove_all( fd_slow_inflight_list_t * list,
                             fd_slow_inflight_page_t * pool,
                             uint *                    page_cnt );

/* fd_slow_inflight_loss_pop pops the next RFC 9002 Section 6.1 lost
   frame from the head of list, updating *res and *out_ele (if non-NULL)
   and releasing emptied pages.  Returns 1 if a frame was popped, 0 when
   done (updating res->next_loss_ts if res is non-NULL). */

int
fd_slow_inflight_loss_pop( fd_slow_inflight_list_t *     list,
                           fd_slow_inflight_page_t *     pool,
                           uint *                        page_cnt,
                           ulong                         largest_acked,
                           long                          now,
                           long                          loss_delay,
                           fd_slow_inflight_loss_res_t * res,
                           fd_slow_inflight_t *          out_ele );

/* fd_slow_inflight_detect_lost drains all currently lost frames in a
   forward scan, writing summary statistics to *res. */

void
fd_slow_inflight_detect_lost( fd_slow_inflight_list_t *     list,
                              fd_slow_inflight_page_t *     pool,
                              uint *                        page_cnt,
                              ulong                         largest_acked,
                              long                          now,
                              long                          loss_delay,
                              fd_slow_inflight_loss_res_t * res );

/* fd_slow_inflight_verify checks all structural and ordering invariants
   of list.  Returns 0 if valid, or a non-zero error code on violation. */

int
fd_slow_inflight_verify( fd_slow_inflight_list_t const * list,
                         fd_slow_inflight_page_t const * pool,
                         uint                            expected_page_cnt );

/* fd_slow_inflight_peek_head returns a pointer to the oldest live
   inflight frame (head->ele[lsb(head->live_set)]), or NULL if empty. */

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

/* fd_slow_inflight_next_sent_ts returns the sent_ts of the oldest live
   inflight frame, or -1L if empty. */

FD_FN_PURE static inline long
fd_slow_inflight_next_sent_ts( fd_slow_inflight_list_t const * list,
                               fd_slow_inflight_page_t const * pool ) {
  fd_slow_inflight_t const * head = fd_slow_inflight_peek_head( list, pool );
  return head ? head->sent_ts : -1L;
}

/* fd_slow_inflight_next_timeout returns the earliest time-threshold
   loss timestamp (oldest_sent_ts + loss_delay), or LONG_MAX if empty. */

FD_FN_PURE static inline long
fd_slow_inflight_next_timeout( fd_slow_inflight_list_t const * list,
                               fd_slow_inflight_page_t const * pool,
                               long                            loss_delay ) {
  if( fd_slow_inflight_list_is_empty( list, pool ) ) return LONG_MAX;
  long ts = fd_slow_inflight_next_sent_ts( list, pool );
  if( loss_delay <= 0L ) return ts;
  ulong u = (ulong)ts + (ulong)loss_delay;
  return (u < (ulong)ts || u > (ulong)LONG_MAX) ? LONG_MAX : (long)u;
}

/* fd_slow_inflight_next_loss_ts returns the RFC 9002 Section 6.1.2
   time-loss deadline (head->sent_ts + loss_delay) only when
   largest_acked != FD_SLOW_PN_NONE and head->pktnum < largest_acked,
   or LONG_MAX otherwise. */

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
