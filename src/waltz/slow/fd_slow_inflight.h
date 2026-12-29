#ifndef HEADER_fd_src_waltz_slow_fd_slow_inflight_h
#define HEADER_fd_src_waltz_slow_fd_slow_inflight_h

/* fd_slow_inflight.h -- Per-connection in-flight QUIC frame ledger

   Stores unacknowledged frames in fixed-size pages drawn from a shared
   pool.  Slots are append-only, so packet numbers and send times never
   decrease along the list.  Emptied pages return immediately to the
   pool, and a per-connection quota bounds memory use. */

#include "fd_slow_base.h"
#include "fd_slow_frame.h"
#include "../../util/bits/fd_sat.h"
#include "../../util/log/fd_log.h"

/* All types but PADDING are ACK-eliciting */
#define FD_SLOW_INFLIGHT_TYPE_PADDING  ((uchar)0) /* padded packet without ACK-eliciting frames */
#define FD_SLOW_INFLIGHT_TYPE_CRYPTO   ((uchar)1) /* handshake data */
#define FD_SLOW_INFLIGHT_TYPE_STREAM   ((uchar)2) /* stream data */
#define FD_SLOW_INFLIGHT_TYPE_PING     ((uchar)3) /* ping frame */
#define FD_SLOW_INFLIGHT_TYPE_DGRAM    ((uchar)4) /* RFC 9221 datagram */

#define FD_SLOW_INFLIGHT_PKT_THRESHOLD (3UL)      /* RFC 9002 kPacketThreshold */

/* fd_slow_inflight_t records one transmitted frame until it is
   acknowledged or declared lost. */

struct fd_slow_inflight {
  ulong  pktnum;      /* full 62-bit QUIC packet number */
  long   sent_ts;     /* TX timestamp (ns) */
  ushort pkt_bytes;   /* bytes counted toward bytes_in_flight */
  uchar  type;        /* FD_SLOW_INFLIGHT_TYPE_* */

  struct {
    uint off;           /* 32 bits (4 GiB) keep the entry at 32 bytes */
    uint sz;
  } crypto;             /* CRYPTO only */
};

typedef struct fd_slow_inflight fd_slow_inflight_t;

FD_STATIC_ASSERT( sizeof(fd_slow_inflight_t) == 32UL, fengshui );

/* fd_slow_inflight_page_t holds up to 30 in-flight frames for a single
   connection in a cache-aligned slab. */

#define FD_SLOW_INFLIGHT_PAGE_ELE_CNT (30U)

struct __attribute__((aligned(64))) fd_slow_inflight_page {
  uint  prev;
  uint  next;
  ulong pktnum_base;  /* ele[ 0 ].pktnum, here so that ACK walks skip a page by its header */
  uint  live_set;     /* bitmask of slots still awaiting ACK or loss */
  uint  used_cnt;     /* count of slots appended to this page */
  uint  _pad[ 10 ];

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
  ulong largest_acked_pn;      /* highest newly acknowledged packet number, or FD_SLOW_PN_NONE */
  long  largest_acked_sent_ts; /* send timestamp of largest_acked_pn, or 0 */
};

typedef struct fd_slow_inflight_ack_res fd_slow_inflight_ack_res_t;

/* fd_slow_inflight_ack_cursor_t is the position of a backward walk
   across the descending packet number ranges of one ACK frame. */

struct fd_slow_inflight_ack_cursor {
  uint page_idx; /* current page, or UINT_MAX at the end */
  uint rem_live; /* live slots of the current page not visited yet */
};

typedef struct fd_slow_inflight_ack_cursor fd_slow_inflight_ack_cursor_t;

/* fd_slow_inflight_ack_iter_t walks the in-flight frames that an ACK
   frame acknowledges. */

struct fd_slow_inflight_ack_iter {
  fd_slow_ack_range_iter_t      range;
  fd_slow_inflight_ack_cursor_t cursor;
  ulong                         lo;     /* current range is [lo,hi] */
  ulong                         hi;
};

typedef struct fd_slow_inflight_ack_iter fd_slow_inflight_ack_iter_t;

/* fd_slow_inflight_loss_res_t summarizes a loss detection scan.  A run
   is a sequence of lost ACK-eliciting packets with contiguous packet
   numbers. */

struct fd_slow_inflight_loss_res {
  ulong lost_bytes;            /* newly lost in-flight bytes */
  ulong lost_cnt;              /* newly lost frame count */
  long  largest_lost_sent_ts;  /* newest newly lost send timestamp, or LONG_MIN */
  ulong run_next_pn;           /* packet number that extends the current run */
  long  run_earliest_ts;       /* first send timestamp of the current run */
  long  pc_earliest_ts;        /* first send timestamp of the longest run */
  long  pc_latest_ts;          /* last send timestamp of the longest run */
};

typedef struct fd_slow_inflight_loss_res fd_slow_inflight_loss_res_t;

FD_PROTOTYPES_BEGIN

/* fd_slow_inflight_ack_res_init resets an ACK summary accumulator. */

static inline void
fd_slow_inflight_ack_res_init( fd_slow_inflight_ack_res_t * res ) {
  *res = (fd_slow_inflight_ack_res_t){ .largest_acked_pn = FD_SLOW_PN_NONE };
}

/* fd_slow_inflight_loss_res_init resets a loss scan accumulator. */

static inline void
fd_slow_inflight_loss_res_init( fd_slow_inflight_loss_res_t * res ) {
  *res = (fd_slow_inflight_loss_res_t){
    .largest_lost_sent_ts = LONG_MIN,
    .run_next_pn          = FD_SLOW_PN_NONE
  };
}

/* fd_slow_inflight_ack_cursor_seek moves cursor to the newest live slot
   of a page.  An ACK walk starts at the tail page of the list. */

static inline void
fd_slow_inflight_ack_cursor_seek( fd_slow_inflight_ack_cursor_t * cursor,
                                  fd_slow_inflight_page_t const * pool,
                                  uint                            page_idx ) {
  cursor->page_idx = page_idx;
  cursor->rem_live = page_idx != UINT_MAX ? pool[ page_idx ].live_set : 0U;
}

/* fd_slow_inflight_avail returns 1 if another frame with pktnum can be
   appended within the page quota and pool capacity, 0 otherwise. */

FD_FN_PURE static inline int
fd_slow_inflight_avail( fd_slow_inflight_list_t const * list,
                        fd_slow_inflight_page_t const * pool,
                        uint                            page_cnt,
                        uint                            max_pages,
                        ulong                           pktnum ) {
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX ) ) return 0;
  if( !fd_slow_inflight_list_is_empty( list, pool ) ) {
    fd_slow_inflight_page_t const * tail = fd_slow_inflight_list_ele_peek_tail_const( list, pool );
    if( tail->used_cnt < FD_SLOW_INFLIGHT_PAGE_ELE_CNT ) return 1;
  }
  return page_cnt < max_pages && fd_slow_inflight_pool_free( pool );
}

/* fd_slow_inflight_insert appends a frame with non-decreasing pktnum
   to list.  pkt_bytes counts toward bytes_in_flight.  Returns the frame,
   or NULL if pktnum is invalid or pages are exhausted. */

fd_slow_inflight_t *
fd_slow_inflight_insert( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         uint                      max_pages,
                         ulong                     pktnum,
                         long                      sent_ts,
                         ushort                    pkt_bytes,
                         uchar                     type );

/* fd_slow_inflight_ack_range_pop pops the newest frame in the inclusive
   range at or below cursor and adds it to res, freeing emptied pages.
   Ranges passed with the same cursor must descend.  out_ele may be NULL.
   Returns 1 if a frame was popped, 0 otherwise. */

int
fd_slow_inflight_ack_range_pop( fd_slow_inflight_ack_cursor_t * cursor,
                                fd_slow_inflight_list_t *       list,
                                fd_slow_inflight_page_t *       pool,
                                uint *                          page_cnt,
                                ulong                           lo,
                                ulong                           hi,
                                fd_slow_inflight_ack_res_t *    res,
                                fd_slow_inflight_t *            out_ele );

/* fd_slow_inflight_ack_iter_init starts a walk over the frames in list
   acknowledged by ack. */

static inline void
fd_slow_inflight_ack_iter_init( fd_slow_inflight_ack_iter_t *   iter,
                                fd_slow_inflight_list_t const * list,
                                fd_slow_inflight_page_t const * pool,
                                fd_slow_frame_ack_t const *     ack ) {
  fd_slow_ack_range_iter_init( &iter->range, ack, FD_SLOW_FRAME_ACK_RANGE_MAX );
  fd_slow_inflight_ack_cursor_seek( &iter->cursor, pool, list->tail );
  fd_slow_ack_range_iter_next( &iter->range, &iter->lo, &iter->hi );
}

/* fd_slow_inflight_ack_iter_pop pops the next acknowledged frame, like
   fd_slow_inflight_ack_range_pop.  Returns 0 when done. */

static inline int
fd_slow_inflight_ack_iter_pop( fd_slow_inflight_ack_iter_t * iter,
                               fd_slow_inflight_list_t *     list,
                               fd_slow_inflight_page_t *     pool,
                               uint *                        page_cnt,
                               fd_slow_inflight_ack_res_t *  res,
                               fd_slow_inflight_t *          out_ele ) {
  do {
    if( fd_slow_inflight_ack_range_pop( &iter->cursor, list, pool, page_cnt, iter->lo, iter->hi, res, out_ele ) ) return 1;
  } while( fd_slow_ack_range_iter_next( &iter->range, &iter->lo, &iter->hi ) );
  return 0;
}

/* fd_slow_inflight_remove discards all frames from pktnum0 up to
   pktnum1 exclusive, returning emptied pages to pool. */

void
fd_slow_inflight_remove( fd_slow_inflight_list_t * list,
                         fd_slow_inflight_page_t * pool,
                         uint *                    page_cnt,
                         ulong                     pktnum0,
                         ulong                     pktnum1 );

/* fd_slow_inflight_remove_all clears list, returns all pages to pool,
   and resets the page count to zero.  Returns the bytes in flight that
   the removed frames accounted for. */

ulong
fd_slow_inflight_remove_all( fd_slow_inflight_list_t * list,
                             fd_slow_inflight_page_t * pool,
                             uint *                    page_cnt );

/* fd_slow_inflight_loss_pop pops the next frame declared lost under
   RFC 9002 Section 6.1 and adds it to res, freeing emptied pages.
   out_ele may be NULL.  Returns 1 if a frame was popped, 0 otherwise. */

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
   list.  Returns 0 when valid.  Logs a warning and returns -1 if not. */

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

/* fd_slow_inflight_loss_ts returns the RFC 9002 Section 6.1.2 time at
   which an unacknowledged packet is lost, or LONG_MAX while no later
   packet has been acknowledged. */

FD_FN_CONST static inline long
fd_slow_inflight_loss_ts( ulong pktnum,
                          long  sent_ts,
                          ulong largest_acked,
                          long  loss_delay ) {
  if( largest_acked == FD_SLOW_PN_NONE || pktnum >= largest_acked ) return LONG_MAX;
  return fd_long_sat_add( sent_ts, loss_delay );
}

/* fd_slow_inflight_is_lost returns 1 if an unacknowledged packet is lost
   at now by the RFC 9002 Section 6.1 packet or time threshold. */

FD_FN_CONST static inline int
fd_slow_inflight_is_lost( ulong pktnum,
                          long  sent_ts,
                          ulong largest_acked,
                          long  now,
                          long  loss_delay ) {
  if( largest_acked == FD_SLOW_PN_NONE || pktnum >= largest_acked ) return 0;
  return largest_acked - pktnum >= FD_SLOW_INFLIGHT_PKT_THRESHOLD ||
         ( now >= sent_ts && (ulong)now - (ulong)sent_ts >= (ulong)loss_delay );
}

/* fd_slow_inflight_next_loss_ts returns the time-loss deadline of the
   oldest frame in list, or LONG_MAX. */

FD_FN_PURE static inline long
fd_slow_inflight_next_loss_ts( fd_slow_inflight_list_t const * list,
                               fd_slow_inflight_page_t const * pool,
                               ulong                           largest_acked,
                               long                            loss_delay ) {
  fd_slow_inflight_t const * head = fd_slow_inflight_peek_head( list, pool );
  return head ? fd_slow_inflight_loss_ts( head->pktnum, head->sent_ts, largest_acked, loss_delay ) : LONG_MAX;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_inflight_h */
