#ifndef HEADER_fd_src_waltz_slow_fuzz_slow_common_h
#define HEADER_fd_src_waltz_slow_fuzz_slow_common_h

#if !FD_HAS_HOSTED
#error "This target requires FD_HAS_HOSTED"
#endif

#include <stdlib.h>
#include <string.h>

#include "../../util/fd_util.h"
#include "../../util/sanitize/fd_fuzz.h"

/* Shared libFuzzer initialization & little-endian byte readers for
   src/waltz/slow/ fuzz targets.  Not exported in Local.mk. */

static inline void
fuzz_slow_boot( int *    pargc,
                char *** pargv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( pargc, pargv );
  atexit( fd_halt );
# ifndef FD_DEBUG_MODE
  fd_log_level_core_set( 3 );
# endif
}

#ifndef FUZZ_SLOW_CUSTOM_INIT
int
LLVMFuzzerInitialize( int *    pargc,
                      char *** pargv ) {
  fuzz_slow_boot( pargc, pargv );
  return 0;
}
#endif

static inline ushort
read_u16_le( uchar const * p ) {
  ushort v;
  fd_memcpy( &v, p, sizeof(ushort) );
  return v;
}

static inline uint
read_u32_le( uchar const * p ) {
  uint v;
  fd_memcpy( &v, p, sizeof(uint) );
  return v;
}

static inline ulong
read_u64_le( uchar const * p ) {
  ulong v;
  fd_memcpy( &v, p, sizeof(ulong) );
  return v;
}

/* Fuzzer byte cursor *************************************************/

struct fuzz_cur {
  uchar const * data;
  ulong         sz;
  ulong         off;
};

typedef struct fuzz_cur fuzz_cur_t;

static inline ulong
fuzz_cur_rem( fuzz_cur_t const * c ) {
  return c->off < c->sz ? (c->sz - c->off) : 0UL;
}

static inline uchar
fuzz_cur_u8( fuzz_cur_t * c ) {
  if( FD_LIKELY( c->off < c->sz ) ) return c->data[ c->off++ ];
  return 0U;
}

static inline ushort
fuzz_cur_u16( fuzz_cur_t * c ) {
  ushort v = (ushort)fuzz_cur_u8( c );
  v |= (ushort)( (ushort)fuzz_cur_u8( c ) << 8 );
  return v;
}

static inline uchar const *
fuzz_cur_slice( fuzz_cur_t * c,
                ulong        want,
                ulong *      out_got ) {
  ulong rem = fuzz_cur_rem( c );
  ulong got = want < rem ? want : rem;
  uchar const * p = c->data + c->off;
  c->off += got;
  *out_got = got;
  return p;
}

#ifdef HEADER_fd_src_waltz_slow_test_slow_harness_h

/* Deep Engine Invariant Checker (shared by fuzz_slow_wire & actor) ***/

static inline ulong
fuzz_slow_sum_inflight_bytes( fd_slow_inflight_list_t const * list,
                              fd_slow_inflight_page_t const * pool ) {
  ulong total = 0UL;
  uint  idx   = list->head;
  uint  guard = 0U;
  while( idx != UINT_MAX ) {
    FD_TEST( ++guard <= 1024U );
    fd_slow_inflight_page_t const * pg = &pool[ idx ];
    uint live = pg->live_set;
    while( live ) {
      uint bit = (uint)fd_uint_find_lsb( live );
      live &= live - 1U;
      FD_TEST( bit < pg->used_cnt );
      if( pg->ele[ bit ].flags & FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT ) {
        total += (ulong)pg->ele[ bit ].pkt_bytes;
      }
    }
    idx = pg->next;
  }
  return total;
}

static inline void
fuzz_slow_verify_ep_invariants( slow_test_ep_t const * ep ) {
  FD_TEST( fd_slow_ip_guard_verify( ep->ip_guard ) == 0 );

  uint  active_conns = 0U;
  uint  active_hs    = 0U;
  ulong total_pages  = 0UL;
  ulong armed_timers = 0UL;

  for( uint i=0U; i<ep->cfg.conn_cnt; i++ ) {
    fd_slow_conn_t const * c = &ep->conn_pool[ i ];
    FD_TEST( c->conn_idx == i );
    if( c->state == FD_SLOW_CONN_STATE_INVALID ) {
      FD_TEST( c->hs_idx == FD_SLOW_IDX_NULL );
      FD_TEST( !c->in_cid_map );
      FD_TEST( c->inflight_page_cnt == 0U );
      FD_TEST( !c->timer_pto_armed  );
      FD_TEST( !c->timer_ack_armed  );
      FD_TEST( !c->timer_idle_armed );
      continue;
    }

    active_conns++;
    FD_TEST( fd_slow_inflight_verify( &c->inflight, ep->inflight_pool, c->inflight_page_cnt ) == 0 );
    total_pages += (ulong)c->inflight_page_cnt;

    ulong live_bytes = fuzz_slow_sum_inflight_bytes( &c->inflight, ep->inflight_pool );
    armed_timers += (ulong)c->timer_pto_armed + (ulong)c->timer_ack_armed + (ulong)c->timer_idle_armed;

    if( c->hs_idx != FD_SLOW_IDX_NULL ) {
      FD_TEST( c->hs_idx < ep->cfg.handshake_cnt );
      fd_slow_hs_t const * hs = &ep->hs_pool[ c->hs_idx ];
      FD_TEST( hs->active == 1U );
      FD_TEST( hs->conn_idx == i );

      for( uint lvl=0U; lvl<2U; lvl++ ) {
        FD_TEST( fd_slow_inflight_verify( &hs->inflight[ lvl ], ep->inflight_pool, hs->inflight_page_cnt[ lvl ] ) == 0 );
        total_pages += (ulong)hs->inflight_page_cnt[ lvl ];
        ulong lb = fuzz_slow_sum_inflight_bytes( &hs->inflight[ lvl ], ep->inflight_pool );
        FD_TEST( lb == hs->inflight_bytes[ lvl ] );
        live_bytes += lb;
      }

      if( ep->cfg.is_server ) {
        if( !hs->addr_validated ) {
          ulong max_tx = ( hs->rx_bytes_unval <= ULONG_MAX / 3UL )
                         ? ( 3UL * hs->rx_bytes_unval )
                         : ULONG_MAX;
          FD_TEST( hs->tx_bytes_unval <= max_tx );
        }
        FD_TEST( fd_slow_ip_guard_ip_cnt( ep->ip_guard, c->peer_ip4 ) <= ep->cfg.max_hs_per_ip );
        if( ep->cfg.max_hs_per_slash24 ) {
          FD_TEST( fd_slow_ip_guard_slash24_cnt( ep->ip_guard, c->peer_ip4 ) <= ep->cfg.max_hs_per_slash24 );
        }
      }
    }

    FD_TEST( (c->ctrl_pn == FD_SLOW_PN_NONE) == (c->ctrl_bytes == 0UL) );
    FD_TEST( live_bytes + c->ctrl_bytes == c->cc.bytes_in_flight );
  }

  FD_TEST( (ulong)active_conns == ep->metrics.conn_active_cnt );
  FD_TEST( active_conns + ep->conn_free_cnt == ep->cfg.conn_cnt );

  uint fcnt = 0U;
  uint fidx = ep->conn_free_head;
  while( fidx != FD_SLOW_IDX_NULL ) {
    FD_TEST( fidx < ep->cfg.conn_cnt );
    FD_TEST( ep->conn_pool[ fidx ].state == FD_SLOW_CONN_STATE_INVALID );
    fcnt++;
    FD_TEST( fcnt <= ep->cfg.conn_cnt );
    fidx = ep->conn_pool[ fidx ].free_next;
  }
  FD_TEST( fcnt == ep->conn_free_cnt );

  for( uint i=0U; i<ep->cfg.handshake_cnt; i++ ) {
    fd_slow_hs_t const * h = &ep->hs_pool[ i ];
    FD_TEST( h->hs_idx == i );
    if( h->active ) {
      active_hs++;
      FD_TEST( h->conn_idx < ep->cfg.conn_cnt );
      FD_TEST( ep->conn_pool[ h->conn_idx ].hs_idx == i );
    }
  }
  FD_TEST( (ulong)active_hs == ep->metrics.hs_active_cnt );
  if( ep->cfg.is_server ) {
    FD_TEST( fd_slow_ip_guard_active_cnt( ep->ip_guard ) == active_hs );
    FD_TEST( fd_slow_odcid_map_verify( &ep->odcid_map ) == 0 );
  } else {
    uint hfcnt = 0U;
    uint hfidx = ep->hs_free_head;
    while( hfidx != FD_SLOW_IDX_NULL ) {
      FD_TEST( hfidx < ep->cfg.handshake_cnt );
      FD_TEST( ep->hs_pool[ hfidx ].active == 0U );
      hfcnt++;
      FD_TEST( hfcnt <= ep->cfg.handshake_cnt );
      hfidx = ep->hs_pool[ hfidx ].free_next;
    }
    FD_TEST( active_hs + hfcnt == ep->cfg.handshake_cnt );
  }

  FD_TEST( total_pages + fd_slow_inflight_pool_free( ep->inflight_pool ) == (ulong)ep->cfg.inflight_page_cnt );
  FD_TEST( armed_timers == fd_wheel_cnt( &ep->wheel ) );
}

#endif /* HEADER_fd_src_waltz_slow_test_slow_harness_h */

#endif /* HEADER_fd_src_waltz_slow_fuzz_slow_common_h */
