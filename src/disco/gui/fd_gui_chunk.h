#ifndef HEADER_fd_src_disco_gui_fd_gui_chunk_h
#define HEADER_fd_src_disco_gui_fd_gui_chunk_h

/* fd_gui_chunk caches zstd-compressed, FD_GUI_CHUNK_NS-aligned JSON
   chunk frames for raw timeline queries once final (FD_GUI_CHUNK_FINAL_NS
   past chunk end). Cached chunks are frozen; late rows are counted only. */

#include "fd_gui_shred.h"

#define FD_GUI_CHUNK_NS           (100000000L)
#define FD_GUI_CHUNK_CACHE_SZ     (64UL<<20)
#define FD_GUI_CHUNK_CACHE_ALIGN  (64UL)
#define FD_GUI_CHUNK_IDX_CNT      (4096UL)
#define FD_GUI_CHUNK_SZ_MAX       (4UL<<20)
#define FD_GUI_CHUNK_QUERY_MAX    (300UL)
#define FD_GUI_CHUNK_RESPONSE_MAX (16UL<<20)
#define FD_GUI_CHUNK_FINAL_NS     (200000000L)

#define FD_GUI_CHUNK_KIND_TILE_STATES_TXN   (0)
#define FD_GUI_CHUNK_KIND_TILE_STATES_BATCH (1)
#define FD_GUI_CHUNK_KIND_TXN_META          (2)
#define FD_GUI_CHUNK_KIND_REVENUE_TXN       (3)
#define FD_GUI_CHUNK_KIND_REVENUE_BATCH     (4)
#define FD_GUI_CHUNK_KIND_SHREDS            (5)
#define FD_GUI_CHUNK_KIND_FEC               (6)
#define FD_GUI_CHUNK_KIND_CNT               (7)

#define FD_GUI_CHUNK_MASK( kind ) (1UL<<(kind))

struct fd_gui_chunk_entry {
  ulong chunk;
  ulong pos;
  ulong len;
};
typedef struct fd_gui_chunk_entry fd_gui_chunk_entry_t;

struct fd_gui_chunk {
  uchar * data;  /* FD_GUI_CHUNK_CACHE_SZ bytes, NULL disables cache */
  ulong   wr;
  ulong   hi;
  long    now;

  int     mode;  /* stage bare chunk object instead of full envelope */
  int     limit;

  ulong   hit_cnt;
  ulong   miss_cnt;
  ulong   late_cnt;
  ulong   fallback_cnt;

  ulong   sep_sz;   uchar sep  [ 32 ]; /* compressed "," */
  ulong   close_sz; uchar close[ 32 ]; /* compressed "]}}" */

  fd_gui_chunk_entry_t idx[ FD_GUI_CHUNK_KIND_CNT ][ FD_GUI_CHUNK_IDX_CNT ];
};
typedef struct fd_gui_chunk fd_gui_chunk_t;

#define FD_GUI_CHUNK_RUN_MAX                   (30UL)
#define FD_GUI_CHUNK_RUN_ROW_MAX               (131072UL)
#define FD_GUI_CHUNK_RUN_SETS                  (3UL)

struct fd_gui_chunk_run {
  int   active;
  ulong size[ FD_GUI_CHUNK_KIND_CNT ];
  ulong k0;
  ulong k1;
  int   dbi[ FD_GUI_CHUNK_RUN_SETS ];
  ulong off[ FD_GUI_CHUNK_RUN_SETS ][ FD_GUI_CHUNK_RUN_MAX+1UL ];
  ulong ev_off[ FD_GUI_CHUNK_RUN_MAX+1UL ];
  union {
    void const *         rows[ FD_GUI_CHUNK_RUN_ROW_MAX ];
    fd_gui_shred_event_t ev  [ FD_GUI_CHUNK_RUN_ROW_MAX ];
  };
  union {
    struct { void const * rec; uint ka; uint kb; } tmp   [ FD_GUI_CHUNK_RUN_ROW_MAX ];
    fd_gui_shred_event_t                           ev_tmp[ FD_GUI_CHUNK_RUN_ROW_MAX ];
  };
};
typedef struct fd_gui_chunk_run fd_gui_chunk_run_t;

FD_PROTOTYPES_BEGIN

static inline long
fd_gui_chunk_final_ns( fd_gui_chunk_t const * c,
                       int                    kind ) {
  (void)c; (void)kind;
  return FD_GUI_CHUNK_FINAL_NS;
}

static inline ulong
fd_gui_chunk_edge( fd_gui_chunk_t const * c,
                   int                    kind ) {
  long t = c->now - fd_gui_chunk_final_ns( c, kind );
  return t>0L ? (ulong)(t/FD_GUI_CHUNK_NS) : 0UL;
}

void
fd_gui_chunk_init( fd_gui_chunk_t * c,
                   void *           data );

static inline fd_gui_chunk_entry_t const *
fd_gui_chunk_get( fd_gui_chunk_t const * c,
                  int                    kind,
                  ulong                  k ) {
  fd_gui_chunk_entry_t const * e = &c->idx[ kind ][ k%FD_GUI_CHUNK_IDX_CNT ];
  if( e->chunk!=k || e->pos+FD_GUI_CHUNK_CACHE_SZ<c->hi ) return NULL;
  return e;
}

static inline uchar const *
fd_gui_chunk_bytes( fd_gui_chunk_t const *       c,
                    fd_gui_chunk_entry_t const * e ) {
  return c->data + e->pos%FD_GUI_CHUNK_CACHE_SZ;
}

uchar *
fd_gui_chunk_prepare( fd_gui_chunk_t * c );

void
fd_gui_chunk_publish( fd_gui_chunk_t * c,
                      int              kind,
                      ulong            k,
                      ulong            len );

void
fd_gui_chunk_note( fd_gui_chunk_t * c,
                   ulong            kind_mask,
                   long             lo,
                   long             hi );

static inline long
fd_gui_chunk_lo( long a,
                 long b ) {
  if( a<=0L ) return b;
  if( b<=0L ) return a;
  return fd_long_min( a, b );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_gui_fd_gui_chunk_h */
