#include "fd_event_file_sink.h"
#include "fd_circq.h"
#include "fd_event_client.h"
#include "generated/fd_event_gen.h"
#include "../../util/io/fd_io.h"
#include "../../util/log/fd_log.h"

#include <errno.h>

/* Sized for any single runtime event (largest runtime event is ~48 KiB
   serialized).  Each event is written and popped immediately so the
   circq never holds more than one message at a time. */
#define FD_EVENT_FILE_SINK_CIRCQ_SZ   (1UL<<20)
#define FD_EVENT_FILE_SINK_GATHER_MAX (256UL<<10)

struct fd_event_file_sink {
  fd_event_reporter_t reporter[1];
  fd_circq_t *        circq;
  fd_event_client_t * client;
  uchar *             gather_buf;
  int                 fd;
  ulong               seq;
};

static inline ulong
encode_varint( uchar out[10],
               ulong val ) {
  ulong n = 0UL;
  while( val>=0x80UL ) {
    out[ n++ ] = (uchar)((val & 0x7FUL) | 0x80UL);
    val >>= 7;
  }
  out[ n++ ] = (uchar)val;
  return n;
}

static void
write_all( int           fd,
           void const *  buf,
           ulong         sz ) {
  ulong wsz = 0UL;
  int err = fd_io_write( fd, buf, sz, sz, &wsz );
  if( FD_UNLIKELY( err || wsz!=sz ) ) {
    FD_LOG_ERR(( "fd_event_file_sink: write(%lu bytes) failed (%i-%s)", sz, err, fd_io_strerror( err ) ));
  }
}

static void
fd_event_file_sink_emit_( fd_event_reporter_t *         r,
                          ulong                         type,
                          fd_event_report_iov_t const * iov,
                          ulong                         iov_cnt ) {
  fd_event_file_sink_t * sink = (fd_event_file_sink_t *)r;
  if( FD_UNLIKELY( type==FD_EVENT_TYPE_METRICS_TRIGGER ) ) return;

  void const * ev = NULL;
  ulong        sz = 0UL;
  if( FD_LIKELY( iov_cnt==1UL ) ) {
    ev = iov[ 0 ].base;
    sz = iov[ 0 ].sz;
  } else {
    for( ulong i=0UL; i<iov_cnt; i++ ) {
      FD_TEST( iov[ i ].sz<=FD_EVENT_FILE_SINK_GATHER_MAX-sz );
      fd_memcpy( sink->gather_buf + sz, iov[ i ].base, iov[ i ].sz );
      sz += iov[ i ].sz;
    }
    ev = sink->gather_buf;
  }

  ulong cursor = sink->circq->cursor_push_seq;
  fd_event_serialize_by_type( type, sink->circq, sink->client, fd_log_wallclock(), sink->seq++, ev, sz );

  ulong out_sz = 0UL;
  uchar const * msg = fd_circq_cursor_advance( sink->circq, &out_sz );
  FD_TEST( msg );

  uchar len_buf[ 10 ];
  ulong len_sz = encode_varint( len_buf, out_sz );
  write_all( sink->fd, len_buf, len_sz );
  write_all( sink->fd, msg, out_sz );

  FD_TEST( !fd_circq_pop_until( sink->circq, cursor ) );
}

FD_FN_CONST ulong
fd_event_file_sink_align( void ) {
  return fd_ulong_max( alignof(fd_event_file_sink_t),
         fd_ulong_max( fd_circq_align(), fd_event_client_align() ) );
}

ulong
fd_event_file_sink_footprint( void ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_event_file_sink_t), sizeof(fd_event_file_sink_t) );
  l = FD_LAYOUT_APPEND( l, fd_circq_align(),              fd_circq_footprint( FD_EVENT_FILE_SINK_CIRCQ_SZ ) );
  l = FD_LAYOUT_APPEND( l, fd_event_client_align(),       fd_event_client_footprint( 0UL ) );
  l = FD_LAYOUT_APPEND( l, 64UL,                          FD_EVENT_FILE_SINK_GATHER_MAX );
  return FD_LAYOUT_FINI( l, fd_event_file_sink_align() );
}

fd_event_file_sink_t *
fd_event_file_sink_init( void * shmem,
                         int    fd ) {
  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_event_file_sink_t * sink       = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_file_sink_t), sizeof(fd_event_file_sink_t) );
  void *                 circq_mem  = FD_SCRATCH_ALLOC_APPEND( l, fd_circq_align(),              fd_circq_footprint( FD_EVENT_FILE_SINK_CIRCQ_SZ ) );
  void *                 client_mem = FD_SCRATCH_ALLOC_APPEND( l, fd_event_client_align(),       fd_event_client_footprint( 0UL ) );
  uchar *                gather_buf = FD_SCRATCH_ALLOC_APPEND( l, 64UL,                          FD_EVENT_FILE_SINK_GATHER_MAX );
  FD_SCRATCH_ALLOC_FINI( l, fd_event_file_sink_align() );

  fd_memset( sink, 0, sizeof(fd_event_file_sink_t) );
  /* Zero-initialized: serializers only call fd_event_client_id_reserve(),
     which increments client->event_id. */
  fd_memset( client_mem, 0, fd_event_client_footprint( 0UL ) );

  sink->circq      = fd_circq_join( fd_circq_new( circq_mem, FD_EVENT_FILE_SINK_CIRCQ_SZ ) );
  sink->client     = (fd_event_client_t *)client_mem;
  sink->gather_buf = gather_buf;
  sink->fd         = fd;
  sink->seq        = 0UL;
  FD_TEST( sink->circq );

  sink->reporter->emit_fn = fd_event_file_sink_emit_;
  fd_event_tl              = sink->reporter;
  return sink;
}

void
fd_event_file_sink_fini( fd_event_file_sink_t * sink ) {
  if( !sink ) return;
  if( fd_event_tl==sink->reporter ) fd_event_tl = NULL;
  if( sink->circq ) {
    fd_circq_delete( fd_circq_leave( sink->circq ) );
    sink->circq = NULL;
  }
}
