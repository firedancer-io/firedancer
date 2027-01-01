#ifndef HEADER_fd_src_disco_events_fd_event_file_sink_h
#define HEADER_fd_src_disco_events_fd_event_file_sink_h

/* Synchronous, single-threaded file sink for fd_event_tl.

   Serializes each reported event via fd_event_serialize_by_type() and
   writes length-delimited protobuf frames:

     varint(len) | StreamEventsRequest

   (the exact decompressed wire format of StreamEventsZstd in
   events.proto) directly to a caller-owned file descriptor.  Intended
   for offline/single-threaded runners such as fixture harnesses that
   have no event tile or tango links. */

#include "fd_event_report.h"

struct fd_event_file_sink;
typedef struct fd_event_file_sink fd_event_file_sink_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_event_file_sink_align( void );

ulong
fd_event_file_sink_footprint( void );

/* Initializes a file sink in shmem (must be aligned/sized per
   align/footprint) targeting fd, and installs it as fd_event_tl on the
   calling thread.  Caller retains ownership of fd. */

fd_event_file_sink_t *
fd_event_file_sink_init( void * shmem,
                         int    fd );

/* Detaches the file sink from fd_event_tl if currently installed.
   Does not close fd. */

void
fd_event_file_sink_fini( fd_event_file_sink_t * sink );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_events_fd_event_file_sink_h */
