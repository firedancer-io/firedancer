#ifndef HEADER_fd_src_discof_failover_fd_failover_wire_h
#define HEADER_fd_src_discof_failover_fd_failover_wire_h

/* Bounded framing inside an authenticated TLS connection.  This codec
   does not handle authentication, it only decodes plaintext obtained
   from TLS. */

#include "fd_failover_proto.h"

/* Frame layout bounds */
#define FD_FAILOVER_FRAME_HDR_SZ (8UL)
#define FD_FAILOVER_PAYLOAD_MAX  (65536UL)
#define FD_FAILOVER_FRAME_MAX    (FD_FAILOVER_FRAME_HDR_SZ+FD_FAILOVER_PAYLOAD_MAX)

/* Decode results.  AGAIN means the caller has not buffered the whole frame yet, and every other error is fatal to the session. */
#define FD_FAILOVER_WIRE_SUCCESS     (0)
#define FD_FAILOVER_WIRE_ERR_AGAIN   (-1)
#define FD_FAILOVER_WIRE_ERR_VERSION (-2)
#define FD_FAILOVER_WIRE_ERR_SZ      (-3)
#define FD_FAILOVER_WIRE_ERR_TYPE    (-4)

struct __attribute__((packed)) fd_failover_frame_hdr {
  ushort version; /* negotiated FD_FAILOVER_VERSION_* */
  uint   len;     /* total frame length in bytes */
  ushort type;    /* FD_FAILOVER_MSG_* */
};

typedef struct fd_failover_frame_hdr fd_failover_frame_hdr_t;

FD_STATIC_ASSERT( sizeof(fd_failover_frame_hdr_t)==FD_FAILOVER_FRAME_HDR_SZ, wire_layout );

FD_PROTOTYPES_BEGIN

/* Writes one frame and payload into out, which must hold at least
   FD_FAILOVER_FRAME_MAX bytes. */
ulong
fd_failover_wire_encode( uchar *       out,
                         ushort        version,
                         ushort        type,
                         uchar const * payload,
                         ulong         payload_sz );

/* Decodes the frame at the start of buf and, on success, points
   *out_payload and *out_payload_sz into buf. */
int
fd_failover_wire_decode( uchar const *  buf,
                         ushort         version,
                         ulong          buf_sz,
                         ushort *       out_type,
                         uchar const ** out_payload,
                         ulong *        out_payload_sz,
                         ulong *        out_frame_sz );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_failover_fd_failover_wire_h */
