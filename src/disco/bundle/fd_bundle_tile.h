#ifndef HEADER_fd_src_disco_bundle_fd_bundle_tile_h
#define HEADER_fd_src_disco_bundle_fd_bundle_tile_h

/* fd_bundle_tile.h provides a bundle client tile.

   - Uses HTTP/2 over TCP sockets, with TLS (https) or plaintext (http)
   - Uses fd_tls for handshake and record layers
   - Uses Firedancer's fd_h2 and fd_grpc for HTTP/2 and gRPC logic
   - Cooperatively scheduled
   - Disconnects and sleeps while the next leader slot is far away */

#include "../topo/fd_topo.h"
#include "../../waltz/http/fd_url.h"

struct fd_bundle_tile;
typedef struct fd_bundle_tile fd_bundle_tile_t;

#define FD_BUNDLE_STATE_DISCONNECTED (0)
#define FD_BUNDLE_STATE_CONNECTING   (1)
#define FD_BUNDLE_STATE_CONNECTED    (2)
#define FD_BUNDLE_STATE_SLEEPING     (3)

#define FD_BUNDLE_PROTOCOL_HARMONIC (1)
#define FD_BUNDLE_PROTOCOL_BAM      (2)
#define FD_BUNDLE_PROTOCOL_GRAVITY  (3) /* Gattaca/GBX relay */

/* Values match block_engine_SchedulingStrategy on the wire */
#define FD_BUNDLE_STRATEGY_FIFO (1)
#define FD_BUNDLE_STRATEGY_FBA  (2)
#define FD_BUNDLE_STRATEGY_MREV (3)

/* The fragment signature is the FD_BUNDLE_STATE_* of the named engine. */
struct fd_bundle_block_engine_update {
  char name[ 16 ];
  char url[ FD_URL_MAX ];
  char ip_cstr[ 40 ]; /* IPv4 or IPv6 cstr */
};
typedef struct fd_bundle_block_engine_update fd_bundle_block_engine_update_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST static inline int
fd_bundle_protocol_reports_results( int protocol ) {
  return protocol==FD_BUNDLE_PROTOCOL_BAM || protocol==FD_BUNDLE_PROTOCOL_GRAVITY;
}

extern fd_topo_run_tile_t fd_tile_bundle;

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_bundle_fd_bundle_tile_h */
