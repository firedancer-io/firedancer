#ifndef HEADER_fd_src_disco_bundle_fd_bam_registry_h
#define HEADER_fd_src_disco_bundle_fd_bam_registry_h

/* BAM registry follower.  A BAM URL whose path is not "/" (or a Jito
   BAM DNS name) resolves to a node list (jito-solana bam_discovery).
   The follower GETs that document over HTTP(S), probes nodes for RTT,
   and returns the chosen node from fd_bam_registry_step. */

#include "../../waltz/resolv/fd_adns.h"

struct fd_bundle_tile;
typedef struct fd_bundle_tile fd_bundle_tile_t;

struct fd_bam_registry;
typedef struct fd_bam_registry fd_bam_registry_t;

struct fd_bam_registry_node {
  uint   ip4;          /* IPv4, FD_IP4_ADDR_FMT order */
  ushort grpc_port;
  char   region[ 64 ]; /* decoded; empty if omitted or over cap */
};
typedef struct fd_bam_registry_node fd_bam_registry_node_t;

FD_PROTOTYPES_BEGIN

/* Scratch layout & initialization (covers registry state + probe slots). */

ulong
fd_bam_registry_align( void );

ulong
fd_bam_registry_footprint( void );

fd_bam_registry_t *
fd_bam_registry_join( void *             mem,
                      fd_bundle_tile_t * ctx,
                      ulong              seed );

/* Lifecycle & tile hooks. */

int
fd_bam_registry_take_url( fd_bundle_tile_t * ctx,
                          char const *       raw,
                          char *             err,
                          ulong              err_sz );

void
fd_bam_registry_pause( fd_bam_registry_t * reg );

void
fd_bam_registry_on_dns( fd_bundle_tile_t *       ctx,
                        fd_adns_result_t const * res );

/* fd_bam_registry_step advances the registry state machine.  Returns 1
   and writes *out_node when a new BAM node should be dialed, else 0. */

int
fd_bam_registry_step( fd_bundle_tile_t *       ctx,
                      int *                    charge_busy,
                      fd_bam_registry_node_t * out_node );

/* State accessors. */

int
fd_bam_registry_waiting( fd_bam_registry_t const * reg );

long
fd_bam_registry_next_deadline( fd_bam_registry_t const * reg );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_bundle_fd_bam_registry_h */
