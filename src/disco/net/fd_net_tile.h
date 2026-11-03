#ifndef HEADER_fd_src_disco_net_fd_net_tile_h
#define HEADER_fd_src_disco_net_fd_net_tile_h

/* fd_net_tile.h declares public APIs used by network tiles, net consumers, and topology builders. */

#include "../fd_disco_base.h"
#include "../../tango/dcache/fd_dcache.h"
#include "../../waltz/xdp/fd_xdp1.h"
#include "../../waltz/ip/fd_fib4.h"
#include "iavf/fd_iavf.h"

#include <stddef.h>

struct fd_topo;
typedef struct fd_topo fd_topo_t;
struct fd_topo_tile;
struct fd_topo_net_tile;

/* Helpers for consumers of net tile RX packets */

struct fd_net_rx_bounds {
  ulong base;   /* base address of wksp containing dcache */
  ulong pkt_lo; /* lowest permitted pointer to packet payload */
  ulong pkt_hi; /* one past last valid byte of packet payload region */
};

typedef struct fd_net_rx_bounds fd_net_rx_bounds_t;

/* FD_NET_BOND_SLAVE_MAX is the hardcoded max number of slave devices
   per network bonding setup. */

#define FD_NET_BOND_SLAVE_MAX 16U

/* Ring depth for the loopback XSK hosted by net tile 0.  Loopback
   carries only self-addressed traffic (own votes, local RPC), orders
   of magnitude below physical NIC rates, and runs in skb copy mode:
   4096 entries is hundreds of ms of buffering even when a same-host
   coexistence setup routes real gossip over lo.  Shared between the
   tile (XSK ring sizes) and the topo build (UMEM fill seed
   provisioning); must be a power of two. */
#define FD_NET_LO_RING_DEPTH (4096UL)

/* FD_MLX5_BATCH_SIZE is the descriptor and completion batch size. */

#define FD_MLX5_BATCH_SIZE 64U

#define FD_IAVF_BATCH_SIZE 64U

#define FD_MLX5_QUEUE_DEPTH_MAX 65536U

/* FD_MLX5_FRAME_SZ is the mlx5 UMEM frame stride and RX buffer size.
   Fits a 1500 B IP packet plus Ethernet, VLAN and a 60 B outer GRE IP
   header (1578 B); a multiple of FD_DCACHE_SLOT_ALIGN. */

#define FD_MLX5_FRAME_SZ (1664UL)

FD_PROTOTYPES_BEGIN

/* fd_net_rx_bounds_init initializes a bounds checker for RX packets
   produced by the net tile.  dcache is a local join to a dcache that
   will carry packet payloads. */

FD_FN_UNUSED static void
fd_net_rx_bounds_init( fd_net_rx_bounds_t * bounds,
                       void *               dcache ) {
  bounds->base   = (ulong)fd_wksp_containing( dcache );
  bounds->pkt_lo = (ulong)dcache;
  bounds->pkt_hi = bounds->pkt_lo + fd_dcache_data_sz( dcache );
  if( FD_UNLIKELY( !bounds->base ) ) FD_LOG_ERR(( "Failed to find wksp containing dcache" ));
}

/* fd_net_rx_translate_frag helps net tile consumers locate packet
   paylads.  bounds is a net_rx_bounds object for the net tile that the
   frag was received from.  chunk, ctl, sz are frag_meta parameters.

   Returns a pointer in the local address space to the first byte of an
   incoming packet.  Terminates the application if the given {chunk,ctl}
   params would produce an out of bounds buffer. */

FD_FN_UNUSED static void const *
fd_net_rx_translate_frag( fd_net_rx_bounds_t const * bounds,
                          ulong                      chunk,
                          ulong                      ctl,
                          ulong                      sz ) {
  ulong p = ((ulong)bounds->base + (chunk<<FD_CHUNK_LG_SZ) + ctl);
  if( FD_UNLIKELY( !( (p      >= bounds->pkt_lo) &
                      (p + sz <= bounds->pkt_hi ) &
                      (sz     <= FD_NET_MTU     ) ) ) ) {
    FD_LOG_ERR(( "frag %p (chunk=%lu ctl=%lu sz=%lu) is not in bounds [%p:%p)",
                 (void *)p, chunk, ctl, sz,
                 (void *)bounds->pkt_lo, (void *)bounds->pkt_hi ));
  }
  return (void const *)p;
}

/* FD_NET_SHRED_OUT_MAX is the max number of net_shred out links per net
   tile, i.e. the max number of shred tiles. */

#define FD_NET_SHRED_OUT_MAX (16UL)

/* fd_net_shred_steer returns the index in [0,shred_cnt) of the shred
   tile that owns the FEC set of the shred datagram dgram of dgram_sz
   bytes, by hashing its (slot, fec_set_idx).  Datagrams too short to
   contain fec_set_idx are steered to 0.  Net tiles and shred tiles must
   both use this so that each FEC set has exactly one owning shred
   tile. */

FD_FN_PURE static inline ulong
fd_net_shred_steer( uchar const * dgram,
                    ulong         dgram_sz,
                    ulong         shred_cnt ) {
  if( FD_UNLIKELY( dgram_sz<offsetof( fd_shred_t, fec_set_idx )+sizeof(uint) ) ) return 0UL;
  ulong slot        = fd_ulong_load_8( dgram+offsetof( fd_shred_t, slot        ) );
  uint  fec_set_idx = fd_uint_load_4 ( dgram+offsetof( fd_shred_t, fec_set_idx ) );
  return fd_ulong_hash( slot ^ ((ulong)fec_set_idx<<40) ) % shred_cnt;
}

FD_PROTOTYPES_END

/* Topology APIs */

#define FD_NET_RX_PROTO_CNT (8UL)

/* fd_net_rx_proto_t maps a UDP listen port to a protocol id and the net
   tile output link used to publish received packets. */
struct fd_net_rx_proto {
  ulong        proto_id;
  char const * out_link;
  ushort       listen_port;
  int          out_link_required;
};
typedef struct fd_net_rx_proto fd_net_rx_proto_t;

FD_PROTOTYPES_BEGIN

/* fd_net_rx_protos_list fills out parameter with an array of UDP port -> protocol
   and link mappings. */
void
fd_net_rx_protos_list( fd_net_rx_proto_t              out[ FD_NET_RX_PROTO_CNT ],
                       struct fd_topo_net_tile const * net );

/* fd_net_tile_name returns the tile name used by a configured network provider. */

char const *
fd_net_tile_name( char const * provider );

/* fd_net_get_driver writes the device driver name for if_name, or the
   common member driver for a bond.  Writes "n/a" if no single driver
   is available. */
void
fd_net_get_driver( char *       driver,
                   ulong        driver_sz,
                   char const * if_name );

/* fd_topos_net_tiles appends the selected network provider tiles to
   the topology. */

/* FIXME layering violation */
struct fd_config_net;
typedef struct fd_config_net fd_config_net_t;

void
fd_topos_net_tiles( fd_topo_t *             topo,
                    ulong                   net_tile_cnt,
                    fd_config_net_t const * net_config,
                    ulong                   netlnk_max_routes,
                    ulong                   netlnk_max_peer_routes,
                    ulong                   netlnk_max_neighbors,
                    ulong const             tile_to_cpu[ FD_TILE_MAX ] );

/* fd_topos_net_rx_link is like fd_topob_link, but for net->app tile
   packet RX links. */

void
fd_topos_net_rx_link( fd_topo_t *  topo,
                      char const * link_name,
                      ulong        net_kind_id,
                      ulong        depth );

/* fd_topos_net_shred_rx_link creates the net_shred RX link from net
   tile net_kind_id to shred tile shred_kind_id and registers that shred
   tile as an unreliable, polled consumer of it.  The shred tile must
   already exist.  (net, shred) pairs may be created in any order.  The
   kind_id of the resulting link is an implementation detail and should
   not be relied upon by callers. */

void
fd_topos_net_shred_rx_link( fd_topo_t *  topo,
                            ulong        net_kind_id,
                            ulong        shred_kind_id,
                            char const * fseq_wksp,
                            ulong        depth );

/* fd_topo_net_shred_outs fills out_idx so that out_idx[k] is the index
   (in net_tile's out links) of the net_shred link consumed by shred:k,
   and returns the count of net_shred links.  The mapping is derived
   from each link's consumer, independent of the order the links were
   created by fd_topos_net_shred_rx_link.  Logs an error and terminates
   if a net_shred link has no or multiple shred consumers, if a shred
   tile is the destination of multiple net_shred links, if a destination
   shred kind_id is >= FD_NET_SHRED_OUT_MAX, if net_tile has net_shred
   links but not one per shred tile, or if net_tile listens for shreds
   but has no net_shred link. */

ulong
fd_topo_net_shred_outs( fd_topo_t const *           topo,
                        struct fd_topo_tile const * net_tile,
                        ulong                       out_idx[ FD_NET_SHRED_OUT_MAX ] );

/* fd_topos_tile_in_net registers a net TX link with all net tiles. */

void
fd_topos_tile_in_net( fd_topo_t *  topo,
                      char const * fseq_wksp,
                      char const * link_name,
                      ulong        link_kind_id,
                      int          reliable,
                      int          polled );

/* This should be called *after* all app<->net tile links have been
   created.  Should be called once per net tile. */

void
fd_topos_net_tile_finish( fd_topo_t * topo,
                          ulong       net_kind_id );

/* fd_topos_sock_lo adds a loopback RX only sock tile with the same
   RX consumers as net_tile. */
void
fd_topos_sock_lo( fd_topo_t *                 topo,
                  struct fd_topo_tile const * net_tile );

/* sock_lo_net_tile_id returns the ID of the net tile whose CPU affinity
   sock copies, or ULONG_MAX if tile is not an RX only loopback sock. */
ulong
sock_lo_net_tile_id( struct fd_topo_tile const * tile );

/* sock_lo_set_affinity sets the loopback RX only sock's CPU affinity. */
void
sock_lo_set_affinity( fd_topo_t * topo );

/* fd_net_tile_fib4_join returns a pointer to the fib4 object a remote
   net tile's address space.  net_tile is an xdp ("net"), mlx5, or iavf tile.
   Intended for diagnostics only. */

fd_fib4_t *
fd_net_tile_fib4_join( fd_fib4_t *                 out,
                       fd_topo_t const *           topo,
                       struct fd_topo_tile const * net_tile,
                       int                         main_table );

fd_fib4_t *
fd_xdp_tile_fib4_join( fd_fib4_t *                 out,
                       fd_topo_t const *           topo,
                       struct fd_topo_tile const * net_tile,
                       int                         main_table );

fd_fib4_t *
fd_mlx5_tile_fib4_join( fd_fib4_t *                 out,
                        fd_topo_t const *           topo,
                        struct fd_topo_tile const * net_tile,
                        int                         main_table );

fd_fib4_t *
fd_iavf_tile_fib4_join( fd_fib4_t *                 out,
                        fd_topo_t const *           topo,
                        struct fd_topo_tile const * tile,
                        int                         main_table );

#if defined(__linux__)

#define FD_MLX5_TILE_MAX (8UL)

/* fd_mlx5_fds identifies the shared uverbs descriptors inherited by mlx5 tiles
   from the supervisor.  rx_comp_channel_fd[ i ] is inherited only by mlx5:i,
   and is present only in efficient mode (rx_comp_channel_fd_cnt is 0 otherwise). */
struct fd_mlx5_fds {
  int   cmd_fd;
  int   async_fd;
  ulong rx_comp_channel_fd_cnt;
  int   rx_comp_channel_fd[ FD_MLX5_TILE_MAX ];
};
typedef struct fd_mlx5_fds fd_mlx5_fds_t;

/* fd_topo_install_mlx5 creates the shared mlx5 context, protection domain,
   receive indirection table, RSS QP, flow rules, and each tile's queues before
   the tiles are launched. */
void
fd_topo_install_mlx5( fd_topo_t *     topo,
                      fd_mlx5_fds_t * fds );

/* fd_iavf_fds identifies the shared VFIO descriptors inherited by iavf tiles
   from the supervisor.  Each PF member contributes one VF's container,
   group and device descriptors. */
struct fd_iavf_fds {
  ulong member_cnt;
  int   container_fd[ FD_IAVF_MEMBER_MAX ];
  int   group_fd    [ FD_IAVF_MEMBER_MAX ];
  int   device_fd   [ FD_IAVF_MEMBER_MAX ];
};
typedef struct fd_iavf_fds fd_iavf_fds_t;

void
fd_topo_install_iavf( fd_topo_t *     topo,
                      fd_iavf_fds_t * fds );

/* fd_topo_install_xdp installs XDP programs to all network devices used
   by the topology.  This creates a number of file descriptors which
   will be returned into the fds array.  On entry *fds_cnt is the array
   size of fds.  On exit, *fds_cnt is the number of fd array entries
   used.  Closing these fds will undo XDP program installation.
   bind_addr is an optional IPv4 address to used for filtering by dst
   IP.  If dry_run is set, does not actually install XDP config, but
   just returns file descriptors where installs would have occurred. */

void
fd_topo_install_xdp( fd_topo_t const * topo,
                     fd_xdp_fds_t *    fds,
                     uint *            fds_cnt,
                     uint              bind_addr,
                     int               dry_run );

/* FD_TOPO_XDP_FDS_MAX is the max length of the fd_xdp_fds_t array for
   an arbitrary supported topology.  (Number of bond slave devices plus
   loopback) */

#define FD_TOPO_XDP_FDS_MAX (FD_NET_BOND_SLAVE_MAX+1)

/* fd_topo_install_xdp_simple is a convenience wrapper of the above. */

FD_FN_UNUSED static void
fd_topo_install_xdp_simple( fd_topo_t const * topo,
                            uint              bind_addr ) {
  fd_xdp_fds_t fds[ FD_TOPO_XDP_FDS_MAX ];
  uint         fds_cnt = FD_TOPO_XDP_FDS_MAX;
  fd_topo_install_xdp( topo, fds, &fds_cnt, bind_addr, 0 );
}

#endif /* defined(__linux__) */

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_net_fd_net_tile_h */
