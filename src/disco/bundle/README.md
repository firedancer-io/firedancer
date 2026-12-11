# Bundle tile

The bundle tile (`fd_bundle_tile.c`) owns tile lifecycle, epoll/stem
scheduling, keyguard/keyswitch integration, sleep-mode gating,
leader-state tracking, dynamic TPU/shred updates (`bundle_gossip`,
`bundle_shred`), and publishing received packets/bundles downstream to
`verify` and `pack`.

Protocol clients are decoupled from the tile shell and share common
non-blocking socket, async DNS (`fd_adns`), TLS, HTTP/2 gRPC, keepalive,
publish, and auth helpers (`fd_bundle_tile_private.h`,
`fd_bundle_common.c`, `fd_bundle_auth.c`, `fd_keepalive.h`):

- **Jito** (`fd_bundle_jito.c`): gRPC block-engine client for Jito
  packets, bundles, and builder fee info.
- **Harmonic** (`fd_bundle_harmonic.c`): gRPC block-builder client
  (strategy selection, leader window notices, block streaming, shred
  receiver discovery) and Harmonic relayer client (TPU configs +
  packet stream).
- **BAM** (`fd_bundle_bam.c`): bidirectional gRPC scheduler stream
  with challenge-response auth, heartbeats, builder config/TPU/shred
  discovery, and per-batch execution result feedback.
- **Gravity** (`fd_bundle_gravity.c`, `fd_gravity_wire.c`): raw TCP
  block-builder client with binary wire framing, graph dispatch,
  dynamic TPU/shred updates, and execution result reporting.
