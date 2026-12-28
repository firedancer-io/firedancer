# Net Tile

At a high level, a net tile acts as a translation layer between the
Internet (IPv4) and the Firedancer messaging subsystem ("tango").

A net tile consists of a simple event loop that passes incoming packets
down to app tiles, and routes outgoing packets to the right network
interface.  With the default `[layout.mode]` ("performance"), a net
tile never sleeps (busy polling).

## Network providers

The `[net.provider]` option selects how net tiles send and receive
packets:

- `xdp`: Linux AF_XDP sockets.  AF_XDP bypasses large parts of the
  kernel's networking and routing code, avoids expensive context
  switches, and with zero copy I/O lets the NIC write packets directly
  into memory shared with Firedancer.
- `socket`: UDP sockets for RX and a raw IPv4 socket for TX, using
  regular system calls.  Slower, and provided as a fallback for hosts
  that do not support XDP.
- `mlx5`: A userspace data path for Mellanox ConnectX-4 and newer NICs.
  Linux creates the NIC queues, but the net tile posts work requests
  and polls completions through the mapped queues directly.
- `iavf`: A userspace data path for Intel ice and i40e based NICs.
  Requires SR-IOV and an IOMMU.
- `auto` (default): Picks a provider based on what the system supports.

Unless noted otherwise, the rest of this page describes the `xdp`
provider.  It wakes up the kernel with `sendto()` calls to flush
batches of TX (see `fd_net_flusher_t` in
`src/disco/net/xdp/fd_xdp_tile.c`), and with `recvmsg()` calls when the
kernel requests an RX wakeup.  If preferred busy polling is enabled,
`sendto()` drives both RX and TX processing in the kernel.

In the experimental "efficient" `[layout.mode]`, an idle `xdp` net tile
may park instead of busy polling, unless preferred busy polling is
enabled.

## Terminology

- NIC: "Network interface"
- XDP: "eXpress Data Path", a family of Linux APIs
- AF_XDP: XDP sockets family
- XSK: "XDP socket" (singular)
- rtnetlink: A Linux API to query various networking information
- netlink: In this context, refers to rtnetlink
- ethtool: A Linux API to configure Ethernet devices
- RX: "Receive" (Packets from outside entering a Firedancer host)
- TX: "Transmit" (Packets sent by a Firedancer app tile)
- UMEM: Buffer space for packets
- UMEM frame: A single buffer that can fit one packet

## XDP modes

The terms `skb` and `drv` are used throughout the codebase and
documentation.  Simply put, `drv` is the fast mode that is not available
everywhere.  `skb` is the slow fallback that is always supported.

The term `skb` comes from [`struct sk_buff`](https://docs.kernel.org/networking/skbuff.html),
a major part of the Linux network stack.

The term `drv` refers to XDP support being implemented in a network
device driver before `struct sk_buff` would be allocated.  `drv` mode
is considered less stable than `skb`.  This is because each device
driver contains a fair amount of XDP implementation boilerplate that
changes rather frequently (due to new XDP features being added to the
kernel and support for new devices being added to drivers).

::: tip HISTORY

The performance target for XDP RX is ~20 million packets per second.

A proof-of-concept net tile rewrite achieved this number on an Ivy
Bridge CPU and an Intel XL710 that was flooded with externally generated
packets.  The kernel configuration was a recent Linux version with i40e
running in XDP drv mode, preferred busy polling, and zero copy I/O.

The net tile achieves far less currently but is being optimized
incrementally.

:::

## XDP Lifecycle

::: info REFERENCE

The XDP API is explained in detail in [`src/waltz/xdp/fd_xsk.h`](https://raw.githubusercontent.com/firedancer-io/firedancer/refs/heads/main/src/waltz/xdp/fd_xsk.h):

https://github.com/firedancer-io/firedancer/blob/main/src/waltz/xdp/fd_xsk.h

:::


### Persistent config

Running `firedancer configure init all` does various NIC configuration.
This configuration persists across Firedancer restarts but gets wiped
after a reboot.

Linux has some undocumented problems with ethtool offloads like GRO and
UDP segmentation.  Those speed up regular sockets I/O, so are often
enabled by default, but cause packet corruption in XDP sockets.

Each NIC queue that Firedancer receives on needs its own XDP socket, and
multiple XDP sockets per net tile do not scale well.  So, each net tile
binds one XDP socket to one NIC queue.

Queues are numbered per network device.  Let N be the number of net
tiles per device.  Without native bonding, all net tiles share one
device, so N is `[layout.net_tile_count]`, and net tile `i` uses queue
`i`.  With `[net.xdp.native_bond]`, the net tiles are split evenly
across the bond members, so N is `[layout.net_tile_count]` divided by
the number of members, and queue numbering restarts at 0 for each
member.  For example, with 4 net tiles and 2 bond members, `net:0` and
`net:1` use queues 0 and 1 of the first member, and `net:2` and `net:3`
use queues 0 and 1 of the second member.

The `ethtool-channels` stage steers incoming traffic to those queues
according to `[net.xdp.rss_queue_mode]`.  For a bond interface, it
configures each bond member separately:

- "simple": The channel count is set to N, so all incoming traffic,
  including traffic not meant for Firedancer, lands on net tile
  queues.  The stage resets the RSS indirection table to its default,
  includes UDP ports in the UDP/IPv4 RSS hash, and removes all ntuple
  rules.  The XDP program passes packets not meant for Firedancer on to
  the kernel.
- "dedicated": The channel count is set to the maximum.  The RSS
  indirection table excludes queues `[0,N)`, so regular traffic spreads
  over the remaining queues, which have no XDP sockets.  ntuple rules
  then steer Firedancer's UDP destination ports to queues `[0,N)`.
  With N>1, the rules are split into a power of two number of groups by
  the lowest bits of the IPv4 source address, and the groups are
  assigned to the queues round-robin.  If GRE listening is enabled, all
  GRE packets go to queue 0.
- "auto" (default): Tries "dedicated", and falls back to "simple" if
  the NIC does not accept the configuration.  Exception: if GRE
  listening is enabled and the NIC driver is not `mlx5_core`,
  Firedancer selects "simple" before the configure stage runs, so
  "dedicated" is never attempted (see `xdp_rss_queue_mode_check` in
  `src/app/shared/fd_auto_net.c`).

In the future, the net tile may also reconfigure /sys/class/net params
such as `gro_flush_timeout` and `napi_defer_hard_irqs`.  Those change
the scheduling of kernel networking code.

### Ephemeral config

Running `firedancer run` sets up the following ephemeral kernel config.
This part of the setup is scoped to the lifetime of the Firedancer net
tile processes:

- Installs an XDP program
- Deploys various supporting eBPF maps
- Creates AF_XDP sockets and XDP metadata rings
- Binds UMEM regions to AF_XDP sockets
- Creates an rtnetlink socket to monitor for config changes

When a Firedancer instance exits gracefully or gets killed, the kernel
will undo this config:

- Removes the XDP program
- Releases the UMEM region (instead using kernel-allocated packet
  buffers)
- Destroys the rtnetlink socket
- Destroys the XDP socket
- Destroys the eBPF maps

## Topology

### TX Links

The net tile is mostly agnostic to the TX topology.  It only expects
tango standard practices:

- The metadata ring is an mcache
- "mcache publish marks data freed" pattern (assumes TSO memory model)
- The data region is a dcache
- Chunk addressing with base in

The net tile exports flow control information (fseq, fctl) allowing app
tiles to be configured for backpressuring TX, although this is not
recommended.

### RX Links

RX links are inherently unreliable (don't backpressure).  Each app tile
*should* be able to sift through packets at line rate.

The RX topology is created by `fd_topos_net_rx_link` and
`fd_topos_net_shred_rx_link` in `src/disco/net/fd_net_tile_topo.c`.

For most app tile kinds, there is one RX mcache for each combination of
(net tile, app tile kind).  Multiple app tiles of the same kind each
read from the same RX mcache, but "take turns" picking out packets based
on a load balancing policy.

Shred tiles are the exception: each net tile has one RX mcache per shred
tile.  The net tile steers each shred to the shred tile that owns its
FEC set (see `fd_net_shred_steer`).

So, if there are 2 net tiles, 3 quic tiles, and 2 shred tiles, the
following RX links exist.

- `net:0` → `quic`
- `net:0` → `shred:0`
- `net:0` → `shred:1`
- `net:1` → `quic`
- `net:1` → `shred:0`
- `net:1` → `shred:1`

There is one UMEM dcache object per net tile.  All RX mcaches of each
net tile share that same dcache.

- `net:0` → `UMEM:0`
- `net:1` → `UMEM:1`

### UMEM region

A "UMEM" region is the term for XDP packet buffers that appears in the
XDP documentation.  In Firedancer, a UMEM is a 4K aligned memory region
subdivided into 2048 byte frames.  Each frame can carry one Ethernet
packet.  In recent Linux versions UMEMs have become more flexible, but
Firedancer does not use those advanced features.

Each net tile manages a UMEM region allocated via a dcache object.
This UMEM region is bound to one or more XDP sockets.

The UMEM region is used for both RX and TX.  Each frame is statically
assigned for either purpose on startup.

What makes the UMEM region special is that it is shared throughout the
system.  It is accessible to:
- Firedancer app tiles (read-only)
- Firedancer net tiles (read-write)
- The Linux kernel (read-write)
- PCIe network devices (read-write via IOMMU)

With the right XDP flags (`XDP_FLAGS_DRV_MODE` and `XDP_ZEROCOPY`),
this allows for "zero copy I/O".

Wherein PCIe network devices can copy incoming Ethernet packets all the
way to application tiles without software copies along the way and
without compromising on security.

Under the hood, the PCIe device initiates writes to DRAM (DMA) and
signals to the device driver that a new packet arrived.  The driver then
passes a pointer to the packet through to the kernel's XDP code.  Which
in turn passes it to the net tile.  The net tile identifies the
recipient app tile for that packet, and passes along that pointer to
the corresponding mcache.

::: info NOTE BY RIPATEL

Firedancer did not initially have a zero copy RX path.  Yet, changing to
one required less than 500 lines of code to be changed at the net tile.

No changes to app tile code were required.  I've seen the same task take
major refactors in other code bases.

This is the subtle beauty of KB's Tango message queue design, shaped by
over a decade of high-performance networking.

:::

### Security Protections

As any other tile, the net tile and network-facing app tiles are heavily
sandboxed by using seccomp, user namespaces, and dropping capabilities.

UMEM regions and RX mcaches are mapped read-only to app tiles.  This
prevents a malicious app tile from corrupting unrelated traffic.
It does, however, allow any app tile to eavesdrop on any other incoming
packets (including packets that are not sent to Firedancer).

:::tip

Completely isolating control plane traffic from Firedancer requires the
use of separate physical network interfaces.

:::

The net tile read-only maps TX mcaches and dcaches containing outgoing
packets from app tiles.  Each app tile can only access its own TX link
but cannot see any other TX links.

The net tile speculatively copies TX packets but checks for overruns.

## RX Lifecycle

```
    ┌──────┐     ┌──────┐
    │ FILL ┼─────►  RX  │
    └─▲────┘     └────┬─┘
      │               │
      │  ┌────────┐   │
      │  │ MCACHE │   │
      ├──┼  QUIC  ◄───┤
      │  └────────┘   │
      │               │
      │  ┌────────┐   │
      │  │ MCACHE │   │
      └──┼ SHRED  ◄───┘
         └────────┘

Figure visualizing how ownership of RX buffers
transitions across ring buffers / FIFO queues.
```

The RX lifecycle of each incoming packet involves three steps.  The net
tile keeps track of the state of each buffer by storing a pointer to
each buffer in three corresponding rings.

1. FILL ring: Give free packet buffers to the kernel for the NIC to fill
2. RX ring: Reap filled buffers containing newly arrived packets
3. MCACHE: Make packets visible to app tiles while simultaneously
   freeing old buffers

Each RX buffer (in UMEM) endlessly cycles through these three states.

Each step is explained in more detail below.

### FILL ring

There is one FILL ring per XDP socket.

The XDP FILL ring consists of bare 64-bit aligned pointers addressed
relative to the start of the UMEM region.  The FILL ring is allocated by
the kernel and read-write mapped to userspace by the net tile.

The pointers in the fill ring indicate to the kernel / NIC:
"You can write incoming packet data to the buffers behind these pointers".
If the FILL ring is empty, incoming packets will get dropped as there is
no space to write them to.

All RX buffers start out in the FILL ring.  Whenever another buffer
frees up (see below for free conditions), it gets added back to the XDP
FILL ring.

### RX ring

There is one RX ring per XDP socket.

The kernel publishes XDP descriptors of newly arrived packets to the XDP
RX ring: [`struct xdp_desc`](https://elixir.bootlin.com/linux/v6.13.2/source/include/uapi/linux/if_xdp.h#L155)

The net tile consumes XDP descriptors from the XDP RX ring.
After briefly deciding what to do with the packet, the net tile either
frees the buffer immediately (returning it to the FILL ring) or forwards
it to the mcache ring, see below.

::: info LINUX NAPI

The process how the kernel gets notified of a newly arrived packet is
fairly involved and deserves a multi-page writeup itself.

The NAPI kernel docs are a good start:
https://docs.kernel.org/networking/napi.html

:::

### mcache ring (RX)

There is one mcache ring per downstream tile kind interested in traffic
(per shred tile for shred traffic, see [RX Links](#rx-links)).

The number of UMEM buffers in 'MCACHE' state is equal to the depths of
all mcache RX rings.  The `chunk` field of each mcache slot/line points
to a different UMEM buffer.  Whenever the net tile produces a new
message onto the mcache, it changes the `chunk` field to the new buffer.
The old buffer (based on the previous value of the `chunk` field) is
immediately sent to the FILL ring.

The RX mcache ring does not backpressure.  Too slow app tiles will get
overridden.

The net tile produces tango descriptors of arrived packets to the mcache
ring: [`fd_frag_meta_t`](https://github.com/firedancer-io/firedancer/blob/v0.305.20111/src/tango/fd_tango_base.h#L146)

For incoming packets, a frag_meta is interpreted as follows.
(Outgoing packets use a slightly different schema)

| Name     | Type  | Description                           |
|----------|-------|---------------------------------------|
| `seq`    | `u64` | Local sequence number                 |
| `sig`    | `u64` | Compressed `netmux_sig` fields        |
| `chunk`  | `u32` | wksp offset right shifted by 6 bits   |
| `sz`     | `u16` | Packet size including Ethernet header |
| `ctl`    | `u16` | Byte offset from the chunk address    |
| `tsorig` | `u32` | Unused (zero)                         |
| `tspub`  | `u32` | Publish timestamp (compressed ticks)  |

Given the workspace base address (see `fd_wksp.h`) of the UMEM, the
absolute address of a packet is reconstructed as follows:

```c
static inline void const *
rx_pkt_laddr( void * base,
              ulong  chunk,
              ulong  ctl ) {
  return (void *)( (ulong)base + (chunk<<6) + ctl );
}
```

::: info NOTE

The "chunk index" field is a 64 byte aligned offset.  This is fine for
most other tiles because they only produce 64 byte aligned messages.

Most other tiles also don't use the `ctl` field.

The XDP API does not have alignment guarantees for received packets, so
the net tile just reuses the `ctl` field to encode the low bits of the
packet offset (usually a value in range `[0,63]`).  When the net tile
strips a VLAN tag or a GRE header in place, it adds the stripped size to
`ctl`, so the value can exceed 63.

:::

The sig field allows for fast payload filtering without having to read
packet contents.  It consists of the following bit fields:

| Bits      | Type  | Description                      |
|-----------|-------|----------------------------------|
| `[0,32)`  | `u32` | IPv4 source address (big endian) |
| `[32,40)` | `u8`  | Protocol index                   |
| `[40,44)` | `u4`  | Compressed offset of UDP payload |
| `[44,64)` | `u20` | Load balancing hash              |

The load balancing hash is derived from the packet's IP source address
and source port.  In case there are multiple tiles of the same kind
(e.g. quic), packets with the same load balancing hash will be handled
by the same tile.

## TX Lifecycle

The TX lifecycle of each incoming packet involves three steps:

```
┌──────┐      ┌──────┐
│ FREE ┼──────►  TX  │
└─▲────┘      └────┬─┘
  │                │
  │ ┌────────────┐ │
  └─┼ COMPLETION ◄─┘
    └────────────┘

Figure visualizing how ownership of TX buffers
transitions across ring buffers / FIFO queues.
```

### mcache rings (TX)

App tiles instruct net tiles to send packets via mcache TX rings.
All net tiles listen for new outgoing packets on all TX mcaches, taking
turns according to the packet's load balancing hash (see
`fd_net_tx_select`).  Packets routed via loopback are always sent by
`net:0`, because only `net:0` has an XDP socket on the loopback device.
Most packets that userland routing cannot handle (e.g. no route, an
unsupported route type, a route out of a non-XDP interface, or an
unresolved neighbor) are sent through a regular socket and routed by
the kernel (the TX "slow path", see the `PktTxSlowPath*` metrics).
GRE routes are an exception: packets are dropped if the GRE interface
lacks a source or endpoint address, or if the outer route goes through
GRE or loopback (see the `PktTxDropped` metric, reason `GreNoRoute`).

The frag_meta of these rings is interpreted as follows:

| Name     | Type  | Description                           |
|----------|-------|---------------------------------------|
| `seq`    | `u64` | Local sequence number                 |
| `sig`    | `u64` | Compressed `netmux_sig` fields        |
| `chunk`  | `u32` | wksp offset right shifted by 6 bits   |
| `sz`     | `u16` | Packet size including Ethernet header |
| `ctl`    | `u16` | Ignored                               |
| `tsorig` | `u32` | Ignored                               |
| `tspub`  | `u32` | Ignored                               |

Packet data is 64 byte aligned.

The sig field consists of the following subfields.

| Bits      | Type  | Description                           |
|-----------|-------|---------------------------------------|
| `[0,32)`  | `u32` | IPv4 dest address (big endian)        |
| `[32,40)` | `u8`  | Protocol index (`DST_PROTO_OUTGOING`) |
| `[40,44)` | `u4`  | Compressed offset of UDP payload      |
| `[44,64)` | `u20` | Load balancing hash                   |

The load balancing hash is computed from hash inputs supplied by the
producer, usually the destination IP address and port.  Some producers
pass other values: QUIC passes port 0, and pktgen passes 0 for both the
IP address and the port.

### FREE, TX rings

Once a net tile found a packet to send in a mcache TX ring, it attempts
to allocate a UMEM TX frame from the tx_free ring.  The packet payload
is copied into the frame, and the frame is entered into the TX ring.

### Completion ring

Once the kernel finished processing the TX frame, it moves it to the
completion ring.

The net tile moves completed frames back to the free ring.

## Loopback

The first net tile (`net:0`) sets up XDP on the loopback device, for
two main reasons:

* For testing and development.
* The Agave code sends local traffic to itself to as part of routine
  operation (e.g., when it's the leader it sends votes to its own TPU
  socket).

The Linux kernel routes outgoing packets addressed to IP addresses
owned by the system via loopback.  (See `ip route show table local`)
The net tile partially matches this behavior.  For better performance
and simplicity, a second XDP socket is used.

Alternatively, the net tile could have sent such traffic out to the
public gateway, in hopes that the traffic gets mirrored back.

But for now, Firedancer also binds XDP to loopback.  This is a small
performance hit for other traffic, but otherwise won't interfere.

The loopback device only supports XDP in SKB mode.

## Development

### `firedancer-dev pktgen`

The `firedancer-dev pktgen` command floods an Ethernet neighbor with
small packets.  The purpose of this tool is to benchmark the TX path of
the net tile.

`firedancer-dev pktgen` runs `[layout.net_tile_count]` net tiles and a
special pktgen tile generating TX load.

The packet size can be changed with `--pkt-sz <bytes>`, which sets the
size of the L3 header + payload.  It defaults to 46 (a minimum size
Ethernet frame) and must be in the range [46,1486], because the net
tile caps the full Ethernet frame (including the 14 byte Ethernet
header) at 1500 bytes.

By default, pktgen generates packets for a 10 second warm up, then
measures for 10 seconds, printing results at 1 second intervals and
then a summary at the end.  With `--gui`, it instead runs an
interactive console  with a live status display.

While this application will cause significant load on the Ethernet
network, it cannot harm any other IP networks, because the packets
generated are not routable.

Running pktgen may result in no packets getting sent out.  This happens
typically because the `netlnk` tile couldn't resolve the Ethernet
neighbor behind the IP address `[development.pktgen.fake_dst_ip]`.

To add a fake neighbor, run:

```shell
ip neigh add FAKE_DST_IP dev DEVICE lladdr 00:00:00:00:00:00
```

Where `FAKE_DST_IP` is an IP like `10.0.0.1` and `DEVICE` is the
Linux network device name like `eth0`.

## Considerations

These are the main known considerations and limitations of the `xdp`
net tile.  This list is likely to become out of date.

- Firedancer does not support IPv6
  - It would be a trivial exercise to add IPv6 support
  - As of February 2025, practically all Solana traffic uses IPv4, to
    the point of command-line apps and public validator dashboards not
    even displaying IPv6 addresses
  - IPv6 is considerably more expensive than IPv4 due to far lower MTUs
    (1280 on IPv6 vs 1500 on IPv4), mandatory UDP checksums, and
    longer addresses requiring a more complex route table lookup routine
- The net tile supports only one external network interface
  (in addition to loopback).  An 802.3ad bond counts as one interface:
  with `[net.xdp.native_bond]`, XDP is installed on each bond member.
- Firedancer cannot share a network interface with other AF_XDP apps
- The net tile only supports simple route tables, see
  [Netlink](./netlink.md).  Route lookups only consult the `local` and
  `main` tables.  Policy routing (`ip rule`) and additional route tables
  are not supported: a route in `main` (e.g. the default route) may be
  used even where the kernel's policy rules would choose a different
  route.
- Running Firedancer is believed to cause a performance detriment to
  apps using Linux networking on the shared interfaces
- The number of RX mcaches is `O(n*m)` where n is the number of net
  tiles and m is the number of app tiles.  It could be `O(max(n,m))`.
- The tx_free ring is probably obsolete.  Buffers could be moved from
  COMPLETION to TX directly.
