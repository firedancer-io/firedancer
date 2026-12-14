# GUI WebSocket Subscriptions Migration Spec

This document specifies the breaking WebSocket protocol changes between the legacy broadcast-on-connect GUI backend and the subscription-based GUI backend, along with the corresponding frontend migration requirements.

---

## 1. Protocol Model Changes

### 1.1 Silent Open (Breaking)
Opening a WebSocket connection no longer sends any unsolicited frames. A client receives **0 pushed messages** until it explicitly subscribes via `subscribe.set`.

### 1.2 Subscription RPC: `subscribe.set`
Subscriptions are managed declaratively by sending the full desired topic set. The server replaces the connection's active topic set with `params.topics` (idempotent; order-independent).

**Request:**
```json
{
  "id": 1,
  "topic": "subscribe",
  "key": "set",
  "params": {
    "topics": ["summary", "epoch_summary", "slot"]
  }
}
```

**Response (acknowledgment):**
```json
{
  "topic": "subscribe",
  "key": "set",
  "id": 1,
  "value": {
    "topics": ["summary", "epoch_summary", "slot"]
  }
}
```

**Contract:**
- **Unknown topic names** or malformed `params.topics` cause the server to close the WebSocket connection (`BAD_REQUEST`).
- **Newly added topics** (`requested \ previous`) immediately trigger initial state snapshots for those topics only (sent after the `subscribe.set` ack). Topics that were already active are **not** re-snapshotted.
- **Removed topics** (`previous \ requested`) stop streaming immediately and cancel any in-progress initial trickle (e.g. `peers`, `epoch`) and, for `gossip_stats`, reset the active gossip table viewport (`row_cnt = 0`).
- **Reconnects** start with an empty topic set; the client must re-send its active `subscribe.set` on every `open` event.
- **On-demand RPCs** (`summary.ping`, `slot.query*`, `timeline.*`, `gossip.query_scroll`, `gossip.query_sort`) remain unicast request/response calls and do not require subscribing to their topic to receive the direct reply (note: `gossip.view_update` live updates require the gossip viewport set via `gossip.query_scroll` / `gossip.query_sort` and are cleared if `gossip_stats` is unsubscribed).

### 1.3 Strict 1:1 Topic-to-Subscription Mapping
Every server-pushed envelope has `"topic"` equal to the subscription name that gates it. There are **15** subscribable topics:

| Subscription / Envelope `topic` | Purpose | Steady-State Cadence | Initial Snapshot on Subscribe |
|---|---|---|---|
| `summary` | Global validator identity, `vote_key`, version, cluster, boot progress, slot pointers, balances, health, block engine, tiles list, clock | 25 Hz (`server_time_nanos`), 10 Hz (`health`), event-driven scalars | Full scalar snapshot + `tiles`, `block_engine`, `boot_progress`, `identity_info`, `health` |
| `epoch_summary` | Lightweight epoch metadata + this validator's leader slots + stake totals + skip rate | On epoch change / skip rate update (~0 B/s) | `epoch_summary.new` (active epochs) + `epoch_summary.skip_rate` |
| `peer_stats` | Aggregated validator/stake/RPC/gossip peer counts (9 scalars) | 1 Hz | `peer_stats.update` |
| `accounts_summary` | Scalar summary of Accounts DB (cache hit rate, disk usage, compaction countdown, aggregate I/O) | 10 Hz | `accounts_summary.stats` (if accdb enabled) |
| `accounts` | Full Accounts DB metrics (includes `tiles`, `partitions`, `cache.classes`) | 10 Hz | `accounts.stats` (if accdb enabled) |
| `overview` | Overview charts & live tile metrics (`tps_history`, `estimated_tps`, `live_tile_timers`, `live_tile_metrics`, `live_txn_waterfall`, `live_network_metrics`, `live_tile_primary_metric`, `live_program_cache`, `live_system_resources`) | 25 Hz (`live_tile_timers`, `live_tile_metrics`), 10 Hz (waterfall/network/primary/progcache), 1 Hz (`live_system_resources`, `estimated_tps`) | `tps_history`, `estimated_tps`, `live_txn_waterfall`, `live_network_metrics`, `live_tile_primary_metric`, `live_tile_timers`, `live_tile_metrics`, `live_program_cache`, `live_system_resources` |
| `shreds` | Live shred waterfall events | 20 Hz | 10 s historical rebroadcast (`shreds.live_shreds`) |
| `slot` | Per-slot lifecycle updates and skip/vote history | ~18 Hz (`slot.update`), event-driven histories | `skipped_history`, `skipped_history_cluster`, `missed_vote_history`, `late_votes_history` |
| `gossip_stats` | Pre-computed gossip health EMAs + 36 s history, storage/message rate EMAs, peer table size | 1 Hz (`update`), event-driven (`peers_size_update`) | `gossip_stats.health_history`, `gossip_stats.update`, `gossip_stats.peers_size_update` |
| `gossip_traffic` | Top-peer ingress/egress gossip treemaps enriched with peer icon URLs, keybase, and stake | 0.2 Hz (every 5 s) | `gossip_traffic.update` |
| `gossip_raw` | Raw unsmoothed gossip cumulative counters + treemaps (non-GUI raw data source) | ~3.3 Hz (300 ms) | `gossip_raw.network_stats` |
| `startup` | Boot / wait-for-supermajority / catch-up progress + startup gossip scalars | 1 Hz (`gossip`), event-driven | `catch_up_history`, `wfs_stakes`, `wfs_peer_add` (existing peers), `gossip` |
| `epoch` | Full epoch schedule (`leader_slots[108000]`, `staked_pubkeys`, `staked_lamports`) | Once per epoch (~2 days) | Trickled `epoch.new` for active epochs |
| `peers` | Full peer table (`add` / `update` / `remove` for all ~3,700 gossip peers) | ~5 Hz deltas | Trickled `peers.update` chunks for all peers |
| `snapshot_server` | Snapshot server transfer telemetry (non-GUI) | Event-driven | None |

### 1.4 Derived-to-Raw Data Accessibility
Every server-derived topic keeps its underlying raw source data accessible via raw topics (for non-GUI clients or full-detail views):

| Derived Stream | Raw Source Topic(s) |
|---|---|
| `summary.identity_info` | `peers` (`peers.update`) + `summary` (`summary.identity_key`) |
| `epoch_summary.new`, `epoch_summary.skip_rate` | `epoch` (`epoch.new`) + `summary` (`summary.identity_key`) + `slot` |
| `peer_stats.update` | `peers` (`peers.update`) + `epoch` (`epoch.new`) |
| `accounts_summary.stats` | `accounts` (`accounts.stats`) |
| `gossip_stats.health_history`, `gossip_stats.update` | `gossip_raw` (`gossip_raw.network_stats`) |
| `gossip_traffic.update` | `gossip_raw` (`gossip_raw.network_stats`) + `peers` + `epoch` |
| `startup.gossip` | `gossip_raw` (`gossip_raw.network_stats`) |

---

## 2. Envelope Topic/Key Renames (Breaking)

All moved streams preserve their existing `value` schema unless noted in Section 3.

| Legacy `topic.key` | New `topic.key` | Notes |
|---|---|---|
| `summary.tps_history` | `overview.tps_history` | Payload unchanged |
| `summary.estimated_tps` | `overview.estimated_tps` | Payload unchanged |
| `summary.live_txn_waterfall` | `overview.live_txn_waterfall` | Payload unchanged |
| `summary.live_network_metrics` | `overview.live_network_metrics` | Payload unchanged |
| `summary.live_tile_primary_metric` | `overview.live_tile_primary_metric` | Payload unchanged |
| `summary.live_tile_timers` | `overview.live_tile_timers` | Payload unchanged (25 Hz) |
| `summary.live_tile_metrics` | `overview.live_tile_metrics` | Payload unchanged (25 Hz) |
| `summary.live_program_cache` | `overview.live_program_cache` | Payload unchanged |
| `summary.live_system_resources` | `overview.live_system_resources` | Payload unchanged |
| `summary.catch_up_history` | `startup.catch_up_history` | Payload unchanged |
| `block_engine.update` | `summary.block_engine` | `block_engine` topic removed; payload unchanged |
| `slot.live_shreds` | `shreds.live_shreds` | Payload unchanged |
| `slot.skip_rate` | `epoch_summary.skip_rate` | Payload unchanged |
| `gossip.peers_size_update` | `gossip_stats.peers_size_update` | Payload unchanged |
| `gossip.network_stats` | `gossip_raw.network_stats` | Raw cumulative source topic; **remove from GUI** in favor of `gossip_stats` + `gossip_traffic` + `startup.gossip` |
| `wait_for_supermajority.stakes` | `startup.wfs_stakes` | `wait_for_supermajority` topic removed; payload unchanged |
| `wait_for_supermajority.add` | `startup.wfs_peer_add` | Payload unchanged |
| `wait_for_supermajority.remove` | `startup.wfs_peer_remove` | Payload unchanged |

**Unchanged RPC envelopes:**
- `summary.ping`
- `slot.query`, `slot.query_detailed`, `slot.query_rankings`, `slot.query_transactions`
- `timeline.*`
- `gossip.query_scroll`, `gossip.query_sort`, `gossip.view_update`

**Rate changes on unchanged keys:**
- `summary.server_time_nanos`: reduced **100 Hz → 25 Hz** (40 ms cadence).
- `overview.live_tile_metrics`: remains **25 Hz** (40 ms cadence).

---

## 3. New Message Schemas

Integer fields representing lamports or nanosecond timestamps larger than `Number.MAX_SAFE_INTEGER` are encoded as decimal strings (marked `string (u64)`), matching existing GUI conventions.

### 3.1 `summary.identity_info`
Published on `summary` subscribe and whenever the validator's own identity key or validator-info config account updates. Replaces looking up the validator's own metadata from `peers`. Note that `summary.vote_key` (`string | null`) is also published on `summary` and replaces reading `peer.vote[0].vote_account`.

```ts
// topic: "summary", key: "identity_info"
type IdentityInfo = {
  name: string;
  details: string;
  website: string;
  icon_url: string;
  keybase_username: string;
} | null;
```

### 3.2 `epoch_summary.new`
Lightweight epoch metadata + validator's own leader slots + stake totals. Single source of truth for epoch metadata across the GUI.

```ts
// topic: "epoch_summary", key: "new"
type EpochSummary = {
  epoch: number;
  start_time_nanos: string | null;       // u64
  end_time_nanos: string | null;         // u64
  start_slot: number;
  end_slot: number;
  epoch_schedule: {
    slots_per_epoch: number;
    first_normal_epoch: number;
    first_normal_slot: number;
    warmup: boolean;
  };
  target_slot_duration_nanos: number;
  excluded_stake_lamports: string;       // u64
  total_stake_lamports: string;          // u64
  my_stake_lamports: string;             // u64
  staked_validator_count: number;
  my_leader_slots: number[];             // first slot of each 4-slot rotation assigned to this validator
};
```

### 3.3 `peer_stats.update`
Aggregated validator/peer statistics computed server-side at 1 Hz. Single source of truth for validator/RPC/peer counts and active/delinquent stake totals.

```ts
// topic: "peer_stats", key: "update"
type PeerStatsUpdate = {
  total_stake: string;                   // u64 lamports
  active_stake: string;                  // u64 lamports (non-delinquent)
  delinquent_stake: string;              // u64 lamports
  known_connected_stake: string;         // u64 lamports
  staked_validator_count: number;
  validator_count: number;
  delinquent_validator_count: number;
  rpc_count: number;
  gossip_peer_count: number;
};
```

### 3.4 `accounts_summary.stats`
Scalar subset of `accounts.stats` (~400 B vs ~12 KiB wire) for the Overview Accounts card. Omits `tiles`, `partitions`, and `cache.classes`.

```ts
// topic: "accounts_summary", key: "stats"
type AccountsSummaryStats = {
  sample_time_nanos: number;
  disk: {
    accounts_total: number;
    accounts_capacity: number;
    allocated_bytes: number;
    current_bytes: number;
    used_bytes: number;
  };
  compaction: {
    in_compaction: number;
    next_compaction_remaining_seconds: number | null;
    next_compaction_partition_idx: number | null;
    compactions_requested: number;
    compactions_completed: number;
    accounts_relocated_bytes: number;
    relocated_bytes_per_sec: number;
  };
  cache: {
    hit_rate_ema: number;
    size_bytes: number;
  };
  io: {
    acquired_per_sec: number;
    acquired_writable_per_sec: number;
    bytes_read_per_sec: number;
    bytes_copied_per_sec: number;
    bytes_written_per_sec: number;
    read_ops_per_sec: number;
    write_ops_per_sec: number;
    prewrite_ratio: number;
  };
};
```

### 3.5 `gossip_stats.health_history` & `gossip_stats.update`
Pre-computed 5 s half-life EMAs (rates per second) for gossip health, storage egress, and message throughput, plus a 36 s history ring sent immediately on subscribe so sparklines render with zero client-side warmup.

```ts
type GossipHealthEma = {
  num_push_messages_rx_success: number;
  num_push_messages_rx_failure: number;
  num_push_entries_rx_success: number;
  num_push_entries_rx_failure: number;
  num_push_entries_rx_duplicate: number;
  num_pull_response_messages_rx_success: number;
  num_pull_response_messages_rx_failure: number;
  num_pull_response_entries_rx_success: number;
  num_pull_response_entries_rx_failure: number;
  num_pull_response_entries_rx_duplicate: number;
};

// topic: "gossip_stats", key: "health_history"
// Sent once on subscribe (up to 36 samples, 1s apart)
type GossipHealthHistory = Array<{
  ts: number;                            // unix timestamp in milliseconds
  value: GossipHealthEma;
}>;

// topic: "gossip_stats", key: "update"
// Sent on subscribe and at 1 Hz
type GossipStatsUpdate = {
  ts: number;                            // unix timestamp in milliseconds
  health: GossipHealthEma & {
    total_stake: string;                 // u64
    total_peers: number;
    connected_stake: string;             // u64
    connected_staked_peers: number;
    connected_unstaked_peers: number;
  };
  storage: {
    capacity: number;
    expired_count: number;
    evicted_count: number;
    expired_per_sec: number;             // 5s EMA
    expired_last_min: number;            // exact 60s delta
    count: number[];                     // length 14 (CRDS value types)
    count_tx_per_sec: number[];          // length 14 (5s EMA)
    bytes_tx_per_sec: number[];          // length 14 (5s EMA)
  };
  messages: {
    bytes_rx_per_sec: number[];          // length 6 (gossip message types, 5s EMA)
    bytes_tx_per_sec: number[];          // length 6 (5s EMA)
    messages_rx_per_sec: number[];       // length 6 (5s EMA)
    messages_tx_per_sec: number[];       // length 6 (5s EMA)
  };
};
```

### 3.6 `gossip_traffic.update`
Top-peer ingress/egress treemaps pushed every 5 s (0.2 Hz). Includes `peer_icon_urls`, `peer_keybase`, and `peer_stakes` so the treemap does not need `peers` or `epoch` to render labels, icons, or stake percentages.

```ts
type GossipTrafficSide = {
  peer_names: string[];
  peer_identities: string[];             // base58 pubkeys
  peer_throughput: number[];             // bytes/sec
  peer_icon_urls: string[];
  peer_keybase: string[];
  peer_stakes: string[];                 // u64 lamports
  total_throughput: number;              // bytes/sec
};

// topic: "gossip_traffic", key: "update"
type GossipTrafficUpdate = {
  ingress: GossipTrafficSide;
  egress: GossipTrafficSide;
};
```

### 3.7 `startup.gossip`
Lightweight 5-field gossip telemetry pushed at 1 Hz during boot/startup, replacing `gossip.network_stats` on the Startup Progress Gossip screen.

```ts
// topic: "startup", key: "gossip"
type StartupGossip = {
  connected_stake: string;               // u64
  connected_staked_peers: number;
  connected_unstaked_peers: number;
  ingress_total_throughput: number;      // bytes/sec
  egress_total_throughput: number;       // bytes/sec
};
```

---

## 4. Required Frontend Migration Checklist

### 4.1 WebSocket Transport & Subscription Lifecycle
1. **Maintain desired topic set in the WebSocket client/worker.**
   - Send `subscribe.set` immediately on every WebSocket `open` (including reconnects) and whenever the desired topic set changes.
   - Reference-count topic subscriptions across mounted routes/components so shared topics stay active across route transitions.
2. **Apply unsubscribe TTLs to avoid tab-switch re-fetch thrash:**
   - High-rate / tiny-snapshot topics (`accounts`, `accounts_summary`, `overview`, `gossip_stats`, `gossip_traffic`, `slot`, `peer_stats`, `startup`): unsubscribe after a short coalesce window (~50 ms).
   - `shreds` (~215 KiB 10 s rebroadcast / ~28 KiB/s): hold for ~10 s before unsubscribing so quick tab switches do not re-pull history.
   - `epoch` (~322 KiB snapshot / ~0 B/s steady-state): keep **sticky (`Infinity`)** once subscribed for the session.
   - `peers` (~457 KiB snapshot / ~1.2 KiB/s steady-state): keep **sticky (`Infinity`)** once subscribed for the session.

### 4.2 Single-Source-of-Truth State & Legacy Removal
Avoid dual-source synthesis or fallback code-paths between derived topics and raw topics. Each feature should read from exactly one canonical stream:

1. **Remove legacy payloads and dead client-side EMA caches completely:**
   - Remove `gossip.network_stats` / `gossip_raw` schemas, atoms, and the worker `gossipHealth` EMA cache.
   - Remove client-side `useEmaValue` / `useValuePerSecond` / 60 s ring calculations from Gossip tables and charts; render `gossip_stats.update` rates and `gossip_stats.health_history` directly.
   - Render `TrafficTreeMap` exclusively from `gossip_traffic.update` (`peer_icon_urls`, `peer_keybase`, `peer_stakes` are always present; do not fall back to `peers`).
2. **Epoch metadata vs full leader schedule:**
   - Read **exclusively `epoch_summary.new`** (always subscribed at root) for `epoch`, `start_slot`, `end_slot`, `start_time_nanos`, `end_time_nanos`, `epoch_schedule`, `target_slot_duration_nanos`, `total_stake_lamports`, `my_stake_lamports`, and `my_leader_slots`. Do **not** synthesize epoch metadata from `epoch.new`.
   - Read **`epoch.new`** exclusively in features requiring arbitrary-slot leader lookup or per-validator stake tables (`usePubKey`, LeaderSchedule search/cards).
3. **Validator & peer aggregate stats:**
   - Read **exclusively `peer_stats.update`** for `peerStats` (`rpc_count`, `validator_count`, `active_stake`, `delinquent_stake`) and `peersCount` (`gossip_peer_count`). Remove client-side aggregation over `peers`.
4. **Own validator identity & vote pubkey:**
   - Read **exclusively `summary.identity_info`** + `summary.identity_key` + `summary.vote_key` (`string | null`) in the Header. Do not look up self in `peers`.
5. **Accounts summary vs full Accounts:**
   - Overview `AccountsCard` reads **exclusively `accounts_summary.stats`**.
   - `/accounts` reads **exclusively `accounts.stats`**.
6. **Worker caches & clock smoothing:**
   - Update worker rolling caches (`live_network_metrics`, `live_tile_timers`, `estimated_tps`, `tps_history`) from `summary.*` to `overview.*`.
   - Update `server_time_nanos` clock-skew smoothing for 25 Hz: record a new `(localNow - serverTime)` sample only when `server_time_nanos` changes (e.g. 50-sample window for ~2 s convergence) while continuing to interpolate `now` locally every 10 ms.

### 4.3 Recommended Subscriptions Per View

| View / Component | Topics to Subscribe | Notes |
|---|---|---|
| Root layout (always mounted) | `summary`, `epoch_summary` | Always-on lightweight global state |
| Navigation sidebar (when visible) | `slot`; add `epoch`, `peers` when expanded in `All Slots` mode | Sidebar displays per-slot leader names/icons in `All Slots` mode |
| Startup progress (only while booting) | `startup`, `peer_stats` | Unsubscribes automatically once boot completes |
| `/` (Overview) | `overview`, `accounts_summary`, `peer_stats`, `shreds`, `slot`, `epoch`, `peers` | Uses `accounts_summary` instead of `accounts` (-118 KiB/s); `epoch`+`peers` supply Shreds waterfall leader headers |
| `/gossip` | `gossip_stats`, `gossip_traffic`, `peer_stats` | No `accounts`, `overview`, `shreds`, or `gossip_raw` |
| `/accounts` | `accounts` | Full tile/partition/cache-class breakdown only while on `/accounts` |
| `/leaderSchedule` | `epoch`, `peers`, `peer_stats`, `slot` | Full schedule + peer metadata |
| `/slotDetails` | `epoch`, `peers`, `slot` | Uses `slot.query*` RPCs for per-slot detail |
| `/replay` | `slot`, `epoch`, `peers` | Timeline data fetched on demand via `timeline.*` RPCs; `slot` provides root-slot reference, `epoch`+`peers` populate slot header leaders |
