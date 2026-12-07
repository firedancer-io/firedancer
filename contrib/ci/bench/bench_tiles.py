#!/usr/bin/env python3
# bench_tiles.py m0 m1 > tiles.txt
#
# Per tile kind, the share of the window between two prometheus
# snapshots in each TileRegime group (src/disco/metrics/metrics.xml):
# busy, backpressured, idle and housekeeping, summed over that kind's
# tiles, and the busiest single tile of the kind (max), so one
# saturated tile among idle siblings shows.  The tile closest to 100%
# busy, with nothing behind it backpressured, is what limits bench TPS.

import collections, re, sys

RE = re.compile(r'^tile_regime_duration_nanos_total\{kind="([a-z0-9]+)",kind_id="(\d+)",tile_regime="([a-z_]+)"\}\s+(\S+)')

def load(path):
    out = {}
    for line in open(path):
        m = RE.match(line)
        if m: out[m.group(1, 2, 3)] = float(m.group(4))
    return out

# the TileRegime groups; they partition the tile's wall time
GROUPS = {
  'busy':  ('caught_up_prefrag', 'processing_prefrag', 'processing_postfrag'),
  'backp': ('backpressure_prefrag', 'backpressure_sleeping'),
  'idle':  ('caught_up_postfrag', 'caught_up_sleeping'),
  'hk':    ('caught_up_housekeeping', 'processing_housekeeping', 'backpressure_housekeeping'),
}

m0, m1 = load(sys.argv[1]), load(sys.argv[2])
if not m0 or not m1 or m0.keys() != m1.keys():
  sys.exit('bench_tiles.py: missing or mismatched metrics snapshots')
kinds = collections.defaultdict(lambda: collections.defaultdict(float))
tiles = collections.defaultdict(lambda: collections.defaultdict(float))
for (kind, kid, regime), v in m1.items():
    d = v - m0[(kind, kid, regime)]
    kinds[kind][regime]       += d
    tiles[(kind, kid)][regime] += d

def busy_share(r):
    tot = sum(r.values())
    return sum(r.get(k, 0.0) for k in GROUPS['busy']) / tot if tot > 0 else 0.0

top  = collections.defaultdict(float)
tcnt = collections.Counter()
for (kind, kid), r in tiles.items():
    top[kind] = max(top[kind], busy_share(r))
    tcnt[kind] += 1

print(f"{'tile':8} {'n':>3} {'max':>6} {'busy':>6} {'backp':>6} {'idle':>6} {'hk':>6}")
rows = []
for kind, r in kinds.items():
    tot = sum(r.values())
    if tot <= 0: continue
    share = {g: sum(r.get(k, 0.0) for k in ks) / tot for g, ks in GROUPS.items()}
    rows.append((top[kind], kind, tcnt[kind], share))
for mx, kind, n, s in sorted(rows, reverse=True):
    print(f"{kind:8} {n:3d} {mx:6.1%} {s['busy']:6.1%} {s['backp']:6.1%} {s['idle']:6.1%} {s['hk']:6.1%}")
