#!/usr/bin/env python3
# bench_tiles.py m0 m1 > tiles.txt
#
# Per tile kind, the share of the window between two prometheus
# snapshots spent busy (processing), backpressured and idle, summed
# over that kind's tiles.  The tile closest to 100% busy, with nothing
# behind it backpressured, is what limits bench TPS.

import collections, re, sys

RE = re.compile(r'^tile_regime_duration_nanos_total\{kind="([a-z0-9]+)",kind_id="(\d+)",tile_regime="([a-z_]+)"\}\s+(\S+)')

def load(path):
    out = {}
    for line in open(path):
        m = RE.match(line)
        if m: out[m.group(1, 2, 3)] = float(m.group(4))
    return out

m0, m1 = load(sys.argv[1]), load(sys.argv[2])
kinds = collections.defaultdict(lambda: collections.defaultdict(float))
ids = collections.defaultdict(set)
for (kind, kid, regime), v in m1.items():
    kinds[kind][regime] += v - m0.get((kind, kid, regime), 0.0)
    ids[kind].add(kid)

print(f"{'tile':8} {'n':>3} {'busy':>6} {'backp':>6} {'idle':>6}")
rows = []
for kind, r in kinds.items():
    tot = sum(r.values())
    if tot <= 0: continue
    busy = sum(v for k, v in r.items() if k.startswith('processing')) / tot
    back = sum(v for k, v in r.items() if k.startswith('backpressure')) / tot
    rows.append((busy, kind, len(ids[kind]), back, 1.0 - busy - back))
for busy, kind, n, back, idle in sorted(rows, reverse=True):
    print(f"{kind:8} {n:3d} {busy:6.1%} {back:6.1%} {idle:6.1%}")
