#!/usr/bin/env python3
"""Benchmark PR comment: bench.sh raw outputs -> rows JSON -> comment body.

  benchmark_comment.py rows   --job JOB --bench-dir DIR --head SHA --base SHA --run-id ID --status S > rows.json
  benchmark_comment.py render --state old.json --rows rows.json --out-body body.md --out-state new.json --out-summary summary.md
"""
import json, os, re, sys

JOBS = ("replay", "snapshot", "snapshot-mainnet", "bench")
TIERS = " +!-"  # noise, improved, warning, regression: diff-fence gutter chars, in severity order

def read(d, s, name):
    return open(f"{d}/{s}.{name}").read()

def summary(d, s, what):  # "TAG k=v k=v ..." -> {k: v}
    tag = "BENCH_SUMMARY" if what == "bench" else "BACKTEST_SUMMARY"
    m = re.search(tag + r" (.*)", read(d, s, what + ".log"))
    if not m: raise LookupError(f"{s}.{what}.log: no {tag}")
    return {k: float(v) for k, v in (t.split("=") for t in m[1].split())}

def line_stamp(line):  # seconds since midnight of a log line
    h, m, s = re.match(r"\S+\s+\S+ (\d\d):(\d\d):(\S+) ", line).groups()
    return int(h) * 3600 + int(m) * 60 + float(s)

def stamp(log, needle):  # seconds since midnight of the first log line containing needle
    line = next((l for l in log.splitlines() if needle in l), None)
    if not line: raise LookupError(needle)
    return line_stamp(line)

def parse_replay_slots(log):  # [(slot, stamp, txns_or_None), ...]
    slots = []
    for l in log.splitlines():
        if "Bank hash matches! slot=" not in l: continue
        slot = int(re.search(r"slot=(\d+)", l)[1])
        tm = re.search(r"txns (\d+)", l)
        slots.append((slot, line_stamp(l), int(tm[1]) if tm else None))
    return slots

def replay_tps_warm(d, s):  # steady-state TPS after skipping warmup slots (default: first half of ledger)
    log = read(d, s, "replay.log")
    summ = summary(d, s, "replay")
    slots = parse_replay_slots(log)
    warmup = int(os.environ.get("BENCH_WARMUP_SLOTS") or len(slots) // 2)
    if warmup <= 0 or warmup >= len(slots): raise LookupError("replay.log: insufficient slots for warmup")
    dt = (slots[-1][1] - slots[warmup - 1][1]) % 86400  # midnight
    if dt <= 0: raise LookupError("replay.log: non-positive warm duration")
    warm_slots = slots[warmup:]
    if all(t is not None for _, _, t in warm_slots):
        warm_txns = sum(t for _, _, t in warm_slots)
    else:
        # Legacy base logs without per-slot txns: borrow exact per-slot counts from sibling side on the same ledger.
        other = "head" if s == "base" else "base"
        other_map = {}
        if os.path.exists(f"{d}/{other}.replay.log"):
            other_map = {sl: t for sl, _, t in parse_replay_slots(read(d, other, "replay.log")) if t is not None}
        if all(sl in other_map for sl, _, _ in warm_slots):
            warm_txns = sum(other_map[sl] for sl, _, _ in warm_slots)
        else:
            warm_txns = summ["txns"] * len(warm_slots) / len(slots)
    return warm_txns / dt

def snapshot_load(d, s, what="snapshot"):
    log = read(d, s, what + ".log")
    return (stamp(log, "replay ready at slot") - stamp(log, "reading full snapshot from file")) % 86400  # midnight

def epoch_boundary(d, s):  # ms fd_runtime_process_new_epoch() took at the boundary the epoch ledger crosses
    log = re.sub(r"\x1b\[[0-9;]*m", "", read(d, s, "epoch.log"))  # the runtime styles this line when colorized
    took = re.findall(r"starting epoch \d+ at slot \d+ \(took ([0-9.]+) seconds\)", log)
    if not took: raise LookupError("epoch.log: no epoch boundary")
    return float(took[-1]) * 1e3

def mem(d, s, cluster):
    return json.loads(read(d, s, f"build.mem.{cluster}.json"))["summary"]["total_memory_locked_bytes"] / 2**30

# id, label, job ("*": every job, mean over jobs), value(bench_dir, side), format, warn %, regression %, higher is better
ROWS = (
    ("replay_tps",      "replay tps, mainnet",       "replay",   lambda d, s: summary(d, s, "replay")["tps"],                ",.0f tps",  1.25,  2.5, True),
    ("replay_tps_warm", "replay tps warm, mainnet",  "replay",   replay_tps_warm,                                            ",.0f tps",  1.5,   3.0, True),
    ("bench_tps",       "bench tps, localnet",       "bench",    lambda d, s: summary(d, s, "bench")["tps"],                 ",.0f tps",  1.75,  3.5, True),
    ("snapshot_load", "snapshot load, testnet",    "snapshot", snapshot_load,                                              ".2f s",      1.5,  3.0, False),
    ("snapshot_load_mainnet", "snapshot load, mainnet", "snapshot-mainnet", lambda d, s: snapshot_load(d, s, "snapshot-mainnet"), ".2f s", 3.0, 6.0, False),
    ("epoch_boundary","epoch boundary, mainnet",   "snapshot", epoch_boundary,                                             ".1f ms",     5.0, 10.0, False),
    ("mem_mainnet",   "mem total, mainnet",        "replay",   lambda d, s: mem(d, s, "mainnet"),                          ".2f GiB",    0.0,  1.0, False),
    ("mem_testnet",   "mem total, testnet",        "replay",   lambda d, s: mem(d, s, "testnet"),                          ".2f GiB",    0.0,  1.0, False),
    ("compile",       "clean compile, firedancer", "*",        lambda d, s: float(read(d, s, "build.time").split()[0]),   ".2f s",       1.5,  3.0, False),
    ("binsize",       "binary size, firedancer",   "replay",   lambda d, s: os.path.getsize(f"{d}/{s}/bin/firedancer") / 1e6, ".2f MB",  0.5,  2.0, False),
)
HIST_HDR = ("TPS", "TPS·W", "BENCH", "SNAP·T", "SNAP·M", "EPOCH", "MEM·M", "MEM·T", "COMPILE", "BINARY")

def tier(row, d):
    _, _, _, _, _, warn, red, up = row
    worse = -d if up else d
    if abs(worse) <= warn: return " "
    return "+" if worse < 0 else "-" if worse >= red else "!"

def pct(d, w):
    return ("0.00%" if round(d, 2) == 0 else f"{d:+.2f}%").rjust(w)

def rule(prefix, w):
    return prefix + "─" * (w - len(prefix))

def known_rows(state):
    out, pool, every = {}, {}, {r[0] for r in ROWS if r[2] == "*"}
    for run in state["runs"].values():
        for k, v in run["rows"].items():
            if k in every and None not in v.values(): pool.setdefault(k, []).append(v)
            else: out[k] = v
    out.update({k: {"base": sum(v["base"] for v in vs) / len(vs), "new": sum(v["new"] for v in vs) / len(vs), "n": len(vs)} for k, vs in pool.items()})
    return out

def deltas(state):  # {row id: (base, new, Δ%)} for every row with both sides measured
    return {k: (v["base"], v["new"], (v["new"] - v["base"]) / v["base"] * 100)
            for k, v in known_rows(state).items() if v["base"] is not None and v["new"] is not None and v.get("n", 2) > 1}  # one runner's tail exceeds warn

def worst(state, ds):
    if crashed(state, ds): return "-"
    return max((tier(r, ds[r[0]][2]) for r in ROWS if r[0] in ds), key=TIERS.index, default=" ")

def crashed(state, ds):  # rows a failed job never measured: a regression, not noise
    st = [state["runs"].get(j, {}).get("status") for j in JOBS]
    pooled_dead = "failed" in st and all(s in ("done", "failed") for s in st)  # "*": once every job is over
    known = known_rows(state)
    return [r for r in ROWS if r[0] not in ds and (r[2] == "*" and pooled_dead and known.get(r[0], {}).get("new") is None
                                                   or state["runs"].get(r[2], {}).get("status") == "failed")]

def measure(value, d, side):
    try: return value(d, side)
    except (FileNotFoundError, LookupError): return None  # not measured, or a binary without the summary lines

def rows(a):
    out = {}
    for rid, _, job, value, *_ in ROWS:
        if job in (a["job"], "*"):
            m = {side: measure(value, a["bench-dir"], side) for side in ("base", "new")}
            if any(v is not None for v in m.values()): out[rid] = m
    json.dump({"job": a["job"], "head": a["head"], "base": a["base"], "run_id": int(a["run-id"]), "status": a["status"], "rows": out}, sys.stdout)

def render(a):
    new = json.load(open(a["rows"]))
    state = json.load(open(a["state"])) if os.path.getsize(a["state"]) else {"head": "", "base": "", "runs": {}, "history": []}
    state["seq"] = state.get("seq", 0) + 1  # upsert.js only writes if the comment still carries the seq it read
    if state["head"] and new["head"] != state["head"]:  # new push: the old one becomes history
        ds = deltas(state)
        state["history"] = [{"head": state["head"], "rows": {k: v[2] for k, v in ds.items()}, "tier": worst(state, ds)}] + state["history"][:9]
        state["runs"] = {}
    state.update(head=new["head"], base=new["base"])
    state["runs"][new["job"]] = {k: new[k] for k in ("run_id", "status", "rows")}

    ds, known = deltas(state), known_rows(state)
    done = {j for j, run in state["runs"].items() if run["status"] == "done"}
    failed = {j for j, run in state["runs"].items() if run["status"] == "failed"}
    dead = crashed(state, ds)
    cell = lambda fmt, v: format(v, fmt.split(" ")[0]) + " " + fmt.split(" ", 1)[1] if v is not None else "…"
    table = []
    for row in ROWS:
        rid, label, _, _, fmt, *_ = row
        m = known.get(rid, {"base": None, "new": None})
        base, new = cell(fmt, m["base"]), cell(fmt, m["new"])
        if rid in ds:
            d = ds[rid][2]
            t = tier(row, d)
            delta = ("·" if t == " " else "▲" if d > 0 else "▼", pct(d, 0))
        elif row in dead:
            t, delta, new = "-", None, "failed"
        else:
            t, delta = " ", None
        table.append((t, label, base, new, delta))
    sw = max(27, max(len(r[1]) for r in table) + 2)
    vw = max(14, max(max(len(r[2]), len(r[3])) for r in table))
    pw = max(8, max((len(r[4][1]) + 1 for r in table if r[4]), default=0))
    w = 3 + sw + vw + 2 + vw + 2 + pw + 1
    lines = [rule(f" ┌─ ⚡ PERF · {state['head'][:7]} vs main@{state['base'][:7]} ", w - 1),  # ⚡ is two cells wide
             " │ " + "SUITE".ljust(sw) + "BASELINE".rjust(vw) + "  " + "NEW".rjust(vw) + "  " + "Δ".rjust(pw + 1)]
    for t, label, base, new, delta in table:
        dcol = (delta[0] + delta[1].rjust(pw)) if delta else "…".rjust(pw + 1)
        lines.append(t + "│ " + label.ljust(sw) + base.rjust(vw) + "  " + new.rjust(vw) + "  " + dcol)
    lines.append(rule(" ├", w))
    if done | failed == set(JOBS):
        n = {t: sum(tier(r, ds[r[0]][2]) == t for r in ROWS if r[0] in ds) for t in TIERS}
        n["-"] += len(dead)
        s = lambda t: "" if n[t] == 1 else "S"
        missing = len(ROWS) - len(ds) - len(dead)
        lines.append(f"@@ {n['-']} REGRESSION{s('-')} · {n['!']} WARNING{s('!')} · {n['+']} IMPROVED · {n[' ']} NOISE"
                     + (f" · {missing} UNMEASURED" if missing else "") + " @@")
    else:
        lines.append("@@ RUNNING · " + " · ".join(f"{j} {'done' if j in done else 'failed' if j in failed else 'pending'}" for j in JOBS) + " @@")
    lines.append(rule(" └", w))
    body = "```diff\n" + "\n".join(lines) + "\n```\n"
    if done | failed != set(JOBS) and a.get("spinner"):  # HTML can't render inside the fence, so the spinner sits above it
        body = f'<img src="{a["spinner"]}" width="14" height="14" alt="running">\n\n' + body

    if state["history"]:
        pushes = [{"head": state["head"], "rows": {k: v[2] for k, v in ds.items()}, "tier": worst(state, ds)}] + state["history"]
        hw = 3 + 7 + 9 * len(HIST_HDR)
        lines = [rule(" ┌─ HISTORY · Δ vs main, per push, newest first ", hw),
                 " │ " + "HEAD".ljust(7) + "".join(h.rjust(9) for h in HIST_HDR)]
        for p in pushes:
            lines.append(p["tier"] + "│ " + p["head"][:7].ljust(7) + "".join(pct(p["rows"][r[0]], 9) if r[0] in p["rows"] else "…".rjust(9) for r in ROWS))
        lines.append(rule(" └", hw))
        body += f"\n<details><summary>history · {len(pushes)} pushes</summary>\n\n```diff\n" + "\n".join(lines) + "\n```\n\n</details>\n"

    st = json.dumps(state, separators=(",", ":"))
    open(a["out-body"], "w").write(f"<!-- fd-benchmark-comment:v1 -->\n{body}<!-- fd-benchmark-state {st} -->\n")
    open(a["out-state"], "w").write(st)
    open(a["out-summary"], "w").write(body)

if __name__ == "__main__":
    cmd, *argv = sys.argv[1:]
    {"rows": rows, "render": render}[cmd](dict(zip((k.lstrip("-") for k in argv[::2]), argv[1::2])))
