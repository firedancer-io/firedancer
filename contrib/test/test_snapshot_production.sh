#!/usr/bin/env bash
# Produce snapshots on a single-node dev cluster and load them offline.
set -euo pipefail

OBJDIR=${OBJDIR:-$(make --silent --no-print-directory objdir)}
bin=$OBJDIR/bin/firedancer-dev
if [[ ! -x $bin ]]; then
  echo "Missing $bin. Build firedancer-dev first." >&2
  exit 1
fi

work=$(mktemp -d)
config=$work/config.toml
pid=

# A validator can exit before its last tile releases the workspace.
teardown() {
  for attempt in {1..5}; do
    if sudo "$bin" configure fini cpuset hugetlbfs --config "$config" >> "$work/output" 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

cleanup() {
  local status=$?
  if [[ -n $pid ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  if ! teardown; then
    tail -n 40 "$work/output" >&2
    echo "Teardown failed. Retained test configuration at $config" >&2
    exit 1
  fi
  if (( status )); then
    tail -n 80 "$work/output" >&2
  fi
  rm -rf --one-file-system -- "$work"
  echo "Removed snapshot test files and workspaces"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

cat > "$config" <<EOF
name = "snaptest-$$"
telemetry = false
[paths]
    base = "$work/base"
    vote_account = "$work/base/vote-account.json"
    snapshots = "$work/snapshots"
[log]
    path = "$work/fd.log"
[hugetlbfs]
    mount_path = "${HUGE_TLBFS_MOUNT_PATH:-$work/pages}"
    max_page_size = "${FD_TEST_PAGE_SIZE:-gigantic}"
[development.hugetlbfs]
    min_size = false
[net]
    provider = "socket"
[accounts]
    max_accounts = 2000000
    cache_size_gib = 4
[runtime]
    max_live_slots = 512
    program_cache_size_mib = 320
    stake_delegation_cache_cnt = 100000
    transaction_cache_size_mib = 128
[consensus]
    max_unfinalized_slots = 256
[tiles.gui]
    enabled = false
[layout]
    enable_snapshot_production = true
    affinity = "f128"
[snapshots]
    enable_lthash_verification = true
    full_snapshot_interval_blocks = 64
    incremental_snapshot_interval_blocks = 16
[snapshots.sources]
    servers = []
[snapshots.sources.gossip]
    allow_any = false
EOF

# Select stages explicitly. The default dev setup kills other validators.
sudo "$bin" configure init hugetlbfs sysctl cpuset keys genesis snapshots --config "$config" > "$work/output" 2>&1

# A final archive name appears only after snapmk has finished the file.
timeout --preserve-status -k 10s 120s sudo "$bin" dev --no-configure --no-watch --config "$config" >> "$work/output" 2>&1 &
pid=$!
until compgen -G "$work/snapshots/incremental-snapshot-*.tar.zst" >/dev/null; do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "Validator exited before producing both snapshots" >&2
    exit 1
  fi
  sleep 1
done
kill -TERM "$pid"
# The validator handles TERM, but its launcher may report the signal.
wait "$pid" || [[ $? == 143 ]]
pid=
ls -lh "$work/snapshots/"*.tar.zst

# Keep the dev client's genesis and keys, but rebuild all database state.
teardown
rm -f "$work"/base/*.db
# As in run_ledger_backtest.sh, an entrypoint enables the loader and an
# empty ledger path ends the backtest once replay accepts the snapshot.
cat >> "$config" <<EOF
[gossip]
    entrypoints = ["0.0.0.0:1"]
[development.ledger_input]
    path = ""
EOF
echo "Reloading snapshots offline into a fresh database"
timeout -k 10s 60s sudo env FD_BACKTEST_SHARED_HOST=1 "$bin" backtest --no-watch --config "$config" >> "$work/output" 2>&1
grep -F 'full snapshot load completed' "$work/fd.log"
grep -F 'incremental snapshot load completed' "$work/fd.log"
grep -F 'BACKTEST_SUMMARY snapshot_slot=' "$work/fd.log"
