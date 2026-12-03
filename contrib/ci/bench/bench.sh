#!/bin/bash
# PR perf rows.  bench.sh build|replay|snapshot|snapshot-mainnet|epoch|bench base|new
# Raw results land in $BENCH_DIR/<side>.<what>.*; benchmark_comment.py turns them into the comment.
set -euo pipefail
what=${1:?usage: bench.sh build|replay|snapshot|snapshot-mainnet|epoch|bench base|new} side=${2:?side}
BENCH_DIR=${BENCH_DIR:-$(realpath ..)/bench}
DUMP_DIR=${DUMP_DIR:-$(realpath ..)/dump}
SHREDB=/dev/shm/fd-bench-shreds.db  # tmpfs: on disk, writeback holds its inode lock and stalls shred/rserve pwrite() for whole slots
RAMDB=/mnt/fd-bench-ramdb           # snapshot row's accounts.db: brd, so the row times snapin rather than flash write state
BINDIR=/mnt/fd-bench-bin            # timed runs exec firedancer-dev from here
bin=$BENCH_DIR/$side/bin
out=$BENCH_DIR/$side.$what
mkdir -p "$bin"

quiesce() { # identical host state before every timed run; args: files to pre-read
  sudo killall -w firedancer-dev 2>/dev/null || true
  sudo rm -f "$DUMP_DIR/accounts.db" "$SHREDB" "$RAMDB/accounts.db"
  sudo rm -rf "$HOME/.firedancer/fd1"
  sudo sysctl -q -w vm.dirty_background_bytes=268435456 vm.dirty_bytes=2147483648 \
                    vm.dirty_expire_centisecs=1000 vm.dirty_writeback_centisecs=100
  sync; sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
  (( $# )) && cat "$@" > /dev/null 2>&1 || true
  for _ in $(seq 60); do  # let writeback drain
    (( $(awk '/^(Dirty|Writeback):/{s+=$2} END{print s}' /proc/meminfo) < 16384 )) && break; sleep 0.5
  done
}

inplace() { # binary into the one tmpfs file, rewritten in place: tmpfs keeps each offset's page, so both sides' code gets the same physical frames
  if ! mountpoint -q $BINDIR; then
    sudo mkdir -p $BINDIR
    sudo mount -t tmpfs -o huge=never,size=1g,uid=$(id -u),gid=$(id -g) fdbenchbin $BINDIR
  fi
  mkdir -p $BINDIR/bin
  dd if="$bin/firedancer-dev" of=$BINDIR/bin/firedancer-dev bs=4M conv=notrunc status=none
  truncate -s "$(stat -c %s "$bin/firedancer-dev")" $BINDIR/bin/firedancer-dev
  chmod 755 $BINDIR/bin/firedancer-dev
}

shape() { # runner shape, e.g. epyc-9554p-128: CPU model and online CPU count, picks bench.<shape>.toml
  local model
  model=$(lscpu | sed -n 's/^Model name: *//p' | head -1 | grep -o -i -E '(epyc|xeon)[^ ]* *[0-9a-z]+' | tr 'A-Z ' 'a-z-')
  echo "${model:-unknown}-$(getconf _NPROCESSORS_ONLN)"
}

metrics() { # snapshot the validator's prometheus endpoint to $1, retried while it boots
  for _ in $(seq 20); do curl -sf --max-time 2 http://127.0.0.1:7999/metrics > "$1" && return; sleep 0.5; done
}

backtest() { # ledger, then run_ledger_backtest.sh args; COLD=1 reads the ledger from disk rather than page cache
  local ledger=$DUMP_DIR/$1
  if [[ -n ${COLD:-} ]]; then quiesce; else quiesce "$ledger"/shreds.pcapng.zst "$ledger"/snapshot-*.tar.zst "$ledger"/genesis.bin; fi
  inplace
  rm -f "$out.log"  # fd_log appends
  OBJDIR=$BINDIR CI=1 DUMP_DIR=$DUMP_DIR setarch -R \
    ./src/flamenco/runtime/tests/run_ledger_backtest.sh -l "$@" --log "$out.log"
}

case $what in
  build)
    make --silent clean
    cpus=$(getconf _NPROCESSORS_ONLN)
    cpuset=$(cat /sys/devices/system/cpu/online)
    taskset -c "$cpuset" make -j"$cpus" firedancer > "$out.log" 2>&1  # untimed: a job's first build runs slow
    make --silent clean
    sync; TIMEFORMAT='%R %U %S'
    { time taskset -c "$cpuset" make -j"$cpus" firedancer > "$out.log" 2>&1 ; } 2> "$out.time"
    make -j"$(nproc)" firedancer-dev >> "$out.log" 2>&1
    sudo rm -rf build/transpiled  # a stale archive from another checkout must not link
    if [ -f contrib/ci/bench/transpile.list ]; then  # AOT-transpile the replay ledger's hot programs into firedancer-dev
      ledger=$DUMP_DIR/${BENCH_LEDGER:-mainnet-424669000-perf-ledger-v4.2.0-beta.1-vat}
      # snapshot-load is not a local cluster command, so nothing defaults vote_account and the keys stage skips it,
      # yet the genesis stage reads <base>/vote-account.json: name it so configure creates it, in a fresh base
      tb=$BENCH_DIR/transpile-base
      printf 'telemetry = false\n[paths]\n    base = "%s"\n    vote_account = "%s"\n    snapshots = "%s"\n    accounts = "%s"\n[accounts]\n    max_accounts = 4000000\n' "$tb" "$tb/vote-account.json" "$ledger" "$DUMP_DIR/accounts.db" > "$out.transpile.toml"
      sudo rm -rf "$tb"
      sudo "$(make --silent objdir)/bin/firedancer-dev" snapshot-load --offline --no-watch --config "$out.transpile.toml" \
           --transpile-list contrib/ci/bench/transpile.list --log-path "$out.transpile.log" > /dev/null 2>&1
      sudo rm -f "$DUMP_DIR/accounts.db"
      make -j"$(nproc)" firedancer-dev >> "$out.log" 2>&1  # relinks against build/transpiled/x86/libfd_transpiled.a
    fi
    cp "$(make --silent objdir)"/bin/{firedancer,firedancer-dev} "$bin/"
    cp contrib/ci/bench/bench.toml "$BENCH_DIR/$side/"  # each side runs the config its checkout knows
    shape=contrib/ci/bench/bench.$(shape).toml
    if [[ -f $shape ]]; then cp "$shape" "$BENCH_DIR/$side/bench.shape.toml"; else rm -f "$BENCH_DIR/$side/bench.shape.toml"; fi
    size -A -d "$bin/firedancer" > "$out.size"
    "$bin/firedancer-dev" mem --mainnet --json > "$out.mem.mainnet.json"
    "$bin/firedancer-dev" mem --testnet --json > "$out.mem.testnet.json"
    ;;
  replay)   backtest "${BENCH_LEDGER:-mainnet-474287194-perf-ledger}" \
            -e "${BENCH_END_SLOT:-474287414}" -m 4000000 --cache-size-gib 12 --partition-size-gib 4 ;;
  snapshot) # load-only ledger: no shreds
    if ! mountpoint -q $RAMDB; then  # brd allocates on first write: one untimed load touches the pages both sides reuse
      { findmnt -rn -o TARGET -S /dev/ram0 || true; } | xargs -r sudo umount  # findmnt exits 1 when nothing is mounted
      sudo rmmod brd 2>/dev/null || true
      sudo modprobe brd rd_nr=1 rd_size=$((160<<20)) max_part=0
      (( $(cat /sys/block/ram0/size) == 160<<21 )) || { echo "bench.sh: brd loaded with other parameters" >&2; exit 1; }
      sudo mkfs.xfs -q -f /dev/ram0
      sudo mkdir -p $RAMDB
      sudo mount /dev/ram0 $RAMDB
      sudo chmod 777 $RAMDB
      ACCOUNTS_DB=$RAMDB/accounts.db out=$out.warmup backtest "${BENCH_SNAP_LEDGER:?}" -m 100000000
    fi
    ACCOUNTS_DB=$RAMDB/accounts.db backtest "${BENCH_SNAP_LEDGER:?}" -m 100000000 ;;
  snapshot-mainnet) # accounts.db (~450 GiB) outgrows the RAM disk and the 125 GB snapshot outgrows page cache: both on NVMe, read cold
    DUMP_DIR=$DUMP_DIR DOWNLOAD_ONLY=true ./src/flamenco/runtime/tests/run_ledger_backtest.sh -l "${BENCH_SNAP_MAINNET_LEDGER:?}" --zst  # untimed: a cold runner downloads before either side runs
    COLD=1 backtest "${BENCH_SNAP_MAINNET_LEDGER:?}" --zst -m 1300000000 ;;
  epoch)    backtest "${BENCH_EPOCH_LEDGER:-mainnet-epoch-boundary-461376000}" -m 2000000 ;;  # whole ledger: crosses one epoch boundary
  bench)
    # bench.<shape>.toml, if this runner shape has one, overrides keys of bench.toml
    python3 contrib/ci/bench/toml_merge.py "$BENCH_DIR/$side/bench.toml" "$BENCH_DIR/$side/bench.shape.toml" > "$out.toml"
    printf '[paths]\n    accounts = "%s"\n    shredb = "%s"\n' "$DUMP_DIR/accounts.db" "$SHREDB" >> "$out.toml"
    shape > "$out.shape"
    quiesce
    inplace
    rm -f "$out.log" "$out.m0" "$out.m1"
    sudo $BINDIR/bin/firedancer-dev bench --no-watch --duration 10 --config "$out.toml" \
         --log-path "$out.log" > /dev/null 2>&1 &
    pid=$!
    # per-tile regimes over the steady part of the run: from the 4th bench slot, for 6 s
    for _ in $(seq 300); do  # /proc, not kill -0: the bench runs as root
      [[ -e /proc/$pid ]] || break
      n=$(grep -c 'bench slot=' "$out.log" 2>/dev/null) || true
      (( ${n:-0} >= 4 )) && break
      sleep 0.2
    done
    if [[ -e /proc/$pid ]]; then metrics "$out.m0"; sleep 6; metrics "$out.m1"; fi
    wait $pid
    python3 contrib/ci/bench/bench_tiles.py "$out.m0" "$out.m1" > "$out.tiles" 2>/dev/null || true
    ;;
  *) echo "bench.sh: unknown measurement $what" >&2; exit 1 ;;
esac
