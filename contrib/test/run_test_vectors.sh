#!/bin/bash

# FIXME This whole file should just really be a firedancer-dev
#       invocation with parallelism natively implemented in C.

set -euo pipefail

DIR="$( dirname -- "${BASH_SOURCE[0]}"; )"
DIR="$( realpath -e -- "$DIR"; )"
cd "$DIR/../.."

OBJDIR=${OBJDIR:-$(make --silent --no-print-directory objdir 2>/dev/null || true)}
: "${OBJDIR:?cannot determine OBJDIR (make objdir failed)}"
NUM_PROCESSES=${NUM_PROCESSES:-12}
PAGE_SZ=gigantic
PAGE_CNT=$(( 7 * NUM_PROCESSES ))

if [ -z "${LOG_PATH:-}" ]; then
  LOG_PATH="$(mktemp -d)"
else
  rm    -rf "$LOG_PATH"
  mkdir -pv "$LOG_PATH"
fi

# If WORK_DIR is provided, use it directly and skip the whole
# git clone/fetch/checkout/cache/rsync dance. The provided directory
# is expected to already contain the fixtures laid out as
# <WORK_DIR>/stable/{block,syscall,txn,elf_loader,instr,shred}/fixtures
if [ -n "${WORK_DIR:-}" ]; then
  echo "Using provided WORK_DIR: $WORK_DIR"
else
  mkdir -p dump

  GIT_REF=${GIT_REF:-$(cat contrib/test/test-vectors-commit-sha.txt)}
  REPO_URL="https://github.com/firedancer-io/test-vectors.git"

  echo "$GIT_REF"

  CACHE="/data/${USER}/.cache/firedancer/test-vectors"
  WORK_DIR="dump/test-vectors-$$"

  mkdir -p "$(dirname "$CACHE")"

  exec {lockfd}>"$CACHE.lock"
  flock -x "$lockfd"

  # Clean up stale git lock files left by killed processes
  rm -f "$CACHE/.git/index.lock"

  if [ ! -d "$CACHE" ]; then
      git clone -q "$REPO_URL" "$CACHE"
  fi

  git -C "$CACHE" fetch -q --prune

  # Repair cache state left by interrupted checkouts
  git -C "$CACHE" reset -q --hard
  git -C "$CACHE" clean -q -fd

  git -C "$CACHE" checkout -q "$GIT_REF"

  # Remove stale working copies older than 24 hours (non-fatal)
  find dump -maxdepth 1 -regex '.*/test-vectors-[0-9]+$' -type d -mtime +0 \
    -exec echo "  removing stale: {}" \; -exec rm -rf {} \; 2>/dev/null || true

  rm -rf "$WORK_DIR"
  rsync -a --link-dest="$CACHE" "$CACHE"/ "$WORK_DIR"

  flock -u "$lockfd"
  exec {lockfd}>&-
fi

SOL_COMPAT=( "$OBJDIR/unit-test/test_sol_compat" --tile-cpus "f,0-$(( NUM_PROCESSES - 1 ))" )

export FD_LOG_PATH="$LOG_PATH/solfuzz.log"
"${SOL_COMPAT[@]}" \
  "$WORK_DIR/stable/block/fixtures" \
  "$WORK_DIR/stable/syscall/fixtures" \
  "$WORK_DIR/stable/txn/fixtures" \
  "$WORK_DIR/stable/elf_loader/fixtures" \
  "$WORK_DIR/stable/instr/fixtures" \
  "$WORK_DIR/stable/shred/fixtures" \
  "$WORK_DIR/stable/cost/fixtures" \
  "$WORK_DIR/stable/vm_serialization/fixtures" \
  "$WORK_DIR/stable/gossip/fixtures"

echo "Test vectors success"
