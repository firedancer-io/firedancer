#!/usr/bin/env bash

# Re-imports the single-header xxHash used by the non-AES fd_hash
# fallback (src/util/fd_hash.c, XXH_INLINE_ALL).  Header only; nothing
# here is compiled as a separate object.

set -euo pipefail

cd -- "$( dirname -- "${BASH_SOURCE[0]}" )"

readonly XXHASH_TAG="v0.8.3"
readonly XXHASH_URL="https://raw.githubusercontent.com/Cyan4973/xxHash/${XXHASH_TAG}"

tmp="$( mktemp -d "${TMPDIR:-/tmp}/fd-xxhash-vendor.XXXXXX" )"
trap 'rm -rf "$tmp"' EXIT

curl -fL "${XXHASH_URL}/xxhash.h" -o "$tmp/xxhash.h"
curl -fL "${XXHASH_URL}/LICENSE"  -o "$tmp/LICENSE"

(
  cd "$tmp"
  sha256sum -c <<'SUMS'
17973c0dc49d9854ca26caa191f0e12f7a424b68858d9a78de3860d959d85e4b  xxhash.h
6ffedbc0f7878612d2b23589f1ff2ab15633e1df7963a5d9fc750ec5500c7e7a  LICENSE
SUMS
)

cp "$tmp/xxhash.h" "$tmp/LICENSE" .

echo "[+] Vendored xxhash.h from ${XXHASH_TAG}"
