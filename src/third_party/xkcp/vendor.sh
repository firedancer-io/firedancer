#!/usr/bin/env bash

# Re-imports the XKCP subset used by Firedancer: the portable 64-bit
# Keccak-p[1600] permutation and the headers it includes.  Upstream
# paths are flattened into this directory.  config.h is not an
# upstream file (the XKCP build system generates it) and is left
# untouched.
#
# KeccakP-1600-opt64.c is reduced to the functions Firedancer calls
# (XKCP_KEEP_FUNCS).  Upstream separates its functions with a comment
# rule; the sections of all other functions are dropped whole.

set -euo pipefail

cd -- "$( dirname -- "${BASH_SOURCE[0]}" )"

readonly XKCP_COMMIT="79847d2922fff4470ca640dfa9de4fd9ea8be43a"
readonly XKCP_URL="https://raw.githubusercontent.com/XKCP/XKCP/${XKCP_COMMIT}"

readonly XKCP_KEEP_FUNCS='KeccakP1600_plain64_Permute_(Nrounds|24rounds)'

readonly -a XKCP_FILES=(
  lib/common/SnP-common.h
  lib/common/brg_endian.h
  lib/common/load-store.h
  lib/low/KeccakP-1600/common/KeccakP-1600-64.macros
  lib/low/KeccakP-1600/common/KeccakP-1600-unrolling.macros
  lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c
  lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-plain64.h
  lib/low/KeccakP-1600/plain-64bits/SnP/KeccakP-1600-SnP.h
  lib/low/common/SnP-Relaned.h
  LICENSE
)

tmp="$( mktemp -d "${TMPDIR:-/tmp}/fd-xkcp-vendor.XXXXXX" )"
trap 'rm -rf "$tmp"' EXIT

for file in "${XKCP_FILES[@]}"; do
  curl -fsSL "${XKCP_URL}/${file}" -o "$tmp/$( basename "$file" )"
done

(
  cd "$tmp"
  sha256sum -c <<'SHA256'
872992df359b698382fffaa232d7646e5adf32ee7b38a151d95aae568379b976  SnP-common.h
891b4be7eb5902c05a7fce83b705c1046a1638677558bd3733946eb77009d636  brg_endian.h
a4d83f58b70c7dd134a9915ffe81f1460ec7093fcf32674fb12bac61146e0ac7  load-store.h
ea213b7ea46cd6ff6faa72156abe31bbc3cfc9d235bc3cb8f1e5b40ad80c4c5c  KeccakP-1600-64.macros
0ae4e8e66f10755dab37c72be6fb5b4b6c0e9cdd1ad162f41f9d24131d89830a  KeccakP-1600-unrolling.macros
835a8bf731942067839af1ffb91c33ebff095848379c08f692da661f23ef6407  KeccakP-1600-opt64.c
2700f148253922f46bc9c7fff7558859d126e674f728c11d147389af1b72c2f5  KeccakP-1600-plain64.h
9d1a53ff8da1c880803bfc27866ccd10fc434bef72b07d665f73b863f38dd6a9  KeccakP-1600-SnP.h
00b4231e57f410c6cfa13501f9c06d82608d0c0acaa2737b34124ada3ec6020f  SnP-Relaned.h
138d7bdf2ac34f062f12ccd0e4490da14fbd92a0d2602eba4e65f3470176b6ec  LICENSE
SHA256
)

# keep the preamble and the sections of the functions in XKCP_KEEP_FUNCS
awk -v keep="^void ${XKCP_KEEP_FUNCS}[(]" '
  function flush() {
    if( nsec==0 || kept ) { if( nsec>0 ) print rule; printf "%s", buf }
    buf = ""; kept = 0; nsec++
  }
  /^\/\* -+ \*\/$/ { flush(); rule = $0; next }
  { buf = buf $0 "\n"; if( $0 ~ keep ) kept = 1 }
  END { flush() }
' "$tmp/KeccakP-1600-opt64.c" > "$tmp/KeccakP-1600-opt64.c.min"
mv "$tmp/KeccakP-1600-opt64.c.min" "$tmp/KeccakP-1600-opt64.c"

funcs="$( grep -oE '^[a-z][a-z_0-9 ]* \*?[A-Za-z_0-9]+\(' "$tmp/KeccakP-1600-opt64.c" | grep -oE '[A-Za-z_0-9]+\($' | tr -d '(' | sort | tr '\n' ' ' )"
if [[ "$funcs" != "KeccakP1600_plain64_Permute_24rounds KeccakP1600_plain64_Permute_Nrounds " ]]; then
  echo "vendor.sh: function strip did not apply cleanly (got: $funcs)" >&2
  exit 1
fi

for file in "${XKCP_FILES[@]}"; do
  cp "$tmp/$( basename "$file" )" .
done

echo "[+] Vendored XKCP files from ${XKCP_COMMIT}"
