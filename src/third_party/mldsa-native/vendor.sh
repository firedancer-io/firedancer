#!/usr/bin/env bash

set -euo pipefail

cd -- "$( dirname -- "${BASH_SOURCE[0]}" )"

readonly MLDSA_TAG="v2.1.0"
readonly MLDSA_COMMIT="c9999d77599a9f0f0281ad745ad59a83f177b22c"
readonly MLDSA_URL="https://github.com/pq-code-package/mldsa-native"

tmp="$( mktemp -d "${TMPDIR:-/tmp}/fd-mldsa-vendor.XXXXXX" )"
trap 'rm -rf "$tmp"' EXIT

git -c advice.detachedHead=false clone --depth=1 --branch "$MLDSA_TAG" "$MLDSA_URL" "$tmp/mldsa-native"
if [[ "$( git -C "$tmp/mldsa-native" rev-parse HEAD )" != "$MLDSA_COMMIT" ]]; then
  echo "error: tag $MLDSA_TAG does not point to $MLDSA_COMMIT" >&2
  exit 1
fi

src="$tmp/mldsa-native/mldsa"
rm -rf "$src/src/native/rv32im" "$src/src/fips202/native/armv81m"
find "$src" -name README.md -delete

# Keccak variants for Apple CPUs
rm "$src"/src/fips202/native/aarch64/{x1,x2}_v84a.h
rm "$src"/src/fips202/native/aarch64/src/keccak_f1600_{x1,x2}_v84a_aarch64_asm.S
# Debug checks, fallback for compilers without inline asm
rm "$src"/src/{ct,debug}.c
sed -i -E '/^#include "src\/(ct\.c|debug\.c|native\/rv32im\/.*|fips202\/native\/armv81m\/.*|.*_x[12]_v84a_.*)"$/d' \
  "$src/mldsa_native.c" "$src/mldsa_native_asm.S"

rm -rf src
cp "$tmp/mldsa-native/LICENSE" LICENSE
cp "$src/mldsa_native.c" "$src/mldsa_native.h" "$src/mldsa_native_asm.S" "$src/mldsa_native_config.h" .
cp -R "$src/src" src

echo "[+] Vendored mldsa-native files from $MLDSA_TAG"
