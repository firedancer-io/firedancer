#!/usr/bin/env bash

set -euo pipefail

cd -- "$( dirname -- "${BASH_SOURCE[0]}" )"

readonly MLKEM_TAG="v2.1.0"
readonly MLKEM_COMMIT="4d69d6b0358e678e3a694ea1bb8404a41770f68e"
readonly MLKEM_URL="https://github.com/pq-code-package/mlkem-native"

tmp="$( mktemp -d "${TMPDIR:-/tmp}/fd-mlkem-vendor.XXXXXX" )"
trap 'rm -rf "$tmp"' EXIT

git -c advice.detachedHead=false clone --depth=1 --branch "$MLKEM_TAG" "$MLKEM_URL" "$tmp/mlkem-native"
if [[ "$( git -C "$tmp/mlkem-native" rev-parse HEAD )" != "$MLKEM_COMMIT" ]]; then
  echo "error: tag $MLKEM_TAG does not point to $MLKEM_COMMIT" >&2
  exit 1
fi

src="$tmp/mlkem-native/mlkem"
rm -rf "$src/src/native/ppc64le" "$src/src/native/riscv64" "$src/src/fips202/native/armv81m"
find "$src" -name README.md -delete

# Code for ML-KEM-512 and ML-KEM-1024
find "$src/src/native" \( -name '*_d5_*' -o -name '*_d11_*' -o -name '*_cached_k[24]_*' \) -delete
# Keccak variants for Apple CPUs
rm "$src"/src/fips202/native/aarch64/{x1,x2}_v84a.h
rm "$src"/src/fips202/native/aarch64/src/keccak_f1600_{x1,x2}_v84a_aarch64_asm.S
# Debug checks, fallback for compilers without inline asm
rm "$src"/src/{debug,verify}.c
sed -i -E '/^#include "src\/(debug\.c|verify\.c|.*(_d5_|_d11_|_cached_k[24]_|_x[12]_v84a_).*)"$/d' \
  "$src/mlkem_native.c" "$src/mlkem_native_asm.S"

rm -rf src
cp "$tmp/mlkem-native/LICENSE" LICENSE
cp "$src/mlkem_native.c" "$src/mlkem_native.h" "$src/mlkem_native_asm.S" "$src/mlkem_native_config.h" .
cp -R "$src/src" src

echo "[+] Vendored mlkem-native files from $MLKEM_TAG"
