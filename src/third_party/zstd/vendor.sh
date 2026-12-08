#!/usr/bin/env bash

# Re-imports the zstd subset used by Firedancer:
# lib/{common,compress,decompress} + public headers.  dictBuilder,
# legacy/, deprecated/, and the build/ tree are not imported.  No
# build-time codegen exists in zstd.

set -euo pipefail

cd -- "$( dirname -- "${BASH_SOURCE[0]}" )"

readonly ZSTD_TAG="v1.5.7"
readonly ZSTD_URL="https://github.com/facebook/zstd"

tmp="$( mktemp -d "${TMPDIR:-/tmp}/fd-zstd-vendor.XXXXXX" )"
trap 'rm -rf "$tmp"' EXIT

git clone --depth=1 --branch "$ZSTD_TAG" "$ZSTD_URL" "$tmp/zstd"

cp "$tmp/zstd/LICENSE" LICENSE
mkdir -p lib/common lib/compress lib/decompress
cp "$tmp/zstd/lib/zstd.h" "$tmp/zstd/lib/zstd_errors.h" lib/
cp "$tmp/zstd/lib/common/"*.c "$tmp/zstd/lib/common/"*.h lib/common/
cp "$tmp/zstd/lib/compress/"*.c "$tmp/zstd/lib/compress/"*.h lib/compress/
cp "$tmp/zstd/lib/decompress/"*.c "$tmp/zstd/lib/decompress/"*.h \
   "$tmp/zstd/lib/decompress/huf_decompress_amd64.S" lib/decompress/
# only using single threaded logic
rm lib/compress/zstdmt_compress.c lib/compress/zstdmt_compress.h \
   lib/common/pool.c lib/common/pool.h \
   lib/common/threading.c lib/common/threading.h
rm lib/common/debug.c
# lazy-family compression strategies excluded (fall back to dfast)
rm lib/compress/zstd_lazy.c

echo "[+] Vendored zstd files from $ZSTD_TAG"
