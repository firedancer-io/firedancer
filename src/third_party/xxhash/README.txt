This directory contains xxhash.h from https://github.com/Cyan4973/xxHash

Copied exactly from tag v0.8.3, with no Firedancer specific
modifications.  Do not edit vendored files locally; update by
re-running `vendor.sh` against a new pinned tag.

Header only: src/util/fd_hash.c includes it with XXH_INLINE_ALL for
the non-AES fd_hash fallback (XXH3_64bits_withSeed).  The copy in
src/third_party/zstd is zstd's adapted fork with XXH3 compiled out
and is not used for this.

xxHash is BSD-2-Clause (LICENSE in this directory).  See also NOTICE
in the root of this repo.
