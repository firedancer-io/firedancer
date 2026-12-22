This directory contains a subset of the mlkem-native library at
https://github.com/pq-code-package/mlkem-native

Files are imported from the mlkem/ directory of tag v2.1.0 (commit
4d69d6b0358e678e3a694ea1bb8404a41770f68e) by `vendor.sh`.  Do not edit
vendored files locally; update by re-running `vendor.sh` against a new
pinned tag.

`vendor.sh` removes files that ML-KEM-768 on x86_64 and aarch64 does not
need, and their includes in mlkem_native.c and mlkem_native_asm.S.

For licensing information (Apache-2.0 OR ISC OR MIT), see LICENSE in
this directory and NOTICE in the root of this repo.
