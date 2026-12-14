This directory contains a subset of the eXtended Keccak Code Package
(XKCP) at https://github.com/XKCP/XKCP

Files are copied from commit
79847d2922fff4470ca640dfa9de4fd9ea8be43a.  vendor.sh downloads the
files and verifies their sha256 before copying them.  Do not edit
vendored files locally; update by re-running `vendor.sh` against a new
pinned commit.

KeccakP-1600-opt64.c is reduced by vendor.sh to the two functions
Firedancer calls, KeccakP1600_plain64_Permute_24rounds and
KeccakP1600_plain64_Permute_Nrounds: the sections of all other
functions (state access, sponge and duplex helpers) are removed whole
and the remaining text is unchanged.  All other files are verbatim.

Only the portable 64-bit implementation of the Keccak-p[1600]
permutation (lib/low/KeccakP-1600/plain-64bits) and the headers it
includes are vendored.  Upstream paths are flattened into this
directory.

config.h is the one file that does not come from upstream: XKCP
generates it at build time to select options.  It sets none, which
selects the fully unrolled permutation without lane complementing.

The callers are in src/ballet/keccak256.

For licensing information (CC0, and a BSD-style license for
brg_endian.h), see LICENSE in this directory and NOTICE in the root of
this repo.
