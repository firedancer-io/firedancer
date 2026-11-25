#!/usr/bin/env bash

# Regenerates the fd_pb bindings (*.pb.h, *.pb.c) from the vendored
# .proto files and the .options files next to them, with
# src/ballet/pb/fd_pb_gen.py.  prep_fds.py adapts the descriptor set
# first (see there).  Requires protoc and the python protobuf runtime
# (python3 -c 'import google.protobuf'); PYTHON overrides the
# interpreter, e.g. one from a venv that has it.

set -euo pipefail

SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
ROOT="$SCRIPT_DIR/../../../.."
PYTHON=${PYTHON:-python3}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

PROTOS="timestamp.proto solana_storage.proto geyser.proto health.proto"

cd "$SCRIPT_DIR"
protoc --experimental_allow_proto3_optional -I. --include_imports \
       --descriptor_set_out="$WORK/in.fds" $PROTOS
"$PYTHON" "$SCRIPT_DIR/prep_fds.py" "$WORK/in.fds" "$WORK/out.fds"
rm -f ./*.pb.h ./*.pb.c
"$PYTHON" "$ROOT/src/ballet/pb/fd_pb_gen.py" \
  --fds "$WORK/out.fds" \
  --options "$SCRIPT_DIR" \
  --out "$SCRIPT_DIR" \
  --prefix fd_dragon_pb \
  $PROTOS
