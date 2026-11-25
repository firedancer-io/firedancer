This directory contains the Dragon's Mouth protocol definitions from
yellowstone-grpc, tag "v16.0.0-rc8+solana.4.3.0.rc.0", subdirectory
yellowstone-grpc-proto/proto.  That subdirectory of yellowstone-grpc is
licensed Apache-2.0 (see LICENSING.md in the upstream repository); see
NOTICE in the root of this repo.

geyser.proto and solana_storage.proto are copies of the upstream
geyser.proto and solana-storage.proto with three changes:

  - solana-storage.proto is renamed solana_storage.proto, so that the
    generated C identifiers and file names contain no dash.
  - geyser.proto imports "timestamp.proto" and "solana_storage.proto"
    from this directory instead of "google/protobuf/timestamp.proto"
    and "solana-storage.proto".
  - geyser.proto adds the watch set, which upstream does not have:
    SubscribeRequest.watch and SubscribeUpdate.watch, both field 100,
    with the messages SubscribeRequestWatch, SubscribeUpdateWatch and
    WatchAccount.

timestamp.proto is the subset of google/protobuf/timestamp.proto that
the generated code needs.

generate.sh regenerates the checked-in *.pb.h and *.pb.c with
src/ballet/pb/fd_pb_gen.py, after prep_fds.py adapts the descriptor set
(see there: the two request messages with map fields are left out, and
nested enums move to file scope; the wire format is unchanged).
geyser.options bounds the fields the generated structs keep inline.

The generated code serves the unary calls and the updates
fd_dragon_rpc.c does not assemble by hand.  A SubscribeRequest, and a
HealthCheckRequest, are not decoded with it: fd_dragon_session.c and
fd_dragon_rpc.c read them field by field with the fd_pb tokenizer, so
that nothing a client controls the length of is materialized past a
checked bound.

health.proto is the gRPC health checking protocol of grpc/health/v1,
unchanged from https://github.com/grpc/grpc-proto (Apache-2.0).
