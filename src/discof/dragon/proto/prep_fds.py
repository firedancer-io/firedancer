#!/usr/bin/env python3
"""
prep_fds.py adapts the descriptor set of the Dragon's Mouth protos to
what fd_pb_gen.py generates code for.  Neither change touches the wire
format:

- SubscribeRequest and SubscribeDeshredRequest are dropped.  They are
  the only messages with map fields, whose entry types are nested
  messages fd_pb_gen.py does not emit, and a request is decoded field
  by field with the fd_pb tokenizer anyway (fd_dragon_session.c), so
  that nothing a client sends is materialized past a checked bound.
- Enums nested in a message are moved to the scope of their file
  (HealthCheckResponse.ServingStatus), which is the scope fd_pb_gen.py
  looks enums up in.
- A repeated field X whose count member X_count would collide with a
  field of that name is renamed X_list (SubscribeUpdateBlock.entries,
  next to entries_count).  Field names are not on the wire.

Usage: prep_fds.py <in.fds> <out.fds>
"""

import sys

from google.protobuf import descriptor_pb2

DROP = { 'geyser.proto': { 'SubscribeRequest', 'SubscribeDeshredRequest' } }

def main():
    fds = descriptor_pb2.FileDescriptorSet()
    with open(sys.argv[1], 'rb') as f:
        fds.ParseFromString(f.read())

    renames = {}
    for f in fds.file:
        drop = DROP.get(f.name, set())
        keep = [m for m in f.message_type if m.name not in drop]
        if len(keep) != len(f.message_type) - len(drop):
            sys.exit('%s: missing one of %s' % (f.name, sorted(drop)))
        del f.message_type[:]
        f.message_type.extend(keep)
        for m in f.message_type:
            for e in m.enum_type:
                old = '.%s.%s.%s' % (f.package, m.name, e.name)
                new = '.%s.%s' % (f.package, e.name)
                if any(x.name == e.name for x in f.enum_type):
                    sys.exit('%s: enum %s would collide' % (f.name, e.name))
                f.enum_type.add().CopyFrom(e)
                renames[old] = new
            del m.enum_type[:]

    for f in fds.file:
        for m in f.message_type:
            names = {fld.name for fld in m.field}
            for fld in m.field:
                if fld.type_name in renames:
                    fld.type_name = renames[fld.type_name]
                if fld.label == fld.LABEL_REPEATED and fld.name + '_count' in names:
                    if fld.name + '_list' in names:
                        sys.exit('%s.%s: no free name' % (m.name, fld.name))
                    fld.name      = fld.name + '_list'
                    fld.json_name = fld.json_name + 'List'

    with open(sys.argv[2], 'wb') as f:
        f.write(fds.SerializeToString())

if __name__ == '__main__':
    main()
