#!/usr/bin/env python3
# toml_merge.py base.toml [overlay.toml] > merged.toml
#
# Prints base.toml with every key the overlay sets replaced, and the
# overlay's other keys added to their table.  Handles the subset of
# TOML the bench configs use: [table] headers and one key = value per
# line.  A missing overlay prints base.toml unchanged.  Python 3.9 on
# the runners has no tomllib, and the validator rejects a key set
# twice, so the overlay cannot simply be appended.

import os, re, sys

HDR = re.compile(r'^\s*\[([^\[\]]+)\]\s*(#.*)?$')
KEY = re.compile(r'^(\s*)([A-Za-z0-9_\-]+)(\s*=\s*)(.*?)\s*$')

def entries(path):  # [(table, key, value)] in file order
    out, table = [], ''
    for line in open(path):
        m = HDR.match(line)
        if m: table = m.group(1).strip(); continue
        m = KEY.match(line)
        if m and not line.lstrip().startswith('#'): out.append((table, m.group(2), m.group(4)))
    return out

base = sys.argv[1]
over = entries(sys.argv[2]) if len(sys.argv) > 2 and os.path.exists(sys.argv[2]) else []
todo = {(t, k): v for t, k, v in over}
order = [(t, k) for t, k, _ in over]

lines, table, last_key = open(base).read().split('\n'), '', {}
for i, line in enumerate(lines):
    m = HDR.match(line)
    if m: table = m.group(1).strip(); last_key.setdefault(table, i); continue
    m = KEY.match(line)
    if m and not line.lstrip().startswith('#'):
        last_key[table] = i
        v = todo.pop((table, m.group(2)), None)
        if v is not None: lines[i] = m.group(1) + m.group(2) + m.group(3) + v

# keys new to an existing table go after its last key; new tables at the end
adds = {}
for t, k in order:
    if (t, k) in todo and t in last_key: adds.setdefault(last_key[t], []).append((t, k))
for i in sorted(adds, reverse=True):
    m = KEY.match(lines[i]) or re.match(r'^(\s*)', lines[i])
    indent = (m.group(1) if m else '') + ('    ' if HDR.match(lines[i]) else '')
    lines[i+1:i+1] = [f'{indent}{k} = {todo.pop((t, k))}' for t, k in adds[i]]
for t in dict.fromkeys(t for t, k in order if (t, k) in todo):
    lines += [f'[{t}]'] + [f'    {k} = {todo.pop((t2, k))}' for t2, k in order if t2 == t and (t2, k) in todo]

sys.stdout.write('\n'.join(lines).rstrip('\n') + '\n')
