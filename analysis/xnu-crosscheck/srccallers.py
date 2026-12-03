#!/usr/bin/env python3
import re, sys, os, collections
root = sys.argv[1]
files = []
for d in ['osfmk/arm64/sptm', 'osfmk/arm64/sptm/pmap', 'osfmk/arm64', 'osfmk/arm', 'osfmk/kern', 'osfmk/vm', 'iokit/Kernel']:
    p = os.path.join(root, d)
    for f in os.listdir(p):
        if f.endswith(('.c', '.cpp', '.h')): files.append(os.path.join(p, f))
callmap = collections.defaultdict(set)
for fn in files:
    cur = None
    for line in open(fn, errors='replace'):
        m = re.match(r'^([a-zA-Z_][a-zA-Z0-9_]*)\s*\(', line)
        if m and not line.rstrip().endswith(';'):
            cur = m.group(1)
        for c in re.findall(r'\b(sptm_[a-z0-9_]+)\s*\(', line):
            if cur and not line.lstrip().startswith(('*', '/*', '//')) and cur != c:
                callmap[c].add(cur)
for k in sys.argv[2:]:
    print(k, sorted(callmap.get(k, [])))
