#!/usr/bin/env python3
import os, sys, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kcparse import *
from capstone import *
buf = load(sys.argv[1]); ft, cmds = parse_header(buf, 0)
segs = segments(buf, cmds)
text = [s for seg in segs for s in seg[5] if s[0] == '__TEXT_EXEC' and s[1] == '__text'][0]
va, sz, foff = text[2], text[3], text[4]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata = True
fp = re.compile(r'(?<![\w#])([qvdsh]\d{1,2})(?:\.|\b)')
hits = collections.Counter(); ex = {}; total = 0
sysregs = collections.Counter()
for i in md.disasm(buf[foff:foff + sz], va):
    total += 1
    if i.id == 0: continue
    ops = i.op_str
    if i.mnemonic in ('msr', 'mrs'):
        for r in ('cpacr_el1', 'fpcr', 'fpsr', 'cptr_el2', 'zcr_el1', 'smcr_el1', 'svcr'):
            if r in ops: sysregs[(i.mnemonic, r)] += 1
    if fp.search(ops) or i.mnemonic.startswith(('fmov', 'fadd', 'fmul', 'scvtf', 'ucvtf', 'fcvt', 'movi', 'dup', 'ins', 'umov', 'cnt', 'addv', 'uaddlv', 'ld1', 'st1', 'tbl')):
        k = i.mnemonic
        hits[k] += 1
        ex.setdefault(k, f'{hex(i.address)} {i.mnemonic} {ops}')
print('instructions:', total)
print('FP/SIMD-using instructions:', sum(hits.values()))
for k, n in hits.most_common(25): print(f'  {n:5d} {ex[k]}')
print('FP-related system registers:', dict(sysregs))
