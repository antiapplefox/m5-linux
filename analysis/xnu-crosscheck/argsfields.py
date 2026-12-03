#!/usr/bin/env python3
"""Find every read of the SPTM boot-args struct in a kernelcache.

Tracks, per function (linear scan, approximate), registers holding
&const_sptm_args + k (via adrp/add) or the SPTMArgs pointer (via
ldr from the SPTMArgs global), and reports loads at known offsets.
"""
import sys, os, re, struct, bisect, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kcparse import *
from capstone import *
from capstone.arm64 import *

im = Image(sys.argv[1])
CONST = int(sys.argv[2], 16)      # &const_sptm_args
GPTR = int(sys.argv[3], 16)       # &SPTMArgs (global pointer)
SIZE = int(sys.argv[4], 16)       # sizeof struct
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata = True; md.detail = True
text = im.sect('__TEXT_EXEC', '__text'); tva, tsz = text[2], text[3]
fstarts = sorted(function_starts(im.buf, im.cmds, [s for s in im.segs if s[0] == '__TEXT'][0][1]))
cstr_secs = [sec for s in im.segs for sec in s[5] if sec[1] == '__cstring']
def is_cstr(va): return any(sec[2] <= va < sec[2] + sec[3] for sec in cstr_secs)

def reg(r): return md.reg_name(r).replace('w', 'x', 1) if md.reg_name(r).startswith('w') else md.reg_name(r)

hits = collections.defaultdict(set)   # func -> {(off, width, mnemonic)}
fnames = {}
for fi, f in enumerate(fstarts):
    if not (tva <= f < tva + tsz): continue
    e = fstarts[fi + 1] if fi + 1 < len(fstarts) else f + 0x1000
    e = min(e, f + 0x8000)
    buf = im.read(f, e - f)
    st = {}      # reg -> ('page', addr) | ('args', k) | ('ptrpage', addr)
    names = set()
    for i in md.disasm(buf, f):
        if i.id == 0:
            continue
        m = i.mnemonic; ops = i.operands
        try:
            if m == 'adrp':
                st[reg(ops[0].reg)] = ('page', ops[1].imm & 0xffffffffffffffff)
                continue
            if m == 'add' and len(ops) == 3 and ops[2].type == ARM64_OP_IMM:
                src = st.get(reg(ops[1].reg)); dst = reg(ops[0].reg)
                if src and src[0] == 'page':
                    a = src[1] + ops[2].imm
                    if CONST <= a < CONST + SIZE: st[dst] = ('args', a - CONST)
                    elif is_cstr(a):
                        s = im.cstr(a)
                        if s and re.fullmatch(r'[a-z_][a-zA-Z0-9_]{3,}', s): names.add(s)
                        st.pop(dst, None)
                    else: st[dst] = ('addr', a)
                    continue
                if src and src[0] == 'args':
                    st[dst] = ('args', src[1] + ops[2].imm); continue
                st.pop(dst, None); continue
            if m.startswith('ld') and len(ops) >= 2 and ops[-1].type == ARM64_OP_MEM:
                mem = ops[-1].mem; base = reg(mem.base) if mem.base else None
                src = st.get(base)
                k = None
                if src and src[0] == 'page':
                    a = src[1] + mem.disp
                    if a == GPTR and m == 'ldr':
                        st[reg(ops[0].reg)] = ('args', 0); continue
                    if CONST <= a < CONST + SIZE: k = a - CONST
                elif src and src[0] == 'addr' and src[1] + mem.disp == GPTR and m == 'ldr':
                    st[reg(ops[0].reg)] = ('args', 0); continue
                elif src and src[0] == 'args':
                    k = src[1] + mem.disp
                if k is not None and 0 <= k < SIZE:
                    hits[f].add((k, m, i.op_str.split(',')[0]))
                for o in ops[:-1]:
                    if o.type == ARM64_OP_REG: st.pop(reg(o.reg), None)
                continue
            if ops and ops[0].type == ARM64_OP_REG and not m.startswith(('st', 'cmp', 'tst', 'cb', 'tb', 'b')):
                st.pop(reg(ops[0].reg), None)
        except Exception:
            pass
    if f in hits: fnames[f] = sorted(names)
out = {hex(f): {"names": fnames[f][:8], "reads": sorted(["%#05x %s %s" % h for h in hits[f]])} for f in sorted(hits)}
json.dump(out, open(sys.argv[5], 'w'), indent=1)
byoff = collections.defaultdict(set)
for f, hs in hits.items():
    for k, m, r in hs: byoff[k].add(m)
print(len(hits), "functions;", len(byoff), "distinct offsets")
for k in sorted(byoff): print("%#05x" % k, sorted(byoff[k]))
