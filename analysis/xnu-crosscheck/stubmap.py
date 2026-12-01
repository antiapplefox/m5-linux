#!/usr/bin/env python3
import sys, re, struct, bisect, json
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kcparse import *
from capstone import *
from capstone.arm64 import *
im = Image(sys.argv[1])
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata = True; md.detail = True
text = im.sect('__TEXT_EXEC','__text')
tva, tsz = text[2], text[3]
code = im.read(tva, tsz)
# 1. find stubs: 'mov/movz x16,#imm (+movk)' followed by genter 0x00201420
GENTER = bytes.fromhex('20142000')
stubs = {}
pos = 0
while True:
    pos = code.find(GENTER, pos)
    if pos < 0: break
    if pos % 4 == 0:
        va = tva + pos
        # scan back up to 4 insns for x16 construction
        val = 0; ok=False
        for back in range(1,6):
            w = struct.unpack_from('<I', code, pos-4*back)[0]
            # movz x16: 1 10 100101 hw imm16 rd  -> 0xD2800010 mask
            if (w & 0xFF80001F) == 0xD2800010:
                hw=(w>>21)&3; imm=(w>>5)&0xffff; val |= imm<<(16*hw); ok=True; break
            if (w & 0xFF80001F) == 0xF2800010:  # movk x16
                hw=(w>>21)&3; imm=(w>>5)&0xffff; val |= imm<<(16*hw)
        if ok:
            # stub start = find pacibsp before
            s = pos
            while s > pos-0x30 and code[s:s+4] != bytes.fromhex('7f2303d5'): s -= 4
            stubs.setdefault(val, []).append((tva+s, va))
    pos += 4
print("stub ids found:", len(stubs), file=sys.stderr)
# function starts
fstarts = function_starts(im.buf, im.cmds, [s for s in im.segs if s[0]=='__TEXT'][0][1])
fstarts.sort()
def func_of(va):
    i = bisect.bisect_right(fstarts, va)-1
    return fstarts[i] if i>=0 else None
def func_end(f):
    i = bisect.bisect_right(fstarts, f)
    return fstarts[i] if i < len(fstarts) else f+0x1000
# stub entry -> id map (only stubs whose start is a real stub entry)
entry2id = {}
for val, lst in stubs.items():
    for s, g in lst:
        entry2id[s] = val
# 2. scan all BL in text
callers = {}
for off in range(0, tsz, 4):
    w = struct.unpack_from('<I', code, off)[0]
    if (w & 0xFC000000) in (0x94000000, 0x14000000):  # BL or B (tail call)
        imm = w & 0x3ffffff
        if imm & 0x2000000: imm -= 0x4000000
        tgt = tva + off + imm*4
        if tgt in entry2id:
            callers.setdefault(entry2id[tgt], []).append(tva+off)
# 3. strings referenced in function (adrp+add)
cstr_secs = [sec for s in im.segs for sec in s[5] if sec[1] in ('__cstring',)]
def is_cstr(va):
    return any(sec[2] <= va < sec[2]+sec[3] for sec in cstr_secs)
fn_cache = {}
def func_strings(f):
    if f in fn_cache: return fn_cache[f]
    e = min(func_end(f), f+0x20000)
    buf = im.read(f, e-f)
    regs = {}
    out = []
    for o in range(0, len(buf), 4):
        w = struct.unpack_from('<I', buf, o)[0]
        pc = f+o
        if (w & 0x9F000000) == 0x90000000:  # ADRP
            rd = w & 0x1f
            immlo=(w>>29)&3; immhi=(w>>5)&0x7ffff
            imm=(immhi<<2)|immlo
            if imm & (1<<20): imm -= (1<<21)
            regs[rd] = (pc & ~0xfff) + (imm<<12)
        elif (w & 0xFFC00000) == 0x91000000:  # ADD imm (64-bit, no shift)
            rd = w & 0x1f; rn=(w>>5)&0x1f; imm=(w>>10)&0xfff
            if rn in regs:
                a = regs[rn]+imm
                if is_cstr(a):
                    s = im.cstr(a)
                    if s: out.append(s)
    fn_cache[f] = out
    return out
res = {}
for val in sorted(stubs):
    sub = val >> 32; idx = val & 0xffffffff
    cl = callers.get(val, [])
    funcs = sorted(set(func_of(c) for c in cl if func_of(c)))
    names = []
    for f in funcs:
        ss = func_strings(f)
        idents = sorted(set(s for s in ss if re.fullmatch(r'[a-z_][a-zA-Z0-9_]{3,}', s)))
        names.append((hex(f), idents[:6]))
    res[f"{sub:#x}:{idx:#x}"] = {"stub": hex(stubs[val][0][0]), "ncallsites": len(cl), "funcs": names}
json.dump(res, open(sys.argv[2],'w'), indent=1)
for k,v in res.items():
    if k.startswith('0x0:'):
        print(k, v['stub'], v['ncallsites'], [n for f,n in v['funcs']][:6])
