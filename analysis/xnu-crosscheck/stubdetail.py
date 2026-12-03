#!/usr/bin/env python3
import sys, re, struct, bisect, json
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kcparse import *
im = Image(sys.argv[1])
text = im.sect('__TEXT_EXEC','__text'); tva, tsz = text[2], text[3]
code = im.read(tva, tsz)
res = json.load(open(sys.argv[2]))
fstarts = sorted(function_starts(im.buf, im.cmds, [s for s in im.segs if s[0]=='__TEXT'][0][1]))
def func_of(va):
    i = bisect.bisect_right(fstarts, va)-1; return fstarts[i]
def func_end(f):
    i = bisect.bisect_right(fstarts, f); return fstarts[i] if i < len(fstarts) else f+0x1000
cstr_secs = [sec for s in im.segs for sec in s[5] if sec[1]=='__cstring']
def is_cstr(va): return any(sec[2] <= va < sec[2]+sec[3] for sec in cstr_secs)
def func_strings(f):
    e = min(func_end(f), f+0x20000); buf = im.read(f, e-f); regs={}; out=[]
    for o in range(0,len(buf),4):
        w = struct.unpack_from('<I',buf,o)[0]; pc=f+o
        if (w & 0x9F000000)==0x90000000:
            rd=w&0x1f; imm=(((w>>5)&0x7ffff)<<2)|((w>>29)&3)
            if imm&(1<<20): imm-=(1<<21)
            regs[rd]=(pc&~0xfff)+(imm<<12)
        elif (w&0xFFC00000)==0x91000000:
            rd=w&0x1f; rn=(w>>5)&0x1f; imm=(w>>10)&0xfff
            if rn in regs and is_cstr(regs[rn]+imm): out.append(im.cstr(regs[rn]+imm))
    return out
want = sys.argv[3:]
stub_of = {k: int(v['stub'],16) for k,v in res.items()}
for k in want:
    s = stub_of[k]
    bl=[]; b=[]
    for off in range(0, tsz, 4):
        w = struct.unpack_from('<I', code, off)[0]
        op = w & 0xFC000000
        if op in (0x94000000, 0x14000000):
            imm = w & 0x3ffffff
            if imm & 0x2000000: imm -= 0x4000000
            if tva+off+imm*4 == s: (bl if op==0x94000000 else b).append(tva+off)
    print(f"== {k} stub {hex(s)} BL={len(bl)} B={len(b)}")
    for c in bl+b:
        f = func_of(c)
        ss = func_strings(f)
        ids = sorted(set(x for x in ss if x and re.fullmatch(r'[a-z_][a-zA-Z0-9_]{3,}', x)))
        other = [x for x in ss if x and not re.fullmatch(r'[a-z_][a-zA-Z0-9_]{3,}', x)][:3]
        print("   ", hex(c), "in", hex(f), "size", hex(func_end(f)-f), ids[:12], other)
