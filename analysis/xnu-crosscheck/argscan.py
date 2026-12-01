#!/usr/bin/env python3
import sys, re, struct, bisect, json
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kcparse import *
from capstone import *
from capstone.arm64 import *
im = Image(sys.argv[1]); res = json.load(open(sys.argv[2]))
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata=True; md.detail=True
text = im.sect('__TEXT_EXEC','__text'); tva, tsz = text[2], text[3]; code = im.read(tva, tsz)
fstarts = sorted(function_starts(im.buf, im.cmds, [s for s in im.segs if s[0]=='__TEXT'][0][1]))
def func_of(va):
    i = bisect.bisect_right(fstarts, va)-1; return fstarts[i]
def func_end(f):
    i = bisect.bisect_right(fstarts, f); return fstarts[i] if i < len(fstarts) else f+0x1000
cstr_secs = [sec for s in im.segs for sec in s[5] if sec[1]=='__cstring']
def is_cstr(va): return any(sec[2] <= va < sec[2]+sec[3] for sec in cstr_secs)
def func_ids(f):
    e = min(func_end(f), f+0x20000); buf = im.read(f, e-f); regs={}; out=set()
    for o in range(0,len(buf),4):
        w = struct.unpack_from('<I',buf,o)[0]; pc=f+o
        if (w & 0x9F000000)==0x90000000:
            rd=w&0x1f; imm=(((w>>5)&0x7ffff)<<2)|((w>>29)&3)
            if imm&(1<<20): imm-=(1<<21)
            regs[rd]=(pc&~0xfff)+(imm<<12)
        elif (w&0xFFC00000)==0x91000000:
            rd=w&0x1f; rn=(w>>5)&0x1f; imm=(w>>10)&0xfff
            if rn in regs and is_cstr(regs[rn]+imm):
                s=im.cstr(regs[rn]+imm)
                if s and re.fullmatch(r'[a-z_][a-zA-Z0-9_]{3,}', s): out.add(s)
    return sorted(out)
target = int(res[sys.argv[3]]['stub'],16)
back = int(sys.argv[4]) if len(sys.argv)>4 else 10
for off in range(0, tsz, 4):
    w = struct.unpack_from('<I', code, off)[0]
    if (w & 0xFC000000) in (0x94000000,0x14000000):
        imm = w & 0x3ffffff
        if imm & 0x2000000: imm -= 0x4000000
        if tva+off+imm*4 == target:
            c = tva+off; f = func_of(c)
            ins = list(md.disasm(im.read(c-4*back, 4*back), c-4*back))
            regs = {}
            for i in ins:
                if i.mnemonic in ('mov','movz','orr','movk','add','ldr','ldrb','ldrh','and','bfi','ubfiz','bfxil','lsl','eor','csel','cset','sub','mvn') and i.op_str:
                    rd = i.op_str.split(',')[0].strip()
                    if rd in ('w0','x0','w1','x1','w2','x2','w3','x3','w4','x4'):
                        regs.setdefault(rd.replace('w','x'), []).append(f"{i.mnemonic} {i.op_str}")
            print(hex(c), hex(f), func_ids(f)[:5])
            for r in ('x0','x1','x2','x3','x4'):
                if r in regs: print('    ', r, '|', ' ; '.join(regs[r][-3:]))
