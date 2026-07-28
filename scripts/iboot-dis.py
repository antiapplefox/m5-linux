#!/usr/bin/env python3
"""Disassemble a byte range of a raw AArch64 image with correct addresses,
resolving ADRP+ADD string targets and BL targets to absolute file offsets."""
import subprocess, sys, struct

MC = "/opt/homebrew/opt/llvm/bin/llvm-mc"
f, start, end = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
data = open(f, "rb").read()
blob = data[start:end]

hexin = " ".join("0x%02x" % b for b in blob)
out = subprocess.run([MC, "--disassemble", "--triple=aarch64-unknown-none"],
                     input=hexin.encode(), capture_output=True).stdout.decode()

lines = [l for l in out.splitlines() if l.strip() and not l.lstrip().startswith(".")]
words = struct.unpack_from("<%dI" % (len(blob)//4), blob, 0)

addr = start
pending_adrp = {}
for idx, l in enumerate(lines):
    ins = l.strip()
    note = ""
    # resolve adrp #imm  -> we recompute from raw word for accuracy
    w = words[idx] if idx < len(words) else 0
    if ins.startswith("adrp"):
        immlo = (w >> 29) & 3; immhi = (w >> 5) & 0x7ffff
        imm = ((immhi << 2) | immlo)
        imm = (imm - (1<<21) if imm & (1<<20) else imm) << 12
        page = (addr & ~0xfff) + imm
        rd = w & 0x1f
        pending_adrp[rd] = page
        note = "; page=0x%06x" % page
    elif ins.startswith("add") and (w >> 24) == 0b10010001:
        shift=(w>>22)&3; imm12=(w>>10)&0xfff; rn=(w>>5)&0x1f; rd=w&0x1f
        val = imm12<<12 if shift==1 else imm12
        if rn in pending_adrp:
            tgt = pending_adrp[rn] + val
            note = "; -> 0x%06x" % tgt
            if rd != rn: pending_adrp[rd]=pending_adrp[rn]
    elif ins.startswith(("bl\t","b\t","bl ","b ","b.","cbz","cbnz","tbz","tbnz")):
        # extract signed byte displacement printed as #imm
        import re
        m = re.search(r"#(-?\d+)", ins)
        if m and ("bl" in ins.split()[0] or ins.split()[0]=="b"):
            disp = int(m.group(1))
            note = "; -> 0x%06x" % (addr + disp)
    print("0x%06x  %-40s%s" % (addr, ins, note))
    addr += 4
