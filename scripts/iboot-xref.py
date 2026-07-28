#!/usr/bin/env python3
"""Find ADRP(+ADD) / ADR references to given file offsets in a raw AArch64 image.

Because the image is loaded at a page-aligned base B and any string's VA is
B + file_offset, the low bits used by ADRP/ADD (page + add-imm) reconstruct the
*file offset* of the target independent of B. So we can resolve xrefs without
knowing the load address.
"""
import struct, sys

path = sys.argv[1]
targets = [int(x, 0) for x in sys.argv[2:]]
tset = set(targets)
data = open(path, "rb").read()
n = len(data) & ~3
words = struct.unpack_from("<%dI" % (n // 4), data, 0)

def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

# Track last ADRP result per destination register.
adrp_page = {}   # reg -> (page_target_as_offset, pc_of_adrp)
hits = []

for i, w in enumerate(words):
    pc = i * 4
    op31 = (w >> 31) & 1
    bits2824 = (w >> 24) & 0x1f
    # ADR / ADRP: bits[28:24] == 0b10000
    if bits2824 == 0x10:
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7ffff
        imm = (immhi << 2) | immlo
        rd = w & 0x1f
        if op31 == 1:  # ADRP
            imm = sx(imm, 21) << 12
            page = (pc & ~0xfff) + imm
            adrp_page[rd] = (page, pc)
        else:          # ADR
            imm = sx(imm, 21)
            tgt = pc + imm
            if tgt in tset:
                hits.append((pc, "adr", rd, tgt))
        continue
    # ADD (immediate), 64-bit: sf=1, bits[30:24]=0b0010001
    if (w >> 24) == 0b10010001:
        shift = (w >> 22) & 3
        imm12 = (w >> 10) & 0xfff
        rn = (w >> 5) & 0x1f
        rd = w & 0x1f
        val = imm12 << 12 if shift == 1 else imm12
        if rn in adrp_page:
            page, apc = adrp_page[rn]
            tgt = page + val
            if tgt in tset:
                hits.append((apc, "adrp+add", rd, tgt))

for pc, kind, rd, tgt in hits:
    print(f"  code @ 0x{pc:06x}  {kind:9s} x{rd:<2d} -> string @ 0x{tgt:06x}")
print(f"{len(hits)} reference(s) to {[hex(t) for t in targets]}")
