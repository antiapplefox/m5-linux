#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Detour a late XNU symbol to a payload that PAINTS THE SCREEN, then spins.

Findings 28/29 proved our code runs (at the entry, and late at
`IOPlatformExpert::start`), but only by *inference* -- a spin hangs, a detour
boots, and we reason backwards. There is no direct, positive readout because
we have never had an output channel. This gives us one.

Inside XNU, the boot-console framebuffer descriptor `PE_state.video`
(a `PE_Video`) is a resolvable global: `IOPlatformExpert::getConsoleInfo`
reads it from a fixed address, and `v_baseAddr` (its first field) is the
virtual address XNU itself draws the boot progress into -- the SAME
framebuffer Asahi's `simplefb` uses. Our hook runs in XNU's address space,
so we can read `v_baseAddr` and write to it.

Payload (registers are free -- we never return):

    x9  = &PE_state.video          (adrp/add, resolved per-file)
    x0  = [x9 + 0]   v_baseAddr    ; cbz x0 -> spin   (guard: no fb, no fault)
    x1  = [x9 + 8]   v_rowBytes
    x2  = [x9 + 0x18] v_height
    x3  = x1 * x2                   ; bytes to fill, capped at 32 MiB
    x4  = 0xFFFF...FF (white; all channels max, pixel-format-agnostic)
    fill:  str x4,[x0,x5] ; x5+=8 ; while x5<x3
    flush: dc cvac,[x0+x6] ; x6+=64 ; while x6<x3 ; dsb sy ; isb
    spin:  b .

White + freeze is the signal: a solid white, frozen screen where an
unpatched boot never freezes white == our payload ran AND we found the
framebuffer. It also validates the channel Linux early-boot output will use.

Usage:
    ./scripts/patch-bootkc-paint.py <in.kc> <out.kc> <symbol> [fb_struct_vmaddr]
    # fb_struct_vmaddr defaults to the M5 25B78 value 0xfffffe0007ddae40

Then always:  ./scripts/check-bootkc.py <out.kc>
"""
import hashlib
import shutil
import struct
import sys
from pathlib import Path

MH_MAGIC_64      = 0xFEEDFACF
LC_SEGMENT_64    = 0x19
LC_SYMTAB        = 0x02
LC_FILESET_ENTRY = 0x80000035
LANDING_PADS = {0xD503237F, 0xD503233F, 0xD503245F, 0xD503249F}

# Offsets within PE_Video (pexpert.h). v_baseAddr is first.
V_BASEADDR, V_ROWBYTES, V_HEIGHT = 0x00, 0x08, 0x18
DEFAULT_FB_STRUCT = 0xFFFFFE0007DDAE40   # &PE_state.video, M5 25B78 ref KC
FILL_CAP = 0x2000000                     # 32 MiB safety cap


# ---------- Mach-O parse (fileset-aware, same as patch-bootkc-hook.py) ----

def _walk(data, base):
    magic, = struct.unpack_from("<I", data, base)
    if magic != MH_MAGIC_64:
        sys.exit(f"not a Mach-O at {base:#x} (magic={magic:#x})")
    ncmds, = struct.unpack_from("<I", data, base + 16)
    o = base + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, o)
        yield cmd, cmdsize, o
        o += cmdsize


def parse(data):
    segs, symtab = [], None
    for cmd, cmdsize, o in _walk(data, 0):
        if cmd == LC_SEGMENT_64:
            name = data[o+8:o+24].rstrip(b"\x00").decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, o+24)
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<4I", data, o+8)
        elif cmd == LC_FILESET_ENTRY and symtab is None:
            nested_off, = struct.unpack_from("<Q", data, o+16)
            for c2, cs2, o2 in _walk(data, nested_off):
                if c2 == LC_SYMTAB:
                    symtab = struct.unpack_from("<4I", data, o2+8)
                    break
    if symtab is None:
        sys.exit("no LC_SYMTAB (top-level or nested)")
    return segs, symtab


def sym_vmaddr(data, symtab, want):
    symoff, nsyms, stroff, strsize = symtab
    want_b = want.encode()
    for i in range(nsyms):
        o = symoff + i * 16
        n_strx, = struct.unpack_from("<I", data, o)
        n_value, = struct.unpack_from("<Q", data, o + 8)
        if n_strx == 0:
            continue
        end = data.index(b"\x00", stroff + n_strx)
        if data[stroff + n_strx:end] == want_b:
            return n_value
    sys.exit(f"symbol {want!r} not found")


def vm_to_off(segs, vm):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= vm < vmaddr + vmsize:
            if vm - vmaddr >= filesize:
                sys.exit(f"{vm:#x} past file bytes in {name}")
            return fileoff + (vm - vmaddr), name
    sys.exit(f"{vm:#x} in no segment")


def find_cave(data, segs, need):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if name != "__TEXT_BOOT_EXEC":
            continue
        base = 16
        while base + need <= filesize:
            if data[fileoff+base:fileoff+base+need] == b"\x00" * need:
                return vmaddr + base, fileoff + base
            base += 16
        sys.exit("no big enough zero cave in __TEXT_BOOT_EXEC")
    sys.exit("no __TEXT_BOOT_EXEC segment")


# ---------- tiny AArch64 assembler (only what the payload needs) ----------

def adrp(rd, pc, target):
    imm = (target >> 12) - (pc >> 12)
    if not (-(1 << 20) <= imm < (1 << 20)):
        sys.exit("adrp out of range")
    immlo, immhi = imm & 3, (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | rd

def add_imm(rd, rn, imm):            # add Xd, Xn, #imm  (imm < 4096)
    return 0x91000000 | (imm & 0xFFF) << 10 | rn << 5 | rd

def add_reg(rd, rn, rm):             # add Xd, Xn, Xm
    return 0x8B000000 | rm << 16 | rn << 5 | rd

def ldr_imm(rt, rn, imm):            # ldr Xt, [Xn, #imm]  (imm multiple of 8)
    return 0xF9400000 | ((imm // 8) & 0xFFF) << 10 | rn << 5 | rt

def str_reg(rt, rn, rm):             # str Xt, [Xn, Xm]  (LSL #0)
    return 0xF8206800 | rm << 16 | rn << 5 | rt

def mul(rd, rn, rm):                 # mul Xd, Xn, Xm  (= madd ..,xzr)
    return 0x9B007C00 | rm << 16 | rn << 5 | rd

def movn0(rd):                       # movn Xd, #0  -> 0xFFFF..FF
    return 0x92800000 | rd

def movz_hw(rd, imm16, hw):          # movz Xd, #imm16, LSL #(hw*16)
    return 0xD2800000 | (hw << 21) | (imm16 << 5) | rd

def mov_reg(rd, rm):                 # mov Xd, Xm  (= orr Xd, xzr, Xm)
    return 0xAA000000 | rm << 16 | 31 << 5 | rd

def cmp_imm(rn, imm):                # cmp Xn, #imm  (subs xzr,..)
    return 0xF1000000 | (imm & 0xFFF) << 10 | rn << 5 | 31

def cmp_reg(rn, rm):                 # cmp Xn, Xm
    return 0xEB000000 | rm << 16 | rn << 5 | 31

def bcond(cond, pc, target):         # b.<cond> target
    off = (target - pc) >> 2
    return 0x54000000 | (off & 0x7FFFF) << 5 | cond

def cbz(rt, pc, target):             # cbz Xt, target
    off = (target - pc) >> 2
    return 0xB4000000 | (off & 0x7FFFF) << 5 | rt

def dc_cvac(rt):
    return 0xD50B7A20 | rt

DSB_SY, ISB = 0xD5033F9F, 0xD5033FDF
COND_LO, COND_LS = 0x3, 0x9


def build_payload(cave_vm, fb_struct):
    """Return the list of 32-bit words for the paint+spin payload placed at
    cave_vm. Two passes: lay out with label addresses, then encode branches."""
    # Instruction slots; branch encoders need their own pc, so we compute
    # addresses first from a fixed layout.
    # index: 0 adrp 1 add 2 ldr base 3 cbz 4 ldr rb 5 ldr h 6 mul 7 movz cap
    #        8 cmp 9 b.ls 10 mov 11 movn 12 movz x5=0(use mov from xzr) ...
    # To keep it simple and robust, we assemble sequentially and record label
    # PCs as we go.
    words = []
    def emit(w): words.append(w); return cave_vm + 4*(len(words)-1)

    pc = lambda: cave_vm + 4*len(words)     # pc of the NEXT instruction

    emit(adrp(9, pc(), fb_struct))                      # adrp x9, &fbstruct
    emit(add_imm(9, 9, fb_struct & 0xFFF))              # add  x9, x9, #lo
    emit(ldr_imm(0, 9, V_BASEADDR))                     # ldr  x0,[x9,#0]
    cbz_idx = len(words); emit(0)                       # cbz x0, spin (patch)
    emit(ldr_imm(1, 9, V_ROWBYTES))                     # ldr  x1,[x9,#8]
    emit(ldr_imm(2, 9, V_HEIGHT))                       # ldr  x2,[x9,#0x18]
    emit(mul(3, 1, 2))                                  # mul  x3,x1,x2
    emit(movz_hw(10, FILL_CAP >> 16, 1))                # movz x10,#cap>>16,LSL16
    emit(cmp_reg(3, 10))                                # cmp  x3,x10
    bls_idx = len(words); emit(0)                       # b.ls nocap (patch)
    emit(mov_reg(3, 10))                                # mov  x3,x10  (clamp)
    nocap = cave_vm + 4*len(words)
    emit(movn0(4))                                      # movn x4,#0  (white)
    emit(movz_hw(5, 0, 0))                              # movz x5,#0  (index)
    fill = cave_vm + 4*len(words)
    emit(str_reg(4, 0, 5))                              # str  x4,[x0,x5]
    emit(add_imm(5, 5, 8))                              # add  x5,x5,#8
    emit(cmp_reg(5, 3))                                 # cmp  x5,x3
    emit(bcond(COND_LO, cave_vm + 4*len(words), fill))  # b.lo fill
    emit(movz_hw(6, 0, 0))                              # movz x6,#0
    flush = cave_vm + 4*len(words)
    emit(add_reg(7, 0, 6))                              # add  x7,x0,x6
    emit(dc_cvac(7))                                    # dc   cvac,x7
    emit(add_imm(6, 6, 64))                             # add  x6,x6,#64
    emit(cmp_reg(6, 3))                                 # cmp  x6,x3
    emit(bcond(COND_LO, cave_vm + 4*len(words), flush)) # b.lo flush
    emit(DSB_SY)
    emit(ISB)
    spin = cave_vm + 4*len(words)
    emit(0x14000000)                                    # spin: b .
    # back-patch the two forward branches now that spin/nocap are known
    words[cbz_idx] = cbz(0, cave_vm + 4*cbz_idx, spin)
    words[bls_idx] = bcond(COND_LS, cave_vm + 4*bls_idx, nocap)
    return words


def bl_or_b(pc, target):
    off = target - pc
    if off & 3 or not (-(1 << 27) <= off < (1 << 27)):
        sys.exit(f"branch out of range {off:#x}")
    return 0x14000000 | ((off >> 2) & 0x03FFFFFF)


def main():
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    src, dst, symbol = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    fb_struct = int(sys.argv[4], 0) if len(sys.argv) == 5 else DEFAULT_FB_STRUCT

    blob = bytearray(src.read_bytes())
    before_len, before_sha = len(blob), hashlib.sha256(blob).hexdigest()
    segs, symtab = parse(blob)

    vm = sym_vmaddr(blob, symtab, symbol)
    off, seg = vm_to_off(segs, vm)
    first, = struct.unpack_from("<I", blob, off)
    if first in LANDING_PADS:
        hook_vm, hook_off = vm + 4, off + 4
        pad = "kept landing pad at +0; "
    else:
        hook_vm, hook_off = vm, off
        pad = "no landing pad at +0; "

    words = build_payload(fb_struct & ~0xFFF, fb_struct)   # size probe (in range)
    cave_vm, cave_off = find_cave(blob, segs, len(words) * 4 + 16)
    words = build_payload(cave_vm, fb_struct)        # real, at cave_vm

    print(f"in    {src}")
    print(f"      {before_len:,} bytes  sha256 {before_sha}")
    print(f"symbol      {symbol}  vmaddr {vm:#x} ({seg})")
    print(f"fb struct   {fb_struct:#x}  (v_baseAddr at +{V_BASEADDR})")
    print(f"hook        {pad}b at {hook_vm:#x} -> cave {cave_vm:#x}")
    print(f"payload     {len(words)} instrs ({len(words)*4} bytes), paints white + spins")

    for i, w in enumerate(words):
        struct.pack_into("<I", blob, cave_off + 4*i, w)
    struct.pack_into("<I", blob, hook_off, bl_or_b(hook_vm, cave_vm))

    assert len(blob) == before_len, "size changed"
    dst.write_bytes(blob)
    shutil.copymode(src, dst)
    print(f"\nout   {dst}")
    print(f"      {len(blob):,} bytes  sha256 {hashlib.sha256(blob).hexdigest()}")
    print(f"\nnext: ./scripts/check-bootkc.py {dst}")


if __name__ == "__main__":
    main()
