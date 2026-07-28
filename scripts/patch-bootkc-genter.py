#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Detour a late XNU symbol, issue ONE raw SPTM GENTER from the cave, return.

This is the **H1 probe** (analysis/boot-reports/h1-genter-probe-design.md).
Finding 29 showed our detour at `IOPlatformExpert::start` executes at a late,
SPTM-up point. Finding 13 showed SPTM derives the caller's domain from the
*execution region*, and our cave lives inside the blessed BootKC (domain 1).
Put together: a GENTER issued *from the cave* should be dispatched as an
XNU/domain-1 call. This probe tests exactly that, with no framebuffer needed --
it reads out through boot-survival like findings 28/29:

    boots (like hook-detour)  -> the raw GENTER was dispatched and RETURNED
                                 (a violation would panic) => domain-1 call
                                 authority. Support for the launchpad idea.
    panics / hangs            -> the GENTER faulted. Boot Macintosh HD, decode
                                 with scripts/sptm-decode.py: ILLEGAL_DISPATCH_
                                 PERMISSION/_DOMAIN => the cave is not seen as an
                                 authorized domain (H1 false).

Default call is `(0x9, 0x0)` = `_sptm_cputrace_is_mode_supported` (packed
0x900000000): a pure predicate that writes no memory and mutates no SPTM state
-- the safest of the 148 known calls (analysis/sptm/sptm-call-numbers.csv).
x0 (the mode arg) defaults to 0.

Correctness: GENTER/SPTM may clobber x0..x17, but the hooked function needs its
arguments (x0=this, x1=provider) intact when we return. So the trampoline saves
x0..x17 + x30 around the GENTER and restores them before replaying the displaced
instruction. Skipping XNU's pre/post SPTM hooks is safe here: currentg==0 at this
point (not in GL2, so the re-entrancy guard would not trip) and a read-only query
generates no deferred work (the post-hook only drains TLB/IPI work).

The GENTER word on T8142 is 0x00201420 -- verified by reading it straight off
XNU's own boot-handoff `(0x0,0xf)` in __TEXT_BOOT_EXEC of the real KC.

Usage:
    ./scripts/patch-bootkc-genter.py <in.kc> <out.kc> <symbol> \
        [subsys] [idx] [x0arg]
    # defaults: subsys=0x9 idx=0x0 x0arg=0   (cputrace_is_mode_supported)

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
LANDING_PADS = {
    0xD503237F: "pacibsp", 0xD503233F: "paciasp",
    0xD503245F: "bti c",   0xD503249F: "bti jc",
}
GENTER = 0x00201420                       # Apple Guarded-ENTER (verified T8142)


# ---------- Mach-O parse (identical to patch-bootkc-paint/hook) -----------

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


# ---------- tiny AArch64 assembler -----------------------------------------

def movz_hw(rd, imm16, hw):          # movz Xd, #imm16, LSL #(hw*16)
    return 0xD2800000 | (hw << 21) | (imm16 << 5) | rd

def movk_hw(rd, imm16, hw):          # movk Xd, #imm16, LSL #(hw*16)
    return 0xF2800000 | (hw << 21) | (imm16 << 5) | rd

def load_imm64(rd, val):
    """Minimal movz(+movk) sequence to place a 64-bit constant in Xd."""
    words, first = [], True
    for hw in range(4):
        chunk = (val >> (16 * hw)) & 0xFFFF
        if chunk == 0:
            continue
        words.append(movz_hw(rd, chunk, hw) if first else movk_hw(rd, chunk, hw))
        first = False
    if not words:                    # val == 0
        words.append(movz_hw(rd, 0, 0))
    return words

def stp(t1, t2, rn, imm, pre=False):     # stp Xt1,Xt2,[Xn,#imm]{!}
    base = 0xA9800000 if pre else 0xA9000000
    return base | ((imm // 8 & 0x7F) << 15) | (t2 << 10) | (rn << 5) | t1

def ldp(t1, t2, rn, imm, post=False):    # ldp Xt1,Xt2,[Xn,#imm] / [Xn],#imm
    base = 0xA8C00000 if post else 0xA9400000
    return base | ((imm // 8 & 0x7F) << 15) | (t2 << 10) | (rn << 5) | t1

def str_off(rt, rn, imm):            # str Xt, [Xn, #imm]  (unsigned, /8)
    return 0xF9000000 | ((imm // 8) << 10) | (rn << 5) | rt

def ldr_off(rt, rn, imm):            # ldr Xt, [Xn, #imm]
    return 0xF9400000 | ((imm // 8) << 10) | (rn << 5) | rt

def b_to(pc, target):                # b target (+/-128 MiB)
    off = target - pc
    if off & 3 or not (-(1 << 27) <= off < (1 << 27)):
        sys.exit(f"branch out of range {off:#x}")
    return 0x14000000 | ((off >> 2) & 0x03FFFFFF)

SP = 31
FRAME = 0xA0                          # 20 slots, 16-byte aligned


def build_trampoline(cave_vm, callnum, x0arg, displaced, ret_vm):
    """save x0..x17+x30 ; set x0/x16 ; GENTER ; restore ; displaced ; b ret."""
    w = []
    # save
    w.append(stp(0, 1, SP, -FRAME, pre=True))          # stp x0,x1,[sp,#-0xa0]!
    for i, base in enumerate(range(2, 18, 2)):
        w.append(stp(base, base + 1, SP, 0x10 * (i + 1)))
    w.append(str_off(30, SP, 0x90))                    # str x30,[sp,#0x90]
    # set args + issue the call
    w += load_imm64(0, x0arg)                          # x0 = mode arg
    w += load_imm64(16, callnum)                       # x16 = (subsys<<32)|idx
    w.append(GENTER)                                   # <- returns here if OK
    # restore (x0,x1 last, which also frees the frame)
    w.append(ldr_off(30, SP, 0x90))
    for i, base in enumerate(range(2, 18, 2)):
        w.append(ldp(base, base + 1, SP, 0x10 * (i + 1)))
    w.append(ldp(0, 1, SP, FRAME, post=True))          # ldp x0,x1,[sp],#0xa0
    # replay displaced instruction, then return into the function
    w.append(displaced)
    w.append(b_to(cave_vm + 4 * (len(w) + 0), ret_vm)) # pc = cave_vm+4*len(w)
    return w


def main():
    if len(sys.argv) < 4 or len(sys.argv) > 7:
        sys.exit(__doc__)
    src, dst, symbol = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    subsys = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x9
    idx    = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x0
    x0arg  = int(sys.argv[6], 0) if len(sys.argv) > 6 else 0
    callnum = ((subsys & 0xFFFFFFFF) << 32) | (idx & 0xFFFFFFFF)

    blob = bytearray(src.read_bytes())
    before_len, before_sha = len(blob), hashlib.sha256(blob).hexdigest()
    segs, symtab = parse(blob)

    vm = sym_vmaddr(blob, symtab, symbol)
    off, seg = vm_to_off(segs, vm)
    first, = struct.unpack_from("<I", blob, off)
    if first in LANDING_PADS:
        hook_vm, hook_off = vm + 4, off + 4
        pad = f"kept {LANDING_PADS[first]} landing pad at +0; "
    else:
        hook_vm, hook_off = vm, off
        pad = "no landing pad at +0; "
    displaced, = struct.unpack_from("<I", blob, hook_off)
    ret_vm = hook_vm + 4                        # instruction after the displaced

    # size probe (cave_vm=ret_vm keeps the branch-back in range; we only want
    # the length here), then place at the real cave address
    probe = build_trampoline(ret_vm, callnum, x0arg, displaced, ret_vm)
    cave_vm, cave_off = find_cave(blob, segs, len(probe) * 4 + 16)
    words = build_trampoline(cave_vm, callnum, x0arg, displaced, ret_vm)

    print(f"in    {src}")
    print(f"      {before_len:,} bytes  sha256 {before_sha}")
    print(f"symbol      {symbol}  vmaddr {vm:#x} ({seg})")
    print(f"SPTM call   (subsys={subsys:#x}, idx={idx:#x})  x16={callnum:#x}  x0={x0arg:#x}")
    print(f"hook        {pad}b at {hook_vm:#x} -> cave {cave_vm:#x}")
    print(f"trampoline  {len(words)} instrs: save x0..x17+x30 ; GENTER ; "
          f"restore ; {displaced:08x} ; b {ret_vm:#x}")

    for i, x in enumerate(words):
        struct.pack_into("<I", blob, cave_off + 4*i, x)
    struct.pack_into("<I", blob, hook_off, b_to(hook_vm, cave_vm))

    assert len(blob) == before_len, "size changed"
    dst.write_bytes(blob)
    shutil.copymode(src, dst)
    print(f"\nout   {dst}")
    print(f"      {len(blob):,} bytes  sha256 {hashlib.sha256(blob).hexdigest()}")
    print(f"\nnext: ./scripts/check-bootkc.py {dst}")


if __name__ == "__main__":
    main()
