#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hook a *named function* inside a BootKC, late in XNU boot.

`patch-bootkc-entry.py` patches the very first instruction iBoot jumps to
(finding 25/28): it proves our code runs, but it runs *before* XNU exists,
so nothing downstream is set up. Finding 21's strategy is the opposite --
let XNU bring SPTM up through its own supported path, and intercept *late*,
once we are legitimately executing in domain 1. `IOPlatformExpert::start`
is that late point.

This tool installs a detour at a named symbol. Two modes:

    spin     overwrite the first post-prologue instruction with `b .`
             (0x14000000). If the boot hangs *here* rather than booting,
             our code got the PC at a late, SPTM-up point. The minimal
             observable probe, exactly parallel to the entry experiment.

    detour   plant a trampoline in a code cave (unused tail of
             __TEXT_BOOT_EXEC): [payload] ; <displaced original insn> ;
             b back. The hook runs our payload and then returns control so
             the boot *continues*. This is the structural foundation for a
             real shim -- a transparent interception that still boots.
             The payload here is a NOP placeholder; there is no observable
             side effect yet (no serial, no framebuffer -- see
             docs/observability.md). Its job for now is to prove we can
             intercept and return cleanly.

### The BTI subtlety (why we hook at +4, not +0)

arm64e function entries reached by an indirect call (`blr`) begin with a
valid BTI landing pad -- here `pacibsp` (0xd503237f), which is an implicit
landing pad for calls. Overwriting instruction 0 with a branch would make
the `blr` land on a non-landing-pad and take a Branch-Target exception.
So we KEEP instruction 0 and hook the instruction at +4, which is reached
by fall-through (BTI does not check fall-through). The trampoline replays
whatever instruction we displaced. If instruction 0 is not a landing pad
(e.g. an early entry iBoot jumps to directly), we hook at +0.

Usage:
    ./scripts/patch-bootkc-hook.py <in.kc> <out.kc> <symbol> [spin|detour]

Then, always:
    ./scripts/check-bootkc.py <out.kc>      # structure must still hold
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

# AArch64 landing pads that a blr may legally target.
LANDING_PADS = {
    0xD503237F: "pacibsp",
    0xD503233F: "paciasp",
    0xD503245F: "bti c",
    0xD503249F: "bti jc",
    0xD50324DF: "bti j",   # bti j is not a call pad, but list for detection
}
SPIN = 0x14000000          # b .  (branch to self)


def _walk(data, base):
    """Yield (cmd, cmdsize, offset) for each load command of the Mach-O
    whose header starts at `base`."""
    magic, = struct.unpack_from("<I", data, base)
    if magic != MH_MAGIC_64:
        sys.exit(f"not a 64-bit little-endian Mach-O at {base:#x} "
                 f"(magic={magic:#x})")
    ncmds, = struct.unpack_from("<I", data, base + 16)
    o = base + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, o)
        yield cmd, cmdsize, o
        o += cmdsize


def parse(data):
    """Return (segments, symtab). Segments come from the outer collection;
    the symbol table lives in the nested com.apple.kernel fileset entry, so
    follow LC_FILESET_ENTRY if there is no top-level LC_SYMTAB. Nested
    LC_SYMTAB offsets are absolute file offsets into the whole KC."""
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
        sys.exit("no LC_SYMTAB (top-level or nested) -- cannot resolve a symbol")
    return segs, symtab


def sym_vmaddr(data, symtab, want):
    """Return the n_value (vmaddr) of symbol `want`, or exit."""
    symoff, nsyms, stroff, strsize = symtab
    want_b = want.encode()
    for i in range(nsyms):
        o = symoff + i * 16
        n_strx, n_type, n_sect, n_desc = struct.unpack_from("<IBBH", data, o)
        n_value, = struct.unpack_from("<Q", data, o + 8)
        if n_strx == 0:
            continue
        end = data.index(b"\x00", stroff + n_strx)
        if data[stroff + n_strx:end] == want_b:
            return n_value
    sys.exit(f"symbol {want!r} not found in symbol table")


def vm_to_off(segs, vm):
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= vm < vmaddr + vmsize:
            delta = vm - vmaddr
            if delta >= filesize:
                sys.exit(f"vmaddr {vm:#x} in {name} but past file bytes")
            return fileoff + delta, name
    sys.exit(f"vmaddr {vm:#x} lands in no segment")


def bl_or_b(pc, target, link=False):
    """Encode a b/bl from pc to target (AArch64, +/-128MB)."""
    off = target - pc
    if off & 3 or not (-(1 << 27) <= off < (1 << 27)):
        sys.exit(f"branch out of range: {off:#x} from {pc:#x} to {target:#x}")
    imm26 = (off >> 2) & 0x03FFFFFF
    return (0x94000000 if link else 0x14000000) | imm26


def find_cave(data, segs, need):
    """Return (vmaddr, fileoff) of `need` zero bytes at the tail of
    __TEXT_BOOT_EXEC, after its entry trampoline. r-x and unused."""
    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if name != "__TEXT_BOOT_EXEC":
            continue
        # Entry trampoline occupies the first 16 bytes; scan for a run of
        # zeros big enough, 16-byte aligned, after it.
        base = 16
        while base + need <= filesize:
            if data[fileoff+base:fileoff+base+need] == b"\x00" * need:
                return vmaddr + base, fileoff + base
            base += 16
        sys.exit("__TEXT_BOOT_EXEC has no zero cave big enough for the detour")
    sys.exit("no __TEXT_BOOT_EXEC segment to place a trampoline in")


def main():
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    src, dst, symbol = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    mode = sys.argv[4] if len(sys.argv) == 5 else "spin"
    if mode not in ("spin", "detour"):
        sys.exit(f"mode must be spin|detour, got {mode!r}")

    blob = bytearray(src.read_bytes())
    before_len, before_sha = len(blob), hashlib.sha256(blob).hexdigest()
    segs, symtab = parse(blob)

    vm = sym_vmaddr(blob, symtab, symbol)
    off, seg = vm_to_off(segs, vm)
    first, = struct.unpack_from("<I", blob, off)

    # Keep a BTI landing pad intact: hook the instruction after it.
    if first in LANDING_PADS:
        hook_vm, hook_off = vm + 4, off + 4
        pad = f"kept {LANDING_PADS[first]} landing pad at +0; "
    else:
        hook_vm, hook_off = vm, off
        pad = "no landing pad at +0; "
    displaced, = struct.unpack_from("<I", blob, hook_off)

    print(f"in   {src}")
    print(f"     {before_len:,} bytes  sha256 {before_sha}")
    print(f"symbol       {symbol}")
    print(f"     vmaddr {vm:#x}  (in {seg})")
    print(f"hook         {pad}patching at {hook_vm:#x} (file {hook_off:#x})")
    print(f"displaced    {displaced:08x}")

    if mode == "spin":
        struct.pack_into("<I", blob, hook_off, SPIN)
        print(f"now          {SPIN:08x}  (b . -- hangs here if reached)")
    else:
        # Trampoline: NOP payload placeholder, replay displaced, branch back.
        # Layout: [nop] [displaced] [b back]  (3 words), placed in the cave.
        cave_vm, cave_off = find_cave(blob, segs, 16)
        tramp = bytearray()
        tramp += struct.pack("<I", 0xD503201F)                       # nop payload
        tramp += struct.pack("<I", displaced)                        # replay
        tramp += struct.pack("<I", bl_or_b(cave_vm + 8, hook_vm + 4))  # b back->+4
        blob[cave_off:cave_off+len(tramp)] = tramp
        struct.pack_into("<I", blob, hook_off, bl_or_b(hook_vm, cave_vm))
        print(f"now          b {cave_vm:#x}  (detour)")
        print(f"trampoline   @ {cave_vm:#x}: nop ; {displaced:08x} ; "
              f"b {hook_vm+4:#x}")

    assert len(blob) == before_len, "patch changed the file size"
    dst.write_bytes(blob)
    shutil.copymode(src, dst)
    print()
    print(f"out  {dst}")
    print(f"     {len(blob):,} bytes  sha256 {hashlib.sha256(blob).hexdigest()}")
    print()
    print("next: ./scripts/check-bootkc.py", dst, " (structure must still hold)")


if __name__ == "__main__":
    main()
