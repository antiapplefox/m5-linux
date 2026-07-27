#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Overwrite a BootKC's entry-point instruction with a probe.

Finding 27 established that a *raw* 4-byte object at 0xfffffe0007004000 is
refused before its first instruction retires: `brk` and `spin` produced the
identical boot loop with no panic artifact. Finding 25 established the
opposite for a *structurally valid* BootKC -- the real kernelcache, patched
only in an inert string, booted to userspace with our marker in `uname -v`.

This script closes the gap between those two with a single-variable
experiment. Take a known-good BootKC (ideally the exact kernelcache
finding 25 proved boots on this machine), and overwrite the *first
instruction the CPU executes* -- the LC_UNIXTHREAD entry, which lands at the
base of __TEXT_BOOT_EXEC -- with a probe:

    brk    the entry faults immediately. Raw `brk` left no artifact; if the
           same instruction *inside a valid BootKC* leaves a panic, then the
           object executed, and structure was the gate all along.
    spin    the entry hangs with no panic -- the positive "our code has the
           PC and is looping" signal, now from a valid container.
    nop     the entry falls through into Apple's real trampoline and boots
           normally: the control that proves the patch itself is inert.

Everything else in the image is byte-for-byte Apple's: same segments, same
fixups, same size, same every-other-offset. Only four bytes change, exactly
like patch-version-string.py. The point is to change *one thing* relative to
finding 27 -- the container -- and read the panic channel.

Usage:
    ./scripts/patch-bootkc-entry.py <in.kc> <out.kc> [brk|spin|nop]

Then, always:
    ./scripts/check-bootkc.py <out.kc>      # structure must still hold
"""
import hashlib
import shutil
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x05

# Little-endian AArch64 encodings, matching scripts/build-probe.py.
PROBES = {
    "brk":  (0xD4200000, "brk #0"),
    "spin": (0x14000000, "b . (branch to self, forever)"),
    "nop":  (0xD503201F, "nop"),
}


def find_entry_fileoff(data):
    """Return (fileoff, pc, segname) for the LC_UNIXTHREAD entry point."""
    magic, = struct.unpack_from("<I", data, 0)
    if magic != MH_MAGIC_64:
        sys.exit(f"not a 64-bit little-endian Mach-O (magic={magic:#x})")
    ncmds, = struct.unpack_from("<I", data, 16)

    segs, pc, o = [], None, 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, o)
        if cmd == LC_SEGMENT_64:
            name = data[o + 8:o + 24].rstrip(b"\x00").decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, o + 24)
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
        elif cmd == LC_UNIXTHREAD:
            # flavor(u32) count(u32) then the arm_thread_state64: 32 x-regs,
            # then pc. pc sits at o + 16 + 32*8, same as check-bootkc.py.
            pc, = struct.unpack_from("<Q", data, o + 16 + 32 * 8)
        o += cmdsize

    if pc is None:
        sys.exit("no LC_UNIXTHREAD -- nothing to point iBoot at, nothing to patch")

    for name, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= pc < vmaddr + vmsize:
            delta = pc - vmaddr
            if delta >= filesize:
                sys.exit(f"pc {pc:#x} is in {name} but past its file bytes "
                         f"(delta {delta:#x} >= filesize {filesize:#x})")
            return fileoff + delta, pc, name
    sys.exit(f"pc {pc:#x} lands in no segment -- image is malformed")


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    probe = sys.argv[3] if len(sys.argv) == 4 else "brk"
    if probe not in PROBES:
        sys.exit(f"probe must be one of {list(PROBES)}, got {probe!r}")
    word, human = PROBES[probe]

    blob = bytearray(src.read_bytes())
    before_len = len(blob)
    before_sha = hashlib.sha256(blob).hexdigest()

    off, pc, seg = find_entry_fileoff(blob)
    old = bytes(blob[off:off + 4])
    old_word, = struct.unpack("<I", old)
    new = struct.pack("<I", word)
    blob[off:off + 4] = new

    assert len(blob) == before_len, "patch changed the file size"

    dst.write_bytes(blob)
    shutil.copymode(src, dst)

    print(f"in   {src}")
    print(f"     {before_len:,} bytes  sha256 {before_sha}")
    print(f"out  {dst}")
    print(f"     {len(blob):,} bytes  sha256 {hashlib.sha256(blob).hexdigest()}")
    print()
    print(f"entry point  pc = {pc:#x}   (in {seg})")
    print(f"file offset  {off:#x} ({off})")
    print(f"was          {old.hex()}  = {old_word:#010x}")
    print(f"now          {new.hex()}  = {word:#010x}  ({probe}: {human})")
    print()
    print("next: ./scripts/check-bootkc.py", dst, " (structure must still hold)")


if __name__ == "__main__":
    main()
