#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recover SPTM's VIOLATION_* enumerations from a decompressed payload.

SPTM reports policy failures by numeric violation code. Two separate
enumerations exist and they are *not* interchangeable:

  * the general violation table -- reported by the SPTM core
  * the T8110-DART violation table -- reported by the DART IOMMU path,
    numbered from 0 in its own namespace

Both are `const char *` arrays in `__DATA_CONST,__const`, so the array
index is the code, the same index-is-the-value technique used for frame
types and domains.

Locating them is slightly awkward because the general table is *adjacent*
to the frame-type table (it starts immediately after frame type 65) and
contains a hole -- index 51 is a null pointer, and indices 111..114 point
at an empty string. A run-until-the-strings-stop scan therefore splits
the table in three and mis-numbers everything after the hole. This script
anchors on the first entry by name instead and tolerates the holes.

Usage:
    ./extract-violations.py sptm.*.release.payload
    ./extract-violations.py sptm.t8142.release.payload --csv violations.csv
"""
import struct
import sys
import hashlib

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
TARGET_MASK = (1 << 30) - 1

# Each enumeration is (first entry, name prefix every entry shares).
#
# The prefix is load-bearing, not decoration: both tables butt up against
# unrelated arrays, and without it the scan runs straight on into the
# neighbour. The DART table is followed immediately by an entry named
# CPUTRACE, which a hole-tolerant scan would otherwise absorb as DART
# violation 39 -- and it would then disagree between SoCs, because what
# follows the DART table differs per chip.
ANCHORS = {
    'violation': ('VIOLATION_INVALID_PT', 'VIOLATION_'),
    'dart': ('VIOLATION_T8110_DART_RACE', 'VIOLATION_T8110_DART_'),
}
# Stop after this many consecutive dead slots (null or empty).
MAX_HOLE = 3


def load(path):
    data = open(path, 'rb').read()
    if struct.unpack_from('<I', data, 0)[0] != MH_MAGIC_64:
        raise SystemExit(f"{path}: not a 64-bit Mach-O "
                         "(decompress the .im4p payload first)")
    ncmds = struct.unpack_from('<I', data, 16)[0]
    sects, off = [], 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from('<I', data, off + 64)[0]
            so = off + 72
            for _s in range(nsects):
                sectname = data[so:so + 16].rstrip(b'\0').decode()
                segname = data[so + 16:so + 32].rstrip(b'\0').decode()
                addr, size = struct.unpack_from('<QQ', data, so + 32)
                soff = struct.unpack_from('<I', data, so + 48)[0]
                sects.append((segname, sectname, addr, size, soff))
                so += 80
        off += cmdsize
    return data, sects


def cstr(data, io, limit=80):
    if not 0 < io < len(data):
        return None
    z = data.find(b'\0', io, io + limit)
    return data[io:z].decode('ascii', 'replace') if z >= 0 else None


def const_section(sects):
    for segname, sectname, addr, size, soff in sects:
        if (segname, sectname) == ('__DATA_CONST', '__const'):
            return addr, size, soff
    raise SystemExit("no __DATA_CONST,__const section")


def extract(path, which):
    """Return (base_vma, [name or None, ...]) for enumeration `which`."""
    data, sects = load(path)
    addr, size, soff = const_section(sects)
    n = size // 8
    names = []
    for k in range(n):
        w = struct.unpack_from('<Q', data, soff + k * 8)[0]
        io = w & TARGET_MASK
        names.append(cstr(data, io) if io else None)

    anchor, prefix = ANCHORS[which]
    try:
        start = names.index(anchor)
    except ValueError:
        return None

    out, hole = [], 0
    for k in range(start, n):
        s = names[k]
        if not s:                      # null pointer or empty string
            hole += 1
            if hole > MAX_HOLE:
                break
            out.append(None)
            continue
        if not s.startswith(prefix):   # ran into the neighbouring array
            break
        hole = 0
        out.append(s)
    while out and out[-1] is None:     # trim trailing holes
        out.pop()
    return addr + start * 8, out


def main():
    argv = sys.argv[1:]
    csv_path = None
    if '--csv' in argv:
        i = argv.index('--csv')
        csv_path = argv[i + 1]
        del argv[i:i + 2]
    if not argv:
        raise SystemExit("usage: extract-violations.py <payload>... [--csv out.csv]")

    results = {}
    for which in ('violation', 'dart'):
        hashes, last = set(), None
        for path in argv:
            got = extract(path, which)
            name = path.rsplit('/', 1)[-1]
            if not got:
                print(f"{which:9s} {name:34s} not found")
                continue
            vm, entries = got
            named = sum(1 for e in entries if e)
            h = hashlib.sha256(
                '|'.join(e or '' for e in entries).encode()).hexdigest()[:16]
            hashes.add(h)
            print(f"{which:9s} {name:34s} @ {vm:#x}  "
                  f"n={len(entries)} ({named} named)  {h}")
            last = entries
        if len(argv) > 1:
            print(f"{which:9s} " + ("all identical" if len(hashes) == 1
                                    else f"MISMATCH: {len(hashes)} variants"))
        results[which] = last

    if csv_path:
        with open(csv_path, 'w') as f:
            f.write("namespace,code,name\n")
            for which, entries in results.items():
                for i, s in enumerate(entries or []):
                    f.write(f"{which},{i},{s or ''}\n")
        print(f"wrote {csv_path}")


if __name__ == '__main__':
    main()
