#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Find every `const char *` name table in an SPTM payload.

Generalizes the frame-type recovery: instead of anchoring on one known
string, scan __DATA_CONST/__LATE_CONST for any run of consecutive 8-byte
chained-fixup words whose targets all land on short ASCII identifier-like
strings. Each such run is an enum-name table, and the array index is the
enum value.

Recovered this way so far: the 66 frame types, the VIOLATION_* codes, the
23 STATE_* / 15 EVENT_* domain state machine, and the IOMMU_ID_* list.
See docs/frame-types.md and docs/dispatch.md.

Caveat: adjacent tables are contiguous in memory, so a run may span more
than one enum (frame types run straight into VIOLATION_*). Check for a
prefix change to find the real boundary.

    ./analysis/sptm/find-name-tables.py sptm.t8142.release.payload
"""
import struct, sys, string

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
TARGET_MASK = (1 << 30) - 1
MIN_RUN = 4

path = sys.argv[1]
data = open(path, 'rb').read()

magic, _ct, _cs, _ft, ncmds, _sz, _fl, _r = struct.unpack_from('<IiiIIIII', data, 0)
assert magic == MH_MAGIC_64
segs, sects = [], []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', data, off)
    if cmd == LC_SEGMENT_64:
        name = data[off+8:off+24].rstrip(b'\0').decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
        nsects = struct.unpack_from('<I', data, off+64)[0]
        segs.append((name, vmaddr, vmsize, fileoff, filesize))
        so = off + 72
        for _s in range(nsects):
            sn = data[so:so+16].rstrip(b'\0').decode()
            sg = data[so+16:so+32].rstrip(b'\0').decode()
            addr, size = struct.unpack_from('<QQ', data, so+32)
            soff = struct.unpack_from('<I', data, so+48)[0]
            sects.append((sg, sn, addr, size, soff))
            so += 80
    off += cmdsize
BASE = min(s[1] for s in segs)

def f2v(fo):
    for _n, va, _vs, f0, fs in segs:
        if fs and f0 <= fo < f0 + fs:
            return va + (fo - f0)
    return None
def v2f(vm):
    for _n, va, _vs, f0, fs in segs:
        if fs and va <= vm < va + fs:
            return f0 + (vm - va)
    return None
def sect_of(fo):
    for sg, sn, _a, size, o in sects:
        if o <= fo < o + size:
            return f"{sg},{sn}"
    return "?"

OK = set(string.ascii_letters + string.digits + '_')
def read_ident(img_off):
    """Return the identifier-ish C string at image offset, or None."""
    fo = v2f(BASE + img_off)
    if fo is None or fo >= len(data):
        return None
    e = data.find(b'\0', fo, fo + 80)
    if e < 0 or e == fo:
        return None
    try:
        s = data[fo:e].decode('ascii')
    except UnicodeDecodeError:
        return None
    if len(s) < 2 or len(s) > 64:
        return None
    if not all(c in OK for c in s):
        return None
    if not (s[0].isalpha() or s[0] == '_'):
        return None
    return s

# scan pointer-bearing const sections
runs = []
for sg, sn, addr, size, o in sects:
    if sg not in ('__DATA_CONST', '__LATE_CONST', '__TEXT'):
        continue
    if sn in ('__cstring', '__chain_starts', '__binname'):
        continue
    cur = []
    p = o - (o % 8)
    while p < o + size - 8:
        w = struct.unpack_from('<Q', data, p)[0]
        s = read_ident(w & TARGET_MASK)
        if s:
            cur.append((p, s))
        else:
            if len(cur) >= MIN_RUN:
                runs.append((sg, sn, cur))
            cur = []
        p += 8
    if len(cur) >= MIN_RUN:
        runs.append((sg, sn, cur))

runs.sort(key=lambda r: -len(r[2]))
print(f"{len(runs)} candidate name tables in {path}\n")
for sg, sn, cur in runs:
    start = cur[0][0]
    print(f"=== {len(cur):3} entries @ vm {f2v(start):#x} [{sg},{sn}] ===")
    preview = cur if len(cur) <= 12 else cur[:6] + [None] + cur[-3:]
    for item in preview:
        if item is None:
            print("      ...")
            continue
        idx = cur.index(item)
        print(f"  {idx:3} {item[1]}")
    print()
