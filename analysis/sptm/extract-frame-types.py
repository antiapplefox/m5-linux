#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Recover SPTM's frame-type ID <-> name mapping from a decompressed SPTM payload.

Why this exists
---------------
Every `sptm_retype` call names a source and destination frame type by numeric
ID. Those IDs are not published anywhere, and they are NOT stable across macOS
releases (see docs/frame-types.md) — so any Linux/m1n1 code that talks to SPTM
has to derive them from the exact firmware it will run against.

Method
------
SPTM contains a `type_id_to_string` helper and an accompanying diagnostic
string, "%u is not a valid type ID (valid type IDs are 0 - %u)". That helper
indexes a plain array of `const char *` in __DATA_CONST,__const. The array
index IS the numeric frame-type ID, so recovering the array recovers the
mapping — no disassembly and no reliance on string-table adjacency.

The image uses chained fixups (__TEXT,__chain_starts, pointer_format 7 =
DYLD_CHAINED_PTR_64_KERNEL_CACHE), so a pointer word on disk is not a raw
VMA: bits 0..29 hold the target as an offset from the image base, and the
high bits hold cacheLevel/diversity/key/next metadata. We mask to those low
30 bits and look for the longest run of consecutive 8-byte words whose
targets all land on frame-type name strings.

Usage
-----
    ./extract-frame-types.py sptm.t8142.release.payload [-o out.csv]
    ./extract-frame-types.py *.payload --compare
"""
import argparse
import csv
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19

# DYLD_CHAINED_PTR_64_KERNEL_CACHE: target is bits 0..29, an offset from base.
CHAINED_PTR_64_KERNEL_CACHE = 7
TARGET_MASK = (1 << 30) - 1

NAME_PREFIXES = ("SPTM_", "XNU_", "TXM_", "SK_")
ANCHOR = b"SPTM_UNTYPED\0"


class MachO:
    def __init__(self, data):
        self.data = data
        magic, _ct, _cs, _ft, ncmds, _sz, _fl, _r = struct.unpack_from("<IiiIIIII", data, 0)
        if magic != MH_MAGIC_64:
            raise ValueError(f"not a 64-bit Mach-O (magic {magic:#x})")
        self.segs = []   # (name, vmaddr, vmsize, fileoff, filesize)
        self.sects = []  # (segname, sectname, addr, size, fileoff)
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == LC_SEGMENT_64:
                name = data[off + 8:off + 24].rstrip(b"\0").decode()
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                self.segs.append((name, vmaddr, vmsize, fileoff, filesize))
                so = off + 72
                for _s in range(nsects):
                    sn = data[so:so + 16].rstrip(b"\0").decode()
                    sg = data[so + 16:so + 32].rstrip(b"\0").decode()
                    addr, size = struct.unpack_from("<QQ", data, so + 32)
                    soff = struct.unpack_from("<I", data, so + 48)[0]
                    self.sects.append((sg, sn, addr, size, soff))
                    so += 80
            off += cmdsize
        self.base = min(s[1] for s in self.segs)

    def fileoff_to_vm(self, fo):
        for _n, va, _vs, f0, fs in self.segs:
            if fs and f0 <= fo < f0 + fs:
                return va + (fo - f0)
        return None

    def section_of(self, fo):
        for sg, sn, _a, size, o in self.sects:
            if o <= fo < o + size:
                return f"{sg},{sn}"
        return "?"

    def pointer_format(self):
        for sg, sn, _a, size, o in self.sects:
            if sn == "__chain_starts":
                return struct.unpack_from("<I", self.data, o)[0]
        return None


def collect_name_strings(mo):
    """image-offset -> name, for the contiguous run of frame-type names."""
    data = mo.data
    j = data.find(ANCHOR)
    if j < 0:
        raise ValueError("anchor string SPTM_UNTYPED not found")
    names = {}
    p = j
    while True:
        e = data.find(b"\0", p)
        if e < 0:
            break
        try:
            t = data[p:e].decode("ascii")
        except UnicodeDecodeError:
            break
        if not t or not t.startswith(NAME_PREFIXES):
            break
        names[mo.fileoff_to_vm(p) - mo.base] = t
        p = e + 1
    return names


def find_table(mo, names):
    """Longest consecutive run of 8-byte words targeting frame-type names."""
    data = mo.data
    hits = {}
    for off in range(0, len(data) - 8, 8):
        w = struct.unpack_from("<Q", data, off)[0]
        t = w & TARGET_MASK
        if t in names:
            hits[off] = t
    best, cur = [], []
    for off in sorted(hits):
        if cur and off == cur[-1] + 8:
            cur.append(off)
        else:
            if len(cur) > len(best):
                best = cur
            cur = [off]
    if len(cur) > len(best):
        best = cur
    if not best:
        raise ValueError("no frame-type pointer array found")
    return best, hits


def extract(path):
    mo = MachO(open(path, "rb").read())
    pf = mo.pointer_format()
    if pf is not None and pf != CHAINED_PTR_64_KERNEL_CACHE:
        print(f"warning: {path}: unexpected pointer_format {pf} "
              f"(expected {CHAINED_PTR_64_KERNEL_CACHE}); target mask may be wrong",
              file=sys.stderr)
    names = collect_name_strings(mo)
    run, hits = find_table(mo, names)
    table = [names[hits[o]] for o in run]
    if len(table) != len(names):
        print(f"warning: {path}: {len(names)} name strings but {len(table)} table "
              f"entries — the run may be truncated", file=sys.stderr)
    return {
        "path": path,
        "table": table,
        "vm": mo.fileoff_to_vm(run[0]),
        "fileoff": run[0],
        "section": mo.section_of(run[0]),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("payloads", nargs="+", help="decompressed sptm.*.release.payload")
    ap.add_argument("-o", "--out", help="write id,name CSV here (single payload)")
    ap.add_argument("--compare", action="store_true",
                    help="report whether all inputs agree on the mapping")
    args = ap.parse_args()

    results = [extract(p) for p in args.payloads]

    for r in results:
        print(f"{r['path']}: {len(r['table'])} frame types "
              f"(valid IDs 0-{len(r['table']) - 1}) "
              f"@ vm {r['vm']:#x} [{r['section']}]")

    if args.compare:
        base = results[0]["table"]
        agree = [r for r in results if r["table"] == base]
        print(f"\n{len(agree)}/{len(results)} payloads share an identical mapping")
        for r in results:
            if r["table"] != base:
                print(f"  DIFFERS: {r['path']} ({len(r['table'])} entries)")

    if args.out:
        if len(results) != 1:
            sys.exit("--out takes exactly one payload")
        with open(args.out, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "name"])
            for i, n in enumerate(results[0]["table"]):
                w.writerow([i, n])
        print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
