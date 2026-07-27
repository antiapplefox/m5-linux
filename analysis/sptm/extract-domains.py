#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recover SPTM's domain numbering from a decompressed SPTM payload.

`sptm_register_dispatch_table()` bounds the caller domain --

    cmp  w22, #0x5
    b.hs <panic "Caller domain exceeds array dimensions %d">

-- and then indexes a `const char *` array by it to get the name of the
text region that domain's code must live in:

    adrp x8, <page>
    add  x8, x8, #<off>
    add  x8, x8, x22, lsl #3
    ldr  x21, [x8]

so the array index *is* the domain number -- the same index-is-the-value
technique used for frame types and for the state/event tables.

This matters for the port because bits 48..55 of an SPTM call number are
a *target domain* drawn from this same numbering, and the per-cell
permission bitmask is tested as `(perms >> caller_domain) & 1`. Linux
replaces XNU and so runs as the `BootKC-rx` domain. See docs/dispatch.md.

Two wrinkles this script handles:

  * Entries are chained fixups (DYLD_CHAINED_PTR_64_KERNEL_CACHE), not
    raw VMAs -- the target is an image offset in bits 0..29.
  * Domain 3 has an *empty* name and is special-cased in the caller, so a
    naive "scan until the strings stop" run terminates at index 3 and
    misses index 4. The table is located by its three consecutive
    "<Name>-rx" entries, then the remaining indices are read directly.

Usage:
    ./extract-domains.py sptm.*.release.payload
    ./extract-domains.py sptm.t8142.release.payload --csv domains.csv
"""
import struct
import sys
import string
import hashlib

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
TARGET_MASK = (1 << 30) - 1
DOMAIN_COUNT = 5          # the "cmp w22, #5" bound in the caller
OK = set(string.ascii_letters + string.digits + '_-')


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


def cstr(data, io, limit=64):
    """Read the NUL-terminated string at image offset `io`, or None."""
    if not 0 < io < len(data):
        return None
    z = data.find(b'\0', io, io + limit)
    return data[io:z].decode('ascii', 'replace') if z >= 0 else None


def entry(data, soff, k):
    """Decode chained-fixup array entry k as a string, or None."""
    w = struct.unpack_from('<Q', data, soff + k * 8)[0]
    return cstr(data, w & TARGET_MASK)


def find_domains(path):
    data, sects = load(path)
    for segname, sectname, addr, size, soff in sects:
        if (segname, sectname) != ('__DATA_CONST', '__const'):
            continue
        n = size // 8
        names = [entry(data, soff, k) for k in range(n)]
        for k in range(n - 2):
            triple = names[k:k + 3]
            if all(s and s.endswith('-rx') and set(s) <= OK for s in triple):
                out = []
                for d in range(DOMAIN_COUNT):
                    s = names[k + d] if k + d < n else None
                    out.append(s if s is not None else '')
                return addr + k * 8, out
    return None


def main():
    argv = sys.argv[1:]
    csv_path = None
    if '--csv' in argv:
        i = argv.index('--csv')
        csv_path = argv[i + 1]
        del argv[i:i + 2]
    if not argv:
        raise SystemExit(__doc__.strip().splitlines()[-3].strip())

    last, hashes = None, set()
    for path in argv:
        got = find_domains(path)
        name = path.rsplit('/', 1)[-1]
        if not got:
            print(f"{name:34s} no domain table found")
            continue
        vm, names = got
        h = hashlib.sha256('|'.join(names).encode()).hexdigest()[:16]
        hashes.add(h)
        print(f"{name:34s} @ {vm:#x}  {h}  {names}")
        last = names

    if len(argv) > 1:
        print("all identical" if len(hashes) == 1
              else f"MISMATCH: {len(hashes)} distinct tables")

    if csv_path and last:
        with open(csv_path, 'w') as f:
            f.write("domain,region,note\n")
            notes = {0: "SPTM itself",
                     1: "boot kernel collection -- XNU's slot",
                     2: "Trusted Execution Monitor",
                     3: "special-cased; no text region",
                     4: "second SPTM region"}
            for i, s in enumerate(last):
                f.write(f"{i},{s},{notes.get(i, '')}\n")
            f.write(f"{DOMAIN_COUNT},,poison written on fault paths\n")
        print(f"wrote {csv_path}")


if __name__ == '__main__':
    main()
