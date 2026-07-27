#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check a BootKC's Image4 property tags against its own Mach-O layout.

    ./scripts/verify-kc-tags.py bootkc.macho bootkc.im4p

The claim under test (README finding 20) is that the six BootKC roles are
*contiguous spans between anchor segments*, not per-segment labels -- and
that the fourteen kc* Image4 tags are exactly the file offset and size of
each span, plus the lowest virtual address and the entry point.

This recomputes the spans from the Mach-O load commands and diffs them
against the tags actually emitted, so the claim is re-derived from the
artifact on every run rather than trusted from a table someone typed once.

Exits non-zero on any mismatch.
"""
import struct
import sys

LC_SEGMENT_64 = 0x19

# Anchor segment -> role. A span runs from its anchor's file offset to the
# next anchor's, so segments that are not anchors get swallowed by whichever
# span precedes them. That is the whole finding.
ANCHORS = {
    "__TEXT": "ro",
    "__DATA_SPTM": "rs",
    "__TEXT_EXEC": "rx",
    "__TEXT_BOOT_EXEC": "bx",
    "__PRELINK_INFO": "rw",
    "__LINKEDIT": "le",
}

# role -> the letter Apple uses in the tag name. `f` suffix is the file
# offset, `z` is the size.
LETTER = {"ro": "r", "rs": "s", "rx": "x", "bx": "b", "rw": "w", "le": "l"}


def segments(blob):
    """Yield (name, vmaddr, vmsize, fileoff, filesize) for each LC_SEGMENT_64."""
    if struct.unpack_from("<I", blob, 0)[0] != 0xFEEDFACF:
        sys.exit("not a 64-bit Mach-O")
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", blob, off)
        if cmd == LC_SEGMENT_64:
            name = blob[off + 8 : off + 24].rstrip(b"\0").decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", blob, off + 24)
            yield name, vmaddr, vmsize, fileoff, filesize
        off += size


def spans(segs, filelen):
    """Partition the file into the six role spans, keyed by role."""
    anchored = sorted(
        ((s[3], ANCHORS[s[0]]) for s in segs if s[0] in ANCHORS),
    )
    out = {}
    for i, (fileoff, role) in enumerate(anchored):
        end = anchored[i + 1][0] if i + 1 < len(anchored) else filelen
        out[role] = (fileoff, end - fileoff)
    return out


def im4p_tags(blob):
    """Pull the kc* properties out of an IM4P.

    Deliberately not a real DER parser: the properties are 4-byte IA5
    strings each followed by an INTEGER, and scanning for the known tag
    names is both shorter and harder to get subtly wrong than walking the
    ASN.1 by hand. Anything unparseable is reported rather than guessed at.
    """
    names = [f"kc{c}{s}" for c in "rsxbwl" for s in "fz"] + ["kclo", "kcep"]
    tags = {}
    for name in names:
        idx = blob.find(name.encode())
        if idx < 0:
            continue
        # <tag IA5String><INTEGER tag 0x02><len><big-endian bytes>
        p = idx + 4
        if blob[p] != 0x02:
            continue
        n = blob[p + 1]
        if n > 9:
            continue
        tags[name] = int.from_bytes(blob[p + 2 : p + 2 + n], "big")
    return tags


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    macho = open(sys.argv[1], "rb").read()
    im4p = open(sys.argv[2], "rb").read()

    segs = list(segments(macho))
    sp = spans(segs, len(macho))
    tags = im4p_tags(im4p)

    missing = [n for n in
               [f"kc{c}{s}" for c in "rsxbwl" for s in "fz"] + ["kclo", "kcep"]
               if n not in tags]
    if missing:
        sys.exit(f"IM4P is missing tags: {', '.join(missing)}\n"
                 f"(was it built without --split-ro-rx-tags?)")

    ok = True
    print(f"{'role':<5} {'span off':>11} {'span size':>11}   "
          f"{'tag off':>11} {'tag size':>11}   result")
    for role in ("ro", "rs", "rx", "bx", "rw", "le"):
        so, ss = sp[role]
        to = tags[f"kc{LETTER[role]}f"]
        tz = tags[f"kc{LETTER[role]}z"]
        good = so == to and ss == tz
        ok &= good
        print(f"{role:<5} {so:>11} {ss:>11}   {to:>11} {tz:>11}   "
              f"{'ok' if good else 'MISMATCH'}")

    print()
    lowest = min(s[1] for s in segs)
    good = tags["kclo"] == lowest
    ok &= good
    print(f"kclo {tags['kclo']:#x} vs lowest vmaddr {lowest:#x}   "
          f"{'ok' if good else 'MISMATCH'}")

    bootexec = [s for s in segs if s[0] == "__TEXT_BOOT_EXEC"]
    if bootexec:
        good = tags["kcep"] == bootexec[0][1]
        ok &= good
        print(f"kcep {tags['kcep']:#x} vs __TEXT_BOOT_EXEC base "
              f"{bootexec[0][1]:#x}   {'ok' if good else 'MISMATCH'}")
    else:
        ok = False
        print("no __TEXT_BOOT_EXEC segment -- cannot check kcep   MISMATCH")

    total = sum(sp[r][1] for r in ("ro", "rs", "rx", "bx", "rw", "le"))
    good = total == len(macho)
    ok &= good
    print(f"spans tile the file: {total} vs {len(macho)}   "
          f"{'ok' if good else 'MISMATCH'}")

    print("\nall 14 tags confirmed" if ok else "\nFAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
