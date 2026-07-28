#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check a Mach-O against the structural invariants of a real Apple BootKC.

We cannot test whether iBoot accepts a packed m1n1 without hardware. What
we *can* do is measure a genuine BootKC for the exact target board and
assert that our output has the same shape. That turns "this should be
right" into a list of invariants that either hold or don't.

Ground truth: kernelcache.release.mac17g from the 25B78 (macOS 26.1)
UniversalMac IPSW -- the kernelcache for Mac17,2 / j704ap / t8142, which
is the machine this project targets. Every constant below was measured
from that file, not inferred. Re-derive them at any time with:

    scripts/check-bootkc.py --reference <real kernelcache payload>

which prints what it observes instead of asserting, so a future macOS
release can be checked for drift the same way the SPTM tables are.

    scripts/check-bootkc.py build/m1n1/build/m1n1.bootkc.macho

Exits non-zero if any invariant fails. A pass does NOT mean iBoot will
accept the image -- it means the image is not wrong in any of the ways we
know how to detect. See docs/bootkc-packaging.md.
"""
import argparse
import struct
import sys

MH_MAGIC_64 = 0xfeedfacf
MH_FILESET = 12
CPU_TYPE_ARM64 = 0x0100000c          # 0xc | CPU_ARCH_ABI64 ptrauth bit
CPU_SUBTYPE_ARM64E = 2               # low 24 bits; top byte holds cap bits

LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x05
LC_UUID = 0x1b
LC_BUILD_VERSION = 0x32
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035

LC_NAME = {
    LC_SEGMENT_64: 'LC_SEGMENT_64',
    LC_UNIXTHREAD: 'LC_UNIXTHREAD',
    LC_UUID: 'LC_UUID',
    LC_BUILD_VERSION: 'LC_BUILD_VERSION',
    LC_DYLD_CHAINED_FIXUPS: 'LC_DYLD_CHAINED_FIXUPS',
    LC_FILESET_ENTRY: 'LC_FILESET_ENTRY',
}

VM_PROT = {0: '---', 1: 'r--', 3: 'rw-', 5: 'r-x', 7: 'rwx'}

# Segments a BootKC must carry, with the initprot observed in the real one.
#
# The six BootKC roles are not per-segment labels: they are *spans*. kmutil
# emits six (offset,size) Image4 tag pairs -- kcrf/kcrz, kcsf/kcsz, kcxf/kcxz,
# kcbf/kcbz, kcwf/kcwz, kclf/kclz -- and each span runs from a named anchor
# segment up to the start of the next anchor. Segments that fall between two
# anchors are swallowed by the earlier span and are never named anywhere in
# kmutil; that is exactly why kmutil contains no reference to __DATA_CONST,
# by literal or by Swift small string, while it does contain __TEXT,
# __DATA_SPTM, __TEXT_EXEC, __TEXT_BOOT_EXEC, __PRELINK_INFO and __LINKEDIT.
# See README finding 19 and docs/bootkc-packaging.md.
REQUIRED_SEGMENTS = {
    '__TEXT':           (1, 'BootKC-ro anchor -- header window'),
    '__DATA_CONST':     (1, 'interior to BootKC-ro'),
    '__DATA_SPTM':      (1, 'BootKC-rs anchor -- READ-ONLY in the file'),
    '__TEXT_EXEC':      (5, 'BootKC-rx anchor'),
    '__TEXT_BOOT_EXEC': (5, 'BootKC-bx anchor -- LC_UNIXTHREAD.pc lands here'),
    '__DATA':           (3, 'BootKC-rw'),
    '__LINKEDIT':       (1, 'BootKC-le anchor'),
}

# Present in a real kernelcache because it bundles kexts. m1n1 has no kexts,
# so these are not required -- but if present they must have these prots.
OPTIONAL_SEGMENTS = {
    '__PRELINK_TEXT': 1,
    '__PRELINK_INFO': 3,
}

# VMA order of kernelcache.release.mac17g (25B78, t8142/j704ap), measured.
# Optional segments are dropped from the comparison when absent, so an image
# without kexts must still present the remaining names in this relative
# order. Getting this wrong is silent: span arithmetic on a scrambled order
# yields an rx span covering read-only data and an ro span covering text.
CANONICAL_ORDER = [
    '__TEXT',             # ro anchor
    '__PRELINK_TEXT',     #   interior
    '__DATA_CONST',       #   interior
    '__DATA_SPTM',        # rs anchor
    '__TEXT_EXEC',        # rx anchor
    '__TEXT_BOOT_EXEC',   # bx anchor
    '__PRELINK_INFO',     # rw anchor
    '__DATA',             #   interior
    '__LINKEDIT',         # le anchor
]

# Anchor -> role, in span order. When __PRELINK_INFO is absent the rw span
# is anchored at __DATA instead, which is the only anchor that moves.
SPAN_ANCHORS = [
    ('__TEXT', 'ro'),
    ('__DATA_SPTM', 'rs'),
    ('__TEXT_EXEC', 'rx'),
    ('__TEXT_BOOT_EXEC', 'bx'),
    ('__PRELINK_INFO', 'rw'),
    ('__LINKEDIT', 'le'),
]

# __DATA_SPTM in the 25B78 mac17g kernelcache: 0x54000 bytes, file-resident,
# entirely zero. It is NOT a zero-fill (filesize=0) segment -- it occupies
# real file space. SPTM writes into it at runtime through its own mappings,
# which is why its initprot is r-- rather than rw-.
DATA_SPTM_SIZE = 0x54000


def parse(data):
    if len(data) < 32:
        raise ValueError("too short to be a Mach-O")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = \
        struct.unpack_from('<8I', data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a 64-bit little-endian Mach-O (magic={magic:#x})")
    hdr = dict(magic=magic, cputype=cputype, cpusubtype=cpusubtype,
               filetype=filetype, ncmds=ncmds, sizeofcmds=sizeofcmds,
               flags=flags)
    cmds, segs, filesets, o = [], {}, [], 32
    for _ in range(ncmds):
        if o + 8 > len(data):
            raise ValueError(f"load commands run past end of file at {o:#x}")
        cmd, cmdsize = struct.unpack_from('<II', data, o)
        if cmdsize < 8 or o + cmdsize > len(data):
            raise ValueError(f"bad cmdsize {cmdsize} at offset {o:#x}")
        cmds.append((cmd, o, cmdsize))
        if cmd == LC_SEGMENT_64:
            name = data[o + 8:o + 24].rstrip(b'\x00').decode('ascii', 'replace')
            vmaddr, vmsize, fileoff, filesize = \
                struct.unpack_from('<4Q', data, o + 24)
            maxprot, initprot, nsects, segflags = \
                struct.unpack_from('<4I', data, o + 56)
            segs[name] = dict(name=name, vmaddr=vmaddr, vmsize=vmsize,
                              fileoff=fileoff, filesize=filesize,
                              maxprot=maxprot, initprot=initprot,
                              nsects=nsects, flags=segflags, order=len(segs))
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, entry_id = struct.unpack_from('<QQI', data, o + 8)
            nm = data[o + entry_id:o + cmdsize].split(b'\x00')[0]
            filesets.append((nm.decode('ascii', 'replace'), vmaddr, fileoff))
        o += cmdsize
    return hdr, cmds, segs, filesets


def read_fixups(data, cmds):
    """Return the decoded chained-fixups header, or None."""
    for cmd, o, cmdsize in cmds:
        if cmd != LC_DYLD_CHAINED_FIXUPS:
            continue
        dataoff, datasize = struct.unpack_from('<II', data, o + 8)
        if dataoff + datasize > len(data) or datasize < 32:
            return dict(broken=f"blob at {dataoff:#x}+{datasize} out of range")
        b = data[dataoff:dataoff + datasize]
        (ver, starts_off, imports_off, symbols_off,
         imports_count, imports_fmt, symbols_fmt) = struct.unpack_from('<7I', b, 0)
        seg_count = None
        if starts_off + 4 <= len(b):
            seg_count, = struct.unpack_from('<I', b, starts_off)
        return dict(dataoff=dataoff, datasize=datasize, version=ver,
                    imports_count=imports_count, seg_count=seg_count)
    return None


class Report:
    def __init__(self):
        self.fails = []
        self.warns = []

    def ok(self, what):
        print(f"  ok    {what}")

    def fail(self, what, detail):
        self.fails.append((what, detail))
        print(f"  FAIL  {what}")
        print(f"          {detail}")

    def warn(self, what, detail):
        self.warns.append((what, detail))
        print(f"  warn  {what}")
        print(f"          {detail}")

    def check(self, cond, what, detail):
        self.ok(what) if cond else self.fail(what, detail)


def describe(path, data):
    """--reference mode: print what a real BootKC looks like, assert nothing."""
    hdr, cmds, segs, filesets = parse(data)
    print(f"reference: {path}  ({len(data):,} bytes)\n")
    print(f"  cputype={hdr['cputype']:#x} cpusubtype={hdr['cpusubtype']:#x} "
          f"filetype={hdr['filetype']} ncmds={hdr['ncmds']} flags={hdr['flags']:#x}")

    counts = {}
    for cmd, _, _ in cmds:
        counts[cmd] = counts.get(cmd, 0) + 1
    print("\n  load commands:")
    for cmd, n in sorted(counts.items()):
        print(f"    {LC_NAME.get(cmd, hex(cmd)):<24} x{n}")

    print("\n  segments:")
    for s in sorted(segs.values(), key=lambda s: s['order']):
        zero = ''
        if s['filesize'] and s['fileoff'] + s['filesize'] <= len(data):
            chunk = data[s['fileoff']:s['fileoff'] + s['filesize']]
            if not any(chunk):
                zero = '  [file bytes all zero]'
        print(f"    {s['name']:<18} vm={s['vmaddr']:#018x} vmsize={s['vmsize']:#010x} "
              f"foff={s['fileoff']:<10} fsize={s['filesize']:<10} "
              f"{VM_PROT.get(s['initprot'], s['initprot'])}{zero}")

    fx = read_fixups(data, cmds)
    print(f"\n  chained fixups: {fx}")
    print(f"  fileset entries: {len(filesets)}")
    for nm, va, fo in filesets[:3]:
        print(f"    {nm:<40} vm={va:#x}")
    if len(filesets) > 3:
        print(f"    ... and {len(filesets) - 3} more")

    entry = None
    for cmd, o, cmdsize in cmds:
        if cmd == LC_UNIXTHREAD:
            entry, = struct.unpack_from('<Q', data, o + 16 + 32 * 8)
    print(f"\n  LC_UNIXTHREAD pc = {entry:#x}" if entry is not None else
          "\n  no LC_UNIXTHREAD")
    if entry is not None:
        owner = [s['name'] for s in segs.values()
                 if s['vmaddr'] <= entry < s['vmaddr'] + s['vmsize']]
        print(f"    lands in: {owner or ['<no segment>']}")
    return 0


def verify(path, data):
    r = Report()
    print(f"checking: {path}  ({len(data):,} bytes)\n")
    hdr, cmds, segs, filesets = parse(data)

    # -- header ----------------------------------------------------------
    r.check(hdr['filetype'] == MH_FILESET,
            f"filetype is MH_FILESET ({MH_FILESET})",
            f"got {hdr['filetype']}; iBoot rejects a standalone Mach-O")
    r.check(hdr['cputype'] == CPU_TYPE_ARM64,
            f"cputype is arm64e ({CPU_TYPE_ARM64:#x})",
            f"got {hdr['cputype']:#x}")
    r.check(hdr['cpusubtype'] & 0x00ffffff == CPU_SUBTYPE_ARM64E,
            "cpusubtype is ARM64E",
            f"got {hdr['cpusubtype']:#x} (low 24 bits "
            f"{hdr['cpusubtype'] & 0xffffff}, want {CPU_SUBTYPE_ARM64E})")

    # -- load commands ---------------------------------------------------
    counts = {}
    for cmd, _, _ in cmds:
        counts[cmd] = counts.get(cmd, 0) + 1
    for lc in (LC_UUID, LC_BUILD_VERSION, LC_UNIXTHREAD, LC_DYLD_CHAINED_FIXUPS):
        r.check(counts.get(lc, 0) == 1,
                f"exactly one {LC_NAME[lc]}",
                f"found {counts.get(lc, 0)}")
    r.check(counts.get(LC_FILESET_ENTRY, 0) >= 1,
            "at least one LC_FILESET_ENTRY",
            "found none -- a fileset with no entries is not a kernel "
            "collection; the real mac17g kernelcache has 369, the first "
            "being com.apple.kernel")

    # -- segments --------------------------------------------------------
    for name, (want_prot, role) in REQUIRED_SEGMENTS.items():
        s = segs.get(name)
        if s is None:
            r.fail(f"segment {name} present",
                   f"missing -- role: {role}")
            continue
        r.check(s['initprot'] == want_prot,
                f"segment {name} initprot is {VM_PROT[want_prot]}",
                f"got {VM_PROT.get(s['initprot'], s['initprot'])}, "
                f"want {VM_PROT[want_prot]} -- role: {role}")
    for name, want_prot in OPTIONAL_SEGMENTS.items():
        s = segs.get(name)
        if s is not None and s['initprot'] != want_prot:
            r.warn(f"segment {name} initprot",
                   f"got {VM_PROT.get(s['initprot'], s['initprot'])}, "
                   f"real kernelcache has {VM_PROT[want_prot]}")

    unknown = set(segs) - set(REQUIRED_SEGMENTS) - set(OPTIONAL_SEGMENTS)
    if unknown:
        r.warn("non-standard segment names present",
               f"{sorted(unknown)} -- iBoot maps segments to BootKC-<role> "
               f"labels by name and prot; anything it cannot classify is at "
               f"best ignored")

    # -- __DATA_SPTM, the segment most likely to be got wrong -------------
    sptm = segs.get('__DATA_SPTM')
    if sptm is not None:
        r.check(sptm['vmsize'] == DATA_SPTM_SIZE,
                f"__DATA_SPTM vmsize is {DATA_SPTM_SIZE:#x}",
                f"got {sptm['vmsize']:#x}; the real kernelcache reserves "
                f"{DATA_SPTM_SIZE:#x} and SPTM bounds-checks this window")
        r.check(sptm['filesize'] == sptm['vmsize'],
                "__DATA_SPTM is file-resident (filesize == vmsize)",
                f"filesize={sptm['filesize']:#x} vmsize={sptm['vmsize']:#x}; "
                f"the real one occupies real file space filled with zeros, "
                f"it is not a zero-fill segment")
        if sptm['filesize'] and sptm['fileoff'] + sptm['filesize'] <= len(data):
            chunk = data[sptm['fileoff']:sptm['fileoff'] + sptm['filesize']]
            r.check(not any(chunk),
                    "__DATA_SPTM file contents are all zero",
                    f"{sum(1 for b in chunk if b)} nonzero bytes; SPTM "
                    f"populates this at runtime and must start clean")

    # -- the span partition ----------------------------------------------
    # This is the constraint the six BootKC roles actually rest on. It is
    # checked last-but-one because a failure here invalidates everything the
    # role-specific checks above appear to prove.
    ordered = sorted(segs.values(), key=lambda s: s['vmaddr'])

    got = [s['name'] for s in ordered if s['name'] in CANONICAL_ORDER]
    want = [n for n in CANONICAL_ORDER if n in {s['name'] for s in ordered}]
    r.check(got == want,
            "segments appear in the canonical BootKC VMA order",
            f"got {got}\n          want {want}\n          "
            f"roles are spans between named anchors, so order is load-bearing: "
            f"a segment in the wrong place is silently absorbed into the wrong "
            f"role's span")

    bad_size = [f"{s['name']} vmsize={s['vmsize']:#x} filesize={s['filesize']:#x}"
                for s in ordered if s['filesize'] != s['vmsize']]
    r.check(not bad_size,
            "every segment has filesize == vmsize",
            f"{bad_size}; all nine segments of the real kernelcache are fully "
            f"file-resident. A segment whose VM footprint exceeds its file "
            f"footprint makes the VMA and file-offset span arithmetic disagree, "
            f"and kmutil computes the Image4 (offset,size) pairs from file "
            f"offsets")

    gaps = []
    for a, b in zip(ordered, ordered[1:]):
        if a['vmaddr'] + a['vmsize'] != b['vmaddr']:
            gaps.append(f"{a['name']}..{b['name']} "
                        f"(ends {a['vmaddr'] + a['vmsize']:#x}, "
                        f"next starts {b['vmaddr']:#x})")
        if a['fileoff'] + a['filesize'] != b['fileoff']:
            gaps.append(f"{a['name']}..{b['name']} file "
                        f"(ends {a['fileoff'] + a['filesize']:#x}, "
                        f"next starts {b['fileoff']:#x})")
    r.check(not gaps,
            "segments are contiguous in both VMA and file offset",
            f"{gaps}; the real kernelcache has no holes, and the six role "
            f"spans tile it exactly. Anything in a hole is described to SPTM "
            f"by no role at all, i.e. never mapped")

    # Every segment must fall inside some span, and the spans must cover the
    # whole image. Derive them the way kmutil does and report the partition.
    present = {s['name']: s for s in ordered}
    # Substitute in place, preserving role order -- an image with no kexts
    # anchors rw at __DATA instead of __PRELINK_INFO, but rw stays fifth.
    wanted = [('__DATA' if n == '__PRELINK_INFO' and n not in present else n,
               role) for n, role in SPAN_ANCHORS]
    anchors = [(present[n], role) for n, role in wanted if n in present]
    r.check(len(anchors) == 6,
            "all six role-span anchors are present",
            f"found {[role for _, role in anchors]}; the LocalPolicy carries "
            f"exactly six (offset,size) tag pairs and kmutil has no way to "
            f"emit a partial set")
    if len(anchors) == 6:
        addrs = [a['vmaddr'] for a, _ in anchors]
        monotonic = addrs == sorted(addrs)
        r.check(monotonic,
                "role-span anchors ascend in ro,rs,rx,bx,rw,le VMA order",
                f"{[(role, hex(a['vmaddr'])) for a, role in anchors]}; the "
                f"roles are consumed in this fixed order and a span cannot "
                f"run backwards")
        print("        derived spans (file offsets, as kmutil would emit them):")
        for i, (a, role) in enumerate(anchors):
            end = (anchors[i + 1][0]['fileoff'] if i + 1 < len(anchors)
                   else len(data))
            note = '' if end >= a['fileoff'] else '   <-- NEGATIVE'
            print(f"          {role}  {a['fileoff']:#010x}..{end:#010x} "
                  f"({end - a['fileoff']:#x})  from {a['name']}{note}")

    # -- entry point -----------------------------------------------------
    entry = None
    for cmd, o, cmdsize in cmds:
        if cmd == LC_UNIXTHREAD:
            entry, = struct.unpack_from('<Q', data, o + 16 + 32 * 8)
    if entry is None:
        r.fail("LC_UNIXTHREAD present", "no LC_UNIXTHREAD to read pc from")
    else:
        bx = segs.get('__TEXT_BOOT_EXEC')
        r.check(entry != 0, "LC_UNIXTHREAD pc is set",
                "pc is 0 -- iBoot jumps here, it will not be fixed up later")
        if bx is not None:
            r.check(bx['vmaddr'] <= entry < bx['vmaddr'] + bx['vmsize'],
                    "LC_UNIXTHREAD pc lands inside __TEXT_BOOT_EXEC",
                    f"pc={entry:#x} but __TEXT_BOOT_EXEC is "
                    f"{bx['vmaddr']:#x}..{bx['vmaddr'] + bx['vmsize']:#x}; in "
                    f"the real kernelcache pc equals __TEXT_BOOT_EXEC.vmaddr "
                    f"exactly, and that segment is what iBoot labels BootKC-bx")

    # -- chained fixups --------------------------------------------------
    fx = read_fixups(data, cmds)
    if fx is None:
        pass  # already reported by the load-command count check
    elif 'broken' in fx:
        r.fail("chained-fixups blob is in range", fx['broken'])
    else:
        r.check(fx['imports_count'] == 0,
                "chained fixups declare no imports",
                f"imports_count={fx['imports_count']}; a kernel collection "
                f"resolves nothing at load time")
        r.check(fx['seg_count'] == len(segs),
                f"chained fixups cover every segment ({len(segs)})",
                f"seg_count={fx['seg_count']} but the image has {len(segs)} "
                f"segments; the real kernelcache emits one starts entry per "
                f"segment, each with page_count=0, rather than seg_count=0")

    print()
    if r.fails:
        print(f"{len(r.fails)} invariant(s) failed"
              + (f", {len(r.warns)} warning(s)" if r.warns else ""))
        return 1
    print("all invariants hold"
          + (f" ({len(r.warns)} warning(s))" if r.warns else ""))
    print("\nNOTE: this checks shape, not acceptance. Only hardware can tell "
          "us whether iBoot loads it.")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="Check a Mach-O against real-BootKC structural invariants.")
    ap.add_argument('path', help="Mach-O to check (or to describe)")
    ap.add_argument('--reference', action='store_true',
                    help="print the structure instead of asserting; use on a "
                         "genuine Apple kernelcache to re-derive ground truth")
    args = ap.parse_args()

    try:
        data = open(args.path, 'rb').read()
    except OSError as e:
        sys.exit(f"cannot read {args.path}: {e}")

    try:
        return describe(args.path, data) if args.reference \
            else verify(args.path, data)
    except ValueError as e:
        sys.exit(f"{args.path}: {e}")


if __name__ == '__main__':
    sys.exit(main())
