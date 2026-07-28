#!/usr/bin/env python3
"""Pack m1n1.macho into an SPTM-aware Boot Kernel Collection (BootKC).

iBoot on Apple Silicon Macs running macOS 26.x only registers a kernel
image with SPTM if that image is a properly-shaped BootKC (filetype
MH_FILESET, with segments named and shaped the way iBoot's
`load_kernelcache` expects). m1n1 already builds as MH_FILESET but uses
compact custom segment names and is missing several structures a real
BootKC has.

Every structural decision here is measured against a genuine Apple
BootKC for the exact target board rather than guessed:

    kernelcache.release.mac17g   25B78 (macOS 26.1)   Mac17,2 / j704ap / t8142

`scripts/check-bootkc.py` encodes those measurements as assertions and
passes 22/22 on that reference image. This script exists to make m1n1
pass the same checks. Run it afterwards:

    ./scripts/check-bootkc.py build/m1n1/build/m1n1.bootkc.macho

See docs/bootkc-packaging.md for the static-RE findings behind each
choice, and for the two structural questions this script answers with a
documented guess rather than a measurement (the payload segment and the
fileset entry -- both flagged inline below).

Usage:
    scripts/pack-bootkc.py [build/m1n1/build/m1n1.macho [out.bootkc.macho]]

Status: structural only. Nothing here has been run on hardware. A BootKC
that satisfies every invariant in check-bootkc.py is still only a BootKC
that is *shaped* right; whether iBoot's deep validator accepts it, and
whether SPTM registers it into domain 1, is unknown.
"""
import struct
import sys
import uuid
from pathlib import Path

# Mach-O constants
MH_MAGIC_64            = 0xfeedfacf
MH_FILESET             = 12
LC_SEGMENT_64          = 0x19
LC_UUID                = 0x1b
LC_UNIXTHREAD          = 0x5
LC_BUILD_VERSION       = 0x32
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY       = 0x80000035

PAGE = 0x4000

# The six BootKC roles are contiguous spans, not per-segment labels:
# kmutil names six anchor segments and each role runs from its anchor to
# the start of the next. Segments between anchors are absorbed. So the
# VMA order below is not a convention, it is the thing the role
# assignment is computed from -- see README finding 20.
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

# Segment-name remap m1n1 -> standard BootKC names.
#
# iBoot assigns each segment a *role* by name (BootKC-ro / -rs / -rx /
# -bx / -le) and SPTM consumes the regions under those role names, so
# these are not cosmetic. Measured protections from the reference
# kernelcache are in the comments; they match what m1n1 already emits.
SEGMENT_RENAME = {
    b"_HDR": b"__TEXT",         # r--  header window
    b"TEXT": b"__TEXT_EXEC",    # r-x  BootKC-rx
    b"RODA": b"__DATA_CONST",   # r--  BootKC-ro
    b"DATA": b"__DATA",         # rw-  BootKC-rs
}

# m1n1's payload window. Deliberately NOT renamed -- see note in main().
PAYLOAD_SEG = b"PYLD"

# __DATA_SPTM: the window SPTM takes ownership of. Measured on the
# reference kernelcache: initprot r--, vmsize == filesize == 0x54000,
# and all 344064 bytes are zero on disk. It is NOT rw- and NOT
# zero-fill; an earlier revision of this script got both wrong.
DATA_SPTM_SIZE = 0x54000

# Trampoline planted in __TEXT_BOOT_EXEC (BootKC-bx). The reference
# kernelcache has LC_UNIXTHREAD.pc == __TEXT_BOOT_EXEC.vmaddr exactly,
# so entry must be the first byte of that segment. m1n1's own entry is
# mid-__TEXT_EXEC and segments cannot overlap in VMA, hence the jump.
#
#   ldr x16, .+8      58000050
#   br  x16           d61f0200
#   .quad <entry>
TRAMPOLINE_CODE = struct.pack('<II', 0x58000050, 0xD61F0200)


def parse_macho(data: bytes):
    """Return (header_dict, [load_command_dicts])."""
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _r = \
        struct.unpack_from('<IIIIIIII', data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a 64-bit Mach-O (magic={magic:#x})")
    if filetype != MH_FILESET:
        raise ValueError(
            f"input filetype={filetype} (need MH_FILESET={MH_FILESET}); "
            "check m1n1 build configuration")
    header = dict(magic=magic, cputype=cputype, cpusubtype=cpusubtype,
                  filetype=filetype, ncmds=ncmds, sizeofcmds=sizeofcmds,
                  flags=flags)

    cmds = []
    o = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, o)
        cmds.append(dict(cmd=cmd, cmdsize=cmdsize,
                         body=bytearray(data[o:o+cmdsize])))
        o += cmdsize
    return header, cmds


def segname(c) -> bytes:
    return bytes(c['body'][8:24]).rstrip(b'\x00')


def segments(cmds):
    return [c for c in cmds if c['cmd'] == LC_SEGMENT_64]


def find_seg(cmds, name: bytes):
    for c in segments(cmds):
        if segname(c) == name:
            return c
    return None


def make_segment(name: bytes, vmaddr, vmsize, fileoff, filesize, prot):
    """One LC_SEGMENT_64 with no sections (nsects=0, cmdsize=72)."""
    body = bytearray(struct.pack('<II16sQQQQIIII',
        LC_SEGMENT_64, 72,
        name + b'\x00' * (16 - len(name)),
        vmaddr, vmsize,
        fileoff, filesize,
        prot, prot,     # maxprot, initprot
        0, 0))          # nsects, flags
    return dict(cmd=LC_SEGMENT_64, cmdsize=72, body=body)


def make_fileset_entry(name: bytes, vmaddr, fileoff):
    """LC_FILESET_ENTRY: cmd, cmdsize, vmaddr, fileoff, entry_id, pad, name."""
    entry_id = 32
    raw = name + b'\x00'
    cmdsize = (entry_id + len(raw) + 7) & ~7
    body = bytearray(struct.pack('<IIQQII', LC_FILESET_ENTRY, cmdsize,
                                 vmaddr, fileoff, entry_id, 0))
    body += raw
    body += b'\x00' * (cmdsize - len(body))
    return dict(cmd=LC_FILESET_ENTRY, cmdsize=cmdsize, body=body)


def build_chained_fixups_blob(nsegs: int) -> bytes:
    """A structurally complete but semantically empty fixups blob.

    Measured on the reference kernelcache: seg_count equals the number
    of LC_SEGMENT_64s (9 there), with a per-segment starts offset that
    is 0 for segments carrying no fixups -- six of the nine. Emitting
    seg_count=0, as an earlier revision did, is not what a real BootKC
    looks like and leaves the count disagreeing with the segment table.

    m1n1 is statically linked and needs no rebasing, so every offset
    here is 0: no segment has a starts structure.

      dyld_chained_fixups_header  (7 x u32, 28 bytes -- NOT padded to 32;
                                   the reference has starts_offset = 28)
      dyld_chained_starts_in_image: seg_count, then seg_count x u32
    """
    starts = struct.pack('<I', nsegs) + b'\x00' * (4 * nsegs)
    total = 28 + len(starts)
    total = (total + 7) & ~7
    header = struct.pack('<IIIIIII',
        0,        # fixups_version
        28,       # starts_offset
        total,    # imports_offset  (== blob length; no imports)
        total,    # symbols_offset  (== blob length; no symbols)
        0,        # imports_count
        1,        # imports_format = DYLD_CHAINED_IMPORT
        0)        # symbols_format = uncompressed
    blob = header + starts
    return blob + b'\x00' * (total - len(blob))


def set_entry_pc(cmds, pc):
    """Point LC_UNIXTHREAD's ARM_THREAD_STATE64.pc at `pc`."""
    for c in cmds:
        if c['cmd'] != LC_UNIXTHREAD:
            continue
        flavor, count = struct.unpack_from('<II', bytes(c['body']), 8)
        if count != 68:
            continue
        # body: cmd(4) cmdsize(4) flavor(4) count(4) state(272)
        # state: x0..x28 (29), fp, lr, sp, pc -> pc is u64 index 32
        pc_off = 16 + 32 * 8
        old = struct.unpack_from('<Q', bytes(c['body']), pc_off)[0]
        struct.pack_into('<Q', c['body'], pc_off, pc)
        return old
    return None


def main():
    root = Path(__file__).resolve().parent.parent
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        root / "build/m1n1/build/m1n1.macho"
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else \
        src.with_suffix('.bootkc.macho')

    if not src.exists():
        sys.exit(f"ERROR: input not found: {src}")

    data = src.read_bytes()
    print(f"in   {src}  ({len(data):,} bytes)")

    header, cmds = parse_macho(data)
    print(f"  header: filetype={header['filetype']} ncmds={header['ncmds']} "
          f"sizeofcmds=0x{header['sizeofcmds']:x} flags=0x{header['flags']:x}")

    # --- 1. Rename segments to the role names iBoot looks for --------------
    for c in segments(cmds):
        n = segname(c)
        if n in SEGMENT_RENAME:
            dstname = SEGMENT_RENAME[n]
            c['body'][8:24] = dstname + b'\x00' * (16 - len(dstname))
            print(f"  rename  {n.decode():<8} -> {dstname.decode()}")

    text_exec = find_seg(cmds, b'__TEXT_EXEC')
    if text_exec is None:
        sys.exit("ERROR: __TEXT_EXEC missing after rename -- is this m1n1.macho?")

    # m1n1's real entry point, before we redirect pc at the trampoline.
    m1n1_entry = None
    for c in cmds:
        if c['cmd'] == LC_UNIXTHREAD:
            m1n1_entry = struct.unpack_from('<Q', bytes(c['body']), 16 + 32*8)[0]
    if not m1n1_entry:
        m1n1_entry = struct.unpack_from('<Q', bytes(text_exec['body']), 24)[0]
        print(f"  note    LC_UNIXTHREAD.pc was 0; using __TEXT_EXEC base "
              f"{m1n1_entry:#x} as the entry")

    # --- 2. Neutralise the payload window ----------------------------------
    #
    # PYLD claims a 64 MB file extent that runs past end-of-file and would
    # collide with everything we append. Zero its file claim; it keeps its
    # VMA reservation so m1n1's payload pointers still land in mapped
    # memory.
    #
    # It is deliberately NOT renamed. Renaming it to a standard BootKC name
    # would hand it a role (BootKC-ro/-rs/...) that SPTM would then enforce
    # on a region m1n1 writes to at runtime. Leaving it under a private
    # name means check-bootkc.py warns about it, which is the correct
    # signal: whether iBoot tolerates an unrecognised segment name in a
    # BootKC is UNMEASURED. This is one of the two open structural risks.
    pyld = find_seg(cmds, PAYLOAD_SEG)
    if pyld is not None:
        struct.pack_into('<QQ', pyld['body'], 40, 0, 0)  # fileoff, filesize
        print(f"  zero    {PAYLOAD_SEG.decode()} fileoff/filesize "
              f"(was a 64 MB claim past EOF); name left private on purpose")

    # --- 3. Where the new segments go --------------------------------------
    vma_end = 0
    for c in segments(cmds):
        vm, vs = struct.unpack_from('<QQ', bytes(c['body']), 24)
        vma_end = max(vma_end, vm + vs)
    next_vma = (vma_end + PAGE - 1) & ~(PAGE - 1)

    out = bytearray(data)
    if len(out) % PAGE:
        out += b'\x00' * (PAGE - len(out) % PAGE)
    next_off = len(out)

    def place(size):
        nonlocal next_vma, next_off
        size = (size + PAGE - 1) & ~(PAGE - 1)
        vma, off = next_vma, next_off
        next_vma += size
        next_off += size
        return vma, off, size

    # --- 4. __TEXT_BOOT_EXEC (BootKC-bx) + trampoline ----------------------
    if find_seg(cmds, b'__TEXT_BOOT_EXEC') is None:
        vma, off, size = place(PAGE)
        page = bytearray(size)
        page[0:8] = TRAMPOLINE_CODE
        page[8:16] = struct.pack('<Q', m1n1_entry)
        out += page
        cmds.append(make_segment(b'__TEXT_BOOT_EXEC', vma, size, off, size, 5))
        old = set_entry_pc(cmds, vma)
        print(f"  add     __TEXT_BOOT_EXEC  vma={vma:#x}+{size:#x} (r-x)")
        print(f"          trampoline -> {m1n1_entry:#x}   "
              f"LC_UNIXTHREAD.pc {old:#x} -> {vma:#x}")

    # --- 5. __DATA_SPTM: r--, file-resident, all zero ----------------------
    if find_seg(cmds, b'__DATA_SPTM') is None:
        vma, off, size = place(DATA_SPTM_SIZE)
        out += b'\x00' * size
        cmds.append(make_segment(b'__DATA_SPTM', vma, size, off, size, 1))
        print(f"  add     __DATA_SPTM       vma={vma:#x}+{size:#x} "
              f"(r--, {size} zero bytes on disk)")

    # --- 6. LC_UUID / LC_BUILD_VERSION -------------------------------------
    if not any(c['cmd'] == LC_UUID for c in cmds):
        body = bytearray(struct.pack('<II', LC_UUID, 24) + uuid.uuid4().bytes)
        cmds.append(dict(cmd=LC_UUID, cmdsize=24, body=body))
        print("  add     LC_UUID")

    if not any(c['cmd'] == LC_BUILD_VERSION for c in cmds):
        # All-zero, matching the reference kernelcache exactly: platform 0,
        # minos 0.0, sdk 0.0, ntools 0. Zeros are what a real BootKC has.
        body = bytearray(struct.pack('<IIIIII',
                                     LC_BUILD_VERSION, 24, 0, 0, 0, 0))
        cmds.append(dict(cmd=LC_BUILD_VERSION, cmdsize=24, body=body))
        print("  add     LC_BUILD_VERSION (all zero, as in the reference KC)")

    # --- 7. LC_FILESET_ENTRY -----------------------------------------------
    #
    # MH_FILESET means "a container of nested Mach-Os", and the reference
    # kernelcache has 369 entries, the first being com.apple.kernel at the
    # base of __PRELINK_TEXT -- a real nested Mach-O header.
    #
    # m1n1 has no nested Mach-O to point at. Rather than aim the entry at
    # raw code (which has no MH_MAGIC_64 for a validator to find), it is
    # aimed at our own outer header window: fileoff 0 does contain a valid
    # Mach-O header with a valid segment table. This is self-referential,
    # and it is the second open structural risk -- UNMEASURED whether
    # iBoot walks fileset entries during validation, and if so whether a
    # self-reference terminates cleanly.
    if not any(c['cmd'] == LC_FILESET_ENTRY for c in cmds):
        text = find_seg(cmds, b'__TEXT')
        if text is None:
            sys.exit("ERROR: __TEXT missing -- cannot anchor LC_FILESET_ENTRY")
        tvma, = struct.unpack_from('<Q', bytes(text['body']), 24)
        cmds.append(make_fileset_entry(b'com.apple.kernel', tvma, 0))
        print(f"  add     LC_FILESET_ENTRY com.apple.kernel -> "
              f"vm={tvma:#x} foff=0  (self-referential; see comment)")

    # --- 8. __LINKEDIT + the chained-fixups blob inside it ------------------
    #
    # Measured: in the reference kernelcache the fixups blob lives *inside*
    # __LINKEDIT (26066944 bytes in, 14156 bytes to spare), not loose at
    # end-of-file. seg_count must equal the segment count, so the blob is
    # built last, once the segment list is final.
    if find_seg(cmds, b'__LINKEDIT') is None:
        nsegs = len(segments(cmds)) + 1          # +1 for __LINKEDIT itself
        blob = build_chained_fixups_blob(nsegs)
        vma, off, size = place(len(blob))
        out += blob + b'\x00' * (size - len(blob))
        cmds.append(make_segment(b'__LINKEDIT', vma, size, off, size, 1))
        print(f"  add     __LINKEDIT        vma={vma:#x}+{size:#x} (r--)")

        if not any(c['cmd'] == LC_DYLD_CHAINED_FIXUPS for c in cmds):
            body = bytearray(struct.pack('<IIII', LC_DYLD_CHAINED_FIXUPS, 16,
                                         off, len(blob)))
            cmds.append(dict(cmd=LC_DYLD_CHAINED_FIXUPS, cmdsize=16, body=body))
            print(f"  add     LC_DYLD_CHAINED_FIXUPS  dataoff={off} "
                  f"datasize={len(blob)} seg_count={nsegs} (inside __LINKEDIT)")

    # --- 9. Reassemble ------------------------------------------------------
    new_sizeofcmds = sum(c['cmdsize'] for c in cmds)
    new_header_end = 32 + new_sizeofcmds

    text = find_seg(cmds, b'__TEXT')
    window = struct.unpack_from('<Q', bytes(text['body']), 32)[0]  # vmsize
    if new_header_end > window:
        sys.exit(f"ERROR: header+cmds ({new_header_end} bytes) exceeds the "
                 f"{window:#x} __TEXT window m1n1 reserves")

    # flags: the reference kernelcache has 0. m1n1 sets MH_DYLDLINK (0x4),
    # which is meaningless for something iBoot loads.
    if header['flags']:
        print(f"  clear   header flags 0x{header['flags']:x} -> 0x0 "
              f"(reference KC has none)")

    out[0:32] = struct.pack('<IIIIIIII',
        header['magic'], header['cputype'], header['cpusubtype'],
        header['filetype'], len(cmds), new_sizeofcmds, 0, 0)
    for i in range(32, window):
        out[i] = 0
    o = 32
    for c in cmds:
        out[o:o+c['cmdsize']] = c['body']
        o += c['cmdsize']

    # --- 10. Refuse to emit an incoherent image ----------------------------
    #
    # Everything above can succeed and still produce garbage if the input's
    # segments are not in canonical VMA order, because the roles are spans.
    # This is not fixable here: relocating segments relative to each other
    # invalidates every absolute address baked into the code, so the order
    # has to come from the link. Failing loudly is the only honest option --
    # an earlier revision of this script happily emitted an image with two
    # negative-length spans and reported success.
    final = []
    for c in segments(cmds):
        vm, = struct.unpack_from('<Q', bytes(c['body']), 24)
        final.append((vm, segname(c).decode()))
    final.sort()
    got = [n for _, n in final if n in CANONICAL_ORDER]
    want = [n for n in CANONICAL_ORDER if n in {n for _, n in final}]
    if got != want:
        sys.exit(
            "ERROR: segments are not in canonical BootKC order; refusing to "
            "write.\n"
            f"  got   {got}\n"
            f"  want  {want}\n\n"
            "  The six BootKC roles are contiguous spans between named anchor\n"
            "  segments, so a segment in the wrong position is absorbed into\n"
            "  the wrong role's span -- e.g. read-only data handed to SPTM as\n"
            "  executable text. check-bootkc.py will show the derived spans.\n\n"
            "  This cannot be corrected by repacking: moving segments relative\n"
            "  to one another breaks every absolute address in the image. A\n"
            "  valid input must be linked with its sections emitted in the\n"
            "  order above. See README finding 20, and finding 21 for an\n"
            "  approach that avoids constructing a BootKC by hand entirely.")

    dst.write_bytes(out)
    print(f"out  {dst}  ({len(out):,} bytes, {len(cmds)} load commands)")
    print()
    print("Next:  ./scripts/check-bootkc.py " + str(dst))
    print()
    print("WARNING: structural only. Passing check-bootkc.py means the image "
          "matches the shape of a real BootKC on 25B78/t8142. It does NOT "
          "mean iBoot's deep validator accepts it, and it does NOT mean SPTM "
          "registers it into domain 1. Neither has been tested.")


if __name__ == "__main__":
    main()
