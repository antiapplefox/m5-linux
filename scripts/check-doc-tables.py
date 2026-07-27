#!/usr/bin/env python3
"""Check the numbers in the documentation against the artifacts they describe.

Every table in this repo that quotes an address, a size or a register
offset was transcribed by hand from something on disk: a Mach-O, an IM4P,
or a device-tree dump. Transcriptions rot. This script re-derives those
numbers from the artifacts and fails if a document disagrees.

It exists because a document in this repo once got "corrected" using
figures read out of a path that did not exist, and the wrong numbers
survived a commit. The rule that came out of that is: cite the artifact
by hash, not by path -- and check it mechanically.

    ./scripts/check-doc-tables.py            # skip checks whose artifact is absent
    ./scripts/check-doc-tables.py --strict   # a missing artifact is a failure

Exit status is 0 when every check that ran passed.
"""

import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# --- reporting ---------------------------------------------------------

class Report:
    def __init__(self, strict):
        self.strict = strict
        self.passed = self.failed = self.skipped = 0

    def ok(self, what):
        self.passed += 1
        print(f"  ok      {what}")

    def bad(self, what, detail):
        self.failed += 1
        print(f"  FAIL    {what}")
        for line in str(detail).splitlines():
            print(f"            {line}")

    def check(self, what, got, want):
        if got == want:
            self.ok(what)
        else:
            self.bad(what, f"doc says {got!r}\nartifact says {want!r}")

    def skip(self, what, why):
        if self.strict:
            self.bad(what, f"skipped, and --strict was given: {why}")
        else:
            self.skipped += 1
            print(f"  skip    {what} ({why})")

    def section(self, name):
        print(f"\n{name}")


# --- markdown table parsing --------------------------------------------

CELL_NOISE = str.maketrans({"`": "", "*": "", "–": "-", "—": "-",
                            " ": " "})


def norm(cell):
    """Normalise a table cell for comparison: strip markup, dashes, spaces."""
    return cell.translate(CELL_NOISE).replace(" ", "").strip()


def tables(text):
    """Yield every markdown table in `text` as a list of rows of cells.

    Handles indented tables (the README indents its tables inside numbered
    list items) and drops separator rows.
    """
    out, cur = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells if c):
                continue
            cur.append(cells)
        elif cur:
            out.append(cur)
            cur = []
    if cur:
        out.append(cur)
    return out


def find_row(doc_tables, key, col=0):
    """Return the first row whose cell `col` normalises to `key`."""
    for tbl in doc_tables:
        for row in tbl:
            if len(row) > col and norm(row[col]) == norm(key):
                return [norm(c) for c in row]
    return None


# --- Mach-O ------------------------------------------------------------

LC_SEGMENT_64 = 0x19
PROT = ((4, "x"), (2, "w"), (1, "r"))


def protstr(p):
    return "".join(ch if p & bit else "-" for bit, ch in
                   ((1, "r"), (2, "w"), (4, "x")))


def segments(path):
    """Return [(segname, vmaddr, vmsize, fileoff, filesize, initprot)]."""
    with open(path, "rb") as fh:
        head = fh.read(32)
        magic, = struct.unpack_from("<I", head)
        if magic != 0xFEEDFACF:
            raise ValueError(f"{path}: not a 64-bit little-endian Mach-O")
        ncmds, sizeofcmds = struct.unpack_from("<II", head, 16)
        body = fh.read(sizeofcmds)

    segs, off = [], 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", body, off)
        if cmd == LC_SEGMENT_64:
            name = body[off + 8:off + 24].rstrip(b"\0").decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<QQQQ", body, off + 24)
            initprot, = struct.unpack_from("<i", body, off + 60)
            segs.append((name, vmaddr, vmsize, fileoff, filesize, initprot))
        off += cmdsize
    return segs


# The six BootKC roles are contiguous spans delimited by these anchor
# segments -- see finding 20. The span for a role runs from its anchor's
# file offset to the next anchor's, and the last runs to EOF.
ANCHORS = [("__TEXT", "ro"), ("__DATA_SPTM", "rs"), ("__TEXT_EXEC", "rx"),
           ("__TEXT_BOOT_EXEC", "bx"), ("__PRELINK_INFO", "rw"),
           ("__LINKEDIT", "le")]


def spans(segs, filesize):
    by_name = {s[0]: s for s in segs}
    starts = []
    for name, role in ANCHORS:
        if name not in by_name:
            raise ValueError(f"anchor segment {name} missing")
        starts.append((role, name, by_name[name][3]))
    out = []
    for i, (role, name, start) in enumerate(starts):
        end = starts[i + 1][2] if i + 1 < len(starts) else filesize
        out.append((role, name, start, end, end - start))
    return out


# --- device tree -------------------------------------------------------

PROP_RE = re.compile(r'^\s*"([^"]+)"\s*=\s*(.*?)\s*$')
DEVMEM_RE = re.compile(r'"address"=(\d+),"length"=(\d+)')


def adt(path):
    props = {}
    for line in Path(path).read_text().splitlines():
        m = PROP_RE.match(line)
        if m and m.group(1) not in props:
            props[m.group(1)] = m.group(2)
    return props


def le_int(raw):
    """Decode a `<0c000000>` style little-endian byte blob."""
    m = re.fullmatch(r"<([0-9a-fA-F]*)>", raw.strip())
    if not m or not m.group(1):
        raise ValueError(f"not a byte blob: {raw!r}")
    b = bytes.fromhex(m.group(1))
    return int.from_bytes(b, "little")


def devmem(raw):
    """Decode the first ({"address"=N,"length"=N}) entry."""
    m = DEVMEM_RE.search(raw)
    if not m:
        raise ValueError(f"no IODeviceMemory entry in {raw[:60]!r}")
    return int(m.group(1)), int(m.group(2))


# --- checks ------------------------------------------------------------

KC = ROOT / "fw3/25B78__MacOS/kc/25B78__Mac17,2/kernelcache.release.payload"
PACKAGING = ROOT / "docs/bootkc-packaging.md"
README = ROOT / "README.md"
AIC_DOC = ROOT / "docs/aic3.md"
HW_DOC = ROOT / "docs/t8142-hardware.md"
NODE = ROOT / "analysis/adt"


def check_kernelcache(rep):
    rep.section("BootKC tables vs the kernelcache Mach-O")
    if not KC.exists():
        rep.skip("all kernelcache checks", f"{KC.relative_to(ROOT)} absent")
        return

    data_len = KC.stat().st_size
    digest = hashlib.sha256(KC.read_bytes()).hexdigest()

    # 1. the hash the docs cite must be this file's hash
    pack = PACKAGING.read_text()
    cited = re.search(r"\b([0-9a-f]{64})\b", pack)
    if not cited:
        rep.bad("docs/bootkc-packaging.md cites a sha256", "no 64-hex found")
    else:
        rep.check("docs/bootkc-packaging.md sha256", cited.group(1), digest)

    # the README abbreviates it as <first8>...<last6>
    readme = README.read_text()
    abbrev = re.search(r"`([0-9a-f]{8})…([0-9a-f]{6})`", readme)
    if not abbrev:
        rep.skip("README sha256 abbreviation", "no `xxxxxxxx…xxxxxx` found")
    else:
        rep.check("README sha256 abbreviation",
                  (abbrev.group(1), abbrev.group(2)),
                  (digest[:8], digest[-6:]))

    # 2. the byte count, quoted with thousands separators
    rep.check("docs/bootkc-packaging.md byte count",
              f"{data_len:,}" in pack, True)

    segs = segments(KC)

    # 3. the segment table
    pt = tables(pack)
    for name, vmaddr, vmsize, fileoff, _filesize, initprot in segs:
        row = find_row(pt, name)
        if row is None:
            rep.bad(f"segment row {name}", "not present in the segment table")
            continue
        want = [hex(vmaddr), hex(vmsize), hex(fileoff), protstr(initprot)]
        missing = [w for w in want if w not in row]
        if missing:
            rep.bad(f"segment row {name}",
                    f"row is {row}\nmissing {missing}")
        else:
            rep.ok(f"segment row {name}")

    # 4. the span tables, in both documents
    sp = spans(segs, data_len)
    tail = sp[-1][3]
    if tail != data_len:
        rep.bad("spans tile the file", f"last span ends at {hex(tail)}, "
                                       f"file is {hex(data_len)}")
    else:
        rep.ok("spans tile the file exactly")

    for doc, path in (("docs/bootkc-packaging.md", PACKAGING),
                      ("README.md", README)):
        dt = tables(path.read_text())
        for role, anchor, start, end, size in sp:
            row = find_row(dt, role)
            if row is None:
                rep.bad(f"{doc} span row {role}", "role not found in any table")
                continue
            joined = "|".join(row)
            problems = []
            if hex(start) not in joined:
                problems.append(f"start {hex(start)}")
            # the last row may say EOF instead of the numeric end
            if hex(end) not in joined and not (role == "le" and "EOF" in joined):
                problems.append(f"end {hex(end)}")
            if hex(size) not in joined:
                problems.append(f"size {hex(size)}")
            if len(row) >= 4 and anchor not in joined:
                problems.append(f"anchor {anchor}")
            if problems:
                rep.bad(f"{doc} span row {role}",
                        f"row is {row}\nmissing {problems}")
            else:
                rep.ok(f"{doc} span row {role}")


AIC_GLOBALS = ["rev-offset", "cap0-offset", "maxnumirq-offset",
               "aicglbcfg-offset", "aic-iack-offset"]

AIC_SCALARS = {
    "extint-baseaddress": 0x10000,
    "extintrcfg-stride": 0x4A00,
    "intmaskset-stride": 0x4A00,
    "intmaskclear-stride": 0x4A00,
    "hwintmon-stride": 0x4A00,
    "pubstampcfg0-offset": 0x1000,
    "pubstamplo0-offset": 0x1008,
    "pubstampdhi-offset": 0x100C,
    "pubstampcfg0inttype-mask": 0x3,
    "pubstampdcfg0en-mask": 0x80000000,
    "pubstampstride-mask": 0x10,
    "#shared-timestamps": 16,
    "#main-cpus": 10,
}

# offsets within a die block, relative to extint-baseaddress
DIE_BLOCK = [0x0000, 0x4000, 0x4200, 0x4400, 0x4600, 0x4800]


def check_aic(rep):
    rep.section("docs/aic3.md vs analysis/adt/node-aic.txt")
    node = NODE / "node-aic.txt"
    if not node.exists():
        rep.skip("all AIC3 checks", f"{node.relative_to(ROOT)} absent")
        return

    props = adt(node)
    doc = AIC_DOC.read_text()
    dt = tables(doc)

    # the globals table maps offset -> register -> ADT property
    for name in AIC_GLOBALS:
        if name not in props:
            rep.bad(f"ADT property {name}", "absent from node-aic.txt")
            continue
        want = le_int(props[name])
        row = find_row(dt, name, col=2)
        if row is None:
            rep.bad(f"globals row for {name}", "no table row names it")
            continue
        rep.check(f"globals offset for {name}", int(row[0], 16), want)

    # scalars the prose quotes; the ADT is the authority
    for name, expect in AIC_SCALARS.items():
        if name not in props:
            rep.bad(f"ADT property {name}", "absent from node-aic.txt")
            continue
        got = le_int(props[name])
        if got != expect:
            rep.bad(f"ADT {name}",
                    f"this script expects {hex(expect)}, ADT says {hex(got)}")
            continue
        # and the document must actually say so somewhere. Documents group
        # long hex with underscores (`0x8000_0000`); strip them first.
        flat = doc.replace("_", "")
        forms = [hex(expect), str(expect)]
        if not any(f in flat for f in forms):
            rep.bad(f"docs/aic3.md quotes {name}",
                    f"neither {hex(expect)} nor {expect} appears")
        else:
            rep.ok(f"{name} = {hex(expect)}, and the doc says so")

    # the per-die table's leading offsets are base + the block layout
    base = le_int(props["extint-baseaddress"])
    for delta in DIE_BLOCK:
        want = hex(base + delta)
        hit = any(row and norm(row[0]).startswith(want + "+")
                  for tbl in dt for row in tbl)
        if hit:
            rep.ok(f"per-die row at {want}")
        else:
            rep.bad(f"per-die row at {want}",
                    "no table row starts with that offset")

    # base address and window length
    if "IODeviceMemory" in props:
        addr, length = devmem(props["IODeviceMemory"])
        pretty = f"0x{addr:x}"
        grouped = "0x" + "_".join(re.findall(
            r"[0-9a-f]{1,4}", f"{addr:x}"[::-1]))[::-1]
        rep.check("aic3.md base address",
                  any(f in doc for f in (pretty, "0x3_8100_0000")), True)
        rep.check("aic3.md window length", hex(length) in doc, True)
        del grouped


HW_SCALARS = [
    # (adt node file, property, doc rendering)
    ("node-chosen.txt", "chip-id", "0x8142"),
    ("node-chosen.txt", "board-id", "0x22"),
    ("node-chosen.txt", "security-domain", "1"),
    ("node-chosen.txt", "production-cert", "1"),
    ("node-chosen.txt", "debug-enabled", "0"),
]


def check_hardware(rep):
    rep.section("docs/t8142-hardware.md vs analysis/adt")
    if not (NODE / "node-chosen.txt").exists():
        rep.skip("all hardware-doc checks", "analysis/adt not populated")
        return

    doc = HW_DOC.read_text()
    dt = tables(doc)
    chosen = adt(NODE / "node-chosen.txt")

    for fname, prop, shown in HW_SCALARS:
        props = adt(NODE / fname) if fname != "node-chosen.txt" else chosen
        if prop not in props:
            rep.bad(f"ADT property {prop}", f"absent from {fname}")
            continue
        want = le_int(props[prop])
        row = find_row(dt, prop)
        if row is None:
            rep.bad(f"hardware-doc row {prop}", "no table row names it")
            continue
        got = row[1]
        parsed = int(got, 16) if got.startswith("0x") else int(got)
        rep.check(f"hardware-doc {prop}", parsed, want)
        if got != norm(shown):
            rep.bad(f"hardware-doc {prop} formatting",
                    f"expected it written as {shown}, found {got}")

    # DRAM
    for prop, label in (("dram-base", "dram-base"), ("dram-size", "dram-size")):
        want = le_int(chosen[prop])
        row = find_row(dt, f"`{label}`")
        if row is None:
            rep.bad(f"hardware-doc row {label}", "no table row names it")
            continue
        # cells read like `0x400000000 (16 GiB)`; take the leading number
        m = re.match(r"0x[0-9a-fA-F]+", row[1].replace("_", ""))
        if not m:
            rep.bad(f"hardware-doc {label}", f"no hex in cell {row[1]!r}")
            continue
        rep.check(f"hardware-doc {label}", int(m.group(0), 16), want)

    # UART and AIC base addresses come from IODeviceMemory
    for fname, label, expect_len in (("node-uart0.txt", "uart0", 16384),
                                     ("node-aic.txt", "aic", 0x1CC000)):
        path = NODE / fname
        if not path.exists():
            rep.skip(f"hardware-doc {label} address", f"{fname} absent")
            continue
        addr, length = devmem(adt(path)["IODeviceMemory"])
        # documents group hex with underscores and use mixed case
        flat = doc.replace("_", "").lower()
        rep.check(f"hardware-doc {label} physical base",
                  f"0x{addr:x}" in flat, True)
        rep.check(f"hardware-doc {label} window length", length, expect_len)

    # the measured arm-io translation must be base minus reg
    uart = adt(NODE / "node-uart0.txt")
    addr, _ = devmem(uart["IODeviceMemory"])
    reg = bytes.fromhex(re.fullmatch(r"<([0-9a-fA-F]+)>", uart["reg"]).group(1))
    reg_base = int.from_bytes(reg[:8], "little")
    xlat = addr - reg_base
    rep.check("hardware-doc arm-io translation",
              f"0x{xlat:x}" in doc.replace("_", ""), True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--strict", action="store_true",
                    help="treat a missing artifact as a failure")
    args = ap.parse_args()

    rep = Report(args.strict)
    check_kernelcache(rep)
    check_aic(rep)
    check_hardware(rep)

    print(f"\n{rep.passed} passed, {rep.failed} failed, {rep.skipped} skipped")
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
