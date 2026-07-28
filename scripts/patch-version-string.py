#!/usr/bin/env python3
"""Stamp a marker into a kernelcache's version string.

The point is to make a boot object *observably ours* without changing
what it does. XNU's version string is inert text: nothing in the kernel
branches on it, and `uname -v` prints it verbatim. So we overwrite the
timezone abbreviation in the build date -- three bytes, same length,
same file size, every offset in the Mach-O untouched.

If the marker shows up in `uname -v` after a boot, the custom boot
object installed via `coih` was actually executed. If it doesn't, the
boot came from `nsih` and `coih` is not consumed on a normal boot.
That is the whole experiment.

Usage:
    ./scripts/patch-version-string.py <in.kc> <out.kc> [marker]
"""

import hashlib
import shutil
import sys
from pathlib import Path

# The timezone field of the build date. Inert, fixed-width, and it lands
# in the middle of a string the user can read back with one command.
NEEDLE = b"19:34:03 PDT 2025"
DEFAULT_MARKER = b"M5L"


def patch(src: Path, dst: Path, marker: bytes) -> int:
    if len(marker) != 3:
        sys.exit(f"marker must be exactly 3 bytes, got {len(marker)}: {marker!r}")

    blob = bytearray(src.read_bytes())
    before_len = len(blob)
    before_sha = hashlib.sha256(blob).hexdigest()

    replacement = NEEDLE.replace(b"PDT", marker)

    hits = []
    start = 0
    while (i := blob.find(NEEDLE, start)) != -1:
        hits.append(i)
        blob[i:i + len(NEEDLE)] = replacement
        start = i + len(NEEDLE)

    if not hits:
        sys.exit(f"needle {NEEDLE!r} not found in {src} -- wrong build?")

    assert len(blob) == before_len, "patch changed the file size"

    dst.write_bytes(blob)
    shutil.copymode(src, dst)

    print(f"in   {src}")
    print(f"     {before_len} bytes  sha256 {before_sha}")
    print(f"out  {dst}")
    print(f"     {len(blob)} bytes  sha256 {hashlib.sha256(blob).hexdigest()}")
    print(f"patched {len(hits)} occurrence(s) at file offsets: "
          + ", ".join(str(h) for h in hits))
    print(f"     {NEEDLE.decode()}  ->  {replacement.decode()}")
    return len(hits)


def main() -> None:
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    marker = sys.argv[3].encode() if len(sys.argv) == 4 else DEFAULT_MARKER
    patch(Path(sys.argv[1]), Path(sys.argv[2]), marker)


if __name__ == "__main__":
    main()
