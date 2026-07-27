#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Verify that enum sptm_frame_type in asm/sptm.h matches the firmware-derived
frame-type table for the build it claims to be pinned to.

The numeric frame-type IDs shift between macOS releases, and a stale ID is
still a *valid* ID — SPTM will not reject it, it will just retype the page
to the wrong type. So the header and the pinned CSV must never drift apart
silently. Run this in CI / before any bring-up attempt.

    ./scripts/check-frame-types.py                 # check pinned build
    ./scripts/check-frame-types.py --csv other.csv # check against another

Exit status is nonzero on any mismatch.
"""
import argparse
import csv
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADER = os.path.join(ROOT, "linux-sptm/arch/arm64/include/asm/sptm.h")


def parse_header(path):
    src = open(path).read()
    try:
        body = src.split("enum sptm_frame_type {", 1)[1].split("};", 1)[0]
    except IndexError:
        sys.exit(f"{path}: enum sptm_frame_type not found")
    ids = {m.group(1): int(m.group(2))
           for m in re.finditer(r"SPTM_FRAME_(\w+)\s*=\s*(\d+)", body)}
    build = re.search(r'#define\s+SPTM_FRAME_TYPES_BUILD\s+"([^"]+)"', src)
    count = re.search(r"#define\s+SPTM_FRAME_TYPE_COUNT\s+(\d+)", src)
    return ids, (build.group(1) if build else None), \
        (int(count.group(1)) if count else None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="frame-type CSV to check against "
                                  "(default: the build the header pins)")
    ap.add_argument("--header", default=HEADER)
    args = ap.parse_args()

    ids, build, count = parse_header(args.header)
    if build is None:
        sys.exit("header does not define SPTM_FRAME_TYPES_BUILD")

    path = args.csv or os.path.join(ROOT,
                                    f"analysis/sptm/frame-types-{build}.csv")
    if not os.path.exists(path):
        sys.exit(f"no frame-type table for build {build}: {path}\n"
                 f"generate it with analysis/sptm/extract-frame-types.py")

    want = {r["name"]: int(r["id"]) for r in csv.DictReader(open(path))}

    problems = []
    for name, idx in want.items():
        if name not in ids:
            problems.append(f"missing from header: {name} (firmware id {idx})")
        elif ids[name] != idx:
            problems.append(
                f"wrong id: {name} header={ids[name]} firmware={idx}")
    for name in ids:
        if name not in want:
            problems.append(f"not in firmware table: {name}")
    if count != len(want):
        problems.append(
            f"SPTM_FRAME_TYPE_COUNT={count} but firmware table has {len(want)}")

    print(f"header pins build {build}; comparing against {os.path.relpath(path, ROOT)}")
    if problems:
        for p in problems:
            print(f"  FAIL: {p}")
        print(f"\n{len(problems)} mismatch(es)")
        return 1
    print(f"  OK: all {len(want)} frame-type IDs agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
