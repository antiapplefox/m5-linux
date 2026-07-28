#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerate the enum sptm_frame_type block in asm/sptm.h from a CSV.

Frame-type IDs are firmware-version-specific and Apple inserts new types
*in the middle* of the table, so re-pinning to a different macOS build
renumbers most of the enum. Doing that by hand across 60+ entries is how
you get a silent off-by-one that SPTM will happily honour -- a stale ID is
still a valid ID, so the page just gets retyped to the wrong type with no
error path. So it is generated.

Annotations are keyed by NAME, not by ID, which is the whole point: a
type's meaning is stable across releases even when its number is not.

    ./scripts/gen-frame-types.py --build 25B78
    ./scripts/gen-frame-types.py --build 25F71 --check

--check exits non-zero if the header does not match what would be
generated, without writing anything.
"""
import argparse
import csv
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, 'analysis', 'sptm')
HEADER = os.path.join(ROOT, 'linux-sptm', 'arch', 'arm64',
                      'include', 'asm', 'sptm.h')

RELEASE = {'25B78': '26.1', '25C56': '26.2', '25F71': '26.5'}

# Per-name notes, preserved across re-pinning. Keyed by the firmware's own
# name (the CSV `name` column), not by ID.
NOTES = {
    'XNU_DEFAULT':          'generic RW page',
    'XNU_RO':               'read-only data',
    'XNU_RO_DBG_RW':        'RO normally, RW in debug',
    'XNU_PAGE_TABLE':       'general PT page',
    'XNU_ROZONE':           'read-only zone',
    'XNU_STAGE2_PAGE_TABLE': 'KVM stage-2 PT',
}

# Group headers, keyed by the name that starts each run. Each value is the
# comment body as a list of lines; the ID range is filled in at render time.
GROUPS = {
    'SPTM_UNTYPED': ["SPTM's own frames ({r}) -- not directly usable by",
                     "Linux, listed so IDs stay aligned with the firmware."],
    'XNU_DEFAULT':  ["XNU domain ({r}) -- the set Linux operates in."],
    'TXM_DEFAULT':  ["TXM domain ({r}) -- trusted execution monitor's own."],
    'SK_DEFAULT':   ["SK domain ({r})."],
}


def load(build):
    path = os.path.join(DATA, f'frame-types-{build}.csv')
    if not os.path.exists(path):
        sys.exit(f"no such table: {path}")
    rows = [(int(r['id']), r['name'])
            for r in csv.DictReader(open(path)) if r['name']]
    return sorted(rows)


def other_builds(build):
    """Names present in `build` but absent from some other checked-in build,
    so the generated header can flag them the way the old one did."""
    mine = {n for _, n in load(build)}
    notes = {}
    for b in RELEASE:
        if b == build:
            continue
        p = os.path.join(DATA, f'frame-types-{b}.csv')
        if not os.path.exists(p):
            continue
        theirs = {r['name'] for r in csv.DictReader(open(p)) if r['name']}
        for n in mine - theirs:
            notes.setdefault(n, []).append(b)
    return notes


def render(build):
    rows = load(build)
    absent = other_builds(build)
    width = max(len('SPTM_FRAME_' + n) for _, n in rows) + 1

    out = ['enum sptm_frame_type {']
    for i, (fid, name) in enumerate(rows):
        if name in GROUPS:
            if i:
                out.append('')
            hi = next((r[0] - 1 for r in rows[i + 1:] if r[1] in GROUPS),
                      rows[-1][0])
            body = [ln.format(r=f'{fid}-{hi}') for ln in GROUPS[name]]
            if len(body) == 1:
                out.append(f'\t/* {body[0]} */')
            else:
                out.append(f'\t/* {body[0]}')
                out += [f'\t * {ln}' for ln in body[1:-1]]
                out.append(f'\t * {body[-1]} */')

        note = NOTES.get(name)
        if name in absent:
            miss = ', '.join(sorted(absent[name]))
            note = (note + '; ' if note else '') + f'not in {miss}'
        line = f"\t{'SPTM_FRAME_' + name:<{width}}= {fid},"
        if note:
            line += f'\t/* {note} */'
        out.append(line)
    out.append('};')
    return '\n'.join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', required=True, choices=sorted(RELEASE))
    ap.add_argument('--check', action='store_true',
                    help="verify the header matches; write nothing")
    args = ap.parse_args()

    rows = load(args.build)
    block = render(args.build)
    text = open(HEADER).read()

    new = re.sub(r'enum sptm_frame_type \{.*?\n\};', block, text,
                 count=1, flags=re.S)
    if new == text and 'enum sptm_frame_type {' not in text:
        sys.exit("could not find enum sptm_frame_type block in the header")

    new = re.sub(r'#define SPTM_FRAME_TYPES_BUILD\s+"\w+"\s*/\*[^*]*\*/',
                 f'#define SPTM_FRAME_TYPES_BUILD "{args.build}"'
                 f'\t/* macOS {RELEASE[args.build]} */', new, count=1)
    new = re.sub(r'#define SPTM_FRAME_TYPE_COUNT\s+\d+',
                 f'#define SPTM_FRAME_TYPE_COUNT  {rows[-1][0] + 1}', new,
                 count=1)

    if args.check:
        if new != text:
            print(f"MISMATCH: header does not match frame-types-{args.build}.csv")
            print(f"  regenerate with: scripts/gen-frame-types.py --build {args.build}")
            return 1
        print(f"OK: header matches frame-types-{args.build}.csv "
              f"({len(rows)} types)")
        return 0

    open(HEADER, 'w').write(new)
    print(f"regenerated enum sptm_frame_type from frame-types-{args.build}.csv "
          f"({len(rows)} types, macOS {RELEASE[args.build]})")
    return 0


if __name__ == '__main__':
    sys.exit(main())
