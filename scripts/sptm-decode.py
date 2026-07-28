#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Decode SPTM panics, violation codes and packed call numbers.

The first time anything from this project runs on real silicon, the most
likely outcome is an SPTM panic: a violation name, a couple of hex
numbers, and no context. This turns that into English.

    $ ./scripts/sptm-decode.py --call 0x1
    $ ./scripts/sptm-decode.py --violation 43
    $ ./scripts/sptm-decode.py --frame-type 20
    $ ./scripts/sptm-decode.py 'SPTM: [SPTM Dispatch] Found illegal dispatch
      entry point. caller_domain: 1, entry_point: 0xfffffff027, ...'

A WARNING ABOUT FIRMWARE VERSIONS
---------------------------------
Violation codes and frame-type IDs are *not* stable across macOS
releases, and the drift is mid-table rather than append-only. Between
26.1/26.2 and 26.5 (25F71), 84 of 105 shared violation codes and 47 of
64 shared frame-type IDs changed meaning. Decoding a panic against the
wrong firmware does not fail loudly -- it prints a different, entirely
plausible name.

The drift is *not* per point release: 25B78 (26.1) and 25C56 (26.2) are
byte-identical in both tables, so "the versions are adjacent" is not
evidence that the numbering matches.

So: --build must match the firmware the machine actually panicked on.
By default this script asks the *local* machine (`sw_vers
-buildVersion`) and uses its build if tables for it are checked in,
which is the right answer for a panic pasted from this machine and the
wrong one for a panic pasted from someone else's. It says which build it
picked and why on stderr. Pass --build explicitly for anything else.

Domains and the state/event tables are stable across both SoCs and the
releases sampled so far, so those decode the same either way.
"""
import argparse
import csv
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, os.pardir, 'analysis', 'sptm')

# Used when the local build has no checked-in tables, and for the tables
# that carry no version risk.
PINNED_BUILD = '25F71'

# Fields that carry no firmware-version risk, so they load from the
# pinned build regardless of --build.
STABLE = ('domains-%s.csv' % PINNED_BUILD,
          'dispatch-states-%s.csv' % PINNED_BUILD)


def have_tables(build):
    return os.path.exists(os.path.join(DATA, f'frame-types-{build}.csv'))


def local_build():
    """This machine's macOS build, or None if it can't be determined."""
    if sys.platform != 'darwin':
        return None
    try:
        out = subprocess.run(['sw_vers', '-buildVersion'],
                             capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    b = out.stdout.strip()
    return b if out.returncode == 0 and re.fullmatch(r'\w{4,8}', b) else None


def choose_build():
    """Returns (build, why). Prefers the local machine's own firmware."""
    b = local_build()
    if b and have_tables(b):
        return b, f"local machine runs {b}"
    if b:
        return PINNED_BUILD, (f"local machine runs {b}, which has no tables "
                              f"in analysis/sptm -- falling back to "
                              f"{PINNED_BUILD}. If the panic came from this "
                              f"machine the names below may be WRONG; extract "
                              f"{b} with analysis/sptm/extract-sptm.sh")
    return PINNED_BUILD, f"could not read local build; using {PINNED_BUILD}"


def _read(name, required=True):
    path = os.path.join(DATA, name)
    if not os.path.exists(path):
        if required:
            raise SystemExit(f"missing data file: {path}")
        return []
    with open(path) as f:
        return list(csv.DictReader(f))


class Tables:
    def __init__(self, build):
        self.build = build
        self.frames = {int(r['id']): r['name']
                       for r in _read(f'frame-types-{build}.csv')}
        self.violations, self.dart = {}, {}
        for r in _read(f'violations-{build}.csv'):
            tgt = self.dart if r['namespace'] == 'dart' else self.violations
            if r['name']:
                tgt[int(r['code'])] = r['name']
        self.domains, self.domain_note = {}, {}
        for r in _read(STABLE[0]):
            self.domains[int(r['domain'])] = r['region']
            self.domain_note[int(r['domain'])] = r['note']
        self.states, self.events = {}, {}
        for r in _read(STABLE[1]):
            (self.states if r['kind'] == 'state' else self.events)[
                int(r['id'])] = r['name']
        self.calls = {}
        for r in _read('sptm-call-numbers.csv', required=False):
            try:
                self.calls[int(r['packed'], 16)] = r['known_name'] or ''
            except (ValueError, KeyError):
                pass

    def domain(self, d):
        if d in self.domains:
            region = self.domains[d] or '(unnamed)'
            note = self.domain_note.get(d) or ''
            return f"{d} = {region}" + (f"  [{note}]" if note else "")
        if d == 5:
            return "5 = <no domain>  [poison, written on SPTM fault paths]"
        return f"{d} = OUT OF RANGE (valid domains are 0..4)"


# ---------------------------------------------------------------- call

def decode_call(t, v):
    """Decode a packed SPTM call number (the value SPTM reads from x16)."""
    idx = v & 0xffffffff
    table_id = (v >> 32) & 0xf
    zero = (v >> 36) & 0xf
    unknown = (v >> 40) & 0xff
    target = (v >> 48) & 0xff
    high = v >> 56

    out = [f"call number {v:#018x}",
           f"  call index    {idx:#x} ({idx})",
           f"  table_id      {table_id}",
           f"  target domain {t.domain(target)}"]
    if unknown:
        out.append(f"  bits 40..47   {unknown:#x}  (role not yet characterised)")
    if high:
        out.append(f"  bits 56..63   {high:#x}  (not validated by the dispatcher)")

    problems = []
    if zero:
        problems.append(f"bits 36..39 are {zero:#x}, must be zero "
                        "-- SPTM panics on this before dispatching")
    if target > 4:
        problems.append(f"target domain {target} exceeds the bound of 4 "
                        "-- SPTM panics on this")
    if table_id > 15:
        problems.append(f"table_id {table_id} exceeds the bound of 15")

    known = t.calls.get(v)
    if known:
        out.append(f"  identified as {known}")
    elif v in t.calls:
        out.append("  seen in the XNU stub table, but unnamed")

    out.append(f"  -> dispatch_table[{target}][{table_id}], "
               f"permission bit for the *caller's* domain must be set")
    if target == 0 and table_id == 0:
        out.append("     (SPTM registered this table at bootstrap with "
                   "permissions 0x02 = callable from domain 1 / BootKC only)")
    for p in problems:
        out.append(f"  !! {p}")
    return out


# ----------------------------------------------------------- panic text

# Diagnostics recovered from SPTM's own format strings.
PANIC_PATTERNS = [
    (re.compile(r'caller_domain:\s*(\d+)', re.I), 'caller_domain'),
    (re.compile(r'entry_point:\s*(0x[0-9a-f]+)', re.I), 'entry_point'),
    (re.compile(r'dispatch_target:\s*(0x[0-9a-f]+)', re.I), 'dispatch_target'),
    (re.compile(r'current_state:\s*(\w+)', re.I), 'current_state'),
    (re.compile(r'event_type:\s*(\w+)', re.I), 'event_type'),
    (re.compile(r'\b(VIOLATION_[A-Z0-9_]+)\b'), 'violation_name'),
]


def decode_text(t, text):
    out = []
    found = {}
    for rx, key in PANIC_PATTERNS:
        m = rx.search(text)
        if m:
            found[key] = m.group(1)

    if not found:
        return ["no recognised SPTM panic fields in that text",
                "(try --call / --violation / --frame-type for a bare number)"]

    if 'violation_name' in found:
        name = found['violation_name']
        code = next((c for c, n in t.violations.items() if n == name), None)
        ns = 'violation'
        if code is None:
            code = next((c for c, n in t.dart.items() if n == name), None)
            ns = 'dart'
        out.append(f"{'violation':15s}{name}")
        if code is not None:
            out.append(f"               code {code} in the {ns} namespace "
                       f"on build {t.build}")
        else:
            out.append(f"               NOT PRESENT in build {t.build} -- "
                       "this panic came from different firmware")
        out.extend(explain_violation_name(name))

    if 'caller_domain' in found:
        d = int(found['caller_domain'])
        out.append(f"{'caller domain':15s}{t.domain(d)}")
        if d == 1:
            out.append("               that is the slot Linux runs in")
    for key in ('entry_point', 'dispatch_target'):
        if key in found:
            out.append(f"{key:15s}{found[key]}")
    for key, table in (('current_state', t.states), ('event_type', t.events)):
        if key in found:
            v = found[key]
            out.append(f"{key:15s}{v}")
            if v not in table.values():
                out.append(f"               (not a known {key} name on "
                           f"build {t.build})")
    return out


HINTS = {
    'VIOLATION_ILLEGAL_DISPATCH_PERMISSION':
        "The target dispatch cell exists, but its permission bitmask does not\n"
        "have the caller's domain bit set. Check that the caller really is\n"
        "domain 1 (BootKC) and that the call targets a table registered for it.",
    'VIOLATION_ILLEGAL_DISPATCH_TABLE':
        "No handler is installed in dispatch_table[target_domain][table_id].\n"
        "Either the target domain in bits 48..55 is wrong, or the table_id in\n"
        "bits 32..35 is one SPTM never registered.",
    'VIOLATION_ILLEGAL_DISPATCH_DOMAIN':
        "The caller is not in a domain permitted to make this call at all.\n"
        "For the shim this most likely means the image was not loaded into the\n"
        "BootKC-rx region, so SPTM does not consider it domain 1.",
    'VIOLATION_ILLEGAL_DISPATCH_ENTRY_POINT':
        "The PAC-signed entry pointer failed validation, or fell outside the\n"
        "caller domain's own text region. Registration range-checks the entry\n"
        "against the region named by the domain table.",
    'VIOLATION_ILLEGAL_SPTM_CALL_IN_PANIC':
        "An SPTM call was made while already in a panic state. Look for an\n"
        "earlier, real violation -- this one is a consequence, not the cause.",
    'VIOLATION_ILLEGAL_RETYPE':
        "sptm_retype rejected the source->destination type transition. The\n"
        "most common cause in this project is frame-type ID drift: the IDs are\n"
        "pinned to one firmware build. Re-check with the right --build.",
    'VIOLATION_INVALID_TYPE':
        "A frame-type ID was out of range (valid IDs are 0..65 on 25F71).\n"
        "Again, most likely firmware drift in the pinned enum.",
}


def explain_violation_name(name):
    hint = HINTS.get(name)
    return ["", *("               " + ln for ln in hint.splitlines())] if hint else []


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(
        description="Decode SPTM panics, violation codes and call numbers.",
        epilog="Violation and frame-type IDs are firmware-specific; pass "
               "--build to match the machine that panicked.")
    ap.add_argument('text', nargs='*', help="raw panic text to parse")
    ap.add_argument('--build', default=None,
                    help="firmware build for version-specific tables "
                         "(default: this machine's own build if its tables "
                         "are checked in, else " + PINNED_BUILD)
    ap.add_argument('--call', help="decode a packed call number (hex or dec)")
    ap.add_argument('--violation', help="decode a general violation code")
    ap.add_argument('--dart-violation', help="decode a T8110 DART violation code")
    ap.add_argument('--frame-type', help="decode a frame-type ID")
    ap.add_argument('--domain', help="decode a domain number")
    ap.add_argument('--state', help="decode a domain-state ID")
    ap.add_argument('--event', help="decode a domain-event ID")
    args = ap.parse_args()

    if args.build:
        if not have_tables(args.build):
            raise SystemExit(f"no tables for build {args.build} in {DATA}; "
                             f"extract them with analysis/sptm/extract-sptm.sh")
        build = args.build
    else:
        build, why = choose_build()
        print(f"[build {build}: {why}]", file=sys.stderr)

    t = Tables(build)
    num = lambda s: int(s, 0)
    lines = []

    if args.call is not None:
        lines += decode_call(t, num(args.call))
    for opt, table, label in (
            (args.violation, t.violations, 'violation'),
            (args.dart_violation, t.dart, 'DART violation'),
            (args.frame_type, t.frames, 'frame type'),
            (args.state, t.states, 'state'),
            (args.event, t.events, 'event')):
        if opt is None:
            continue
        v = num(opt)
        name = table.get(v)
        if name:
            lines.append(f"{label} {v} = {name}   [build {t.build}]")
            lines += explain_violation_name(name)
        else:
            lines.append(f"{label} {v} is not defined on build {t.build} "
                         f"(defined range 0..{max(table) if table else '?'})")
    if args.domain is not None:
        lines.append("domain " + t.domain(num(args.domain)))
    if args.text:
        lines += decode_text(t, ' '.join(args.text))

    if not lines:
        ap.print_help()
        return 2
    print('\n'.join(lines))
    return 0


if __name__ == '__main__':
    sys.exit(main())
