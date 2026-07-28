#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression tests for sptm-decode.py and the checked-in SPTM tables.

None of this project can be tested on hardware yet, so the tables and the
decoder are the only parts that *can* be held to a standard. These tests
pin the facts recovered by static RE so that a bad re-extraction, or an
edit that silently renumbers a table, fails here instead of on silicon.

    ./scripts/test-sptm-decode.py
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DECODE = os.path.join(HERE, 'sptm-decode.py')
DATA = os.path.join(HERE, os.pardir, 'analysis', 'sptm')

failures = []


def run(*args):
    p = subprocess.run([sys.executable, DECODE, *args],
                       capture_output=True, text=True)
    return p.stdout + p.stderr


def check(name, got, *must_contain, absent=()):
    bad = [s for s in must_contain if s not in got]
    bad += [f"(should not contain) {s}" for s in absent if s in got]
    if bad:
        failures.append((name, bad, got))
        print(f"FAIL  {name}")
        for b in bad:
            print(f"        missing: {b}")
    else:
        print(f"ok    {name}")


# -- call-number encoding ------------------------------------------------
# The boot handoff. Target domain 0, table_id 0, index 0xf.
check("boot handoff decodes to domain 0 / table 0",
      run('--call', '0xf'),
      'call index    0xf', 'table_id      0', '0 = SPTM-rx')

# sptm_retype is the one call still carrying its symbol in the kernelcache.
check("retype call is identified by name",
      run('--call', '0x1'), '_sptm_retype')

# The two encoding invariants the firmware actually enforces.
check("bits 36..39 set is reported as fatal",
      run('--call', '0x1000000000'),
      'bits 36..39', 'must be zero')
check("target domain > 4 is reported as fatal",
      run('--call', '0x0005000000000000'),
      'exceeds the bound of 4')
check("target domain 4 is accepted (bound is <= 4, not < 4)",
      run('--call', '0x0004000000000000'),
      '4 = SPTM-rx', absent=('exceeds the bound',))

# -- domain numbering ----------------------------------------------------
check("domain 1 is the BootKC slot Linux runs in",
      run('--domain', '1'), 'BootKC-rx')
check("domain 0 is SPTM itself", run('--domain', '0'), 'SPTM-rx')
check("domain 7 is out of range", run('--domain', '7'), 'OUT OF RANGE')

# -- firmware drift: the whole reason --build exists ---------------------
# 47 of 64 shared frame-type IDs and 84 of 105 shared violation codes
# changed meaning between macOS 26.1/26.2 and 26.5. These are the canaries.
check("frame type 20 is XNU_PAGE_TABLE on 25F71",
      run('--frame-type', '20', '--build', '25F71'), 'XNU_PAGE_TABLE   ')
check("frame type 20 is a DIFFERENT type on 25C56",
      run('--frame-type', '20', '--build', '25C56'),
      'XNU_PAGE_TABLE_SHARED')
check("violation 24 differs across the two builds",
      run('--violation', '24', '--build', '25F71'),
      'VIOLATION_ILLEGAL_RETYPE_PINNED')
check("violation 24 on 25C56 is ILLEGAL_MAP",
      run('--violation', '24', '--build', '25C56'), 'VIOLATION_ILLEGAL_MAP')

# -- 26.1 vs 26.2: adjacent releases that did NOT drift ------------------
# The drift is not per-point-release. 25B78 and 25C56 are byte-identical
# in both version-specific tables. This matters because "the builds are
# close together" is otherwise tempting evidence that IDs match -- and
# between 26.2 and 26.5, which are just as close, it would be wrong.
for table in ('frame-types', 'violations'):
    a = os.path.join(DATA, f'{table}-25B78.csv')
    b = os.path.join(DATA, f'{table}-25C56.csv')
    same = open(a).read() == open(b).read()
    check(f"25B78 and 25C56 {table} tables are identical",
          'IDENTICAL' if same else 'DIFFER', 'IDENTICAL')

check("25B78 and 25F71 frame types are NOT identical",
      'IDENTICAL' if open(os.path.join(DATA, 'frame-types-25B78.csv')).read()
      == open(os.path.join(DATA, 'frame-types-25F71.csv')).read()
      else 'DIFFER', 'DIFFER')

# -- the local machine's build (Mac17,2 / M5 runs 26.1 / 25B78) ----------
# The decoder defaults to the local build precisely so a panic pasted
# from this machine is never silently read against the wrong table.
check("frame type 20 on 25B78 is XNU_PAGE_TABLE_SHARED, not XNU_PAGE_TABLE",
      run('--frame-type', '20', '--build', '25B78'),
      'XNU_PAGE_TABLE_SHARED')
check("25B78 has 64 frame types, so 64 is out of range",
      run('--frame-type', '64', '--build', '25B78'), 'not defined')
check("XNU_USER_TPRO does not exist on 25B78",
      run('VIOLATION_ILLEGAL_MAP XNU_USER_TPRO', '--build', '25B78'),
      absent=('= XNU_USER_TPRO',))
check("an unextracted build is refused rather than silently substituted",
      run('--frame-type', '20', '--build', '25A11'),
      'no tables for build 25A11')
check("default build is announced on stderr, not assumed silently",
      run('--frame-type', '20'), '[build ', 'local machine runs ')

# -- namespaces are separate --------------------------------------------
check("DART violations are their own namespace",
      run('--dart-violation', '0'), 'VIOLATION_T8110_DART_RACE')
check("DART table is append-only across builds (38 is new in 26.5)",
      run('--dart-violation', '38', '--build', '25C56'),
      'not defined on build 25C56')

# -- panic-text parsing --------------------------------------------------
PANIC = ('[SPTM Dispatch] Found illegal dispatch entry point. '
         'caller_domain: 1, entry_point: 0xfffffff0270eb2f4, '
         'dispatch_target: 0x0 VIOLATION_ILLEGAL_DISPATCH_PERMISSION')
check("panic text yields violation, code and caller domain",
      run(PANIC, '--build', '25F71'),
      'VIOLATION_ILLEGAL_DISPATCH_PERMISSION', 'code 43',
      'BootKC-rx', 'that is the slot Linux runs in')
# Same panic, the build this project actually targets: the code moves.
# This is the violation the shim is expected to hit, so getting its
# number right on 25B78 specifically is not academic.
check("the same violation is code 41 on 25B78, not 43",
      run(PANIC, '--build', '25B78'),
      'VIOLATION_ILLEGAL_DISPATCH_PERMISSION', 'code 41')
check("panic text carries an actionable hint",
      run(PANIC, '--build', '25F71'), "permission bitmask does not")
check("a violation absent from the selected build is flagged, not guessed",
      run('VIOLATION_ILLEGAL_SPTM_CALL_IN_PANIC', '--build', '25C56'),
      'NOT PRESENT in build 25C56')
check("unparseable text says so rather than inventing a decode",
      run('kernel panic: something else entirely'),
      'no recognised SPTM panic fields')

# -- state machine -------------------------------------------------------
check("state 5 is STATE_XNU", run('--state', '5'), 'STATE_XNU')
check("state 23 does not exist (23 states, 0..22)",
      run('--state', '23'), 'not defined')
check("event 2 is EVENT_CALL_SPTM", run('--event', '2'), 'EVENT_CALL_SPTM')

print()
if failures:
    print(f"{len(failures)} failed")
    sys.exit(1)
print("all passed")
