# kmutil packager reproduced live, and the shim fork (2026-07-27)

Session goal on entry was "pack m1n1 as a BootKC" (rung 4). That path is
abandoned: the hand-forge packer cannot produce a canonical image, and
the m1n1 route is superseded by finding 21 (shim into Apple's KC) anyway.
This note records what was proven live and the decision that follows.

## 1. The hand-forge packer is a dead end (confirmed by reading its code)

`scripts/pack-bootkc.py` refuses its own output regardless of any m1n1
change. Its final gate (step 10) sorts segments by VMA and requires
`__DATA_SPTM` to fall *between* `__DATA_CONST` and `__TEXT_EXEC`
(canonical order). But `place()` appends every segment it inserts
(`__DATA_SPTM`, `__TEXT_BOOT_EXEC`, `__LINKEDIT`) at the **end** of VMA
space, past `PYLD`. So the two interior anchors can never sort into their
canonical slots. The `m1n1.ld` RODA/TEXT swap would have been necessary
but never sufficient. The script itself points at finding 21 as the exit.

Per HANDOFF §0.1, m1n1 sources are not edited by an agent, and handing
the user a patch to paste is "the same act with an extra step" and is
also declined. Finding 21 routes around m1n1 entirely, so this costs the
plan nothing.

## 2. Apple's real packager works on this machine (finding 22, reproduced)

`scripts/build-bootkc-kmutil.sh` ran clean and produced a **genuine**
BootKC via `kmutil create` + a synthetic KDK (no Apple KDK, no sudo, no
change to the running system):

- `build/bootkc/bootkc.macho` — 16,547,840 bytes
- `build/bootkc/bootkc.im4p`  — 16,548,212 bytes

`verify-kc-tags.py`: all 14 `kc*` tags match the span partition; the six
spans tile the file exactly; `kclo 0xfffffe0007004000` and
`kcep 0xfffffe0007ca8000` both correct. `check-bootkc.py`: **all 22
invariants hold** — `__DATA_SPTM` r-- at exactly `0x54000`, all-zero,
file-resident; canonical VMA order; entry inside `__TEXT_BOOT_EXEC`.

This is the artifact any shim is built into. Segment map:

| segment | vmaddr | file off | size |
|---|---|---|---|
| `__TEXT` | `0xfffffe0007004000` | 0 | `0x4000` |
| `__PRELINK_TEXT` | `0xfffffe0007008000` | 16384 | `0x11c000` |
| `__DATA_CONST` | `0xfffffe0007124000` | 1179648 | `0x174000` |
| `__DATA_SPTM` | `0xfffffe0007298000` | 2703360 | `0x54000` |
| `__TEXT_EXEC` | `0xfffffe00072ec000` | 3047424 | `0x9bc000` |
| `__TEXT_BOOT_EXEC` | `0xfffffe0007ca8000` | 13254656 | `0x8000` |
| `__PRELINK_INFO` | `0xfffffe0007cb0000` | 13287424 | `0x4000` |
| `__DATA` | `0xfffffe0007cb4000` | 13303808 | `0x268000` |
| `__LINKEDIT` | `0xfffffe0007f1c000` | 15826944 | `0xb0000` |

## 3. The KPI blocker for the shim, pinned exactly

Linking any kext fails: `kmutil create` (without `-x`) pulled a real kext
into the closure and stopped at
`'com.apple.iokit.IOHIDEventDriver' names a dependency on
'com.apple.kpi.iokit', which was not found`. Cause: the synthetic KDK's
`System.kext/PlugIns/*.kext` have no valid library executable — the
script symlinks each PlugIn's executable to the full kernel, which kmutil
does **not** accept as `com.apple.kpi.iokit`. So:

- kernel-only (`-x`) collections build (no KPI resolution needed);
- linking a shim kext needs genuine KPI library stubs.

Raw material for stubs is on the machine: `kernel.release.t8142` is
**unstripped** and exports every KPI symbol with its address
(`__ZN16IOPlatformExpert5startEP9IOService`, `_PE_halt_restart`, the full
mangled C++ set). What is *missing* is the symbol→KPI partition, which
lives only in Apple's build (xnu `.exports`) — not on disk here.

## 4. The hook point exists in the genuine KC

`IOPlatformExpert::start` resolves at **`0xfffffe0007b97320`** in
`__TEXT_EXEC` (file offset ≈ `0xb93320`) — the exact late interception
point finding 21/§3.6 names. `__TEXT_BOOT_EXEC` (the `bx` span, entry at
`kcep`) is 32 KB and mostly empty.

## 5. The fork (needs the user's call)

Both get *our* code into domain 1 after XNU brings SPTM up; both still
share finding 21's one unsolved-by-anyone piece (mapping the Linux
payload and handing off from a live XNU context).

**A. Shim kext (the "proper" finding-21 artifact).** Generate genuine KPI
stubs from the kernel's exports (needs the xnu `.exports` partition,
which is public but off-machine), build a shim kext, link it with kmutil.
Cleanest, most robust; heaviest lift; real uncertainty in the KPI-stub
Mach-O shape kmutil will accept.

**B. Binary-patch a hook into the genuine KC (leverages what we proved).**
No kexts, no KPIs. Redirect `IOPlatformExpert::start` (`0xfffffe0007b97320`)
to a trampoline in a code cave / appended payload, pivot from there. Uses
the exact patch capability findings 25/28 proved boots on this machine.
Lower ceremony, more hand-wiring (ABI at the hook, payload placement).

Recommendation: **B first** as a reachable proof that we can run code at a
late, SPTM-up point — it reuses a proven capability and dodges the KPI
rabbit hole — with A as the durable follow-on if B validates the idea.
