# The late-hook experiment (designed 2026-07-27)

## Why

Finding 28 proved our *entry* instruction executes inside a valid BootKC
(the entry-nop-boots / entry-brk-hangs controlled pair). But the entry
runs *before* XNU exists — nothing downstream is set up, and SPTM is not
yet initialized. Finding 21's strategy is the opposite: let XNU bring SPTM
up through its own supported path, and intercept **late**, once we are
legitimately executing in domain 1. `IOPlatformExpert::start` is that late
point — core IOKit, in the kernel proper (not a kext), reached well after
SPTM init.

This experiment moves the proven finding-25/28 patch capability from the
entry to a named late function, changing exactly one thing at a time.

## Method

`scripts/patch-bootkc-hook.py` installs a detour at a named symbol in the
**pristine, proven-bootable** kernelcache (`apple-reference-boot.kc`,
sha256 `d457335f…`, the exact KC this machine boots — findings 25/28).

Target symbol: `__ZN16IOPlatformExpert5startEP9IOService`, which resolves
to `0xfffffe000910b320` in `__TEXT_EXEC` (file offset `0x2107320`). Its
first instruction is `pacibsp` (`0xd503237f`) — a BTI landing pad the
`blr` caller depends on — so the tool KEEPS instruction 0 and hooks the
instruction at +4 (`sub sp,sp,#0x40`, reached by fall-through, no BTI
fault). Two artifacts, each 120 MB, byte-identical to the reference KC
except the hook:

| artifact | +4 becomes | trampoline | sha256 | expected on boot |
|---|---|---|---|---|
| `hook-spin-boot.kc`   | `b .` (`0x14000000`) | — | `653d5f6a…` | **hang, no macOS** — if boot wedges *here*, our code got the PC at a late, SPTM-up point (domain 1). Positive "we run late." |
| `hook-detour-boot.kc` | `b 0xc1b91d0` | cave: `nop` ; `sub sp,sp,#0x40` (displaced) ; `b 0x910b328` | `8c15efc0…` | **boots macOS normally** — proves we can intercept *and return cleanly*: the structural foundation for a real shim. |

Both pass every `check-bootkc.py` invariant (chained fixups still cover all
9 segments; the edits are in `__TEXT_EXEC`/`__TEXT_BOOT_EXEC`, pure code, so
no pointer-rebase fixup lands on a patched byte). Disassembly of both
confirms the encodings and that both branch targets resolve exactly
(hook → cave `0xc1b91d0`; return → `0x910b328` = original +8).

### The read (why the pair, not one artifact)

A transparent detour that boots normally is **indistinguishable** from an
unhooked boot — "it booted" alone does not prove the hook fired (there is
still no serial/framebuffer channel; see `docs/observability.md`). So the
two artifacts triangulate, exactly like nop/brk did at the entry:

- **`hook-spin` hangs** → control reached `IOPlatformExpert::start` and our
  instruction ran (boot diverges from the known-good reference). Proves
  *reached + fired, late*.
- **`hook-detour` boots** → control returned through our trampoline cleanly.
  Proves *intercept + clean return*.

Together they establish finding 21's foundation: we can run our own code at
a late, SPTM-up point **and** hand control back so the boot survives — the
minimum a shim needs before it can pivot to Linux.

## Run order (from 1TR, on the SPTMTest volume group only)

Precondition: recovery/DFU precautions (HANDOFF §0.4) confirmed first.
Macintosh HD is never touched — SPTMTest only.

1. `sh m5.sh install hook-detour` → boot SPTMTest. **Should reach macOS.**
   - If it does NOT boot, stop: either the hook site is wrong or the detour
     ABI is off. Reinstall `ref`, rethink — do not proceed to spin.
2. `sh m5.sh install hook-spin` → boot SPTMTest, note logo/reset timing.
3. Boot Macintosh HD, `sh m5.sh report`; compare `panicmedic` byte deltas
   and logo-hang timing against the entry-* runs.
4. `sh m5.sh install ref` to restore Apple's reference KC when done.

## Results

**hook-detour — 2026-07-27: booted macOS.** Installing the detoured KC on
SPTMTest and booting it reached macOS normally. The patch pipeline and the
hook mechanism are sound: intercept-and-return does not break the boot.

**hook-spin — 2026-07-27: Apple logo → ~5 min → reset → loop.** Not a clean
freeze and not a boot: the logo came up, progress ran for ~5 minutes, then
the machine reset and repeated. That is a boot **watchdog** timing out on a
wedged boot CPU — the signature of a spin (`b .`) catching the PC *late*,
where by contrast the entry-brk test (finding 28) froze instantly at the
logo with no progress. Recovered by booting Macintosh HD (untouched, Full
Security); no DFU needed.

**Interpretation (finding 29).** The load-bearing evidence is the three-way
controlled comparison — byte-identical KCs differing only in the instruction
at `IOPlatformExpert::start +4`:

| artifact | +4 instruction | outcome |
|---|---|---|
| `ref` (baseline) | `sub sp,sp,#0x40` | boots |
| `hook-detour` | `b cave` (runs, returns) | boots |
| `hook-spin` | `b .` (loop) | wedges ~5 min → watchdog reboot → loop |

Only the spin diverges, and it diverges exactly where we planted the loop.
`hook-detour` booting rules out the patch pipeline (same KC, same hook site,
same landing-pad handling — only return-vs-loop differs). Therefore our
instruction at `IOPlatformExpert::start` **executes**: the detour runs and
returns cleanly so the boot survives; the spin catches the PC and wedges
until the watchdog resets. This is the first evidence our code runs at a
**late, SPTM-up point in domain 1** — the counterpart to finding 28's *entry*
result, and the concrete foundation finding 21 (XNU shim) needs: intercept
late **and** hand control back.

**Corroboration from `report` (soft, not load-bearing).**
- No `.panic`/`.ips` artifact and `panicmedic-auxkc-present false`: a `b .`
  spin does not panic, it wedges — consistent. A crash would have logged.
- Boot ran through the `krnl` slot (not `fuos`): our approach installs the
  hooked KC as the normal kernel via `kmutil configure-boot`, so the kernel
  path is exactly what executed.
- `panicmedic-telemetry` leads `13 01 …`; `0x13`(=19) reads as a cumulative
  boot-failure counter (climbed across these experiments). NOT byte-diffable
  against the entry-era `0x02/0x05/0x0c` classes — those were live-read notes,
  never saved as raw strings — so this is consistent-with, not proof.
- `boot-breadcrumbs` reached a `krnl … <BOOT>` handoff, but the ring is
  cumulative across recent boots and not cleanly attributable to this run.

**Confidence.** High that the late hook executes, resting on the detour/spin
behavioral divergence at a fixed, byte-identical hook site — not on any
single artifact. Still NOT a *direct positive readout* (no serial/framebuffer
yet): the spin is inferred from watchdog-reboot behavior, the detour's firing
from "it could only have booted by passing through the trampoline." Converting
inference → proof still needs the observable channel (framebuffer, gated on
the entry `boot_args`/`x0`) or a distinguishable persistent side effect.

**Next.** (a) Give the detour a real, *observable* payload — the open problem
is a side channel from live XNU (framebuffer via `boot_args`, or a persistent
NVRAM/registry mark) so a detour boot proves it *fired*, not just that it
booted. (b) Then finding 21's one-unsolved-by-anyone piece: map the Linux
payload and hand off from the detour's domain-1 context.
