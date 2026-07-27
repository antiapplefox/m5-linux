# The entry-patch experiment (designed 2026-07-27)

## Why

Finding 27: a *raw* 4-byte object at `0xfffffe0007004000` is refused before
its first instruction retires — `brk` and `spin` gave the identical boot
loop with **no panic artifact**. Finding 25: a *structurally valid* BootKC
(the real kernelcache, patched only in an inert string) boots to userspace.

Those two differ in many ways at once. This experiment changes exactly one
thing relative to finding 27 — the container — while keeping the payload a
single instruction, so the panic channel gives a clean read.

## Method

`scripts/patch-bootkc-entry.py` overwrites the first instruction the CPU
executes — `LC_UNIXTHREAD` pc, which lands at the base of `__TEXT_BOOT_EXEC`
(`vmaddr 0xfffffe000c1b4000`, file offset `0x51b0000`) — with a 4-byte probe.
Same size, every other byte untouched, exactly like `patch-version-string.py`.
Built from the pristine `apple-reference-boot.kc` (sha256 `d457335f…`, the
exact kernelcache `docs/bootkc-packaging.md` measured and that this machine
boots). Apple's original entry byte there is `0xd503245f` = `bti c` — a real
indirect-branch landing pad.

All three outputs pass every `check-bootkc.py` invariant.

| artifact | entry now | sha256 | expected on boot |
|---|---|---|---|
| `entry-nop-boot.kc`  | `nop` (`0xd503201f`)  | `3dc29fa2…` | **boots macOS normally** — control: proves the patch is inert and the KC still valid |
| `entry-brk-boot.kc`  | `brk #0` (`0xd4200000`) | `dbf07133…` | **panic artifact** — if it appears (raw brk gave none), our instruction executed → structure was the gate |
| `entry-spin-boot.kc` | `b .` (`0x14000000`)  | `720f0c67…` | **hang, no panic** — positive "our code has the PC and loops", now from a valid container |

## Run order (from 1TR, on the SPTMTest volume group only)

1. `sh m5.sh install entry-nop`  → boot SPTMTest. Should reach macOS.
   - If it does *not* boot, stop: the patch pipeline broke something and the
     brk/spin reads would be uninterpretable. Reinstall `ref` and rethink.
2. `sh m5.sh install entry-brk`  → boot SPTMTest, note logo/reset timing.
3. boot Macintosh HD, `sh m5.sh report`, look for a `.panic`/`.ips` artifact
   and the `panicmedic-telemetry` delta.
4. (optional) `sh m5.sh install entry-spin` for the hang signal.
5. `sh m5.sh install ref` to restore Apple's reference KC when done.

## Results

**entry-nop — 2026-07-27: reached macOS.** Install confirmed (`coih`
`48FEA9EC…` → `323B8DAE…`, the entry-nop KC's hash), no panic artifact, and
booting SPTMTest brought up macOS normally. The control holds: patching the
entry instruction and reinstalling does **not** break the boot, so
`brk`/`spin` differences are the instruction, not the pipeline. It also shows
replacing Apple's `bti c` landing pad with a plain `nop` raised no
Branch-Target fault at this stage — so a later `brk` fault is the `brk`, not
BTI enforcement.

**entry-brk — pending.**

## Reading

- **entry-nop boots + entry-brk panics** → decisive. A valid BootKC executes
  our instruction where a raw blob did not. The path forward is BootKC-
  wrapping (`pack-bootkc.py`), not raw objects. Recover the framebuffer base
  next by reading `boot_args` at a (now reachable) entry.
- **entry-nop boots but entry-brk loops with no panic** → the gate is *more*
  than BootKC shape (signing / Gate 2 Permissive Security / a nested XNU the
  monitor demands). Escalate to the signing gate.
- **entry-nop does not boot** → the patch or install path is at fault, not
  the hypothesis. Debug that first.
