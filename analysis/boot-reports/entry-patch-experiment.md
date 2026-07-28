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

**entry-brk — 2026-07-27: does not boot, hangs.** Install confirmed
(`coih` → `C24EDCA9…`). Booting SPTMTest did **not** reach macOS; the user
observed a hang on the Apple logo. No panic/`.ips` artifact materialised on
the subsequent Macintosh HD boot. `panicmedic-telemetry` byte 1 read `0x02`
(spin left `0x05`, raw brk `0x0c` — the three reset classes differ). The
`boot-breadcrumbs` ring shows the usual lpol/ibot cycles with **zero `krnl`
handoffs**, but that buffer is cumulative across recent boots and is not
cleanly attributable to this run, so it is not load-bearing here.

**Interpretation (finding 28).** The decisive fact is the controlled pair:
`entry-nop` and `entry-brk` are byte-for-byte identical except the single
entry instruction, and they diverge — nop boots, brk does not. iBoot gates on
the image hash (`coih`, set correctly for both) and does not interpret
instruction semantics, so it loads both and jumps to the entry. The only
stage that can turn those 4 bytes into different behaviour is the CPU
*executing* the entry instruction. Therefore the entry instruction executes:
nop falls through and boots; brk traps at the first kernel instruction —
before XNU's panic machinery exists — and wedges with no recoverable log.

This is the first evidence that our own instruction runs inside a valid
BootKC on M5. It is the counterpart to finding 27: a *raw* object is refused
before execution, a *structurally valid BootKC* is not. The structural gate
appears crossed.

**Confidence.** High that the entry executes, because it rests on the
controlled nop/brk divergence, not on any single artifact. NOT yet a *direct*
positive readout — there is no panic log or on-screen output, since the trap
is too early to record. Converting inference → proof needs a probe that
leaves an observable positive trace (the framebuffer channel, still gated on
the `boot_args`/`x0` pointer at entry), or a distinguishable-by-design
persistent side effect.

**Next.** (a) Corroborate cheaply with `entry-spin` (a true in-place loop, no
trap — a different failure micro-signature than brk). (b) Justified now:
begin rung 4 — pack m1n1 as a BootKC (`pack-bootkc.py`) — since the gate that
blocked it looks open. Recovering the entry `x0` (boot_args) serves both the
framebuffer readout and m1n1's own hand-off.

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
