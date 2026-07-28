# H1 probe: does a GENTER from our domain-1 cave get dispatched? (design, 2026-07-27 pm)

Follows domain1-launchpad-and-fallback-channel.md. The launchpad idea rests on
**H1**: because SPTM derives caller domain from the execution region and our
finding-29 cave executes inside the blessed BootKC (domain 1 = BootKC-rx), a
GENTER issued *from the cave* should be accepted as an XNU/domain-1 call. This
note designs the smallest safe experiment that tests it, all of it desk-verified
against `build/bootkc/full-paint.kc` (the real T8142 KC).

## What got verified at the desk (no hardware needed for these)

- **GENTER encoding on T8142 = `0x00201420`.** Confirmed from the boot-handoff
  itself in `__TEXT_BOOT_EXEC` of the real KC:
  `msr vbar_el1,x9 ; isb ; movk x16,#0,lsl48/32/16 ; movk x16,#0xf,lsl0 ; .word 0x00201420`
  at `0xfffffe000c1b4078..90`. So a raw `mov x16,#N; .word 0x00201420` reaches
  SPTM's resident `GXF_ENTER` handler exactly as XNU's own boot call does. (The
  low `0x00201420` count elsewhere in this BootKC is a non-issue — we issue a raw
  GENTER, we do not call XNU's runtime stubs.)
- **Safe call chosen: `(0x9,0x0) _sptm_cputrace_is_mode_supported`, packed
  `0x900000000`** (from `analysis/sptm/sptm-call-numbers.csv`, fully named). It is
  a pure predicate: arg = mode (x0), returns a bool in x0, **writes no memory and
  mutates no SPTM state** — the safest of all 148 known calls. Set `x0=0`; even a
  garbage mode just returns false.
- **Skipping XNU's pre/post hooks is safe for this call.** The pre-hook only
  (a) counts call depth and (b) spins if `currentg != 0` (re-entrancy guard); the
  post-hook only drains deferred work (TLB shootdowns / IPIs). At
  `IOPlatformExpert::start` we are at EL1 with `currentg == 0` (not inside GL2), so
  the guard would not trip, and a read-only query generates no deferred work.
  Skipping *both* leaves the depth counter balanced. SPTM's handler dispatches on
  x16 regardless of the hooks (the boot path proves a hook-less raw GENTER works).

## The one correctness trap: preserve volatile registers

The hook site is `IOPlatformExpert::start +4` (landing pad `pacibsp` kept at +0).
The function is `start(this, provider)` — **`x0`=this, `x1`=provider must survive**.
GENTER/SPTM may clobber `x0–x17`. So the cave payload must save/restore the
volatile set around the GENTER, or the detour returns with a trashed `this` and
boot breaks — a false negative indistinguishable from a real refusal.

Cave payload shape (all in the BootKC-rx cave, so the GENTER fires from domain 1):

```asm
    ; sp here is the caller's sp (we run BEFORE the function's own sub sp,#0x40)
    stp x0, x1,  [sp, #-0xa0]!       ; save x0..x17 + x30 (10 pairs = 0xa0)
    stp x2, x3,  [sp, #0x10]
    stp x4, x5,  [sp, #0x20]
    stp x6, x7,  [sp, #0x30]
    stp x8, x9,  [sp, #0x40]
    stp x10,x11, [sp, #0x50]
    stp x12,x13, [sp, #0x60]
    stp x14,x15, [sp, #0x70]
    stp x16,x17, [sp, #0x80]
    str x30,     [sp, #0x90]
    movz x0,  #0                     ; mode arg = 0
    movz x16, #0x9, lsl #32          ; x16 = 0x900000000  (0xd2c00130)
    .word 0x00201420                 ; GENTER -> SPTM; returns here if accepted
    ldp x2, x3,  [sp, #0x10]         ; restore (x0/x1 restored last)
    ...
    ldr x30,     [sp, #0x90]
    ldp x0, x1,  [sp], #0xa0
    sub sp, sp, #0x40                ; displaced original instr (start+4)
    b   <start+8>                    ; return into the hooked function
```

(x19–x28 are callee-saved; SPTM-as-callee should preserve them, but saving them
too is cheap insurance if the build proves otherwise.)

## Readout — needs NO framebuffer; reuses finding-29 triangulation

Build it as a controlled pair against the proven `hook-detour` baseline
(byte-identical KC except the cave contents):

| artifact | cave does | boots? ⇒ reading |
|---|---|---|
| `hook-detour` (finding 29) | displaced instr + return | boots (baseline) |
| `hook-genter` (this probe) | save regs; GENTER `(0x9,0x0)`; restore; return | **boots ⇒ the raw GENTER was dispatched and returned** — a violation would panic, so surviving == accepted. Support for H1. |
| " | " | **panics/hangs where detour booted ⇒ the GENTER faulted.** Boot Macintosh HD, decode with `scripts/sptm-decode.py`:  `ILLEGAL_DISPATCH_PERMISSION/_DOMAIN` → cave not seen as authorized domain (H1 false); `ILLEGAL_DISPATCH` → bad call number (retry); other → informative. |

Because a rejected GENTER raises an SPTM violation (→ recoverable panic artifact)
and an accepted one returns cleanly, boot-survival alone separates the two — the
same "failure carries the information" method as findings 28/29, no observable
channel required. If paint is already working, it can additionally paint on the
post-GENTER path to make the positive case a direct readout too.

## Scope caveat (what a pass does and does not prove)

`cputrace` calls *may* be permitted from more than domain 1, so a clean return
proves "the cave can issue an accepted GENTER" (GENTER-from-cave dispatches) —
strong support for the launchpad mechanism, but not by itself proof of
*domain-1-specifically-gated* authority. That sharper claim (**H1b**) needs a call
known to be domain-1-gated (the `retype`/`uat` family). Those mutate state, so
H1b needs a reversible/idempotent design (e.g. retype a frame we own to its
current type, if SPTM permits same-type retype) — deferred until H1a returns and
we have a readout to design against.

## Build note

BUILT + desk-verified (2026-07-28). Emitter is `scripts/patch-bootkc-genter.py`
(reuses the `patch-bootkc-paint`/`hook` Mach-O parse + cave finder; new `stp`/
`ldp`/`movz_hw`/`movk_hw`/`str_off`/`ldr_off`/`b_to` encoders). Verification chain:

1. **Assembler round-trip** — `build_trampoline()` output disassembled back to the
   exact 25-instruction sequence above; frame balanced (pre-index −0xa0 / post-index
   +0xa0), exactly one GENTER, displaced replayed immediately before the branch,
   branch-back lands on `start+8`.
2. **Pristine recovered by inversion** — reconstructed the pristine KC from
   `full-hook-detour.kc` by undoing its two edits (restore `start+4`=`d10103ff`,
   zero the 3 cave words); the result hashes to `d457335f55a71ac0…`, the known
   pristine sha — a byte-exact confirmation of the detour transform. Saved as
   `build/bootkc/apple-reference-boot.kc`.
3. **Built + checked** — `full-hook-genter.kc` (sha `949170dd…`) passes all 30
   `check-bootkc.py` invariants.
4. **Controlled pair proven** — `full-hook-genter.kc` is byte-identical to the
   proven-booting `full-hook-detour.kc` **except inside the cave** (`0x51b51d0..
   0x51b5234`); the hook site `start+4` matches to the byte (both branch to the
   same cave), so any hardware divergence is attributable solely to the GENTER.
5. **On-disk cave** disassembles straight off the 121 MB artifact to the design.

Note the one encoding correction found during the build: `movz x16,#0x9,lsl#32`
is `0xd2c00130` (hw=2), not `0xd2a00130` (hw=1 = lsl#16) — the tool emits the
correct word. Ready to run as the controlled pair vs `hook-detour`; gated on the
user wanting to run it (still prefer to have paint's readout first, but H1 needs
no framebuffer — boot-survival alone separates accepted from faulted).
