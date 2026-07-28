# Paint payload: static verification before the hardware run (2026-07-27)

The paint experiment (`scripts/patch-bootkc-paint.py` → `build/bootkc/full-paint.kc`,
sha256 `933e4e4e…`) gives finding 29 its first *direct* readout: hook
`IOPlatformExpert::start`, read the boot-console framebuffer from
`PE_state.video`, fill it white, flush, spin. A solid frozen white screen ==
our payload ran AND we found the framebuffer — converting finding 29's inference
(spin-hangs / detour-boots) into proof.

Before it touches hardware, one failure mode had to be ruled out: **a stale
framebuffer address**. `DEFAULT_FB_STRUCT = 0xFFFFFE0007DDAE40` was originally
noted as coming from a *25B78* reference KC, but the KC actually being patched
(`apple-reference-boot.kc`, and therefore `full-paint.kc`) is a *different*
build — `xnu-12377.41.6~2 / RELEASE_ARM64_T8142` (Darwin 25.1.0, the 25F71-era
KC this machine boots). `__DATA_CONST` globals move between builds, so a stale
address would have made the payload do a wild write and **hang instead of
painting** — a false negative that would have looked like "the hook didn't
fire" and poisoned the finding.

## The address is correct for this exact KC (resolved, not trusted)

`IOPlatformExpert::getConsoleInfo` (`__ZN16IOPlatformExpert14getConsoleInfoEP8PE_Video`,
`0xfffffe000910a0f4` in `full-paint.kc`) copies the `PE_Video` struct out of the
live global. Its first `adrp`/`add` pair forms the source base:

```
0xfffffe000910a0f8  adrp x8, #-0x1330000     ; x8 = 0xfffffe0007dda000
0xfffffe000910a0fc  add  x8, x8, #0xe40       ; x8 = 0xfffffe0007ddae40  = &PE_state.video
0xfffffe000910a100  ldr  q0, [x8], #8          ; struct copy of PE_Video -> caller's *info
0xfffffe000910a104  str  q0, [x1]
...  (ldp/stp quad copies of the rest, then ret)
```

So `0xfffffe0007ddae40` **is** `&PE_state.video` in this build, and the copy
starts at offset 0 = `v_baseAddr`. This matches `DEFAULT_FB_STRUCT` exactly —
the "25B78" provenance label was wrong, the value is right. The payload's field
offsets (`v_baseAddr +0`, `v_rowBytes +8`, `v_height +0x18`) match the standard
`PE_Video` LP64 layout (`v_width` at +0x10 sits between rowBytes and height).

## The built artifact bakes exactly the verified address

Decoding `full-paint.kc` back from the hook:

- `IOPlatformExpert::start +0` = `d503237f` (`pacibsp` landing pad, **kept**).
- `IOPlatformExpert::start +4` = `14c2b7ab` → branch to cave `0xfffffe000c1b91d0`.
- Cave `adrp x9`/`add #0xe40` reconstruct `fb_struct = 0xfffffe0007ddae40` — **MATCH**.
- Payload words decode to the designed sequence:
  `adrp/add` → `ldr x0,[x9,#0]` (baseAddr) → `cbz x0,spin` (null-fb guard) →
  `ldr x1,[x9,#8]` (rowBytes) → `ldr x2,[x9,#0x18]` (height) → `mul x3,x1,x2` →
  `movz x10,#0x200,lsl16` (32 MiB cap) → `cmp/b.ls/mov` clamp →
  `movn x4,#0` (white) → white fill loop (`str x4,[x0,x5]`, +8) →
  dcache flush loop (`dc cvac`, +64) → `dsb sy; isb` → `b .`.

## Safety / soundness of the payload

- **Runs in XNU's address space** (deep in IOKit registration), so `v_baseAddr`
  — a kernel virtual address XNU itself draws the boot progress into — is mapped
  and writable from the hook. This is the same framebuffer Asahi `simplefb` uses,
  i.e. the Linux early-console channel, so a pass also validates that channel.
- **Timing**: `PE_state.video` is populated very early (`PE_init_platform`,
  before IOKit) and the kernel owns the boot console through IOKit start, so the
  descriptor is live when `IOPlatformExpert::start` runs.
- **Bounded**: fill/flush both loop while index `< x3`, and `x3` is clamped to
  32 MiB, so no write can run past the framebuffer even if the struct were junk;
  the `cbz` guard covers a null `v_baseAddr` (no fb → spin, no fault).
- **Terminal by design**: the payload spins, so this KC does **not** boot macOS.
  Recovery is booting Macintosh HD (untouched, Full Security) — no DFU expected,
  same as the hook-spin run.
- All 22 `check-bootkc.py` invariants hold on `full-paint.kc`.

## The read on hardware

- **Solid frozen WHITE screen** → payload ran and the framebuffer channel works.
  First direct positive readout; upgrades finding 29 from inference to proof and
  de-risks the Linux early-console path.
- **Apple-logo hang with no white** (like the hook-spin run) → the hook fired but
  the write did not surface. Still informative: it would mean the M5 boot-console
  path is not a plain CPU-writable linear surface at this stage (DCP re-composite,
  or `v_baseAddr` not the scanout buffer) — a different, useful result, not a
  patch/pipeline failure (the address is proven correct).
- Either outcome is attributable, because the target address is no longer a
  guess.

Run order in 1TR (SPTMTest only; §0.4 recovery precautions first):
`install paint` → boot SPTMTest → observe screen → recover via Macintosh HD →
`install ref` to restore Apple's KC.
