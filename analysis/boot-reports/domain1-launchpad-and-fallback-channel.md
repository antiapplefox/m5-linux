# Research (2026-07-27 pm): the detour is a domain-1 launchpad, and the
# real Linux-handoff constraint is *where code executes*, not just the PT API

Overnight research pass while the paint hardware run waits on the user. Two
fronts: (1) reframing what the finding-21/29 late-hook detour is actually
*worth* for a Linux boot, and (2) the fallback observable channel if paint's
framebuffer write doesn't surface. The first turned up something not currently
written anywhere in the repo and it changes the plan.

---

## 1. The detour inherits domain-1 SPTM authority (grounded, one step is a hypothesis)

Two established facts, from different docs, that have not been connected:

- **Domain is region-derived.** SPTM does not let the caller assert its domain.
  It derives the caller's domain from *which loaded region the code is executing
  in*, and keeps it in its own per-CPU context, unreadable from EL1/EL2. Domain
  1 = **BootKC-rx** (the executable span of the blessed BootKC). The boot-handoff
  call `(0x0:0xf)` is gated by dispatch permission mask `0x02 = 1<<1` = "caller
  must be domain 1." (sptm-research.md §"Shim entry draft" open-Q2 / finding 13.)

- **Our detour cave executes physically inside the blessed BootKC.** The
  finding-29 hook plants a branch at `IOPlatformExpert::start +4` into a cave in
  the BootKC's own `__TEXT_BOOT_EXEC`/`__TEXT_EXEC`. That cave is *inside the
  signed image iBoot bootstrapped and SPTM blessed as BootKC-rx.*

Put together: **when our detour code runs, SPTM sees it as domain 1** — not
because we claim it, but because it is literally executing inside the domain-1
region. Finding 29 proved the cave *executes*; finding 13 says execution there
*is* domain-1 authority. So the detour should be able to issue SPTM calls
(`sptm_uat_*`, the retype/map family) that SPTM accepts as coming from XNU —
because from SPTM's view it *is* XNU.

> HYPOTHESIS (H1), testable only on hardware: a GENTER issued from the cave
> returns (is accepted) rather than taking `VIOLATION_ILLEGAL_DISPATCH_*`. The
> permission masks live in `__LATE_CONST`, which is zero on disk, so this cannot
> be settled statically — only by making a benign SPTM call from the cave and
> observing return-vs-fault. This is the natural experiment *after* paint gives
> us a readout.

### Why this reframes the Linux plan

The documented plan (sptm-research.md §"Net result: Linux must masquerade as
XNU") assumes Linux is bootstrapped **by iBoot as the OS image**, which drags in
two still-open unknowns: BootKC-packaging as a hard precondition (finding 13) and
whether iBoot preps the device-tree RO ranges for a non-XNU image (shim-draft
open-Q on the iBoot side, not answerable from SPTM's binary).

The launchpad framing sidesteps both: **bring Linux up from inside the already-
running, already-blessed XNU**, reusing XNU's domain-1 status instead of getting
iBoot to bless a new image. The detour is not just a probe — it is the blessed
entry point a masquerading Linux can be launched *from*.

### The sharp new constraint the MMU-port doc is missing

`docs/linux-mmu-port-scope.md` scopes the API translation well (`set_pte` →
`sptm_uat_map_table`, etc.) but silently assumes that *if* Linux calls the right
SPTM function it will be accepted. Finding 13 says that is not sufficient:
**acceptance depends on the PC region the GENTER fires from.** Linux code running
from ordinary RAM is *not* in BootKC-rx, so a naive `sptm_uat_*` call from Linux
text would present as the wrong domain and fault.

Two ways out, and the second is the tractable one:

- (a) Place all of Linux's PT-issuing text inside the BootKC-rx span — infeasible
  at whole-kernel scale; the span extent is fixed at iBoot bootstrap and cannot be
  grown at runtime.
- (b) **A domain-1 UAT gateway.** A small resident stub *inside the original
  BootKC-rx* (an expanded finding-29 cave) that all of Linux's PT operations
  trampoline through. SPTM derives the domain from where the *GENTER instruction*
  sits, so if the GENTER lives in the cave, SPTM sees domain 1 regardless of who
  called the stub. Linux's bulk text lives in normal `XNU_*`-typed frames and
  executes fine (SPTM enforces PT *writes* and frame *types*, not arbitrary
  execution); every `set_pte`/TLBI/retype funnels through the gateway. The
  gateway is tiny — one thin dispatcher, or one shim per `sptm_uat_*` signature.

This is the concrete synthesis of the two workstreams: the finding-29 cave
mechanism *is* the mechanism the Linux MMU port needs, scaled from "one hook" to
"a resident PT-call gateway." It still requires the full MMU port
(docs/linux-mmu-port-scope.md) — routing every Linux PT write through
`sptm_uat_*` — but it removes the iBoot/packaging unknowns from the critical path.

> HYPOTHESIS (H2), the crux, hardware/RE only: is domain-1 membership tied to the
> *original bootstrap-registered* BootKC-rx physical span (so only original-image
> caves qualify — good for the gateway), or can a runtime-mapped `XNU_*`-exec page
> also present as domain 1? Either answer is usable, but which one decides whether
> the gateway must be a pre-baked cave (like finding 29) or can be a runtime page.

---

## 2. Fallback observable channel (if paint's framebuffer write does not surface)

Ranked what actually exists on this machine (grounding: docs/observability.md):

- **UART** — unavailable. Needs a DCSD-class USB-C cable we don't have. Not a
  fallback, full stop.
- **Panic channel (NVRAM `panicmedic-telemetry` + DiagnosticReports)** — works
  today but is *failure-only*; it speaks when something faults, and is the backstop
  for the spin/violation side, not a positive "hook fired and returned" signal.
- **Framebuffer (paint)** — the best *positive* channel and the current plan;
  statically verified (see paint-payload-verification.md). On Apple Silicon the
  kernel's own boot-progress indicator is CPU-drawn into `PE_state.video.v_baseAddr`
  and DCP continuously scans that buffer out (the same reason Asahi `simplefb`
  displays without touching DCP), so direct writes should surface.

If paint fires but nothing shows (DCP re-composited over our write, or `v_baseAddr`
at `IOPlatformExpert::start` is a shadow not the live scanout buffer), the
next-best *positive, runtime-hook-fired* proofs, in order of effort:

1. **Same paint, later hook** — move the fill to a point where the kernel is
   *actively* drawing the progress bar (so the buffer is provably the live
   scanout target). Reuses the entire verified paint payload; only the hook
   symbol changes. Cheapest.
2. **sysctl-backed global mark** — have the (returning) detour bump a kernel
   global that is exposed through a `kern.*`/`machdep.*` sysctl or an IORegistry
   property, then read the altered value from userspace after a normal boot. This
   proves the hook fired *at runtime and returned* (stronger than finding-25's
   `M5L` version-string mark, which only proves the image was used, not that
   runtime code ran). Needs RE to pick a global that is sysctl-visible and
   otherwise stable. Medium effort.

NVRAM-from-the-detour is *not* viable: the NVRAM driver isn't up at
`IOPlatformExpert::start`. Don't spend time there.

Net: paint remains the right first shot; the fallback is "paint later" then "sysctl
mark" — both follow-ons, neither a blocker.

---

## 3. Prioritized plan for tomorrow

1. **User runs the paint test in 1TR** (`install paint`, SPTMTest only, §0.4
   first). White screen ⇒ finding 29 inference → proof, and the Linux
   early-console channel is validated. Everything below is gated on having *a*
   readout.
2. If paint hangs with no white, do fallback (1) "paint at a later hook" before
   concluding anything about the channel — the address is proven, so silence is a
   DCP/scanout question, not a patch question.
3. **Design the domain-1 SPTM-call probe (H1).** With a readout in hand, pick the
   most benign, ideally idempotent/read-only SPTM call and issue it from the cave;
   return-vs-fault tells us whether the detour wields domain-1 authority. This is
   the gateway idea's foundation. Choose the call carefully — a bad GENTER can
   panic; enumerate candidates from the recovered stub map first
   (sptm-research.md §"XNU SPTM stub map").
4. **Fold the gateway constraint into docs/linux-mmu-port-scope.md** — add the
   "where does the GENTER execute" section; it currently assumes API-correctness
   is sufficient, and it isn't.

Open, explicitly not settleable at the desk (need hardware or `__LATE_CONST`):
H1 (does a cave GENTER return), H2 (is domain-1 membership frozen to the
bootstrap span or open to runtime `XNU_*`-exec pages), and the per-subsystem
permission masks for the `sptm_uat_*` family.
