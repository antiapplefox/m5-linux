# Finding 30: TLB invalidation is native under SPTM — there is no `sptm_broadcast_tlbi`

Date: 2026-07-28. Concerns the Linux MMU port (`linux-sptm/`, `docs/linux-mmu-port-scope.md`).

## Claim

SPTM does **not** trap or mediate TLB invalidation. The OS it governs issues
native EL1 `tlbi` instructions, exactly as on any other arm64 SoC. There is no
TLBI call in SPTM's dispatch table, so the port's `sptm_broadcast_tlbi_*`
wrappers modelled a hypercall that does not exist, and the scope doc's plan to
reroute `arch/arm64/include/asm/tlbflush.h` through SPTM (~100 LoC) was wrong
work. Removed.

## Evidence

1. **XNU itself issues native `tlbi` under SPTM.** A scan of the real M5 target
   firmware — the 25B78 (macOS 26.1) t8142 BootKC at `build/bootkc` — counts the
   raw AArch64 TLBI instruction (SYS form, CRn=C8) in the executable segments:

   | segment | native `tlbi` | GENTER |
   |---|---|---|
   | `__TEXT_EXEC` | **25** | 2 |
   | `__TEXT_BOOT_EXEC` | 0 | 3 |

   The 25 decode to genuine EL1 broadcast/OS TLBI ops: 9× `VMALLE1OS`,
   9× (op1=0,C8,C1,op2=2), 3× `VMALLE1IS`, 2× `VALE1IS`, 1× `RVAE1IS`,
   1× `VAE1OS`. If SPTM required a hypercall for TLB invalidation, these
   instructions would not exist in the governed kernel's text.

2. **No TLBI call in the dispatch table.** `analysis/sptm/sptm-call-numbers.csv`
   and `sptm-subsys0-labels.csv` contain no `tlbi`/`flush`/`invalidate`/`sync`
   op in subsys 0. The only TLB-named symbols the port-scope doc ever cited —
   `issue_tlbi_by_addr` / `issue_tlbi_by_asid` — are SPTM-internal helpers, not
   dispatch entries.

3. **The coupling is a pending-TLBI obligation, not a call.**
   `analysis/sptm/violations-25B78.csv` has `VIOLATION_POSSIBLE_PENDING_TLBI`
   (id 74). SPTM's PT-mutating handlers (retype / map_page / unmap_table) can
   mark a VA/ASID as needing invalidation; the OS must then perform the native
   TLBI+DSB. Linux already does this — its `flush_tlb_*` runs after the pte
   change — so no new code is needed to satisfy the guard.

## Reproduce

```bash
python3 - <<'PY'
import struct
data=open("build/bootkc/apple-reference-boot.kc","rb").read()
# __TEXT_EXEC scan: TLBI = SYS form, top bits 0xD508_0000, CRn(15:12)=8
# (see the counting/decoding script in the finding-30 session)
PY
```

(`build/bootkc/apple-reference-boot.kc` is the pristine BootKC recovered in the
H1 session; any of the `build/bootkc/full-*.kc` gives the same counts outside
their cave.)

## Consequence for the port

- Removed `sptm_broadcast_tlbi_{all,asid,va}()` from `asm/sptm.h` and `mm/sptm.c`;
  replaced with a documentation block. `tlbflush.h` stays stock arm64.
- Scope doc corrected: the TLB-invalidation section, the `tlbflush.h` row, and
  risk #1 (TLBI cost) are updated — TLBI is not a GL2 round-trip.
- Net effect: the port got **smaller and more correct**. One of the "~100 LoC"
  work items is deleted rather than done.

## Confidence

High for "the OS issues native TLBI / there is no TLBI hypercall" (direct
instruction census of the governed kernel + absent dispatch entry). The exact
mechanics of when a PT op sets the pending-TLBI bit, and whether any SPTM call
needs a *preceding* TLBI, are not yet pinned — but that does not change the port
conclusion (Linux keeps native TLBI regardless).
