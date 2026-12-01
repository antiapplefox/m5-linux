# Cross-check: the SPTM interface, pinned against Apple's own code

This note checks the Linux scaffold (`linux-sptm/`) and the subsystem-0 labels
(`analysis/sptm/sptm-subsys0-labels.csv`) against two things the earlier work
didn't use:

1. **Apple's published XNU source.** Release `xnu-12377.121.6` (macOS 26.5)
   contains the complete SPTM-era pmap: `osfmk/arm64/sptm/pmap/pmap.c`,
   `arm_init_sptm.c` and `start_sptm.s`. Every call XNU makes into SPTM is in
   there, by name, with its arguments and the context it runs in.
2. **The 26.5 (25F71) release kernelcaches** for T8132 (M4, `mac16g`) and
   T8142 (M5, `mac17g`). These link those source-level calls to dispatch IDs
   and constant values.

Frame-type values come from a third source: the name table inside
`sptm.t8132/t8142.release` itself.

The result: nearly every open question in `linux-mmu-port-scope.md` has an
answer. Several of the scaffold's wrappers were calling the wrong SPTM
functions, though. Scripts and data are in `analysis/xnu-crosscheck/`.

## What was wrong in the scaffold

| Item | Scaffold | Actual | Evidence |
|---|---|---|---|
| Address-space model | Per-mm "UAT state object" in a 16 KB page, passed in x0 | **None for CPU page tables.** SPTM keys every operation on the *PA of the root table* (`pmap->ttep`). The state-object handlers belong to SPTM's GPU (UAT) interface | Every `sptm_map_*`/`unmap_*`/`update_*`/`switch_root` call in `pmap.c` takes `pmap->ttep` first. The kernelcache loads it from `pmap+8` at every call site |
| `sptm_retype` arguments | x1 = new, x2 = old | **x1 = current type, x2 = new type**, x3 = packed params | Source prototype; `retype(pa, 0x0b, 0x1d)` etc. at call sites |
| Frame-type values | `XNU_DEFAULT = 0`, `PAGE_TABLE = 5`, … | `XNU_DEFAULT = 0x0b`, `XNU_PAGE_TABLE = 0x14`, `XNU_USER_ROOT_TABLE = 0x12`, … (66 types, see `frame-types.csv`) | SPTM name table; 14 of the values checked against XNU call sites |
| `sptm_set_pte` | ID `0x15` | `0x15` is `sptm_update_disjoint_multipage`. A single leaf install is **`sptm_map_page` = `0x02`** | Callers + arg shapes |
| `sptm_uat_map_table` | ID `0x02`, args (state, parent_pte, child, level) | `0x02` is `sptm_map_page`. **`sptm_map_table` = `0x03`**, args (root, va, level, table_pa \| 3) | Callers `pmap_expand`, commpage |
| `sptm_uat_unmap_table` | ID `0x2b` | `0x2b` is `sptm_condemn_leaf_table`. **`sptm_unmap_table` = `0x04`**, args (root, va, level) | `pmap_tte_remove` |
| `sptm_uat_get_root_table_paddr` | ID `0x1e` | No such call for CPU tables. `0x1e` takes (buffer PA, count ≤ 32) from code that isn't in the public source | Call-site args |
| `sptm_register_cpu` | ID `0x12` | **`0x12` is `sptm_register_xnu_exc_return`**: the scaffold would register a CPU number as the exception-return handler. `sptm_register_cpu` = `0x0e` | Sole caller `ml_parse_cpu_topology`; `0x12` is the first SPTM call in `arm_init` |
| `sptm_switch_root` | (state, new_root, asid); "needs a GL2 trampoline, not callable from EL1" | (root, flag_mask, flags). Called from XNU's ordinary context-switch code; the ASID is bound when the root is created | Tail call from `pmap_switch_internal` with `(root, 0, 0)` |
| TLB maintenance | Three `sptm_broadcast_tlbi_*` stubs, IDs unknown | **No such SPTM call for the host.** XNU keeps issuing TLBI itself (`flush_mmu_tlb_region_asid_async`). SPTM also invalidates after updates unless passed `SPTM_UPDATE_DEFER_TLBI`. The only TLB-related stub (`0x19`) belongs to the guest/hypervisor family | `pmap.c`. `0x19`'s caller is `pmap_stage1_tlb_op_internal` (not in the public source), and the SPTM image has a matching `GUEST_INVALID_S1_TLB_OP` error |
| Boot handoff `0x0f` | "OS ready" ack, called late, from a secondary-start-like path | `FIXUPS_COMPLETE`: the **first** SPTM call, from the entry code, right after `msr VBAR_EL1`. SPTM then locks VBAR and retypes kernel text to `SPTM_XNU_CODE` | `start_sptm.s`; same 4-instruction sequence in the kernelcache |
| Raw call | 4 args; no preemption handling | Up to 8 args (x0–x7). XNU disables preemption around every call | XNU stub pre/post hooks |

Some of the scaffold's notes hold up: `0x01` = retype, `0x05` = update_region,
`0x09` = configure_shared_region, `0x0d` = switch_root (the ID, not the
arguments), and the `0x0f` value.

## How XNU actually drives SPTM

- **Address spaces.** A user root table is a page retyped
  `XNU_DEFAULT → XNU_USER_ROOT_TABLE`. The retype params carry the geometry,
  root flags and the **ASID**, which is fixed for the root's lifetime. The
  *kernel* root table is built by SPTM and handed over in the boot args
  (`libsptm_state.root_table_paddr`).
- **Tables.** A new table page is retyped `XNU_DEFAULT → XNU_PAGE_TABLE` with
  params = its level. It is then linked with
  `sptm_map_table(root, va, parent_level, pa | 3)`. Teardown is
  `sptm_unmap_table`, then a retype back to `XNU_DEFAULT`.
- **Leaves.** `sptm_map_page(root, va, pte, flags)` installs one PTE.
  `sptm_update_region` rewrites a run of PTEs from a template array (by PA).
  `sptm_unmap_region` removes a run. Old PTEs come back through a per-CPU
  output page (`SPTMArgs->sptm_prev_ptes + PAGE_SIZE * sptm_cpu_id`).
- **TLB.** The kernel issues TLBI as usual. SPTM's own invalidation can be
  deferred per call.
- **Calls.** `mov x16, #id; genter`, with arguments in x0–x7 and the result in
  x0. Preemption is disabled around the call. Callee-saved registers are
  preserved (XNU's stubs save nothing but x29/x30, so this is implied).
- **CPUs.** The boot CPU calls `sptm_register_cpu(phys_id)` for *every* CPU
  while parsing the topology. Secondaries then arrive at the kernel entry
  point with a non-cold reason code in x0, and XNU finds their data by
  `MPIDR & 0xffff`.
- **Entry.** SPTM jumps to the kernel's entry point with **the MMU already on**
  and only the boot-exec segment mapped RX. On a cold boot x0 =
  `SPTM_CPU_BOOT_COLD` (0), x1 = iBoot boot args and x2 = SPTM boot args.
  Panics from SPTM/TXM arrive at the same entry point with x0 =
  `SPTM_CPU_PANIC` (4).

## Pinned values

All of these are in `linux-sptm/arch/arm64/include/asm/sptm.h`, each marked
with its evidence:

- **Dispatch IDs** for the 22 calls a host kernel needs. Every one is
  identical on M4 and M5 (`subsys0-ids.csv` has all 50 subsystem-0 slots).
- **All 66 frame types.**
- **Update options:** `SW_WIRED=0x1`, `PERMS_AND_WAS_WRITABLE=0x2`, `NG=0x4`,
  `AF=0x8`, `DEFER_TLBI=0x100`, `ALLOW_PERMISSION_UPGRADE=0x800`. These were
  solved from call sites: `0x2`, `0x1`, `0x4`, `0x10a`, `0x80a`.
- **Retype params layout:** level/geometry in bits 7:0, root flags in 23:16,
  ASID in 47:32.
- **Other constants:** `SPTM_MAP_PAGE_NO_OUTPUT=1`, `ROOT_PT_FLAG_JOP=0x2`,
  `ROOT_PT_FLAG_NO_TAG_FAULT=0x40`, `GEOMETRY_16K=0` / `4K=1`, and table
  descriptor = `pa | 3`.

## New blockers this exposes

These come from reading XNU's boot path. None of them is in
`linux-mmu-port-scope.md`.

1. **Kernel text is frozen at the first SPTM call.** After `FIXUPS_COMPLETE`,
   SPTM retypes the kernel's executable region to `SPTM_XNU_CODE`. XNU
   finishes its own patching (rebase/sign, `static_if`) *before* that call.
   None of the 66 frame types is one XNU can use to create new kernel-executable
   memory afterwards (inference: no such type exists, and XNU never tries).
   For Linux this means:
   - apply all alternatives on the boot CPU before the call;
   - no runtime text patching (static-key branches stay unpatched, so
     `JUMP_LABEL`-style patching is out);
   - no ftrace, kprobes or BPF JIT;
   - no loadable modules.
2. **m1n1 can't load Linux after the fact.** For the same reason, Linux's code
   has to be inside the executable region iBoot registers. Either
   `pack-bootkc.py` wraps the Linux image itself as the kernel collection, or
   m1n1 carries Linux inside its own executable segment and jumps to it before
   `FIXUPS_COMPLETE`.
3. **A new entry path.** Linux's boot protocol assumes the MMU is off and that
   Linux builds its own early page tables. Under SPTM the MMU is on, the
   kernel root table and the physical aperture (`physmap_base..end`) come from
   SPTM, and every table write goes through SPTM. `head.S` needs an
   SPTM-specific path that adopts those mappings.
4. **ASID allocation.** The ASID is bound when the root table is created, and
   the count comes from `SPTMArgs->num_asids`. Linux's arm64 allocator assigns
   ASIDs lazily at context switch with generation rollover. It would have to
   assign them per mm at creation instead, as XNU does.
5. **Secondary CPUs** come up through SPTM's entry (reason code in x0), not
   PSCI or spin tables. All CPUs must be registered on the boot CPU first.
6. **Exception-return registration.** XNU's first SPTM call in `arm_init` is
   `sptm_register_xnu_exc_return(handler)`. What SPTM requires of that handler
   is not known yet.
7. **KVM.** XNU runs guests through SPTM's guest calls (`0x18`–`0x1b`).
   Linux KVM would need the same treatment; it stays out of scope.

## Still open

- **SPTM boot-args layout.** Field names are in the source; offsets need RE
  of `arm_init`.
- **Return codes.** `SPTM_SUCCESS` = 0 and `SPTM_MAP_VALID` = 1 are pinned
  from the M5 kernelcache (`cbnz w0` before the copy-window panic;
  `cmp w0, #2; b.lo` for SUCCESS-or-MAP_VALID). `TABLE_ALREADY_PRESENT`
  and the `switch_root` result bits are not.
- **Warm, secondary and hibernate entry codes** (probably 1–3).
- **Whether SPTM preserves x8–x18.** The wrapper assumes not. x18 matters:
  the compiler used it for `current` until it was added to the clobber list.
- **Whether SPTM preserves FP/SIMD (v0-v31) and SVE/SME state.** Linux
  keeps the user's FP registers live while in the kernel, so if SPTM
  touches them, user state is corrupted silently. Not covered by the
  clobber list.
- **Everything that needs hardware.**

## Status of `linux-sptm/`

`sptm.c` and `sptm.h` are rewritten around the model above.

- **Build check:** `sptm.o` builds with no warnings under `W=1` (clang 18)
  against mainline Linux 7.4-rc5 (`19cc08c1a`), with `ARCH_APPLE`, `ARM64_16K_PAGES` and
  `!SHADOW_CALL_STACK`. `checkpatch` is clean.
- **Disassembly:** the GENTER sequence matches XNU's. The `sptm_fixups_complete`
  assembler macro emits exactly XNU's `mov x16, #0xf; genter`.
- **Not done:** this is still only the call layer. None of it is wired into
  arch/arm64, and nothing has run on hardware.

Interface facts were taken from Apple's source and binaries. No Apple code is
reproduced.
