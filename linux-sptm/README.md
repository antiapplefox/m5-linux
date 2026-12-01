# linux-sptm — SPTM call layer for Linux

Source-of-truth files for the Linux side of the SPTM port, applied to a kernel
tree by `scripts/apply-linux-sptm.py`.

**Status:** a verified *call layer*, not yet a port. Every dispatch ID,
argument order and constant is pinned against Apple's published XNU source
plus the macOS 26.5 kernelcaches and SPTM images for M4 (T8132) and M5
(T8142). See `docs/xnu-crosscheck.md` for the evidence and for what changed
from the earlier scaffold. Nothing here has run on hardware.

## Files

| Source file | Lands in kernel tree as |
|---|---|
| `arch/arm64/include/asm/sptm.h` | `arch/arm64/include/asm/sptm.h` |
| `arch/arm64/mm/sptm.c`          | `arch/arm64/mm/sptm.c` |

The apply script also adds `CONFIG_ARM64_APPLE_SPTM` (depends on
`ARCH_APPLE && ARM64_16K_PAGES && !SHADOW_CALL_STACK`) and the Makefile line.

## What's in it

- `sptm_call()`: GENTER with up to six arguments, preemption disabled, and a
  clobber list that matches what XNU's stubs imply.
- Wrappers for `retype`, `map_page`, `map_table`, `unmap_table`,
  `unmap_region`, `update_region`, `switch_root`, `configure_root`,
  `register_cpu` and `cpu_id`.
- Page-table and user-root constructor/destructor helpers that do exactly the
  retypes XNU does.
- All 66 frame types, the `SPTM_UPDATE_*` options, root flags, the retype
  params layout and the entry reason codes.
- An assembler macro, `sptm_fixups_complete`, for the boot handshake.

## Builds

Clean with `W=1` under clang 18 against mainline 7.4-rc5. `checkpatch` is
clean too.

```
scripts/apply-linux-sptm.py path/to/linux
cd path/to/linux
make LLVM=1 ARCH=arm64 defconfig
scripts/config -e ARM64_16K_PAGES -d SHADOW_CALL_STACK -e ARM64_APPLE_SPTM
make LLVM=1 ARCH=arm64 olddefconfig
make LLVM=1 ARCH=arm64 W=1 arch/arm64/mm/sptm.o
```

## Not done

The arch/arm64 integration is not done. See `docs/xnu-crosscheck.md`,
"New blockers" and "Still open". That work includes:

- routing `set_pte*`/`p*d_populate`/`pgd_alloc` through the wrappers;
- per-mm ASIDs bound at root creation;
- an SPTM entry path that starts with the MMU on;
- SMP bring-up through SPTM;
- finishing all text patching before `FIXUPS_COMPLETE`.
