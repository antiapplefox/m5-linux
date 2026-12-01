#!/usr/bin/env python3
"""Apply the m5-linux SPTM call layer to a checked-out Linux source tree.

Idempotent. Adds:
  - arch/arm64/include/asm/sptm.h
  - arch/arm64/mm/sptm.c
  - arch/arm64/Kconfig: CONFIG_ARM64_APPLE_SPTM entry
  - arch/arm64/mm/Makefile: obj-$(CONFIG_ARM64_APPLE_SPTM) += sptm.o

Earlier versions also hooked sptm_uat_init_state()/destroy_state() into
init_new_context()/arch_exit_mmap(). Those calls were based on SPTM's GPU
(UAT) interface and are gone; see docs/xnu-crosscheck.md.

Usage:  scripts/apply-linux-sptm.py [path/to/linux]   (default: build/linux-asahi)
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "linux-sptm"
LIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "linux-asahi"

if not (LIN / "arch" / "arm64" / "mm" / "Makefile").exists():
    sys.exit(f"ERROR: Linux tree not found at {LIN}")

for relpath in ["arch/arm64/include/asm/sptm.h", "arch/arm64/mm/sptm.c"]:
    src, dst = SRC / relpath, LIN / relpath
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and dst.read_bytes() == src.read_bytes():
        print(f"unchanged: {relpath}")
    else:
        shutil.copy2(src, dst)
        print(f"installed: {relpath}")

KCONFIG_ENTRY = """
config ARM64_APPLE_SPTM
\tbool "Apple Secure Page Table Monitor (SPTM) call layer"
\tdepends on ARCH_APPLE && ARM64_16K_PAGES
\tdepends on !SHADOW_CALL_STACK
\thelp
\t  Call layer for Apple's Secure Page Table Monitor (SPTM), the
\t  firmware monitor that owns the page tables on Apple Silicon Macs
\t  running current macOS firmware (M2/M3 on macOS 26+, M4, M5).
\t
\t  This option only builds the wrappers. The arch/arm64 integration
\t  (page-table writes, ASIDs, context switch, entry path, SMP) is not
\t  done; see docs/xnu-crosscheck.md in the m5-linux repo.
\t
\t  SHADOW_CALL_STACK is excluded because SPTM is not known to preserve
\t  x18 across GENTER.
\t
\t  If unsure, say N.
"""

kconfig = LIN / "arch" / "arm64" / "Kconfig"
orig = kconfig.read_text()
# Drop any earlier entry (and the old "# m5-linux: SPTM" marker), then append
# the current one. Write only on change so re-runs don't force a rebuild.
text = orig.replace("\n\n# m5-linux: SPTM\n", "\n")
if "\nconfig ARM64_APPLE_SPTM" in text:
    start = text.index("\nconfig ARM64_APPLE_SPTM")
    end = text.find("\nconfig ", start + 1)
    text = text[:start] + ("" if end < 0 else text[end:])
text = text.rstrip("\n") + "\n" + KCONFIG_ENTRY
if text != orig:
    kconfig.write_text(text)
    print("installed: CONFIG_ARM64_APPLE_SPTM in arch/arm64/Kconfig")
else:
    print("unchanged: CONFIG_ARM64_APPLE_SPTM in arch/arm64/Kconfig")

# Undo the UAT-state hooks that earlier versions put in mmu_context.h; the
# functions they call no longer exist, so a tree patched before won't build.
mmu_ctx = LIN / "arch" / "arm64" / "include" / "asm" / "mmu_context.h"
text = mmu_ctx.read_text()
if "sptm_uat_" in text:
    for old, new in [
        ("#include <asm/sptm.h>\n", ""),
        ("\tint ret;\n\n\tatomic64_set(&mm->context.id, 0);",
         "\tatomic64_set(&mm->context.id, 0);"),
        ("\tret = sptm_uat_init_state(mm);\n\tif (ret)\n\t\treturn ret;\n\n", ""),
        ("\tsptm_uat_destroy_state(mm);\n", ""),
    ]:
        text = text.replace(old, new, 1)
    if "sptm_uat_" in text:
        sys.exit(f"ERROR: could not remove old SPTM hooks from {mmu_ctx}; "
                 "restore it with git checkout")
    mmu_ctx.write_text(text)
    print("removed: old SPTM UAT hooks from arch/arm64/include/asm/mmu_context.h")

makefile = LIN / "arch" / "arm64" / "mm" / "Makefile"
text = makefile.read_text()
if "ARM64_APPLE_SPTM" not in text:
    if not text.endswith("\n"):
        text += "\n"
    makefile.write_text(text + "obj-$(CONFIG_ARM64_APPLE_SPTM)\t+= sptm.o\n")
    print("installed: obj-$(CONFIG_ARM64_APPLE_SPTM) in arch/arm64/mm/Makefile")
else:
    print("unchanged: sptm.o already in arch/arm64/mm/Makefile")

print("\nDone. To compile-check with clang:")
print(f"  cd {LIN}")
print("  make LLVM=1 ARCH=arm64 defconfig")
print("  scripts/config -e ARM64_16K_PAGES -d SHADOW_CALL_STACK -e ARM64_APPLE_SPTM")
print("  make LLVM=1 ARCH=arm64 olddefconfig")
print("  make LLVM=1 ARCH=arm64 W=1 arch/arm64/mm/sptm.o")
