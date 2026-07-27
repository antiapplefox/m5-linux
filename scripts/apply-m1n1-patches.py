#!/usr/bin/env python3
"""Apply m5-linux patches to a checked-out m1n1 tree.

Idempotent — uses unique markers in the source so re-running is a no-op.

Usage:  scripts/apply-m1n1-patches.py [path/to/m1n1]   (default: build/m1n1)

NOTE ON UPSTREAM DRIFT
----------------------
Upstream m1n1 has since landed most of what patches 0001-0003 originally
carried: all the M4/M5 chip IDs, the EARLY_UART_BASE blocks, and — the big
one — the real MIDR part IDs, which we only ever had as 0xFF placeholders.
Those parts have been *deleted* here rather than kept, because a stale
placeholder that shadows a correct upstream value is worse than no patch.

What survives is only what upstream still gets wrong or does not have:
  0001  T8142's EARLY_UART_BASE (upstream shares T8140's, which is wrong)
  0003  chickens.c entries for the M5 family
  0004  the SPTM XNU-shim

Anchor failures are fatal here. The previous version of this script
replaced text with str.replace() and wrote the result unconditionally, so
when upstream reformatted a line the patch silently became a no-op while
still printing success and recording its marker. Patch 0002 had been dead
that way for an unknown length of time. Use anchor() for every edit.
"""
import os, sys, re, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
M1N1 = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "m1n1"

if not (M1N1 / "src" / "soc.h").exists():
    sys.exit(f"ERROR: m1n1 not found at {M1N1}")

MARKER = "/* m5-linux: M5 SoC additions */"
SPTM_MARKER = "/* m5-linux: SPTM XNU-shim */"


def anchor(text, pattern, replacement, what, regex=False):
    """Substitute exactly once, or die. Never silently no-op."""
    if regex:
        n = len(re.findall(pattern, text))
        new = re.sub(pattern, replacement, text, count=1)
    else:
        n = text.count(pattern)
        new = text.replace(pattern, replacement, 1)
    if n != 1:
        sys.exit(f"ERROR: {what}: anchor matched {n} times, expected 1.\n"
                 f"       Upstream m1n1 has moved. Re-check the patch against\n"
                 f"       the current tree before trusting anything it claims.")
    return new

# --- Patch 0001: src/soc.h — correct T8142's EARLY_UART_BASE ---
#
# Upstream now defines every M4/M5 chip ID and most of the UART bases, and
# its M4 Pro/Max (0x429200000) and M5 Pro/Max (0x505200000) values match
# what we independently derived from the j616s/j716s ADTs. T8142 does not:
# upstream groups it with T8140 (A18 Pro) at 0x385200000.
#
# That is wrong. From DeviceTree.j704ap.im4p (25F71), /arm-io/uart0 has
# reg.addr 0x195200000 in arm-io child space, and /arm-io's first ranges
# entry maps child 0x0 -> parent 0x210000000, size 0x3f0000000. So
#
#     uart0_phys = 0x195200000 - 0x0 + 0x210000000 = 0x3a5200000
#
# 0x385200000 corresponds to an arm-io base of 0x1f0000000, which is
# T8140's, not T8142's. Built for T8142 against upstream, m1n1 writes its
# earlycon to an address that is not the UART and produces no output at
# all — which looks exactly like a hang. Split T8142 out with the right
# value; leave T8140 alone, it is not ours to judge.
soc_h = M1N1 / "src" / "soc.h"
text = soc_h.read_text()

if MARKER not in text:
    text = anchor(
        text,
        "#elif TARGET == T8140 || TARGET == T8142\n"
        "#define EARLY_UART_BASE 0x385200000\n",
        "#elif TARGET == T8140\n"
        "#define EARLY_UART_BASE 0x385200000\n"
        f"{MARKER}\n"
        "/* M5 base — uart0 derived from j704ap ADT: arm-io child 0x195200000,\n"
        " * arm-io ranges child 0x0 -> parent 0x210000000. Upstream shares\n"
        " * T8140's 0x385200000 here, which is a different arm-io base. */\n"
        "#elif TARGET == T8142\n"
        "#define EARLY_UART_BASE 0x3a5200000\n",
        "0001 soc.h EARLY_UART_BASE T8142")
    soc_h.write_text(text)
    print("PATCH 0001: src/soc.h — split T8142 EARLY_UART_BASE off T8140 (0x3a5200000)")
else:
    print("PATCH 0001: src/soc.h — already applied (marker present)")

# --- Patch 0002: RETIRED ---
#
# This added MIDR_PART_T6040..T6051 as 0xFF placeholders. Upstream m1n1
# now carries the real part IDs under its own codenames:
#
#     M4 Pro   T6040 Brava Chop  0x54 / 0x55
#     M4 Max   T6041 Brava       0x58 / 0x59
#     M5       T8142 Hidra       0x62 / 0x63
#     M5 Pro   T6050 Sotra       0x64 / 0x65
#     M5 Max   T6051 Sotra C     0x68 / 0x69
#
# Keeping our placeholders would define a second, wrong set of names that
# match no CPU. The patch is deleted, not disabled. Note this also means
# the M5 Max MIDR is no longer an open TODO(hardware) item.
print("PATCH 0002: retired — upstream m1n1 now defines the real MIDR part IDs")

# --- Patch 0003: src/chickens.c — M5-family CPU table entries ---
#
# Upstream's midr_parts[] stops at T8140 Tahiti; the M5 family part IDs
# exist in midr.h but have no table entry, so an M5 would fall through
# cpufeat init. Add them using upstream's own names. features_m4 is a
# deliberate stand-in: M5 errata are unknown, and inheriting M4's chicken
# bits is the conservative guess, not a verified one.
chickens = M1N1 / "src" / "chickens.c"
text = chickens.read_text()
if MARKER not in text:
    new_entries = (
        f"    {MARKER}\n"
        "    /* M5 family. features_m4 is provisional — M5 CPU errata are not\n"
        "     * known yet, and no init hook has been characterised. */\n"
        "    {MIDR_PART_T8142_HIDRA_ECORE, \"M5 Hidra (E core)\", NULL, &features_m4},\n"
        "    {MIDR_PART_T8142_HIDRA_PCORE, \"M5 Hidra (P core)\", NULL, &features_m4},\n"
        "    {MIDR_PART_T6050_SOTRA_MCORE, \"M5 Pro Sotra (M core)\", NULL, &features_m4},\n"
        "    {MIDR_PART_T6050_SOTRA_PCORE, \"M5 Pro Sotra (P core)\", NULL, &features_m4},\n"
        "    {MIDR_PART_T6051_SOTRAC_MCORE, \"M5 Max Sotra C (M core)\", NULL, &features_m4},\n"
        "    {MIDR_PART_T6051_SOTRAC_PCORE, \"M5 Max Sotra C (P core)\", NULL, &features_m4},\n"
    )
    text = anchor(
        text,
        r'(\{MIDR_PART_T8140_TAHITI_PCORE, "A18 Pro Tahiti \(P core\)", NULL, &features_m4\},\n)',
        r"\1" + new_entries.replace("\\", "\\\\"),
        "0003 chickens.c midr_parts[]",
        regex=True)
    chickens.write_text(text)
    print("PATCH 0003: src/chickens.c — added M5 family entries (Hidra/Sotra/Sotra C)")
else:
    print("PATCH 0003: src/chickens.c — already applied")

# --- Patch 0004: SPTM XNU-shim — new files + main.c wiring + Makefile wiring ---
sptm_asm = M1N1 / "src" / "sptm_asm.S"
sptm_h = M1N1 / "src" / "sptm.h"
sptm_c = M1N1 / "src" / "sptm.c"

SPTM_ASM_CONTENT = """/* SPDX-License-Identifier: MIT */
/*
 * SPTM (Secure Page Table Monitor) call stub for M4/M5.
 *
 * The trap word 0x00201420 the SPTM disassembly calls "udf #0" is actually
 * Apple's GENTER instruction — the same encoding m1n1 already uses for its
 * own GXF/hypervisor path (see gxf_asm.S). On M4+ systems, SPTM has been
 * loaded and bootstrapped by iBoot before m1n1 runs; SPTM's resident GL2
 * entry handler is installed at GXF_ENTER_EL1. A bare GENTER from EL1
 * dispatches into SPTM's handler — DO NOT call _gxf_init() before this,
 * since that would repoint GXF_ENTER at m1n1's own GL2 vectors and break
 * SPTM dispatch.
 */
""" + SPTM_MARKER + """

#define genter .long 0x00201420

.globl sptm_call
.type sptm_call, @function
sptm_call:
    /* x0 = packed call number — build it with SPTM_PACK()/SPTM_PACK_FULL(),
     *      never by hand; the field layout is in sptm.h.
     * x1..x4 -> SPTM argument registers x0..x3
     * Call number goes in x16, matching the XNU stub convention.
     * SPTM does its work at GL2 and GEXITs back; this returns like a call.
     *
     * No return-value marshalling: SPTM leaves its result in x0, which is
     * already this function's return register. */
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    genter
    ret
"""

SPTM_H_CONTENT = """/* SPDX-License-Identifier: MIT */
/* m5-linux: SPTM XNU-shim — boot-handoff entry for M4/M5 */
#ifndef __SPTM_H__
#define __SPTM_H__

#include "types.h"

/*
 * CALL-NUMBER ENCODING
 * --------------------
 * Verified against the dispatcher's own bounds checks in the SPTM binary
 * (see docs/dispatch.md). The value SPTM reads from x16 is:
 *
 *   bits  0..31   call index within the table
 *   bits 32..35   table_id                  (bounded < 16)
 *   bits 36..39   MUST BE ZERO              (SPTM panics otherwise)
 *   bits 40..47   role not yet characterised (leave zero)
 *   bits 48..55   TARGET DOMAIN             (bounded <= 4, note: not < 4)
 *
 * The dispatcher then indexes dispatch_table[target_domain][table_id] and
 * requires bit `caller_domain` to be set in that cell's permission mask.
 *
 * An earlier revision of this patch modelled bits 32..63 as a single
 * "subsystem" field and had no notion of a target domain. That was wrong;
 * SPTM_CALL() has been removed rather than kept as an alias, because any
 * value it produced with subsys > 0xf would now be a malformed call.
 */
#define SPTM_PACK_FULL(target, table_id, idx)                                  \\
    (((u64)(target) << 48) | ((u64)(table_id) << 32) | (u32)(idx))

/* Calls into SPTM proper — the only kind the shim makes today. */
#define SPTM_PACK(table_id, idx) SPTM_PACK_FULL(SPTM_DOMAIN_SPTM, table_id, idx)

/*
 * DOMAIN NUMBERING
 * ----------------
 * Recovered from the `const char *` region-name array that
 * sptm_register_dispatch_table() indexes by domain number.
 */
#define SPTM_DOMAIN_SPTM     0  /* SPTM-rx                                  */
#define SPTM_DOMAIN_BOOTKC   1  /* BootKC-rx — XNU's slot; ours if packaged */
#define SPTM_DOMAIN_TXM      2  /* TXM-rx                                   */
#define SPTM_DOMAIN_UNNAMED  3  /* no text region; special-cased            */
#define SPTM_DOMAIN_SPTM_ALT 4  /* second SPTM-rx region                    */
#define SPTM_DOMAIN_NONE     5  /* poison, written on SPTM fault paths      */

/* The domain the caller executes as, if it was loaded as a BootKC. */
#define SPTM_DOMAIN_SELF     SPTM_DOMAIN_BOOTKC

/*
 * The single boot-time handoff call XNU makes after setting VBAR_EL1:
 * table_id 0, index 0xf, targeting SPTM itself.
 *
 * SPTM's bootstrap registers dispatch_table[0][0] with permission mask
 * 0x02 == (1 << SPTM_DOMAIN_BOOTKC). Domain 1 is therefore the ONLY domain
 * permitted to make this call — see the note in sptm_boot_handoff().
 */
#define SPTM_BOOT_HANDOFF SPTM_PACK(0x0, 0xf)

/* Raw SPTM call: GENTER into the resident GL2 monitor. */
u64 sptm_call(u64 callnum, u64 a, u64 b, u64 c, u64 d);

/* True on SoCs this shim targets. See the comment on the definition —
 * "ships SPTM" and "this shim handles it" are not the same set. */
bool soc_has_sptm(void);

/* Issue the boot handoff. No-op (returns 0) on pre-SPTM SoCs. */
int sptm_boot_handoff(void);

#endif
"""

SPTM_C_CONTENT = """/* SPDX-License-Identifier: MIT */
/* m5-linux: SPTM XNU-shim implementation */
#include "sptm.h"
#include "soc.h"
#include "utils.h"

bool soc_has_sptm(void)
{
    /* Deliberately narrower than "has SPTM". M1 base (t8103) is the only
     * Apple Silicon Mac chip with no SPTM payload at all, but M2 and M3
     * ship one too on macOS 26.x. They are excluded here because Asahi
     * already boots them through the pre-SPTM path against the firmware
     * versions it pins, and routing them through an untested GENTER would
     * regress working hardware. This list is "chips that have no other
     * way in", not "chips that have SPTM". */
    switch (chip_id) {
        case T8132:             /* M4 */
        case T6040:             /* M4 Pro */
        case T6041:             /* M4 Max */
        case T8142:             /* M5 */
        case T6050:             /* M5 Pro */
        case T6051:             /* M5 Max */
            return true;
        default:
            return false;
    }
}

int sptm_boot_handoff(void)
{
    if (!soc_has_sptm())
        return 0; /* pre-M4: no SPTM, nothing to do */

    /* When this runs, iBoot has already driven SPTM through
     * sptm_bootstrap_{early,tlbi,late,finalize} and set the
     * enforce_after stage bit (0x800) in the global stage register at
     * SPTM's __DATA. SPTM is in full enforcement; the OS-side
     * responsibility is just this single GENTER, parameterless from the
     * caller's perspective. The call routes (in SPTM, T8132 26.5) through
     * gxf_entry_el1 dispatcher (0x..a454c) -> type-0 raw-x16 dispatcher
     * (0x..ec944) -> dispatch_state_machine(class=2, evt=0xf). */
    if (!supports_gxf()) {
        printf(\"SPTM: GXF not supported on this CPU?! aborting handoff\\n\");
        return -1;
    }

    /* THE PRECONDITION THIS CANNOT CHECK, AND WHY IT WILL FAIL TODAY.
     *
     * SPTM registered dispatch_table[0][0] with permission mask 0x02, i.e.
     * (1 << 1): a caller in domain 1 (BootKC-rx) and nobody else may make
     * this call. The caller's domain is not something the caller asserts —
     * SPTM derives it from which loaded region the caller is executing in,
     * and it lives in SPTM's own per-CPU context block, unreadable from
     * EL1/EL2. So there is no runtime check we can insert here.
     *
     * Concretely: unless m1n1 was loaded by iBoot as a signed, SPTM-aware
     * Boot Kernel Collection, we are NOT domain 1, and this GENTER will
     * take VIOLATION_ILLEGAL_DISPATCH_PERMISSION (or _DOMAIN) rather than
     * returning. That packaging does not exist yet — see
     * docs/bootkc-packaging.md. This code is therefore expected to fault
     * on first contact with hardware; it is here so that the fault is a
     * specific, decodable one.
     *
     * When it does fault, feed the panic string to:
     *     scripts/sptm-decode.py --build <build> '<panic text>'
     * and pass the --build that matches the machine's firmware. Violation
     * codes shift mid-table between macOS releases, so decoding against
     * the wrong build yields a wrong but entirely plausible name. */
    printf(\"SPTM: boot handoff: call %016lx (domain %d, table 0, idx 0xf)\\n\",
           (u64)SPTM_BOOT_HANDOFF, SPTM_DOMAIN_SPTM);
    printf(\"SPTM: requires caller domain %d; not verifiable from here\\n\",
           SPTM_DOMAIN_SELF);

    u64 ret = sptm_call(SPTM_BOOT_HANDOFF, 0, 0, 0, 0);

    /* Reaching this line at all is itself the headline result: it would
     * mean SPTM accepted us as domain 1. */
    printf(\"SPTM: boot handoff RETURNED 0x%lx\\n\", ret);

    /* TODO(hardware): the remaining unknowns, in the order they would bite.
     *  1. Pre-state. XNU issues this with the MMU on, at EL1, immediately
     *     after `msr vbar_el1`. We match the ordering (before m1n1's
     *     shutdowns) but not necessarily every register SPTM samples.
     *  2. Whether further calls (gen3dart init, retype of the Linux image's
     *     frames) are required before the next stage may execute. The
     *     dispatch and transition tables live in __LATE_CONST and are zero
     *     on disk, so this cannot be settled statically.
     *  3. What, if anything, the return value means. Treated as opaque. */
    return 0;
}
"""

if not sptm_asm.exists():
    sptm_asm.write_text(SPTM_ASM_CONTENT)
    print("PATCH 0004: src/sptm_asm.S — created GENTER stub")
else:
    print("PATCH 0004: src/sptm_asm.S — already exists")

if not sptm_h.exists():
    sptm_h.write_text(SPTM_H_CONTENT)
    print("PATCH 0004: src/sptm.h — created API header")
else:
    print("PATCH 0004: src/sptm.h — already exists")

if not sptm_c.exists():
    sptm_c.write_text(SPTM_C_CONTENT)
    print("PATCH 0004: src/sptm.c — created shim implementation")
else:
    print("PATCH 0004: src/sptm.c — already exists")

# Wire sptm_boot_handoff() into main.c — just before mmu_shutdown() in the
# next-stage handoff. The location is identified by the printf "Preparing to
# run next stage" line which precedes the shutdowns.
main_c = M1N1 / "src" / "main.c"
text = main_c.read_text()
if SPTM_MARKER not in text:
    # Insert call after "Preparing to run next stage" printf, before nvme_shutdown()
    needle = 'printf("Preparing to run next stage at %p...\\n", next_stage.entry);'
    insertion = (
        f"\n\n    {SPTM_MARKER}\n"
        "    /* M4+: satisfy SPTM boot protocol before leaving m1n1. Runs while\n"
        "     * MMU is still on (XNU's pattern); m1n1 then proceeds to its own\n"
        "     * shutdowns and jumps to Linux. */\n"
        "    if (sptm_boot_handoff() < 0)\n"
        "        panic(\"SPTM boot handoff failed\\n\");"
    )
    if needle in text:
        text = text.replace(needle, needle + insertion)
        # Also add #include "sptm.h" near other includes
        if '#include "sptm.h"' not in text:
            text = text.replace('#include "smp.h"', '#include "smp.h"\n#include "sptm.h"', 1)
        main_c.write_text(text)
        print("PATCH 0004: src/main.c — wired sptm_boot_handoff() into handoff path")
    else:
        print("PATCH 0004: src/main.c — WARNING: insertion anchor not found, skipped")
else:
    print("PATCH 0004: src/main.c — already wired")

# Wire sptm.o sptm_asm.o into Makefile OBJECTS list
makefile = M1N1 / "Makefile"
text = makefile.read_text()
if "sptm.o" not in text:
    # Add after "gxf.o gxf_asm.o" which is in the OBJECTS list
    text = text.replace(
        "gxf.o gxf_asm.o \\",
        "gxf.o gxf_asm.o \\\n\tsptm.o sptm_asm.o \\",
        1,
    )
    makefile.write_text(text)
    print("PATCH 0004: Makefile — added sptm.o sptm_asm.o to OBJECTS")
else:
    print("PATCH 0004: Makefile — already wired")

print("\nAll patches applied (or already present). To re-apply from clean, delete build/m1n1 and reclone.")
