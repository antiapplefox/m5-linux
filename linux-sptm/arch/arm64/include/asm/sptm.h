/* SPDX-License-Identifier: GPL-2.0 */
/*
 * arch/arm64/include/asm/sptm.h
 *
 * Linux interface to the Apple Secure Page Table Monitor (SPTM).
 *
 * SPTM is a GL2 (above EL2) monitor introduced with macOS 14.x/26.x on Apple
 * Silicon Macs (signed boot component on M2/M3/M4/M5; M1 base t8103 is the
 * only chip without it). When SPTM is active, every page-table mutation by
 * the running OS must go through `sptm_uat_*` calls — direct PT writes are
 * blocked. This header defines the wrapper API; arch/arm64/mm/sptm.c contains
 * the implementation.
 *
 * Linux runs as caller_domain = XNU (the only "OS-kernel" supervisor mode
 * SPTM exposes). Pages are classified using the XNU_* frame types below.
 *
 * Build status: scaffold only. Most wrappers are stubs marked TODO.
 * See docs/linux-mmu-port-scope.md in the m5-linux repo for the work plan.
 */
#ifndef __ASM_SPTM_H
#define __ASM_SPTM_H

#include <linux/build_bug.h>
#include <linux/types.h>

struct mm_struct;

#ifdef CONFIG_ARM64_APPLE_SPTM

/*
 * Pack an SPTM call number. This is the value SPTM reads from x16 at the
 * GENTER entry. dispatch_table_lookup() (25F71 t8142) decodes and validates
 * it as:
 *
 *   bits  0..31  call index
 *   bits 32..35  table_id       (< 16;  ubfx x13, x8, #32, #4)
 *   bits 36..39  MUST BE ZERO   (tst x8, #0xf000000000 / b.ne panic)
 *   bits 40..47  not yet characterised
 *   bits 48..55  TARGET DOMAIN  (<= 4; ubfx x11, x8, #48, #8)
 *
 * and then indexes dispatch_table[target_domain][table_id].
 *
 * Bits 48..55 name the callee domain: sptm_register_dispatch_table() indexes
 * the same table by the *registering* domain, using identical arithmetic.
 * SPTM's domain numbering was recovered from the const char * array at vm
 * 0xfffffff02701d290, which sptm_register_dispatch_table() indexes by caller
 * domain (bounded "cmp w22, #5; b.hs -> Caller domain exceeds array
 * dimensions"):
 *
 *   0  SPTM-rx     SPTM itself
 *   1  BootKC-rx   the boot kernel collection -- XNU, and therefore Linux
 *   2  TXM-rx      Trusted Execution Monitor
 *   3  ""          special-cased, no text region
 *   4  SPTM-rx     second SPTM region
 *
 * Linux occupies XNU's slot, so it runs as domain 1 and calls SPTM by
 * targeting domain 0 -- bits 48..55 = 0. SPTM registered its table_id 0 at
 * bootstrap with permissions 0x02 == 1 << 1, i.e. callable from domain 1 and
 * nothing else, which confirms both halves. See docs/dispatch.md.
 */
#define SPTM_TABLE_ID_MAX	16	/* bits 32..35, < 16 */
#define SPTM_DOMAIN_MAX		5	/* bits 48..55, <= 4 */

#define SPTM_DOMAIN_SPTM	0	/* SPTM-rx   */
#define SPTM_DOMAIN_BOOTKC	1	/* BootKC-rx -- XNU's slot; Linux runs here */
#define SPTM_DOMAIN_TXM		2	/* TXM-rx    */
#define SPTM_DOMAIN_UNNAMED	3	/* no text region; special-cased */
#define SPTM_DOMAIN_SPTM_ALT	4	/* second SPTM-rx region */
#define SPTM_DOMAIN_NONE	5	/* poison, written on fault paths */

/* The domain Linux itself executes as. */
#define SPTM_DOMAIN_SELF	SPTM_DOMAIN_BOOTKC

#define SPTM_PACK_FULL(target, table_id, idx)				\
	(BUILD_BUG_ON_ZERO((target) >= SPTM_DOMAIN_MAX) +		\
	 BUILD_BUG_ON_ZERO((table_id) >= SPTM_TABLE_ID_MAX) +		\
	 BUILD_BUG_ON_ZERO((u64)(idx) > 0xffffffffULL) +		\
	 (((u64)(target) << 48) | ((u64)(table_id) << 32) | (u32)(idx)))

/* Calls into SPTM proper. Use SPTM_PACK_FULL() to target TXM. */
#define SPTM_PACK(table_id, idx)					\
	SPTM_PACK_FULL(SPTM_DOMAIN_SPTM, table_id, idx)

/* Boot-time handoff event (parameterless from caller side). */
#define SPTM_BOOT_HANDOFF SPTM_PACK(0x0, 0xf)

/*
 * SPTM domain state machine (dispatch_state_machine, dispatch.c).
 *
 * Recovered from the name table at vm 0xfffffff02701a640 by the same
 * index-is-the-value method used for frame types. Unlike frame types, these
 * are identical across all 11 SPTM-bearing SoCs *and* unchanged between
 * macOS 26.2 (25C56) and 26.5 (25F71), so they are comparatively safe to
 * hardcode. Still not a promised ABI.
 *
 * These are informational: Linux does not drive the state machine directly,
 * it is moved through it as a side effect of GENTER/exception entry. They
 * are here so panic decoding and the shim's boot sequencing can name states.
 *
 * Note there is no generic "guest OS" state — the only OS-kernel state is
 * SPTM_STATE_XNU. See docs/dispatch.md.
 */
enum sptm_domain_state {
	SPTM_STATE_SPTM_BOOTSTRAP		= 0,
	SPTM_STATE_SK_BOOTSTRAP			= 1,
	SPTM_STATE_TXM_BOOTSTRAP		= 2,
	SPTM_STATE_SPTM_CALLED_BY_TXM_BOOTSTRAP	= 3,
	SPTM_STATE_SPTM_CALLED_BY_SK_BOOTSTRAP	= 4,
	SPTM_STATE_XNU				= 5,
	SPTM_STATE_XNU_GUEST			= 6,
	SPTM_STATE_XNU_HIB			= 7,
	SPTM_STATE_TXM_CALLED_BY_XNU		= 8,
	SPTM_STATE_TXM_SAVE_CONTEXT		= 9,
	SPTM_STATE_TXM_CALLED_BY_SPTM		= 10,
	SPTM_STATE_SPTM_CALLED_BY_XNU		= 11,
	SPTM_STATE_SPTM_CALLED_BY_XNU_HIB	= 12,
	SPTM_STATE_XNU_HANDLE_SPTM_EXCEPTION	= 13,
	SPTM_STATE_SPTM_CALLED_BY_TXM		= 14,
	SPTM_STATE_SPTM_CALLED_BY_SK		= 15,
	SPTM_STATE_SK_CALLED_BY_XNU		= 16,
	SPTM_STATE_SK_CALLED_BY_SPTM_HIB	= 17,
	SPTM_STATE_SK_EXCEPTION			= 18,
	SPTM_STATE_XNU_PANIC			= 19,
	SPTM_STATE_PANIC_SPTM_CALLED_BY_XNU	= 20,
	SPTM_STATE_DISPATCH_PANIC_SPIN		= 21,
	SPTM_STATE_SPTM_REENTERED_BY_XNU	= 22,
};
#define SPTM_DOMAIN_STATE_COUNT 23

enum sptm_domain_event {
	SPTM_EVENT_BOOTSTRAP_TXM	= 0,
	SPTM_EVENT_BOOTSTRAP_SK		= 1,
	SPTM_EVENT_CALL_SPTM		= 2,
	SPTM_EVENT_CALL_TXM		= 3,
	SPTM_EVENT_CALL_SK		= 4,
	SPTM_EVENT_RETURN		= 5,
	SPTM_EVENT_EXCEPTION		= 6,
	SPTM_EVENT_CONTEXT_SAVED	= 7,
	SPTM_EVENT_RESUME_SPTM		= 8,
	SPTM_EVENT_PANIC		= 9,
	SPTM_EVENT_RESUME_TO_PANIC_CALL	= 10,
	SPTM_EVENT_PANIC_SPIN		= 11,
	SPTM_EVENT_ENTER_GUEST		= 12,
	SPTM_EVENT_EXIT_GUEST		= 13,
	SPTM_EVENT_CALL_SPTM_HIB	= 14,
};
#define SPTM_DOMAIN_EVENT_COUNT 15

/*
 * Subsys-0 calls — labels recovered from XNU caller-function names.
 *
 * Confidence legend:
 *   CONFIRMED — externally-named XNU stub or earlier-RE'd
 *   HIGH      — caller function unambiguously identifies the op
 *   MED       — caller hints; verify against XNU caller-side context
 *   LOW       — generic caller; needs hardware confirmation
 *   TODO      — XNU caller unknown / verify on hardware
 *
 * See analysis/sptm/sptm-subsys0-labels.csv in the m5-linux repo.
 */
#define SPTM_CALL_RETYPE                 SPTM_PACK(0x0, 0x01)  /* CONFIRMED: sptm_retype (only stub still carrying its symbol in com.apple.kernel) */
#define SPTM_CALL_MAP_OR_UAT_MAP_TABLE   SPTM_PACK(0x0, 0x02)  /* MED: sptm_uat_map_table */
#define SPTM_CALL_UAT_GET_INFO           SPTM_PACK(0x0, 0x03)  /* MED: sptm_uat_get_info */
#define SPTM_CALL_ROOT_TABLE_PADDR       SPTM_PACK(0x0, 0x04)  /* MED+: uat_state_get_root_table_paddr (companion of 0x1e) */
#define SPTM_CALL_UPDATE_REGION          SPTM_PACK(0x0, 0x05)  /* HIGH: sptm_update_region — caller has "range crosses DRAM boundary" */
#define SPTM_CALL_DROP_TABLE_REFCNTS     SPTM_PACK(0x0, 0x06)  /* LOW: sptm_drop_table_refcnts / get_info */
#define SPTM_CALL_DISJOINT_OP            SPTM_PACK(0x0, 0x07)  /* HIGH: sptm_disjoint_op — caller has "failed to map CPU copy-window VA" */
#define SPTM_CALL_UPDATE_DISJOINT        SPTM_PACK(0x0, 0x08)  /* LOW: sptm_update_disjoint */
#define SPTM_CALL_CONFIGURE_SHARED_REGION SPTM_PACK(0x0, 0x09) /* HIGH: sptm_configure_shared_region */
#define SPTM_CALL_UNNEST_REGION          SPTM_PACK(0x0, 0x0a)  /* HIGH: sptm_unnest_region */
#define SPTM_CALL_NEST_OR_UNNEST         SPTM_PACK(0x0, 0x0b)  /* MED */
#define SPTM_CALL_SET_SHARED_REGION      SPTM_PACK(0x0, 0x0c)  /* MED */
#define SPTM_CALL_SWITCH_ROOT            SPTM_PACK(0x0, 0x0d)  /* HIGH: sptm_switch_root */
#define SPTM_CALL_CPU_TOPOLOGY_QUERY     SPTM_PACK(0x0, 0x0e)  /* CONFIRMED (research doc) */
#define SPTM_CALL_BOOT_HANDOFF_ALT       SPTM_PACK(0x0, 0x0f)  /* CONFIRMED: boot handoff */
#define SPTM_CALL_SLIDE_REGION           SPTM_PACK(0x0, 0x10)  /* MED */
#define SPTM_CALL_SET_SHARED_REGION_ALT  SPTM_PACK(0x0, 0x11)  /* MED */
#define SPTM_CALL_REGISTER_CPU_OR_INIT   SPTM_PACK(0x0, 0x12)  /* HIGH (boot): sptm_register_cpu */
#define SPTM_CALL_CPU_INIT_AUX           SPTM_PACK(0x0, 0x13)  /* HIGH (boot): sptm_n_cpus / cpu_init aux */
/*                                       SPTM_PACK(0x0, 0x14)   LOW: debug/IRQ helper */
#define SPTM_CALL_MAP_PAGE               SPTM_PACK(0x0, 0x15)  /* HIGH: sptm_map_page (leaf PTE install) — caller has "pmap %p (pte %p): wired count underflow" */
/*           0x16..0x1d                  no XNU callers — not in Linux's API surface */
#define SPTM_CALL_UAT_GET_ROOT_TABLE_PADDR SPTM_PACK(0x0, 0x1e) /* HIGH: uat_state_get_root_table_paddr */
#define SPTM_CALL_REGISTER_IO_FRAME      SPTM_PACK(0x0, 0x1f)  /* MED+: sptm_register_io_frame */
#define SPTM_CALL_REGISTER_IO_FRAME_FREE SPTM_PACK(0x0, 0x20)  /* MED+: io frame release */
#define SPTM_CALL_REGISTER_XNU_EXC_RETURN SPTM_PACK(0x0, 0x21) /* MED: sptm_register_xnu_exc_return */
/*           0x22..0x26                  no XNU callers */
#define SPTM_CALL_NEST_REGION            SPTM_PACK(0x0, 0x27)  /* MED: sptm_nest_region */
#define SPTM_CALL_NEST_REGION_ALT        SPTM_PACK(0x0, 0x28)  /* MED: paired with 0x27 */
/*           0x29..0x2a                  no XNU callers */
#define SPTM_CALL_UAT_UNMAP_TABLE        SPTM_PACK(0x0, 0x2b)  /* HIGH: sptm_uat_unmap_table — caller has "attempt to remove mappings from commpage pmap" */
#define SPTM_CALL_UNMAP_TABLE            SPTM_PACK(0x0, 0x2c)  /* HIGH: sptm_unmap_table / unmap_continue — caller has "sptm_get_table_mapping_count returned failure" */
/*                                       SPTM_PACK(0x0, 0x2d)   LOW: debug/IRQ helper */
#define SPTM_CALL_REGISTER_XNU_EXC_RETURN_ALT SPTM_PACK(0x0, 0x2e) /* MED+ */
/*           0x2f..0x31                  no XNU callers */

/* Subsys 0xb (gen3dart/IOMMU) — fully named, used by Apple-DART driver. */
#define SPTM_CALL_GEN3DART_MAP_TABLE     SPTM_PACK(0xb, 0x00)
#define SPTM_CALL_GEN3DART_UNMAP_TABLE   SPTM_PACK(0xb, 0x01)
#define SPTM_CALL_GEN3DART_MAP           SPTM_PACK(0xb, 0x02)
#define SPTM_CALL_GEN3DART_UNMAP         SPTM_PACK(0xb, 0x03)
#define SPTM_CALL_GEN3DART_POWERDOWN     SPTM_PACK(0xb, 0x04)
#define SPTM_CALL_GEN3DART_POWERUP       SPTM_PACK(0xb, 0x05)
#define SPTM_CALL_GEN3DART_INIT          SPTM_PACK(0xb, 0x06)
#define SPTM_CALL_GEN3DART_DISABLE_TRANSLATION SPTM_PACK(0xb, 0x07)
#define SPTM_CALL_GEN3DART_ENABLE_TRANSLATION  SPTM_PACK(0xb, 0x08)
/* Remaining gen3dart calls 0x09..0x12 omitted here; full list in sptm-call-numbers.csv. */

/*
 * SPTM frame-type taxonomy. Every physical page in the running OS's view
 * carries one of these types; SPTM enforces what can be written to which
 * type, and only certain transitions are allowed (via sptm_retype).
 *
 * Linux uses the XNU_* set since it runs as caller_domain = XNU.
 *
 * ===================================================================
 *  WARNING: THESE NUMERIC IDs ARE FIRMWARE-VERSION-SPECIFIC.
 * ===================================================================
 *
 * The values below are pinned to macOS 26.1 / build 25B78. They are NOT
 * an ABI. Apple inserts new frame types *in the middle* of the table
 * between releases, which shifts every subsequent ID:
 *
 *   frame type            26.1/26.2      26.5 (25F71)
 *   XNU_USER_TPRO              --             17     (inserted)
 *   XNU_PAGE_TABLE             19             20     (+1)
 *   XNU_COPROCESSOR_RO_IO      --             28     (inserted)
 *   XNU_COMMPAGE_RW            27             29     (+2)
 *   SK_IO                      63             65     (+2)
 *
 * The table grew 64 -> 66 entries and **47 of the 64 shared IDs changed
 * meaning**. Because a stale ID is still a *valid* ID, SPTM will not
 * reject it — it will silently retype the page to the wrong type. There
 * is no error path to catch this. Treat a mismatched firmware as a
 * memory-safety bug, not a compatibility warning.
 *
 * The drift is not per-point-release. Builds 25B78 (26.1) and 25C56
 * (26.2) are byte-identical in this table; the renumbering happened
 * somewhere between 26.2 and 26.5. So "check the build" cannot be
 * shortened to "check the version number is close enough".
 *
 * WHY 25B78 AND NOT THE NEWEST: the pin tracks the firmware of the
 * machine actually being brought up, not the newest release. The M5
 * target (Mac17,2 / j704ap) runs 26.1, so 25B78 is what its resident
 * SPTM enforces. Re-pin with:
 *
 *   scripts/gen-frame-types.py --build <build>     # rewrites this enum
 *   scripts/check-frame-types.py                   # asserts agreement
 *
 * Do NOT hand-edit the enum below — it is generated, and renumbering
 * 60+ entries by hand is exactly the error this warning is about.
 *
 * Consequence for the port: do not hardcode these at build time for a
 * kernel that may boot against a different firmware. Resolve by *name*
 * against the running SPTM's type_id_to_string table. The values here
 * are a pinned default so the scaffold can build and so a single-build
 * bring-up has something concrete to run against.
 *
 * Recover the mapping for any firmware with:
 *   analysis/sptm/extract-frame-types.py sptm.<chip>.release.payload
 * Checked-in mappings: analysis/sptm/frame-types-25B78.csv (64 entries,
 * 26.1), frame-types-25C56.csv (64, 26.2), frame-types-25F71.csv (66,
 * 26.5).
 *
 * Provenance: recovered from the `const char *` array that SPTM's
 * type_id_to_string() indexes, in __DATA_CONST,__const (t8142 25B78:
 * vm 0xfffffff027019568). Array index == numeric ID. Verified identical
 * across all 8 SPTM-bearing SoCs in 25B78 and all 11 in 25F71, so the
 * mapping is SoC-independent but release-dependent. The 66-entry count
 * on 25F71 corroborates the independently-observed `< 0x42` bound in the
 * sptm_retype handler.
 */
#define SPTM_FRAME_TYPES_BUILD "25B78"	/* macOS 26.1 */
#define SPTM_FRAME_TYPE_COUNT  64	/* valid IDs are 0 .. COUNT-1 */

enum sptm_frame_type {
	/* SPTM's own frames (0-10) -- not directly usable by
	 * Linux, listed so IDs stay aligned with the firmware. */
	SPTM_FRAME_SPTM_UNTYPED                 = 0,
	SPTM_FRAME_SPTM_UNUSED                  = 1,
	SPTM_FRAME_SPTM_DEFAULT                 = 2,
	SPTM_FRAME_SPTM_RO                      = 3,
	SPTM_FRAME_SPTM_CODE                    = 4,
	SPTM_FRAME_SPTM_TXM_CODE                = 5,
	SPTM_FRAME_SPTM_XNU_CODE                = 6,
	SPTM_FRAME_SPTM_XNU_CODE_DBG_RW         = 7,
	SPTM_FRAME_SPTM_KERNEL_ROOT_TABLE       = 8,
	SPTM_FRAME_SPTM_PAGE_TABLE              = 9,
	SPTM_FRAME_SPTM_IOMMU_BOOTSTRAP         = 10,

	/* XNU domain (11-38) -- the set Linux operates in. */
	SPTM_FRAME_XNU_DEFAULT                  = 11,	/* generic RW page */
	SPTM_FRAME_XNU_RO                       = 12,	/* read-only data */
	SPTM_FRAME_XNU_RO_DBG_RW                = 13,	/* RO normally, RW in debug */
	SPTM_FRAME_XNU_USER_EXEC                = 14,
	SPTM_FRAME_XNU_USER_DEBUG               = 15,
	SPTM_FRAME_XNU_USER_JIT                 = 16,
	SPTM_FRAME_XNU_USER_ROOT_TABLE          = 17,
	SPTM_FRAME_XNU_SHARED_ROOT_TABLE        = 18,
	SPTM_FRAME_XNU_PAGE_TABLE               = 19,	/* general PT page */
	SPTM_FRAME_XNU_PAGE_TABLE_SHARED        = 20,
	SPTM_FRAME_XNU_PAGE_TABLE_ROZONE        = 21,
	SPTM_FRAME_XNU_PAGE_TABLE_COMMPAGE      = 22,
	SPTM_FRAME_XNU_IOMMU                    = 23,
	SPTM_FRAME_XNU_ROZONE                   = 24,	/* read-only zone */
	SPTM_FRAME_XNU_IO                       = 25,
	SPTM_FRAME_XNU_PROTECTED_IO             = 26,
	SPTM_FRAME_XNU_COMMPAGE_RW              = 27,
	SPTM_FRAME_XNU_COMMPAGE_RO              = 28,
	SPTM_FRAME_XNU_COMMPAGE_RX              = 29,
	SPTM_FRAME_XNU_TAG_STORAGE              = 30,
	SPTM_FRAME_XNU_STAGE2_ROOT_TABLE        = 31,
	SPTM_FRAME_XNU_STAGE2_PAGE_TABLE        = 32,	/* KVM stage-2 PT */
	SPTM_FRAME_XNU_KERNEL_RESTRICTED        = 33,
	SPTM_FRAME_XNU_CPUTRACE_PA_BUFFER       = 34,
	SPTM_FRAME_XNU_CPUTRACE_VA_BUFFER       = 35,
	SPTM_FRAME_XNU_RESTRICTED_IO            = 36,
	SPTM_FRAME_XNU_RESTRICTED_IO_TELEMETRY  = 37,
	SPTM_FRAME_XNU_SUBPAGE_USER_ROOT_TABLES = 38,

	/* TXM domain (39-59) -- trusted execution monitor's own. */
	SPTM_FRAME_TXM_DEFAULT                  = 39,
	SPTM_FRAME_TXM_RO                       = 40,
	SPTM_FRAME_TXM_RW                       = 41,
	SPTM_FRAME_TXM_CPU_STACK                = 42,
	SPTM_FRAME_TXM_THREAD_STACK             = 43,
	SPTM_FRAME_TXM_ADDRESS_SPACE_TABLE      = 44,
	SPTM_FRAME_TXM_MALLOC_PAGE              = 45,
	SPTM_FRAME_TXM_FREE_LIST                = 46,
	SPTM_FRAME_TXM_SLAB_TRUST_CACHE         = 47,
	SPTM_FRAME_TXM_SLAB_PROFILE             = 48,
	SPTM_FRAME_TXM_SLAB_CODE_SIGNATURE      = 49,
	SPTM_FRAME_TXM_SLAB_CODE_REGION         = 50,
	SPTM_FRAME_TXM_SLAB_ADDRESS_SPACE       = 51,
	SPTM_FRAME_TXM_BUCKET_1024              = 52,
	SPTM_FRAME_TXM_BUCKET_2048              = 53,
	SPTM_FRAME_TXM_BUCKET_4096              = 54,
	SPTM_FRAME_TXM_BUCKET_8192              = 55,
	SPTM_FRAME_TXM_BULK_DATA                = 56,
	SPTM_FRAME_TXM_BULK_DATA_READ_ONLY      = 57,
	SPTM_FRAME_TXM_LOG                      = 58,
	SPTM_FRAME_TXM_SEP_SECURE_CHANNEL       = 59,

	/* SK domain (60-63). */
	SPTM_FRAME_SK_DEFAULT                   = 60,
	SPTM_FRAME_SK_SHARED_RO                 = 61,
	SPTM_FRAME_SK_SHARED_RW                 = 62,
	SPTM_FRAME_SK_IO                        = 63,
};

/*
 * Still unresolved: which frame type backs a per-mm UAT state object.
 * There is no XNU_UAT_STATE entry in the table above — the earlier
 * scaffold assumed one existed. The state-object sanitizer requires the
 * page to be in SPTM's registered state-object list, which is a separate
 * mechanism from the frame-type taxonomy. See sptm_uat_init_state().
 */

/*
 * RETRACTED: enum sptm_exec_mode.
 *
 * An earlier revision of this header defined a 7-value `enum
 * sptm_exec_mode` (SPTM_EXEC_SPTM_DEFAULT .. SPTM_EXEC_XNU_USER_TPRO_RW)
 * and claimed the names came from the SPTM binary. They did not. The
 * binary was re-searched at 25B78 for `exec_mode`, `EXEC_XNU`, and
 * `_TPRO`; the only hit is a panic format string,
 *
 *   "[SPTM Dispatch] Found illegal dispatch entry point. caller_domain:
 *    %d, entry_point: %#llx, dispatch_target: %#llx"
 *
 * where caller_domain is printed as a bare %d with no name table beside
 * it. There is no exec-mode enumeration in SPTM. The retracted names
 * were synthesized from frame-type names, which is how the list came to
 * contain XNU_USER_TPRO -- a type that does not exist in 25B78 at all.
 *
 * What caller_domain actually is: the loaded-region domain, 0..5, the
 * same value the SPTM_DOMAIN_* macros near the top of this file encode
 * and that analysis/sptm/domains-<build>.csv records. Linux, if it is
 * ever packaged into the BootKC slot, is SPTM_DOMAIN_BOOTKC (1) -- not
 * a separate "XNU exec mode". Use SPTM_DOMAIN_SELF.
 *
 * There may still be a per-mapping execute-permission enumeration on the
 * XNU side, but nothing observed so far evidences one, and inventing it
 * a second time helps no-one.
 */

/*
 * Raw SPTM call. Issues GENTER with the packed call number in x16 and up
 * to four argument registers. Returns SPTM's reply in x0.
 *
 * Defined in arch/arm64/mm/sptm.c (inline asm for the GENTER).
 */
u64 sptm_call(u64 callnum, u64 a, u64 b, u64 c, u64 d);

/* True iff this CPU's SoC has SPTM in its boot chain. */
bool sptm_present(void);

/* Boot-time entry: issue the (0x0:0xf) handoff. Called once per BSP. */
int sptm_boot_handoff(void);

/* --- High-level wrappers (declarations; implementations TBD per call) --- */

/* Retype a physical page from one frame type to another. SPTM validates the
 * transition and updates ownership. paddr must be 16 KB aligned (SPTM's
 * page granule on Apple Silicon). */
int sptm_retype(phys_addr_t paddr, enum sptm_frame_type from,
		enum sptm_frame_type to);

/* Install a leaf PTE. SPTM-side validates that the target frame's type is
 * compatible with the requested mapping permissions. */
int sptm_set_pte(struct mm_struct *mm, phys_addr_t ptep, u64 pte_val);

/* Install / remove a non-leaf table at a given level. */
int sptm_uat_map_table(struct mm_struct *mm, phys_addr_t parent_pte,
		       phys_addr_t child_table, unsigned int level);
int sptm_uat_unmap_table(struct mm_struct *mm, phys_addr_t parent_pte);

/*
 * Per-mm SPTM state handle.
 *
 * SPTM-side layout (T8132 26.5, observed from
 *   uat_state_get_root_table_paddr @ 0xfffffff0270b6f68 and the state
 *   sanitizer @ 0xfffffff0270c9604):
 *
 *     +0x00  u8   mode/type tag (tst w8,#0x5 — mode bits)
 *     +0x08  u64  paddr-like field (context_id or ttbat paddr)
 *     +0x18  u16  currently-bound ASID; 0xffff = free
 *
 * The sanitizer enforces that the pointer:
 *   (1) lives in the registered SPTM state-object list,
 *   (2) is 16 KB aligned, and
 *   (3) falls inside [sptm_first_phys .. sptm_last_phys] (range globals
 *       at __DATA+0xd00 / +0xd08 in the SPTM binary).
 *
 * That means Linux cannot kmalloc a state; it must allocate a 16 KB page,
 * retype it to a UAT-state frame type via sptm_retype, then SPTM owns the
 * fields. From Linux's side this struct is just a paddr-bearing handle.
 */
struct sptm_uat_state {
	phys_addr_t paddr;
};

/*
 * Lifecycle: per Linux address-space.
 *
 *   sptm_uat_init_state(mm)     — allocate a state for this mm, register
 *                                  it with SPTM, and stash the handle so
 *                                  the wrappers can find it. Call from
 *                                  init_new_context().
 *   sptm_uat_destroy_state(mm)  — tear down and free. Call from
 *                                  arch_exit_mmap().
 *   sptm_uat_state_for(mm)      — look up the handle for this mm (NULL
 *                                  if not initialized; init_mm has no
 *                                  state in this model).
 */
int  sptm_uat_init_state(struct mm_struct *mm);
void sptm_uat_destroy_state(struct mm_struct *mm);
struct sptm_uat_state *sptm_uat_state_for(struct mm_struct *mm);

/* Get a state object's root-table paddr for a given ASID. */
phys_addr_t sptm_uat_get_root_table_paddr(struct mm_struct *mm, u16 asid);

/*
 * TLB invalidation: NONE. There is deliberately no sptm_broadcast_tlbi()
 * wrapper — SPTM does not trap or mediate TLBI, and there is no TLBI call in
 * the dispatch table (subsys 0 has no such idx; issue_tlbi_by_addr/by_asid are
 * SPTM-internal helpers). The OS invalidates the TLB with native EL1 `tlbi`
 * instructions exactly as on any other arm64 SoC.
 *
 * Evidence (finding 30): XNU's own __TEXT_EXEC in the 25B78/t8142 BootKC
 * contains 25 native `tlbi` instructions (VMALLE1IS/OS, VALE1IS, VAE1OS,
 * RVAE1IS, ...) against only 2 GENTERs — the governed OS issues TLBI directly.
 *
 * SPTM's only TLB coupling is a *pending-TLBI obligation*: a PT-mutating call
 * (retype / map_page / unmap_table) can leave the affected VA/ASID needing
 * invalidation, guarded by VIOLATION_POSSIBLE_PENDING_TLBI. Linux already
 * satisfies this — its flush_tlb_* runs after the pte change. So Linux's
 * arch/arm64/include/asm/tlbflush.h needs NO SPTM rerouting; leave it native.
 */

/* Switch the active page-table root (TTBR1/TTBR0). Replaces direct msr ttbr*. */
int sptm_switch_root(struct mm_struct *mm, phys_addr_t new_root, u16 asid);

/* Per-CPU registration during secondary bring-up. */
int sptm_register_cpu(unsigned int cpu);

#else  /* !CONFIG_ARM64_APPLE_SPTM */

/* Stubs for builds without SPTM support — preserve pre-SPTM hardware
 * (M1 base, plus M2/M3 on older macOS) behavior unchanged. */
static inline bool sptm_present(void) { return false; }
static inline int sptm_boot_handoff(void) { return 0; }
static inline int sptm_register_cpu(unsigned int cpu) { return 0; }
static inline int sptm_uat_init_state(struct mm_struct *mm) { return 0; }
static inline void sptm_uat_destroy_state(struct mm_struct *mm) { }

#endif /* CONFIG_ARM64_APPLE_SPTM */

#endif /* __ASM_SPTM_H */
