// SPDX-License-Identifier: GPL-2.0
/*
 * Call layer for Apple's Secure Page Table Monitor (SPTM). See
 * arch/arm64/include/asm/sptm.h for where every ID and constant comes from.
 *
 * Scope: this file is the thin, verified layer between Linux and SPTM.
 * Wiring it into arch/arm64 (set_pte*, p*d_populate, pgd_alloc/free, ASID
 * allocation, cpu_switch_mm, the entry path and SMP bring-up) is the
 * remaining port work; see docs/xnu-crosscheck.md, "Still open".
 *
 * Nothing here has run on hardware.
 */

#include <linux/bug.h>
#include <linux/cache.h>
#include <linux/init.h>
#include <linux/lockdep.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/sizes.h>
#include <linux/types.h>
#include <asm/sptm.h>

/* SPTM manages memory in 16 KiB frames on these SoCs. */
#define SPTM_FRAME_SIZE		SZ_16K
#define SPTM_FRAME_MASK		(SPTM_FRAME_SIZE - 1)

static bool sptm_booted __ro_after_init;

/*
 * The SPTM entry path calls this once it has seen x0 == SPTM_CPU_BOOT_COLD.
 * Until then every wrapper refuses to issue GENTER: on a machine without
 * SPTM the instruction is undefined and would take the kernel down.
 */
void __init sptm_mark_booted(void)
{
	sptm_booted = true;
	pr_info("sptm: kernel entered via SPTM\n");
}

bool sptm_present(void)
{
	return sptm_booted;
}

/*
 * GENTER (Apple's guarded-entry instruction, encoding 0x00201420).
 *
 * Register contract, derived from XNU's stubs [K]:
 *   in:   x16 = dispatch ID; x0..x7 = arguments (XNU's pre-call hook saves
 *         and restores exactly x0..x7 around itself).
 *   out:  x0 = result.
 *   kept: x19..x29 and sp. XNU's stubs are ordinary AAPCS64 functions that
 *         save only x29/x30, so SPTM must preserve the callee-saved set.
 *   lost: everything else is treated as clobbered, x18 and x30 included.
 *         x18 matters: with shadow call stacks off, the compiler uses it as
 *         an ordinary temporary (e.g. to cache `current` across this asm).
 *         Kconfig excludes SHADOW_CALL_STACK, which would reserve x18.
 */
static __always_inline u64 __sptm_genter(u64 fid, u64 a0, u64 a1, u64 a2,
					 u64 a3, u64 a4, u64 a5)
{
	register u64 x0 asm("x0") = a0;
	register u64 x1 asm("x1") = a1;
	register u64 x2 asm("x2") = a2;
	register u64 x3 asm("x3") = a3;
	register u64 x4 asm("x4") = a4;
	register u64 x5 asm("x5") = a5;
	register u64 x16 asm("x16") = fid;

	asm volatile(".inst 0x00201420\t// genter"
		     : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3),
		       "+r" (x4), "+r" (x5), "+r" (x16)
		     :
		     : "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
		       "x14", "x15", "x17", "x18", "x30", "memory", "cc");
	return x0;
}

/*
 * XNU raises the preemption count around every SPTM call [K]; do the same.
 * This only covers the GENTER itself. Calls that report old PTEs through
 * this CPU's output page (map_page without NO_OUTPUT, unmap_region,
 * update_region) need the caller to keep preemption off until it has read
 * that page, as XNU's callers do (pmap_remove_range_options:
 * disable_preemption() ... sptm_unmap_region() ... read sptm_prev_ptes;
 * pmap_change_wiring_internal: sptm_update_region() then sptm_prev_ptes[0]).
 */
noinline u64 sptm_call(u64 fid, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4,
		       u64 a5)
{
	u64 ret;

	if (WARN_ON_ONCE(!sptm_present()))
		return ~0ULL;

	preempt_disable();
	ret = __sptm_genter(fid, a0, a1, a2, a3, a4, a5);
	preempt_enable();
	return ret;
}

/* ---------------------------------------------------------------------------
 * Frame typing
 * -------------------------------------------------------------------------
 */

/*
 * [X] sptm_retype(paddr, current_type, new_type, retype_params).
 * [K] w1 = current type, w2 = new type, x3 = packed params.
 *
 * SPTM does not return an error for an illegal transition; it panics the
 * machine. Callers must know the frame's current type.
 */
void sptm_retype(phys_addr_t pa, enum sptm_frame_type cur,
		 enum sptm_frame_type new, u64 params)
{
	WARN_ON_ONCE(pa & SPTM_FRAME_MASK);
	sptm_call(SPTM_FID_RETYPE, pa, cur, new, params, 0, 0);
}

/* ---------------------------------------------------------------------------
 * Translation-table updates. "root" is the PA of the address space's root
 * table: SPTM's handle for an address space [X].
 * -------------------------------------------------------------------------
 */

/*
 * Install one leaf PTE at va. pte is the complete descriptor (output address
 * | attributes). With flags == 0 SPTM writes the previous PTE to this CPU's
 * output page; pass SPTM_MAP_PAGE_NO_OUTPUT if it isn't needed.
 * [X] sptm_map_page(ttep, va, pte, flags)   [K] x3 = 1 at NO_OUTPUT sites
 */
u64 sptm_map_page(phys_addr_t root, u64 va, u64 pte, u64 flags)
{
	if (!(flags & SPTM_MAP_PAGE_NO_OUTPUT))
		lockdep_assert_preemption_disabled();
	return sptm_call(SPTM_FID_MAP_PAGE, root, va, pte, flags, 0, 0);
}

/*
 * Link a next-level table under va. The table page must already be typed
 * XNU_PAGE_TABLE (see sptm_pgtable_page_ctor) and its bookkeeping must be
 * complete: SPTM issues the barrier that makes it visible.
 * [X] sptm_map_table(ttep, va, level, tte)  [K] x2 = level, x3 = pa | 3
 * "level" is the level of the entry being written (the parent's level).
 */
u64 sptm_map_table(phys_addr_t root, u64 va, unsigned int level, u64 tte)
{
	return sptm_call(SPTM_FID_MAP_TABLE, root, va, level, tte, 0, 0);
}

/* [X] sptm_unmap_table(ttep, va, level) */
u64 sptm_unmap_table(phys_addr_t root, u64 va, unsigned int level)
{
	return sptm_call(SPTM_FID_UNMAP_TABLE, root, va, level, 0, 0, 0);
}

/*
 * Remove nr_ptes consecutive leaf mappings starting at va (one leaf table at
 * most per call). Previous PTEs land in this CPU's output page.
 * [X] sptm_unmap_region(ttep, va, num_mappings, flags)
 */
u64 sptm_unmap_region(phys_addr_t root, u64 va, unsigned int nr_ptes,
		      u64 flags)
{
	lockdep_assert_preemption_disabled();
	return sptm_call(SPTM_FID_UNMAP_REGION, root, va, nr_ptes, flags, 0, 0);
}

/*
 * Rewrite nr_ptes consecutive leaf mappings starting at va from an array of
 * PTE templates at templates_pa. options = SPTM_UPDATE_*.
 * [X] sptm_update_region(ttep, va, num_mappings, templates_pa, options)
 */
u64 sptm_update_region(phys_addr_t root, u64 va, unsigned int nr_ptes,
		       phys_addr_t templates_pa, u64 options)
{
	lockdep_assert_preemption_disabled();
	return sptm_call(SPTM_FID_UPDATE_REGION, root, va, nr_ptes,
			 templates_pa, options, 0);
}

/* ---------------------------------------------------------------------------
 * Address-space activation
 * -------------------------------------------------------------------------
 */

/*
 * Make root the active user address space on this CPU. Called from XNU's
 * ordinary context-switch path (pmap_switch_internal) [X][K]: no special
 * trampoline is needed. The ASID was bound when the root was created.
 * [X] XNU passes (root, 0, 0) or (root, NO_TAG_FAULT, NO_TAG_FAULT).
 */
u64 sptm_switch_root(phys_addr_t root, u64 flags, u64 mask)
{
	return sptm_call(SPTM_FID_SWITCH_ROOT, root, flags, mask, 0, 0, 0);
}

/* Change per-root flags (JOP keys, MTE) without switching; see sptm.h. */
u64 sptm_configure_root(phys_addr_t root, u64 flags, u64 mask)
{
	return sptm_call(SPTM_FID_CONFIGURE_ROOT, root, flags, mask,
			 0, 0, 0);
}

/* ---------------------------------------------------------------------------
 * CPUs
 * -------------------------------------------------------------------------
 */

/*
 * XNU calls this once per CPU while parsing the CPU topology on the boot
 * CPU, before secondaries are started [X][K]. phys_id: see
 * sptm_phys_id_from_mpidr().
 */
void sptm_register_cpu(u64 phys_id)
{
	sptm_call(SPTM_FID_REGISTER_CPU, phys_id, 0, 0, 0, 0, 0);
}

/* SPTM's dense CPU index for phys_id; selects per-CPU SPTM buffers. */
u16 sptm_cpu_id(u64 phys_id)
{
	return (u16)sptm_call(SPTM_FID_CPU_ID, phys_id, 0, 0, 0, 0, 0);
}

/* ---------------------------------------------------------------------------
 * Page-table page lifecycle, matching what XNU does [X][K].
 * -------------------------------------------------------------------------
 */

/*
 * A freshly allocated table page: XNU_DEFAULT -> XNU_PAGE_TABLE, with the
 * level of the new table in the params (XNU: pmap_tt_allocate).
 */
void sptm_pgtable_page_ctor(phys_addr_t pa, unsigned int level)
{
	sptm_retype(pa, SPTM_FT_XNU_DEFAULT, SPTM_FT_XNU_PAGE_TABLE,
		    sptm_retype_params_level(level));
}

/* Must already be unlinked (sptm_unmap_table) and empty. */
void sptm_pgtable_page_dtor(phys_addr_t pa)
{
	sptm_retype(pa, SPTM_FT_XNU_PAGE_TABLE, SPTM_FT_XNU_DEFAULT,
		    SPTM_RETYPE_PARAMS_NULL);
}

/*
 * A full-page user root table (XNU: pmap_tt1_allocate, non-SURT path).
 * The ASID is fixed for the root's lifetime, so Linux must assign ASIDs per
 * mm at creation instead of lazily at context switch.
 */
void sptm_user_root_ctor(phys_addr_t pa, u16 asid, u8 root_flags)
{
	sptm_retype(pa, SPTM_FT_XNU_DEFAULT, SPTM_FT_XNU_USER_ROOT_TABLE,
		    sptm_retype_params_root(SPTM_PT_GEOMETRY_16K, root_flags,
					    asid));
}

void sptm_user_root_dtor(phys_addr_t pa)
{
	sptm_retype(pa, SPTM_FT_XNU_USER_ROOT_TABLE, SPTM_FT_XNU_DEFAULT,
		    SPTM_RETYPE_PARAMS_NULL);
}
