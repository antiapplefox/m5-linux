/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface to Apple's Secure Page Table Monitor (SPTM).
 *
 * Values are pinned against the sources below unless a comment says
 * otherwise (SERIAL_PUTC, the two "by call order" IDs). These are
 * interface facts only; no Apple code is reproduced here.
 *
 *   [X] Apple's published XNU source, xnu-12377.121.6 (macOS 26.5):
 *       osfmk/arm64/sptm/{start_sptm.s, arm_init_sptm.c, pmap/pmap.c}
 *       -> function names, argument order, semantics, calling context.
 *   [K] The macOS 26.5 (25F71) release kernelcaches for T8132 (M4,
 *       kernelcache.release.mac16g) and T8142 (M5, mac17g)
 *       -> dispatch IDs (the x16 value in each XNU stub) and the constants
 *          XNU actually passes at each call site. Both chips agree.
 *   [S] SPTM itself, sptm.t8132/t8142.release: the frame-type name table
 *       (66 entries, SPTM_UNTYPED .. SK_IO; index == numeric value), the
 *       GENTER entry/exit paths, and the dispatch table and handlers.
 *       Identical on both chips where checked.
 *
 * All IDs and constants are specific to that SPTM/XNU release. Re-run
 * analysis/xnu-crosscheck/ when moving to newer firmware.
 *
 * Model ([X]):
 *   - SPTM identifies a CPU address space by the *physical address of its
 *     root translation table*. There is no per-mm "state object" for CPU
 *     page tables; that model belongs to SPTM's GPU (UAT) interface.
 *   - A user root table is a page retyped XNU_DEFAULT -> XNU_USER_ROOT_TABLE,
 *     with geometry, root flags and the ASID packed into the retype params.
 *     The kernel root table is created by SPTM and handed over at boot.
 *   - Lower-level tables are pages retyped XNU_DEFAULT -> XNU_PAGE_TABLE
 *     (params = level) and linked in with sptm_map_table().
 *   - Leaf PTEs are written with sptm_map_page() / sptm_update_region()
 *     and removed with sptm_unmap_region(). The kernel never writes a
 *     translation table directly.
 *   - TLB maintenance stays with the kernel (ordinary TLBI instructions).
 *     SPTM also invalidates by itself after updates unless told to defer
 *     (SPTM_UPDATE_DEFER_TLBI). There is no "broadcast TLBI" SPTM call.
 *   - XNU disables preemption around every SPTM call (each XNU stub bumps
 *     the preemption count before GENTER and drops it after) [K].
 *   - Registers [S]: SPTM saves and restores only the AAPCS64 callee-saved
 *     set (x19-x30, sp, d8-d15) and returns results in x0-x7. Everything
 *     else, including v0-v7, v16-v31 and the upper halves of v8-v15, may
 *     be clobbered, and SPTM's own code uses SIMD (memcpy, AES, SHA). One
 *     exit path zeroes x0-x12 and x18. sptm_call() saves live user FP state
 *     first.
 *   - Interrupts [S][X]: handlers run with the caller's interrupt mask. An
 *     IRQ taken mid-call exits to the kernel's vectors with ELR pointing at
 *     the handler registered via SPTM_FID_REGISTER_XNU_EXC_RETURN, which
 *     must resume the call with "genter #1" (sptm_resume_from_exception).
 */
#ifndef __ASM_SPTM_H
#define __ASM_SPTM_H

#ifndef __ASSEMBLY__
#include <linux/types.h>
#endif

/* ------------------------------------------------------------------------
 * Dispatch IDs: the value XNU loads into x16 before GENTER [K].
 * Name <- function in [X]; confirmed by which XNU functions call each stub
 * and by the argument shapes at those call sites [K]. "By call order": one
 * function makes both calls, and the pairing comes from their order (the
 * source and the binary agree), not from a symbol.
 * ------------------------------------------------------------------------
 */
#define SPTM_FID_RETYPE                     0x01 /* named stub _sptm_retype */
#define SPTM_FID_MAP_PAGE                   0x02 /* pmap_map_bd_with_options, ... */
#define SPTM_FID_MAP_TABLE                  0x03 /* pmap_expand, commpage setup */
#define SPTM_FID_UNMAP_TABLE                0x04 /* pmap_tte_remove, commpage */
#define SPTM_FID_UPDATE_REGION              0x05 /* pmap_protect_options_internal */
#define SPTM_FID_UPDATE_DISJOINT            0x06 /* pmap_page_protect, fast-fault */
#define SPTM_FID_UNMAP_REGION               0x07 /* pmap_remove_range_options */
#define SPTM_FID_UNMAP_DISJOINT             0x08 /* pmap_disjoint_unmap */
#define SPTM_FID_CONFIGURE_SHARED_REGION    0x09 /* pmap_set_shared_region; by call order */
#define SPTM_FID_NEST_REGION                0x0a /* pmap_nest_internal */
#define SPTM_FID_UNNEST_REGION              0x0b /* pmap_unnest_options, tte_trim */
#define SPTM_FID_CONFIGURE_ROOT             0x0c /* pmap_disable_user_jop, MTE */
#define SPTM_FID_SWITCH_ROOT                0x0d /* pmap_switch_internal (tail call) */
#define SPTM_FID_REGISTER_CPU               0x0e /* ml_parse_cpu_topology */
#define SPTM_FID_FIXUPS_COMPLETE            0x0f /* raw GENTER in XNU's _start */
#define SPTM_FID_REGISTER_XNU_EXC_RETURN    0x12 /* arm_init, first SPTM call */
#define SPTM_FID_CPU_ID                     0x13 /* pmap_cpu_data_init */
#define SPTM_FID_SERIAL_PUTC                0x14 /* UNCONFIRMED: 5 console-path sites */
#define SPTM_FID_UPDATE_DISJOINT_MULTIPAGE  0x15 /* batched multi-page updates */
#define SPTM_FID_SET_SHARED_REGION          0x27 /* pmap_set_shared_region; by call order */
#define SPTM_FID_CONDEMN_LEAF_TABLE         0x2b /* pmap_remove_options_internal */
#define SPTM_FID_UNCONDEMN_LEAF_TABLE       0x2c /* pmap_remove_options_internal */
#define SPTM_FID_SERIAL_DISABLE             0x2e /* arm_init, later call */

#ifdef __ASSEMBLY__
/*
 * Boot handshake, for the kernel's SPTM entry path [X][K]. XNU issues this
 * exactly once, from its entry code, immediately after writing its final
 * VBAR_EL1 and after all kernel-text fixups are done. SPTM then validates
 * and locks VBAR and retypes the kernel's executable region to
 * SPTM_XNU_CODE: from that point kernel text can no longer be modified.
 */
	.macro	sptm_fixups_complete
	mov	x16, #SPTM_FID_FIXUPS_COMPLETE
	.inst	0x00201420		// genter
	.endm

/*
 * Resume an SPTM call that an interrupt cut short [S][K]. XNU's registered
 * exception-return handler ends in exactly this instruction when the
 * interrupted thread was inside SPTM. "genter #1"; #0 is a normal call,
 * #2 resumes a TXM thread and #3 an exclave.
 */
	.macro	sptm_resume_from_exception
	.inst	0x00201421		// genter #1
	.endm
#else /* !__ASSEMBLY__ */

/* ------------------------------------------------------------------------
 * Frame types [S]. Index into SPTM's own name table == numeric value.
 * Cross-checked at XNU call sites [K]: XNU_DEFAULT=0x0b (source of almost
 * every retype), XNU_PAGE_TABLE=0x14 / _SHARED=0x15 / XNU_STAGE2_PAGE_TABLE
 * =0x22 (get_sptm_pt_type), XNU_USER_ROOT_TABLE=0x12 -> XNU_SHARED_ROOT_TABLE
 * =0x13 (pmap_set_nested), COMMPAGE_RW/RO/RX=0x1d/0x1e/0x1f, TAG_STORAGE=
 * 0x20, XNU_IOMMU=0x18, TXM_DEFAULT=0x29. SPTM bounds-checks types < 0x42.
 * ------------------------------------------------------------------------
 */
enum sptm_frame_type {
	SPTM_FT_SPTM_UNTYPED                    = 0x00,
	SPTM_FT_SPTM_UNUSED                     = 0x01,
	SPTM_FT_SPTM_DEFAULT                    = 0x02,
	SPTM_FT_SPTM_RO                         = 0x03,
	SPTM_FT_SPTM_CODE                       = 0x04,
	SPTM_FT_SPTM_TXM_CODE                   = 0x05,
	SPTM_FT_SPTM_XNU_CODE                   = 0x06,
	SPTM_FT_SPTM_XNU_CODE_DBG_RW            = 0x07,
	SPTM_FT_SPTM_KERNEL_ROOT_TABLE          = 0x08,
	SPTM_FT_SPTM_PAGE_TABLE                 = 0x09,
	SPTM_FT_SPTM_IOMMU_BOOTSTRAP            = 0x0a,
	SPTM_FT_XNU_DEFAULT                     = 0x0b,
	SPTM_FT_XNU_RO                          = 0x0c,
	SPTM_FT_XNU_RO_DBG_RW                   = 0x0d,
	SPTM_FT_XNU_USER_EXEC                   = 0x0e,
	SPTM_FT_XNU_USER_DEBUG                  = 0x0f,
	SPTM_FT_XNU_USER_JIT                    = 0x10,
	SPTM_FT_XNU_USER_TPRO                   = 0x11,
	SPTM_FT_XNU_USER_ROOT_TABLE             = 0x12,
	SPTM_FT_XNU_SHARED_ROOT_TABLE           = 0x13,
	SPTM_FT_XNU_PAGE_TABLE                  = 0x14,
	SPTM_FT_XNU_PAGE_TABLE_SHARED           = 0x15,
	SPTM_FT_XNU_PAGE_TABLE_ROZONE           = 0x16,
	SPTM_FT_XNU_PAGE_TABLE_COMMPAGE         = 0x17,
	SPTM_FT_XNU_IOMMU                       = 0x18,
	SPTM_FT_XNU_ROZONE                      = 0x19,
	SPTM_FT_XNU_IO                          = 0x1a,
	SPTM_FT_XNU_PROTECTED_IO                = 0x1b,
	SPTM_FT_XNU_COPROCESSOR_RO_IO           = 0x1c,
	SPTM_FT_XNU_COMMPAGE_RW                 = 0x1d,
	SPTM_FT_XNU_COMMPAGE_RO                 = 0x1e,
	SPTM_FT_XNU_COMMPAGE_RX                 = 0x1f,
	SPTM_FT_XNU_TAG_STORAGE                 = 0x20,
	SPTM_FT_XNU_STAGE2_ROOT_TABLE           = 0x21,
	SPTM_FT_XNU_STAGE2_PAGE_TABLE           = 0x22,
	SPTM_FT_XNU_KERNEL_RESTRICTED           = 0x23,
	SPTM_FT_XNU_CPUTRACE_PA_BUFFER          = 0x24,
	SPTM_FT_XNU_CPUTRACE_VA_BUFFER          = 0x25,
	SPTM_FT_XNU_RESTRICTED_IO               = 0x26,
	SPTM_FT_XNU_RESTRICTED_IO_TELEMETRY     = 0x27,
	SPTM_FT_XNU_SUBPAGE_USER_ROOT_TABLES    = 0x28,
	SPTM_FT_TXM_DEFAULT                     = 0x29,
	SPTM_FT_TXM_RO                          = 0x2a,
	SPTM_FT_TXM_RW                          = 0x2b,
	SPTM_FT_TXM_CPU_STACK                   = 0x2c,
	SPTM_FT_TXM_THREAD_STACK                = 0x2d,
	SPTM_FT_TXM_ADDRESS_SPACE_TABLE         = 0x2e,
	SPTM_FT_TXM_MALLOC_PAGE                 = 0x2f,
	SPTM_FT_TXM_FREE_LIST                   = 0x30,
	SPTM_FT_TXM_SLAB_TRUST_CACHE            = 0x31,
	SPTM_FT_TXM_SLAB_PROFILE                = 0x32,
	SPTM_FT_TXM_SLAB_CODE_SIGNATURE         = 0x33,
	SPTM_FT_TXM_SLAB_CODE_REGION            = 0x34,
	SPTM_FT_TXM_SLAB_ADDRESS_SPACE          = 0x35,
	SPTM_FT_TXM_BUCKET_1024                 = 0x36,
	SPTM_FT_TXM_BUCKET_2048                 = 0x37,
	SPTM_FT_TXM_BUCKET_4096                 = 0x38,
	SPTM_FT_TXM_BUCKET_8192                 = 0x39,
	SPTM_FT_TXM_BULK_DATA                   = 0x3a,
	SPTM_FT_TXM_BULK_DATA_READ_ONLY         = 0x3b,
	SPTM_FT_TXM_LOG                         = 0x3c,
	SPTM_FT_TXM_SEP_SECURE_CHANNEL          = 0x3d,
	SPTM_FT_SK_DEFAULT                      = 0x3e,
	SPTM_FT_SK_SHARED_RO                    = 0x3f,
	SPTM_FT_SK_SHARED_RW                    = 0x40,
	SPTM_FT_SK_IO                           = 0x41,
	SPTM_FT_COUNT                           = 0x42,
};

/* ------------------------------------------------------------------------
 * Entry sentinels: SPTM jumps to the kernel's entry point (MMU already on,
 * only the boot-exec segment mapped RX) with a reason code in x0 [X][K].
 *   x0 = SPTM_CPU_BOOT_COLD: x1 = iBoot boot_args, x2 = SPTM boot args
 *   x0 = SPTM_CPU_PANIC:     x1 = panic string, x2 = "local coredump OK"
 * Warm, secondary and hibernate-exit codes also exist, but XNU never tests
 * them: anything neither COLD nor PANIC takes one warm path, which finds the
 * CPU's data by MPIDR_EL1 & 0xffff [X]. A kernel can follow the same rule.
 * ------------------------------------------------------------------------
 */
#define SPTM_CPU_BOOT_COLD                  0
#define SPTM_CPU_PANIC                      4

/*
 * Return codes [X][K]. pmap_map_cpu_windows_copy_internal panics on any
 * nonzero map_page result ("cbnz w0"). The non-managed branch of
 * pmap_enter_options_internal compiles to: < 2 -> committed; 6 ->
 * pmap_remove_range(v, v + 16K) then retry; 7 -> pmap_expand() then retry;
 * 2 -> retry; else panic. The managed branch returns KERN_CODESIGN_ERROR
 * for 3. TABLE_ALREADY_PRESENT, UPDATE_DELAYED_TLBI and the switch_root
 * result bits are only tested in debug builds and are not pinned.
 */
#define SPTM_SUCCESS                        0
#define SPTM_MAP_VALID                      1  /* map_page replaced a valid PTE */
#define SPTM_MAP_FLUSH_PENDING              2  /* old mapping's flush in flight: retry */
#define SPTM_MAP_CODESIGN_ERROR             3
#define SPTM_MAP_PADDR_CONFLICT             6  /* remove the old mapping, retry */
#define SPTM_TABLE_NOT_PRESENT              7  /* expand the table, retry */

/* Most PTEs one update_region/unmap_region call takes: XNU batches up to
 * this many (compares against 0x3f/0x40) and static_asserts it is <= 64.
 */
#define SPTM_MAPPING_LIMIT                  64

/* sptm_map_page() flags [K] */
#define SPTM_MAP_PAGE_NO_OUTPUT             0x1  /* don't report the old PTE */

/* sptm_update_region()/_disjoint() options [K], solved from call sites:
 * 0x2 protect; 0x1 change_wiring; 0x4 unnest; 0x10a = 0x2|AF|DEFER_TLBI;
 * 0x80a = 0x2|AF|ALLOW_PERMISSION_UPGRADE (arm_clear_fast_fault).
 */
#define SPTM_UPDATE_SW_WIRED                0x001
#define SPTM_UPDATE_PERMS_AND_WAS_WRITABLE  0x002
#define SPTM_UPDATE_NG                      0x004
#define SPTM_UPDATE_AF                      0x008
#define SPTM_UPDATE_DEFER_TLBI              0x100
#define SPTM_UPDATE_ALLOW_PERMISSION_UPGRADE 0x800

/* Root-table flags for sptm_configure_root()/sptm_switch_root() and the
 * retype params of a root table [K]. Both handlers reject any bit outside
 * SPTM_ROOT_PT_FLAGS_VALID [S].
 */
#define SPTM_ROOT_PT_FLAG_JOP               0x02
#define SPTM_ROOT_PT_FLAG_NO_TAG_FAULT      0x40
#define SPTM_ROOT_PT_FLAGS_VALID            0x15b

/* Page-table geometry ("attr_idx") [K]: pmap_set_nested_internal computes
 * (page_size == 4K) and passes it straight through.
 */
#define SPTM_PT_GEOMETRY_16K                0
#define SPTM_PT_GEOMETRY_4K                 1

/* A table descriptor for sptm_map_table(): table PA | TABLE | VALID [K]. */
#define SPTM_TTE_TABLE                      0x3

/* ------------------------------------------------------------------------
 * SPTM boot arguments (x2 on a cold boot): byte offsets [X][K]. Each field
 * name comes from the XNU source line that reads it; each offset from the
 * matching load in the kernelcache. The layout depends on the chip: M5
 * adds two memory-tagging fields at 0x2d8, so later fields move by 0x10.
 * ------------------------------------------------------------------------
 */
#define SPTM_ARGS_PREV_PTES                 0x000 /* PA, + PAGE_SIZE * cpu_id */
#define SPTM_ARGS_PHYSMAP_BASE              0x008 /* kernel's physical aperture */
#define SPTM_ARGS_PHYSMAP_END               0x010
#define SPTM_ARGS_FIRST_AVAIL_PHYS          0x018 /* first PA free for the kernel */
#define SPTM_ARGS_TXM_THREAD_STACKS         0x030 /* pointer to array */
#define SPTM_ARGS_CPU_STACK_PAPT_START      0x040 /* SPTM's per-CPU stacks */
#define SPTM_ARGS_CPU_STACK_PAPT_END        0x048
#define SPTM_ARGS_DEBUG_HEADER              0x060
#define SPTM_ARGS_NUM_ASIDS                 0x068 /* u32 */
#define SPTM_ARGS_XNU_TRIGGERED_PANIC       0x198
#define SPTM_ARGS_LIBSPTM_STATE             0x1a0 /* versioned struct */
#define SPTM_ARGS_ROOT_TABLE_PADDR          0x1d8 /* libsptm_state + 0x38: kernel root */

/* T8132 (M4): 0x340 bytes */
#define SPTM_ARGS_T8132_SIZE                0x340
#define SPTM_ARGS_T8132_AUXKC_MH            0x2d8 /* then auxkc_base, auxkc_end */
#define SPTM_ARGS_T8132_HIB_METADATA        0x308
#define SPTM_ARGS_T8132_IO_RANGES           0x318 /* pointer; then u32 count */
#define SPTM_ARGS_T8132_IO_RANGES_COUNT     0x320
#define SPTM_ARGS_T8132_IO_FILTERS          0x328 /* pointer; then u32 count */
#define SPTM_ARGS_T8132_IO_FILTERS_COUNT    0x330
#define SPTM_ARGS_T8132_FEATURE_FLAGS       0x338

/* T8142 (M5): 0x350 bytes */
#define SPTM_ARGS_T8142_SIZE                0x350
#define SPTM_ARGS_T8142_N_TAG_STORAGE_FRAMES 0x2d8 /* u32 */
#define SPTM_ARGS_T8142_FIRST_TAG_STORAGE   0x2e0
#define SPTM_ARGS_T8142_AUXKC_MH            0x2e8 /* then auxkc_base, auxkc_end */
#define SPTM_ARGS_T8142_HIB_METADATA        0x318
#define SPTM_ARGS_T8142_IO_RANGES           0x328
#define SPTM_ARGS_T8142_IO_RANGES_COUNT     0x330
#define SPTM_ARGS_T8142_IO_FILTERS          0x338
#define SPTM_ARGS_T8142_IO_FILTERS_COUNT    0x340
#define SPTM_ARGS_T8142_FEATURE_FLAGS       0x348

/* feature_flags bits tested by arm_init [X][K] */
#define SPTM_FEATURE_LARGE_MEMORY           0x10
#define SPTM_FEATURE_LARGE_MEMORY_KERNONLY  0x20

/*
 * One I/O-range record (the IO_RANGES array), 24 bytes [X]: u64 PA, u64
 * length, u32 attributes (low 16 bits: cache attributes; bit 31 strong
 * sync, 30 carveout, 29 needs hibernating, 28 owned, 27 not I/O, 26
 * prohibit hibernation write), u32 four-character code. SPTM checks device
 * mappings against this table.
 */

/*
 * Retype parameters (one u64, passed in x3) [K]:
 *   bits  7:0   level            (page-table pages)
 *               geometry/attr    (root tables)
 *   bits 23:16  root-table flags (SPTM_ROOT_PT_FLAG_*)
 *   bits 47:32  ASID             (user root tables)
 * Zero means "no parameters" (SPTM_RETYPE_PARAMS_NULL in XNU).
 */
#define SPTM_RETYPE_PARAMS_NULL             0

static inline u64 sptm_retype_params_level(unsigned int level)
{
	return (u64)(level & 0xff);
}

static inline u64 sptm_retype_params_root(u8 geometry, u8 root_flags, u16 asid)
{
	return (u64)geometry | ((u64)root_flags << 16) | ((u64)asid << 32);
}

/*
 * SPTM's notion of a CPU's physical ID: XNU passes cpu->phys_id, which on
 * these SoCs is MPIDR_EL1 & 0xffff (Aff0 | Aff1 << 8) -- the same mask its
 * warm-boot path uses to find a CPU's data [K].
 */
static inline u64 sptm_phys_id_from_mpidr(u64 mpidr)
{
	return mpidr & 0xffff;
}

/*
 * Declared unconditionally so shared code can write
 * "if (sptm_present()) sptm_map_page(...)": with the option off,
 * sptm_present() is constant false and the calls are discarded.
 */

/* Raw call: GENTER with fid in x16, up to six arguments, result in x0. */
u64 sptm_call(u64 fid, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5);

void sptm_mark_booted(void);

/* --- Frame typing -------------------------------------------------------- */
void sptm_retype(phys_addr_t pa, enum sptm_frame_type cur,
		 enum sptm_frame_type new, u64 params);

/* --- Translation-table updates (root = PA of the address space's root) -- */
u64 sptm_map_page(phys_addr_t root, u64 va, u64 pte, u64 flags);
u64 sptm_map_table(phys_addr_t root, u64 va, unsigned int level, u64 tte);
u64 sptm_unmap_table(phys_addr_t root, u64 va, unsigned int level);
u64 sptm_unmap_region(phys_addr_t root, u64 va, unsigned int nr_ptes,
		      u64 flags);
u64 sptm_update_region(phys_addr_t root, u64 va, unsigned int nr_ptes,
		       phys_addr_t templates_pa, u64 options);

/* --- Address-space activation ------------------------------------------- */
/*
 * (flags, mask): bits in mask are set to their value in flags. [X]:
 * disabling JOP is configure_root(ttep, 0, JOP); enabling MTE is
 * configure_root(ttep, MTE, MTE). [S] settles it for both calls:
 * configure_root stores (old & ~arg2) | (arg1 & arg2), and switch_root
 * uses (root_flags & ~arg2) | arg1 for this activation only.
 */
u64 sptm_switch_root(phys_addr_t root, u64 flags, u64 mask);
u64 sptm_configure_root(phys_addr_t root, u64 flags, u64 mask);

/* --- CPUs ---------------------------------------------------------------- */
void sptm_register_cpu(u64 phys_id);
u16 sptm_cpu_id(u64 phys_id);

/* --- Exceptions: register the VA of a stub ending in sptm_resume_from_exception */
void sptm_register_exc_return(unsigned long handler_va);

#ifdef CONFIG_ARM64_APPLE_SPTM

bool sptm_present(void);

/* --- Convenience: page-table page lifecycle ----------------------------- */
void sptm_pgtable_page_ctor(phys_addr_t pa, unsigned int level);
void sptm_pgtable_page_dtor(phys_addr_t pa);
void sptm_user_root_ctor(phys_addr_t pa, u16 asid, u8 root_flags);
void sptm_user_root_dtor(phys_addr_t pa);

#else  /* !CONFIG_ARM64_APPLE_SPTM */

static inline bool sptm_present(void) { return false; }
static inline void sptm_pgtable_page_ctor(phys_addr_t pa, unsigned int level) { }
static inline void sptm_pgtable_page_dtor(phys_addr_t pa) { }
static inline void sptm_user_root_ctor(phys_addr_t pa, u16 asid, u8 root_flags) { }
static inline void sptm_user_root_dtor(phys_addr_t pa) { }

#endif /* CONFIG_ARM64_APPLE_SPTM */

#endif /* __ASSEMBLY__ */
#endif /* __ASM_SPTM_H */
