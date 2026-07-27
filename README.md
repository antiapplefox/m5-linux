# m5-linux — Linux on Apple M4 / M5

Reverse-engineering notes, m1n1 scaffolding, and a planning track for running
Linux on Apple Silicon Macs that ship the **Secure Page Table Monitor (SPTM)**
— M4 family, M5 family, and (under current macOS) M2 / M3 family too. Built
on, and intended to feed back into, the [Asahi Linux](https://asahilinux.org/)
project.

> **Status:** the static reverse-engineering picture is closed end-to-end,
> and both code artifacts (m1n1 SPTM-shim patches and the Linux
> `arch/arm64/mm/sptm.c` scaffold) **build clean against current upstream
> trees**. No hardware bring-up yet. All findings are from publicly-
> available IPSW firmware; no Apple binaries are redistributed here.

---

## What this is for

Starting with M4 (and back-deployed to M2/M3 in macOS 26.0+), Apple's SPTM
runs at a privilege level (**GL2**) above EL2 — above the OS, above any
hypervisor. Asahi's existing approach for M1–M3 (boot macOS as a guest under
m1n1, intercept MMIO accesses to reverse-engineer hardware) **does not work
once SPTM is active**: SPTM owns the page tables and won't let a hypervisor
silently observe macOS.

The path forward, proposed publicly by Sven Peter at CCC 2025, is an
**XNU-shim**: a minimal stub that satisfies SPTM's boot protocol without
running real macOS, then transfers control to Linux. This repo works out
what that shim has to do, from static analysis of Apple's firmware.

## The headline findings

Mostly from the 25F71 (macOS 26.5) Universal Mac IPSW, statically.
Findings 18–23 come from the target machine's own 25B78 firmware and its
live device tree instead; each says which. **Finding 24 is the first
result produced by changing the state of the machine rather than
reading it.**

1. **SPTM is extractable.** `Firmware/sptm.<chip>.release.im4p` is
   **LZFSE-compressed and NOT encrypted** — decompresses to a clean ARM64e
   `MH_EXECUTE` Mach-O (~1.2 MB). Source version `611.120.6` is identical
   across M3, M4, and M5; per-chip binaries differ only in chip constants.
2. **iBoot is extractable.** Same story: LZFSE-compressed, unencrypted,
   raw ARM64 (`mBoot-18000.120.36`, ~3 MB).
3. **The boot handoff `(subsys=0, idx=0xf)` is a single `genter`** —
   parameterless from the OS side. It does **not** flip enforcement;
   iBoot's `sptm_bootstrap_late` already set `enforce_after` (bit `0x800`
   in the global stage register at `0xfffffff027104000`) before the OS
   ever ran. The OS-side shim's full SPTM responsibility is that one call.
4. **SPTM has no permanent passthrough / audit-only mode.** Bootstrap is
   monotonic; configuration knobs (`mapping-enforcement-mode`,
   `uat-enforce-gpu-carveout`) tune subsystems, not global enforcement.
5. **No non-XNU supervisor domain exists.** Frame types are only
   `XNU_*` / `SPTM_*` / `TXM_*`, and the loaded-region domains are only
   the six of finding 13, with XNU's slot the sole one permitted to make
   the boot handoff (finding 12). There is no seventh domain to be.
   **Linux must masquerade as XNU.** (This finding originally rested on an
   `EXEC_MODE_*` enumeration that does not exist — see the retraction in
   finding 17. The conclusion survives; the evidence for it is now the
   frame-type and domain tables, both of which are real.)
6. **iBoot's SPTM setup is gated on the kernel image being a properly-
   shaped Boot Kernel Collection.** iBoot's `load_kernelcache` rejects
   the image (panics) if it isn't `MH_FILESET` with the standard Apple
   segment layout. m1n1 must be packaged as an SPTM-aware BootKC for
   iBoot to register it with SPTM. Permissive boot policy gates *which*
   image iBoot accepts, not the SPTM-init path. The packager is at
   `scripts/pack-bootkc.py`, the structural checker at
   `scripts/check-bootkc.py`, and the full RE writeup in
   `docs/bootkc-packaging.md`. (Earlier claim of a literal
   `kc_layout->present` field has been downgraded — `__DATA_SPTM` is
   all-zero on disk and runtime-populated.) **The measured shape here has
   since been re-grounded on the target's own firmware — see finding 18.**
7. **Per-SoC activation timeline** (BuildManifest diff across releases):
   M2 had SPTM in its boot chain by 15.0; M4 was born with it (15.2);
   **M3 only got SPTM at macOS 26.0** (none from launch 14.1 through
   15.6). Rollout was not newest-first. M1 base (`t8103`) never got it —
   the platform Asahi's hypervisor was built on.
8. **Complete `(subsys, idx)` enumeration**: 148 unique call numbers
   across 9 subsystems, labeled by XNU caller-function names. See
   `analysis/sptm/sptm-call-numbers.csv` and
   `analysis/sptm/sptm-subsys0-labels.csv`.
9. **Frame-type IDs recovered — and they are release-versioned.** The
   full numeric frame-type table comes straight out of the `const char *`
   array SPTM's `type_id_to_string` indexes (`__DATA_CONST,__const`);
   array index == ID. 25F71 has **66 types (0..65)**, matching the `< 0x42`
   bound seen in the `sptm_retype` handler. The mapping is **identical
   across all 11 SPTM-bearing SoCs** but **shifts between macOS
   releases** — 26.2 had 64 types and 26.5 inserted two *mid-table*,
   moving 47 existing IDs. A stale ID is still a valid ID, so a firmware
   mismatch silently retypes pages wrong rather than erroring. Hence the
   port must resolve types by name per firmware.
   See [`docs/frame-types.md`](docs/frame-types.md).
10. **There is no `XNU_UAT_STATE` frame type.** The 66-entry table has no
    such entry; the `uat_state_*` strings are function names. Per
    `uat_validation.c` assert operands, a UAT state object lives in the
    type-specific data of an IOMMU-class frame
    (`*iommu_frame_tsd(state_object_handle)`), carries its own separate
    `type` enumeration, and is guarded by a `UAT_STATE_LOCKED` state
    machine. This corrects step 2 of `sptm_uat_init_state()`.
11. **The SPTM call number is wider than this repo modelled — and the
    missing field is a target domain.** `dispatch_table_lookup` validates
    and decodes it as: bits 0..31 call index, bits 32..35 `table_id`
    (< 16), bits 36..39 **must be zero**, bits 48..55 the **target
    domain** (<= 4). It then indexes
    `dispatch_table[target_domain][table_id]` — 5 rows × 16 slots ×
    24-byte cells (`+0` PAC-signed entry point, `+8` a permission bitmask
    tested as `(perms >> caller_domain) & 1`). The fixed array is
    `0xfffffff027099470`, exactly 5 × 384 = 1920 bytes, ending where the
    indirect table pointer begins. `SPTM_PACK()` now models the field.
    See [`docs/dispatch.md`](docs/dispatch.md).
    *(Supersedes an earlier draft of this finding which claimed the shim
    had to register an XNU-facing dispatch table before any SPTM call
    would work. It does not: SPTM installs its own tables during
    bootstrap, via `sptm_register_dispatch_table(table_id, entry,
    permissions)` writing to the row given by the current domain. That
    draft also read the bound as `< 4`; it is `<= 4`.)*
12. **The domain state machine has 23 states and 15 events, and no generic
    "guest OS" state.** Recovered the full `STATE_*`/`EVENT_*` enumeration.
    The only OS-kernel state is `STATE_XNU`; every path in and out is
    spelled `*_BY_XNU` — the same "Linux must *be* XNU" conclusion the
    caller-domain analysis reached, arrived at independently.
    `STATE_SK_BOOTSTRAP` and `STATE_TXM_BOOTSTRAP` are distinct states
    preceding `STATE_XNU`, which is *evidence* (not proof — the transition
    table is also `__LATE_CONST`) that the shim must load Apple's real
    signed SK and TXM and replace only XNU. Unlike frame types, these IDs
    are stable across both SoCs and the 26.2→26.5 release boundary.
13. **SPTM's domain numbering, recovered — Linux is domain 1.** This was
    the repo's highest-value unknown, because it decides the target-domain
    field of every call number and which permission bit Linux needs.
    `sptm_register_dispatch_table` bounds the caller domain (`cmp w22, #5`
    → *"Caller domain exceeds array dimensions"*) and then indexes a
    `const char *` array at vm `0xfffffff02701d290` by it, so the same
    index-is-the-value technique used for frame types applies:
    **0 `SPTM-rx`, 1 `BootKC-rx`, 2 `TXM-rx`, 3 unnamed, 4 `SPTM-rx`**
    (a second region), with 5 written on fault paths as a "no domain"
    poison. Linux replaces XNU, so it runs in the `BootKC-rx` slot —
    domain 1 — and targets domain 0. The bootstrap registrations
    independently confirm it: `table_id 0` was installed with permissions
    `0x02` = `1 << 1`, callable from domain 1 and nothing else. So
    `SPTM_PACK(0x0, idx)` is now *verified* rather than assumed, and
    `table_id 0` is specifically the XNU-facing table.
    Corollaries: the domain byte lives at `+0xa30` in a per-CPU context
    block (array at `0xfffffff02710a180`, stride 5696, up to 10 CPUs)
    reached via `S3_6_C15_C11_1`, falling back to `TPIDR_EL2` when
    `S3_6_C15_C8_0` reads zero — a detail the shim has to match. And the
    state-machine transition descriptor is 32 bytes with *separate*
    `next_state` (< 23) and `next_domain` fields, so the 23 states and the
    5 domains are different enumerations.
    See [`docs/dispatch.md`](docs/dispatch.md).

14. **Violation codes drift mid-table too — and there are two separate
    violation namespaces.** SPTM reports policy failures by number, and
    both numbering schemes are recoverable by the index-is-the-value
    technique: 111 general violations (110 named) and 39 T8110-DART
    violations on 25F71, byte-identical across all 11 SoCs. But the
    general table has the same version instability as the frame types —
    **84 of 105 shared codes changed meaning between macOS 26.1/26.2 and
    26.5** (106 codes named on 25B78 and 25C56, 110 on 25F71), first
    divergence at code 21, where `VIOLATION_INVALID_IO_FILTER_ENTRY` was
    *inserted* and shifted everything below it. Violation 24 is
    `VIOLATION_ILLEGAL_RETYPE_PINNED` on 26.5 and `VIOLATION_ILLEGAL_MAP`
    on 26.1/26.2. The DART namespace is separate and so far append-only
    (38 → 39), so it is safe to read across releases; the general one is
    not. This is a trap with no failure mode: decoding a panic against the
    wrong firmware silently yields a different, entirely plausible name.
    Hence [`scripts/sptm-decode.py`](scripts/sptm-decode.py) takes a
    `--build`, defaults to *this machine's own* build when its tables are
    checked in, prints which build it chose and why, and refuses a build
    it has no tables for. `scripts/test-sptm-decode.py` asserts the builds
    still disagree.

15. **Upstream m1n1's `EARLY_UART_BASE` for T8142 (M5) is wrong.** Upstream
    groups T8142 with T8140 (A18 Pro) and gives both `0x385200000`. From
    `DeviceTree.j704ap.im4p` (25F71), `/arm-io/uart0` has `reg.addr`
    `0x195200000` in arm-io child space, and `/arm-io`'s first `ranges`
    entry maps child `0x0` → parent `0x210000000`, so the physical UART is
    **`0x3a5200000`**. `0x385200000` implies an arm-io base of
    `0x1f0000000` — T8140's, not T8142's. This matters more than its size
    suggests: `EARLY_UART_BASE` is the first address m1n1 touches, so
    getting it wrong yields *no serial output at all*, which is
    indistinguishable from a hang and would misdirect all early bring-up
    debugging. Upstream's other M4/M5 values check out against the same
    method (`T6040/T6041 = 0x429200000`, `T6050/T6051 = 0x505200000`);
    only T8142 differs. Fixed in
    [`m1n1-patches/0001`](m1n1-patches/0001-soc-fix-T8142-early-uart-base.patch),
    which is now the *only* thing that patch does — see below.

16. **The drift is not per-point-release — 26.1 and 26.2 are identical,
    26.5 is not.** Builds 25B78 (26.1) and 25C56 (26.2) are *byte-identical*
    in both the frame-type and the general-violation table; all of the
    renumbering above happened between 26.2 and 26.5. This is worth stating
    because it removes the most tempting shortcut: adjacency of version
    numbers is not evidence that IDs match. 26.2 and 26.5 are three point
    releases apart and disagree about 47 of 64 frame types; 26.1 and 26.2
    are one apart and agree about everything. Only the build string is
    evidence. Domains, states and events remain stable across all three
    releases and all SoCs, now confirmed on 25B78 as well (finding 13).

    The scaffold is pinned to **25B78**, the firmware on the target
    machine (Mac17,2 / j704ap, macOS 26.1) — not to the newest release —
    via [`scripts/gen-frame-types.py`](scripts/gen-frame-types.py), which
    regenerates the enum from the CSV with the human annotations keyed by
    *name* so they survive renumbering. The most load-bearing consequence:
    `VIOLATION_ILLEGAL_DISPATCH_PERMISSION`, the violation the shim is
    expected to hit at the boot handoff (finding 12), is code **41** on
    this machine and **43** on 25F71.

17. **Retraction: there is no `sptm_exec_mode` enumeration.** An earlier
    revision of `asm/sptm.h` carried a 7-value `enum sptm_exec_mode` and
    claimed its names came from the SPTM binary. They did not — searching
    25B78 for `exec_mode` / `EXEC_XNU` / `_TPRO` yields exactly one hit, the
    `caller_domain: %d` panic format string, printed as a bare number with
    no name table beside it. The retracted names had been synthesized from
    frame-type names, which is how the list came to include `XNU_USER_TPRO`,
    a type that does not exist on 25B78 at all. What `caller_domain`
    actually is: the loaded-region domain 0..5 of finding 13. Recorded here
    rather than quietly deleted, because a fabricated table that *looks*
    recovered is worse than an admitted gap.

18. **The BootKC shape is now measured, on the exact board and firmware.**
    Finding 6 said m1n1 must be packaged as a BootKC but described the
    target from a T8132 / 26.5 kernelcache — a different chip *and* a
    different release, which after finding 16 is precisely the wrong kind
    of ground truth. The reference is now `kernelcache.release.mac17g`
    from **25B78 / Mac17,2 / j704ap / t8142**, the machine's own. Three
    structural claims changed: `__DATA_SPTM` is **`r--` and file-resident**
    (`filesize == vmsize == 0x54000`, all zeros on disk), not `rw-`
    zero-fill; the chained-fixups blob carries **`seg_count == 9`**, one
    per segment, not `seg_count = 0`; and that blob lives **inside
    `__LINKEDIT`**, not loose at end-of-file. Also: no `LC_SYMTAB`
    anywhere, `LC_BUILD_VERSION` is all zeros, and `LC_UNIXTHREAD.pc`
    equals `__TEXT_BOOT_EXEC.vmaddr` *exactly*.
    [`scripts/check-bootkc.py`](scripts/check-bootkc.py) asserts 22
    invariants derived from that image; all 22 hold on it — which is what
    makes them worth asserting — and all 22 now hold on the packed m1n1
    too. Two structural questions remain guesses, flagged in both the
    script and [`docs/bootkc-packaging.md`](docs/bootkc-packaging.md):
    whether iBoot tolerates m1n1's private `PYLD` segment name, and
    whether a self-referential `LC_FILESET_ENTRY` is walked during
    validation. Passing the checker means the image is *shaped* like a
    BootKC — not that iBoot accepts it, and not that SPTM registers it
    into domain 1.

19. **The LocalPolicy carries the BootKC layout explicitly — iBoot is
    *told* the roles, it does not infer them.** `/usr/bin/kmutil` (the
    tool that installs a custom boot object, `configure-boot`) contains a
    family of four-character Image4 tags:

    ```
    kcbf kcbz   kclf kclz   kcrf kcrz   kcsf kcsz   kcwf kcwz   kcxf kcxz
    kcep        kclo
    ```

    SPTM's own role strings, from `sptm.t8142.release.payload` on 25B78,
    are exactly eight: `BootKC-bx`, `-le`, `-ro`, `-rs`, `-rw`, `-rx`,
    `-entry`, `-virt`. The correspondence is one-to-one and complete —
    six `kc?f`/`kc?z` pairs for the six *regions* (`b`→bx, `l`→le,
    `r`→ro, `s`→rs, `w`→rw, `x`→rx), plus `kcep` for `BootKC-entry` and
    `kclo` for `BootKC-virt`. (That `f`/`z` are offset and size is
    inference from the pairing, not measured; the eight-role match is.)

    Consequence: the segment-name-to-role mapping happens in **userspace,
    in `kmutil`, at install time** — it reads the Mach-O, derives the
    numbers, and writes them into the SEP-signed LocalPolicy. iBoot reads
    tags, not segment names. This reframes finding 18: our segment naming
    matters because *kmutil* parses it, and kmutil is inspectable and
    debuggable, unlike iBoot.

    Two further strings change the Gate 2 procedure:

    - `"You must move to Reduced Security (using Startup Security
      Utility) before installing custom boot objects."`
    - `"By setting a custom boot object, you will be putting your system
      into Permissive Security."`

    So the documented path is **Reduced via the GUI, then `kmutil
    configure-boot` performs the Permissive transition itself** — not a
    manual `bputil -n`. Reduced Security *is* offered in the Startup
    Security Utility on this machine (confirmed on hardware), which is
    the friction we thought we had to route around.

    Finally, `kmutil configure-boot --raw` takes `--entry-point` and
    `--lowest-virtual-address` and reports `"found raw boot object,
    deriving Mach-O boot properties..."`. A flat binary with declared
    entry and load base may therefore be installable without a
    well-formed BootKC at all. **Untested**, and it is not obvious that a
    raw object gets *registered with SPTM* rather than merely mapped —
    which is the thing we actually need.

20. **The six BootKC roles are contiguous *spans*, not per-segment
    labels — and the segment order is therefore load-bearing.** This
    supersedes the role table in finding 18 and the one in
    `docs/bootkc-packaging.md`.

    `kmutil` names exactly six segments, and only six. `__TEXT_EXEC` is
    built as a Swift small string (`bl` helper for `"__TEXT_"`, then
    `movk x0, #0x455f, lsl #48` → `"__TEXT_E"`; `mov x1, #0x4558` /
    `movk #0x43, lsl #16` → `"XEC"`; `movk #0xeb00, lsl #48` where
    `0xEB = 0xE0|11` is the small-string discriminator for a length-11
    string). `__TEXT_BOOT_EXEC` is 16 bytes, too long to inline, so it
    is the one literal. `__DATA_CONST` appears **nowhere** — not as a
    literal, and not as an inline small string (all four required `movk`
    immediates, including the distinctive `0x435f`/`0x4e4f`/`0x5453`,
    have zero occurrences in the arm64e slice).

    The reason it needs no name: it is *interior*. Measured on the
    BootKC this machine actually boots — sha256
    `d457335f…3d214d`, 120,668,160 bytes — the nine segments are
    contiguous in both VMA and file offset, every one has
    `filesize == vmsize`, and six spans tile the file exactly:

    | role | anchor segment | file range | size |
    | --- | --- | --- | --- |
    | ro | `__TEXT` | `0x0`–`0x1808000` | `0x1808000` |
    | rs | `__DATA_SPTM` | `0x1808000`–`0x185c000` | `0x54000` |
    | rx | `__TEXT_EXEC` | `0x185c000`–`0x51b0000` | `0x3954000` |
    | bx | `__TEXT_BOOT_EXEC` | `0x51b0000`–`0x51b8000` | `0x8000` |
    | rw | `__PRELINK_INFO` | `0x51b8000`–`0x5a34000` | `0x87c000` |
    | le | `__LINKEDIT` | `0x5a34000`–EOF | `0x18e0000` |

    `0x8000 + 0xc9c000 + 0xb64000 = 0x1808000` — the ro span closes
    exactly on `__DATA_SPTM`'s file offset, and `le` ends exactly at the
    120,668,160-byte file length. `__PRELINK_TEXT`, `__DATA_CONST` and
    `__DATA` are swallowed by the span that precedes them.

    Consequence: a BootKC whose segments are in the wrong *order* is not
    merely unusual, it is incoherent. Our packed m1n1 produced an `rx`
    span covering read-only data and two spans of **negative length**,
    while passing all 22 of the previous invariants. `check-bootkc.py`
    now asserts canonical order, `filesize == vmsize`, VMA+file
    contiguity, anchor presence and anchor monotonicity — 27/27 on
    Apple's reference, 4 correct failures on ours.

    That `f`/`z` are offset and size remains inference from the pairing.
    Name-based anchoring is now measured, not inferred.

21. **Prior art: the XNU-shim approach, which sidesteps most of this.**
    [`rusch95/asahi_neo`](https://github.com/rusch95/asahi_neo) targets
    A18 Pro rather than t8142, and is explicit that *"nothing runs yet"*
    — but it independently reaches the same diagnosis (SPTM at GL2 owns
    the page tables and must be initialised by XNU) and proposes a
    better artifact:

    > "The kernelcache we sign for Permissive Security contains a
    > stripped XNU + our shim object linked in." … "We let that
    > initialization complete, intercept at the last safe moment, and
    > pivot to Linux."

    Rather than *forging* a BootKC, take Apple's real kernelcache, link
    a shim in as a kext, let XNU bring SPTM up through its own supported
    path, and intercept late (around `IOPlatformExpert::start()`).

    This dissolves three of our open risks at once: segment layout is
    Apple's own so finding 20 cannot bite; iBoot's deep validator is
    satisfied because the artifact genuinely *is* an XNU kernelcache;
    and SPTM domain-1 registration — the central unsolved question of
    findings 5 and 18 — happens through XNU's normal startup instead of
    a cold handoff we would have to reverse-engineer. It also removes
    m1n1 from the critical path entirely.

    What it does **not** solve: mapping the Linux payload and
    transferring control from a fully-booted XNU context is still
    unsolved by anyone; Permissive Security is still required (same
    recovery-mode procedure as `scripts/gate2-install.sh`); and the
    t8142 device tree and drivers are untouched by any of it.

    Further reference material found alongside it, none of which this
    repo had previously cited: [*Modern iOS Security: SPTM, TXM and
    Exclaves* (arXiv 2510.09272)](https://arxiv.org/pdf/2510.09272),
    [Dataflow Forensics' SPTM series](https://www.df-f.com/blog/sptm4),
    and [Sven Peter on SPRR and
    GXF](https://blog.svenpeter.dev/posts/m1_sprr_gxf/) — the original
    writeup the GL0/GL1/GL2 model in this repo rests on.

22. **We can build BootKCs with Apple's own tooling, on a machine Apple
    never shipped a KDK for — and doing so turns findings 19 and 20 from
    inference into fact.** `kmutil create` refuses to run without a
    Kernel Debug Kit matching the running build, and Apple never
    published one for 25B78, the build this M5 ships; developer.apple.com
    offers only the 26.1 betas 25B5062e and 25B5057f.

    That refusal is not a signature check or an entitlement check. It is
    a directory probe, and `kmutil`'s own `os_log` output names exactly
    what it probes for:

        matching KDK not found in /Library/Developer/KDKs
        <kdk> Dev Kit does not contain <kdk>/System/Library/Extensions/
            System.kext/PlugIns/Libkern.kext/Libkern

    with the layout given by the path strings embedded in the binary:
    `Library/Developer/KDKs/`, `System/Library/CoreServices/
    SystemVersion.plist` (read for `ProductBuildVersion`), and
    `System/Library/Kernels/`.

    Every one of those files already ships in macOS. The machine carries
    `/System/Library/Kernels/kernel.release.t8142` — the exact 25B78
    kernel for this SoC — and the full `System.kext` pseudo-kext tree.
    The *only* thing missing is the pseudo-kext executables, which is
    precisely what a KDK adds. `scripts/build-bootkc-kmutil.sh` assembles
    a synthetic KDK from the system's own files inside a shadow root and
    points `kmutil` at it with `-R`. Nothing outside the output directory
    is written, `/Library/Developer` is never touched, and no `sudo` is
    involved.

    The result is a genuine `MH_FILESET` arm64e `KER00` collection with
    the same nine segments in the same order as Apple's, including
    `__DATA_SPTM` at **exactly `0x54000`** — byte-for-byte the same size
    as in Apple's shipping BootKC, because it is the SPTM interface
    region and its shape is fixed by the monitor, not by the payload.

    Built with `--split-ro-rx-tags --img4-encode`, the IM4P carries all
    fourteen `kc*` tags, and they match the span partition **exactly**:

    | role | letter | tag off (`f`) | tag size (`z`) |
    | --- | --- | --- | --- |
    | ro | `r` | `0x0` | `0x294000` |
    | rs | `s` | `0x294000` | `0x54000` |
    | rx | `x` | `0x2e8000` | `0x9bc000` |
    | bx | `b` | `0xca4000` | `0x8000` |
    | rw | `w` | `0xcac000` | `0x26c000` |
    | le | `l` | `0xf18000` | `0xb0000` |

    plus `kclo = 0xfffffe0007004000` (the lowest `vmaddr`) and
    `kcep = 0xfffffe0007ca8000` (the base of `__TEXT_BOOT_EXEC`). The six
    spans tile the file exactly — 16,547,840 bytes, no gaps, no overlap.

    This settles several things at once. The `<role>f`/`<role>z` reading
    of the tag names is confirmed rather than inferred. `kclo`/`kcep` are
    confirmed a second way, independently of the `configure-boot` help
    text. The span partition of finding 20 is no longer an observation
    about one artifact we were handed — it is a property of what Apple's
    packager *produces*, demonstrated on an artifact we built ourselves
    and can rebuild at will. And the entry point living at the base of
    `__TEXT_BOOT_EXEC` explains why that segment exists at all.

    `scripts/verify-kc-tags.py` re-derives the spans from the Mach-O load
    commands and diffs them against the emitted tags, so the claim is
    checked against the artifact on every run instead of being trusted
    from a table.

    Caveat, stated plainly: the pseudo-kext binaries in the synthetic KDK
    are stand-ins, not real KPI symbol stubs, so this builds
    explicit-only collections — the kernel and nothing else. That is the
    shape we want for a minimal BootKC, but linking actual kexts will
    need genuine stubs. Nothing here has been booted.

23. **AIC3 is not a from-scratch reverse-engineering job. The whole
    critical path is recoverable from shipped symbols.** `docs/aic3.md`
    now carries the register map, the field layouts, the interrupt
    acknowledge protocol, the masking semantics and the IPI registers for
    the t8142 interrupt controller — the one block on the bring-up
    critical path with no upstream Linux support and no public
    documentation.

    Two independent sources, which agree: Apple's
    `com.apple.driver.AppleInterruptControllerV3`, which ships
    **unstripped — 544 symbols, panic format strings intact** — and this
    board's own ADT node, which names every offset and stride.

    The controller sits at `0x3_8100_0000` for `0x1cc000` bytes. Beyond
    the globals, each die owns a `0x4a00`-byte block: a 4096-entry `u32`
    config array followed by five 4096-bit bitmaps — `SW_SET`, `SW_CLR`,
    `MASK_SET`, `MASK_CLR`, `HW_STATE`. Those are the same five registers
    AIC1 and AIC2 have, in the same order. AIC3 keeps the register model
    and puts it behind a per-die stride.

    `AIC_IACK` at `0x40000` is read-to-acknowledge, with no separate EOI
    write, and the word it returns packs the IRQ in bits `0..11`, the
    vector type in `16..18` (`1` = hardware interrupt, `0` = drained) and
    the die in `24..26`. `handleInterrupt` loops on it until the type
    field reads zero. Masking is write-1-to-act — `enableVector` writes a
    bare `1 << bit`, never a read-modify-write, so a driver that tries to
    preserve neighbouring bits is wrong.

    Three independent numbers agree on 4096 interrupts per die: the die
    stride minus the bitmaps, the bitmap width, and the IACK IRQ field.
    That is the check that makes this a measurement rather than a
    reading of one function.

    The generalisable part is the method. `docs/t8142-hardware.md`
    originally called AIC3 "a real reverse-engineering job rather than a
    compatible-string addition", and `docs/aic3.md` in turn called the
    IACK protocol "the single most important remaining piece". Both
    estimates were wrong the same way: Apple ships the driver with its
    symbols and its panic format strings, and the format strings name the
    fields while their arguments show the bit extractions. Before
    budgeting an Apple block as a hard RE job, run `llvm-nm` and
    `strings` on it.

    Untested against hardware, like everything else here. One claim in
    that document is an inference from absence rather than a reading —
    that this AIC reports `AIC_REV & 0xff < 0x0b`, deduced because the
    driver would otherwise demand an `aic-numdies` property the ADT does
    not carry and would panic at boot. It is flagged as such in place.

24. **A custom boot object can be installed on M5. `coih` is
    settable.** Measured on the target machine, 2026-07-27, by running
    the §5 experiment from 1TR. This is the first finding here that came
    from changing the machine rather than reading it.

    `kmutil configure-boot -c <boot object> -v /Volumes/SPTMTest`
    completed, and `bputil -e` now reports on the `SPTMTest` volume
    group:

    | field | before | after |
    |---|---|---|
    | `coih` (CustomKC or fuOS Image4 Hash) | `absent` | `E6554B97…D07F6764CF` |
    | `nsih` (Next Stage Image4 Hash) | `5A951FA1…` | `5A951FA1…` — **unchanged** |
    | Security Mode | Reduced | Permissive |
    | 3rd Party Kexts Status | Enabled | Enabled |

    **`nsih` not changing is the informative part.** A custom boot object
    is *additive*: it does not displace the kernelcache the volume group
    already boots. `nsih` still names the same Image4, and
    `/System/Volumes/Preboot/7D9150A4-…/boot/5A951FA1…/` is still the
    boot-objects directory it pointed at before the run. `coih` is a
    second, separate slot. Whatever consumes it does so alongside the
    normal next-stage object, not instead of it — which is consistent
    with the name (`CustomKC or fuOS`) and with `fuOS` being a
    "firmware-update OS" that runs *and then hands back*.

    This matters because `coih` was the project's scoreboard. Every dump
    taken of this machine before today read `absent` on both volume
    groups, and it was an open question whether the LocalPolicy on an
    SPTM-era Mac would accept a custom boot object at all, or whether
    Apple had closed the path that Asahi's generation relied on. It has
    not been closed.

    The payload under test was **deliberately not ours**: it is
    byte-identical to the kernelcache that already boots that volume
    group (sha256 `d457335f…3d214d`, 120,668,160 bytes), verified by
    extracting the IM4P payload from the volume's own Preboot tree. So
    the only variable was the installation mechanism.

    `kmutil`'s own progress output is worth recording, because it is the
    path our artifacts will take:

        found valid Mach-O binary, deriving Mach-O boot properties...
        wrapping boot object payload...
        going to change bootpolicy to permissive...
        updating local machine policy...
        installing boot object...
        done.

    It parses the Mach-O, **derives** the entry point and lowest virtual
    address from it rather than being told, wraps it in Image4, and
    re-signs the LocalPolicy. The `--raw` path with explicit
    `--entry-point` and `--lowest-virtual-address` exists for objects
    that are not Mach-Os; we do not need it.

    Three limits on what this proves. It proves **installation**, not
    **boot** — the policy accepted the object; whether iBoot and SPTM
    then execute it is a separate claim. It was done on the secondary
    volume group only; `Macintosh HD` was confirmed unchanged in the
    same `bputil -e` output, still Full Security with `coih: absent`.
    And it required 1TR: `kmutil configure-boot` is recoveryOS-only
    (`OVERVIEW: Configure custom boot object policy (recovery-mode
    only)`), because re-signing a LocalPolicy needs the Owner Identity
    Key, which the SEP releases only to a physically-present user in
    recovery. Root under a booted macOS is not sufficient and there is
    no flag that changes that.

    Follow-up worth doing: determine whether `coih` is a pure function of
    the payload. If it is the Image4 hash of the wrapped object and
    carries no per-boot nonce, we can compute the expected `coih` offline
    and verify an artifact installed correctly without a reboot.

25. **A boot object we modified executed on the machine. iBoot loads it
    as `fuos`, in place of `krnl`.** Measured 2026-07-27 on the target
    machine, immediately after finding 24. This is the point where the
    project stopped being static analysis.

    Finding 24 left an ambiguity it could not resolve: the installed
    payload was byte-identical to `nsih`, so a successful boot was
    consistent with iBoot running our object *or* ignoring it. The
    resolution was to install a payload that is observably ours —
    `scripts/patch-version-string.py` rewrites `PDT` → `M5L` in the
    timezone field of XNU's version string, **6 bytes total** across the
    two copies of that string, file size and every Mach-O offset
    unchanged (`cmp -l` output is 6 lines).

    Booting `SPTMTest` then gives:

        Darwin Kernel Version 25.1.0: Mon Oct 20 19:34:03 M5L 2025; ...

    Three signals agree, and the second is the interesting one:

    | signal | result |
    |---|---|
    | `uname -v` | `M5L 2025` — our bytes are running |
    | `boot-object-manifests` | **`krnl` absent, `fuos` present** |
    | `coih` | `3F022320…E6E5A0E8`, the new payload's hash |

    On `Macintosh HD` the device tree lists a `krnl` manifest and no
    `fuos`. On `SPTMTest` with a custom boot object installed, that is
    exactly inverted — `krnl` is **gone** and a `fuos` entry appears in
    its place, at a different address and length from any other manifest
    in the node. Every other tag (`sptm`, `trxm`, `ibot`, `lpol`,
    `dtre`, …) is unchanged.

    So the `coih` field name — "CustomKC **or fuOS** Image4 Hash" — is
    literal. A custom boot object is not loaded as a custom kernelcache
    alongside the normal one; it is loaded through the **fuOS**
    (firmware-update OS) path, and it *substitutes for* the kernel
    object. `nsih` staying unchanged (finding 24) is consistent with
    this: `nsih` still describes the kernelcache on disk, but iBoot
    boots `fuos` when `coih` is set.

    `SPTM` and `TXM` still load. We are not replacing the monitor; we
    are being handed control in the kernel's slot underneath it, which
    is precisely the position finding 21's XNU-shim approach assumes,
    and the position `dispatch_table[0][0]`'s `0x02` permission mask
    requires (domain 1, `BootKC-rx`).

    **What this does not prove.** The payload was still Apple's kernel
    with 6 bytes changed, so it satisfies whatever iBoot and SPTM check
    structurally. It does not yet show that an arbitrary Mach-O of our
    own construction boots — that is the next experiment, and it is the
    one that can actually fail. It also required Permissive security on
    that volume group, reached from 1TR; `Macintosh HD` remained at Full
    Security with `coih: absent` throughout, confirmed in the same
    `bputil -e`.

26. **A raw 4-byte probe installs, but `b .` does not give the clean
    hang case. It re-enters the early boot path.** Measured 2026-07-27
    on the target machine by installing `probe-spin.bin` from
    [`scripts/build-probe.py`](scripts/build-probe.py) via
    `kmutil configure-boot --raw`, with both `--lowest-virtual-address`
    and `--entry-point` set to `0xfffffe0007004000`.

    The probe is deliberately minimal: one instruction, `14000000`
    (`b .`). It touches no memory, assumes nothing about registers, and
    cannot fault on its own. The hoped-for success case was therefore a
    silent black-screen hang, which would have meant our bytes had the
    PC and were executing.

    That is **not** what happened. User-observed behaviour was:

    | signal | result |
    |---|---|
    | visible boot | black screen -> Apple logo after ~3 s -> black -> repeat |
    | `panicmedic-telemetry` | byte 1 rose `0x01 -> 0x05` across the run |
    | boot breadcrumbs | repeated `lpol` / `ibot` sequence, no userspace |
    | DiagnosticReports | no panic artifact recovered |

    The exact breadcrumbs are recorded in
    [`analysis/boot-reports/probe-spin-outcome.txt`](analysis/boot-reports/probe-spin-outcome.txt).
    The important part is the ambiguity: this is **not** a normal macOS
    boot, but it is also **not** the clean "our code is spinning" case.
    Either the object is being refused before handoff and the platform
    is retrying, or control reaches us and some later watchdog or policy
    path resets the machine before a panic is persisted.

    So `spin` answered one question and sharpened the next one. Raw
    objects are at least accepted far enough to perturb the boot path,
    but `b .` is not a sufficient discriminator. The next probe is
    therefore `probe-brk.bin`: if `brk #0` behaves differently from
    `spin`, our bytes got control; if it behaves identically, the reset
    is happening before first instruction retirement.

## Relationship to upstream m1n1

Upstream has landed most of what patches 0001–0003 originally carried.
This is a strict improvement and the patches were cut down accordingly:

| was | now |
| --- | --- |
| 0001 added M4/M5 chip IDs + 5 `EARLY_UART_BASE` blocks | upstream has all of them; **only** the T8142 UART correction remains (finding 15) |
| 0002 added `MIDR_PART_T6040..T6051` as `0xFF` placeholders | **retired.** Upstream ships the real part IDs: M4 Pro *Brava Chop* `0x54/0x55`, M4 Max *Brava* `0x58/0x59`, M5 *Hidra* `0x62/0x63`, M5 Pro *Sotra* `0x64/0x65`, M5 Max *Sotra C* `0x68/0x69`. The M5 Max MIDR is no longer an open `TODO(hardware)`. |
| 0003 added M4 Pro/Max + M5 `midr_parts[]` entries | M4 entries are upstream; ours covers the M5 family only, using upstream's names |

The placeholders were **deleted, not disabled** — a `0xFF` define that
shadows a correct upstream value is worse than no patch at all.

Two process notes, because both were real bugs found while doing this:
`scripts/apply-m1n1-patches.py` used to substitute with `str.replace()`
and write the result unconditionally, so when upstream reformatted a line
the patch silently became a no-op *while printing success and recording
its marker*. Patch 0002 had been dead that way for an unknown period.
Every edit now goes through an `anchor()` helper that hard-fails unless it
matches exactly once. And the `.patch` files are no longer hand-maintained
— they are generated from the applier's actual diff against a clean
upstream tree, so the two cannot disagree.

## What's in this repo

```
docs/
  architecture.md            — project overview and chip targets
  sptm-research.md           — the full RE writeup (~700 lines)
  linux-mmu-port-scope.md    — scoping for the Linux MMU port to sptm_uat_*
  frame-types.md             — how the frame-type IDs were recovered, why
                               they can't be hardcoded, and the UAT
                               state-object correction
  dispatch.md                — the domain state machine (23 states/15
                               events) and the boot-installed call-dispatch
                               tables

m1n1-patches/
  0001-soc-fix-T8142-early-uart-base.patch     — M5 UART, upstream is wrong
  0003-chickens-add-M5-family-cpu-entries.patch
  0004-sptm-add-xnu-shim-boot-handoff.patch    — the OS-side shim stub
  (0002 retired; the numbering gap is deliberate. Generated from the
   applier's diff — edit scripts/apply-m1n1-patches.py, not these.)

analysis/
  sptm/                      — extraction scripts + decoded CSVs (call numbers,
                               labels, frame-type tables). Apple firmware
                               payloads gitignored.
    extract-frame-types.py   — recover frame-type ID<->name from a payload
    frame-types-25B78.csv    — 64 types, macOS 26.1 — THE PINNED BUILD, the
                               firmware on the target M5 (Mac17,2 / j704ap)
    frame-types-25C56.csv    — 64 types, macOS 26.2 (identical to 25B78)
    frame-types-25F71.csv    — 66 types, macOS 26.5 (drift reference)
    extract-domains.py       — recover the domain numbering from a payload
    domains-25B78.csv        — 5 domains + poison; identical on all 8 SoCs
    domains-25F71.csv        — same numbering on all 11 SoCs of 26.5
    extract-violations.py    — recover both VIOLATION_* enums from a payload
    violations-25B78.csv     — 107 general (106 named) + 38 DART, macOS 26.1
    violations-25C56.csv     — byte-identical to 25B78, macOS 26.2
    violations-25F71.csv     — 111 general (110 named) + 39 DART, macOS 26.5
    dispatch-states-25F71.csv — 23 states + 15 events
    find-name-tables.py      — generic index-is-the-value table scanner
  iboot/                     — extraction script. Payloads gitignored.
  manifests/                 — BuildManifest diff tooling. Manifests gitignored.

linux-sptm/                  — source-of-truth for arch/arm64/mm/sptm.c +
                               arch/arm64/include/asm/sptm.h + README. Applied
                               into a kernel tree by scripts/apply-linux-sptm.py.

scripts/
  apply-m1n1-patches.py      — idempotent installer; clone Asahi m1n1, apply
                               our patches 0001-0004 onto src/.
  apply-linux-sptm.py        — idempotent installer; drop linux-sptm/ files
                               into a kernel tree, wire Kconfig + Makefile.
  gen-frame-types.py         — regenerate the enum sptm_frame_type block in
                               asm/sptm.h from frame-types-<build>.csv. This
                               is how you re-pin to a different firmware;
                               annotations are keyed by name, not ID, so they
                               survive renumbering. --check writes nothing.
  check-frame-types.py       — assert asm/sptm.h matches the pinned firmware
                               frame-type table. Run before any bring-up.
  pack-bootkc.py             — m1n1.macho -> a BootKC-shaped image: role
                               segment names, __TEXT_BOOT_EXEC + trampoline,
                               file-resident r-- __DATA_SPTM, __LINKEDIT with
                               the chained-fixups blob inside it.
  check-bootkc.py            — assert the 22 BootKC invariants measured from
                               the mac17g 25B78 kernelcache. --reference
                               prints observed structure instead of asserting,
                               so ground truth is re-derivable on a new
                               release. Run after pack-bootkc.py.
  check-header-syntax.sh     — parse asm/sptm.h with stubbed kernel headers,
                               no kernel tree needed. Catches a generator
                               mishap and exercises the SPTM_PACK_FULL()
                               domain-bound guard.
  sptm-decode.py             — decode an SPTM panic, violation code, frame
                               type, domain or packed call number into
                               English. Defaults to this machine's own build
                               and says so; pass --build to match the firmware
                               that actually panicked (see findings 14, 16).
  test-sptm-decode.py        — regression tests for the decoder and the
                               checked-in tables. 30 assertions, no hardware.
  check-doc-tables.py        — re-derive every address, size and register
                               offset the documentation quotes, straight from
                               the kernelcache Mach-O and the ADT dumps, and
                               fail on any disagreement. 63 checks. Skips
                               whatever artifact is absent; --strict doesn't.

ipsw/                        — IPSW download location (gitignored). Get the
                               UniversalMac_*.ipsw yourself from Apple.

build/                       — gitignored. Local clones of upstream m1n1 +
                               linux-asahi for compile-checking. Rebuild from
                               scratch via the apply scripts above.
```

## What's *not* in this repo

- **No Apple firmware binaries.** SPTM, iBoot, TXM, and kernelcache payloads
  are Apple's, not redistributable. The extraction scripts (`analysis/*/extract-*.sh`)
  re-derive everything from a locally-downloaded IPSW.
- **No working shim.** Patches `0001–0004` apply cleanly and `m1n1.macho`
  builds, but: runtime-correctness is per static analysis, unverified on
  hardware, and contingent on m1n1 being packaged as an SPTM-aware Boot
  Kernel Collection (separate tooling work, not done).
- **No working Linux MMU port.** `linux-sptm/arch/arm64/mm/sptm.c` is a
  compile-clean scaffold; the GENTER stub (`sptm_call`) and boot-handoff
  (`sptm_boot_handoff`) are structurally complete, but most wrapper bodies
  are still TODO (see per-function comments). The port is scoped at
  ~1500–3000 LoC in `docs/linux-mmu-port-scope.md`; the scaffold accounts
  for ~150. Frame-type IDs are no longer a blocker (finding 9), but they
  are pinned to 25F71 and must be re-derived for any other firmware.
- **No by-name frame-type resolution.** The enum is hardcoded to one
  build. The seam that would make this safe across firmware versions
  (m1n1 pin-time extraction → DT/shim handoff) is designed in
  `docs/frame-types.md` but not implemented.
- **No live dispatch or transition tables.** The call-number encoding and
  the domain numbering are settled (findings 11 and 13), but the tables
  themselves live in `__LATE_CONST` and are zero on disk. What is in the
  repo is the *addressing* — which row, which permission bit — recovered
  from the registration and lookup code, not the installed contents.

## Reproducing the analysis

Requires `tools/ipsw` (the [blacktop/ipsw](https://github.com/blacktop/ipsw)
CLI) and a downloaded `UniversalMac_*.ipsw` placed in `ipsw/`.

**You usually don't need the full 20 GB IPSW.** `ipsw` reads the remote
zip's central directory over HTTP range requests, so a pattern fetch
pulls just the blobs — all 11 SPTM payloads for a release in well under a
minute:

```
ipsw download ipsw --macos --version 26.5 --pattern 'sptm\..*\.im4p' --flat
for f in */sptm.*.im4p; do ipsw img4 im4p extract "$f"; done
```

Use the same trick with `--version 26.1`, `26.2` etc. to diff a finding
across releases — that is how the frame-type ID drift in
`docs/frame-types.md` was found. The full IPSW is only needed for the
ADT / kernelcache work.

Substitute your own build for `25B78` below. To find it:
`sw_vers -buildVersion`.

```
analysis/adt/extract-adt.sh              # device trees + per-chip kernelcaches
analysis/sptm/extract-sptm.sh            # SPTM monitor blobs
analysis/iboot/extract-iboot.sh          # iBoot blobs
analysis/sptm/extract-frame-types.py \
    analysis/sptm/sptm.t8142.release.payload \
    -o analysis/sptm/frame-types-25B78.csv
                                         # frame-type ID <-> name table
analysis/sptm/extract-violations.py \
    analysis/sptm/sptm.*.release.payload \
    --csv analysis/sptm/violations-25B78.csv
                                         # both VIOLATION_* namespaces; pass
                                         # every payload to cross-check
analysis/sptm/extract-domains.py \
    analysis/sptm/sptm.*.release.payload \
    --csv analysis/sptm/domains-25B78.csv
                                         # domain numbering (finding 13)
scripts/gen-frame-types.py --build 25B78 # re-pin the header to that build
scripts/check-frame-types.py             # assert the header matches it
scripts/check-header-syntax.sh           # assert the header still compiles
scripts/test-sptm-decode.py              # assert the decoder + CSVs agree
scripts/pack-bootkc.py                   # m1n1.macho -> m1n1.bootkc.macho
scripts/check-bootkc.py \
    build/m1n1/build/m1n1.bootkc.macho   # assert the 22 BootKC invariants
scripts/check-bootkc.py --reference \
    kernelcache.release.payload          # re-derive them from a new firmware
analysis/manifests/date-sptm-activation.sh
                                         # BuildManifest diff across macOS
                                         # releases (fetches manifests only,
                                         # not full IPSWs)
```

The CSVs in `analysis/sptm/` are checked in — they are derived analysis
artifacts, not redistributed firmware.

## Reliability assessment, in one paragraph

A 100%-reliable shim **per pinned firmware + SoC** is achievable. SPTM does
not attest the boot object — its boot-path crypto is page-table integrity
plus a hibernation-image HMAC (disable hibernation), and code-signing lives in
TXM + AMFI, which Asahi's permissive boot policy already neutralizes. The
shim rides only the stable ABI (`genter` + call numbers). SPTM is per-release
firmware that changes every macOS update (binary churn), but its architecture
is identical across versions and SoCs — so write the shim against the ABI,
validate per pinned firmware, exactly the way Asahi already tracks firmware
today. A single forever-universal binary is *not* achievable, because SPTM
isn't a forever-universal binary either. Full assessment:
[`docs/sptm-research.md`](docs/sptm-research.md).

## Prior art and credit

This work is downstream of, and would not exist without:

- **[Asahi Linux](https://asahilinux.org/)** — the entire methodology, the
  m1n1 bootloader/hypervisor, Apple Silicon DT format work, the firmware
  pinning model, and every Linux driver this would eventually rely on.
- **Sven Peter** — public framing of the XNU-shim approach (CCC 2025) and
  the m1n1 PMGR / chickens scaffolding for M4 Pro/Max that this repo
  extends.
- **[blacktop/ipsw](https://github.com/blacktop/ipsw)** — the IPSW
  extraction tooling used throughout `analysis/`.

If any of this ends up useful upstream, it is intended for upstream.

## License

The patches in `m1n1-patches/` carry the upstream m1n1 SPDX header
(`MIT`) where applicable. Original documentation and analysis scripts in
this repo are MIT unless otherwise marked. Apple firmware referenced by
file path or by reverse-engineered findings remains Apple's; nothing in
this repo redistributes any of it.
