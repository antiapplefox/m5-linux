# SPTM frame types: recovering the IDs, and why they can't be hardcoded

Status: **resolved by static RE**, no hardware runs. Derived from the
25F71 (macOS 26.5) and 25C56 (macOS 26.2) Universal Mac IPSWs.

## The problem

Every `sptm_retype` call names a source and a destination frame type by
numeric ID. Earlier work here had pinned the *shape* of the call —

```
sptm_retype:  x0 = paddr (16 KB-aligned, range-checked)
              x1 = new_type (low 8 bits, bound < 0x42)
              x2 = old_type (low 8 bits, bound < 0x42)
```

— but not the ID values themselves. `arch/arm64/mm/sptm.c` therefore
could not retype anything, which in turn blocked per-mm UAT state setup
and every wrapper downstream of it. The previous `enum sptm_frame_type`
was a guess at plausible names in a plausible order, with a note that the
real values were "TODO from hardware/caller-side observation."

They did not require hardware.

## The recovery

SPTM ships a `type_id_to_string` helper and, next to it, the diagnostic

```
%s: %u is not a valid type ID (valid type IDs are 0 - %u)
```

That helper indexes a flat `const char *` array in `__DATA_CONST,__const`.
**The array index is the numeric frame-type ID.** Recovering the array
recovers the whole mapping — no disassembly, and no reliance on the order
strings happen to sit in the string table.

The one wrinkle: the image uses chained fixups (`__TEXT,__chain_starts`,
`pointer_format = 7` = `DYLD_CHAINED_PTR_64_KERNEL_CACHE`), so the array
entries are not raw VMAs. Bits 0..29 of each word hold the target as an
offset from the image base; the high bits hold cacheLevel / diversity /
key / next metadata. Masking to those low 30 bits and scanning for the
longest run of consecutive 8-byte words that all target frame-type name
strings finds the table directly.

On `sptm.t8142.release` (M5, 25F71) it sits at vm `0xfffffff027019578`
and has **66 entries — valid IDs 0..65**. That independently corroborates
the `< 0x42` (66) bound already observed in the `sptm_retype` handler
from the other direction.

A third confirmation came from widening the scan to every name table in
the binary (see [dispatch.md](dispatch.md), same method). The frame-type
array is immediately followed in memory by the violation-code array, so a
prefix-agnostic scan runs the two together — and the join lands exactly at
index 66:

```
  63  SK_SHARED_RO
  64  SK_SHARED_RW
  65  SK_IO
  66  VIOLATION_INVALID_PT     <- next table starts here
```

The frame-type table is therefore exactly 66 entries, bounded on both
sides rather than inferred from where the strings stop.

Tooling: [`analysis/sptm/extract-frame-types.py`](../analysis/sptm/extract-frame-types.py).

```
./analysis/sptm/extract-frame-types.py sptm.t8142.release.payload -o out.csv
./analysis/sptm/extract-frame-types.py *.payload --compare
```

## Result 1: the mapping is SoC-independent

All **11** SPTM-bearing SoCs in 25F71 produce a byte-identical mapping:

```
t6000  t6020  t6030  t6031  t6041  t6050  t8112  t8122  t8132  t8140  t8142
```

(M1 Pro, M2 Pro, M3 Pro, M3 Max, M4 Max, M5 Pro, M2, M3, M4, ?, M5.)

So the port does not need per-chip frame-type tables. Good news, and
consistent with the earlier finding that SPTM's source version is
identical across chips with only chip constants differing.

## Result 2: the mapping is NOT release-independent — and this is a trap

macOS 26.2 (25C56) has **64** frame types. macOS 26.5 (25F71) has **66**.
The two new types were inserted **in the middle of the table, not
appended**:

| frame type | 26.2 | 26.5 | |
|---|---|---|---|
| `XNU_USER_TPRO` | — | 17 | inserted |
| `XNU_USER_ROOT_TABLE` | 17 | 18 | +1 |
| `XNU_PAGE_TABLE` | **19** | **20** | +1 |
| `XNU_IOMMU` | 23 | 24 | +1 |
| `XNU_PROTECTED_IO` | 26 | 27 | +1 |
| `XNU_COPROCESSOR_RO_IO` | — | 28 | inserted |
| `XNU_COMMPAGE_RW` | 27 | 29 | +2 |
| … | | | +2 |
| `SK_IO` | 63 | 65 | +2 |

47 of the 64 existing IDs shifted across a single point release.

The failure mode this creates is the dangerous kind. `XNU_PAGE_TABLE` is
19 on one firmware and 20 on the next. If Linux is built against 26.5 and
boots against 26.2 firmware, it will ask SPTM to retype a page-table page
to ID 20 — which on that firmware means `XNU_PAGE_TABLE_SHARED`. **That is
a valid ID.** The bound check passes, the retype succeeds, and SPTM
enforces the wrong policy on that frame from then on. There is no error
return to notice and no panic to catch. It is silent memory-safety
corruption with a plausible-looking boot log.

### Consequence for the port

Do not treat these as an ABI. The values in `enum sptm_frame_type` are
pinned to **25B78** — macOS 26.1, the firmware on the target M5
(Mac17,2 / j704ap) — and labelled as such via `SPTM_FRAME_TYPES_BUILD`.
They exist so the scaffold can build and so a single-build bring-up has
something concrete to run against. The pin tracks the machine, not the
newest release.

Re-pin with [`scripts/gen-frame-types.py`](../scripts/gen-frame-types.py)
rather than by hand — it rewrites the enum from the CSV and keys its
annotations by *name*, so a comment attached to `XNU_PAGE_TABLE` follows
that type across a renumbering instead of staying on whatever ID it used
to hold:

```
./scripts/gen-frame-types.py --build 25B78          # rewrite the enum
./scripts/gen-frame-types.py --build 25B78 --check  # verify, write nothing
```

An important negative result on the drift itself: **25B78 (26.1) and
25C56 (26.2) are byte-identical** in this table. The renumbering happened
between 26.2 and 26.5. So the drift is not per-point-release, and version
adjacency is not evidence that IDs match — 26.1 and 26.2 are one release
apart and agree completely; 26.2 and 26.5 are three apart and disagree
about 47 of 64 shared IDs. Only the build string is evidence.

Any real implementation must resolve frame types **by name** against the
firmware it will actually run on. The natural seam is the boot chain:
m1n1 already reads and pins firmware, so it can extract the table at
build/pin time and hand it to Linux (device-tree property or shim
handoff), the same way Asahi already pins other firmware-versioned data.

Until that seam exists, [`scripts/check-frame-types.py`](../scripts/check-frame-types.py)
guards the invariant:

```
./scripts/check-frame-types.py                                  # pinned build
./scripts/check-frame-types.py --csv analysis/sptm/frame-types-25C56.csv
./scripts/check-frame-types.py --csv analysis/sptm/frame-types-25F71.csv
```

The first two pass — 25C56 is the same table as the pinned 25B78. The
third reports **50 mismatches** plus a count disagreement (64 vs 66),
which is exactly what a firmware mismatch would silently do to a running
kernel, minus the diagnostic.

Checked-in tables:
- [`analysis/sptm/frame-types-25B78.csv`](../analysis/sptm/frame-types-25B78.csv) — 64 entries, macOS 26.1 (**pinned**)
- [`analysis/sptm/frame-types-25C56.csv`](../analysis/sptm/frame-types-25C56.csv) — 64 entries, macOS 26.2 (identical to 25B78)
- [`analysis/sptm/frame-types-25F71.csv`](../analysis/sptm/frame-types-25F71.csv) — 66 entries, macOS 26.5

## Result 3: there is no `XNU_UAT_STATE` frame type

The previous scaffold assumed the per-mm UAT state object was a page
retyped to `XNU_UAT_STATE`, "per SPTM-side strings". The complete
66-entry table contains no such entry. The `uat_state_*` strings that
prompted it are **function** names (`uat_state_get_root_table_paddr`,
`acquire_uat_state_object`), not type names.

What the firmware actually does, from the stringified assert operands in
SPTM's `uat_validation.c` (25F71 t8142, file offsets `0x050cd`–`0x051b6`):

```
acquire_uat_state_object(state_object_handle, offset)
    bounds-check  offset  against  uat_instance->state_object_size
    resolve       *iommu_frame_tsd(state_object_handle)
    check         state_object->type        against  allowed_types
    check         &state_object->current_state == expected_state
                  (observed state constant: UAT_STATE_LOCKED)
release_uat_state_object(...)
```

plus, from elsewhere in the binary:

```
%s: %d is not a valid UAT state object type when getting TTBR%d
%s: Attempted a TLB flush on a TTBR%d address but UAT state object
    type %d has no TTBR%d
VIOLATION_UAT_ILLEGAL_STATE_OBJECT_TYPE
```

So a UAT state object is not a frame type at all. It lives in the
*type-specific data* of an IOMMU-class frame, carries its **own separate
`type` enumeration** (which determines which TTBRs it has), and is
guarded by a lock state machine.

This changes step 2 of `sptm_uat_init_state()` from "retype to
`XNU_UAT_STATE`" to "retype the backing page into the IOMMU class so it
has a frame TSD". The likely target is `SPTM_FRAME_XNU_IOMMU` (24 on
25F71) — **inferred from `iommu_frame_tsd()`, not verified**. Confirm by
disassembling `acquire_uat_state_object` and reading its `allowed_types`
set before relying on it.

## Open follow-ups

- Recover the UAT-state-object `type` enumeration by the same
  name-array technique used here.
- Disassemble `acquire_uat_state_object` to pin `allowed_types` and
  confirm the IOMMU-class hypothesis.
- Decide where the by-name resolution seam lives (m1n1 pin-time vs. DT
  property vs. shim handoff) and implement it, retiring the hardcoded
  enum.
- Re-run `extract-frame-types.py` against each firmware the project
  intends to support and check in the tables.
