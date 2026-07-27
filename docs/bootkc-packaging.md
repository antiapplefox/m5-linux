# Packaging m1n1 as an SPTM-aware Boot Kernel Collection (BootKC)

Gate 1 of three. iBoot only registers a kernel image with SPTM if that
image is a properly-shaped BootKC. This document is the measured shape of
a real one, the gap to what m1n1 builds, and what is still guessed.

Companion tooling:

- [`scripts/pack-bootkc.py`](../scripts/pack-bootkc.py) — turns
  `m1n1.macho` into a BootKC-shaped image
- [`scripts/check-bootkc.py`](../scripts/check-bootkc.py) — asserts the
  invariants below against any Mach-O; `--reference` prints observed
  structure instead of asserting, so ground truth is re-derivable on a
  future release

## Ground truth

Everything in this document is measured from **one specific image**:

```
kernelcache.release.mac17g
  build   25B78  (macOS 26.1)
  device  Mac17,2 / j704ap / t8142  (M5)
```

That is the exact board and the exact firmware on the target machine.
This matters more than it sounds: [finding 16](../README.md) established
that SPTM tables drift *mid-table* between releases, so a reference image
from a different chip or a different build is not evidence about this
one. An earlier revision of this document was grounded on T8132 / 26.5
and got several structural facts wrong as a result — each of those is
called out below.

Fetched with:

```bash
ipsw download ipsw --macos --build 25B78 --device Mac17,2 \
  --pattern 'kernelcache\.release\.mac17g' --flat --confirm --output fw3/25B78__MacOS/kc
ipsw img4 im4p extract kernelcache.release.mac17g
```

(Board→kernelcache mapping from
[`analysis/adt/ipsw-inventory.txt:509`](../analysis/adt/ipsw-inventory.txt).)
The extracted payload is 115 MB of Apple firmware and is **not** checked
in.

## What a real BootKC looks like

### Header

| field | value |
|---|---|
| `magic` | `MH_MAGIC_64` (`0xfeedfacf`) |
| `cputype` | `CPU_TYPE_ARM64` (`0x100000c`) |
| `cpusubtype` | `0xc0000002` — arm64e, with the LIB64 + PTRAUTH_ABI cap bits set in the top byte |
| `filetype` | `MH_FILESET` (12) |
| `ncmds` | 382 |
| `flags` | `0` — no `MH_DYLDLINK` |

### Load commands

Exactly six kinds, in this order:

| order | command | count |
|---|---|---|
| 1 | `LC_UUID` | 1 |
| 2 | `LC_BUILD_VERSION` | 1 |
| 3 | `LC_UNIXTHREAD` | 1 |
| 4 | `LC_DYLD_CHAINED_FIXUPS` | 1 |
| 5 | `LC_SEGMENT_64` | 9 |
| 6 | `LC_FILESET_ENTRY` | 369 |

**There is no `LC_SYMTAB`.** Worth stating explicitly, because
`__LINKEDIT` in a normal Mach-O is mostly symbol and string tables; here
it is not.

`LC_BUILD_VERSION` is **all zeros** — platform 0, minos 0.0, sdk 0.0,
ntools 0. So zeros are not merely "accepted", they are what Apple ships.

`LC_FILESET_ENTRY` layout: `cmd, cmdsize, vmaddr(u64), fileoff(u64),
entry_id(u32)`, with the NUL-terminated name at `cmd_start + entry_id`.
First entry is `com.apple.kernel` at `vm=0xfffffe000700c000 foff=0x8000`
— which is exactly `__PRELINK_TEXT`'s vmaddr, i.e. a real nested Mach-O.
Last is `com.apple.filesystems.webdav`.

### Segments

Base VMA `0xfffffe0007004000`:

Measured from this machine's own boot object — the IM4P inside
`/System/Volumes/Preboot/<volume-group-uuid>/boot/<nsih>/System/Library/`
`Caches/com.apple.kernelcaches/kernelcache`, payload extracted with
`ipsw img4 im4p extract`, **120,668,160 bytes**, sha256
`d457335f55a71ac0c1b91024c2ab82ac9500e4e881f8fe0023c414bfcd3d214d`.

The identical payload ships in the IPSW as
`kernelcache.release.mac17g`; both extract to the same bytes, verified by
hash. Using the Preboot copy is preferable because the `<nsih>` directory
name *is* the LocalPolicy `nsih` value, so the file is provably the one
this machine boots.

| segname | vmaddr | vmsize | fileoff | initprot | role |
|---|---|---|---|---|---|
| `__TEXT` | `0xfffffe0007004000` | `0x8000` | `0x0` | r-- | **`BootKC-ro` anchor** |
| `__PRELINK_TEXT` | `0xfffffe000700c000` | `0xc9c000` | `0x8000` | r-- | interior to `ro` |
| `__DATA_CONST` | `0xfffffe0007ca8000` | `0xb64000` | `0xca4000` | r-- | interior to `ro` |
| `__DATA_SPTM` | `0xfffffe000880c000` | `0x54000` | `0x1808000` | **r--** | **`BootKC-rs` anchor** |
| `__TEXT_EXEC` | `0xfffffe0008860000` | `0x3954000` | `0x185c000` | r-x | **`BootKC-rx` anchor** |
| `__TEXT_BOOT_EXEC` | `0xfffffe000c1b4000` | `0x8000` | `0x51b0000` | r-x | **`BootKC-bx` anchor** |
| `__PRELINK_INFO` | `0xfffffe000c1bc000` | `0x3ec000` | `0x51b8000` | rw- | **`BootKC-rw` anchor** |
| `__DATA` | `0xfffffe000c5a8000` | `0x490000` | `0x55a4000` | rw- | interior to `rw` |
| `__LINKEDIT` | `0xfffffe000ca38000` | `0x18e0000` | `0x5a34000` | r-- | **`BootKC-le` anchor** |

Segments are in ascending VMA order, every one has `filesize == vmsize`,
and consecutive segments are contiguous in **both** VMA and file offset
— there are no holes anywhere in the image. `__LINKEDIT` ends at
`0x7314000` = 120,668,160, exactly the file length.

> **Correction, twice over.** The first revision of this table gave
> `__DATA_CONST` the `BootKC-ro` role and `__DATA` the `BootKC-rs` role,
> and described `__DATA_SPTM` as an unnamed "SPTM-owned window". Those
> three role assignments were wrong and are corrected above.
>
> A second revision then also replaced the vmsizes, on the belief that
> the originals came from the wrong kernelcache. That was itself wrong:
> the original vmsizes (`__DATA_CONST 0xb64000`, `__TEXT_EXEC 0x3954000`,
> `__LINKEDIT 0x18e0000`) are correct and are restored above. The
> replacements came from a `restore-staged/` path that no longer exists
> on disk and could not be re-measured. The table above is measured
> against a file whose hash is recorded, so it can be checked.
>
> Lesson worth keeping: cite the artifact by hash, not by path. Paths go
> stale between reboots and installs; hashes do not.

### The roles are spans, not labels

`kmutil` names exactly six segments and derives six `(offset, size)`
Image4 pairs from them. Each role runs from its **anchor** segment to
the start of the next anchor, so segments between two anchors are
absorbed and never need naming. This is why `kmutil` contains no
reference to `__DATA_CONST` at all — neither a literal nor an inline
Swift small string (the required `movk` immediates `0x435f`, `0x4e4f`
and `0x5453` have zero occurrences in the arm64e slice), while
`__TEXT_EXEC` *is* built inline as a length-11 small string.

| role | file range | size |
|---|---|---|
| `ro` | `0x0`–`0x1808000` | `0x1808000` |
| `rs` | `0x1808000`–`0x185c000` | `0x54000` |
| `rx` | `0x185c000`–`0x51b0000` | `0x3954000` |
| `bx` | `0x51b0000`–`0x51b8000` | `0x8000` |
| `rw` | `0x51b8000`–`0x5a34000` | `0x87c000` |
| `le` | `0x5a34000`–`0x7314000` | `0x18e0000` |

The six spans tile the file exactly: `0x8000 + 0xc9c000 + 0xb64000 =
0x1808000` closes `ro` precisely on `__DATA_SPTM`, and `le` ends at
`0x7314000`, the exact file length (120,668,160).

**Segment order is therefore load-bearing.** A BootKC carrying all the
right segment names in the wrong order is not merely unusual, it is
incoherent: the spans are computed from position, so a misplaced segment
is silently absorbed into the wrong role. `scripts/check-bootkc.py`
enforces canonical order, `filesize == vmsize`, contiguity, anchor
presence and anchor monotonicity for this reason.

This also reframes the SPTM string `"BootKC rs region does not fit
xnu_ro_data"`: `rs` is the `__DATA_SPTM` span, so that is a sizing
constraint on `__DATA_SPTM`, which our `0x54000` satisfies.

### Three facts the old T8132/26.5 notes had wrong

1. **`__DATA_SPTM` is `r--`, not `rw-`, and it is file-resident, not
   zero-fill.** `filesize == vmsize == 0x54000`, and all 344064 bytes on
   disk are zero. "Runtime-populated" is true of its *contents* but the
   file must still carry the zeros. Declaring it `rw-` with
   `filesize = 0` — what the packager used to do — is wrong twice over.

2. **The chained-fixups blob is not `seg_count = 0`.** It is structurally
   complete and semantically populated:

   ```
   dataoff = 120651776   datasize = 2228
   header  { fixups_version:0, starts_offset:28, imports_offset:2228,
             symbols_offset:2228, imports_count:0, imports_format:1,
             symbols_format:0 }
   seg_count = 9        <- one entry per LC_SEGMENT_64
   ```

   Six of the nine per-segment offsets are 0 (no fixups in that segment);
   `__DATA_CONST`, `__DATA_SPTM` and `__DATA` each have a real
   `dyld_chained_starts_in_segment` with `page_size = 0x4000`,
   `pointer_format = 8` (`DYLD_CHAINED_PTR_64_KERNEL_CACHE`) and hundreds
   of live page starts. Note the header is **28 bytes, not padded to
   32** — `starts_offset` is 28. Note also that
   `dyld_chained_starts_in_segment` has a `max_valid_pointer(u32)`
   between `segment_offset` and `page_count(u16)`; reading `page_count`
   at the wrong offset silently yields `max_valid_pointer`, which is 0
   here and looks plausible.

3. **The blob lives inside `__LINKEDIT`**, not loose at end-of-file:

   ```
   __LINKEDIT spans 94584832 .. 120668160
   blob at 120651776  -> 26066944 bytes in, 14156 bytes to spare
   ```

Also measured: `LC_UNIXTHREAD.pc = 0xfffffe000c1b4000`, which is
**exactly `__TEXT_BOOT_EXEC.vmaddr`** — not merely inside it. Entry is
the first byte of the bx segment.

## What iBoot and SPTM look for

### iBoot

From string xrefs in iBoot (j604 release, 25F71 — **not re-pinned to
25B78/j704**, so treat offsets as indicative):

- Validation entry `load_kernelcache` at file offset `0x29c38`, emitting
  `"Kernelcache too large"` / `"Kernelcache image not valid"`.
- The deep validator is `BL 0xcc0c4` from `load_kernelcache+0x148`.
- Layout phase `lay_out_opaque_kernelcache` copies each segment to its
  target physical location and applies fixups in two passes.
- Role strings: `BootKC-ro`, `BootKC-rs`, `BootKC-rx`, `BootKC-bx`.

### SPTM

From string xrefs in `sptm.t8142.release.payload`:

- SPTM consumes segments by role name: `BootKC-ro`, `-rs`, `-rx`, `-bx`,
  `-rw`, `-le`, `-entry`, `-virt`.
- `"BootKC rs region does not fit xnu_ro_data (needed: %zu, have: %zu)"`
  — the rs region must be large enough for what SPTM puts there.
- `"<x> not fully within BootKC ro region"` — a range check against
  BootKC-ro.

The role names are iBoot/SPTM-internal; the on-disk names are the
standard Apple ones. The mapping from one to the other is by name and
`initprot` convention, which is why `pack-bootkc.py` renames rather than
inventing names.

### The `kc_layout->present` panic claim

Earlier notes cite a panic at iBoot file offset `0x1223a4` when
`kc_layout->present != 1`. The re-dump at that offset shows
`mov w0, #0x4c49; bl 0xe2c` — a panic/trace call with code `0x4c49`, but
the exact check behind it is not pinned. It is **not** a check on a
struct field in `__DATA_SPTM`; that segment is all-zero on disk. Read the
claim as "iBoot rejects malformed BootKCs loudly", not "there is a
literal `present` field".

## Where m1n1 stands

`build/m1n1/build/m1n1.macho`, built from the M4/M5 patch series in
`m1n1-patches/`, before packing:

| field | value | |
|---|---|---|
| `filetype` | `MH_FILESET` (12) | ok |
| `cputype` | `0x100000c` | ok |
| `cpusubtype` | `0x2` | ok (arm64e; no cap bits, harmless) |
| `flags` | `0x4` (`MH_DYLDLINK`) | cleared by the packer |
| `LC_UNIXTHREAD.pc` | `0xfffffe0007008800` | set, but not in a bx segment |
| segments | `_HDR TEXT RODA DATA PYLD` | non-standard names |
| `__DATA_SPTM` | absent | |
| `__TEXT_BOOT_EXEC` | absent | |
| `__LINKEDIT` | absent | |
| `LC_DYLD_CHAINED_FIXUPS` | absent | |
| `LC_FILESET_ENTRY` | none | |

`check-bootkc.py` on the unpacked `m1n1.macho` reports **11 failures**
(no fileset entry, and all seven required segments missing — they exist
but under m1n1's private names) plus a non-standard-name warning naming
all five. Run against the output of the *previous* revision of the
packer it reported 6, which is what drove this rewrite: `__DATA_SPTM`
`rw-` instead of `r--`, `__DATA_SPTM` `filesize = 0`, no
`__TEXT_BOOT_EXEC`, no `__LINKEDIT`, no `LC_FILESET_ENTRY`, and fixups
`seg_count = 0`.

After the current `pack-bootkc.py`, all 22 invariants hold and one
warning remains — deliberately; see below. The same 22 hold on the
genuine Apple kernelcache, which is what makes them worth asserting.

## What the packer does

```bash
./scripts/pack-bootkc.py                      # m1n1.macho -> m1n1.bootkc.macho
./scripts/check-bootkc.py build/m1n1/build/m1n1.bootkc.macho
```

1. **Renames** `_HDR→__TEXT`, `TEXT→__TEXT_EXEC`, `RODA→__DATA_CONST`,
   `DATA→__DATA`. The protections m1n1 already emits (r--, r-x, r--, rw-)
   match the reference exactly, so nothing else has to change.

2. **Neutralises `PYLD`.** m1n1's payload window claims a 64 MB file
   extent running past end-of-file, which collides with anything
   appended. Its `fileoff`/`filesize` are zeroed; it keeps its VMA
   reservation.

3. **Adds `__TEXT_BOOT_EXEC`** (r-x, one 16 KB page) containing a
   trampoline, and repoints `LC_UNIXTHREAD.pc` at the segment base so pc
   equals `vmaddr` exactly as in the reference. m1n1's own entry is at
   `__TEXT_EXEC + 0x800` and segments cannot overlap in VMA, so a jump is
   unavoidable:

   ```
   58000050    ldr x16, .+8
   d61f0200    br  x16
               .quad 0xfffffe0007008800
   ```

   (Verified by disassembling the emitted bytes, not by assuming the
   encodings.)

4. **Adds `__DATA_SPTM`** — r--, `filesize == vmsize == 0x54000`, and
   0x54000 actual zero bytes appended to the file.

5. **Adds `LC_UUID`** (random) and **`LC_BUILD_VERSION`** (all zero, as
   Apple ships).

6. **Adds `__LINKEDIT`** (r--) and builds the chained-fixups blob
   *inside* it, with `seg_count` equal to the final segment count and
   every per-segment offset 0 — m1n1 is statically linked and needs no
   rebasing, so the blob is structurally complete but empty. `dataoff`
   points into `__LINKEDIT`.

7. **Adds one `LC_FILESET_ENTRY`** named `com.apple.kernel`.

8. **Clears** `MH_DYLDLINK`.

## Two guesses, flagged

Everything above is measured except these. Both are marked in the source.

**The payload segment name.** `PYLD` is left under its private name on
purpose. Renaming it to a standard BootKC name would hand it a role
(`BootKC-ro`/`-rs`/…) that SPTM would then enforce on a region m1n1
writes to at runtime — trading a warning for a fault. So `check-bootkc.py`
warns about a non-standard segment name and that warning is the honest
state of things: **whether iBoot tolerates an unrecognised segment name
in a BootKC is unmeasured.** If it does not, the fix is to drop the
segment entirely and give up embedded payloads, not to rename it.

**The fileset entry target.** `MH_FILESET` means "container of nested
Mach-Os", and the reference has 369 entries, the first being a genuine
nested kernel Mach-O. m1n1 has no nested Mach-O. The entry is therefore
aimed at m1n1's *own* outer header — `fileoff 0` does contain a valid
`MH_MAGIC_64` header with a valid segment table, so a validator that
follows the pointer finds something real. It is self-referential.
**Unmeasured whether iBoot walks fileset entries during validation, and
if so whether a self-reference terminates cleanly.** The alternative —
pointing it at raw code with no Mach-O magic — is strictly worse.

## What is deliberately not here

- **No code signing.** Authorising an unsigned KC is Gate 2 (Permissive
  Security via `bputil` from 1TR, on a *separate* APFS volume group).
  This is layout compliance only.
- **No XNU stub kexts.** SPTM may object that it cannot find an XNU
  image. That is a hardware-test discovery; static RE cannot answer it.
- **No real fixups.** m1n1 is position-fixed.

## Validation path (hardware only)

Passing `check-bootkc.py` means the image has the *shape* of a real
BootKC on 25B78/t8142. It does not mean iBoot's deep validator accepts
it, and it does not mean SPTM registers it into domain 1. Confirming
either requires:

1. Gate 2 — a separate APFS volume group at Permissive Security, so the
   primary install stays at Full Security.
2. Pointing iBoot at `m1n1.bootkc.macho` as that volume group's kernel.
3. Watching for `"Kernelcache image not valid"`, and then for whether the
   BootKC-rs/-ro region checks fire on the SPTM side.

Static-RE confidence: **high** that the structural format is right, since
every invariant is measured against the exact firmware and board rather
than inferred; **medium** that no additional load command is required,
because absence of evidence in a 382-command image is weak evidence of
absence; **low** on the two flagged guesses above.

Before any of this is attempted on the machine, the recovery precautions
in the project notes apply: a second Mac and a USB-C cable ready for DFU
restore, because a failed SPTM handoff on unsupported silicon can require
a full restore that wipes the volume.

## Confirmed by construction (2026-07-27)

Everything above was read off Apple's shipping BootKC. It has now been
re-derived from the other direction: by getting Apple's packager to
build one for us and reading what it emits.

`scripts/build-bootkc-kmutil.sh` does this on a machine for which Apple
never shipped a Kernel Debug Kit. `kmutil create`'s KDK requirement turns
out to be a directory probe, not a signature or entitlement check, and
its own `os_log` names the two things it looks for:

    matching KDK not found in /Library/Developer/KDKs
    <kdk> Dev Kit does not contain <kdk>/System/Library/Extensions/
        System.kext/PlugIns/Libkern.kext/Libkern

The build match comes from `System/Library/CoreServices/
SystemVersion.plist` (`ProductBuildVersion`), and the kernels from
`System/Library/Kernels/`. All of that already ships in macOS — this
machine carries `/System/Library/Kernels/kernel.release.t8142`, the exact
25B78 kernel for this SoC, and the whole `System.kext` pseudo-kext tree.
Only the pseudo-kext *executables* are absent, which is the KDK's actual
job. The script assembles a synthetic KDK from the system's own files
inside a shadow root and passes it via `-R`; `/Library/Developer` is
never touched and no `sudo` is used.

The output is a real `MH_FILESET` arm64e `KER00` collection with the same
nine segments in the same order as Apple's — including `__DATA_SPTM` at
**exactly `0x54000`**, identical to Apple's shipping BootKC, because that
region's shape is fixed by the monitor rather than by the payload.

With `--split-ro-rx-tags --img4-encode`, the IM4P carries all fourteen
`kc*` tags, and they land exactly on the span partition:

| role | letter | `kc<l>f` | `kc<l>z` |
|---|---|---|---|
| `ro` | `r` | `0x0` | `0x294000` |
| `rs` | `s` | `0x294000` | `0x54000` |
| `rx` | `x` | `0x2e8000` | `0x9bc000` |
| `bx` | `b` | `0xca4000` | `0x8000` |
| `rw` | `w` | `0xcac000` | `0x26c000` |
| `le` | `l` | `0xf18000` | `0xb0000` |

plus `kclo = 0xfffffe0007004000` — the lowest `vmaddr` — and
`kcep = 0xfffffe0007ca8000`, the base of `__TEXT_BOOT_EXEC`. The spans
tile the file with no gaps and no overlap: 16,547,840 bytes.

So `<role>f` = file offset and `<role>z` = size is confirmed, not
inferred. `kclo`/`kcep` are confirmed a second time, independently of the
`kmutil configure-boot --raw` help text. And the entry point sitting at
the base of `__TEXT_BOOT_EXEC` is what that segment is *for*.

`scripts/verify-kc-tags.py` recomputes the spans from the Mach-O load
commands and diffs them against the emitted tags, so this is re-checked
against the artifact rather than trusted from the table above.

**Caveat.** The pseudo-kext binaries in the synthetic KDK are stand-ins,
not real KPI symbol stubs, so `kmutil` can only be driven in
explicit-only mode (`-x`) — the collection contains the kernel and
nothing else. That is the shape a minimal BootKC wants, but linking real
kexts will need genuine stubs. Nothing built this way has been booted.

### The checker validates against a known-good build

`scripts/check-bootkc.py` was written purely from static RE of Apple's
shipping kernelcache, before we had any way to produce a BootKC. It
passes clean — all 22 invariants — on `build/bootkc/bootkc.macho`, an
artifact produced by Apple's own packager:

    ok    segments appear in the canonical BootKC VMA order
    ok    all six role-span anchors are present
    ok    LC_UNIXTHREAD pc lands inside __TEXT_BOOT_EXEC
    ok    __DATA_SPTM vmsize is 0x54000
    ok    __DATA_SPTM file contents are all zero
    all invariants hold

That is a genuine independent check on the *checker*: the invariants were
derived from one artifact and now hold on a second, differently
constructed one. Two of them are worth calling out. The entry point
landing in `__TEXT_BOOT_EXEC` was inferred from Apple's image and is now
confirmed to be what `kmutil` deliberately emits. And `__DATA_SPTM` being
`0x54000` of file-resident zeros in *both* images says that region is
sized by the monitor's interface, not by anything in the payload — so a
BootKC of ours must reserve exactly that much, and need not fill it.

The caveat on the last line of the checker's output still stands
unchanged: this is shape, not acceptance. Only hardware can say whether
iBoot loads it.
