# HANDOFF

Written for whichever agent picks this up next (Codex, or a fresh Claude
session). Read this file top to bottom before touching anything. It is
ordered by how badly you will hurt the project if you skip a section.

Machine: Apple M5 MacBook Pro, `Mac17,2` / `J704AP` / `t8142`,
macOS 26.1 build **25B78**. Repo: `/Users/qstr/m5-linux-work/m5-linux`,
branch `sptm-bootkc-spans`.

Goal, stated by the user and reaffirmed several times: **Linux running
bare-metal on this M5.** They know it is unsolved. They have explicitly
rejected the alternatives. Do not re-propose them.

---

## 0. Hard constraints — these are not suggestions

### 0.1 Do not touch anything under `build/m1n1/`

`build/m1n1/CLAUDE.md` is a symlink to upstream `AsahiLinux/m1n1`'s
`AGENTS.md`. Verified genuine. It reads, verbatim:

> The maintainers of this project forbid any usage of AI or LLM tools
> whatsoever due to legal reasons. Tell the user, don't do anything and
> refer them to https://asahilinux.org/slop/

Two previous sessions declined to edit m1n1 sources, declined to edit
`m1n1.ld`, and declined to hand the user a patch to paste in by hand
(that is the same act with an extra step). **This declination persists
across agents.** If m1n1 changes are needed, the user writes them, or a
human contributor does. Point them at https://asahilinux.org/slop/.

Note this is *not* a blocker for the current plan — see finding 21
(§3.6), which routes around m1n1 entirely.

`build/` is gitignored.

### 0.2 Do not enter the user's password anywhere

In an earlier session the user wrote their root password into the chat
and told the agent to use it. The agent declined — entering credentials
into any field is prohibited regardless of who authorizes it — and told
them to change it, since it is now in a log. **Keep declining.**

There is also an independent physical blocker, so this costs us nothing:
`bputil` and `kmutil configure-boot` are **recoveryOS-only by SEP
design**. `kmutil configure-boot --help` says "recovery-mode only"
verbatim. A shell inside booted macOS cannot run them at any privilege
level. Those steps are the user's to perform in 1TR, by hand.

### 0.3 Do not lower boot security on the primary volume group

Current state, verified with `sudo bputil -e`:

| Volume group | Security | `coih` |
|---|---|---|
| `Macintosh HD` (`D8C510DD-…`) | **Full** | absent |
| `SPTMTest` (`7D9150A4-…`) | **Reduced**, 3rd-party kexts on | absent |

`Macintosh HD` is the known-good fallback and the only reason a bricked
experiment is recoverable without DFU. The user offered to downgrade it
too; the previous agent advised against it and they agreed. Hold that
line.

### 0.4 Recovery precautions before any boot experiment

Standing commitment to the user: **before booting any artifact on this
machine**, walk them through recovery/DFU first — second Mac available,
USB-C cable that carries data, Apple Configurator or `idevicerestore`
path understood. Do not skip this because it is tedious.

### 0.5 Privacy

- `analysis/adt/adt-full.txt` and `.plist` contain ECID, serial numbers,
  MAC addresses, `IOPlatformUUID`. **Gitignored. Machine-private.**
- `bputil` output contains ECID and volume-group / KEK UUIDs.
- `scripts/dump-adt.sh` scrubs the broken-out `node-*.txt` files and
  **exits non-zero if any identifier survives**. Those are safe to
  commit. Keep that check working if you touch the script.
- Redact before posting anything publicly or upstream.

### 0.6 Things the user has already ruled out

- A VM. ("Yeah we are making it. Not VM we can do it claude")
- Switching to Asahi-supported hardware. ("Not Asahi Im on m5")
- Giving up. ("no we are gonna get linux running never stop")

Do not spend their time relitigating these. Give honest difficulty
estimates — they have asked for and received several — then keep working.

---

## 1. Where the project actually stands

Weighted completion: **~8%.**

| Phase | Weight | Done |
|---|---|---|
| Understand SPTM well enough to plan | 5% | ~75% |
| Execute one instruction of our own code | 10% | ~40% |
| Minimal bring-up (UART + timer + IRQ) | 15% | 0% |
| Drivers (AIC3, DART, NVMe, PCIe, DCP…) | 70% | 0% |

Moved from ~4% on 2026-07-27. Row 2 went to 40% because the **delivery
vehicle is proven end to end** (findings 24 and 25): a boot object we
modified installs via `coih`, iBoot loads it as `fuos` in place of
`krnl`, and it executes. It is *not* higher than 40% because the payload
was Apple's own kernel with 6 bytes changed. Nothing we authored has run
yet, and an arbitrary Mach-O of our construction is the next thing that
can genuinely fail.

Resist rounding this up. The remaining 60% of that row is the part where
we find out what iBoot and SPTM actually require of a boot object, and
that is where the surprises live.

Resist the urge to move the driver row up because AIC3 is now documented
(§4.4). A recovered register map is not a driver, and the column measures
code that runs. The right time to move it is when an interrupt is taken.

---

## 2. Why M5 is not "Asahi but newer"

Apple Silicon from M4/A17-era onward ships **SPTM** — the Secure Page
Table Monitor. It runs at **GL2**, a privilege level above EL2 created by
Apple's GXF/SPRR extensions. SPTM, not the kernel, owns the page tables.
XNU at EL1 cannot write a PTE; it *asks* SPTM to, through a dispatch
interface, and SPTM validates every request against a per-frame type
lattice.

This breaks the entire Asahi M1–M3 methodology, which assumes the kernel
gets EL2/EL1 with real MMU control. On M5 there is no way to "just take
over" — a Linux port must either satisfy SPTM's rules or replace it, and
replacing it means defeating the boot chain.

Consequence for Linux: `arch/arm64` MMU code must be rewritten to route
every page-table mutation through SPTM calls. That work is scoped in
`docs/linux-mmu-port-scope.md` and prototyped in `linux-sptm/`.

---

## 3. Findings that matter (full set in `README.md`)

### 3.1 Domain numbering

| Domain | Name |
|---|---|
| 0 | `SPTM-rx` |
| 1 | `BootKC-rx` ← **XNU's slot; Linux must run here** |
| 2 | `TXM-rx` |
| 3 | (unnamed) |
| 4 | second `SPTM-rx` |
| 5 | poison |

`dispatch_table[0][0]` carries permission mask `0x02` — **only a
domain-1 caller may make the boot handoff.** This is the single fact
that determines the whole strategy: our code has to *be* the BootKC, or
be inside it.

### 3.2 Firmware-version drift

25B78 (26.1) and 25C56 (26.2) are **byte-identical** in the frame-type
table. Renumbering happens between 26.2 and 26.5:
`VIOLATION_ILLEGAL_DISPATCH_PERMISSION` is **41** on 25B78, **43** on
25F71. Any table you extract must be pinned to a build. `scripts/
gen-frame-types.py` regenerates; `scripts/check-frame-types.py` verifies.

### 3.3 The span partition (finding 20) — corroborated

The six BootKC roles (`ro rs rx bx rw le`) are **contiguous spans
between named anchor segments**, not per-segment labels. Interior
segments are swallowed by the span that precedes them.

Corroborated by Apple's own tooling: `kmutil create --split-ro-rx-tags`
= *"Split RO RX region payload property tags for iBoot."*

Measured on the BootKC this machine boots (sha256 `d457335f…d3214d`,
**120,668,160 bytes**):

| role | anchor | file range | size |
|---|---|---|---|
| ro | `__TEXT` | `0x0`–`0x1808000` | `0x1808000` |
| rs | `__DATA_SPTM` | `0x1808000`–`0x185c000` | `0x54000` |
| rx | `__TEXT_EXEC` | `0x185c000`–`0x51b0000` | `0x3954000` |
| bx | `__TEXT_BOOT_EXEC` | `0x51b0000`–`0x51b8000` | `0x8000` |
| rw | `__PRELINK_INFO` | `0x51b8000`–`0x5a34000` | `0x87c000` |
| le | `__LINKEDIT` | `0x5a34000`–`0x7314000` | `0x18e0000` |

Tiling proof: `0x8000 + 0xc9c000 + 0xb64000 = 0x1808000` closes `ro`
exactly on `__DATA_SPTM`; `le` ends at `0x7314000` = 120,668,160 = the
exact file length.

> **These numbers were wrong in this repo until 2026-07-27.** A previous
> session "corrected" them using figures from a `restore-staged/` path
> that does not exist on disk, and the wrong numbers propagated into
> `README.md` and `docs/bootkc-packaging.md`. Both are fixed now.
> **Lesson: cite artifacts by hash, not by path.** Paths go stale
> between reboots and installs; hashes do not. If you restate a
> measurement, re-measure it and quote the sha256.

### 3.4 Image4 tag family

`kmutil` emits 14 count-prefixed (`0x0e`) tags:
`kclo kcep kcrf kcrz kcsf kcsz kcxf kcxz kcbf kcbz kcwf kcwz kclf kclz`

`kclo` / `kcep` **confirmed** by `kmutil configure-boot --raw` accepting
`--lowest-virtual-address` and `--entry-point`. The remaining pairs are
`<role>f` = file offset, `<role>z` = size, one pair per span in §3.3.

### 3.5 `coih` is the scoreboard

`coih` = *CustomKC or fuOS Image4 Hash* — the LocalPolicy field
populated when a custom kernel collection is installed. Currently
**absent on both volume groups**. When `coih` goes non-absent on
`SPTMTest`, we have proven we can install our own boot object. That is
the next real milestone.

`nsih` is the Image4 measurement of the installed boot object. Proven
relationship: **the Preboot directory holding the kernelcache is named
exactly the `nsih` value.**

### 3.6 Finding 21 — the XNU shim approach (current strategy)

Rather than replacing the BootKC with m1n1 (which fails on domain
permissions, and which we cannot patch anyway per §0.1): **link a shim
into Apple's real kernelcache as a kext**, let XNU bring SPTM up
normally, and intercept late — once SPTM is initialized and we are
legitimately executing in domain 1.

Prior art: `rusch95/asahi_neo` (A18 Pro). Nothing runs there yet either.

---

## 4. What changed today (2026-07-27) — read this before planning

### 4.1 Gate 2 is COMPLETE

A second macOS 26.1 / 25B78 install exists on its own volume group
(`SPTMTest`, disk3s7 Data + disk3s8 System), user `qstr` is a Volume
Owner, security is Reduced with 3rd-party kexts enabled. Primary
untouched. Boot policy is per-volume-group — that was the entire point.

Gotcha for anyone re-running it: **Tahoe gates `startosinstall --volume`
off from booted macOS.** The flag is still compiled into the binary but
omitted from runtime usage and rejected with exit 0. `scripts/
gate2-install.sh` now probes `--usage` for `^--volume,` and falls back
to opening the GUI installer. Do **not** substitute `--eraseinstall`;
`--preservecontainer` only spares the *other* volumes.

### 4.2 Hardware description measured off the real machine

`scripts/dump-adt.sh` reads the live ADT via `ioreg -p IODeviceTree`,
i.e. exactly what iBoot handed XNU on this board. No IPSW guesswork.
Written up in `docs/t8142-hardware.md`. Two findings change planning:

- **DRAM base is `0x100_0000_0000`** — 1 TiB, far above M1's
  `0x8_0000_0000`. Anything assuming a 32/36-bit physical window is
  wrong here.
- **`aic@71000000` has `compatible = "aic,3"`.** Linux's
  `irq-apple-aic` binds `apple,aic` and `apple,aic2` only, so there is
  no AIC3 support upstream. This is on the critical path — nothing boots
  without an interrupt controller. **The register map, the IACK
  protocol, the mask semantics and the IPI registers are now all
  recovered**; see `docs/aic3.md` and §4.4. What is left (affinity, the
  per-IRQ config word, timestamping) is not needed to take an interrupt
  on a single core.

Good news: UART0 is `uart-1,samsung` at `0x3_A520_0000`, IRQ `0x4cf`,
flagged `boot-console`. Same core Apple has shipped since M1 — m1n1 and
Linux both already drive it. Address translation is a flat offset:
`physical = reg_base + 0x2_1000_0000`, measured not assumed.

### 4.3 The KDK blocker is GONE — we can build BootKCs (finding 22)

**Resolved the same day.** `scripts/build-bootkc-kmutil.sh` builds boot
kernel collections with Apple's own `kmutil` on this machine, with no
Apple KDK, no `sudo`, and no modification to the running system.

Apple never published a release KDK for 25B78 — developer.apple.com has
only the 26.1 betas `25B5062e` and `25B5057f`. Don't go looking again.

The KDK requirement turned out to be a **directory probe**, not a
signature or entitlement check. `kmutil`'s own `os_log` gives the whole
answer (`log show --last 60s --predicate 'process == "kmutil"'` — use
this, it is far more informative than stderr):

    matching KDK not found in /Library/Developer/KDKs
    <kdk> Dev Kit does not contain <kdk>/System/Library/Extensions/
        System.kext/PlugIns/Libkern.kext/Libkern

Layout, from strings in the binary: `Library/Developer/KDKs/`,
`System/Library/CoreServices/SystemVersion.plist` (read for
`ProductBuildVersion`), `System/Library/Kernels/`. All of it already
ships in macOS — including `/System/Library/Kernels/kernel.release.t8142`,
the exact 25B78 kernel for this SoC. The only genuinely missing pieces
are the `System.kext` pseudo-kext executables. The script builds a shadow
root of symlinks, drops a synthetic KDK into it, and passes `-R`.

**What this bought us:** all fourteen `kc*` Image4 tags confirmed by
construction, `kclo`/`kcep` confirmed a second way, and the §3.3 span
partition proven to be a property of Apple's packager rather than an
observation about one artifact. `__DATA_SPTM` comes out at `0x54000` —
byte-identical to Apple's shipping BootKC. See README finding 22 and the
tail of `docs/bootkc-packaging.md`.

**Live caveat:** the pseudo-kext binaries are stand-ins, not real KPI
symbol stubs, so only `-x` (explicit-only) collections build — kernel and
nothing else. Adding real kexts fails with `'com.apple.driver.
AppleXserveRAID' names a dependency on 'com.apple.kpi.bsd', which was not
found`. If you need real kexts linked, that is the thread to pull:
generate genuine KPI stubs from the kernel's export lists, or lift them
from the beta KDK. For a *minimal* BootKC — which is the target — the
current capability is already the right shape.

### 4.4 AIC3 is essentially solved (`docs/aic3.md`)

The interrupt controller was the scariest item on the driver list. It
took an afternoon, because Apple ships
`com.apple.driver.AppleInterruptControllerV3` **unstripped — 544 symbols
with panic format strings intact** — and this board's ADT node names
every register offset. Extract it with:

    ipsw kernel extract <kernelcache> com.apple.driver.AppleInterruptControllerV3

What is known now: base `0x3_8100_0000`, length `0x1cc000`; the globals
(`REV`/`CAP0`/`MAXNUMIRQ`/`GLBCFG`/`IACK`) with their bitfields; a
per-die block of stride `0x4a00` holding a 4096-entry config array and
five 4096-bit bitmaps (`SW_SET`, `SW_CLR`, `MASK_SET`, `MASK_CLR`,
`HW_STATE`) — the same five AIC1 and AIC2 have, in the same order.

The IACK word decodes as IRQ in bits `0..11`, vector type in `16..18`
(`1` = hardware interrupt, `0` = drained), die in `24..26`. The read
*is* the acknowledge; there is no EOI write. `handleInterrupt` loops
until the type field reads zero.

Masking is write-1-to-act: `enableVector` writes a bare `1 << bit` to
`MASK_CLR`, never a read-modify-write. IPIs go through `SW_SET` /
`SW_CLR` at `+0x4000` / `+0x4200` in the die block — these have no ADT
property and no accessor method, which is why a first pass over the
`getAIC*Offset` functions misses them entirely. They are hardcoded in
`SoftwareInterruptTrigger`.

**Method that generalises:** for any Apple driver, check `llvm-nm` for
symbols and `strings` for panic format strings before assuming a hard RE
job. The format strings name the fields and the arguments show you the
bit extractions. Two of this project's pessimistic estimates have now
been wrong the same way.

### 4.3b Historical: what was tried before that worked


`kmutil create` refused with *"Missing Developer Kit: As of macOS 13.0,
you will need to install a KDK matching your build 25B78."* The user
went to developer.apple.com to download one. **Apple has not published a
release KDK for 25B78** — searching "Kernel Debug Kit 26.1" returns only
betas `25B5062e` (Oct 10 2025) and `25B5057f` (Oct 5 2025).

But two discoveries suggest we do not need it:

1. **`/System/Library/Kernels/kernel.release.t8142` already ships on the
   machine** — 17,020,304 bytes, dated Oct 29 2025, the exact 25B78
   kernel Mach-O for our SoC. That is the KDK's main payload.
2. `kmutil create` has **`-k, --kernel <path>`** and
   **`--allow-missing-kdk`** ("Force a collection rebuild even if a KDK
   matching the volume's build is not found. Use with caution!").

**Attempted and still failed:**

```
kmutil create -n boot -k /System/Library/Kernels/kernel.release.t8142 \
  -V release -a arm64e --allow-missing-kdk --build 25B78 \
  -B <out>/test-boot.kc
→ DeveloperTools Error: Could not find a SDK or KDK installed that
  matches system's build version 25B78
```

Note the error says "**SDK or KDK**". Installed SDKs are
`MacOSX26.2.sdk` (Dec 4 2025) and `MacOSX15.4.sdk`, from Command Line
Tools; **no Xcode installed**. The 26.2 SDK does not match 25B78/26.1.

**Dead ends, recorded so nobody repeats them:** `--allow-missing-kdk`
does not help (it routes to a *stricter* SDK check that also fails);
passing `--sdk` explicitly does not help; `--kdk <path>` does not help
(the KDK must be discovered under a root's `Library/Developer/KDKs`, not
named directly). The working move was `-R <shadow root>`.

---

## 5. The validation experiment — DONE, and it passed

**Run 2026-07-27 from 1TR. `coih` went from `absent` to
`E6554B97…D07F6764CF` on the `SPTMTest` volume group. Custom boot
objects are installable on M5.** Full write-up is finding 24 in
`README.md`; the rest of this section is the original plan, kept
because the method is the one we reuse for our own artifacts.

What the run added beyond the pass/fail:

- `kmutil` prints `found valid Mach-O binary, deriving Mach-O boot
  properties...` — it derives entry point and lowest virtual address
  from the Mach-O itself. The `--raw` path exists for non-Mach-O
  objects; we do not need it.
- **`nsih` did *not* change** — still `5A951FA1…`, the same Image4 the
  volume group booted before, and `/System/Volumes/Preboot/7D9150A4-…/
  boot/5A951FA1…/` is still its boot-objects directory. A custom boot
  object is additive: `coih` is a separate slot alongside the normal
  next-stage object, not a replacement for it. (An earlier draft of
  this section claimed `nsih` changed and that `stng` went `1` → `6`.
  Both were wrong: no pre-run `bputil` dump of this volume group was
  ever recorded, so `stng` has no measured "before" at all, and the
  Preboot path proves `nsih` was already `5A951FA1…`.)
- Security Mode went Reduced → Permissive on its own, as finding 19
  predicted. 3rd Party Kexts stayed Enabled.
- `Macintosh HD` was confirmed untouched in the same `bputil -e`:
  Full Security, `coih: absent`, 3rd Party Kexts Disabled.

**It proves installation, not boot.** Whether iBoot and SPTM then
execute the object is the next question, and the same known-good
payload answers it at zero risk to our code.

### How to tell what actually booted

iBoot records it in the `chosen` node of the device tree, readable from
a booted system without root:

```
ioreg -p IODeviceTree -n chosen -r -w0 | tr ',' '\n' \
  | grep -E "boot-manifest-hash|boot-objects-path"
```

On `Macintosh HD` this returns `boot-manifest-hash = <76fcccf0…>` and
`boot-objects-path = "/D8C510DD-…/boot/76FCCCF0…"`, matching that volume
group's `nsih` exactly. So the property names the manifest that was
actually used, per boot, and it is the cheap way to confirm a boot came
from the object we think it did — no 1TR round trip, no root.

Caveat that limits it right now: because `coih` is additive and `nsih`
is unchanged, a successful SPTMTest boot will show the *same*
`5A951FA1…` either way. This property distinguishes volume groups, not
"did the custom object run". Answering that needs a payload that
observably differs — see thread 1.

Original plan follows.

**Install a known-good boot object as a custom boot object, and watch
`coih` change.**

Staged and ready:
`/Volumes/SPTMTest - Data/m5-boot-test/apple-reference-boot.kc`
120,668,160 bytes, sha256 `d457335f55a71ac0c1b91024c2ab82ac9500e4e881f8fe0023c414bfcd3d214d`

This is **proven byte-identical** to the kernelcache that currently boots
`SPTMTest` — verified by extracting the IM4P payload from
`/System/Volumes/Preboot/7D9150A4-…/boot/5A951FA1…/System/Library/Caches/com.apple.kernelcaches/kernelcache`
and comparing hashes.

That is the point: **the payload is known-good, so the only thing under
test is the `configure-boot` mechanism itself.** If it boots, we have
proven we can install our own boot object and the LocalPolicy will
accept it. If it fails, we learn how it fails with zero risk that our
code was the problem.

The user must run this from **1TR** (hold power → Options → Utilities →
Terminal), because `configure-boot` is recoveryOS-only:

```
kmutil configure-boot -c "/Volumes/SPTMTest - Data/m5-boot-test/apple-reference-boot.kc" -v /Volumes/SPTMTest
```

Before they do: **§0.4 recovery precautions.** After: `sudo bputil -e`
and check whether `coih` on `7D9150A4-…` is still `absent`.

`configure-boot` also takes the volume group from Reduced to Permissive
by itself (finding 19) — expected, not a mistake.

---

## 6. Environment gotchas that will waste your time

- **`timeout` is not installed.** Use the tool's own timeout parameter.
- **Plain `ls` is aliased.** Use `/bin/ls`.
- **The harness blocks `sleep N; cmd` chains.**
- **zsh expands unquoted `--include=*.md`.** Always quote grep includes.
- **`ipsw img4 extract --output` creates a *directory*** — the file
  lands inside it.
- Toolchain: `/opt/homebrew/opt/llvm/bin/{llvm-objdump,llvm-mc,clang}`
  (Homebrew LLVM 22.1.8), `ipsw` at `/opt/homebrew/bin/ipsw`.
- Repo is **not** the shell's cwd — cwd is `/Users/qstr`. `cd` into
  `/Users/qstr/m5-linux-work/m5-linux`.

---

## 7. Open threads, roughly by value

0. **Run the spin probe.** Needs the user in 1TR. Built and staged at
   `/Volumes/SPTMTest - Data/m5-boot-test/probes/probe-spin.bin` — four
   bytes, `14000000`, `b .`.

   ```
   kmutil configure-boot --raw \
     -c "/Volumes/SPTMTest - Data/m5-boot-test/probes/probe-spin.bin" \
     --lowest-virtual-address 0xfffffe0007004000 \
     --entry-point 0xfffffe0007004000 \
     -v /Volumes/SPTMTest
   ```

   Then try to boot `SPTMTest` and read the outcome off the table in
   `docs/observability.md`: **a silent hang is the success case** — it
   means an object we authored got the PC. A panic means it was
   refused; boot `Macintosh HD`, grab the artifact from
   `/Library/Logs/DiagnosticReports/`, decode with
   `scripts/sptm-decode.py`.

   Read `docs/observability.md` before designing any follow-up probe.
   The short version: **there is no serial console available on this
   machine** — the debug UART needs a DCSD-class USB-C cable we do not
   have — so "print to the UART" is not the first milestone, and probes
   must be built so that failure is what carries information.

1. ~~The marker experiment: is `coih` consumed on a normal boot?~~
   **— done, and it is.** See finding 25. Kept below for the method.

   **The marker experiment: is `coih` consumed on a normal boot?**
   §5's run proved a custom boot object *installs*. It could not prove
   it *executes*, because the payload was byte-identical to `nsih` and
   `nsih` did not change — a successful boot looks the same whether
   iBoot ran our object or ignored it.

   Staged and ready:
   `/Volumes/SPTMTest - Data/m5-boot-test/marked-boot.kc`
   120,668,160 bytes, sha256
   `126f2157b2ef2fc52d5327640ec9af7a774cd9912c45ab3c342cf4f638775fa4`

   Built by `scripts/patch-version-string.py` from the same reference
   payload. **Exactly 6 bytes differ** (verified with `cmp -l`): the
   string `PDT` → `M5L` inside the build date, at file offsets 262944
   and 263046, in both copies of XNU's version string. Same file size,
   every Mach-O offset untouched, and the version string is inert — no
   kernel code branches on it.

   Procedure: install it from 1TR the same way, boot SPTMTest, run
   `uname -v`.

   - reads `M5L 2025` → **`coih` is consumed on a normal boot.** We can
     put our own code on this machine, and the next artifact is a real
     one.
   - reads `PDT 2025` → `coih` is installed but not consumed on this
     path. Find the trigger; `fuOS` in the field name points at
     firmware-update flows, so start there.

   Either answer is worth having, and both are cheap. Risk is the same
   as §5: worst case SPTMTest does not boot, and `Macintosh HD` is
   untouched at Full Security.
2. **Real KPI symbol stubs**, so `kmutil` will link actual kexts — §4.3
   live caveat. Not needed for a minimal BootKC.
3. **AIC3 is done for bring-up purposes** — see §4.4 and `docs/aic3.md`.
   The one loose end worth closing early is cheap: read `AIC_REV` and
   confirm it is below `0x0b`, which the doc currently infers from the
   absence of `aic-numdies` in the ADT rather than measures. Beyond
   that, only affinity, the per-IRQ config word and timestamping remain,
   none of which block a single-core boot.
4. ~~`scripts/check-doc-tables.py`~~ **— done.** 63 checks, green. Run it
   after touching any document that quotes a number; it re-derives them
   from the kernelcache and the ADT dumps rather than trusting the
   tables. It caught a wrong sha256 abbreviation in the README on its
   first run. Extend it whenever you add a table.
5. `docs/dispatch.md` follow-ups: recover the `__LATE_CONST` state
   machine transition table (32-byte descriptors: `+0x00 u8 next_state`
   (<23), `+0x08 ptr action`, `+0x10 u8 next_domain`, `+0x18 u64
   flags`); identify dispatch cell `+0x10` and call-number bits 40..47;
   resolve entry point `0xfffffff0270eb2f4`.
6. `docs/frame-types.md` follow-ups: recover the UAT state-object `type`
   enumeration; disassemble `acquire_uat_state_object` to pin
   `allowed_types`.
7. ~~Delete `build/m1n1/build/m1n1.bootkc.macho`~~ **— done.** It was a
   stale known-bad build output (gitignored, so local only). If it
   reappears, it is a rebuild, not the old one — check the mtime before
   trusting anything you measure from it.

---

## 8. Working with this user

They are fast, they push hard, and they will tell you plainly when you
have lost them ("Give me a tldr i read it and didnt understand much").
Short answers, concrete next actions, one command at a time when they
are at the keyboard. They will do manual recovery-mode steps
competently if you tell them exactly what to click.

Give them real numbers when they ask "how close are we" — they have
asked repeatedly and they can take the honest answer. What they will not
accept is being told to stop.
