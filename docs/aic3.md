# AIC version 3 register map (t8142 / Apple M5)

`docs/t8142-hardware.md` flagged the interrupt controller as the biggest
driver gap on the critical path: the node at `aic@71000000` declares
`compatible = "aic,3"`, Linux's `irq-apple-aic` binds only `apple,aic`
and `apple,aic2`, and no AIC3 register documentation exists publicly.

This document is the register map, recovered from two independent
sources that agree with each other.

## Sources

**1. Apple's driver.** `com.apple.driver.AppleInterruptControllerV3`,
extracted from the 25B78 / Mac17,2 kernelcache:

```bash
ipsw kernel extract fw3/25B78__MacOS/kc/25B78__Mac17,2/kernelcache.release.payload \
    com.apple.driver.AppleInterruptControllerV3
```

The kext is a `KEXT_BUNDLE` Mach-O with an intact `LC_SYMTAB` — **544
symbols, unstripped**, including the seven `getAIC*Offset` methods that
compute register addresses. Each has the same two-path shape: use values
overridden from the device tree if present, otherwise fall back to
built-in constants. The fallback constants are the map.

**2. This machine's own ADT.** `analysis/adt/node-aic.txt`, dumped from
the live `IODeviceTree` by `scripts/dump-adt.sh` — the properties iBoot
actually hands XNU on this board.

The two agree on every value. The driver's built-in fallbacks and the
device tree's overrides describe the same hardware, which is what makes
this a measurement rather than an inference.

## The map

Base address `0x3_8100_0000` (ADT `reg = 0x7100_0000` plus the measured
`0x2_1000_0000` arm-io translation), length `0x1cc000`.

Two index conventions are in play and they are not the same. `EXT_INTR_CFG`
is one `u32` **per interrupt**, so it is indexed by the IRQ number
directly. The four bitmap arrays are one **bit** per interrupt, so they
are indexed by the word `irq / 32` and the bit `irq % 32`. Below, `die`
is the die index, `irq` is the interrupt number within that die, and
`n = irq / 32`.

### Globals

| offset | register | ADT property |
|---|---|---|
| `0x0000` | `AIC_REV` — revision | `rev-offset` |
| `0x0004` | `AIC_CAP0` — capabilities | `cap0-offset` |
| `0x000c` | `AIC_MAXNUMIRQ` — interrupt count | `maxnumirq-offset` |
| `0x0014` | `AIC_GLBCFG` — global config | `aicglbcfg-offset` |
| `0x40000` | `AIC_IACK` — interrupt acknowledge | `aic-iack-offset` |

Field layouts, from `GetAICNofDies`, `GetAICMaxParamsIrqs`,
`getExtractAICAicCap0Int` and `getExtractAICMaxParamsIrqs`:

| register | bits | meaning |
|---|---|---|
| `AIC_REV` | `0..7` | revision; `>= 0x0b` changes how counts are sourced |
| `AIC_CAP0` | `0..15` | number of interrupts (mask `cap0_max_interrupt_umask = 0xffff`) |
| `AIC_CAP0` | `24..27` | number of dies, **minus one** |
| `AIC_MAXNUMIRQ` | `0..15` | interrupts per die (mask `max_irq_interrupt_umask = 0xffff`) |
| `AIC_MAXNUMIRQ` | `24..27` | maximum die count; `start` panics if `>= 8` |
| `AIC_GLBCFG` | `0` | global enable — `start` does `write(GLBCFG, read(GLBCFG) \| 1)` |

`_aicNumVectors = numDies * irqsPerDie`, and that product is the bound on
every vector number the controller will accept.

### Per-die timestamp block, stride `0x10`

| offset | register | ADT property |
|---|---|---|
| `0x1000 + die*0x10` | `PUBSTAMP_CFG` | `pubstampcfg0-offset` |
| `0x1008 + die*0x10` | `PUBSTAMP_LO` | `pubstamplo0-offset` |
| `0x100c + die*0x10` | `PUBSTAMP_HI` | `pubstampdhi-offset` |

Field masks, straight from the ADT: interrupt type is
`pubstampcfg0inttype-mask = 0x3`, the enable bit is
`pubstampdcfg0en-mask = 0x8000_0000`, and the die stride itself is
carried as `pubstampstride-mask = 0x10`.

`#shared-timestamps = 16` on this board.

### Per-die interrupt block, stride `0x4a00`

Base is `extint-baseaddress = 0x10000`.

| offset | register | ADT property |
|---|---|---|
| `0x10000 + die*0x4a00 + 4*irq` | `EXT_INTR_CFG[irq]` — per-interrupt config | `extintrcfg-stride` |
| `0x14000 + die*0x4a00 + 4*n` | `SW_INT_SET[n]` — assert a software interrupt | — |
| `0x14200 + die*0x4a00 + 4*n` | `SW_INT_CLR[n]` — deassert a software interrupt | — |
| `0x14400 + die*0x4a00 + 4*n` | `INT_MASK_SET[n]` — write `1<<bit` to mask | `intmaskset-stride` |
| `0x14600 + die*0x4a00 + 4*n` | `INT_MASK_CLR[n]` — write `1<<bit` to unmask | `intmaskclear-stride` |
| `0x14800 + die*0x4a00 + 4*n` | `HW_INT_MON[n]` — raw hardware state | `hwintmon-stride` |

All four DT-carried strides are `0x4a00` on t8142. `SW_INT_SET` and
`SW_INT_CLR` have no ADT property and no `getAIC*Offset` accessor — they
are hardcoded in `SoftwareInterruptTrigger`, which is where they were
found.

That tiles the die block exactly:

| range | size | contents |
|---|---|---|
| `+0x0000` | `0x4000` | `EXT_INTR_CFG` — 4096 `u32`, one per interrupt |
| `+0x4000` | `0x200` | `SW_INT_SET` — 128 words = 4096 bits |
| `+0x4200` | `0x200` | `SW_INT_CLR` |
| `+0x4400` | `0x200` | `INT_MASK_SET` |
| `+0x4600` | `0x200` | `INT_MASK_CLR` |
| `+0x4800` | `0x200` | `HW_INT_MON` |
| total | `0x4a00` | = the die stride |

Every array is sized for exactly **4096 interrupts per die**, which is
also exactly what the 12-bit IRQ field in the `AIC_IACK` word can
express. Three independent numbers — the die stride, the bitmap size and
the IACK field width — all agree on 4096, which is the strongest
internal check in this document.

The five bitmaps are the same five AIC1 and AIC2 have, in the same
order (`SW_SET`, `SW_CLR`, `MASK_SET`, `MASK_CLR`, `HW_STATE`). AIC3
keeps the register model and moves it behind a per-die stride.

## How this was derived

`getAICIntMaskSetOffset(die, irq)` disassembles to:

```
ldr  w8, [x0, #0x120]        ; extint-baseaddress override
cbz  w8, <fallback>          ; zero -> use built-in constants
ldr  w9, [x0, #0x124]        ; layout-select flag
ldr  w10,[x0, #0xec]         ; intmaskset-stride
mul  w10, w10, w1            ; stride * die
lsl  w11, w2, #2             ; n * 4
add  w8,  w11, w8            ; base + n*4
add  w11, w8, #0x4400        ;   compact layout
add  w11, w11, w10
add  w8,  w8, #0x8800        ;   extended layout
add  w8,  w8, w10
cmp  w9, #0x0
csel w0, w11, w8, eq         ; flag == 0 -> +0x4400
ret
<fallback>:
mov  w8, #0x4a00
mul  w8, w1, w8              ; die * 0x4a00
add  w8, w8, w2, lsl #2      ; + n*4
add  w8, w8, #0x14000
add  w0, w8, #0x400          ; + 0x14400
ret
```

Both paths land on the same address for this board, because
`extint-baseaddress` is `0x10000` and `0x10000 + 0x4400 = 0x14400`. The
mask-clear and hwintmon functions are identical modulo `+0x4600` and
`+0x4800`.

**There are two AIC3 sub-layouts.** The flag at ivar `+0x124` selects
between mask blocks at `+0x4400/0x4600/0x4800` and `+0x8800/0x8c00/
0x9000` from `extint-baseaddress` — a compact variant with a `0x4000`
config array and an extended one with `0x8000`, i.e. 4096 vs 8192
interrupts per die, with the bitmaps growing from `0x200` to `0x400`
bytes to match. **t8142 uses the compact layout.** A driver that
hardcodes it will work on this chip and break on whatever ships with the
extended one, so the flag should be read, not assumed.

## The IACK protocol

A single 32-bit read of `AIC_IACK` (`0x40000`) both fetches and
acknowledges the pending interrupt. There is no separate EOI write — the
read is the acknowledge, as on AIC1 and AIC2.

The returned word decodes as:

| bits | field | notes |
|---|---|---|
| `0..11` | IRQ number within the die | 12 bits = 4096, the full per-die array size |
| `16..18` | vector type | `1` = hardware interrupt, `0` = nothing pending |
| `24..26` | die index | 3 bits = 8 dies, matching the `MAX_DIES` check in `start` |

`AppleInterruptControllerV3::handleInterrupt` reduces to:

```c
for (;;) {
    uint32_t iack = readReg32(_aicIackOffset);      /* 0x40000 */
    uint32_t type = (iack >> 16) & 0x7;
    if (type != 1) {
        if (type != 0)
            panic("unexpected vectorType: 0x%08x, IACK=0x%08x", type, iack);
        break;                                       /* 0 -> drained */
    }
    uint32_t irq = iack & 0xfff;
    uint32_t die = (iack >> 24) & 0x7;
    uint32_t vector = die * _aicNumIrqsPerDie + irq;
    dispatch(&_vectors[vector]);                     /* IOInterruptVector, 0x40 bytes */
}
```

The loop drains the controller: it keeps reading `AIC_IACK` until the
type field comes back `0`. Every other type value panics, so on this
firmware type `1` is the only interrupt class AIC3 delivers through this
path. The panic format string
`"AppleInterruptControllerV3::handleInterrupt: unexpected vectorType: 0x%08x, IACK=0x%08x"`
is Apple's own, and its two arguments are the extracted type and the raw
word — which is what pins the bitfield to `16..18` rather than a wider
mask.

The vector-to-hardware mapping is flat and divisive throughout the
driver: `die = vector / irqsPerDie`, `irq = vector % irqsPerDie`. The
same two lines open `enableVector`, `disableVectorHard` and
`SoftwareInterruptTrigger`.

## Masking and software interrupts

`enableVector(vector)` and `disableVectorHard(vector)` are three
instructions of arithmetic and one register write each:

```c
die = vector / irqsPerDie;  irq = vector % irqsPerDie;
writeReg32(INT_MASK_CLR + die*0x4a00 + 4*(irq/32), 1u << (irq % 32));  /* enable  */
writeReg32(INT_MASK_SET + die*0x4a00 + 4*(irq/32), 1u << (irq % 32));  /* disable */
```

Note the **plain write, not a read-modify-write** — both mask registers
are write-1-to-act, so a driver must never try to preserve the other
bits.

`SoftwareInterruptTrigger(vector, set)` is the IPI path:

```c
die = vector / irqsPerDie;  irq = vector % irqsPerDie;
uint32_t off = (set ? 0x14000 : 0x14200) + die*0x4a00 + 4*(irq/32);
writeReg32(off, readReg32(off) | (1u << (irq % 32)));
```

It bounds-checks `die < numDies` and returns `0xe00002c2`
(`kIOReturnBadArgument`) with "vector number out of range." otherwise.
Unlike the mask accessors this function has **no device-tree override
path** — the `0x14000`/`0x14200`/`0x4a00` constants are baked in, so it
would be wrong on an extended-layout part. Either Apple has not shipped
one yet, or such a part does not use this path.

## MMIO accessors

`_readReg32(off)` and `_writeReg32(off, val)` are the only two functions
that touch the hardware, and both are trivial:

```c
if (_quiesced) panic("AIC reading register after quiesce offset = 0x%08x\n", off);
return *(volatile uint32_t *)(_aicBaseAddress + off);
```

They are reached through vtable slots `+0x938` (read) and `+0x940`
(write); the offset-computing helpers sit at `+0x998`
(`getAICExtIntrCfgOffset`), `+0x9a0` (`getAICIntMaskSetOffset`) and
`+0x9a8` (`getAICIntMaskClrOffset`). Those slot numbers are how the
call sites in `handleInterrupt` and `start` were identified — the
pointer-authentication discriminators (`0xb38a` for read, `0x5d9c` for
write) are constant across every call site and act as a signature.

`start` validates `_aicIackOffset` against the mapped region length and
panics with `"_aicIackOffset (0x%llx) > _aicMemoryMapLength (0x%llx)"`
if it overruns, which independently confirms that ivar `+0x130` holds a
byte offset into the AIC window rather than an absolute address.

## What is not yet recovered

- **Affinity and CPU targeting.** Which core a given interrupt is
  steered to, and what `EXT_INTR_CFG[irq]` actually encodes. The driver
  writes it from an `aic-ext-intr-cfg` device-tree property as a `u8`
  per IRQ, but t8142's ADT node does not carry that property, so this
  board leaves the array untouched and the field meanings are unread.
- **Timestamping.** `startInterruptTimestamping` / `getTimestamp` drive
  the `PUBSTAMP` block; the config-word encoding behind
  `"invalid config: 0x%08x"` is unexamined. Not needed to boot.
- **Which vectors are IPIs.** `SoftwareInterruptTrigger` takes a global
  vector number; how the kernel picks the per-CPU IPI vectors is a
  question about the platform's interrupt map, not about AIC3.

### A note on the revision gate

`GetAICNofDies` and `GetAICMaxParamsIrqs` both branch on
`_aicRevision >= 0x0b`. On that path the die count must come from an
`aic-numdies` device-tree property, and `start` panics with
`"_aicNumDies is not defined in DT\n"` if it is missing. t8142's ADT node
has no `aic-numdies`, `aic-numdies-per-die`, `aic-die-offset-stride` or
`aic-soc-offset-stride`. Since the machine boots, **this AIC must report
`AIC_REV & 0xff < 0x0b`**, and both counts are therefore read out of
`AIC_CAP0` and `AIC_MAXNUMIRQ` rather than supplied by firmware. That is
an inference from absence, not a measurement, but it is a strong one:
the alternative is a boot panic.

## Confidence

**High** on the offsets and strides: they come from Apple's own driver
constants and this machine's own device tree, and the two agree
independently. **High** on the register *names*, which are Apple's own
symbol and property names, not our guesses.

**High** on the IACK encoding and the mask/IPI sequences: they are read
straight off Apple's own control flow, and the three bitfield widths
cross-check against the array sizes (4096 interrupts per die) and the
`MAX_DIES` bound (8) that `start` enforces. Nothing there is a guess.

**Untested against hardware.** Nothing here has been read from a live
AIC — memory-mapped register access from a booted macOS userspace is not
available to us, and would be a poor idea even if it were. The map is
consistent and doubly sourced, but it is still static analysis.

The one item that is genuinely an inference rather than a reading is the
revision gate above: we conclude `AIC_REV & 0xff < 0x0b` from the
*absence* of device-tree properties the driver would otherwise demand.
Reading `AIC_REV` once, early, is the cheapest possible confirmation and
should be the first thing any bring-up prints.

## Why this matters

`docs/t8142-hardware.md` called AIC3 "a real reverse-engineering job
rather than a compatible-string addition", on the assumption that a
third AIC revision would need to be reversed from scratch. That estimate
was too pessimistic in one specific way: Apple ships the driver
unstripped, and the board ships a device tree that names every register
offset. The layout fell out in an afternoon.

The IACK protocol, which this document previously called "the single
most important remaining piece", went the same way: `handleInterrupt`
shipped unstripped with its panic format strings intact, and the format
strings name the fields.

What is left — interrupt affinity, the `EXT_INTR_CFG` word, timestamping
— is either not needed to boot or not answerable from this board, whose
device tree simply omits the relevant properties. **Everything on the
critical path for taking an interrupt on one core is now known:** enable
it, take the exception, read `AIC_IACK`, decode die and IRQ, dispatch,
loop until the type field reads zero. That is a driver someone can
write.
