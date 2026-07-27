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

Below, `die` is the die index and `n` is a **word index**, not an IRQ
number — every array is one `u32` per entry and the driver scales by 4
itself (`irq * 4`), so mask arrays are one bit per interrupt and `n` is
`irq / 32`.

### Globals

| offset | register | ADT property |
|---|---|---|
| `0x0000` | `AIC_REV` — revision | `rev-offset` |
| `0x0004` | `AIC_CAP0` — capabilities | `cap0-offset` |
| `0x000c` | `AIC_MAXNUMIRQ` — interrupt count | `maxnumirq-offset` |
| `0x0014` | `AIC_GLBCFG` — global config | `aicglbcfg-offset` |
| `0x40000` | `AIC_IACK` — interrupt acknowledge | `aic-iack-offset` |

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
| `0x10000 + die*0x4a00 + 4*n` | `EXT_INTR_CFG[n]` — per-interrupt config | `extintrcfg-stride` |
| `0x14400 + die*0x4a00 + 4*n` | `INT_MASK_SET[n]` | `intmaskset-stride` |
| `0x14600 + die*0x4a00 + 4*n` | `INT_MASK_CLR[n]` | `intmaskclear-stride` |
| `0x14800 + die*0x4a00 + 4*n` | `HW_INT_MON[n]` — hardware state | `hwintmon-stride` |

All four strides are `0x4a00` on t8142.

That gives a per-die layout of a `0x4400`-byte config array (4352 `u32`
entries) followed by three `0x200`-byte bitmap arrays (128 words = 4096
interrupts each), totalling `0x4a00`.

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
0x9000` from `extint-baseaddress` — a compact variant with a `0x4400`
config array and an extended one with `0x8800`, i.e. 4352 vs 8704
config entries. **t8142 uses the compact layout.** A driver that
hardcodes it will work on this chip and break on whatever ships with the
extended one, so the flag should be read, not assumed.

## What is not yet recovered

- **The IACK protocol.** `aic-iack-offset = 0x40000` is confirmed, and
  `handleInterrupt` is present and unstripped, but the read-ack sequence
  and the encoding of the value it returns have not been disassembled.
  This is the single most important remaining piece — AIC1 and AIC2 both
  encode event type and IRQ number into the event register read, and
  AIC3's encoding is very likely different again.
- **IPI registers.** `SoftwareInterruptTrigger(int, bool)` exists and is
  unstripped; its register writes have not been traced. Needed for SMP,
  not for a single-core bring-up.
- **`AIC_CAP0` / `AIC_MAXNUMIRQ` field layouts.** `getExtractAICAicCap0Int`
  and `getExtractAICMaxParamsIrqs` mask with values from ivars `+0x128`
  and `+0x12c`, both defaulting to `0xffff`, so the low 16 bits of each
  register carry the count. The remaining bits are unexamined.
  `GetAICNofDies` extracts `bits 24..27 + 1` of a DT-derived value.
- **Affinity and CPU targeting.** Not looked at yet.

## Confidence

**High** on the offsets and strides: they come from Apple's own driver
constants and this machine's own device tree, and the two agree
independently. **High** on the register *names*, which are Apple's own
symbol and property names, not our guesses.

**Untested against hardware.** Nothing here has been read from a live
AIC — memory-mapped register access from a booted macOS userspace is not
available to us, and would be a poor idea even if it were. The map is
consistent and doubly sourced, but it is still static analysis.

## Why this matters

`docs/t8142-hardware.md` called AIC3 "a real reverse-engineering job
rather than a compatible-string addition", on the assumption that a
third AIC revision would need to be reversed from scratch. That estimate
was too pessimistic in one specific way: Apple ships the driver
unstripped, and the board ships a device tree that names every register
offset. The layout fell out in an afternoon.

The remaining work — the IACK protocol above all — is the part that
actually requires reverse engineering, and it is a much smaller job than
mapping the whole controller would have been.
