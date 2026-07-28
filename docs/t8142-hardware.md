# t8142 (Apple M5) hardware description

Measured on the target machine itself, 2026-07-27, from the live Apple Device
Tree that macOS republishes as the `IODeviceTree` registry plane. Reproduce
with:

    ./scripts/dump-adt.sh

This is the ADT iBoot hands to XNU, for this exact board — not a guess, and
not a nearby variant pulled out of an IPSW. (`analysis/adt/extract-adt.sh`
does the IPSW route, for SoCs we do not physically have.)

## Identity

| Property | Value |
|---|---|
| `compatible` (root) | `J704AP`, `Mac17,2`, `AppleARM` |
| `model` | `Mac17,2` |
| `target-type` | `J704` |
| `platform-name` | `t8142` |
| `chip-id` | `0x8142` |
| `board-id` | `0x22` |
| `arm-io` `compatible` | `arm-io,t8142` |
| `security-domain` | `1` |
| `production-cert` | `1` |
| `debug-enabled` | `0` |

`debug-enabled = 0` matters: this is a production-fused machine with kernel
debugging off. It is not a bringup board and will not behave like one.

## Address translation

Peripheral `reg` properties are relative to `arm-io`. The measured translation
is a flat offset:

    physical = reg_base + 0x2_1000_0000

Derived from `uart0`, where the ADT gives both the untranslated `reg` and the
already-translated `IODeviceMemory` address, so the offset is measured rather
than assumed:

    reg base            0x1_9520_0000
    IODeviceMemory      0x3_A520_0000   (15655239680)
    difference          0x2_1000_0000

## DRAM

| | |
|---|---|
| `dram-base` | `0x100_0000_0000` |
| `dram-size` | `0x4_0000_0000` (16 GiB) |

DRAM base is at 1 TiB. That is far above where the M1 generation put it
(`0x8_0000_0000`), and it is high enough to matter for early MMU bringup —
anything that assumes a 32- or 36-bit physical window is wrong here.

## Serial console

| | |
|---|---|
| Node | `uart0@95200000` |
| Physical | **`0x3_A520_0000`**, 16 KiB |
| `compatible` | `uart-1,samsung` |
| `uart-version` | `1` |
| Interrupt | `0x4cf` (1231), on `IOInterruptController000000D1` |
| `clock-gates` | `0x7a` |
| Flags | `no-flow-control`, **`boot-console`** |

The `boot-console` property confirms this is the UART iBoot itself uses, so
it is live and clocked before any of our code runs.

The good news is `uart-1,samsung`: the same Samsung-derived core Apple has
shipped since the M1, which both m1n1 and Linux already drive. The serial
path is the one part of bringup where we inherit working code rather than
writing it.

## Interrupt controller — AIC version 3

| | |
|---|---|
| Node | `aic@71000000` |
| `compatible` | **`aic,3`** |
| Physical | `0x3_8100_0000`, `0x1cc000` |
| `#main-cpus` | `10` |

**This is a driver gap.** Linux's `irq-apple-aic` binds `apple,aic` and
`apple,aic2`. There is no `aic3` support upstream, and the register layout is
not documented anywhere public.

Nothing boots without an interrupt controller, so this sits directly on the
critical path — it is not deferrable the way a GPU or display driver is.

**The register map is now recovered — see [`aic3.md`](aic3.md).** This
document originally guessed that a third AIC revision would have to be
reversed from scratch. It doesn't: Apple ships
`com.apple.driver.AppleInterruptControllerV3` unstripped (544 symbols,
including the seven `getAIC*Offset` methods), and this board's own ADT node
names every register offset and stride. The two sources agree, so the map is
doubly sourced rather than inferred. The IACK protocol and the IPI registers
are recovered too. What remains unknown — interrupt affinity, the per-IRQ
config word, timestamping — is off the critical path for taking an interrupt
on a single core.

## CPU topology

Ten cores, two clusters:

| Node | `reg` | Cluster |
|---|---|---|
| `cpu0` – `cpu5` | `0x0` – `0x5` | E |
| `cpu6` – `cpu9` | `0x100` – `0x103` | P |

`compatible` is `apple,sawtooth`, `ARM,v8`. Six efficiency cores and four
performance cores, matching the shipping 10-core M5. Cluster membership is
encoded in the top bits of `reg` in the usual Apple way (`0x1xx` = second
cluster).

## Peripheral inventory

174 nodes under `arm-io`; the full list is in
`analysis/adt/arm-io-nodes.txt`. Blocks that will need attention, roughly in
the order bringup needs them:

- `aic@71000000`, `aic-timebase@81180000` — interrupts and timebase
- `pmgr` — clocks and power gating for everything below
- `dart-*` (many) — IOMMUs; nothing DMAs without them
- `ans@71600000` — NVMe. Storage.
- `apcie@B0000000`, `apciec[0,1,3]`, `atc-phy[0-3]` — PCIe and the USB-C/
  Thunderbolt PHYs
- `dcp`/`disp0` and `admac-disp0*` — display controller
- `ane@10000000`, `avd@F0000000`, `ave@71100000`, `apr@91000000` — neural,
  video decode, video encode. All deferrable.
- `aop@80600000`, `aop2@81600000` — always-on processor
- `aes@9500C000` — crypto

## Privacy

The full dump (`analysis/adt/adt-full.txt`, `adt-full.plist`) contains the
ECID, serial numbers, MAC addresses and platform UUID. It is gitignored and
should be treated as machine-private. `scripts/dump-adt.sh` scrubs those
properties out of the broken-out `node-*.txt` files and refuses to finish if
any survive, so those are safe to commit and share. Nothing in this document
is machine-identifying — `chip-id` and `board-id` describe the model, not the
unit.
