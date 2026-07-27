# How we see anything

Findings 24 and 25 established that we can put a boot object on this
machine and have it execute. The next question is not *can we run code*
but **can we tell what our code did**, and on a MacBook the honest answer
is: not the way the Asahi generation did it.

## The UART is not available to us

`docs/t8142-hardware.md` records `uart0` at `0x3_A520_0000` with the
`boot-console` property, and it is a `uart-1,samsung` core that Linux
already drives. All of that is true and none of it helps yet.

On a laptop there is no exposed serial header. Apple's debug UART is
multiplexed onto a USB-C port and needs a DCSD-class cable to break out.
We do not have one. So a bring-up artifact that prints "hello" to the
UART produces output that nobody can read.

This is worth stating plainly because it silently invalidates the
obvious first milestone. "Write a character to the UART and see it
appear" is the standard first step in a bare-metal port, it is what the
project's own notes assumed, and on this hardware it is not the first
step. It is the first step *after* someone has a debug cable.

## What we have instead

### 1. The panic channel (works today)

XNU and SPTM record panic state that survives a reboot. NVRAM carries
`panicmedic-telemetry`, and macOS materialises panic artifacts under
`/Library/Logs/DiagnosticReports/` on the next successful boot.

Because `Macintosh HD` is untouched and always bootable, the loop is:

1. install a probe as `SPTMTest`'s custom boot object, from 1TR
2. attempt to boot `SPTMTest`; it fails somehow
3. boot `Macintosh HD`
4. read the panic artifact and decode the violation with
   `scripts/sptm-decode.py`

That makes **failure informative**, which is the property that matters
right now. An SPTM violation code tells us which check refused our
object; that is more useful than a character on a wire.

The limitation is symmetric: this channel only speaks when something goes
wrong. A probe that runs correctly and hangs produces silence, and
silence has to be interpreted structurally (see below).

### 2. Boot outcome as one trit

Coarse, but it is real signal and it costs nothing:

| outcome | reading |
|---|---|
| macOS boots normally | `coih` was ignored — would contradict finding 25 |
| panic, artifact recoverable | our object was rejected *or* faulted; decode it |
| hang, black screen, no panic | our bytes have the PC and are executing |

The third row is why the first probe is a spin loop. `b .` touches no
memory, assumes nothing about registers, MMU state or exception level,
and cannot fault. If the machine sits there until you hold the power
button, that is a positive result: an arbitrary object of ours got
control.

What the first run on this machine actually did is narrower and more
annoying than the table suggests. `probe-spin.bin` did **not** boot
macOS normally, but it also did **not** settle into a clean black-screen
hang. The observed path was:

| signal | result |
|---|---|
| visible boot | black screen -> Apple logo after ~3 s -> black -> repeat |
| `panicmedic-telemetry` | byte 1 rose `0x01 -> 0x05` |
| boot breadcrumbs | repeated `lpol` / `ibot` loop |
| DiagnosticReports | no panic artifact recovered |

That result lives in
[`analysis/boot-reports/probe-spin-outcome.txt`](../analysis/boot-reports/probe-spin-outcome.txt).
Interpretation: the raw object perturbs the boot path, but `spin` does
not distinguish "our code executed and later got reset" from "the object
was refused before first instruction retirement and the platform retried".

This is why `scripts/build-probe.py` carries a `brk` probe as the next
step. `brk #0` should fault immediately if our bytes get the PC at all:

- `brk` behaves differently from `spin` -> control reached our object
- `brk` behaves the same way as `spin` -> the reset path is earlier than
  our first retired instruction

### 3. The framebuffer (not yet recovered)

iBoot draws the boot logo, so a framebuffer exists and is live before any
kernel runs. If we can recover its physical base, a probe can paint the
screen and give us a *positive* signal that needs no cable and no panic.

Not yet available. XNU's `boot_args` carries a `Video` struct with
`v_baseAddr`, and the `chosen` node has a `memory-map` child — but the
live registry shows `"BootArgs" = <>`, already consumed and zeroed by the
time userspace can look. Recovering the address means either reading it
out of the boot object at runtime (which assumes we know what `x0` holds
at entry, itself unverified) or finding it statically in iBoot.

Worth doing, and it is the single highest-value unknown for making
progress observable.

**Update 2026-07-27 — iBoot in hand, and the M5 route is DCP, not a flat
framebuffer.** The j704/j813/j815 iBoot Stage 2 images were pulled from
Apple's remote IPSW (no 18 GB download — `ipsw download ipsw --macos
--build 25F71 --pattern 'iBoot\.(j704|j813|j815).*RELEASE.*im4p'`) and
decompressed into `analysis/iboot/`. Strings in `iBoot.j704.RELEASE.payload`
show the boot logo is composited through the **Display Coprocessor (DCP)**,
not written to a static linear framebuffer:

    display_dcp_create_surface(&surfaces[i], CS_ARGB8888, 1, &tmp_plane)
    display_dcp_enable_normal_mode()
    display_dcp_send_swap(&layer, timestamp)

Consequence: "recover a physical base and paint it" is more involved than on
a direct-scanout design. The base we want is the ARGB8888 *surface* backing
memory that iBoot allocates and hands to DCP. Recovery paths, in order of
tractability: (a) trace the surface allocation in iBoot's `display_dcp_*`
path to see whether the backing address is a static constant or dynamically
allocated; (b) recover it from `boot_args` `Video` at probe runtime (still
gated on knowing `x0` at entry); (c) drive DCP ourselves (far harder). Next
step is (a): disassemble around the `display_dcp_create_surface` call site.

## Consequence for how we sequence work

Design probes so that the *failure* carries the information, and treat a
hang as success until we have a positive channel. Concretely: no probe
should depend on a fact we have not verified — not the MMU state, not
`x0`, not which exception level we land in — because a fault caused by a
bad assumption is indistinguishable from a fault caused by SPTM refusing
us, and we would learn nothing.

The probes in `scripts/build-probe.py` follow that rule.
