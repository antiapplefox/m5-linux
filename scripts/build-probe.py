#!/usr/bin/env python3
"""Build minimal raw boot-object probes for `kmutil configure-boot --raw`.

Finding 25 showed that a *modified Apple kernel* boots through the `fuos`
path. It did not show that an arbitrary object does. These probes are the
smallest things that can answer that, one bit at a time.

`--raw` takes a flat binary plus an explicit entry point and lowest
virtual address, so nothing here has to be a Mach-O and no load-command
layout can be blamed for a failure. The load address matches the real
BootKC's `__TEXT` anchor (`docs/bootkc-packaging.md`), on the theory that
SPTM cares where the kernel lands.

Probes, in the order worth running:

  spin     `b .` forever. The control experiment. A hang with no panic
           means our bytes got the PC. A panic means they did not, and
           the violation code says which check refused -- decode it with
           scripts/sptm-decode.py. A normal macOS boot would mean `coih`
           was ignored, which would contradict finding 25.

  nop      A few NOPs and then fall off the end into whatever follows.
           Only run this after `spin`, and only to see whether an
           *unhandled* fault is reported differently from a clean hang.
           Deliberately crashes.

There is no "print something" probe, and that is not an oversight: the
t8142 debug UART is only reachable with an Apple DCSD-style USB-C cable,
which we do not have. Until a framebuffer address is recovered, our
output channel is the panic log, so these probes are designed to make
*failure* informative rather than to produce output.

Usage:
    ./scripts/build-probe.py <outdir>
"""

import subprocess
import tempfile
import sys
from pathlib import Path

# The real BootKC's __TEXT anchor. See docs/bootkc-packaging.md.
LOAD_ADDR = 0xFFFFFE0007004000

MC = "/opt/homebrew/opt/llvm/bin/llvm-mc"
OBJCOPY = "/opt/homebrew/opt/llvm/bin/llvm-objcopy"

PROBES = {
    # Branch to self. Four bytes, no memory touched, no register assumed.
    "spin": """
        _start:
            b       .
    """,
    # Slide off the end of the object on purpose.
    "nop": """
        _start:
            nop
            nop
            nop
            nop
    """,
    # Fault immediately and deliberately.
    #
    # This is the discriminator for the probe-spin boot loop. `spin`
    # never faults, so "rejected before handoff" and "ran, then hit a
    # watchdog" both look like a reset a few seconds in. `brk` faults on
    # the first instruction instead.
    #
    #   brk behaves differently from spin  -> our bytes got the PC
    #   brk behaves identically to spin    -> control never reached us,
    #                                         and the reset is iBoot or
    #                                         SPTM refusing the object
    #
    # A fault should also be far more likely than a spin to leave a
    # decodable violation behind.
    "brk": """
        _start:
            brk     #0
    """,
}


def assemble(asm: str) -> bytes:
    """Assemble AArch64 text into a flat little-endian blob.

    llvm-objcopy will not read an object from a pipe, so this goes
    through a scratch directory rather than /dev/stdin.
    """
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "probe.o"
        raw = Path(td) / "probe.bin"
        subprocess.run(
            [MC, "-triple=aarch64-unknown-none-elf", "-filetype=obj", "-o", str(obj)],
            input=asm.encode(), capture_output=True, check=True,
        )
        subprocess.run(
            [OBJCOPY, "-O", "binary", str(obj), str(raw)],
            capture_output=True, check=True,
        )
        return raw.read_bytes()


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)

    for name, asm in PROBES.items():
        blob = assemble(asm)
        if not blob:
            sys.exit(f"{name}: assembled to zero bytes")
        path = outdir / f"probe-{name}.bin"
        path.write_bytes(blob)
        words = " ".join(f"{int.from_bytes(blob[i:i+4], 'little'):08x}"
                         for i in range(0, len(blob), 4))
        print(f"{path}  {len(blob)} bytes  [{words}]")

    print()
    print("install with (from 1TR):")
    print(f'  kmutil configure-boot --raw \\')
    print(f'    -c "<path>/probe-spin.bin" \\')
    print(f'    --lowest-virtual-address 0x{LOAD_ADDR:x} \\')
    print(f'    --entry-point 0x{LOAD_ADDR:x} \\')
    print(f'    -v /Volumes/SPTMTest')


if __name__ == "__main__":
    main()
