#!/bin/sh
# Build and stage raw boot-object probes plus the exact 1TR procedure.
#
# Default target:
#   /Volumes/SPTMTest - Data/m5-boot-test
#
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
TARGET="/Volumes/SPTMTest - Data/m5-boot-test"
PROBEDIR="$TARGET/probes"

mkdir -p "$PROBEDIR"

python3 "$ROOT/scripts/build-probe.py" "$PROBEDIR"
cp "$ROOT/scripts/collect-boot-report.sh" "$TARGET/collect.sh"
chmod 755 "$TARGET/collect.sh"

cp "$ROOT/scripts/run-1tr-brk.sh" "/Volumes/SPTMTest - Data/go"
chmod 755 "/Volumes/SPTMTest - Data/go"
cp "$ROOT/scripts/show-1tr-log.sh" "/Volumes/SPTMTest - Data/show"
chmod 755 "/Volumes/SPTMTest - Data/show"

cat > "$TARGET/README-1TR-brk.txt" <<'EOF'
M5 raw-boot probe: BRK discriminator
====================================

Recovery discipline before you try this:
- second Mac available
- data-capable USB-C cable available
- DFU / Apple Configurator or idevicerestore path understood
- do this on SPTMTest only, not Macintosh HD

Artifact:
- probes/probe-brk.bin
- load/entry address: 0xfffffe0007004000

From 1TR:
1. Shut down fully, then hold power until "Loading startup options".
2. Choose Options.
3. Choose SPTMTest if asked which volume to recover.
4. Open Utilities -> Terminal.
5. Run:

  sh /Volumes/SPT*Data/go

The kmutil prompts are interactive:
- enter y when it asks to enable Permissive Security for SPTMTest
- provide the requested volume-owner username and password directly to kmutil
- the password will not be displayed while you type

Then reboot and select SPTMTest.

What to look for:
- if it behaves differently from probe-spin, our bytes likely got the PC
- if it behaves the same as probe-spin, reset is likely happening before
  first retired instruction

After the attempt:
- if SPTMTest boots at all, run:
    sh /System/Volumes/Data/m5-boot-test/collect.sh
- if it fails, boot Macintosh HD and run:
    sh "/Volumes/SPTMTest - Data/m5-boot-test/collect.sh"

That writes a timestamped boot report next to this file.
EOF

echo "staged probes in: $PROBEDIR"
echo "wrote: $TARGET/collect.sh"
echo "wrote: $TARGET/README-1TR-brk.txt"
echo "wrote: /Volumes/SPTMTest - Data/go"
echo "wrote: /Volumes/SPTMTest - Data/show"
