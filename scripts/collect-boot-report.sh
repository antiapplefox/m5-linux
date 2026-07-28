#!/bin/sh
# Collect evidence about what this machine actually booted.
#
# Run it from whatever OS you just booted. It writes next to itself, on
# the "SPTMTest - Data" volume, so the results are readable from any
# other boot -- no photographs, no retyping.
#
#   sh /System/Volumes/Data/m5-boot-test/collect.sh      (booted into SPTMTest)
#   sh "/Volumes/SPTMTest - Data/m5-boot-test/collect.sh" (booted into Macintosh HD)

set -u

DIR=$(cd "$(dirname "$0")" && pwd)
OUT="$DIR/boot-report-$(date +%Y%m%d-%H%M%S).txt"

{
    echo "=== collected ==="
    date
    echo
    echo "=== THE ANSWER: uname -v ==="
    echo "M5L 2025 = our boot object ran.  PDT 2025 = it did not."
    uname -v
    echo
    echo "=== which volume group is root ==="
    diskutil info / 2>&1 | grep -iE "Volume Name|Device Node|APFS Volume Group"
    echo
    echo "=== kernel identity ==="
    uname -a
    sysctl kern.osversion kern.version kern.bootargs 2>&1
    echo
    echo "=== what iBoot says it booted ==="
    ioreg -p IODeviceTree -n chosen -r -w0 2>&1 \
        | tr ',' '\n' \
        | grep -iE "boot-manifest-hash|boot-objects-path|security-mode|production-status"
    echo
    echo "=== boot object manifests present ==="
    ioreg -p IODeviceTree -n boot-object-manifests -r -w0 2>&1 | head -40
} > "$OUT" 2>&1

echo "wrote $OUT"
echo
echo "--- the line that matters ---"
uname -v
