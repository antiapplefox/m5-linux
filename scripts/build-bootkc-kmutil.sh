#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Build a boot kernel collection with Apple's own kmutil, on a machine for
# which Apple never shipped a Kernel Debug Kit.
#
#     ./scripts/build-bootkc-kmutil.sh [outdir]
#
# Why this exists
# ---------------
# `kmutil create` refuses to run without a KDK matching the running build:
#
#     Missing Developer Kit: As of macOS 13.0, you will need to install a
#     KDK matching your build 25B78 to rebuild kernel collections.
#
# Apple never published a release KDK for 25B78 -- the build this M5 ships.
# developer.apple.com has only the 26.1 betas (25B5062e, 25B5057f).
#
# But the KDK's substance is already on the machine. The check is not a
# signature check and not an entitlement check; it is a directory probe.
# kmutil's own os_log names the two things it looks for:
#
#     matching KDK not found in /Library/Developer/KDKs
#     <kdk> Dev Kit does not contain
#         <kdk>/System/Library/Extensions/System.kext/PlugIns/Libkern.kext/Libkern
#
# and its embedded path strings give the layout:
#
#     Library/Developer/KDKs/
#     System/Library/CoreServices/SystemVersion.plist   <- ProductBuildVersion
#     System/Library/Kernels/
#
# So a valid-looking KDK is: a directory under some root's
# Library/Developer/KDKs whose SystemVersion.plist reports the right build,
# holding the kernels and the System.kext pseudo-kext bundles.
#
# Every one of those files already ships in macOS, except the pseudo-kext
# *binaries* -- /System/Library/Extensions/System.kext/PlugIns/*.kext have
# an Info.plist and a _CodeSignature but no executable. Supplying those is
# the KDK's actual job.
#
# This script assembles a synthetic KDK from the machine's own files inside
# a shadow root, and points kmutil at it with `-R`. Nothing is written
# outside the output directory: /Library/Developer is never touched, so no
# sudo, and nothing about the running system changes.
#
# Scope note: the pseudo-kext binaries here are stand-ins, so this builds a
# collection containing the kernel and nothing else (`-x`, explicit-only).
# That is exactly what we want -- a minimal BootKC is the target artifact --
# but linking real kexts needs real KPI symbol stubs, which these are not.
set -eu

OUT=${1:-build/bootkc}
BUILD=$(/usr/bin/sw_vers -buildVersion)
VERSION=$(/usr/bin/sw_vers -productVersion)
KERNEL=/System/Library/Kernels/kernel.release.t8142

say() { printf '==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ -f "$KERNEL" ] || die "no $KERNEL -- wrong SoC? this script is t8142-only"

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
ROOT="$OUT/shadow-root"
KDK="$ROOT/Library/Developer/KDKs/KDK_${VERSION}_${BUILD}.kdk"

# --- 1. shadow root -------------------------------------------------------
# A tree that looks like / to kmutil, but whose Library/Developer we own.
# Everything else is a symlink to the real thing, so this costs no disk and
# cannot diverge from the system it is describing.
say "Building shadow root at $ROOT"
/bin/rm -rf "$ROOT"
mkdir -p "$ROOT/Library/Developer/KDKs"
for e in /*; do
    b=$(basename "$e")
    [ "$b" = Library ] && continue
    ln -s "$e" "$ROOT/$b"
done
for e in /Library/*; do
    b=$(basename "$e")
    [ "$b" = Developer ] && continue
    ln -s "$e" "$ROOT/Library/$b"
done

# --- 2. synthetic KDK -----------------------------------------------------
say "Assembling KDK_${VERSION}_${BUILD}.kdk from the running system"
mkdir -p "$KDK/System/Library/CoreServices" "$KDK/System/Library/Kernels"

# The build match. kmutil reads ProductBuildVersion out of this and compares
# it against the volume's build -- so copying the system's own file is what
# makes the match exact rather than forged.
cp /System/Library/CoreServices/SystemVersion.plist \
   "$KDK/System/Library/CoreServices/SystemVersion.plist"
kdk_build=$(/usr/bin/plutil -extract ProductBuildVersion raw -o - \
            "$KDK/System/Library/CoreServices/SystemVersion.plist")
[ "$kdk_build" = "$BUILD" ] || die "KDK build $kdk_build != system build $BUILD"

ln -sf "$KERNEL" "$KDK/System/Library/Kernels/$(basename "$KERNEL")"
ln -sf /System/Library/Kernels/kernel "$KDK/System/Library/Kernels/kernel"

# The pseudo-kexts. Copy the bundles, then supply the missing executables.
# These stand-ins satisfy kmutil's existence probe; they are not real KPI
# symbol stubs, which is why this script builds explicit-only collections.
mkdir -p "$KDK/System/Library/Extensions"
/usr/bin/rsync -a /System/Library/Extensions/System.kext \
                  "$KDK/System/Library/Extensions/"
for p in "$KDK/System/Library/Extensions/System.kext/PlugIns/"*.kext; do
    ln -sf "$KERNEL" "$p/$(basename "$p" .kext)"
done

# --- 3. build -------------------------------------------------------------
# --split-ro-rx-tags is the flag that emits the per-span Image4 property
# tags (kcrf/kcrz/kcsf/kcsz/kcxf/kcxz/kcbf/kcbz/kcwf/kcwz/kclf/kclz plus
# kclo/kcep). Without it the payload carries no span description at all.
say "Building raw Mach-O boot collection"
/usr/bin/kmutil create -n boot -k "$KERNEL" -V release -a arm64e \
    --build "$BUILD" -R "$ROOT" -x -B "$OUT/bootkc.macho"

say "Building Image4-encoded boot collection with split RO/RX tags"
/usr/bin/kmutil create -n boot -k "$KERNEL" -V release -a arm64e \
    --build "$BUILD" -R "$ROOT" -x --split-ro-rx-tags --img4-encode \
    -B "$OUT/bootkc.im4p"

say "bootkc.macho  $(/usr/bin/stat -f %z "$OUT/bootkc.macho") bytes"
say "bootkc.im4p   $(/usr/bin/stat -f %z "$OUT/bootkc.im4p") bytes"

# --- 4. verify ------------------------------------------------------------
if [ -x scripts/verify-kc-tags.py ]; then
    say "Verifying the Image4 tags against the Mach-O span partition"
    ./scripts/verify-kc-tags.py "$OUT/bootkc.macho" "$OUT/bootkc.im4p"
fi

say "done -> $OUT"
