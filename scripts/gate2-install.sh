#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Gate 2, part 1: put a second macOS 26.1 (25B78) install on a scratch APFS
# volume, so its volume group can later be moved to Reduced/Permissive
# Security without touching the primary install.
#
#     sudo ./scripts/gate2-install.sh
#
# This automates every step that CAN be automated. It stops at the wall:
# `bputil -g` / `kmutil configure-boot` are recoveryOS-only by SEP design
# (see `man bputil`, "Boot environment requirements"), so the last two
# steps are manual and no script can do them. They are printed at the end.
#
# Safety: this script refuses to touch anything but the scratch volume. It
# verifies the target is a separate APFS volume from the running system
# before invoking the installer, and bails otherwise.
set -eu

TARGET_NAME=SPTMTest
TARGET=/Volumes/$TARGET_NAME
WANT_BUILD=25B78
WANT_VERSION=26.1

say()  { printf '\n==> %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run me under sudo: sudo $0"

# --- 1. wait for the installer download ---------------------------------
say "Waiting for the $WANT_VERSION ($WANT_BUILD) installer to finish downloading"
app=""
while : ; do
    for cand in /Applications/Install\ macOS*.app; do
        [ -x "$cand/Contents/Resources/startosinstall" ] || continue
        app=$cand
        break
    done
    [ -n "$app" ] && break
    printf '.'
    sleep 20
done
printf '\n'
say "Found: $app"

# Confirm it is the build our SPTM tables are pinned to. 26.2 (25C56) is
# byte-identical in the frame-type table (README finding 16) so it is also
# fine; anything else means the pinned enum no longer describes the
# firmware that will actually run.
#
# NOTE: do NOT use CFBundleShortVersionString. That is the installer app's
# own version sequence, not the macOS version it installs -- the 26.1
# installer reports "21.1.01". Info.plist's DTPlatformVersion carries the
# marketing version, and the authoritative *build* lives in the asset
# manifest inside SharedSupport.dmg, which is what we actually pin on.
ver=$(/usr/bin/defaults read "$app/Contents/Info" DTPlatformVersion 2>/dev/null || echo '?')
say "Installer marketing version: $ver"

say "Reading the exact build from SharedSupport.dmg"
dmg="$app/Contents/SharedSupport/SharedSupport.dmg"
[ -f "$dmg" ] || die "no SharedSupport.dmg inside $app -- incomplete download?"

mnt=$(/usr/bin/mktemp -d /tmp/gate2-ss.XXXXXX)
/usr/bin/hdiutil attach -nobrowse -readonly -mountpoint "$mnt" "$dmg" >/dev/null 2>&1 \
    || die "could not attach $dmg"
# Always release the mount, whatever happens next.
trap '/usr/bin/hdiutil detach "$mnt" >/dev/null 2>&1 || true; /bin/rmdir "$mnt" 2>/dev/null || true' EXIT INT TERM

manifest="$mnt/com_apple_MobileAsset_MacSoftwareUpdate/com_apple_MobileAsset_MacSoftwareUpdate.xml"
build=$(/usr/bin/plutil -extract Assets.0.Build raw -o - "$manifest" 2>/dev/null || echo '?')
osver=$(/usr/bin/plutil -extract Assets.0.OSVersion raw -o - "$manifest" 2>/dev/null || echo '?')
/usr/bin/hdiutil detach "$mnt" >/dev/null 2>&1 || true
/bin/rmdir "$mnt" 2>/dev/null || true
trap - EXIT INT TERM

say "Installer will install macOS $osver build $build"

case "$build" in
    "$WANT_BUILD"|25C56) say "Build $build matches the pinned SPTM tables" ;;
    *) die "installer is build $build (macOS $osver), expected $WANT_BUILD.
   The SPTM frame-type enum is pinned to $WANT_BUILD; 25C56 (26.2) is
   accepted too because its frame-type table is byte-identical (README
   finding 16). Any other build means the IDs in asm/sptm.h silently
   describe the wrong firmware. Re-pin with scripts/gen-frame-types.py
   first, or fetch the right installer:
     softwareupdate --fetch-full-installer --full-installer-version $WANT_VERSION" ;;
esac

# --- 2. verify the target volume ----------------------------------------
say "Verifying target volume"
[ -d "$TARGET" ] || die "$TARGET is not mounted. Create it with:
     diskutil apfs addVolume disk3 APFS $TARGET_NAME"

tgt_dev=$(/usr/sbin/diskutil info -plist "$TARGET" \
          | /usr/bin/plutil -extract DeviceIdentifier raw - 2>/dev/null) \
    || die "could not identify the device behind $TARGET"
root_dev=$(/bin/df / | /usr/bin/tail -1 | /usr/bin/awk '{print $1}' | /usr/bin/sed 's|/dev/||')

say "target = $tgt_dev   running system = $root_dev"

case "$root_dev" in
    "$tgt_dev"*) die "REFUSING: $TARGET ($tgt_dev) backs the running system.
   This script only installs to a scratch volume." ;;
esac
[ "$tgt_dev" = "$root_dev" ] && die "REFUSING: target is the boot device."

used=$(/bin/df -k "$TARGET" | /usr/bin/tail -1 | /usr/bin/awk '{print $3}')
if [ "$used" -gt 5000000 ]; then
    die "$TARGET already holds $((used/1024/1024)) GB. Refusing to overwrite
   something that is not empty. Erase it deliberately if that is what you want."
fi

# --- 3. install ----------------------------------------------------------
cat <<EOF

------------------------------------------------------------------------
About to install macOS $ver onto $TARGET ($tgt_dev).

  * Your primary install (Macintosh HD, $root_dev) is NOT touched.
  * Boot security policy is per-volume-group, which is the entire reason
    the second install exists: the scratch group gets downgraded later,
    yours stays at Full Security.
  * The Mac WILL REBOOT on its own when staging finishes, into Setup
    Assistant for the new install.

Ctrl-C now if you are not ready to reboot.
------------------------------------------------------------------------

EOF
sleep 10

# Tahoe gates `--volume` off when startosinstall runs from a booted macOS.
# The flag is still compiled in -- the binary contains
# "Usage: startosinstall --volume <target volume path>" -- but it is
# omitted from the runtime usage text and rejected if passed: the tool
# prints usage and exits 0 without installing anything. Probe the usage
# text rather than trying it and guessing from the output.
osi="$app/Contents/Resources/startosinstall"
if "$osi" --usage 2>&1 | /usr/bin/grep -q -- '^--volume,'; then
    say "Running startosinstall (this takes a while, then reboots)"
    "$osi" --volume "$TARGET" --agreetolicense --forcequitapps
else
    cat <<EOF

========================================================================
startosinstall on this build does NOT accept --volume from a booted
macOS. It is not an error in this script and not a broken download --
the flag is absent from the runtime usage list, and passing it makes the
tool print usage and exit without doing anything.

Do NOT reach for --eraseinstall as a substitute. It erases the current
system volume; --preservecontainer only spares the *other* volumes.

Use the graphical installer instead, which still has the destination
pane ("Select the disk where you want to install macOS."):

  1. open -a "$app"
  2. Agree to the licence.
  3. At the destination pane, select $TARGET_NAME -- NOT Macintosh HD.
     If the pane shows only one disk, click "Show All Disks..." first.
  4. Let it run. The Mac reboots on its own into Setup Assistant for the
     new install.

Everything this script verified still holds: the installer is build
$build (macOS $osver), and $TARGET ($tgt_dev) is a scratch volume
distinct from the running system ($root_dev).
========================================================================

EOF
    say "Opening the installer for you -- pick $TARGET_NAME at the destination pane"
    /usr/bin/open -a "$app" || true
    # Fall through: the post-install steps below apply either way.
fi

# --- 4. what the script cannot do ---------------------------------------
cat <<'EOF'

========================================================================
The rest is manual. Not a limitation of this script -- the SEP refuses
these operations outside recoveryOS, so nothing running under a booted
macOS can perform them.

  1. Finish Setup Assistant on the new install.
     CREATE A LOCAL ADMIN ACCOUNT. The LocalPolicy signing key is tied to
     a user on that volume group; without one, bputil/kmutil cannot
     authenticate against it.

  2. Shut down FULLY. Hold the power button until "Loading startup
     options" appears -> Options -> Utilities -> Startup Security Utility.
     Select the NEW volume group. Set it to Reduced Security.

     Check the volume group UUID before you confirm. Setting the wrong one
     downgrades your primary install.

Then come back -- `kmutil configure-boot` takes it from Reduced to
Permissive itself while installing the boot object (README finding 19).
========================================================================
EOF
