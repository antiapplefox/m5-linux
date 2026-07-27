#!/bin/sh
# Install the raw BRK probe from 1TR. This intentionally targets SPTMTest only.

set -u
umask 077

SYSTEM_VOLUME="/Volumes/SPTMTest"
DATA_VOLUME="/Volumes/SPTMTest - Data"
EXPECTED_VOLUME_GROUP="7D9150A4-2D57-4B0A-A137-C57253A23071"
PROBE="$DATA_VOLUME/m5-boot-test/probes/probe-brk.bin"
STATUS_LOG="$DATA_VOLUME/m5-boot-test/kmutil-brk.status"
LOAD_ADDRESS="0xfffffe0007004000"
MODE=${1:-run}

fail()
{
    printf 'STOPPED: %s\n' "$1" >&2
    exit 1
}

[ "$#" -le 1 ] ||
    fail "usage: sh go [--check]"
case "$MODE" in
    run|--check) ;;
    *) fail "usage: sh go [--check]" ;;
esac

[ -d "$SYSTEM_VOLUME" ] ||
    fail "SPTMTest is not mounted at $SYSTEM_VOLUME"
[ -d "$DATA_VOLUME" ] ||
    fail "SPTMTest - Data is not mounted at $DATA_VOLUME"
[ -t 0 ] && [ -t 1 ] ||
    fail "run this interactively in the 1TR Terminal"
[ -x /usr/bin/kmutil ] ||
    fail "kmutil is not available at /usr/bin/kmutil"
[ -f "$PROBE" ] ||
    fail "probe is missing: $PROBE"
[ "$(wc -c < "$PROBE" | tr -d ' ')" = "4" ] ||
    fail "probe size is not the expected 4 bytes"

probe_hex=$(od -An -v -tx1 "$PROBE" | tr -d ' \n')
[ "$probe_hex" = "000020d4" ] ||
    fail "probe is not the expected AArch64 brk #0 instruction"

system_group=$(diskutil info -plist "$SYSTEM_VOLUME" |
    plutil -extract APFSVolumeGroupID raw - 2>/dev/null) ||
    fail "could not identify the SPTMTest system volume group"
data_group=$(diskutil info -plist "$DATA_VOLUME" |
    plutil -extract APFSVolumeGroupID raw - 2>/dev/null) ||
    fail "could not identify the SPTMTest data volume group"
[ "$system_group" = "$EXPECTED_VOLUME_GROUP" ] ||
    fail "SPTMTest is not the expected APFS volume group"
[ "$data_group" = "$EXPECTED_VOLUME_GROUP" ] ||
    fail "SPTMTest - Data is not the expected APFS volume group"

if [ "$MODE" = "--check" ]; then
    printf 'Preflight verified. No boot-policy changes were made.\n'
    exit 0
fi

printf '%s\n' \
    "Installing the BRK probe on SPTMTest only." \
    "kmutil will now ask for confirmation and owner authorization." \
    "Enter credentials only into kmutil's visible prompts."

printf 'started: %s\n' "$(date)" >"$STATUS_LOG"

# Keep kmutil connected directly to the terminal, matching the invocation
# that previously installed custom objects successfully on this volume.
if /usr/bin/kmutil configure-boot --raw \
    -c "$PROBE" \
    --lowest-virtual-address "$LOAD_ADDRESS" \
    --entry-point "$LOAD_ADDRESS" \
    -v "$SYSTEM_VOLUME"
then
    printf 'completed: %s\n' "$(date)" >>"$STATUS_LOG"
    printf '\nInstall completed. Restart and select SPTMTest.\n'
else
    status=$?
    printf 'failed: status %s at %s\n' "$status" "$(date)" >>"$STATUS_LOG"
    printf '\nkmutil failed with status %s. Do not reboot into SPTMTest yet.\n' "$status" >&2
    exit "$status"
fi
