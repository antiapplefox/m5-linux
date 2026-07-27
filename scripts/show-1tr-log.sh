#!/bin/sh
# Make the prior Recovery-owned kmutil output readable from normal macOS.

set -eu

LOG="/Volumes/SPTMTest - Data/m5-boot-test/kmutil-brk-output.log"

[ "$(id -u)" = "0" ] || {
    printf 'STOPPED: run this from the 1TR Terminal.\n' >&2
    exit 1
}
[ -f "$LOG" ] || {
    printf 'STOPPED: no captured kmutil output exists.\n' >&2
    exit 1
}

chmod 640 "$LOG"
printf 'Made the saved kmutil output readable. No boot policy was changed.\n\n'
cat "$LOG"
