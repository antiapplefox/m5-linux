#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Dump the Apple Device Tree of the running machine.
#
#     ./scripts/dump-adt.sh [outdir]        # default: analysis/adt
#
# The ADT is the hardware description iBoot hands to XNU. macOS republishes
# it as the IODeviceTree registry plane, so on the target machine itself we
# can read the real thing without unpacking DeviceTree.<board>.im4p out of an
# IPSW -- and without guessing which board variant applies.
#
# Everything here is read-only. No sudo, no writes outside outdir.
#
# NOTE: the output identifies the machine. `chosen` carries board-id/chip-id
# (fine) but neighbouring nodes can carry serial numbers, MAC addresses and
# the ECID. Run scripts/redact-adt.py, or at minimum grep for unique-chip-id,
# serial-number and mac-address, before publishing a dump.
set -eu

OUT=${1:-analysis/adt}
IOREG=/usr/sbin/ioreg

command -v "$IOREG" >/dev/null 2>&1 || { echo "no ioreg -- macOS only" >&2; exit 1; }
mkdir -p "$OUT"

say() { printf '==> %s\n' "$*"; }

# Full tree, archived. -a gives a binary plist, which round-trips property
# values exactly; the text form mangles some data blobs.
say "full ADT (text)"
"$IOREG" -p IODeviceTree -l -w 0 > "$OUT/adt-full.txt"

say "full ADT (plist)"
"$IOREG" -p IODeviceTree -l -a > "$OUT/adt-full.plist"

# Flat list of SoC peripherals: the useful index when you are hunting for a
# block and do not yet know its node name.
say "arm-io peripheral list"
"$IOREG" -p IODeviceTree -r -n arm-io -d 2 \
    | grep -E '^[[:space:]]+\+-o ' \
    | sed 's/ *<class.*//; s/^ *+-o //' \
    | sort > "$OUT/arm-io-nodes.txt"

say "wrote $(wc -l < "$OUT/arm-io-nodes.txt" | tr -d ' ') peripherals to $OUT/arm-io-nodes.txt"

# Nodes worth having broken out individually, because every bring-up step
# starts by asking one of these a question.
for n in chosen cpus arm-io aic uart0 pmgr memory; do
    "$IOREG" -p IODeviceTree -r -n "$n" -d 1 > "$OUT/node-$n.txt" 2>/dev/null || true
done
say "broke out: chosen cpus arm-io aic uart0 pmgr memory"

# Scrub the per-machine identifiers out of the broken-out nodes so they can be
# committed and shared. `chosen` in particular carries the ECID, and `memory`
# carries a serial. Addresses, sizes, compatibles and IRQ numbers -- the parts
# a port actually needs -- are not identifying and are left intact.
#
# adt-full.* is NOT scrubbed: at 170k+ properties there is no way to vet it
# by inspection, so it stays gitignored. Treat it as machine-private.
say "redacting identifiers from the broken-out nodes"
for f in "$OUT"/node-*.txt; do
    [ -f "$f" ] || continue
    sed -E -i '' \
        's/^([[:space:]]*"([^"]*(unique-chip-id|serial-number|mac-address|ecid|ECID|UUID|region-info|udid)[^"]*)")[[:space:]]*=.*$/\1 = <REDACTED>/' \
        "$f"
done

# Fail loudly rather than commit something dirty.
if grep -rilE '"[^"]*(unique-chip-id|serial-number|mac-address|region-info)[^"]*"[[:space:]]*=[[:space:]]*<[0-9a-fA-F]' \
        "$OUT"/node-*.txt "$OUT/arm-io-nodes.txt" 2>/dev/null | grep -q .; then
    echo "ERROR: identifiers survived redaction -- refusing to leave them in $OUT" >&2
    exit 1
fi
say "redaction verified"

say "done -> $OUT"
