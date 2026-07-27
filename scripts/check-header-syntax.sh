#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Syntax-check linux-sptm's asm/sptm.h without a kernel tree.
#
# The real check is building it inside linux-asahi, but that needs a cross
# toolchain and a configured tree, so in practice it does not get run after
# every edit -- and the header is the file most likely to be edited, since
# scripts/gen-frame-types.py rewrites 60+ enum lines in it. This gives the
# fast answer: does it still parse, and do the BUILD_BUG_ON_ZERO() guards in
# SPTM_PACK_FULL() still hold for the macros we care about.
#
# It stubs the two kernel headers sptm.h includes. That is a real limitation
# -- it will not catch a missing kernel type -- but it does catch unbalanced
# braces, a stray enumerator, and a call number that violates the domain
# bound at compile time, which is what the generator could plausibly break.
#
#     ./scripts/check-header-syntax.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
inc="$root/linux-sptm/arch/arm64/include"

CC=${CC:-/opt/homebrew/opt/llvm/bin/clang}
command -v "$CC" >/dev/null 2>&1 || CC=cc

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/linux"

cat > "$tmp/linux/build_bug.h" <<'EOF'
#pragma once
#define BUILD_BUG_ON_ZERO(e) ((int)(sizeof(struct { int:(-!!(e)); })))
EOF

cat > "$tmp/linux/types.h" <<'EOF'
#pragma once
#include <stdbool.h>
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef long long s64;
typedef unsigned long phys_addr_t;
typedef unsigned long size_t;
EOF

# Referencing the macros forces the BUILD_BUG_ON_ZERO() guards to evaluate;
# a header that merely *parses* would not exercise them.
cat > "$tmp/probe.c" <<'EOF'
#define CONFIG_ARM64_APPLE_SPTM 1
#include <asm/sptm.h>
int probe(void)
{
	return (int)(SPTM_BOOT_HANDOFF >> 48)
	     + (int)(SPTM_CALL_RETYPE & 0xff)
	     + SPTM_FRAME_XNU_DEFAULT
	     + SPTM_FRAME_SK_IO
	     + SPTM_DOMAIN_SELF;
}
EOF

"$CC" -fsyntax-only -std=gnu11 -Wall -Wextra -I"$tmp" -I"$inc" "$tmp/probe.c"
echo "OK: asm/sptm.h parses and its compile-time guards hold ($CC)"
