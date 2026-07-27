# SPTM dispatch: the domain state machine and the call-dispatch tables

Status: **partially resolved by static RE**, no hardware runs. Derived from
25F71 (macOS 26.5) and 25C56 (macOS 26.2) Universal Mac IPSWs.

This covers two mechanisms that both sit between a GENTER and the code that
services it, and that the XNU shim has to satisfy before any SPTM call from
Linux will work:

1. the **domain state machine** — which supervisor is running and what
   transitions are legal, and
2. the **call-dispatch tables** — how a packed call number is routed to a
   handler, and who is allowed to make that call.

## 1. The domain state machine

SPTM tracks which domain is executing in a state machine implemented by
`dispatch_state_machine` (`dispatch.c`). Its validation diagnostics are:

```
%s: invalid state: %s
%s: invalid event type: %s
%s: invalid next state: %s
%s: invalid state transition - no action set for the transition.
    current_state: %s, event_type: %s, event_metadata: %#llx
```

So a transition is rejected on four separate grounds: unknown current
state, unknown event, unknown next state, and — the interesting one — a
known (state, event) pair that has **no action installed**.

The `%s` operands come from a `const char *` name table at vm
`0xfffffff02701a640`, recovered with the same index-is-the-value technique
used for [frame types](frame-types.md). It holds **23 states followed by 15
events**:

| id | state |
|---|---|
| 0 | `STATE_SPTM_BOOTSTRAP` |
| 1 | `STATE_SK_BOOTSTRAP` |
| 2 | `STATE_TXM_BOOTSTRAP` |
| 3 | `STATE_SPTM_CALLED_BY_TXM_BOOTSTRAP` |
| 4 | `STATE_SPTM_CALLED_BY_SK_BOOTSTRAP` |
| 5 | `STATE_XNU` |
| 6 | `STATE_XNU_GUEST` |
| 7 | `STATE_XNU_HIB` |
| 8 | `STATE_TXM_CALLED_BY_XNU` |
| 9 | `STATE_TXM_SAVE_CONTEXT` |
| 10 | `STATE_TXM_CALLED_BY_SPTM` |
| 11 | `STATE_SPTM_CALLED_BY_XNU` |
| 12 | `STATE_SPTM_CALLED_BY_XNU_HIB` |
| 13 | `STATE_XNU_HANDLE_SPTM_EXCEPTION` |
| 14 | `STATE_SPTM_CALLED_BY_TXM` |
| 15 | `STATE_SPTM_CALLED_BY_SK` |
| 16 | `STATE_SK_CALLED_BY_XNU` |
| 17 | `STATE_SK_CALLED_BY_SPTM_HIB` |
| 18 | `STATE_SK_EXCEPTION` |
| 19 | `STATE_XNU_PANIC` |
| 20 | `STATE_PANIC_SPTM_CALLED_BY_XNU` |
| 21 | `STATE_DISPATCH_PANIC_SPIN` |
| 22 | `STATE_SPTM_REENTERED_BY_XNU` |

| id | event |
|---|---|
| 0 | `EVENT_BOOTSTRAP_TXM` |
| 1 | `EVENT_BOOTSTRAP_SK` |
| 2 | `EVENT_CALL_SPTM` |
| 3 | `EVENT_CALL_TXM` |
| 4 | `EVENT_CALL_SK` |
| 5 | `EVENT_RETURN` |
| 6 | `EVENT_EXCEPTION` |
| 7 | `EVENT_CONTEXT_SAVED` |
| 8 | `EVENT_RESUME_SPTM` |
| 9 | `EVENT_PANIC` |
| 10 | `EVENT_RESUME_TO_PANIC_CALL` |
| 11 | `EVENT_PANIC_SPIN` |
| 12 | `EVENT_ENTER_GUEST` |
| 13 | `EVENT_EXIT_GUEST` |
| 14 | `EVENT_CALL_SPTM_HIB` |

Checked in as
[`analysis/sptm/dispatch-states-25F71.csv`](../analysis/sptm/dispatch-states-25F71.csv).

### What this says about the shim

The states are **named after specific supervisors, not roles**. There is
no generic "guest OS" state: the only OS-kernel state is `STATE_XNU`, and
the paths into and out of it are all spelled `*_BY_XNU`. The domain enum
recovered in §2 says the same thing independently: there are five domains,
they are named after Apple's own images, and the OS-kernel slot is
`BootKC-rx`. Linux does not get a domain of its own — it has to occupy
XNU's.

`STATE_SK_BOOTSTRAP` and `STATE_TXM_BOOTSTRAP` are distinct states that
precede `STATE_XNU`, and `EVENT_BOOTSTRAP_SK` / `EVENT_BOOTSTRAP_TXM` are
the events that reach them. That is evidence — **not yet proof**, since the
transition table itself is not readable statically (see below) — that the
shim cannot simply skip SK and TXM and jump to `STATE_XNU`. The workable
reading is that the shim loads Apple's real signed SK and TXM images and
replaces only XNU. Confirming this needs the live transition table.

`STATE_XNU_GUEST` plus `EVENT_ENTER_GUEST` / `EVENT_EXIT_GUEST` show SPTM
models XNU's own hypervisor guests. That is a *separate* mechanism from
the shim and does not offer a shortcut: entering it requires already being
in `STATE_XNU`.

### Result: the state/event enumeration is stable

Unlike frame types, these names are **identical across all 11 SPTM-bearing
SoCs in 25F71 and unchanged between 25C56 (26.2) and 25F71 (26.5)**. So the
state and event IDs are safer to hardcode than frame-type IDs. They are
still not an ABI Apple has promised, so the same by-name resolution seam
should eventually cover them — but they are not the active trap that frame
types are.

## 2. The call-dispatch tables

`dispatch_table_lookup` routes a packed call number to a handler. The
indexing arithmetic, read out of `__TEXT_EXEC,__text`:

```asm
sub    w12, w11, #0x1
cmp    w12, #0x1
b.hi   <builtin_path>          ; domains 1,2 (SK, TXM) take the other path

; indirect path — table pointer loaded from a variable
adrp   x12, 0xfffffff027099000
ldr    x12, [x12, #0xbf0]      ; *(void **)0xfffffff027099bf0
ubfx   x13, x8, #32, #4        ; subsys = bits 32..35 of the call number
mov    w14, #0x180             ; 384 = row stride
umaddl x11, w11, w14, x12      ; + domain * 384
mov    w12, #0x18              ; 24 = cell size
umaddl x12, w13, w12, x11      ; + subsys * 24

; builtin path — fixed array
adrp   x14, 0xfffffff027099000
add    x14, x14, #0x470        ; 0xfffffff027099470
...same arithmetic...

ldr    x11, [x12, #0x8]        ; cell+8: 64-bit permission bitmap
lsr    x13, x11, x10           ; shifted by the call index
tbz    w13, #0x0, <violation>  ; bit clear -> call not permitted
ldr    x24, [x12]              ; cell+0: handler table pointer
cbz    x24, <violation>        ; null -> no handler installed
```

Reading the surrounding validation gives the real field layout. Just
before the indexing:

```asm
mrs    x10, S3_6_C15_C11_1
ldrb   w10, [x10, #0xa30]        ; x10 = CALLER's domain (from the CPU context)
and    x11, x8, #0xff000000000000
mov    x12, #0x1
movk   x12, #0x4, lsl #48
cmp    x11, x12
b.hs   <panic>                   ; bits 48..55 must be <= 4
tst    x8, #0xf000000000
b.ne   <panic>                   ; bits 36..39 must be zero
ubfx   x11, x8, #48, #8          ; row index = bits 48..55
```

So the **call number is wider than the repo assumed**:

```
bits  0..31   call index
bits 32..35   table_id       (< 16)
bits 36..39   must be zero
bits 40..47   unexamined here
bits 48..55   TARGET DOMAIN  (<= 4)   <-- was not modelled by SPTM_PACK
```

Bits 48..55 are not an opaque "selector": they name the **callee domain**,
and they index the dispatch table by exactly the same arithmetic that
`sptm_register_dispatch_table` uses to index it by the *registering*
domain (see below). Registration writes row *my domain*; a call reads row
*target domain*. The mechanism is symmetric, which is what identifies the
field.

```
dispatch_table[target_domain][table_id] : 24-byte cell
    +0x00  dispatch entry point (PAC-signed, paciza)
    +0x08  u64 permissions -- bitmask tested as (perms >> caller_domain) & 1
    +0x10  8 further bytes, not yet identified
row stride 384 = 16 table_ids * 24; 5 domain rows
```

Target domains 1 and 2 resolve through the indirect pointer at
`0xfffffff027099bf0`; 0, 3 and 4 use the fixed array at
`0xfffffff027099470`. That array is 5 * 384 = **1920 bytes**, running
`0xfffffff027099470`–`0xfffffff027099bf0` — it ends exactly where the
indirect pointer begins, which independently fixes the row count at 5.

Corrections to earlier readings in this repo, all from this disassembly:

- The permission word is indexed by the **caller's domain**, not by the
  call index. An earlier draft of this document said the opposite. The
  `lsr` amount comes from `ldrb [ctx + 0xa30]`.
- There are **5** rows, not 4 — the bound is `<= 4`, not `< 4`. A previous
  revision of this section read the `cmp`/`b.hs` against
  `0x0004000000000001` as `< 4`; it is `<= 4`, and 5 rows is what the
  table's byte size says too.
- The rows are domains, not an unrelated selector space.

`table_id` being 4 bits does hold up: `ubfx x13, x8, #32, #4`, so
`SPTM_PACK`'s `table_id` must be `< 16`.

### The tables are empty on disk — they are installed at boot

`0xfffffff027099470` is in **`__LATE_CONST,__late_const`**
(vm `0xfffffff027020000`–`0xfffffff02709c270`), a section SPTM writes
during boot and then makes read-only. On disk the whole region is zero
except a single byte. This is why the table cannot be dumped statically
the way the name tables can.

But the registration *code* is static, and reading it recovers most of
what the table would have told us.

### `sptm_register_dispatch_table` — recovered signature

At `0xfffffff0270ea768`. From the body and its assert operands
(`table_id`, `permissions`, `entry->dispatch_entry_point`,
`caller_domain`, all in `dispatch.c`):

```c
void sptm_register_dispatch_table(u8 table_id,      /* w0, < 16   */
                                  void *entry,      /* x1, PAC-signed */
                                  u64 permissions); /* x2, domain bitmask */
```

The row it writes to is **not a parameter**. It comes from
`ldrb w22, [S3_6_C15_C11_1 + 0xa30]` — the *current* domain. A domain can
therefore only register dispatch tables for itself. Registering the same
`table_id` twice panics (`tried registering the same dispatch table twice`).

The entry pointer is signed with `paciza` (IA key, zero modifier) before
being stored, and validated by `validate_dispatch_entry_addr` against a
PAPT range (`papt_range_find`, `sanitize_integer(...UNSAFE_VALUE)`).

### The domain enumeration — resolved

This was the repo's highest-value unknown. It is answered inside
`sptm_register_dispatch_table`, which bounds the caller domain and then
uses it to index a name array:

```asm
ldrb   w22, [x8, #0xa30]         ; w22 = caller domain
...
cmp    w22, #0x3
b.eq   <store_and_return>        ; domain 3 skips the text-region check
cmp    w22, #0x5
b.hs   0xfffffff0270ea950        ; -> "Caller domain exceeds array dimensions %d"
xpaci  x19
adrp   x8, 0xfffffff02701d000
add    x8, x8, #0x290
add    x8, x8, x22, lsl #3       ; const char *names[domain]
ldr    x21, [x8]
```

The array at vm `0xfffffff02701d290` is an ordinary `const char *` table in
`__DATA_CONST` — so the index-is-the-value technique applies, and the
domain numbering reads straight out:

| domain | name | |
|---|---|---|
| 0 | `SPTM-rx` | SPTM itself |
| 1 | `BootKC-rx` | the boot kernel collection — **XNU** |
| 2 | `TXM-rx` | Trusted Execution Monitor |
| 3 | *(empty string)* | special-cased above; no text region |
| 4 | `SPTM-rx` | second SPTM region |

The strings are text-region names, not domain names as such: the function
looks each one up in a loaded-region table at `0xfffffff0271052f8` (stride
`0x28`, count at `0xfffffff0271052f0`), takes `base + npages << 14`, and
range-checks the `xpaci`'d entry pointer against it. A domain may only
register an entry point that lies inside its own text. But the array is
indexed by domain, so it enumerates the domains regardless.

The value **5** also occurs, written as a constant at four sites
(`0xfffffff0270bf974`, `0xc0148`, `0xc046c`, `0xc069c`) — each immediately
after a panic call or a `brk #1`, i.e. on fault paths. It is out of range
for both the name array and the 5-row dispatch table, so it reads as a
"no domain" poison value rather than a sixth domain. A fifth constant site
(`0xfffffff0270c3720`) writes 4.

Tooling: [`analysis/sptm/extract-domains.py`](../analysis/sptm/extract-domains.py),
table checked in as
[`analysis/sptm/domains-25F71.csv`](../analysis/sptm/domains-25F71.csv).

```
./analysis/sptm/extract-domains.py sptm.*.release.payload
```

Like the state/event names and unlike frame types, the domain table is
**byte-identical across all 11 SPTM-bearing SoCs in 25F71 and unchanged in
25C56 (26.2)** — only its address moves. So the numbering is comparatively
safe to hardcode.

Two facts that make this directly usable:

- The domain byte lives at `+0xa30` in a **per-CPU context block**.
  `0xfffffff0270e0e3c` initialises those: an array at
  `0xfffffff02710a180`, stride `0x1640` (5696 bytes), index bounded
  `< 10`, zeroing `+0xa30` and `+0xa60`.
- The context pointer is `S3_6_C15_C11_1`, with a fallback the shim must
  match: if `S3_6_C15_C8_0` reads zero, SPTM uses `TPIDR_EL2` instead.

### Cross-check: the boot permission masks

The four bootstrap registrations below install permission masks `0x02`,
`0x04`, `0x08` and `0x10` — bits 1, 2, 3 and 4. Against the table above
those are exactly BootKC/XNU, TXM, domain 3 and the second SPTM region.
The masks are `1 << caller_domain`, the permission test is
`(perms >> caller_domain) & 1`, and the two independently recovered
numberings agree. That is the confirmation that the domain enum is right.

### SPTM registers its own tables during bootstrap

The four calls at `0xfffffff0270be610`–`0xbe658` are inside SPTM's own
text and all install the same entry point, `0xfffffff0270eb2f4`:

| table_id | permissions | note |
|---|---|---|
| 0 | `0x02` | |
| 1 | `0x04` | |
| 2 | `0x08` | |
| 10 | `0x10` | conditional on a byte flag at `0xfffffff027104e00` bit 0 |

Each table is permitted to exactly one domain, and the permission values
are consecutive single bits — consistent with the masks being
`1 << domain`.

### Consequence for the port — revised

An earlier revision of this document claimed that registering an
XNU-facing dispatch table is a precondition for making any SPTM call at
all, and that `sptm_boot_handoff()` was therefore broken. **That was
wrong** and is retracted. SPTM installs its own dispatch tables during its
bootstrap, before any OS kernel runs; a caller in a permitted domain then
issues GENTER without registering anything. The "XNU-facing dispatch
table" wording belongs to `register_sptm_iommu_dispatch_table` and the
IOMMU path (`IOMMU "%s" does not provide an XNU-facing dispatch table`),
which is a different mechanism.

The remaining gap in `SPTM_PACK()` — that it did not model bits 48..55 —
is now **closed rather than merely flagged**. With the domain enum in
hand:

```
Linux runs as domain 1 (BootKC-rx), because it is what replaces XNU.
To call SPTM it targets domain 0 (SPTM-rx), so bits 48..55 = 0.
SPTM's own table_id 0 was registered with permissions 0x02 = 1 << 1,
i.e. callable from domain 1 and nothing else.
```

So `SPTM_PACK(0x0, idx)` — target domain 0, table_id 0, zero in bits
36..39 — is the correct encoding for an XNU-position caller, and
`table_id 0` is specifically the XNU-facing table. That was previously a
guess labelled `SPTM_SELECTOR_DEFAULT ... UNVERIFIED`; it is now read off
the firmware from both ends. `SPTM_PACK_FULL()` stays, because targeting
TXM (domain 2) or SK will need it.

The corresponding correction: the field is a **target domain**, not a
selector, and its bound is `<= 4`, so `SPTM_SELECTOR_MAX 4` was one too
small and would have rejected a legal encoding at build time.

Failure modes here are at least loud: a missing handler gives
`VIOLATION_ILLEGAL_DISPATCH_TABLE`, and a call the bitmask forbids gives
an illegal-dispatch violation naming the caller domain and entry point
(`[SPTM Dispatch] Found illegal dispatch entry point. caller_domain: %d,
entry_point: %#llx, dispatch_target: %#llx`).

## Open follow-ups

- ~~Pin the domain numbering.~~ **Done** — see "The domain enumeration"
  above. Linux is domain 1, targets domain 0, needs permission bit 1.
- Recover the state-machine transition table. Still `__LATE_CONST`, and no
  static initialiser has been located for it yet — unlike the dispatch
  tables, whose registration path was readable. There is now a partial way
  in: `0xfffffff0270eac40` walks a **32-byte transition descriptor**

  ```
  +0x00  u8   next_state    (bounded < 23 -> "invalid next state")
  +0x08  ptr  action        (must be non-null -> "no action set")
  +0x10  u8   next_domain   (stored into [ctx + 0xa30])
  +0x18  u64  flags         (bit 0 gates the dispatch-table lookup)
  ```

  so recovering the table is now a matter of finding what produces the
  descriptor pointer, not of guessing its shape. Note this also settles a
  question the enum names raised: `next_state` and `next_domain` are
  **separate fields**, so the 23 states and the 5 domains are different
  enumerations and `[ctx + 0xa30]` holds the domain, not the state.
- Identify the 8 bytes at cell `+0x10`, and bits 40..47 of the call number.
- Work out what `0xfffffff0270eb2f4` (the single entry point shared by all
  registered tables) dispatches to. It re-reads the current domain and
  indexes a *second* array at `0xfffffff027099bf8` with stride 16, which is
  probably where per-call handlers actually live.
- Still open from [frame-types.md](frame-types.md): the UAT state-object
  `type` enumeration, and confirming the `XNU_IOMMU` hypothesis in
  `sptm_uat_init_state()`.
