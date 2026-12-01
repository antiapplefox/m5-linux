# xnu-crosscheck — pinning the SPTM interface against Apple's own code

Scripts and derived data behind `docs/xnu-crosscheck.md`. No Apple binaries
are stored here; everything is re-derived from a restore image you fetch
yourself (the scripts read only the files they need, via HTTP range requests).

## Inputs

- Apple's published XNU source: `git clone --depth 1 --branch xnu-12377.121.6
  https://github.com/apple-oss-distributions/xnu` (macOS 26.5).
- macOS 26.5 (25F71) `UniversalMac_26.5_25F71_Restore.ipsw` (URL via
  `https://api.ipsw.me/v4/device/Mac17,2?type=ipsw`).

## Steps

```
pip install remotezip pyimg4 capstone           # pyimg4 pulls in lzfse
python3 ipsw-list.py   "$IPSW_URL" kernelcache  # see what's inside
python3 ipsw-extract.py "$IPSW_URL" ./fw kernelcache.release.mac17g \
        Firmware/sptm.t8142.release.im4p           # M5; mac16g/t8132 for M4
python3 im4p-decompress.py fw/kernelcache.release.mac17g fw/kc.mac17g.macho
python3 im4p-decompress.py fw/Firmware/sptm.t8142.release.im4p fw/sptm.t8142.macho
python3 stubmap.py   fw/kc.mac17g.macho stubmap_t8142.json      # IDs -> callers
python3 stubdetail.py fw/kc.mac17g.macho stubmap_t8142.json 0x0:0xd   # one ID
python3 argscan.py   fw/kc.mac17g.macho stubmap_t8142.json 0x0:0x1  # retype args
python3 srccallers.py path/to/xnu sptm_map_page sptm_switch_root   # source side

# Second pass
# boot-args reads: args are &const_sptm_args, &SPTMArgs, struct size (from
# the two memmoves at the top of arm_init; M5 26.5: 7d83408, 7e9d2e8, 350)
python3 argsfields.py fw/kc.mac17g.macho fffffe0007d83408 fffffe0007e9d2e8 350 out.json
python3 showreads.py fw/kc.mac17g.macho <func_addr> 8,1d8      # context for reads
python3 sptm-fpscan.py fw/sptm.t8142.macho                     # SIMD use in SPTM
```

## Outputs

| File | What |
|---|---|
| `subsys0-ids.csv` | Dispatch ID -> SPTM function, confidence, evidence, and the old label |
| `frame-types.csv` | All 66 frame types, from SPTM's own name table (identical on T8132/T8142) |
| `stubmap_t8132.json`, `stubmap_t8142.json` | Every one of the 148 stubs with its callers (BL and tail-call B) |
| `sptm-args-reads_t8132.json`, `sptm-args-reads_t8142.json` | Every function that reads the SPTM boot args, with the offsets it reads |

## Method in one paragraph

XNU calls SPTM through tiny stubs (`mov x16, #id; genter`). For each stub,
find every `BL`/`B` to it, find the containing function (LC_FUNCTION_STARTS),
and name that function by the `__func__` strings it references. Compare with
the source, where each `sptm_*` function's callers are explicit. Then read the
constants XNU loads into x0..x4 at each call site and match them to the source
expressions (e.g. `retype(pa, XNU_DEFAULT, XNU_COMMPAGE_RW)` three times in a
row gives 0x0b -> 0x1d/0x1e/0x1f). Frame-type values come from SPTM's name
table and agree with every call site checked.
