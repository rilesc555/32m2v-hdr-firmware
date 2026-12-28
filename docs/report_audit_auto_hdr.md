# Independent Zero-Trust Adversarial Audit Report (Rev 2): INNOCN 32M2V Auto-HDR Firmware Patch

**Target Under Audit:**
- `/tmp/opencode/32m2v-fw/MERGE_AUTO_HDR.BIN` (`3,008,612` B = `0x2DE864`, SHA-256 `591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279`)
- `/tmp/opencode/32m2v-fw/out/MERGE.BIN` (byte-for-byte identical, SHA-256 `591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279`)

**Stock Reference Inputs (Verified Unmodified):**
- `/tmp/opencode/32m2v-fw/stock_MERGE.bin` (`3,008,612` B, SHA-256 `8174bd57df8552b10c23d0de5b43bf513465ffec54b79b6b8d1534730391f449`)
- `/tmp/opencode/32m2v-fw/main_r2_full_decomp.bin` (`2,067,464` B, SHA-256 `98f9207151cc87565b7eb88adc982b430410b814eeb858fca23d290dc00ddda8`)

**Independent Audit Tool:** `/tmp/opencode/32m2v-fw/audit_auto_hdr.py` (standalone, read-only; zero imports from `build_auto_hdr.py` or `unpack_fw.py`; independent BDMA CRC32, MStar CRC16, bit-level AEON R2 decoder, full-image XRef/pointer scanner, and concrete AEON R2 mini-emulator over raw patched bytes). Exit code: **`0` (0 failures, 0 warnings)**.

---

## Overall Audit Verdict: **PASS**

### Executive Summary

- **Section 1 — Binary Format, Bootloader, Compression & CRCs: PASS.** Both outputs are byte-for-byte identical (`3,008,612` B), whole-image BDMA CRC32 residue is `0x00000000` (`WHOLE_CRC32` BE @ `0x2DE860` = `0x7066B93F`), `u32AP_CRC32` (`0xC49CB09D`) matches `AP_C` (`0x040080..0x2CB89C`), AP CRC16 (`0xD4FD`) residue is `0x0000`, `812` B tail padding (`0x2CB89C..0x2CBBC8`) is 100% `0x00`, all protected partitions (`sBoot`, `PM51`/NVRAM, `BinInfo`, `MST9U6_SECU`, `LDR6020`, `END_MAGIC_55AAABCD`) are 100% bit-identical to stock, raw DEFLATE (`wbits=-15`) inflates cleanly to exact `2,067,464` B (`eof=True, unused=0`), and all `308` changed bytes fall strictly within the 21 documented logical hunks. **Zero brick risk.**
- **Section 2 — Independent Instruction Encoding, Cave Isolation, Stack/Register Safety & Concrete Emulation: PASS.** Every patched instruction across all 21 hunks passes independent bit-level decoding and matches `r2_disasm` 100%. All four code caves (`Cave 1`, `Cave 2`, `Cave 3`, `Cave 4`) are provably dead across the entire 3.86 MiB Main R2 image (`0x00200000..0x005B03E0`) with zero unexpected `.text` XRefs, zero raw 32-bit LE pointers, zero fallthroughs, and zero boundary overflows (`Cave 2` ends at `0x004D871F`, leaving `0x004D8720` and `case 1/4 @ 0x004D8721` untouched). Concrete byte-level emulation of all 13 control-flow paths across all 4 caves passes with exact stack balance, register preservation, and memory state transitions.
- **Section 3 — Runtime Control-Flow & All 6 Edge Cases: PASS.** All three findings from the Rev 1 adversarial audit (P0 #1 PQ entry check, P0 #2 `SetColorMode()` race/stuck-SDR exit, Medium #3 stale `[0x005B7C07]` mirror) are fully resolved and verified against raw disassembly. All 6 runtime edge cases trace cleanly with no stuck states, no infinite re-entry loops, and no NVRAM pollution (`0x00483C7A` / `0x00483B94` independently verified to write only `[offset .. offset+len-1]`, and all 24 other callers write disjoint non-`0x8A` ranges). Four minor, non-blocking behavioral caveats are documented in Section 4.

---

## 1. Zero-Trust Binary, Bootloader, Compression & CRC Audit (PASS)

| Check | Expected / Formula | Independently Verified Result | Status |
|---|---|---|---|
| `MERGE_AUTO_HDR.BIN == out/MERGE.BIN` | Exact byte match | Identical (`3,008,612` B = `0x2DE864`) | **PASS** |
| SHA-256 (both outputs) | `591698b6…eec3279` | `591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279` | **PASS** |
| Whole-image BDMA CRC32 (`0..0x2DE864`) | `poly=0x04C11DB7, seed=0, reflect=0`, residue `0` | Residue `0x00000000` (`WHOLE_CRC32` BE @ `0x2DE860` = `0x7066B93F`) | **PASS** |
| `u32AP_CRC32` @ `0x010014` | BDMA CRC32 over `0x040080..u32ROM_END` | `0xC49CB09D` == computed `0xC49CB09D` | **PASS** |
| `sBoot` (`0x000000..0x010000`, `65,536` B) | Bit-identical to stock | 0 diffs | **PASS** |
| `PM51`/NVRAM (`0x010080..0x040080`, `196,608` B) | Bit-identical to stock | 0 diffs | **PASS** |
| `BinInfo` (`0x042080..0x0420C0`, `64` B) | Bit-identical to stock | 0 diffs | **PASS** |
| `MST9U6_SECU` (`0x2CBBC8..0x2DBBD0`, `65,544` B) | Bit-identical + CRC16 `0x8EEA` | 0 diffs, CRC16 `0x8EEA`, residue `0x0000` | **PASS** |
| `LDR6020` (`0x2DBBD0..0x2DE858`, `11,400` B) | Bit-identical + CRC16 `0x6139` | 0 diffs, CRC16 `0x6139`, residue `0x0000` | **PASS** |
| `END_MAGIC_55AAABCD` (`0x2DE858..0x2DE860`, `8` B) | Bit-identical + CRC16 `0xBBB7` | 0 diffs, CRC16 `0xBBB7`, residue `0x0000` | **PASS** |
| Chunk Header (`0x010000..0x01007F`) | `ROM_START=0x040080`, `RAM_START=0x200000`, `RAM_END=0x48B81C`, `ROM_END=0x2CB89C`, `MergeLen=0x2DE860`, `BootSize=0x10000`, `+0x60=0x1A021A0E` | Exact match; only `+0x08/+0x0C/+0x14` differ from stock | **PASS** |
| `ImgInfo` (`0x041180..0x0411E0`) | `0x55AA5678`, `0xDEADBE`, `CompressedLenPlus6=0x28B81C`, `UncompressedLen=0x1B77D8` | Exact match; prefix diffs confined to `0x0411CA..0x0411CB` | **PASS** |
| `OriginalFileLength` @ `0x2CB896` | `0x001F8C08` (`2,067,464` B) | `0x001F8C08` (`2,067,464` B) | **PASS** |
| AP CRC16 @ `0x2CB89A` | Residue `0x0000` over `0x040080..0x2CB89C` | `0xD4FD`, residue `0x0000` | **PASS** |
| Tail padding `0x2CB89C..0x2CBBC8` | 100% `0x00` (`812` B headroom before `MST9U6_SECU`) | 100% `0x00` (`812` B) | **PASS** |
| Raw DEFLATE inflate (`wbits=-15`) | `2,067,464` B, `eof=True`, `unused=0` | `2,067,464` B, `eof=True`, `unused=0` | **PASS** |
| Exhaustive decompressed diff | Zero unexpected bytes outside 21 logical hunks | Exactly `308` changed bytes, `0` outside the 21 hunks | **PASS** |

### Complete Enumeration of All 21 Logical Hunks (`308` Changed Bytes)

| # | VA Span | Size | Changed B | Purpose / Patched Decoding |
|---|---|---|---|---|
| 1 | `0x004A4B50..0x004A4B53` | 4 B | 4 | `msHDR_ProcessWindow` OffExit: `bg.jal 0x004a46ef` -> `bg.jal 0x004d86d3` (`AutoHDR_OffExit`) |
| 2 | `0x004A4C12..0x004A4C15` | 4 B | 4 | `msHDR_ProcessWindow` FS2 Enter: `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 3 | `0x004A4CEB..0x004A4CEE` | 4 B | 4 | `msHDR_ProcessWindow` HLG Enter: `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 4 | `0x004A4D3B..0x004A4D46` | 12 B | 12 | `msHDR_ProcessWindow` SDR Exit: `bg.jal 0x004d86d1` (`AutoHDR_Exit`); `bt.j 0x004a4d47`; `bn.nop 0x0` x2 |
| 5 | `0x004A4F4C..0x004A4F4F` | 4 B | 3 | `msHDR_ProcessWindow` PQ NeedUpdate: `bg.jal 0x004d3ee2` -> `bg.jal 0x004d872b` (`AutoHDR_PqNeedUpdate`) |
| 6 | `0x004A4F6C..0x004A4F6F` | 4 B | 4 | `msHDR_ProcessWindow` PQ Enter: `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 7 | `0x004A5164..0x004A5167` | 4 B | 4 | `msHDR_ProcessWindow` HDR10+ Enter #1: `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` |
| 8 | `0x004A5186..0x004A5189` | 4 B | 4 | `msHDR_ProcessWindow` HDR10+ Enter #2: `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` |
| 9 | `0x004A52DF..0x004A52E1` | 3 B | 3 | `App_ColorHandler` gate: `bn.beqi r7, 0x0, 0x004a52e6` -> `bn.nop 0x0` |
| 10 | `0x004A8A8E..0x004A8A91` | 4 B | 4 | `SaveMonitorSetting` (`0x38, len=0x29E`): `bg.j 0x00483c7a` -> `bg.j 0x004d854b` (`AutoHDR_NvramGuard`) |
| 11 | `0x004B2E3F..0x004B2E42` | 4 B | 4 | `AdjustHDR`: `bg.sb 0x8a(r7), r6` -> `bg.jal 0x004d865f` (`AutoHDR_AdjustHdrHook`, shifted +4 B) |
| 12 | `0x004B4563..0x004B4566` | 4 B | 4 | `SetColorMode`: `bg.jal 0x003bd834` -> `bg.jal 0x004d86d3` (`AutoHDR_OffExit`) |
| 13 | `0x004D854B..0x004D858B` | 65 B | 64 | Cave 3 (`case 13`): `AutoHDR_NvramGuard` (`65 / 65` B; `0x004D858C` untouched) |
| 14 | `0x004D8632..0x004D8677` | 70 B | 68 | Cave 1 (`case 7`): `AutoHDR_Enter` (`0x004D8632..0x004D865E`) + `AutoHDR_AdjustHdrHook` (`0x004D865F..0x004D8677`) (`70 / 79` B; 9 B headroom) |
| 15 | `0x004D86D1..0x004D871F` | 79 B | 79 | Cave 2 (`case 5`): `AutoHDR_Exit` (`0x004D86D1`) + `AutoHDR_OffExit` (`0x004D86D3..0x004D871F`) (`79 / 80` B; `0x004D8720` & `0x004D8721` untouched) |
| 16 | `0x004D872B..0x004D874C` | 34 B | 33 | Cave 4 (`case 2/3`): `AutoHDR_PqNeedUpdate` (`34 / 74` B; 40 B headroom before `case 14 @ 0x004D8775`) |
| 17–21 | `0x0059FA40,44,4C,54,6C` | 20 B | 10 | `msAPI_HDR_Handler` jump table `case 2, 3, 5, 7, 13` -> `0x004D848C` (clean no-op epilogue); all live cases (`0, 1, 4, 6, 8, 11, 12, 14`) verified preserved |

---

## 2. Independent Adversarial Audit of ALL New & Shifted Code (PASS)

### 2.1 Cave 4 (`0x004D872B..0x004D8774`, `AutoHDR_PqNeedUpdate`) — NEW CAVE

- **Deadness & Isolation Proof (Full 3.86 MiB Main R2 Image `0x00200000..0x005B03E0`):**
  - Preceded by `0x004D8729: 92c8 bt.j 0x004d85f1` — zero fallthrough into `0x004D872B`.
  - Followed by `0x004D8775: c0600b61 bg.movhi r3, 0x5b` (`case 14`: `HDR_HDR10Plus_Game`); patched code ends at `0x004D874C` (`34 / 74` B, `40` B headroom; `0x004D874D..0x004D8778` byte-identical to stock).
  - Jump table entries `case 2` (`0x0059FA40`) and `case 3` (`0x0059FA44`) both redirected from `0x004D872B` to `0x004D848C`. `msAPI_HDR_Handler` (`0x004D83D0`) has only 3 callers across the entire image (`0x004A47D6` inside `msHDR_SwitchState`, plus debug/factory `0x003BE97E`/`0x003BE9EB`).
  - Full 3.86 MiB scan: **0** raw 32-bit LE pointers into `0x004D872B..0x004D8774`; **0** unexpected `.text` XRefs (sole live caller is `0x004A4F4C`; the unaligned byte hit at `0x004BFEE4` was independently verified to sit inside `0x004BFEE3: 8529 bt.jr r9`).
- **Instruction-by-Instruction, Stack & Register Audit:**
  ```
  0x004D872B: bt.addi r1, -0x4             # r1 = caller_sp - 4
  0x004D872D: bn.sw 0x0(r1), r9            # saves r9 at [caller_sp - 4 .. caller_sp - 1]
  0x004D8730: bg.jal 0x004d3ee2            # r3 = caller_sp + 0x20, r4 = caller_sp + 0x00 -> ZERO overlap!
  0x004D8734: bn.bnei r3, 0x0, 0x004d8746  # (a) metadata changed -> return non-zero r3
  0x004D8737: bt.mov r3, r11               # r11 == winIdx (preserved by leaf 0x004D3EE2)
  0x004D8739: bg.jal 0x004d481b            # HDR_GetState(winIdx) -> leaf, clobbers ONLY r3, r7
  0x004D873D: bn.beqi r3, 0x0, 0x004d8744  # (b) HDR OFF -> return 1
  0x004D8740: bt.movi r3, 0x0              # (c) HDR already active -> return 0
  0x004D8742: bt.j 0x004d8746
  0x004D8744: bt.movi r3, 0x1
  0x004D8746: bn.lwz r9, 0x0(r1)
  0x004D8749: bt.addi r1, 0x4
  0x004D874B: bt.jr r9
  ```
  - **Stack non-overlap verified:** Caller sets `r3 = caller_sp + 0x20` (`0x004A4F47`) and `r4 = caller_sp + 0x00` (`0x004A4F4A`). `AutoHDR_PqNeedUpdate` decrements `sp` to `caller_sp - 4` and stores `r9` at `[caller_sp - 4 .. caller_sp - 1]`, completely disjoint from `[caller_sp + 0x00 .. caller_sp + 0x3F]`. Confirmed via concrete emulation with sentinel bytes across `[caller_sp + 0x00 .. caller_sp + 0x3F]`.
  - **Register liveness verified:** `0x004D3EE2` (`0x004D3EE2..0x004D3F06`) is leaf (0 stack, touches only `r3, r5, r6, r7, r23`). `0x004D481B` (`0x004D481B..0x004D482B`) is leaf (0 stack, touches only `r3, r7`). Callee-saved `r10` (`winIdx << 5`, needed at `0x004A4B09`), `r11` (`winIdx`, needed at `0x004A4F54..0x004A4F68`), `r13`, and `r15` (needed at `0x004A4B09`) are untouched across all 3 paths.
  - **Adversarial re-entry loop check:**
    - When a live PQ InfoFrame is present (`EOTF == 2 && len == 0x1A` at `0x004A4AC9`): `AutoHDR_PqNeedUpdate` returns `1` -> `AutoHDR_Enter(win, 1)` sets `UserPref->HDRMode = 1`, `[0x005B7C07] = 1`, `g_bAutoHdrEngaged = 1`, calls `msHDR_SwitchState(win, 1)` -> `0x003BE44B` sees the same live PQ InfoFrame and returns `1` -> `msAPI_HDR_Handler(win, 1)` -> `case 1` (`0x004D8721` -> `0x004D85F1` -> `0x004D769A`) sets `g_eCurrHdrState[win] = 1`. On the very next poll, `HDR_GetState(win) == 1 != 0`, so `AutoHDR_PqNeedUpdate` returns `0` -> branches to `0x004A4B09` with **zero flicker and zero re-entry**.
    - If a PQ packet vanishes in the ~µs window between `0x004A4AC9` (`msHDR_ProcessWindow`) and `0x004A4714` (`msHDR_SwitchState -> 0x003BE44B`), `msHDR_SwitchState` exits cleanly via `0x004A471B -> 0x004A4919` without looping; on the next poll, if PQ is back, `AutoHDR_PqNeedUpdate` retries and succeeds; if signal moved to SDR with format/mode change, `SetColorMode() -> AutoHDR_OffExit` resets `HDRMode` and `g_bAutoHdrEngaged` cleanly. (See Section 4, Caveat #4 for the theoretical same-format ~µs glitch window.)

### 2.2 Cave 1 (`0x004D8632..0x004D8677`, `AutoHDR_Enter` + Shifted `AutoHDR_AdjustHdrHook`)

- **Boundary:** `0x004D8632..0x004D8677` (`70 / 79` B; `9` B headroom before `case 6 @ 0x004D8681`, `0x004D8678..0x004D8684` untouched). Preceded by `0x004D8630: bt.j 0x004d848c` (no fallthrough).
- **Shifted hook target:** `0x004B2E3F: e404b040 bg.jal 0x004d865f` hits the exact new entry of `AutoHDR_AdjustHdrHook` (`0x004D865F: f8c7008a bg.sb 0x8a(r7), r6`), which executes the displaced store, clears bit 15 (`& 0x7FFF`) of `0x005B7C82`, and returns via `0x004D8676: bt.jr r9`. Verified register liveness at `0x004B2E43` and `0x004B2F90` (both reload `r5, r6, r7`; `r13` untouched).
- **`[0x005B7C07]` mirror write:** At `0x004D864B: f8e67c07 bg.sb 0x7c07(r6), r7`, `r7` was set to `1` at `0x004D8641` (`bt.movi r7, 0x1`) and `r6` was set to `0x005B0000` at `0x004D8647` (`bg.movhi r6, 0x5b`). Exact write `*(u8*)0x005B7C07 = 1` confirmed by concrete emulation.
- **Shifted internal branch:** `0x004D863E: 20e076 bn.bnei r7, 0x0, 0x004d865b` lands on the exact shifted tail-jump `0x004D865B: bg.j 0x004a46ef` (`msHDR_SwitchState`).

### 2.3 Cave 2 (`0x004D86D1..0x004D871F`, `AutoHDR_Exit` + `AutoHDR_OffExit`, `79 / 80` B)

- **Boundary:** Occupies `0x004D86D1..0x004D871F` (`79 / 80` B; last instruction `0x004D871C..0x004D871F: e7f97fa7 bg.j 0x004a46ef`). Byte `0x004D8720` (`0x6e`) and `case 1/4` at `0x004D8721..0x004D872A` are **100% untouched**. Preceded by `0x004D86CE: bn.j 0x004d848c` (no fallthrough).
- **`[0x005B7C07]` mirror clear:** At `0x004D86EC: f8067c07 bg.sb 0x7c07(r6), r0`, `r6` was set to `0x005B0000` at `0x004D86D3` (`bg.movhi r6, 0x5b`) and untouched through `0x004D86E8`. Exact write `*(u8*)0x005B7C07 = 0` confirmed by concrete emulation.
- **All 3 shifted internal branches verified exact:**
  - `0x004D86DE: bn.beqi r5, 0x0, 0x004d8719` -> exact start of `0x004D8719: bn.bnei r4, 0x0, 0x004d8715`
  - `0x004D86FC: bn.beqi r4, 0x0, 0x004d871c` -> exact start of `0x004D871C: bg.j 0x004a46ef`
  - `0x004D8719: bn.bnei r4, 0x0, 0x004d8715` -> exact start of `0x004D8715: bg.j 0x004a46cd`
- **All 4 execution paths verified by concrete emulation:** `AutoHDR_Exit` (`r4=1`) with `engaged=1` and `engaged=0`; `AutoHDR_OffExit` (`r4=0`) with `engaged=1` and `engaged=0`. Stack balanced (`-8/+8` on `AutoHDR_Exit` engaged path, `0` on all others), `r3`/`r4`/`r9` preserved.

### 2.4 `SetColorMode()` (`0x004B40BB..0x004B4575`), All Bypasses & OSD Preview (`0x004B3997`)

- **`msSetHDREnable` (`0x003BD834`) verified:** Disassembly of `0x003BD834..0x003BD842` confirms it is a pure 16-byte wrapper calling `0x004A46EF` (`msHDR_SwitchState`). Replacing `0x004B4563: bg.jal 0x003bd834` with `bg.jal 0x004d86d3` (`AutoHDR_OffExit`, which tail-calls `0x004A46EF`) is 100% semantically equivalent on the `engaged=0` path and performs full Auto-HDR teardown on the `engaged=1` path.
- **Ordering & Register Liveness at `0x004B4563`:**
  - `0x004B455E..0x004B4561` sets `r3 = UserPref[0x4E]` (`win`) and `r4 = 0`.
  - Runs **before** `0x004B4146`, **before** the ColorMode switch table (`0x004B41AC`), **before** `[0x005B7C08]` refresh (`0x004B423D`), **before** Local Dimming (`0x004B4308..0x004B432E`), and **before** `msSetHDREnable(win, 1)` (`0x004B4395..0x004B4507`).
  - After `0x004B4563`, `0x004B4567..0x004B4573` loads `r3`, calls log print `0x0047910C`, and jumps to `0x004B4146` which reloads `r4, r5, r6, r7`; `r5/r6/r7` are completely dead across `0x004B4563`.
- **Adversarial Audit of All 6 Bypass Branches of `0x004B4563`:**
  1. `0x004B4104` (`r18 == 0`, zero active windows): jumps straight to epilogue `0x004B43F6` (skips `0x004B4308` too).
  2. `0x004B412B` (`UserPref[0x4D] != 0`, PBP/PIP): `0x004ACDB7` already set `UserPref->HDRMode = 0`.
  3. `0x004B4139` (`*(u16*)0x005B7C7E & 0x2000 != 0`): set only at `0x004B24E1` (OSD ColorMode change, keeping HDR on without clearing `g_eCurrHdrState`), `0x004B496A`, and `0x004B49FA` (where `HDRMode` is already `0`).
  4. `0x004B4142` (`(UserPref[0x38] & 1) == 0`, monitor off): skips `0x004B4519..0x004B4573`.
  5. **`0x004B4535` (`flags_24 & 0x0C != 0`, NoSync/Unsupported) & `0x004B4552` (`(flags_20 & 0x02) == 0`, Unstable):** Both jump to `0x004B4146`, skipping `0x004B4563`. Crucially, neither clears `g_eCurrHdrState` (`HDR_GetState` stays non-zero!) and `0x004B44C7`/`0x004B44E4` also skip `msSetHDREnable(win, 1)`. While `0x004B4308` runs during that transient NoSync/Unstable call (panel blanked/muted), as soon as sync stabilizes, either the subsequent stable `SetColorMode()` hits `0x004B4563 -> AutoHDR_OffExit` OR `msHDR_ProcessWindow` sees `HDR_GetState != 0` and runs `AutoHDR_Exit`. **No stuck state is possible.**
- **OSD ColorMode Preview (`0x004B3997`) Verified with Fix #3:**
  - `0x004B39DF` saves `UserPref->HDRMode` (`1`) to `[sp+0x14]`.
  - `0x004B39FA` loads `[0x005B7C07]` (now `1` during Auto-HDR!) into `UserPref->HDRMode`.
  - `0x004B3EB0` temporarily disables HDR for preview setup, then `0x004B3CB3 -> 0x004B3EC3 -> 0x004B3F33` sees `UserPref->HDRMode == 1`, verifies `IsHdrDetected && !NoSync && Stable && !PBP`, and cleanly re-enables HDR (`msSetHDREnable(win, 1)`).
  - `0x004B3D06` restores `UserPref->HDRMode` from `[sp+0x14]`. Zero HDR drop or desync while hovering ColorMode in OSD.

### 2.5 Cave 3 (`AutoHDR_NvramGuard`) & Full EEPROM Write Audit

- Disassembly of `0x00483C7A` and `0x00483B94` confirms EEPROM writes ONLY scan/program the requested `[r3 .. r3+r4-1]` byte slice (diffed against shadow RAM `0x006A6D00` vs `UserPref` at `0x0069EB50`), NEVER flushing the whole `UserPref` struct on partial writes.
- All 24 other direct callers of `0x00483C7A` were independently inspected (`0x38/2`, `0x3E/2`, `0x00/0x38`, `0xBD/0x20D`, `0x2D6/0x2A0`, `0xCB+stride/1`): **0** overlap `UserPref+0x8A` (`HDRMode`).
- Concrete emulation confirms `AutoHDR_NvramGuard` (`0x004D854B`) masks `UserPref->HDRMode` to `0` during `0x00483C7A(0x38, 0x29E)` when `g_bAutoHdrEngaged == 1 && HDRMode == 1`, restores it to `1` immediately after, leaves manual HDR (`g_bAutoHdrEngaged == 0`) untouched, and leaves `HDRMode == 0` untouched.

---

## 3. Line-by-Line Verification of All 6 Runtime Edge Cases (PASS)

| # | Runtime Edge Case | Verified Execution Path | Result |
|---|---|---|---|
| **1** | **Cold boot directly into HDR10 (PQ) / zero-metadata PQ / HLG vs cold boot into SDR** | Cold boot loads `HDRMode=0` from clean EEPROM, `g_bAutoHdrEngaged=0`. **SDR:** `msHDR_ProcessWindow` sees no HDR InfoFrame and `HDR_GetState==0` -> stays in SDR. **HDR10 (PQ), incl. `MaxDML==0 && MaxCLL==0`:** `SetColorMode()` -> `AutoHDR_OffExit` -> `msHDR_SwitchState(0,0)` copies live PQ InfoFrame into `[0x005BA864]`, `g_eCurrHdrState[0]=0`; next `msHDR_ProcessWindow` runs `0x004A4F4C -> AutoHDR_PqNeedUpdate`: `0x004D3EE2==0` -> `HDR_GetState(0)==0` -> returns **`1`** -> `AutoHDR_Enter(0,1)` sets `HDRMode=1`, `[0x005B7C07]=1`, `g_bAutoHdrEngaged=1`, calls `msHDR_SwitchState(0,1)` (enabling PQ + HDR Local Dimming at `0x004A482E -> 0x004A4924`). Next poll sees `HDR_GetState==1` -> returns `0` (steady). **HLG:** `0x004A4CDF` checks `HDR_GetState!=6` -> `AutoHDR_Enter(0,6)`. | **PASS** |
| **2** | **SDR -> HDR10 (PQ) -> SDR (same-format AND format-changing YCbCr <-> RGB)** | **SDR -> HDR10:** `msHDR_ProcessWindow` -> `AutoHDR_PqNeedUpdate` returns `1` -> `AutoHDR_Enter(0,1)` engages HDR + LD. **HDR10 -> SDR (same format):** after debounce, `0x004A4D3B -> AutoHDR_Exit(0)` clears `g_bAutoHdrEngaged=0`, bit 0=`0`, `[0x005B7C07]=0`, `HDRMode=0`, calls `msHDR_SwitchState(0,0)`, tail-calls `0x004A46CD -> SetColorMode()` (restoring SDR ColorMode + `LocalDimming[0]`). **HDR10 -> SDR (format change YCbCr <-> RGB):** `App_ColorHandler -> 0x004A3F97` runs *before* `msHDRHandler`, calling `0x004A3E80 -> SetColorMode()`. `0x004B4563 -> AutoHDR_OffExit(0,0)` clears `g_bAutoHdrEngaged=0`, bit 0=`0`, `[0x005B7C07]=0`, `HDRMode=0`, calls `msHDR_SwitchState(0,0)` **before** `0x004B4146`, `[0x005B7C08]` refresh (`0x004B423D`), and `LocalDimming[0]` (`0x004B4312`). | **PASS** |
| **3** | **Unrelated OSD setting (Volume/Brightness/Sharpness) + periodic power-on hours save while Auto-HDR active** | Full `UserPref` save (`0x004A8A87`, `0x38..0x2D5`) jumps to `AutoHDR_NvramGuard` (`0x004D854B`), masking `UserPref->HDRMode` to `0` across `0x00483C7A` and restoring `1` on return. Partial saves (`0x38/2`, `0x3E/2`, `0xBD/0x20D`, etc.) only write their own slices (`0x00483B94`) and never touch `0x8A`. EEPROM stays clean (`HDRMode=0`). | **PASS** |
| **4** | **Manual OSD HDR override (`Standard`/`Movie`/`Adobe`/`Off`) while Auto-HDR active, and vice versa** | **Auto-HDR -> Manual `Movie`/`Adobe` (`2`/`3`):** `AdjustHDR` sees `r6 != r5`, calls `0x004B2E3F -> AutoHDR_AdjustHdrHook` (`0x004D865F`), writes `HDRMode=2/3` and clears `g_bAutoHdrEngaged=0`; NVRAM save persists user choice and SDR exit preserves manual mode. **Manual HDR (`1/2/3`, `engaged=0`) through SDR <-> HDR:** `AutoHDR_Enter` sees `HDRMode!=0` -> skips setting `engaged`; `AutoHDR_Exit`/`AutoHDR_OffExit` sees `engaged==0` -> preserves manual `HDRMode`. **Auto-HDR -> OSD `Off`:** clears `HDRMode=0` and `engaged=0` (see Section 4, Caveats #1–#2). | **PASS** |
| **5** | **DPMS sleep / wake / monitor power-off while Auto-HDR active (waking into SDR AND waking into HDR10 PQ)** | Power-off saves only `UserPref+0x38` (2 B) via `0x004A5F44`/`0x004A60C0` (never touches `0x8A`), and full saves go through `AutoHDR_NvramGuard`. **Hard power-off -> cold boot:** identical to Edge Case #1. **Light DPMS wake into SDR:** mode setup runs `SetColorMode() -> 0x004B4563 -> AutoHDR_OffExit(0,0)` -> clears `engaged=0`, `HDRMode=0`, `[0x005B7C07]=0`, `g_eCurrHdrState=0` -> applies SDR ColorMode + `LocalDimming[0]`. **Light DPMS wake into HDR10 PQ:** `SetColorMode() -> AutoHDR_OffExit(0,0)` cleanly resets to SDR (`g_eCurrHdrState=0`), then next `msHDR_ProcessWindow` poll runs `AutoHDR_PqNeedUpdate` -> returns `1` -> `AutoHDR_Enter(0,1)` cleanly re-engages HDR10 + HDR Local Dimming. | **PASS** |
| **6** | **Input switch (DP <-> HDMI <-> USB-C) & resolution / refresh-rate change while Auto-HDR active** | Mode setup runs `SetColorMode()`. If called transiently during `NoSync`/`Unstable`, `0x004B4535`/`0x004B4552` skip `0x004B4563` without clearing `g_eCurrHdrState`. Once stable, `SetColorMode() -> 0x004B4563 -> AutoHDR_OffExit(0,0)` resets Auto-HDR cleanly. **Target SDR:** stays cleanly in SDR with SDR ColorMode + SDR LD. **Target HDR (HDR->HDR or SDR->HDR):** next `msHDR_ProcessWindow` poll sees `HDR_GetState==0` (`AutoHDR_PqNeedUpdate` returns `1` for PQ; `0x004A4CDF` engages HLG; FS2/HDR10+ engage directly) -> `AutoHDR_Enter` engages HDR cleanly. | **PASS** |

---

## 4. Minor Behavioral Caveats (Non-Blocking, Verified Safe)

1. **OSD `HDR: Off` during an active HDR stream re-engages Auto-HDR on the next ~33 ms poll (now consistent across PQ, HLG, FS2, and HDR10+):** Because `AutoHDR_PqNeedUpdate` re-checks `HDR_GetState(win) == 0` when a live PQ InfoFrame is present, selecting `HDR: Off` in the OSD while an active HDR signal is still being sent will re-engage Auto-HDR on the next poll (~33 ms). To view in SDR, disable HDR on the host OS (the intended Auto-HDR UX).
2. **Clicking `HDR: Standard` in OSD while Auto-HDR is already active is a no-op:** At `0x004B2E3B` (`bg.beq r6, r5, 0x004b2f79`), `AdjustHDR` skips `0x004B2E3F` when `new_HDRMode == current UserPref->HDRMode` (`1 == 1`), leaving `g_bAutoHdrEngaged == 1`. Selecting `Movie` (`2`) or `Adobe` (`3`) clears `g_bAutoHdrEngaged` immediately, and selecting `Standard` in SDR pins manual `HDR: Standard` as expected.
3. **`AdjustHDR` `UserPref+0x2D1` / `UserPref+0x38` bit `0x2000`:** If a user manually selects `HDR: Off` while Auto-HDR is active, `0x004B2F90` restores `UserPref+0x38` bit `0x2000` from `UserPref+0x2D1` (not saved by `AutoHDR_Enter`), which is benign and only affects that manual-off transition.
4. **Sub-microsecond PQ packet drop race (`0x004A4AC9` -> `0x004A4714`) & PBP/PIP stale `g_bAutoHdrEngaged`:**
   - If a PQ InfoFrame disappears in the exact ~few-microsecond window between `msHDR_ProcessWindow` (`0x004A4AC9`) and `msHDR_SwitchState -> IsHdrDetected` (`0x004A4714`) without a subsequent `SetColorMode()` call, `AutoHDR_Enter` will have set `HDRMode=1`/`g_bAutoHdrEngaged=1` while `HDR_GetState` stays `0`, until the next PQ frame or `SetColorMode()`.
   - Enabling PBP/PIP (`0x004ACDB7`) sets `UserPref->HDRMode = 0` without clearing `g_bAutoHdrEngaged`; `AutoHDR_NvramGuard` sees `HDRMode == 0` so never corrupts EEPROM, OSD ColorMode Preview (`0x004B3F1B`) blocks HDR re-enable while `UserPref[0x4D] != 0`, and exiting PBP/PIP invokes `SetColorMode() -> AutoHDR_OffExit` which clears `g_bAutoHdrEngaged` and `[0x005B7C07]`.