# INNOCN 32M2V (MStar MST9U6, FW M001 20260226) Auto-HDR Firmware Build & Verification Report (Rev 2)

**Scope:** 100% local disk analysis, assembly, zero-shift repacking, and post-write self-verification. No hardware (`/dev/i2c-*`, USB) was touched; nothing was flashed; stock inputs were never modified.

**Artifacts Produced:**
- Builder & self-verifier: `/tmp/opencode/32m2v-fw/build_auto_hdr.py`
- Built firmware (primary): `/tmp/opencode/32m2v-fw/MERGE_AUTO_HDR.BIN` (`3,008,612` B = `0x2DE864`)
- Built firmware (USB deploy copy): `/tmp/opencode/32m2v-fw/out/MERGE.BIN` (`3,008,612` B = `0x2DE864`)
- **Output SHA-256 (both identical):** `591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279`
- **Stock Input SHA-256 (unchanged):**
  - `stock_MERGE.bin`: `8174bd57df8552b10c23d0de5b43bf513465ffec54b79b6b8d1534730391f449`
  - `main_r2_full_decomp.bin`: `98f9207151cc87565b7eb88adc982b430410b814eeb858fca23d290dc00ddda8`

---

## 0. Rev 2 Fixes Addressing Independent Adversarial Audit Findings

All 3 runtime state-machine findings from Worker 3's adversarial audit (`report_audit_auto_hdr.md`) have been resolved and verified against full-DRAM disassembly (`0x00200000..0x005B03E0`):

1. **P0 Defect #1 Fixed — PQ Entry Check (`0x004A4F4C` -> `AutoHDR_PqNeedUpdate` @ `0x004D872B`, Cave 4):**
   - **Root cause:** `SetColorMode() -> msSetHDREnable(0, 0)` copies the live PQ DRM InfoFrame into `prevInfoFrame` (`[0x005BA864]`) while `UserPref->HDRMode == 0`. `msHDR_ProcessWindow` (`0x004A4F4C..0x004A4F50`) then calls `0x004D3EE2(&prevInfoFrame, &currInfoFrame)`, gets `0`, and exits to `0x004A4B09` without checking `HDR_GetState(win) == 0` (also breaking zero-metadata CTA-861.3 PQ streams with `MaxDisplayMasteringLuminance == 0 && MaxCLL == 0`).
   - **Fix:** Hooked `0x004A4F4C` (`bg.jal 0x004d3ee2` -> `bg.jal 0x004d872b`, `AutoHDR_PqNeedUpdate`, `34 / 74 B` in dead `case 2`/`case 3` cave `0x004D872B..0x004D8774`). `AutoHDR_PqNeedUpdate` calls `0x004D3EE2(r3, r4)`; if non-zero (metadata changed) it returns immediately; if zero, it calls `HDR_GetState(r11)` (`0x004D481B`) and returns `1` when `HDR_GetState(win) == 0` (HDR currently OFF despite live PQ InfoFrame) or `0` when already active (no steady-state flicker).
   - **Verified register liveness & stack safety at `0x004A4F4C..0x004A4F75`:**
     - `0x004A4F47..0x004A4F4A`: `r3 = sp + 0x20`, `r4 = sp + 0x00`. `AutoHDR_PqNeedUpdate` allocates `sp -= 4` (`sp_caller - 4`) to save `r9`, which does not overlap `r3` or `r4`, and restores `sp += 4` before `bt.jr r9`.
     - `0x004D3EE2` (`0x004D3EE2..0x004D3F06`) is leaf (0 stack), touches only `r3, r5, r6, r7, r23`, and preserves callee-saved `r11` (`winIdx`, immediately reused at `0x004A4F54`, `0x004A4F5E`, `0x004A4F68`).
     - `0x004D481B` (`0x004D481B..0x004D482B`) is leaf (0 stack) and touches only `r3` and `r7`.
     - At `0x004A4F50` (`bg.beqi r3, 0x0, 0x004a4b09`): only `r3 == 0` vs `!= 0` is tested. On fallthrough (`0x004A4F54`), `bt.mov r3, r11; bg.jal 0x004d481b` immediately overwrites `r3` and `r7`. On branch taken (`0x004A4B09`), `0x004A4B09..0x004A4B4A` uses only `r1, r10, r13, r15` and immediately reloads `r7` (`bg.movhi r7, 0x5c`) and `r6`.
   - **Cave 4 deadness proof (`0x004D872B..0x004D8774`, 74 B, `case 2`/`case 3` of `msAPI_HDR_Handler`):**
     - `msAPI_HDR_Handler` (`0x004D83D0`) has only 3 callers across the entire 3.86 MiB Main R2 image (`0x00200000..0x005B03E0`): `0x004A47D6` (inside `msHDR_SwitchState`, whose live callers pass only `{0, 1, 6, 0xB, 0xC, 0xE}`) and `0x003BE97E`/`0x003BE9EB` (inside factory/debug handler `0x003BE848`, called solely via `0x003B9C74` from `0x003BCE2F`). Neither `case 2` nor `case 3` is ever passed in normal operation.
     - Preceded by `0x004D8729: bt.j 0x004d85f1` (zero fallthrough); followed by `0x004D8775` (`case 14`: `HDR_HDR10Plus_Game`), giving exact capacity `0x004D8775 - 0x004D872B = 74 B`.
     - Jump table entries `0x0059FA40` (`case 2`) and `0x0059FA44` (`case 3`) are both repointed from `0x004D872B` to the clean no-op epilogue `0x004D848C`.
     - Full 3.86 MiB scan (`0x00200000..0x005B03E0`): zero remaining 32-bit LE pointers into `0x004D872B..0x004D8774`; zero live `.text` branch/jump xrefs (the only two unaligned byte matches at `0x004BFEE4` and `0x004D854A` were verified to be mid-instruction bytes inside `0x004BFEE3: 8529 bt.jr r9` and `0x004D8549: 9391 bt.j 0x004d84da`).

2. **P0 Defect #2 Fixed — `SetColorMode()` Race & Stuck SDR State (`0x004B4563` -> `AutoHDR_OffExit` @ `0x004D86D3`):**
   - **Full `SetColorMode()` (`0x004B40BB..0x004B4575`) control-flow audit:**
     - `0x004B40E8`: gets active window count `r18 = 0x004A8D9E()`; if `0`, jumps straight to epilogue `0x004B43F6` (never reaches `0x004B4308` Local Dimming).
     - Loop `r16 = 0..r18-1` (`0x004B411D..0x004B43F2`): sets `UserPref[0x4E] = r16`, then checks `0x004B4124..0x004B4142 -> 0x004B4519..0x004B4573` **before** `0x004B4146`, **before** the 24-entry ColorMode switch table (`0x0059F7B8` at `0x004B41AC`), **before** Local Dimming (`0x004B4308`), and **before** `msSetHDREnable(win, 1)` (`0x004B4395 -> 0x004B4507`).
     - All 5 bypasses of `0x004B4563` verified safe:
       1. `UserPref[0x4D] != 0` (`0x004B412B`, PBP/PIP active): `0x004ACDB7` already cleared `UserPref->HDRMode = 0`.
       2. `*(u16*)0x005B7C7E & 0x2000 != 0` (`0x004B4139`, skip-HDR-off flag cleared at `0x004B43F6`): set in only 3 places across the entire firmware — `0x004B24E1` (OSD ColorMode change, intentionally keeping HDR active without clearing `g_eCurrHdrState`, so zero desync) and `0x004B496A`/`0x004B49FA` (where `UserPref->HDRMode` is already `0`).
       3. `(UserPref[0x38] & 0x01) == 0` (`0x004B4142`, monitor off).
       4. `flags_24 & 0x0C != 0` (`0x004B4535`, NoSync/Unsupported) and `(flags_20 & 0x02) == 0` (`0x004B4552`, Unstable): neither clears `g_eCurrHdrState`, so `msHDR_ProcessWindow` (`0x004A4B50`) or the subsequent stable `SetColorMode()` (`0x004B4563`) runs `AutoHDR_OffExit` cleanly.
     - Therefore **every** path in `SetColorMode()` that clears `g_eCurrHdrState` while `UserPref->HDRMode == 1 && g_bAutoHdrEngaged == 1` executes `0x004B4563` **before** `0x004B4146` and **before** `0x004B4308`.
   - **Complete audit of all 9 callers of `msSetHDREnable` (`0x003BD834`) in Main R2:**
     - `0x004B4563` (`SetColorMode`, `r4 = 0`): **hooked -> `AutoHDR_OffExit` (`0x004D86D3`)**. At `0x004B455E..0x004B4561`, `r3 = UserPref[0x4E]` (`win`) and `r4 = 0`; after `0x004B4563`, `0x004B4567..0x004B4573` loads `r3 = "msSetHDREOFF111111111"`, calls `0x0047910C`, and jumps to `0x004B4146` which immediately reloads `r4, r5, r6, r7` (`r5`/`r6`/`r7` dead across `0x004B4563`, callee-saved `r10..r22` untouched, 0 stack).
     - `0x004B4507` (`SetColorMode`, `r4 = 1`): enable path only (`UserPref->HDRMode != 0`).
     - `0x004ACDC9` & `0x004ACDD1` (PBP/PIP / mutual-exclusion reset): `0x004ACDB7` sets `UserPref->HDRMode = 0` before calling `msSetHDREnable(0/1, 0)`; never leaves `HDRMode = 1` stuck.
     - `0x004B2DD0` (Reset All Settings): `0x004B2DB8` sets `UserPref->HDRMode = 0` before calling `msSetHDREnable(win, 0)` and `LoadDefaultSetting` (`0x004AC9F2`).
     - `0x004B3EB0` & `0x004B3F33` (OSD ColorMode Preview `0x004B3997`): temporary preview that saves/restores `UserPref->HDRMode` and reads `[0x005B7C07]`; with Fix #3, `[0x005B7C07] == 1` during Auto-HDR so `0x004B3F33` cleanly re-enables HDR.
     - `0x004B49EE` (LowBlueLight / mutual-exclusion mode): `0x004B49E1` sets `UserPref->HDRMode = 0` before calling `msSetHDREnable(win, 0)` and `0x004A46AB` (`msHDR_ExitToSDR`).
     - `0x003BCE22`: factory/debug command handler only.
   - **Result:** On HDR -> SDR with format change, DPMS light-standby wake, input switch, or mode change, `SetColorMode() -> AutoHDR_OffExit` resets `g_bAutoHdrEngaged = 0`, bit 0 = `0`, `UserPref->HDRMode = 0`, `[0x005B7C07] = 0`, and calls `msHDR_SwitchState(win, 0)` so `SetColorMode()` applies SDR ColorMode and SDR `LocalDimming[0]` with zero stuck state. If the new signal is HDR, `msHDR_ProcessWindow` cleanly re-engages Auto-HDR on the next ~33 ms poll via Fix #1. Manual OSD HDR (`bit 15 == 0`) passes straight through untouched.

3. **Medium Defect #3 Fixed — Mirror `[0x005B7C07]` (`g_u8HdrModeMirror`):**
   - Verified all 7 references to `0x005B7C07` across the entire 3.86 MiB image: 4 writers (`0x004A3EEA`, `0x004ACAAE`, `0x004B2E76`, `0x004B2FC1`) copy `UserPref->HDRMode` (`0x8A`) into `[0x005B7C07]`; 3 readers (`0x004B39FA`, `0x004B3D3C`, `0x004B3D50` inside OSD preview `0x004B3997`) read `[0x005B7C07]` expecting `0` when `HDRMode == 0` and `1` when `HDRMode == 1`.
   - Added `bg.sb 0x7c07(r6), r7` (`+4 B`, with `r6 = 0x005B0000, r7 = 1`) to `AutoHDR_Enter` @ `0x004D864B` (shifting `AutoHDR_AdjustHdrHook` to `0x004D865F`, Cave 1 total `70 / 79 B`, 9 B spare; updated `0x004B2E3F` call target to `0x004D865F`).
   - Added `bg.sb 0x7c07(r6), r0` (`+4 B`, with `r6 = 0x005B0000`) to `AutoHDR_Exit` / `AutoHDR_OffExit` @ `0x004D86EC` (Cave 2 total `79 / 80 B`, 1 B spare).

---

## 1. Core Design & Mandatory Engineering Checks (Disassembly Proof)

All checks were performed against the 100%-clean full DRAM Main R2 image (`stock_MERGE.bin[0x040080:0x1F7858]` + `main_r2_full_decomp.bin`, VA `0x00200000..0x005B03E0`).

### Check 1: Simplified Cave 1 (`AutoHDR_Enter` @ `0x004D8632`, 45 B)
- `msSetHDREnable` (`0x003BD834`, 14 B) is a pure wrapper calling `0x004A46EF` (`msHDR_SwitchState`). `AutoHDR_Enter` sets `UserPref->HDRMode = 1`, `[0x005B7C07] = 1`, and bit 15 of `[0x005B7C82]`, uses **zero stack**, clobbers only caller-saved `r6`/`r7`, preserves `r3` (`winIdx`), `r4` (`hdrMode`), `r9`, and all callee-saved `r10..r31`, and tail-jumps directly to `0x004A46EF(win, mode)`.
- `IsHdrDetected` (`0x003BE44B`) inside `0x004A46EF` handles PQ (`eotf == 2`), HLG (`eotf == 3`), and FreeSync2 HDR, engaging HDR Local Dimming (`0x0046A78C`), HDR backlight (`0x004A4967`), LED peak current boost (`0x00479C75(1)` -> `0x45`), and LD APL limit (`0x00469C22(1)`).

### Check 2: Complete Audit of All `msHDR_ProcessWindow` & `SetColorMode` Call Sites

| Call Site VA | Original Call | Arguments | Trigger Condition | Action Taken | Rationale |
|---|---|---|---|---|---|
| `0x004A4F4C` | `bg.jal 0x004d3ee2` | `(&prev, &curr)` | PQ InfoFrame metadata compare | **Hook -> `AutoHDR_PqNeedUpdate` (`0x004D872B`)** | Returns `1` when metadata changed OR `HDR_GetState(win) == 0`; returns `0` when already active & unchanged. Fixes cold boot / wake / switch into PQ and zero-metadata PQ streams. |
| `0x004A4B50` | `bg.jal 0x004a46ef` | `(win, r4=0)` | PowerOff / NoSync / Unstable / Busy while `currMode != 0` | **Hook -> `AutoHDR_OffExit` (`0x004D86D3`)** | Clears bits 15 & 0, `[0x005B7C07] = 0`, `UserPref->HDRMode = 0`, and tail-jumps `0x004A46EF(win, 0)`. |
| `0x004B4563` | `bg.jal 0x003bd834` | `(win, r4=0)` | `SetColorMode()` resetting HDR before applying color/LD | **Hook -> `AutoHDR_OffExit` (`0x004D86D3`)** | Clears bits 15 & 0, `[0x005B7C07] = 0`, `UserPref->HDRMode = 0` before `SetColorMode()` applies SDR color & `LocalDimming[0]`, eliminating the HDR->SDR race. |
| `0x004A4C12` | `bg.jal 0x004a46ef` | `(win, r4=0xC)` | FreeSync2 HDR active | **Hook -> `AutoHDR_Enter` (`0x004D8632`)** | Engages Auto-HDR (`HDRMode = 1`, `[0x005B7C07] = 1`, bit 15 = 1). |
| `0x004A4CEB` | `bg.jal 0x004a46ef` | `(win, r4=6)` | HLG (`(eotf & 3) == 3 && len == 0x1A`) | **Hook -> `AutoHDR_Enter` (`0x004D8632`)** | Standard HLG Auto-HDR enter. |
| `0x004A4F6C` | `bg.jal 0x004a46ef` | `(win, r4=1)` | PQ / HDR10 (`(eotf & 2) != 0 && len == 0x1A`) | **Hook -> `AutoHDR_Enter` (`0x004D8632`)** | Standard PQ / HDR10 Auto-HDR enter. |
| `0x004A5164` | `bg.jal 0x004a46ef` | `(win, r4=0xB)` | HDR10+ | **Hook -> `AutoHDR_Enter` (`0x004D8632`)** | Engages Auto-HDR cleanly if `HDRMode == 0`. |
| `0x004A5186` | `bg.jal 0x004a46ef` | `(win, r4=0xE)` | HDR10+ Game | **Hook -> `AutoHDR_Enter` (`0x004D8632`)** | Engages Auto-HDR cleanly if `HDRMode == 0`. |
| `0x004A51F1` | `bg.jal 0x004a46ef` | `(win, r4=0)` | Internal HDR10+ -> PQ reset (`bn.j 0x004a4f68`) | **Keep Stock (`0x004A46EF`)** | Mid-HDR mode transition, not an SDR exit. |
| `0x004A4D3B` | `bg.jal 0x004a46cd` | `(win)` | EOTF returns to SDR (`0`) or InfoFrame absent after debounce | **Hook -> `AutoHDR_Exit` (`0x004D86D1`)** | Clears bits 15 & 0, `[0x005B7C07] = 0`, `UserPref->HDRMode = 0`, calls `0x004A46EF(win, 0)`, then tail-calls `0x004A46CD(win)` (`msHDR_ExitToSDR` -> `SetColorMode()`). |

### Check 3: Mini-LED Local Dimming Preservation (`0x004A4D3F..0x004A4D46`)
- NOPs stock `MDrv_LD_SetStrength(1, 0)` band-aid (`bt.j 0x004a4d47; bn.nop 0x0; bn.nop 0x0`) so `SetColorMode()` restores user SDR `LocalDimming[0]` cleanly (Off when `0`, Low/Med/High when `1..5`).

### Check 4: NVRAM Persistence & Manual OSD Override Protection
- `AutoHDR_NvramGuard` (`0x004D854B`, Cave 3, 65 / 65 B) hooks `SaveMonitorSetting_MainBlock` (`0x004A8A8E`, the sole NVRAM write path covering `UserPref + 0x8A`) to temporarily mask `UserPref->HDRMode = 0` across `NVRam_WriteUserPref(0x38, 0x29E)` whenever `bit 15 == 1 && UserPref->HDRMode != 0`, restoring `1` in RAM afterward.
- `AutoHDR_AdjustHdrHook` (`0x004D865F`, Cave 1 tail, 25 B) hooks `AdjustHDR` (`0x004B2E3F`) to execute `bg.sb 0x8a(r7), r6` and clear bit 15 (`0x005B7C82 &= 0x7FFF`) whenever the user manually selects a mode in OSD -> HDR.

---

## 2. Exact Patch Table (22 Entries, 323 B Patched, 308 Net Changed Bytes, 100% `decode_one()` Verified)

| # | Site / Function | VA | Len | Old Bytes | New Bytes | Disassembly / Effect |
|---:|---|---:|---:|---|---|---|
| 1 | `App_ColorHandler` | `0x004A52DF` | 3 B | `20e01c` | `000000` | `bn.beqi r7, 0x0, 0x004a52e6` -> `bn.nop 0x0` (unblock `msHDRHandler`) |
| 2 | `msHDR_ProcessWindow` (PQ check) | `0x004A4F4C` | 4 B | `e405df2c` | `e4066fbe` | `bg.jal 0x004d3ee2` -> `bg.jal 0x004d872b` (`AutoHDR_PqNeedUpdate`) |
| 3 | `msHDR_ProcessWindow` (PQ enter) | `0x004A4F6C` | 4 B | `e7ffef06` | `e4066d8c` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 4 | `msHDR_ProcessWindow` (HLG enter) | `0x004A4CEB` | 4 B | `e7fff408` | `e406728e` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 5 | `msHDR_ProcessWindow` (FS2 enter) | `0x004A4C12` | 4 B | `e7fff5ba` | `e4067440` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 6 | `msHDR_ProcessWindow` (HDR10+ enter) | `0x004A5164` | 4 B | `e7ffeb16` | `e406699c` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 7 | `msHDR_ProcessWindow` (HDR10+G enter) | `0x004A5186` | 4 B | `e7ffead2` | `e4066958` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` (`AutoHDR_Enter`) |
| 8 | `msHDR_ProcessWindow` (SDR exit) | `0x004A4D3B` | 4 B | `e7fff324` | `e406732c` | `bg.jal 0x004a46cd` -> `bg.jal 0x004d86d1` (`AutoHDR_Exit`) |
| 9 | `msHDR_ProcessWindow` (LD preserve) | `0x004A4D3F` | 8 B | `98619880e7f8bf52` | `9008000000000000` | `bt.j 0x004a4d47; bn.nop 0x0; bn.nop 0x0` (skip `0x0046ACEC(1, 0)`) |
| 10 | `msHDR_ProcessWindow` (Off/NoSync) | `0x004A4B50` | 4 B | `e7fff73e` | `e4067706` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d86d3` (`AutoHDR_OffExit`) |
| 11 | `SetColorMode` (`msSetHDREnable(w,0)`) | `0x004B4563` | 4 B | `e7e125a2` | `e40482e0` | `bg.jal 0x003bd834` -> `bg.jal 0x004d86d3` (`AutoHDR_OffExit`) |
| 12 | `AdjustHDR` (manual OSD override) | `0x004B2E3F` | 4 B | `f8c7008a` | `e404b040` | `bg.sb 0x8a(r7), r6` -> `bg.jal 0x004d865f` (`AutoHDR_AdjustHdrHook`) |
| 13 | `SaveMonitorSetting_MainBlock` | `0x004A8A8E` | 4 B | `e7fb63d9` | `e405f57b` | `bg.j 0x00483c7a` -> `bg.j 0x004d854b` (`AutoHDR_NvramGuard`) |
| 14 | `msAPI_HDR_Handler` jtbl[2] | `0x0059FA40` | 4 B | `2b874d00` | `8c844d00` | `0x004D872B` -> `0x004D848C` (no-op) |
| 15 | `msAPI_HDR_Handler` jtbl[3] | `0x0059FA44` | 4 B | `2b874d00` | `8c844d00` | `0x004D872B` -> `0x004D848C` (no-op) |
| 16 | `msAPI_HDR_Handler` jtbl[5] | `0x0059FA4C` | 4 B | `d1864d00` | `8c844d00` | `0x004D86D1` -> `0x004D848C` (no-op) |
| 17 | `msAPI_HDR_Handler` jtbl[7] | `0x0059FA54` | 4 B | `32864d00` | `8c844d00` | `0x004D8632` -> `0x004D848C` (no-op) |
| 18 | `msAPI_HDR_Handler` jtbl[13] | `0x0059FA6C` | 4 B | `4b854d00` | `8c844d00` | `0x004D854B` -> `0x004D848C` (no-op) |
| 19 | Cave 1 (`AutoHDR_Enter` + `AdjustHdrHook`) | `0x004D8632` | 70 B | *(dead case 7)* | *(see below)* | 70 / 79 B used (`0x004D8632..0x004D8677`, 9 B spare) |
| 20 | Cave 2 (`AutoHDR_Exit` + `OffExit`) | `0x004D86D1` | 79 B | *(dead case 5)* | *(see below)* | 79 / 80 B used (`0x004D86D1..0x004D871F`, 1 B spare) |
| 21 | Cave 3 (`AutoHDR_NvramGuard`) | `0x004D854B` | 65 B | *(dead case 13)* | *(see below)* | 65 / 65 B used (`0x004D854B..0x004D858B`, exact fit) |
| 22 | Cave 4 (`AutoHDR_PqNeedUpdate`) | `0x004D872B` | 34 B | *(dead case 2/3)* | *(see below)* | 34 / 74 B used (`0x004D872B..0x004D874C`, 40 B spare) |

### Cave 1 Disassembly (`0x004D8632..0x004D8677`, 70 / 79 B)
```asm
; AutoHDR_Enter(r3=win, r4=mode) — 45 B, zero stack
0x004d8632: c0e00661  bg.movhi r7, 0x33
0x004d8636: ecc75a86  bg.lwz r6, 0x5a84(r7)          ; r6 = UserPref
0x004d863a: f0e6008a  bg.lbz r7, 0x8a(r6)            ; r7 = UserPref->HDRMode
0x004d863e: 20e076    bn.bnei r7, 0x0, 0x004d865b    ; manual OSD HDR != 0 -> pass through
0x004d8641: 98e1      bt.movi r7, 0x1
0x004d8643: f8e6008a  bg.sb 0x8a(r6), r7             ; UserPref->HDRMode = 1 (RAM only)
0x004d8647: c0c00b61  bg.movhi r6, 0x5b
0x004d864b: f8e67c07  bg.sb 0x7c07(r6), r7           ; [0x005b7c07] = 1 (g_u8HdrModeMirror)
0x004d864f: e8e67c83  bg.lhz r7, 0x7c82(r6)
0x004d8653: c8e78000  bg.ori r7, r7, 0x8000          ; set bit 15 = g_bAutoHdrEngaged
0x004d8657: ece67c83  bg.sh 0x7c82(r6), r7
0x004d865b: e7f98129  bg.j 0x004a46ef                ; tail-call msHDR_SwitchState(win, mode)

; AutoHDR_AdjustHdrHook — 25 B, called from AdjustHDR @ 0x004B2E3F
0x004d865f: f8c7008a  bg.sb 0x8a(r7), r6             ; original UserPref->HDRMode = r6
0x004d8663: c0c00b61  bg.movhi r6, 0x5b
0x004d8667: e8e67c83  bg.lhz r7, 0x7c82(r6)
0x004d866b: c8a07fff  bg.ori r5, r0, 0x7fff          ; clear bit 15 (g_bAutoHdrEngaged = 0)
0x004d866f: 44e72c    bn.and r7, r7, r5
0x004d8672: ece67c83  bg.sh 0x7c82(r6), r7
0x004d8676: 8529      bt.jr r9                       ; return to 0x004B2E43
```

### Cave 2 Disassembly (`0x004D86D1..0x004D871F`, 79 / 80 B)
```asm
; AutoHDR_Exit(r3=win) @ 0x004D86D1 / AutoHDR_OffExit(r3=win, r4=0) @ 0x004D86D3
0x004d86d1: 9881      bt.movi r4, 0x1                ; Entry A (SDR exit): r4 = 1
0x004d86d3: c0c00b61  bg.movhi r6, 0x5b              ; Entry B (Off/SetColorMode exit): r4 = 0 already
0x004d86d7: e8e67c83  bg.lhz r7, 0x7c82(r6)
0x004d86db: 4ca779    bn.srli r5, r7, 0xf            ; r5 = g_bAutoHdrEngaged (bit 15)
0x004d86de: 20a0ec    bn.beqi r5, 0x0, 0x004d8719    ; not auto-engaged -> original target
0x004d86e1: c8a07ffe  bg.ori r5, r0, 0x7ffe          ; clear bit 15 (auto) & bit 0 (active)
0x004d86e5: 44e72c    bn.and r7, r7, r5
0x004d86e8: ece67c83  bg.sh 0x7c82(r6), r7
0x004d86ec: f8067c07  bg.sb 0x7c07(r6), r0           ; [0x005b7c07] = 0 (g_u8HdrModeMirror)
0x004d86f0: c0c00661  bg.movhi r6, 0x33
0x004d86f4: ecc65a86  bg.lwz r6, 0x5a84(r6)
0x004d86f8: f806008a  bg.sb 0x8a(r6), r0             ; UserPref->HDRMode = 0 (RAM only)
0x004d86fc: 208080    bn.beqi r4, 0x0, 0x004d871c    ; Off/SetColorMode exit -> tail-call 0x4a46ef(win, 0)
0x004d86ff: 9c38      bt.addi r1, -0x8               ; SDR exit: call msHDR_SwitchState(win, 0)
0x004d8701: 0d2104    bn.sw 0x4(r1), r9
0x004d8704: 0c6100    bn.sw 0x0(r1), r3
0x004d8707: 9880      bt.movi r4, 0x0
0x004d8709: e7f97fcc  bg.jal 0x004a46ef              ; TMO off, LED boost 0x90, APL reset
0x004d870d: 0c6102    bn.lwz r3, 0x0(r1)
0x004d8710: 0d2106    bn.lwz r9, 0x4(r1)
0x004d8713: 9c28      bt.addi r1, 0x8
0x004d8715: e7f97f71  bg.j 0x004a46cd                ; tail-call msHDR_ExitToSDR(win) -> SetColorMode()
0x004d8719: 2083f2    bn.bnei r4, 0x0, 0x004d8715    ; stock SDR exit -> 0x004a46cd
0x004d871c: e7f97fa7  bg.j 0x004a46ef                ; tail-call msHDR_SwitchState(win, 0)
```

### Cave 3 Disassembly (`0x004D854B..0x004D858B`, 65 / 65 B)
```asm
; AutoHDR_NvramGuard(r3=0x38, r4=0x29e) from SaveMonitorSetting_MainBlock @ 0x004A8A8E
0x004d854b: c0a00b61  bg.movhi r5, 0x5b
0x004d854f: e8e57c83  bg.lhz r7, 0x7c82(r5)
0x004d8553: 4ca779    bn.srli r5, r7, 0xf            ; r5 = g_bAutoHdrEngaged (bit 15)
0x004d8556: 20a0c8    bn.beqi r5, 0x0, 0x004d8588    ; not auto-engaged -> fast tail-jump
0x004d8559: c0c00661  bg.movhi r6, 0x33
0x004d855d: ecc65a86  bg.lwz r6, 0x5a84(r6)          ; r6 = UserPref
0x004d8561: f0e6008a  bg.lbz r7, 0x8a(r6)            ; r7 = UserPref->HDRMode
0x004d8565: 20e08c    bn.beqi r7, 0x0, 0x004d8588    ; already 0 -> fast tail-jump (never resurrect 1)
0x004d8568: 9c38      bt.addi r1, -0x8
0x004d856a: 0d2104    bn.sw 0x4(r1), r9
0x004d856d: 0cc100    bn.sw 0x0(r1), r6              ; save UserPref ptr
0x004d8570: f806008a  bg.sb 0x8a(r6), r0             ; temporarily hide HDRMode = 0 for NVRAM save
0x004d8574: e7f56e0c  bg.jal 0x00483c7a              ; NVRam_WriteUserPref(0x38, 0x29e)
0x004d8578: 0cc102    bn.lwz r6, 0x0(r1)
0x004d857b: 98e1      bt.movi r7, 0x1
0x004d857d: f8e6008a  bg.sb 0x8a(r6), r7             ; restore RAM HDRMode = 1
0x004d8581: 0d2106    bn.lwz r9, 0x4(r1)
0x004d8584: 9c28      bt.addi r1, 0x8
0x004d8586: 8529      bt.jr r9
0x004d8588: e7f56de5  bg.j 0x00483c7a                ; tail-call NVRam_WriteUserPref(0x38, 0x29e)
```

### Cave 4 Disassembly (`0x004D872B..0x004D874C`, 34 / 74 B)
```asm
; AutoHDR_PqNeedUpdate(r3=&prevInfoFrame, r4=&currInfoFrame; r11=winIdx) from 0x004A4F4C
0x004d872b: 9c3c      bt.addi r1, -0x4
0x004d872d: 0d2100    bn.sw 0x0(r1), r9
0x004d8730: e7ff6f64  bg.jal 0x004d3ee2              ; PQ_MetaChanged(prev, curr)
0x004d8734: 20604a    bn.bnei r3, 0x0, 0x004d8746    ; metadata changed -> return non-zero
0x004d8737: 886b      bt.mov r3, r11                 ; r3 = winIdx
0x004d8739: e7ff81c4  bg.jal 0x004d481b              ; HDR_GetState(winIdx)
0x004d873d: 20601c    bn.beqi r3, 0x0, 0x004d8744    ; HDR currently OFF -> return 1 (enter PQ)
0x004d8740: 9860      bt.movi r3, 0x0                ; HDR already ON & meta unchanged -> return 0
0x004d8742: 9004      bt.j 0x004d8746
0x004d8744: 9861      bt.movi r3, 0x1                ; return 1 -> enter PQ
0x004d8746: 0d2102    bn.lwz r9, 0x0(r1)
0x004d8749: 9c24      bt.addi r1, 0x4
0x004d874b: 8529      bt.jr r9                       ; return to 0x004A4F50
```

---

## 3. Header, Compression & CRC Changes (Zero-Shift Repack)

Compression used `zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=7)`. The patched DEFLATE stream compressed to **`868,414` B** (`-806` B vs stock `869,220` B), yielding **`812` B of zero-padded headroom** before `MST9U6_SECU` (`0x2CBBC8`).

| Field | Flash Offset | Stock (`stock_MERGE.bin`) | Patched (`MERGE_AUTO_HDR.BIN`) | Notes |
|---|---:|---:|---:|---|
| Total file size | — | `0x002DE864` (`3,008,612` B) | `0x002DE864` (`3,008,612` B) | **Identical** |
| `u32ROM_START` | `0x010000` (LE) | `0x00040080` | `0x00040080` | **Identical** |
| `u32RAM_START` | `0x010004` (LE) | `0x00200000` | `0x00200000` | **Identical** |
| `u32RAM_END` | `0x010008` (LE) | `0x0048BB42` | `0x0048B81C` | `0x00200000 + new_AP_LEN` |
| `u32ROM_END` | `0x01000C` (LE) | `0x002CBBC2` | `0x002CB89C` | Zero-padded `812` B to `0x2CBBC8` |
| `u32AP_CRC32` | `0x010014` (LE) | `0x5DB76F65` | `0xC49CB09D` | `mstar_crc32(AP_C.bin)` |
| `u32MergeLen` | `0x010020` (LE) | `0x002DE860` | `0x002DE860` | **Identical** |
| `u32BootSize` | `0x010024` (LE) | `0x00010000` | `0x00010000` | **Identical** |
| `CompressedLenPlus6` | `0x0411CA` (LE) | `0x0028BB42` | `0x0028B81C` | `2,668,572` B (`AP_LEN`) |
| `UncompressedLen` | `0x0411CE` (LE) | `0x001B77D8` | `0x001B77D8` | **Identical** |
| `BinInfo` (`0x042080..0x0420BF`) | `0x042080` | Fixed offsets | **100% Bit-Identical** | All 3 BE offsets unchanged |
| `OriginalFileLength` | `ROM_END - 6` (LE) | `0x001F8C08` @ `0x2CBBBC` | `0x001F8C08` @ `0x2CB896` | `2,067,464` B |
| `AP CRC16` | `ROM_END - 2` (BE) | Stock @ `0x2CBBC0` | `0xD4FD` @ `0x2CB89A` | Residue == `0x0000` |
| `MST9U6_SECU` (`0x610B`) | `0x2CBBC8` (`0x10008` B) | CRC16 `0x8EEA` | **100% Bit-Identical** | HDCP 1.4/2.x intact |
| `LDR6020` (`0xC00B`) | `0x2DBBD0` (`0x2C88` B) | CRC16 `0x6139` | **100% Bit-Identical** | USB-PD intact |
| `END_MAGIC_55AAABCD` (`0xD000`) | `0x2DE858` (`8` B) | CRC16 `0xBBB7` | **100% Bit-Identical** | Trailer intact |
| `WHOLE_CRC32` | `0x2DE860` (BE) | `0xD4EA1112` | `0x7066B93F` | **Residue == `0x00000000`** |

---

## 4. Post-Write Self-Verification Results

`python3 /tmp/opencode/32m2v-fw/build_auto_hdr.py` passed every check:
- `MERGE_AUTO_HDR.BIN` and `out/MERGE.BIN` are byte-for-byte identical (`3,008,612` B, SHA-256 `591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279`).
- Simulated `sBoot` + `BL2` decompression inflates cleanly with `0` unused trailing bytes to `2,067,464` B.
- Exhaustive byte-diff of reinflated body vs `main_r2_full_decomp.bin`: **`308` changed bytes total, `0` bytes outside the 22-entry patch table** (`323` B written, 15 bytes in caves happened to equal stock bytes).
- Every patched code instruction round-trip verified via `r2_disasm.decode_one()` directly from the patched binary.
- `WHOLE_CRC32` residue == `0x00000000`; `AP_CRC32` (`0xC49CB09D`), `AP_CRC16` (`0xD4FD`), `MST9U6_SECU` (`0x8EEA`), `LDR6020` (`0x6139`), and `0xD000` (`0xBBB7`) CRCs all verified with residue `0`.
- `sBoot`, `PM51`/NVRAM, `BinInfo`, `MST9U6_SECU`, `LDR6020`, and `END_MAGIC_55AAABCD` verified 100% bit-identical to `stock_MERGE.bin`.

---

## 5. Residual Caveats & Expected Runtime Behavior

1. **OSD Display While Auto-HDR Is Engaged:** While an HDR signal is actively being displayed via Auto-HDR, `UserPref->HDRMode` and `[0x005B7C07]` are `1` in RAM, so opening the monitor OSD during active HDR will display `HDR: Standard` (and OSD color previews see consistent `[0x005B7C07] == 1`) and return to `HDR: Off` once the host returns to SDR. Unrelated OSD changes made during active HDR (Volume, Input, etc.) are saved normally to NVRAM without persisting `HDRMode = 1` thanks to `AutoHDR_NvramGuard`.
2. **Manual OSD `HDR = Off` While Host Continues Sending HDR InfoFrame:** With Fix #1 (`AutoHDR_PqNeedUpdate`), PQ now behaves consistently with HLG/FS2/HDR10+: selecting `HDR: Off` in the OSD while the host is still transmitting an HDR InfoFrame exits HDR momentarily and re-engages Auto-HDR on the next ~33 ms poll (since OSD `HDR = Off` means Auto-HDR). Selecting `Movie (2)` or `Adobe (3)` in the OSD overrides Auto-HDR cleanly and persists to NVRAM normally.
3. **Manual OSD `HDR = Standard/Movie/Adobe` When Exiting HDR -> SDR:** Because `0x004A4D3F..0x004A4D46` (`MDrv_LD_SetStrength(1, 0)`) is NOP'd to preserve user SDR Local Dimming in Auto-HDR mode, if someone explicitly sets manual OSD `HDR = Standard/Movie/Adobe` and then feeds an SDR signal, Local Dimming follows `SetColorMode()` (same as selecting manual OSD HDR in SDR on stock firmware). For normal Auto-HDR usage, keep OSD `HDR = Off`.
4. **Dual-Bank USB Flash Safety:** Per Phase 1 (`report_prefix_and_usb.md`), flashing `out/MERGE.BIN` via the monitor's USB updater writes exclusively to Bank B (`0x2E0000`), leaving untouched stock firmware in Bank A (`0x000000`) with automatic `sBoot` CRC32 fallback.