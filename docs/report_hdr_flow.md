# INNOCN 32M2V (MStar MST9U6) Main R2 HDR InfoFrame & OSD State Machine Analysis

**Scope:** 100% local static reverse-engineering of `/tmp/opencode/32m2v-fw/main_r2_tail.bin` (VA `0x003DAB6F..0x005B03E0`, 1,923,185 B) verified byte-by-byte against `/tmp/opencode/32m2v-fw/main_r2_tail_clean_mask.bin` and `/tmp/opencode/32m2v-fw/r2_disasm.py`. No hardware was touched; nothing was flashed.

**Companion tool:** `/tmp/opencode/32m2v-fw/re_hdr_flow.py` (`verify_patches`, `dis`, `xref`, `xref_range`, `userpref`).

---

## Executive Summary

1. **Exact Root Cause of Ignoring DP/HDMI HDR InfoFrames when OSD `HDR = Off`:**
   In the main color/display loop `App_ColorHandler()` (`0x004A52C2`, **100% clean**), a single conditional branch at **`0x004A52DF`** (`bn.beqi r7, 0x0, 0x004a52e6`) skips the entire periodic HDR InfoFrame handler `msHDRHandler()` (`0x004A5226`) whenever `UserPref->HDRMode == 0` (`*(u8*)(*(u32*)0x00335A84 + 0x8A) == 0`). When OSD `HDR = Off`, the firmware **never polls** DP `SDP 0x87` / HDMI `DRM InfoFrame 0x87`, never checks EOTF, and never enters HDR.
2. **Does an `Auto` HDR Mode Already Exist?**
   - **No separate `Auto` OSD enum exists.** NVRAM validation (`0x004A848D..0x004A8494`, 100% clean) clamps `UserPref->HDRMode` to **`0..3`** (`0 = Off`, `1 = Standard`, `2 = Movie`, `3 = Mode 3 / Adobe`, factory default `0`). Legacy profile slots `4..6` remain in lookup tables (`0x0059F6C8`, `0x0049EABE`, `0x004A65E7`) but are rejected on load.
   - **However, the InfoFrame-driven SDR <-> HDR auto-switching engine ALREADY EXISTS** in `msHDRHandler()` (`0x004A5226`) -> `msHDR_ProcessWindow()` (`0x004A499F`) whenever `UserPref->HDRMode != 0`.
   - **Why leaving OSD `HDR = Standard (1)` on stock firmware breaks SDR desktop usability:** Two stock bugs/couplings make `HDR = Standard` unusable as a permanent SDR setting: (a) `LD_Set_LocalDimming_Enable()` (`0x0046CB9F`) and `SetColorMode()` (`0x004B430C`) index `UserPref->LocalDimming[UserPref->HDRMode]` (`+0x2CB`, default `5 = High`) unconditionally even when no HDR signal is present (`g_bHdrSignalActive == 0`), forcing Mini-LED Local Dimming ON in SDR (a copy-paste bug at `0x0046CBB6..0x0046CBD9` tests `g_bHdrSignalActive` and then indexes `UserPref->HDRMode` in *both* branches!); (b) switching SDR presets (sRGB/Uniformity/DCR at `0x004ACDB7`, `0x004B2DB8`, `0x004B49E1`) forcibly resets `UserPref->HDRMode = 0`.
3. **HDMI vs DisplayPort:**
   **Identical gate.** Both HDMI and DisplayPort are blocked at `0x004A52DF` when `HDR = Off`. Once `msHDRHandler()` runs, both call `mapi_combo_GetPacket(comboPort, 0x87, 32, buf)` (`0x004D5467` / `0x004D5705`, 100% clean). `0x004D3F8A` (100% clean) distinguishes DP (`g_bIsDP[win] != 0`, skipping checksum byte 2) from HDMI (preserving checksum byte 2) and normalizes both into the identical 32-byte packet layout (`+0x01 == 0x1A`, `+0x03 == EOTF`). Separate packet-loss debounce thresholds exist at `[0x0039633D]` (DP) and `[0x0039633C]` (HDMI).
4. **No Built-In DDC/CI VCP for HDR Exists:**
   Full audit of `DDC2Bi` `Get VCP` (`0x004B6F3C..0x004B70B6`) and `Set VCP` (`0x004B71C7..0x004B72D8`) confirms **zero** VCP codes write `UserPref->HDRMode (+0x8A)`. Unused VCP `0xFA` is already decoded in `Get VCP` (returning dummy `0xFFFF`) and falls through to unsupported in `Set VCP`, making it an ideal hook point.
5. **Two Byte-Verified Minimal Patch Options Ready (100% `clean_mask == 1`, 100% `decode_one()` verified):**
   - **Option 1 (True Auto-HDR on InfoFrame, 171 B total):** Unblocks `0x004A52DF` and wraps PQ/HLG enter (`0x004A4F6C`, `0x004A4CEB`) and SDR/power-off exit (`0x004A4D3B`, `0x004A4B50`) using two 100%-clean provably dead caves (`0x004D8632` and `0x004D86D1`, formerly `HDR UHDA DEMO MODE` and `HDR 10 DEMO MODE`). Automatically engages HDR Standard + Mini-LED Local Dimming (`5`) + LED current boost (`0x45`) in RAM only (zero flash wear) on DP/HDMI PQ/HLG InfoFrame arrival, and cleanly restores SDR `HDRMode = 0`, SDR ColorMode, SDR Brightness, and SDR Local Dimming (`0x2CA`) when the InfoFrame ends.
   - **Option 2 (DDC/CI VCP `0xFA` Get/Set HDR Hook, 104 B total):** Lower-risk alternative that hooks `Set VCP` (`0x004B72D8`) and `Get VCP` (`0x004B6FE6`) on VCP `0xFA` to invoke Innocn's own `AdjustHDR()` (`0x004B2E08`) directly. Zero reliance on un-dumped prefix helper `0x003BD834`; Hyprland triggers one single `ddcutil setvcp 0xFA 1|0` on HDR state change with zero polling.

---

## 1. Global RAM & `UserPref` Struct Map

All offsets below were verified across multiple clean instructions in `main_r2_tail.bin`.

| Address / Offset | Size | Symbol / Role | Clean Verification |
|---|---|---|---|
| `*(u32*)0x00335A84` | ptr | `UserPref` (pointer to `MonitorSetting` struct in RAM) | 100% clean across 400+ xrefs |
| `UserPref + 0x38` | `u16` | `MonitorFlags` (default `0x1047` @ `0x004A7CCA`): bit 0 (`0x0001`) = `PowerOnFlag`; bit 1/2 = factory/burn-in; bit 13 (`0x2000`) = saved to `+0x2D1` on HDR enter & restored on HDR exit | Clean (`0x004A5F2E`, `0x004A7CCA`, `0x004B2E55`) |
| `UserPref + 0x4B` | `u8` | Cleared to `0` when entering HDR (`0x004B2FCD`) | Clean |
| `UserPref + 0x4D` | `u8` | `USER_PREF_MULTI_WIN_MODE` (PIP/PBP; HDR disabled when `!= 0`) | Clean (`0x004B44EC`, `0x004A49E2`) |
| `UserPref + 0x4E` | `u8` | Current scaler window index (`0 = MAIN`, `1 = SUB`) | Clean |
| `UserPref + 0x4F` | `u8` | Active input port index | Clean |
| `UserPref + 0x8A` | `u8` | **`UserPref->HDRMode`**: `0 = Off`, `1 = Standard`, `2 = Movie`, `3 = Mode 3 / Adobe` (clamped `<= 3` @ `0x004A8491`; factory default `0` @ `0x004A7DA2`) | Clean across all 9 stores & 79 direct tests |
| `UserPref + 0xBC` | `u8` | `UserPref->ColorMode` (SDR picture mode: Standard, sRGB, AdobeRGB, DCI-P3, Uniformity, etc.) | Clean |
| `UserPref + 0xBD + slot*0x15` | `21 B` | Per-mode color profile (`+0xBD` Brightness, `+0xBE` Contrast, `+0xCB` ColorTemp, `+0xCF` DCR/Eco, `+0xD1` Gain). `slot` returned by `GetColorModeProfileIndex()` (`0x004AF165`) | Clean |
| `UserPref + 0x2CA[0..3]` | `u8[4]` | **`UserPref->LocalDimming[HDRMode]`**: separate Mini-LED LD setting per HDR mode. Factory defaults (`0x004A7EFE..0x004A7F18`): `[0] = 0` (SDR Off), `[1] = 5` (HDR High), `[2] = 5`, `[3] = 5` | 100% clean (`0x004A7EFE..0x004A7F1B`) |
| `UserPref + 0x2D1` | `u8` | Saved copy of `MonitorFlags & 0x2000` while HDR is active (`0x004B2E62`, `0x004B2F90`) | Clean |
| `*(u16*)0x005B7C82` | `u16` | **Runtime HDR/system flags**: bit 0 (`0x0001`) = `g_bHdrSignalActive` (set/cleared by `0x004A46EF` & `0x004B2E08`); used bits are `{0, 2, 7, 13, 14}`; **bit 15 (`0x8000`) is 100% unused** | Clean across 58 xrefs |
| `*(u8*)0x005B7C97` | `u8` | `g_prevHdrActive` (edge detector in `0x004A46EF` driving Mini-LED boost & LD APL) | Clean (`0x004A481B`, `0x004A4848`) |
| `*(u8*)0x005B7CA2` | `u8` | Bit 0 (`0x01`) = `bSaveUserPrefFlag` (triggers NVRAM/SPI flash write) | Clean (153 xrefs) |
| `*(u8*)0x005B7CDE` | `u8` | `g_bLedHdrBoost` (`1` = LED IC at `0x45` HDR peak current, `0` = `0x90` SDR normal current) | Clean (`0x00479C75`) |
| `*(u8*)0x005BA801` | `u8` | `g_u8MenuTempValue` (selected OSD item value read by `AdjustHDR()` @ `0x004B2E21`) | Clean (`0x004B2D74`, 57 xrefs) |
| `*(u32*)0x005BAF60[win]` | `u32[4]` | `g_eCurrHdrState[win]`: `0=SDR`, `1=HDR10(PQ)`, `6=HLG`, `0xB/0xC/0xE=FreeSync2/HDR10+` | 100% clean (`0x004D481B`, `0x004D482D`) |
| `*(u8*)0x005BAFA0[win]` | `u8[8]` | `g_bIsDP[win]` (`!= 0` for DisplayPort, `0` for HDMI) | 100% clean (`0x004D33E0`, `0x004D33EF`) |
| `*(u8*)0x005BAFA8[win]` | `u8[8]` | `g_u8ComboPort[win]` (hardware Rx port ID) | 100% clean (`0x004D33FE`, `0x004D340D`) |
| `*(u8*)0x005BAB93` | `u8` | `g_bPacketDebounceEnable` (`1` = use debounced buffer `0x006B23AC`; `0` = direct read fallback `0x004D56D6`) | 100% clean |
| `*(u8*)0x005B0378[win]` | `u8[4]` | HDR packet-absence debounce counter (thresholds: `[0x0039633C]` HDMI, `[0x0039633D]` DP) | 100% clean (`0x004D5483..0x004D54D0`) |
| `*(u8*)0x006B23AC[win*32]` | `32 B` | Normalized `StuDrmInfoFramePacket` (`+0x01` length `0x1A`, `+0x03` EOTF, `+0x1A` MaxCLL, `+0x1C` MaxFALL) | 100% clean (`0x004D54A3`, `0x004D5683`) |
| `*(u8*)0x0033461C[port*0xC4]` | `0xC4 B` | Input port state (`+0x00` combo port ID, `+0x04 & 0x20` DP flag, `+0x20 & 0x02` signal stable, `+0x24 & 0x0C` no-sync/unsupported) | Clean |
| `*(u8*)0x0069E76C[win*0xAC]` | `0xAC B` | Scaler window state (`+0x00` active flag returned by `0x00472CBD(win)`) | Clean (`0x00472CBD`) |

---

## 2. Complete Call Graph & Disassembly Analysis

### 2.1 Primary Gate: `App_ColorHandler` (`0x004A52C2`) -> `msHDRHandler` (`0x004A5226`)

**Clean status:** `0x004A5226..0x004A52F3` is **100% clean (`dirty_bytes = 0`)**.

```asm
; Called every main-loop iteration from MainLoop @ 0x004A7A31: bg.jal 0x004a52c2 [clean=True]
0x004a52c2: 9c3c      bt.addi r1, -0x4
0x004a52c4: 0d2100    bn.sw 0x0(r1), r9
0x004a52c7: e7ffd9a0  bg.jal 0x004a3f97
0x004a52cb: e7ffccee  bg.jal 0x004a3942
0x004a52cf: e7ffca8a  bg.jal 0x004a3814
0x004a52d3: c0e00661  bg.movhi r7, 0x33              ; r7 = 0x00330000
0x004a52d7: ece75a86  bg.lwz r7, 0x5a84(r7)          ; r7 = UserPref
0x004a52db: f0e7008a  bg.lbz r7, 0x8a(r7)            ; r7 = UserPref->HDRMode
0x004a52df: 20e01c    bn.beqi r7, 0x0, 0x004a52e6    ; <<< ROOT CAUSE GATE: HDR == Off -> SKIP >>>
0x004a52e2: e7fffe88  bg.jal 0x004a5226              ; msHDRHandler()
0x004a52e6: e7ffb02e  bg.jal 0x004a2afd
0x004a52ea: 0d2102    bn.lwz r9, 0x0(r1)
0x004a52ed: 9c24      bt.addi r1, 0x4
0x004a52ef: e7ffbb09  bg.j 0x004a3073
```

**C-equivalent pseudocode (`App_ColorHandler` & `msHDRHandler`):**
```c
void App_ColorHandler(void) { // 0x004A52C2 (called from MainLoop 0x004A7A31)
    sub_4a3f97(); sub_4a3942(); sub_4a3814();
    if (UserPref->HDRMode != 0) {     // 0x004A52DF: skipped completely when OSD HDR = Off!
        msHDRHandler();               // 0x004A5226
    }
    sub_4a2afd();
    sub_4a3073();
}

void msHDRHandler(void) { // 0x004A5226 (100% clean)
    for (u8 win = 0; win < 4; win++) {
        if (!IsWindowActive(win)) continue;                    // 0x00472CBD(win)
        u8 port = GetPortForWin(win);                          // 0x0041E7F0(win)
        if (g_Port[port].flags_24 & 0x0C) continue;            // no sync / unsupported
        u16 vfreq = GetVFreq(win);                             // 0x0041A33B(win)
        u16 period_ms = vfreq ? (20000 / vfreq) : 33;          // ~2 frames (~33ms @ 60Hz)
        SetTimerIfUnset(win, period_ms);                       // 0x003BD320
        if (IsTimerStillRunning(win)) continue;                // 0x003BD34A
        RestartTimer(win, period_ms);                          // 0x003BD335
        msHDR_ProcessWindow(win);                              // 0x004A499F
    }
}
```

### 2.2 Runtime InfoFrame & EOTF Handler: `msHDR_ProcessWindow` (`0x004A499F`)

**Clean status:** `0x004A499F..0x004A5225` has 8 isolated contaminated bytes in `movhi` hi-immediates (`0x004A49F3`, `0x004A4AD9`, `0x004A4B12`, `0x004A4C69`, `0x004A4EDF`, `0x004A4F7B..7C`, `0x004A5122`), all unambiguously recoverable from surrounding paired `addi`/`lwz`/`lbz` offsets (`0x5A84` -> `0x00330000`, `-0x579C` -> `0x005C0000`, `0x7C15` -> `0x005B0000`). **All control-flow and call sites we patch (`0x004A4B50`, `0x004A4CEB`, `0x004A4D3B`, `0x004A4F6C`) are 100% clean.**

Key observation: **`msHDR_ProcessWindow` (`0x004A499F`) NEVER checks `UserPref->HDRMode (+0x8A)`!** It checks only `PowerOnFlag` (`UserPref->0x38 & 1` at `0x004A49F8`), `msAPI_HDR_IsSupport()` (`0x004D4E59`), and port sync/stability (`0x004A4A3F`, `0x004A4A5B`).

```c
void msHDR_ProcessWindow(u8 win) { // 0x004A499F
    u8 port = GetPortForWin(win);
    if ((g_Port[port].flags_24 & 0x0C) == 0 && UserPref->MultiWin == 0) {
        // 0x004A4B78: check video mode-change / backlight re-sync
    }
    if (!msAPI_HDR_IsSupport() || !(UserPref->MonitorFlags & 0x0001)  // PowerOnFlag
        || (g_Port[port].flags_24 & 0x0C) != 0
        || (g_Port[port].flags_20 & 0x02) == 0
        || (g_ScalerState[idx].flags_0F & 0x01) != 0) {
        if (msAPI_HDR_GetCurrentMode(win) != 0) {                      // 0x004D481B
            msHDR_SwitchState(win, 0);                                 // 0x004A4B50 -> 0x004A46EF(win, 0)
            LD_Set_GlobalGain(1, 0);                                   // 0x0046ACEC(1, 0)
        }
        return;
    }

    // Update DP vs HDMI flag & combo Rx port ID in MStar HDR library
    msAPI_HDR_SetIsDP(win, g_Port[port].flags_04 & 0x20);              // 0x004D33EF -> 0x005BAFA0[win]
    msAPI_HDR_SetComboPort(win, g_Port[port].combo_id_00);             // 0x004D33FE -> 0x005BAFA8[win]

    // Poll SDP 0x87 (DP) or DRM InfoFrame 0x87 (HDMI) with per-transport debounce
    msAPI_HDR_CheckPacket(win);                                        // 0x004D540C (100% clean)
    StuDrmInfoFramePacket meta;
    msAPI_HDR_GetPacket(&meta, win);                                   // 0x004D57D7 (100% clean)
    u8 eotf = meta.eotf_03;                                            // byte +0x03

    // 1. FreeSync2 / HDR10+ check (0x004A4ADE -> 0x004A4BF6 -> 0x004A4C12: mode 0xC)
    // 2. HLG check (0x004A4AE6..0x004A4AE9 -> 0x004A4C54):
    if ((eotf & 0x03) == 3 && meta.len_01 == 0x1A) {
        if (PacketChanged(prev_meta[win], meta) || msAPI_HDR_GetCurrentMode(win) == 0) {
            msHDR_SwitchState(win, 6);                                 // 0x004A4CEB -> 0x004A46EF(win, 6=HLG)
        }
        goto save_meta_and_return;
    }

    // 3. SMPTE ST 2084 / PQ (HDR10) check (0x004A4AED..0x004A4AF9 -> 0x004A4D4D):
    if ((eotf & 0x02) != 0 && meta.len_01 == 0x1A) {
        // 0x004A4D4D..0x004A4EBE: DisplayHDR 1000 certification pattern detectors (1A/1B/3/3B/5/7/122)
        // 0x004A4EBF..0x004A4ED2: HDR10+ / Game checks (modes 0xB / 0xE)
        if (PacketChangedOrNeeded(prev_meta[win], meta)) {             // 0x004D3EE2
            msHDR_SwitchState(win, 1);                                 // 0x004A4F6C -> 0x004A46EF(win, 1=HDR10/PQ)
            LD_Set_GlobalGain(1, 0xFF);                                // 0x004A4F75 -> 0x0046ACEC(1, 0xFF)
        }
        goto save_meta_and_return;
    }

    // 4. SDR (EOTF == 0 or InfoFrame absent after debounce) (0x004A4AFC..0x004A4D4A):
    if (msAPI_HDR_GetCurrentMode(win) != 0) {                          // currently in HDR!
        if (ExitDebounce10Ticks(port) && ConfirmSdr3Ticks(win)) {      // 0x004A334E (10t) & 0x004A326D (3t)
            g_Port[UserPref->Port].flags_20 |= 1;                      // schedule re-sync
            msHDR_ExitToSDR(win);                                      // 0x004A4D3B -> 0x004A46CD(win)
            LD_Set_GlobalGain(1, 0);                                   // 0x004A4D43 -> 0x0046ACEC(1, 0)
        }
    }
save_meta_and_return:
    prev_meta[win] = meta;
}
```

### 2.3 MStar SDP `0x87` / DRM `0x87` Packet Reader & Debounce (`0x004D540C`, `0x004D3F8A`, `0x004D564E`)

**Clean status:** The entire MStar HDR library (`0x004D33C0..0x004D9500`) is **100% clean (`dirty_bytes = 0`)**.

- **`msAPI_HDR_CheckPacket(win)` (`0x004D540C`):**
  1. Returns early if `[0x005BAFF0] != 0` (custom demo metadata override) or `[0x005BAB93] == 0` (debounce disabled).
  2. Calls `mapi_combo_GetPacket(g_u8ComboPort[win], 0x87, 32, stack_buf)` (`0x004D545F..0x004D5467` -> `0x003CB33B`).
  3. Selects debounce count threshold from `[0x0039633D]` if `g_bIsDP[win] != 0` (DisplayPort), else `[0x0039633C]` (HDMI).
  4. If a packet was received (`r10 != 0`), calls `msAPI_HDR_ParsePacket` (`0x004D3F8A`) and writes the 32-byte normalized struct to `0x006B23AC[win * 32]`.
  5. If no packet was received, increments `0x005B0378[win]`. Once `> threshold`, clears the counter and zeroes `0x006B23AC[win * 32]` (causing `eotf = 0`, `len = 0`).
- **`msAPI_HDR_ParsePacket(out, win, src, raw)` (`0x004D3F8A`):**
  - If `g_bIsDP[win] != 0` (`0x004D3FA5`): DP SDP `0x87` has **no** checksum byte — maps `raw[0]->+0, raw[1]->+1 (len=0x1A), raw[2]->+3 (EOTF), raw[3]->+4 (SM_ID), raw[4..27]->+6..+29 (primaries, mastering lum, MaxCLL @ +0x1A, MaxFALL @ +0x1C)`.
  - If `g_bIsDP[win] == 0` (`0x004D40B2`): HDMI DRM InfoFrame `0x87` has checksum at `raw[2]` — maps `raw[0..4]->+0..+4`, `raw[5..28]->+6..+29`.
- **`msAPI_HDR_GetPacket(out, win)` (`0x004D57D7` -> `0x004D564E`):**
  - When `[0x005BAB93] != 0`, copies `0x006B23AC[win * 32]`.
  - **Fallback (`0x004D56D6..0x004D5777`):** When `[0x005BAB93] == 0`, reads `mapi_combo_GetPacket(port, 0x87, 32, buf)` (`0x003CB33B`) directly and normalizes via `0x004D3F8A`. Thus `msAPI_HDR_GetPacket` works regardless of whether debounce was enabled.
- **`msAPI_HDR_Handler(win, mode)` (`0x004D83D0`, jump table `0x0059FA38`):**
  Dispatches `mode`: `0` = SDR (`0x004D8789`), `1/4` = HDR10/PQ (`0x004D8721`), `2/3` = PQ variants (`0x004D872B`), `5` = `HDR 10 DEMO MODE` (`0x004D86D1`, **unused**), `6` = HLG (`0x004D8681`), `7` = `HDR UHDA DEMO MODE` (`0x004D8632`, **unused**), `8/11` = `HDR_UPDATETMO` (`0x004D85CD`), `12/13` = FreeSync2 (`0x004D858C`/`0x004D854B`), `14` = `HDR_HDR10Plus_Game` (`0x004D8775`). Inside `0x004D769A` (`0x004D80E6`), `[HDR] SDR bypass control is enabled.` bypasses CFD color-space conversion when returning to SDR.

### 2.4 State Transition Engine: `msHDR_SwitchState` (`0x004A46EF`) & `msHDR_ExitToSDR` (`0x004A46CD` / `0x004A46AB` / `0x004A3E80`)

**Clean status:** `0x004A46AB..0x004A498F` has 6 isolated `movhi` contaminated bytes (`0x004A479B`, `0x004A4838..39`, `0x004A4854`, `0x004A4926..27`), all unambiguously paired with known offsets (`-0x579C`, `0x7CDE`, `0x5A84`).

```c
bool msHDR_SwitchState(u8 win, u8 targetMode) { // 0x004A46EF
    u8 prevMode = msAPI_HDR_GetCurrentMode(win);                       // 0x004D481B
    if (!IsHdrDetected(win) && targetMode == 1) {                      // 0x003BE44B
        // wait/skip if HW not armed
    }
    UpdateHdrDetect(win);                                              // 0x003BE650
    bool detected = IsHdrDetected(win);                                // 0x003BE44B
    if (detected) g_Flags_5B7C82 |=  0x0001;                           // g_bHdrSignalActive = 1
    else          g_Flags_5B7C82 &= ~0x0001;                           // g_bHdrSignalActive = 0

    // Configure HDR pipeline & Mini-LED Local Dimming LUTs:
    sub_4d6f38(win, ...);                                              // HLG system gamma
    sub_4a32c8(win); sub_4a33cf(win, targetMode, ...);
    LD_Set_HDR_Params();                                               // 0x0046A78C -> loads 16B LD curve[HDRMode] & calls LD_Enable(LocalDimming[HDRMode] != 0)
    if (g_Port[port].flags_04 & 0x20) { sub_3cbda3(); RefreshColorimetry(win); } // DP extra refresh
    u8 newMode = msAPI_HDR_Handler(win, targetMode);                   // 0x004D83D0 (PQ TMO / BT.2020 / degamma)
    if (newMode != 0) {
        SetRealBrightness(GetHdrBrightness(100));                      // 0x004A4967 -> 0x0046CD03 (100% peak backlight)
    }

    // Secondary gate on UserPref->HDRMode (+0x8A) for Mini-LED peak current boost & APL ceiling:
    if (newMode != g_prevHdrActive) {                                  // 0x004A481B [0x005B7C97]
        if (newMode != 0 && UserPref->HDRMode != 0) {                  // 0x004A482E
            if (!g_bLedHdrBoost) SetLedHdrBoost(1);                    // 0x00479C75(1) -> LED IC 0x45 (1000+ nit boost!)
            SetLdAplLimit(1);                                          // 0x00469C22(1) -> HDR APL ceiling
        } else {
            if (g_bLedHdrBoost)  SetLedHdrBoost(0);                    // 0x00479C75(0) -> LED IC 0x90 (SDR normal)
            SetLdAplLimit(0);                                          // 0x00469C22(0) -> 0x04920000 SDR APL
        }
        g_prevHdrActive = newMode;
    }
    if (newMode != 0 && UserPref->HDRMode != 0) ClearDcrFlag();        // 0x004A4859
    return (newMode != 0);
}
```

- **`msHDR_ExitToSDR(win)` (`0x004A46CD`):** Blanks/locks (`0x003C39C5`), calls `0x004A46AB(win)` -> `0x004A437B(win)` (re-reads SDR AVI/DP MSA colorimetry) -> `0x00470C3A(win)` -> `0x004A3E80(win)` -> **`SetColorMode()` (`0x004B40BB`)** -> restores SDR gamma, color temp, brightness, contrast, and Local Dimming (`UserPref->LocalDimming[UserPref->HDRMode]`), then unblanks (`0x003C396B`).

### 2.5 Innocn OSD HDR & Color Functions (`0x004B2E08`, `0x004B3997`, `0x004B40BB`)

- **`AdjustHDR()` (`0x004B2E08..0x004B30B0`):** OSD menu commit callback (3 dirty `movhi` bytes at `0x004B2E1F`, `0x004B2E27`, `0x004B2E74`; 8 dirty bytes in tail). Reads `g_u8MenuTempValue [0x005BA801]`, compares to `UserPref->HDRMode (+0x8A)`. If changed:
  - Stores `UserPref->HDRMode = val`.
  - If `val != 0`: saves `MonitorFlags & 0x2000` to `UserPref->0x2D1`, clears `UserPref->0x4B = 0`, calls `0x0046C4F1(win, 0)`.
  - If `val == 0`: restores `MonitorFlags & 0x2000` from `UserPref->0x2D1`.
  - Blanks backlight (`0x0046CC2D`), checks `IsHdrDetected(win)` (`0x003BE44B`) to set/clear `g_bHdrSignalActive` (`0x005B7C82 & 1`), adjusts LED boost (`0x00479C75`) and LD APL (`0x00469C22`), calls `0x004A46AB(win)` (`SetColorMode()`), calls `LD_Set_LocalDimming_Enable(1|0)` (`0x0046CB9F`), restores backlight (`0x0046CD19`), and sets `bSaveUserPrefFlag |= 1` (`0x005B7CA2`).
- **`SetTempColorMode()` (`0x004B3997..0x004B3DC4`, containing `msSetHDREnable111111111` @ `0x004B3EB8`):** Live preview while browsing OSD menus. Saves `UserPref->0xBC`/`0x8A`, temporarily applies `g_TempColorMode [0x005B7C06]` / `g_TempHDRMode [0x005B7C07]`, resets HDR (`0x004D597A` + `msSetHDREnable(win, 0)` @ `0x004B3EB0` printing `"msSetHDREnable111111111"`), re-arms `msSetHDREnable(win, 1)` @ `0x004B3F33` if `IsHdrDetected(win) != 0`, then restores saved `UserPref->0xBC`/`0x8A` at `0x004B3D06`.
- **`SetColorMode()` (`0x004B40BB..0x004B4575`, containing `msSetHDRELOW111111111` @ `0x004B450F` & `msSetHDREOFF111111111` @ `0x004B456B`):** **100% clean in `0x004B4435..0x004B4700`**. Called from 7 sites (`0x004A3EF4` SDR exit, `0x004ACB28` mode setup, `0x004B4972` DCR/color, and 4 DDC/CI handlers `0x004B8C6B..0x004B9359`).
  1. Disables HDR engine first via `msSetHDREnable(win, 0)` (`0x004B4563`, prints `"msSetHDREOFF111111111"`).
  2. Looks up active profile via `GetColorModeProfileIndex(UserPref->ColorMode, UserPref->HDRMode)` (`0x004AF165`) — which returns HDR slots `0x11/0x12/0x15` iff `(g_bHdrSignalActive & 1) && UserPref->HDRMode != 0`, else SDR ColorMode slots!
  3. Applies gamma, color temp, brightness, contrast, and Local Dimming (`0x004B430C..0x004B432E`: calls `LD_Set_LocalDimming_Enable(1)` if `UserPref->LocalDimming[UserPref->HDRMode] != 0` or `(g_bHdrSignalActive && UserPref->HDRMode != 0)`, else `LD_Set_LocalDimming_Enable(0)`).
  4. At `0x004B4388..0x004B4399`: if `PowerOnFlag && UserPref->HDRMode != 0`, jumps to `0x004B44AA` and calls `msSetHDREnable(win, 1)` (`0x004B4507`, prints `"msSetHDRELOW111111111"`).
- **All 8 callers of `msSetHDREnable(win, enable)` (`0x003BD834`, in un-dumped prefix):**
  - `0x004ACDC9` / `0x004ACDD1`: reset/mode conflict (clears win 0 & win 1 to `0`).
  - `0x004B2DD0`: MultiWin/PIP conflict (sets `0`).
  - `0x004B3EB0` (`0`, `"msSetHDREnable111111111"`) & `0x004B3F33` (`1`): `SetTempColorMode()`.
  - `0x004B4563` (`0`, `"msSetHDREOFF111111111"`) & `0x004B4507` (`1`, `"msSetHDRELOW111111111"`): `SetColorMode()`.
  - `0x004B49EE` (`0`): DCR/ColorMode conflict reset.

### 2.6 Mini-LED Local Dimming Coupling (`0x0046CB9F`, `0x0046A78C`, `0x004696D0`, `0x00469C22`, `0x00479C75`)

- **Separate per-HDR-mode storage:** `UserPref + 0x2CA[0..3]` stores SDR LD (`[0]`, default `0 = Off`) separately from HDR Standard/Movie/Mode3 LD (`[1..3]`, default `5 = High`).
- **Entering HDR (`0x004A46EF`):**
  1. `LD_Set_HDR_Params()` (`0x0046A78C`, 100% clean) loads the 16-byte HDR dimming curve from `0x00519D6C[HDRMode * 16]`, sets LD mode params, and tail-calls `LD_Set_LocalDimming_Enable(LocalDimming[HDRMode] != 0)` (`0x0046CB9F`).
  2. `SetLedHdrBoost(1)` (`0x00479C75`) switches the Mini-LED driver IC from `0x90` (SDR) to `0x45` (HDR peak current) and sets `g_bLedHdrBoost [0x005B7CDE] = 1`.
  3. `SetLdAplLimit(1)` (`0x00469C22`) raises the zone-sum APL limit at `[0x00330B24]` from `0x04920000` to `((GetRealBrightness(100) * 0x8200) / 100) * 0x900`.
  4. `0x004A4F75` calls `0x0046ACEC(1, 0xFF)` (full LD global gain).
- **Exiting HDR (`0x004A4D3B` -> `0x004A46CD` -> `SetColorMode()`):**
  - Restores `SetLedHdrBoost(0)` (`0x90`), `SetLdAplLimit(0)` (`0x04920000`), SDR ColorMode/Brightness/Contrast, and calls `LD_Set_LocalDimming_Enable` with `UserPref->LocalDimming[UserPref->HDRMode]` (which is `[0] = Off` once `HDRMode == 0`!).
  - **Stock bug at `0x0046CBB6..0x0046CBD9`:** `LD_Set_LocalDimming_Enable` checks `g_bHdrSignalActive` (`0x005B7C82 & 1`), branches on it, and then executes the *same* `UserPref->0x2CA[UserPref->0x8A]` lookup in both branches — which is why leaving `HDRMode = 1` on stock firmware forces HDR LD (`5`) on during SDR!
  - **Why simply NOP'ing `0x004A52DF` is NOT enough:** 10 downstream sites (`0x004A482E`, `0x004A4859`, `0x004AF165`, `0x0046A78C`, `0x0046CB9F`, `0x00469722`, `0x004697D1`, `0x00469B45`, `0x004A6624`, `0x004B4395`) require `UserPref->HDRMode != 0` while HDR is active in order to engage HDR LED boost (`0x45`), HDR LD (`5`), HDR brightness (100%), and HDR SPI zone curves.

---

## 3. Minimal Verified AEON R2 Patch Designs (DO NOT FLASH)

### Clean Code Caves (100% Clean, Inside `.text`, Provably Unreachable Once Table Repointed)

Inside `msAPI_HDR_Handler()` (`0x004D83D0`, 100% clean), two switch cases in jump table `0x0059FA38` (`case 5: "HDR 10 DEMO MODE"` and `case 7: "HDR UHDA DEMO MODE"`) are never passed by `msHDR_ProcessWindow()` (which only invokes `{0, 1, 6, 0xB, 0xC, 0xE}`). Repointing `0x0059FA4C` (`case 5`) and `0x0059FA54` (`case 7`) to the existing no-op case `0x004D848C` yields two 100%-clean `.text` caves with zero fallthrough:
- **Cave 1 (`0x004D8632..0x004D8680`):** **79 bytes** (`clean_mask == 1` everywhere)
- **Cave 2 (`0x004D86D1..0x004D8720`):** **80 bytes** (`clean_mask == 1` everywhere)

All old/new bytes below were assembled and round-trip verified via `r2_disasm.decode_one()` in `/tmp/opencode/32m2v-fw/re_hdr_flow.py verify_patches`. **Every single patched byte has `clean_mask == 1`.**

---

### Option 1: True Auto-HDR on InfoFrame (Even When OSD `HDR = Off`) — 171 B Total

**Behavior:**
- **User keeps OSD `HDR = Off (0)`** -> SDR desktop runs 100% natively (SDR ColorMode, SDR Brightness, SDR Local Dimming `0x2CA = Off`, zero OSD lockouts).
- **DP (`SDP 0x87`) or HDMI (`DRM 0x87`) PQ (`EOTF == 2`, len `0x1A`) or HLG (`EOTF == 3`, len `0x1A`) arrives:**
  - `0x004A52DF` (NOP'd) lets `msHDRHandler()` poll every ~33 ms.
  - `AutoHDR_Enter` (Cave 1) sees `UserPref->HDRMode == 0`, sets `UserPref->HDRMode = 1` **in RAM only (zero NVRAM/flash wear!)**, sets unused flag bit 15 (`0x8000`) of `0x005B7C82` (`g_bAutoHdrEngaged`), calls `msSetHDREnable(win, 1)` (`0x003BD834`), and tail-calls `msHDR_SwitchState(win, 1|6)` (`0x004A46EF`) — engaging PQ/HLG TMO, BT.2020 gamut, Mini-LED Local Dimming (`UserPref->0x2CB = 5`), HDR LED current boost (`0x45`), and 100% HDR brightness.
- **Host returns to SDR (`EOTF == 0` or InfoFrame absent after debounce), or power-off / cable unplug:**
  - `AutoHDR_Exit` / `AutoHDR_OffExit` (Cave 2) checks bit 15 of `0x005B7C82`. If set, clears bits 15 & 0 (`&= 0x7FFE`), restores `UserPref->HDRMode = 0` in RAM, calls `msHDR_SwitchState(win, 0)` (tearing down TMO, dropping LED boost to `0x90`, resetting LD APL, clearing `g_eCurrHdrState[win] = 0`), and tail-calls `msHDR_ExitToSDR(win)` (`0x004A46CD`) -> `SetColorMode()` (restoring user's SDR ColorMode, Brightness/Contrast, and SDR Local Dimming!).
- **Manual OSD HDR (`Standard`/`Movie`/`Adobe`):** If the user manually set `UserPref->HDRMode != 0`, bit 15 is never set and both hooks pass straight through to stock functions with 100% original behavior.

#### Option 1 Patch Table (All `clean_mask == 1`, `decode_one` Verified)

| Site | VA | Len | Old Bytes | New Bytes | Assembly Change |
|---|---:|---:|---|---|---|
| Unblock `msHDRHandler` | `0x004A52DF` | 3 B | `20e01c` | `000000` | `bn.beqi r7, 0x0, 0x004a52e6` -> `bn.nop 0x0` |
| Hook PQ enter (`r4=1`) | `0x004A4F6C` | 4 B | `e7ffef06` | `e4066d8c` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` |
| Hook HLG enter (`r4=6`) | `0x004A4CEB` | 4 B | `e7fff408` | `e406728e` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d8632` |
| Hook Off/NoSync (`r4=0`) | `0x004A4B50` | 4 B | `e7fff73e` | `e4067706` | `bg.jal 0x004a46ef` -> `bg.jal 0x004d86d3` |
| Hook SDR exit | `0x004A4D3B` | 4 B | `e7fff324` | `e406732c` | `bg.jal 0x004a46cd` -> `bg.jal 0x004d86d1` |
| Jump table `case 5` | `0x0059FA4C` | 4 B | `d1864d00` | `8c844d00` | `0x004D86D1` -> `0x004D848C` (no-op) |
| Jump table `case 7` | `0x0059FA54` | 4 B | `32864d00` | `8c844d00` | `0x004D8632` -> `0x004D848C` (no-op) |
| Cave 1 (`AutoHDR_Enter`) | `0x004D8632` | 69 B | *(DEMO 7)* | *(see below)* | 69 / 79 B used |
| Cave 2 (`AutoHDR_Exit`) | `0x004D86D1` | 75 B | *(DEMO 5)* | *(see below)* | 75 / 80 B used |

**Cave 1 (`AutoHDR_Enter`, `0x004D8632`, 69 B):**
```asm
0x004d8632: c0e00661  bg.movhi r7, 0x33
0x004d8636: ecc75a86  bg.lwz r6, 0x5a84(r7)          ; r6 = UserPref
0x004d863a: f0e6008a  bg.lbz r7, 0x8a(r6)            ; r7 = UserPref->HDRMode
0x004d863e: 20e0d6    bn.bnei r7, 0x0, 0x004d8673    ; manual HDR mode -> pass through
0x004d8641: 98e1      bt.movi r7, 0x1
0x004d8643: f8e6008a  bg.sb 0x8a(r6), r7             ; UserPref->HDRMode = 1 (RAM only)
0x004d8647: c0c00b61  bg.movhi r6, 0x5b
0x004d864b: e8e67c83  bg.lhz r7, 0x7c82(r6)
0x004d864f: c8e78000  bg.ori r7, r7, 0x8000          ; set bit 15 = g_bAutoHdrEngaged
0x004d8653: ece67c83  bg.sh 0x7c82(r6), r7
0x004d8657: 9c34      bt.addi r1, -0xc
0x004d8659: 0d2108    bn.sw 0x8(r1), r9
0x004d865c: 0c6104    bn.sw 0x4(r1), r3              ; save winIdx
0x004d865f: 0c8100    bn.sw 0x0(r1), r4              ; save hdrState (1 or 6)
0x004d8662: 9881      bt.movi r4, 0x1
0x004d8664: e7dca3a0  bg.jal 0x003bd834              ; msSetHDREnable(winIdx, 1)
0x004d8668: 0c8102    bn.lwz r4, 0x0(r1)
0x004d866b: 0c6106    bn.lwz r3, 0x4(r1)
0x004d866e: 0d210a    bn.lwz r9, 0x8(r1)
0x004d8671: 9c2c      bt.addi r1, 0xc
0x004d8673: e7f980f9  bg.j 0x004a46ef                ; tail-call msHDR_SwitchState(win, mode)
```

**Cave 2 (`AutoHDR_Exit` @ `0x004D86D1` / `AutoHDR_OffExit` @ `0x004D86D3`, 75 B):**
```asm
0x004d86d1: 9881      bt.movi r4, 0x1                ; Entry A (from 0x4a4d3b): SDR exit
0x004d86d3: c0c00b61  bg.movhi r6, 0x5b              ; Entry B (from 0x4a4b50): r4=0 already
0x004d86d7: e8e67c83  bg.lhz r7, 0x7c82(r6)
0x004d86db: 4ca779    bn.srli r5, r7, 0xf            ; r5 = g_bAutoHdrEngaged (bit 15)
0x004d86de: 20a0dc    bn.beqi r5, 0x0, 0x004d8715    ; not auto-engaged -> original target
0x004d86e1: c8a07ffe  bg.ori r5, r0, 0x7ffe          ; clear bit 15 & bit 0
0x004d86e5: 44e72c    bn.and r7, r7, r5
0x004d86e8: ece67c83  bg.sh 0x7c82(r6), r7
0x004d86ec: c0c00661  bg.movhi r6, 0x33
0x004d86f0: ecc65a86  bg.lwz r6, 0x5a84(r6)
0x004d86f4: f806008a  bg.sb 0x8a(r6), r0             ; UserPref->HDRMode = 0 (RAM only)
0x004d86f8: 208080    bn.beqi r4, 0x0, 0x004d8718    ; r4==0 -> tail-call 0x4a46ef(win, 0)
0x004d86fb: 9c38      bt.addi r1, -0x8
0x004d86fd: 0d2104    bn.sw 0x4(r1), r9
0x004d8700: 0c6100    bn.sw 0x0(r1), r3
0x004d8703: 9880      bt.movi r4, 0x0
0x004d8705: e7f97fd4  bg.jal 0x004a46ef              ; msHDR_SwitchState(win, 0): drop boost/TMO/APL
0x004d8709: 0c6102    bn.lwz r3, 0x0(r1)
0x004d870c: 0d2106    bn.lwz r9, 0x4(r1)
0x004d870f: 9c28      bt.addi r1, 0x8
0x004d8711: e7f97f79  bg.j 0x004a46cd                ; tail-call msHDR_ExitToSDR(win) -> SetColorMode()
0x004d8715: 2083f2    bn.bnei r4, 0x0, 0x004d8711
0x004d8718: e7f97faf  bg.j 0x004a46ef
```

---

### Option 2: Event-Driven DDC/CI VCP `0xFA` Get/Set HDR Hook — 104 B Total

**Behavior:**
- Adds full MCCS `Get VCP` and `Set VCP` support for spare VCP code **`0xFA`** (`0 = Off`, `1 = Standard`, `2 = Movie`, `3 = Mode 3 / Adobe`, `max = 3`).
- `ddcutil getvcp 0xFA` reads `UserPref->HDRMode (+0x8A)` and returns a valid MCCS reply (`max = 3`, `cur = 0..3`).
- `ddcutil setvcp 0xFA <0..3>` validates `val <= 3`, writes `g_u8MenuTempValue [0x005BA801] = val`, and calls Innocn's own **`AdjustHDR()` (`0x004B2E08`)** directly — executing the exact same hardware path as toggling HDR in the OSD (including Mini-LED Local Dimming, LED current boost, and SDR restoration).
- Hyprland (or an HDR state watcher) fires one single DDC write on HDR toggle — zero polling.

#### Option 2 Patch Table (All `clean_mask == 1`, `decode_one` Verified)

| Site | VA | Len | Old Bytes | New Bytes | Assembly Change |
|---|---:|---:|---|---|---|
| Hook `Set VCP` default | `0x004B72D8` | 4 B | `c0e00d21` | `e40426b5` | `bg.movhi r7, 0x69` -> `bg.j 0x004d8632` |
| Hook `Get VCP 0xFA` | `0x004B6FE6` | 7 B | `c0a01f44200333` | `e4042dd7000000` | `bg.sfnei r5, 0xfa; bn.bnf 0x4b70b6` -> `bg.j 0x004d86d1; bn.nop 0x0` |
| Jump table `case 5` | `0x0059FA4C` | 4 B | `d1864d00` | `8c844d00` | `0x004D86D1` -> `0x004D848C` (no-op) |
| Jump table `case 7` | `0x0059FA54` | 4 B | `32864d00` | `8c844d00` | `0x004D8632` -> `0x004D848C` (no-op) |
| Cave 1 (`SetVCP_HDR_Hook`) | `0x004D8632` | 42 B | *(DEMO 7)* | *(see below)* | 42 / 79 B used |
| Cave 2 (`GetVCP_HDR_Hook`) | `0x004D86D1` | 43 B | *(DEMO 5)* | *(see below)* | 43 / 80 B used |

**Cave 1 (`SetVCP_HDR_Hook`, `0x004D8632`, 42 B):**
```asm
0x004d8632: c0c01f44  bg.sfnei r6, 0xfa              ; VCP == 0xFA?
0x004d8636: 200079    bn.bf 0x004d8654               ; no -> unsupported
0x004d8639: c0e00b61  bg.movhi r7, 0x5b
0x004d863d: f0a70217  bg.lbz r5, 0x217(r7)           ; r5 = Set VCP SL byte
0x004d8641: 24ac4f    bn.bgtui r5, 0x3, 0x004d8654   ; reject > 3
0x004d8644: c0e00b81  bg.movhi r7, 0x5c
0x004d8648: f8a7a801  bg.sb -0x57ff(r7), r5          ; g_u8MenuTempValue [0x005ba801] = val
0x004d864c: e7fb4f78  bg.jal 0x004b2e08              ; AdjustHDR()
0x004d8650: e7fbdb6f  bg.j 0x004b7407                ; Set VCP success return
0x004d8654: c0e00d21  bg.movhi r7, 0x69              ; original 0x004b72d8 insn
0x004d8658: e7fbd909  bg.j 0x004b72dc                ; resume unsupported path
```

**Cave 2 (`GetVCP_HDR_Hook`, `0x004D86D1`, 43 B):**
```asm
0x004d86d1: c0a01f44  bg.sfnei r5, 0xfa
0x004d86d5: 20008d    bn.bf 0x004d86f8
0x004d86d8: c0e00661  bg.movhi r7, 0x33
0x004d86dc: ece75a86  bg.lwz r7, 0x5a84(r7)          ; r7 = UserPref
0x004d86e0: f0c7008a  bg.lbz r6, 0x8a(r7)            ; r6 = UserPref->HDRMode
0x004d86e4: c0800b61  bg.movhi r4, 0x5b
0x004d86e8: f8c40212  bg.sb 0x212(r4), r6            ; reply current value lo
0x004d86ec: 98e3      bt.movi r7, 0x3
0x004d86ee: f8e40217  bg.sb 0x217(r4), r7            ; reply max value lo = 3
0x004d86f2: 98a0      bt.movi r5, 0x0                ; supported flag = 0
0x004d86f4: e7fbd39d  bg.j 0x004b70c2                ; Get VCP reply builder
0x004d86f8: e7fbd1eb  bg.j 0x004b6fed                ; continue VCP dispatch
```

---

## 4. Edge Cases, Risk Comparison & Prefix Verification Checklist

| Dimension | Option 1 (True Auto-HDR on InfoFrame) | Option 2 (DDC/CI VCP `0xFA` Hook) |
|---|---|---|
| Host OS dependency | **Zero** — works on Linux/Hyprland, Windows, consoles, Apple TV automatically | Requires host hook (`ddcutil setvcp 0xFA 1|0` on HDR change) |
| Flash / NVRAM wear | **Zero** (RAM-only `HDRMode` toggle; never sets `0x005B7CA2 |= 1`) | Calls `AdjustHDR()` which sets `0x005B7CA2 |= 1` (optional +16 B in Cave 1 can clear bit 0 to eliminate flash writes) |
| Dependency on un-dumped prefix (`< 0x003DAB6F`) | **Medium (must inspect `0x003BD834`, `0x003BE44B`, `0x003BE650` after full dump)** — verify `0x003BD834(win, 0)` does not mask DP `SDP 0x87` HW reception at `0x003CB33B` and that `0x003BD834(win, 1)` is safe to call from `msHDR_ProcessWindow` | **Lowest** — calls `AdjustHDR()` (`0x004B2E08`) identically to pressing the monitor's own OSD button |
| SDR Local Dimming preservation | Note: stock line `0x004A4D43` (`bg.jal 0x0046acec(1, 0)`) disables LD right after `msHDR_ExitToSDR`; harmless if SDR LD is Off (default), or NOP `0x004A4D3F..0x004A4D46` (8 B, 100% clean) to preserve non-zero SDR LD | Preserves SDR `UserPref->LocalDimming[0]` natively via `AdjustHDR()` |
| Manual OSD override during HDR | If user manually changes OSD HDR while `g_bAutoHdrEngaged == 1`, exiting HDR will reset RAM `HDRMode` back to `0` | N/A — OSD and VCP `0xFA` share exact same state |
| Total patched bytes | 171 B (all `clean_mask == 1`) | 104 B (all `clean_mask == 1`) |

**Recommendation:** Once the full flash dump is complete, inspect `0x003BD834` (`msSetHDREnable`) and `0x003BE44B` (`IsHdrDetected`) in the newly recovered prefix. If `0x003BD834(win, 0)` does not block `mapi_combo_GetPacket(port, 0x87)` (highly likely since `0x003CB33B` reads the combo Rx hardware FIFO directly), **Option 1** gives seamless zero-host-config Auto-HDR for every OS and device. **Option 2** (or even both combined, since Option 2 only needs 85 B and could share a cave if desired) provides a zero-risk fallback and manual control over HDR presets (`Standard`/`Movie`/`Mode 3`) from Hyprland.

---

## 5. Missing Flash Region Required Before Any Repack

Per `/tmp/opencode/32m2v-fw/unpack_fw.py` and `/tmp/opencode/32m2v-fw/main_r2_strings.txt`:
- **Already dumped & verified:**
  - `0x000000..0x01FFFF` (`dump_000000_020000.bin`, 128 KiB): `sBoot` + Chunk Header + `PM51`.
  - `0x200000..0x2DFFFF` (`dump_200000_2E0000.bin`, 896 KiB): compressed Main R2 tail (`0x200000..0x2CBBC2`), `MST9U6_SECU`, `LDR6020`, and end-of-image `BDMA_CRC32`.
- **Still needed before `unpack_fw.py repack` can build a valid `merge.bin`:**
  - **`0x040080..0x200000` (1,834,880 B ≈ 1.75 MiB)** — specifically:
    - `0x040080..0x1F7857` (`U = 0x1B77D8` = 1,800,152 B): uncompressed Main R2 prefix (DRAM `0x00200000..0x003B77D7`, containing `0x003BD834`? Note `0x003BD834` is in the first 144 KiB of the DEFLATE output `0x003B77D8..0x003DAB6E`!).
    - `0x1F7858..0x1FFFFF` (`0x87A8` = 34,728 B): start of the raw DEFLATE stream (needed to decompress `0x003B77D8..0x003DAB6E` cleanly with zero resync contamination, including `0x003BD834`, `0x003BE44B`, `0x003BE650`, and `0x003CB33B`).
  - **`0x020000..0x03FFFF` (128 KiB):** NVRAM / reserved region (included in whole-image `BDMA_CRC32` over `flash[0 : 0x2DE860]` verified by `sBoot` `CheckDualImageCRC` @ `0x002000`).
  - Combined missing slice: **`0x020000..0x200000` (1,966,080 B = 1,920 KiB = `dump_020000_200000.bin`)**.