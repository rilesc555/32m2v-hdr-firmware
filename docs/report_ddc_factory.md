# INNOCN 32M2V (MStar MST9U6) — DDC/CI, Factory Menu, HDR Zero-Flash & USB Update Reverse-Engineering Report

**Worker:** 3B (100% offline local analysis; no hardware / `/dev/i2c-*` touched)  
**Target Firmware:** `M320QAN02.9` / `FW/ M001` / Build `20260226` (Main R2 tail `main_r2_tail.bin`, VA `0x003DAB6F..0x005B03E0`, plus PM51 `dump_000000_020000.bin` `0x010080..0x01B75B`)  
**Verification Script:** `/tmp/opencode/32m2v-fw/re_ddc_factory.py`

---

## Executive Summary & Definitive Zero-Flash Verdict

### Can HDR or Auto-HDR be toggled directly with ZERO firmware flashing?

1. **Direct Runtime Toggle (VCP, Custom DDC/CI, or Factory Menu): NO.**
   - **`UserPrefHDR`** lives at **`UserPref + 0x8A`** (`[0x00335a84] + 0x8A`, RAM `0x0069EBDA`, valid values `0..3`: `0` = Off, `1..3` = HDR modes).
   - Across the entire 1.92 MB `monitor_ap` image, there are **only 8 instructions** that write `offset 0x8A` (`sb 0x8a(...)`), and **zero** of them are in any DDC/CI handler (`0x004b6ba6`, `0x004b9631`, `0x004b50bc`, `0x004ad8df`) or Factory Menu callback (`0x004a137c`, `0x004ba2b0..0x004ba53d`):
     - `0x004b2e3f`: `AdjustHDR` (`0x004b2e08`) — OSD Menu callback only (reads `g_u8MenuTempValue` at `0x005ba801`).
     - `0x004b39fe`, `0x004b3d06`: `TempMenu` preview save/restore (`0x005b7c07`).
     - `0x004a7da2`, `0x004a8494`, `0x004acdb7`, `0x004b2db8`, `0x004b49e1`: all unconditionally write `0` (reset / bounds-clamp / PIP-PBP disable).
   - **Check of `msSetHDREnable111111111` (`0x004b3eb8`), `msSetHDRELOW111111111` (`0x004b450f`), `msSetHDREOFF111111111` (`0x004b456b`):**
     - `0x004b3eb8` lives inside `0x004b3997` (`TempMenu` / ColorMode preview) and is **never** called from DDC/CI.
     - `0x004b450f` and `0x004b456b` live inside `0x004b40bb` (`SetColorMode`). `0x004b40bb` *is* called from DDC/CI in 4 places (`0x004b8c6b` & `0x004b8ce7` in `SET VCP 0xE1` DCR, `0x004b9009` in `SET VCP 0x22` SDR Picture Mode, and `0x004b9359` in `SET VCP 0x50` Standard Mode reset), **solely to reapply SDR color/DCR settings and enforce `msSetHDREnable(win, 0/1)` consistency** — it never modifies `UserPref[0x8a]` (`UserPrefHDR`) and cannot enable HDR when `UserPref[0x8a] == 0`.
   - **Check of `0xCC` MStar Calibration subcommand `0x3B` (`0x004adadc`):** Queries `0x004d481b` (`IsHDRSignal`) to configure scaler bypass registers for factory color calibration, not to toggle user HDR mode.
   - **Check of Virtual Keypad Injection:** No DDC/CI command injects OSD keypad presses (`0x004b50bc` `77 39 <bit>` is a stubbed delay helper calling `ForceDelay1ms` at `0x0047cd78`, not key injection).
   - **Check of Auto-HDR Flag:** There is **no** hidden Factory Menu toggle or DDC/CI flag that enables automatic HDR switching on HDR InfoFrame detection.

2. **Indirect Zero-Flash Workaround (DDC/CI Direct I2C EEPROM Write + Cold/Full Reboot): YES (With Caveats!)**
   - **Critical Discovery:** The custom DDC/CI command **`0xC0`** inside `0x004b9631` (**100% CLEAN** in `clean_mask`) exposes **unauthenticated read and factory-flag-gated raw write access to the monitor's I2C EEPROM (`0xA0`, addresses `0x0000..0x07FF`)**:
     - `UserPref` in RAM (`0x0069eb50`) maps **1:1** to EEPROM `0x0038..0x02D5` (`ADDR_BLOCK_2 = 0x38`, loaded by `ReadMonitorSetting` at `0x004a8aad`, 100% clean).
     - **EEPROM validation (`0x004a8a24`, 100% clean) checks ONLY two magic bytes (`EEPROM[0x0000] == 0x9A` and `EEPROM[0x33D2] == 0x97`) — there is NO checksum over `UserPref`!**
     - **`UserPrefHDR` is EEPROM byte `0x008A`** (bounds-checked `<= 3` at `0x004a848d`, 100% clean).
   - **Exact DDC/CI Packet Sequence to Read/Write `UserPrefHDR` in EEPROM (Zero-Flash):**
     - **Step 1 (Read current byte `0x008A` — no flag needed):**
       DDC/CI payload (after I2C `0x6E 0x51`): `[0x85, 0xC0, 0x09, 0x01, 0x00, 0x8A, <chk>]`
       Reply: `[0x83, 0xC1, 0x09, <cur_hdr_mode>]`
     - **Step 2 (Set RAM `FACTORY_MODE_FLAG`, `UserPref[0x38] |= 0x02`):**
       DDC/CI payload: `[0x83, 0xC0, 0x11, 0x03, <chk>]`
       Reply: `[0x83, 0xC1, 0x11, 0x01]`
     - **Step 3 (Write EEPROM byte `0x008A` = `0x00` Off / `0x01` HDR Standard / `0x02` HDR Movie / `0x03` HDR Design):**
       DDC/CI payload: `[0x86, 0xC0, 0x02, 0x01, 0x00, 0x8A, <mode>, <chk>]`
       Reply: `[0x83, 0xC1, 0x02, 0x01]`
     - **Step 4 (Clear RAM `FACTORY_MODE_FLAG`):**
       DDC/CI payload: `[0x83, 0xC0, 0x11, 0x00, <chk>]`
     - *(Note: `0x004b9e05` / `0x004b9f03` return `DDCBuffer[0]` with bit 7 set as the return value; verify on live hardware whether the DDC2Bi TX routine masks bit 7 or expects exact length.)*
   - **Why this is NOT an instant hot-toggle:** `ReadMonitorSetting` (`0x004a8aad`) is only called at **Main R2 boot** (`0x004a7711`). Writing `EEPROM[0x008A]` does **not** update RAM `UserPref[0x8a]` until Main R2 restarts (AC cycle or full PM51 deep-sleep wake where Main R2 re-initializes; soft `VCP 0xD6 = 5` / `1` saves only `UserPref[0x38..0x39]`, not `0x8A`, so `EEPROM[0x008A]` survives DC-off and takes effect if DC-off puts Main R2 through PM51 reset). Also note that `0xC0 0x02` writes to physical EEPROM (limited write endurance, typically 100k–1M cycles).
   - **Bottom Line:** For an **instant, clean, runtime HDR / Auto-HDR toggle**, **firmware flashing is required** (e.g., adding a VCP handler or enabling automatic HDR InfoFrame switching in Main R2).

---

## 1. Factory Menu & Keypad Combos

### 1.1 Physical Button Bitmask (`u16KeypadStatus` @ RIU `0x5F80`)

Main R2 reads `u16KeypadStatus` via `0x003c91d8(0x5f80)` inside `Key_ScanKeypad` (`0x004aec59..0x004af165`, 31/1292 dirty bytes — all contaminated bytes are high-half `movhi` loads to `0x5c0000`/`0x5b0000`; every immediate compare bitmask is 100% clean!). PM51 (`dump_000000_020000.bin` @ `0x195B0`) reads active-low keys, inverts with `(key ^ 0x7F) & 0x7F`, and stores the active-high 7-bit mask to XDATA `0x5F80`.

Cross-referencing `Key_ScanKeypad` (`0x004aeda2..0x004aefb9`), repeat-inhibit logic, MStar's `Keypad.h` enum, and the OSD button hint X-coordinates in `0x00491c90` (`0x00491d56..0x00491df5`, unrotated horizontal bottom-bezel bar):

| `u16KeypadStatus` Bit | Hex Mask | `g_u8KeyCode` (`0x005ba936`) | Repeats? | OSD Hint X (`0x00491c90`) | Physical Button (Left -> Right on 32M2V Bezel) |
|---|---|---|---|---|---|
| Bit 1 | `0x02` | `2` (`KEY_MENU`) | No (`-> 8`) | `0x19` (25, 1st) | **Button 1 (Leftmost): Menu / OK** (Icon 0) |
| Bit 3 | `0x08` | `1` (`KEY_MINUS`) | Yes | `0x1E` (30, 2nd) | **Button 2: Down / Left / Minus (`-`)** (Icon 1) |
| Bit 2 | `0x04` | `0` (`KEY_PLUS`) | Yes | `0x23` (35, 3rd) | **Button 3: Up / Right / Plus (`+`)** (Icon 2) |
| Bit 4 | `0x10` | `3` (`KEY_EXIT`) | No (`-> 8`) | `0x28` (40, 4th) | **Button 4: Exit / Back / Input** (Icon 5) |
| Bit 0 | `0x01` | `4` (`KEY_POWER`) | No (`-> 8`) | *(none)* | **Button 5 (Rightmost): Power** |
| Bit 5 | `0x20` | `5` (`KEY_LEFT`) | Yes | *(unused)* | *(Not populated on 5-key 32M2V bezel)* |
| Bit 6 | `0x40` | `6` (`KEY_RIGHT`) | Yes | *(unused)* | *(Not populated on 5-key 32M2V bezel)* |
| — | `0x00` | `9` (`KEY_NOTHING`) | — | — | No key pressed (`8` = held/repeat-inhibited) |

### 1.2 Exact Factory Mode & Factory Menu Entry Sequences

The firmware implements **four** distinct ways to set `FACTORY_MODE_FLAG` (`UserPref[0x38]` bit 1 = `0x02`, and/or bit 2 = `0x04`) and open the Factory Menu (`g_u8MenuPageIndex = 0xC1`):

1. **Runtime Button Hold Combo (Opens Factory Menu `0xC1` Directly — Verified at `0x004aee06`, `0x004aee8e`, `0x00499ef7`, `0x0049a04c`):**
   - **Preconditions:**
     1. Set **Audio Volume = 60 (`0x3C`)** (`UserPref[0x75] == 0x3C`) via the OSD Audio menu. *(Note: DDC/CI `SET VCP 0x62` is blocked on Page 0 by `0x004b9834 -> 0x004b98f8`, so set Volume via OSD!)*
     2. Close all OSD menus so the monitor is on **RootMenu** (`g_u8MenuPageIndex == 7`, verified at `0x00496664`).
     3. Active valid video signal present (`(mode[0x20] & 2) != 0` and `(mode[0x24] & 0x20) == 0`) and OSD unlocked (`0x004aec3b() != 0`).
   - **Action:** **Press and HOLD Button 2 (`Down / -`, mask `0x08`) for 3 seconds.**
     - `0x004aee15` checks `UserPref[0x75] == 0x3C`, `0x004aee9a` checks `g_u8MenuPageIndex == 7`, and `0x004aeee1..0x004aeeef` sets `[0x006aef28] |= 0x00080000` and countdown `[0x005b7c8d] = 3` (seconds).
     - After 3 seconds, `OsdTimeoutHandler` (`0x00499ef7 -> 0x0049a04c`, prints `"SET_FACTORY_MODE_FLAG"`) sets `UserPref[0x38] |= 0x06` (bits 1 & 2), saves to EEPROM (`SaveUserPref(0x38, 2)`), hides OSD, sets **`g_u8MenuPageIndex = 0xC1`** and `g_u8MenuItemIndex = 0`, and draws the **Factory Menu**.

2. **Power-On 3-Button Combo (Sets `FACTORY_MODE_FLAG` at Boot — Verified in PM51 `0x14DAC` & `0x195DE`, Main R2 `0x004aed92`, `0x004aef3c`, `0x004a5f37 -> 0x004a601a`):**
   - **Action:** With the monitor **soft-off** (`PowerOnFlag == 0`), **hold Button 2 (`Down/-`, `0x08`) + Button 3 (`Up/+`, `0x04`) + press Button 5 (`Power`, `0x01`)** -> mask **`0x0D`** (`0x08 | 0x04 | 0x01`).
   - **Trace:** PM51 (`0x14DAC: 90 5f 80 e0 b4 0d 09 90 50 ec 74 0e f0`) detects `XDATA[0x5F80] == 0x0D` and writes wakeup event **`0x0E`** (`ePM_WAKEUP_FACTORY`) to `XDATA[0x50EC]`. Main R2 (`0x004a5d85`) reads `0x0E` into `[0x005b7c99]`, and `0x004a5f3b -> 0x004a601a` sets **`UserPref[0x38] |= 0x02`** (`FACTORY_MODE_FLAG`) and persists it to EEPROM (`0x004a5f44`).
   - *(Note: This sets bit 1 `0x02` = Factory Mode; to pop the Factory OSD `0xC1` immediately on screen, use Method 1 or Method 3 below.)*

3. **DDC/CI Factory Menu Entry (Zero Buttons — Innocn `SET VCP 0x7B`, `0x004b574b` & `0x004b6277`, 100% clean dispatch):**
   - **Enter Factory Mode + Open Factory Menu `0xC1`:**
     - `SET_VCP` (`0x03`) VCP `0x7B`, bytes `0x77, 0x10, 0x00`: `[0x85, 0x03, 0x7B, 0x77, 0x10, 0x00, <chk>]`
     - Or `0x77, 0x26, 0x00`: `[0x85, 0x03, 0x7B, 0x77, 0x26, 0x00, <chk>]`
     - Both set `UserPref[0x38] |= 0x06`, set `g_u8MenuPageIndex = 0xC1`, `g_u8MenuItemIndex = 0`, and reply `[0x84, 0x00, 0x4F]` (`'O'`).
   - **Exit Factory Mode:**
     - `SET_VCP` (`0x03`) VCP `0x7B`, bytes `0x77, 0x26, 0x01` (or `0x77, 0x10, 0x01`): clears `UserPref[0x38] &= ~0x06`.

4. **DDC/CI Factory Flag Toggle (`0xC0 0x11`, `0x004b9c95` / `0x004b9f14`, 100% clean):**
   - `[0x83, 0xC0, 0x11, 0x03, <chk>]` sets `UserPref[0x38] |= 0x02` (unlocks EEPROM write `0xC0 0x02` and factory VCP overrides).
   - `[0x83, 0xC0, 0x11, 0x00, <chk>]` clears `UserPref[0x38] &= ~0x02`.

*(Bonus combo found at `0x004aedc8 -> 0x004aef54`: holding `0x06` = Button 1 `Menu` `0x02` + Button 3 `Up/+` `0x04` for 2 seconds on page 3/7 sets `[0x006aef28] |= 0x00020000` with `[0x005b7c8d] = 2`, cleared on release at `0x004aed11`.)*

### 1.3 Factory Menu (`g_u8MenuPageIndex = 0xC1`) Structure & Contents

- **Page Table Location:** `tblFactoryMenus[]` lives at VA **`0x00386878`** (stride `0x1C`, item stride `0x38`, indexed by `g_u8MenuPageIndex & 0x3F`, i.e. `0xC0` = index 0 Factory Root, `0xC1` = index 1 Factory Menu). Because `0x00386878 < 0x003DAB6F`, the literal ASCII label strings of each row reside in the missing 144 KB prefix; however, the **entire Factory Menu controller, action jump table (`0x0059efa8`, 100% clean), and item callback code** live inside `main_r2_tail.bin` (`0x004a0e80..0x004a1a80` and `0x004ba2b0..0x004ba53d`):
  - **Item indices `0..5` (6 sliders):** Color Temperature Preset 1 (`0x004ba2b0`, sets ColorTemp = `1` / Warm, `[0x005b7c08] = 1`, calls `0x004ac1f5`) — RGB Gain / Offset calibration.
  - **Item indices `6..11` (6 sliders):** Color Temperature Preset 2 (`0x004ba380`, sets ColorTemp = `0` / Normal-User, `[0x005b7c08] = 0`, calls `0x004ac1f5`) — RGB Gain / Offset calibration.
  - **Item indices `12..17` (6 sliders):** Color Temperature Preset 3 (`0x004ba318`, sets ColorTemp = `2` / Cool, `[0x005b7c08] = 2`, calls `0x004ac1f5`) — RGB Gain / Offset calibration.
  - **Toggle Callback `0x004ba480`:** Toggles `UserPref[0x38..0x39]` bit 12 (`0x1000` = **Boot Logo On/Off**, checked at `0x004a5fd3` alongside `FACTORY_MODE_FLAG`).
  - **Toggle Callback `0x004ba4da`:** Toggles `UserPref[0x38]` bit 2 (`0x04` = **Burn-In / Aging Mode**).
  - **Action `57` (`0x004a1450`):** **Reset Panel/Backlight Usage Hours** (zeros `UserPref[0x83..0x86]`, refreshes OSD counter at `(0x14, 0x0D)` and `(0x0B, 0x0D)`, saves EEPROM via `0x004a8a92`).
  - **Action `23` (`0x004a1490`):** **Factory Reset / Exit** (`0x004a8bd1`, returns to `RootMenu = 7`).
  - **Action `66` (`0x004a13e9`):** Exit Factory Menu (clears `0x005b7c7a` bit 5, returns to main OSD).
  - **Navigation Actions (`0x0059efa8`):** `[1,2]` Enter/Exit, `[3,4]` Next/Prev item, `[5,6]` Inc/Dec value, `[9,10,12,13]` Adjust slider/toggle, `[14,15]` AutoColor/Exec, `[21]` Draw page.
  - **HDR Presence in Factory Menu:** **NONE.** None of the Factory Menu actions or callbacks in `0x004a0e80..0x004a1a80` or `0x004ba2b0..0x004ba53d` touch `UserPref[0x8a]` (`UserPrefHDR`) or call `AdjustHDR` (`0x004b2e08`) or `msSetHDREnable` (`0x003bd834`).

---

## 2. Complete DDC/CI Architecture, VCP Table & Vendor Commands

### 2.1 Top-Level DDC/CI Packet Router (`0x004b6ba6`, `DDCBuffer[port]` @ `0x00692dd8`, stride `0x80`)

`DDCBuffer[port][1]` = Command Code (`[0x005b0219]`); `DDCBuffer[port][2]` = VCP Code (`[0x005b0210]`).

| Command Byte | Meaning | Handler Address | Clean Mask | Behavior |
|---|---|---|---|---|
| `0x01` | `GET_VCP_FEATURE` | `0x004b6db2 -> 0x004b9631 -> 0x004b6edd` | 100% clean dispatch | Runs custom pre-filter `0x004b9631`; if it returns `0x55`, executes 57-code GET chain (`0x004b6f3c..0x004b709e`). |
| `0x03` | `SET_VCP_FEATURE` | `0x004b6df6 -> 0x004b9631 -> 0x004b7168` | 7/444 dirty (movhi only) | Runs custom pre-filter `0x004b9631`; if it returns `0x55`, executes 42-code SET chain (+ `0xCC`/`0x77`/`0xF2` in `0x004b9631`) (`0x004b718a..0x004b72d8`). |
| `0xC6` | `GET_PAGED_VCP` | `0x004b70fd -> 0x004b9631 -> 0x004b6edd` | 100% clean | Sets `Page = buf[2]`, `VCP = buf[3]`; same dispatch as `0x01`. |
| `0xC8` | `SET_PAGED_VCP` | `0x004b7119 -> 0x004b9631 -> 0x004b7168` | 2 dirty movhi | Sets `Page = buf[2]`, `VCP = buf[3]`, `Val = (buf[4]<<8)|buf[5]`; same dispatch as `0x03`. |
| `0x07` | `GET_TIMING_REPORT` | `0x004b6c5d` | 1 dirty movhi | Replies `0x4E` timing packet (H/V polarity, H-freq, V-freq). |
| `0x0C` | `SAVE_CURRENT_SETTINGS` | `0x004b6dee` / `0x004b99b1` | 100% clean | Calls `0x004ad2b2` (save settings to EEPROM). |
| `0xF3` | `CAPABILITIES_REQUEST` | `0x004b7636 -> 0x004b7cc9` | 0/185 dirty | Serves 202-byte (`0xCA`) capabilities string in 32-byte chunks (`0xE3` reply). |
| `0xF5` | `ENABLE_APP_REPORT` | `0x004b6c45` | 100% clean | Returns `0xFE`. |
| `0xB1` | MStar ID/Test | `0x004b6c4f` | 100% clean | Returns `0xFD`. |
| **`0xC0`** | **Custom Factory / EEPROM** | **`0x004b99a3 -> 0x004b9a89`** | **100% clean** | **Subcmds: `0x11` Factory Flag, `0x09` EEPROM Read, `0x02` EEPROM Write, `0x99` Checksum, `0x55` NOP.** |
| **`0xC4`** | **Get Display Mode** | **`0x004b99aa -> 0x004b9b8f`** | **100% clean** | Replies `[0x83, 0xC5, 0x00, 0x03]`. |
| **`0xCC`, `0xF0`, `0xF1`** | **MStar Color Calibration / Tool** | **`0x004b6d51 -> 0x004aeb9c -> 0x004ad8df`** | **JT & whitelist 100% clean** | `0xCC` dispatches 50 whitelisted subcommands (`0x29..0xFF`) via JT `0x0059f2f8` (gamma/3DLUT/pattern/panel/FW/flash); `0xF0`/`0xF1` return 0 in `0x004aeb9c`. |

---

### 2.2 Detailed Breakdown of the 5 Probed Hidden/Vendor VCP Codes (`0xE1`, `0xE3`, `0xFA`, `0xFD`, `0xFF`)

| VCP | GET Handler | SET Handler | `clean_mask` | Exact Behavior |
|---|---|---|---|---|
| **`0xE1`** | `0x004b85a9` | `0x004b8c08` | GET: **100% CLEAN**; SET: 2/233 dirty (`0x4b8c12` movhi `0x5b`) | **Dynamic Contrast Ratio (DCR) On/Off.** Reads/toggles `UserPref[0x38..0x39]` bit 8 (`0x0100`). **GET:** returns `Max=0xFFFF, Cur=1` if DCR on else `Cur=0`. **SET** (`Page==0` only): `0` disables DCR (`bit8=0`) and calls `SetColorMode` (`0x004b40bb`) + `SaveUserPref(0x38, 2)`; `1` enables DCR (`bit8=1`), forces `UserPref[0xbc] = 1` (Standard SDR picture mode), calls `SetColorMode` (`0x004b40bb`), `0x004a9b88` (DCR backlight apply), and `SaveUserPref(0x38, 2)`. **Does NOT touch HDR.** |
| **`0xE3`** | `0x004b8ac8` | *(Unsupported)* | **100% CLEAN** | **Read-Only Constant Stub.** Hardcodes `Max=0x0001`, `Cur=0x0000`, `type=0` (Set Parameter). Not present in `SET_VCP` or `0x004b9631`. |
| **`0xFA`** | `0x004b70b6` | *(Unsupported)* | **100% CLEAN** | **Read-Only Supported Stub.** Jumps directly to the reply tail `0x004b70b6` without setting `rc=1` (Unsupported), returning `rc=0 (Supported)`, `type=1 (Momentary/Table)`, `Max=0xFFFF`, `Cur = (0x00 << 8) | [0x005b0212]` (stale `ValL` byte). Not present in `SET_VCP`. |
| **`0xFD`** | `0x004b87cc` | *(Unsupported)* | **100% CLEAN** | **Read-Only Constant Model/FW ID (`0x0074`).** Hardcodes `Max=0xFFFF`, `Cur=0x0074` (`116`), `type=1`. Not present in `SET_VCP`. |
| **`0xFF`** | `0x004b70b6` | *(Unsupported)* | **100% CLEAN** | **Read-Only Supported Stub (identical to `0xFA`).** Jumps to `0x004b70b6` -> returns `rc=0`, `Max=0xFFFF`, `Cur = [0x005b0212]`. Not present in `SET_VCP`. |

---

### 2.3 Complete Standard, Extended & Custom VCP Code Table (`0x004b6ba6` + `0x004b9631`)

#### A. Standard MCCS VCP Codes

| VCP | Name | GET Addr | SET Addr | Notes / `UserPref` Offset |
|---|---|---|---|---|
| `0x02` | New Control Value | `0x004b73c2` | `0x004b73f3` | Clear/read new control flag. |
| `0x04` | Restore Factory Defaults | `0x004b7154` (+`0x4b96e7`) | `0x004b7429` (+`0x4b9a1e`) | `0x004b9631` intercepts when Factory Mode (`bit1`) is active (resets hours `0x83..0x86` + `0x004b2755`). |
| `0x05` | Restore Luminance/Contrast | `0x004b740e` | `0x004b74b2` | Resets brightness/contrast for current `(ColorMode, HDR)` slot. |
| `0x06` | Restore Geometry | `0x004b7154` | `0x004b7603` | Stub/NOP on digital inputs. |
| `0x08` | Restore Color Defaults | `0x004b7154` | `0x004b7790` | Resets RGB gains/color temp. |
| `0x0B` | Color Temp Increment | `0x004b761b` | — | Read-only step. |
| `0x0C` | Color Temp Request | `0x004b774c` | `0x004b76ef` | Color temp value. |
| `0x0E` | Clock | `0x004b8261` | `0x004b93a2` | Analog VGA stub (NOP on DP/HDMI). |
| `0x10` | Luminance (Brightness) | `0x004b75c7` (+`0x4b986d`) | `0x004b783e` (+`0x4b9b1d`) | Per `(ColorMode, HDR)` slot; `0x4b9631` overrides when Factory Mode `bit1` is set (`UserPref[0x2f]` via `0x004ba53d`). |
| `0x12` | Contrast | `0x004b78d6` | `0x004b7993` | Per `(ColorMode, HDR)` slot. |
| `0x13` | Backlight Control | `0x004b7452` | — | Read-only alias. |
| `0x14` | Select Color Preset | `0x004b7a65` | `0x004b7a3e` | Color Temp (`UserPref[slot*21 + 0xcb]`). |
| `0x16` / `0x18` / `0x1A` | Video Gain R / G / B | `0x4b7b0a`/`7dec`/`7ed5` (+`0x4b99d0`) | `0x4b7c27`/`803c`/`7fae` (+`0x4b9773`) | User RGB gains (`UserPref[0x8b/0x8e/0x91]`); `0x4b9631` overrides in Factory Mode. |
| `0x1E` | Auto Setup | `0x004b74a0` | `0x004b91f7` | Sets `UserPref[0x3e]` bit 2. |
| `0x20` / `0x30` / `0x3E` | H-Pos / V-Pos / Clock Phase | `0x4b7ebb`/`7e97`/`841f` | `0x4b9395`/`93af`/`7603` | Digital no-op stubs. |
| `0x52` | Active Control | `0x004b781c` | — | Read-only. |
| `0x60` | Input Source | `0x004b8397` | `0x004b9044` | Switches active input port (`UserPref[0x4f]` via `0x004ab3f3`). |
| `0x62` | Audio Speaker Volume | `0x004b8583` | `0x004b8bd8` (**blocked** on Page 0 at `0x4b9834 -> 0x4b98f8`) | GET reads `UserPref[0x75]`. **SET on Page 0 is intercepted and dropped (`ret 0`) by `0x004b9631`!** |
| `0x68` | Language (legacy) | `0x004b83fa` | `0x004b9241` | `UserPref[0x6d] = val % 23`. |
| `0x6C` / `0x6E` / `0x70` | Black Level R / G / B | `0x4b8351`/`830b`/`82c5` | `0x004b7bb7` | Matched via `xor+ff1` for `0x6C`/`0x6E` and `sfnei` for `0x70`. |
| `0x8D` | Audio Mute | `0x004b8554` | `0x004b8b95` | `UserPref[0x38..0x39]` bit 9 (`0x0200`) + `0x004ab907`. |
| `0xA8` / `0xAC` / `0xAE` | Sync Type / H-Freq / V-Freq | `0x4b82bc`/`8a37`/`8942` | — | Read-only timing telemetry. |
| `0xB2` / `0xB4` / `0xB6` | Flat Panel Subpixel / Source Timing / Display Tech | `0x4b82a7`/`82a9`/`80ca` | — | Read-only panel metadata. |
| `0xC0` | Display Usage Time | `0x004b8854` | — | Reads usage hours (`UserPref[0x83..0x86]`). |
| `0xC6` | Application Enable Key | `0x004b8815` | — | Returns hardcoded **`0x45CC`** (`0x004b881f..0x004b882d`, 100% clean). |
| `0xC8` | Display Controller Type | `0x004b8924` | — | Returns hardcoded **`0x5605`** (`0x004b892c..0x004b8939`, 100% clean). |
| `0xC9` | Display Firmware Level | `0x004b88e2` | — | Read-only firmware version. |
| `0xCA` | OSD Enable/Disable | `0x004b88cb` | — | Read-only OSD state. |
| `0xCC` | OSD Language | `0x004b99e2` (in `0x4b9631`) | `0x004b9840` (in `0x4b9631`) | Maps MCCS language ID <-> `UserPref[0x6d]` via 2-byte LUT at `0x00395d5c`. |
| `0xD6` | Power Mode | `0x004b87f5` | `0x004b9084` | GET: `5`=Off (`UserPref[0x38]&1==0`), `4`/Standby (`0x5b7c7a&1`), `1`=On. SET: `5`=Off (`0x4b915e`), `2..4`=Standby, `1`=Wake. |
| `0xDC` | Display Mode | `0x004b7aa4` | `0x004b7c97` | Accepts `0, 2, 3, 5` -> SDR color presets (no HDR). |
| `0xDF` | VCP Version | `0x004b87ea` | — | Returns `0x0201` (MCCS 2.1). |

#### B. Innocn / MStar Extended & Hidden VCP Codes

| VCP | GET Addr | SET Addr | Exact Function |
|---|---|---|---|
| **`0x22`** | `0x004b8742` (JT `0x0059f82c`) | `0x004b8f22` (JT `0x0059f888`) | **SDR Picture Mode (`UserPref[0xbc]`):** SET `1->1, 2->6, 3->16, 4->15, 5->12, 6->13`, calls `SetColorMode` (`0x004b40bb`). Does not touch `UserPref[0x8a]`. |
| **`0x24`** | `0x004b8682` | `0x004b8e6a` | **Per-Input Mode Setting (`UserPref[port + 0x43]`):** SET `2->3, 4->0, 6->1`, calls `0x004ac17e`. |
| **`0x26`** | `0x004b8625` | `0x004b8d9e` | **Per-Mode Parameter (`UserPref[slot*21 + 0xcc]`):** SET `2/4/6`, calls `0x004ac4b7`. |
| **`0x27`** | `0x004b85fa` | `0x004b8d61` | Sets `[0x005b7c6c] = val`, `[0x005b7c6b] = 50`, `[0x005b7c7e] |= 0x1000`. |
| **`0x29`** | `0x004b8539` | `0x004b8adb` | Sets `UserPref[slot*21 + 0xce]` (`0/1/2`). |
| **`0x31`** | `0x004b8525` | `0x004b9367` | Echoes `ValL` into status byte `r13` (no-op). |
| **`0x33`** | `0x004b86fe` (JT `0x0059f818`) | `0x004b8eda` (JT `0x0059f870`) | **Per-Mode Setting (`UserPref[slot*21 + 0xd0]`):** SET `0..5` -> calls `0x004b4a3c(0x12)` (Gamma/Color preset). |
| **`0x35`** | `0x004b85df` | `0x004b8cf1` | **OSD / Multi-Win Setting (`UserPref[0x54]`):** SET `0, 1, 2`, calls `0x00498122(0x2c)`. |
| **`0x37`** | — | `0x004b91ea` | Page 2 only (`Page==2`), no-op. |
| **`0x50`** | — | `0x004b9316` | Clears DCR (`bit8`), sets `UserPref[0xbc] = 1` (Standard), calls `SetColorMode` (`0x004b40bb`). |
| **`0x51` / `0x55`** | `0x004b8512` | `0x004b930a` / `0x004b92fe` | Stub/NOP (zeros `0x5b0217`/`0x5b0218`). |
| **`0x53`** | — | `0x004b9847 -> 0x004b94c8` | **Test Pattern Generator (`0x004b94c8`, JT `0x0059f8a4`):** `0`=Off, `1`=Red (`0xE0`), `2`=Green (`0x1C`), `3`=Blue (`0x03`), `4`=White (`0xFF`), `5`=Black (`0x00`). |
| **`0x69`** | `0x004b8166` | — | Read-only active input/timing status. |
| **`0x77`** | — | `0x004b983a -> 0x004b9a44` | **Burn-In / Factory Menu Flag (`UserPref[0x38]` bit 2 = `0x04`):** `1` sets bit 2, `0` clears bit 2 (in `0x004b9631`). |
| **`0x7B`** | — | **`0x004b92c4 -> 0x004b50bc`** | **Innocn Factory Alignment Command Gateway (`AlignControl`, see §2.4).** Explicitly bypassed past port-state-8 gate at `0x004b6da8`! |
| **`0xF2`** | — | `0x004b982d -> 0x004b98f8` | Intercepted & dropped (`ret 0`) in `0x004b9631`. |
| **`0xF4`** | — | `0x004b91c2` | Clears `[0x005b2b5c]`; if `WordValue == 0`, calls `0x004ad2b2` (Save Settings). |
| **`0xE1`, `0xE3`, `0xFA`, `0xFD`, `0xFF`** | *(See §2.2)* | *(See §2.2)* | DCR (`0xE1`), stub `0x0000` (`0xE3`), supported stubs (`0xFA`/`0xFF`), constant `0x0074` (`0xFD`). |

---

### 2.4 Innocn Factory Alignment Gateway (`SET VCP 0x7B` -> `0x004b50bc`, 100% Clean Dispatch)

Triggered by `SET_VCP` (`0x03`) with `VCP = 0x7B`, `Page = 0`. Payload starts at `DDCBuffer[port][3]` (`cmd = buf[3]`, `sub = buf[4]`, `arg = buf[5..]`).

| `buf[3]` | `buf[4]` | `buf[5..]` | Handler | Behavior |
|---|---|---|---|---|
| `0x99` | `0x55` | `offH, offL, <16B>` | `0x004b4e81` | **Write 16 B to I2C EEPROM (`0xA0`)** at `(uint16_t)(0x0936 + off)` + accumulates checksum in `[0x005ba944]`; replies `'O'`. *(Note: 16-bit wraparound allows addressing `< 0x0936`, e.g. `off = 0xF6CA` wraps to `0x0000`!)* |
| `0x99` | `0x22` | `offH, offL` | `0x004b4e0b` | **Read 16 B from I2C EEPROM (`0xA0`)** at `(uint16_t)(0x0936 + off)` into reply `buf[1..16]`. |
| `0x99` | `0x11` | — | `0x004b4db4` | Read 24-bit accumulated EEPROM write checksum (`[0x005ba944]`). |
| `0x88` | `0x66` | `<SN bytes>` | `0x004b54fc` | Write Monitor Serial Number to EEPROM. |
| `0x85` | `0x65` | — | `0x004b55ca` | Read Monitor Serial Number (`SN_Read == %x`). |
| `0x72` (`'r'`) | `0x3B` | — | `0x004b563f` | Read 13-byte Model/FW version string (`0x00386e84` + `0x00386eb3`). |
| `0x77` (`'w'`) | `0x10` | `0x00` / `0x01` | `0x004b574b` / `0x57f1` | **`0x00` = Enter Factory Mode & Open Factory Menu `0xC1`** (`UserPref[0x38] |= 0x06`, `g_u8MenuPageIndex = 0xC1`); `0x01` = Exit. |
| `0x77` (`'w'`) | `0x28` | `0x00` | `0x004b5862` | Reset Usage Hours (`UserPref[0x83..0x86] = 0`). |
| `0x77` (`'w'`) | `0x22` | `0x00..0x17` | `0x004b58ad` | Reset OSD Language (`UserPref[0x6d] = 0`) + `0x004a8def`. |
| `0x77` (`'w'`) | `0x39` | `0x00, 1, 2, 4, 8, 10, 20, 40` | `0x004b56b7..` | Delay/stub commands (`ForceDelay1ms`, `0x00` also clears `UserPref[0x38] & 6`); replies `'O'`. |
| `0x77` (`'w'`) | `0x12` | `0x00` | `0x004b5af6` | Set `0x3` mode / factory ack. |
| `0x77` (`'w'`) | `0x14` | `0..3` | `0x004b5b1c..` | **AutoColor Calibration** (`2` = `AutoColor_PCT_6500K`, `3` = `AutoColor_PCT_5000K`). |
| `0x72`/`0x32` | `0x16/17/18` | — | `0x004b5c59..` | Read R / G / B Gain for current color temp. |
| `0x77` (`'w'`) | `0x16/17/18` | `<val>` | `0x004b5d28..` | Write R / G / B Gain. |
| `0x77` (`'w'`) | `0x1A` | `0..3` | `0x004b5dea..` | Select Color Temp preset (`0..3`). |
| `0x77` (`'w'`) | `0x1C` | `0x00` | `0x004b5f04` | Factory Reset / Recall defaults. |
| `0x72`/`0x77` | `0x1E` / `0x20` | `[0..100]` | `0x004b5fdf..` | Read / Write Brightness (`0x1E`) and Contrast (`0x20`). |
| `0x77` (`'w'`) | `0x24` | `0x00` / `0x01` | `0x004b6215` / `0x6264` | Burn-In / Factory flag toggle. |
| `0x77` (`'w'`) | `0x26` | `0x00` / `0x01` | `0x004b6277` / `0x632b` | `0x00` = Enter Factory Menu `0xC1` (`UserPref[0x38] |= 0x06`); `0x01` = Exit (`&= ~0x06`). |
| `0x39` (`'9'`) | `0x23, 0x30..0x33` | `<EDID>` | `0x004b63ac..` | **EDID Write/Verify** into EEPROM (`0x3114`, 128 B blocks, magic `0x55`/`0xAA`). |

---

### 2.5 MStar Color Calibration & Tool Protocol (`DDC Cmd 0xCC` -> `0x004aeb9c` -> `0x004ad8df`)

- Whitelisted by `0x004ad63e` (54-byte table at `0x0059f654`, 100% clean) and dispatched via 215-entry jump table at `0x0059f2f8` (100% clean), covering **50 active subcommands** (`0x29, 0x2E, 0x2F, 0x30, 0x31, 0x34..0x38, 0x3A..0x3F, 0x43, 0x81, 0x89, 0x8D..0x90, 0xA7..0xA9, 0xAC, 0xD0..0xD2, 0xDB..0xDF, 0xF0..0xFB, 0xFD..0xFF`):
  - **Info queries:** `0x36` -> `"MST9U6_PanelCMIM236HGJ_L21"`, `0x8D`/`0xDF` -> `"M320QAN02.9"`, `0xDC` -> `"FW/ M001"`, `0xDD` -> `"20260226"`.
  - **Color calibration / LUT / test pattern:** `0x29..0x43`, `0x81`, `0x89..0x90`, `0xA7..0xAC`, `0xD0..0xD2` (includes `0x3B` which reads `0x004d481b` HDR status to configure calibration bypass, not user HDR mode).
  - **Flash / Calibration data transfer:** `0xF0..0xFB` (`0xF7` calls `0x004c34e9` `GetDualImageOffset` and flash write `0x00482039`!).
  - **Secondary table (`0x00457423` @ `0x00518ce8`):** 12 subcommands (`0xA0..0xA6, 0xAA, 0xAB, 0xAD, 0xB0, 0xB1`) -> stubbed to `0x0045741f` (`return 0`).

---

## 3. USB Dual-Image Firmware Update Check (Brief)

- **Supported:** **YES**, fully wired up in `DrawOsdMenuItem_USBReboot` (`0x004a7453..0x004a7636`, **100% CLEAN**) and `MW_UsbDownload_*` (`0x004c34e9..0x004c3ef0`, 17/865 dirty movhi bytes in `Start/Search`; all logic & strings 100% clean).
- **Trigger:** OSD menu item `DrawOsdMenuItem_USBReboot` (`0x004a7453`). It toggles the USB hub switch GPIOs (`0x420`, `0x440`, `0x442`), runs `usb_init` + `MDrv_UsbDeviceConnect` on **USB Port 1** (`u8USBPortNo = 1`), searches the FAT root directory, and invokes `MW_UsbDownload_Start` (`0x004c3a9a`).
- **Filenames:** Primary filename passed by `0x004c48b5` into `MW_UsbDownload_Init` is **`MERGE.BIN`** (`0x0059FA14`, 100% clean). Inside `MW_UsbDownload_Search` (`0x004c3c44`), it checks `Merge2.bin` (2nd flash if dual-flash), then `Merge.bin`, then `AP.bin` fallback.
- **Dual-Image Behavior & Integrity:**
  - Verifies **CRC32 integrity** (`Error> CRC32 Integrity Check failed !!` @ `0x004c3a49`) before flashing.
  - Calls `0x004c34e9` (`GetDualImageOffset`): reads the active boot-slot header from flash (`0x10F6 -> 0x00471f39`), computes `offset = (bin_size + 0x10003) & 0xFFFF0000` (64 KB aligned), logs `USB download offset of dual image: 0x%x`, and flashes the **inactive dual-image bank** via `0x00482083` (`Verifying...` -> `Update Time: %d sec`).

---

## 4. `clean_mask` Audit Summary

Every inspected `.rodata` jump table (`0x0059efa8`, `0x0059f2f8`, `0x0059f654`, `0x0059f818..0x0059f8a4`), string (`MERGE.BIN`, `SET_FACTORY_MODE_FLAG`, `EnterFactoryMenu`, etc.), `GET_VCP` dispatch (`0x004b6f3c..0x004b709e`), `0xE1`/`0xE3`/`0xFA`/`0xFD`/`0xFF` GET handlers, `0xC0 0x02`/`0x11` EEPROM write & factory flag handlers, `VCP 0x7B` dispatch (`0x004b50bc..0x004b54cb`), `EnterFactoryMenu`, `ReadMonitorSetting`, and `DrawOsdMenuItem_USBReboot` are **100% bit-exact (`0` dirty bytes)**.

Scattered 1–2 byte `clean_mask == 0` spots inside `0x00490000..0x004c6a46` affect only upper-16-bit `bg.movhi` immediate bytes (e.g., `bg.sfeqi r7, 0x0` or `bg.movhi r7, 0x3/0x4` right before a clean lower-16-bit offset like `0x217(r7)`, `0x5a84(r4)`, `-0x5800(r7)`, `-0x56ca(r7)` — trivially and unambiguously cross-verified against adjacent clean `movhi 0x5b`/`0x5c`/`0x33` loads to the exact same globals). No VCP code, keypad bitmask, EEPROM offset, or branch target in this report relies on any contaminated byte.