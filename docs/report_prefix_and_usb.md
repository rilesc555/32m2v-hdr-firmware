# INNOCN 32M2V (MStar MST9U6) — Prefix DRAM Map, Prefix HDR / `SDP 0x87` Reception, USB Updater & `sBoot` Dual-Image Selector

**Worker:** 1 (100% local offline disk analysis; zero hardware, `/dev/i2c-*`, or USB devices touched)  
**Target Firmware:** INNOCN 32M2V (`M320QAN02.9` / `FW/ M001` / Build `20260226`)  
**Analyzed Local Artifacts:**
- `/tmp/opencode/32m2v-fw/stock_MERGE.bin` (`3,008,612` B, `0x000000..0x2DE864`)
- `/tmp/opencode/32m2v-fw/main_r2_full_decomp.bin` (`2,067,464` B, 100% bit-exact decompressed Main R2 body)
- `/tmp/opencode/32m2v-fw/main_r2_tail.bin` (`1,923,185` B, previous partial tail at VA `0x003DAB6F`) + `main_r2_tail_clean_mask.bin`
- `firmware/32m2v-spi-backup.bin` (`8,388,608` B = 8 MiB full SPI flash backup, read-only `0444`)
- Helper script: `/tmp/opencode/32m2v-fw/re_prefix_usb.py`

---

## Executive Summary

1. **Exact DRAM Mapping of Main R2 (Task 1):**
   - **Uncompressed prefix:** Flash `0x040080..0x1F7858` (`1,800,152` B = `0x1B77D8` B) -> **DRAM `0x00200000..0x003B77D8`**
   - **Decompressed body (`main_r2_full_decomp.bin`):** Flash `0x1F7858..0x2CBBBC` (`869,220` B raw DEFLATE) -> **DRAM `0x003B77D8..0x005B03E0`** (`2,067,464` B = `0x1F8C08` B)
   - **Full Main R2 DRAM Image:** **`0x00200000..0x005B03E0`** (`3,867,616` B). Cross-check against `main_r2_tail.bin` (VA `0x003DAB6F`, offset `0x23397`) yields **`0 / 1,883,308` diffs** on `clean_mask == 1` bytes and exact length match (`1,923,185` B).

2. **`msSetHDREnable` & `SDP 0x87` / DRM InfoFrame Reception Verdict (Task 2):**
   - **`msSetHDREnable` (`0x003BD834`)** is a 6-instruction trampoline into **`0x004A46EF`** (which is also called directly by `msHDR_ProcessWindow`).
   - **CRITICAL ANSWER: NOTHING gates DP `SDP 0x87` or HDMI `DRM InfoFrame 0x87` reception when OSD `HDR = Off`!**
   - Both the DP RX SDP poller (`mapi_combo_Handler` `0x003CBDA3` -> `MDrv_DPRx_Handler` `0x00433DC5` -> `0x00456B69` -> `0x0045568E` -> `g_dpDrv->+0x2C` -> `0x00431A99` -> `g_dpPort[p].+0x28` bit 16 `0x00010000`, payload at DP RIU `0x00210D80`) and the HDMI RX packet poller (`0x003CBDA3` -> `MDrv_HDMI_Handler` `0x004107C2` -> `0x003FF002` -> `0x003F6E6B` -> `0x003D2EF8` -> `g_hdmiPort[p].+0x44` bit 15 `0x8000`, payload at HDMI RIU `0x00170C11`/`0x00170C20`/`0x00170C1C`) run **unconditionally** regardless of `UserPref->HDRMode` or `msSetHDREnable(win, 0)`.
   - **Zero extra prefix patch is needed for `SDP 0x87` reception.** Option 1's Auto-HDR enter/exit interacts cleanly with `msSetHDREnable` (`0x004A46EF`), which checks `UserPref->HDRMode` (`+0x8A`) when toggling LED current boost (`0x00479C75`) and `[0x00330B24]` (`0x00469C22`).

3. **USB Updater & `sBoot` Dual-Image Safety Verdict (Task 3):**
   - **100% SAFE DUAL-BANK ARCHITECTURE!** Stock Bank A (`0x000000..0x2DE864`) is **NEVER overwritten** by the USB updater.
   - **Current 8 MiB SPI Flash State:** Bank A (`0x000000..0x2DE864`) is bit-identical (`0` diffs) to `stock_MERGE.bin`; NVRAM/calibration lives at `0x020000..0x03FFFF`; the entire upper flash **`0x2E0000..0x7FFFFF` (Bank B) is currently erased (`0xFF`)**.
   - **USB Updater Behavior:** Triggered from the **normal user OSD menu** (no factory menu required): **Main Menu (`Page 13`) -> 6th tab (`Page 19 / 0x13`) -> 9th item (`Item[8]`, 3rd item on scroll page 2, directly above Reset & Info) -> `Page 79 (0x4F)` -> `Yes` (`Item[1]`)**. It switches the internal USB hub to MST9U6 Host Port 1 (`GPIO 0x420` bit 7 = `1`), mounts an **MBR + FAT12/FAT16/FAT32** drive (rejects GPT `0xEE`, no exFAT/NTFS), searches the root directory case-insensitively for **`MERGE.BIN`**, verifies size (`<= 4 MiB`) and whole-file HW **BDMA CRC32 == 0** in DRAM (`0x0132A000`), then executes **Case 4**, flashing **exclusively to Bank B (`0x002E0000`)** via `GetDualImageOffset()` (`(u32MergeLen_BankA + 0x10003) & 0xFFFF0000`), and triggers a hardware watchdog reboot.
   - **`sBoot` Boot Selection:** On every cold boot, `sBoot` `CheckDualImageCRC()` (`0x00002000`) checks Bank B (`0x002E0000`) BDMA CRC32. If `PASS`, it boots Bank B; if `FAIL` (e.g., interrupted flash or corrupted image), it prints `"CRC32 of dual image merge.bin FAIL\r"` and **automatically falls back to untouched Bank A (`0x000000`)**.
   - **CRITICAL REPACKING DISCOVERY (`BinInfo` Table at `0x00202000` / Flash `0x042080`):** Main R2's `MDrv_Sys_GetBinInfo` (`0x004C49B8`) locates `MST9U6_SECU` (HDCP 1.4/2.x, `BinID 0x610B`), `LDR6020` (USB-PD, `BinID 0xC00B`), and the end trailer (`BinID 0xD000`) from a Big-Endian table inside the uncompressed prefix at **`0x00202000` (`flash 0x042080`)**. If the recompressed DEFLATE stream changes length, repacking MUST either update those 3 Big-Endian offsets in `0x00202000` (before computing `u32AP_CRC32` and `WHOLE_CRC32`) **or** zero-pad `new_ROM_END..0x2CBBC8` whenever `new_AP_LEN <= 0x28BB48` so all downstream offsets remain identical to stock!

---

## 1. Exact DRAM Base VA & Flash-to-DRAM Map

### 1.1 Chunk Header (`stock_MERGE.bin[0x010000..0x01007F]`, Little-Endian)

| Offset | Flash Addr | Field Name | Value | Meaning |
|---:|---:|---|---:|---|
| `+0x00` | `0x010000` | `u32ROM_START` | `0x00040080` | Flash offset of Main R2 AP (`AP_C.bin`) relative to bank base |
| `+0x04` | `0x010004` | `u32RAM_START` | `0x00200000` | DRAM load base VA of Main R2 AP |
| `+0x08` | `0x010008` | `u32RAM_END` | `0x0048BB42` | `u32RAM_START + AP_LEN` (`0x00200000 + 0x0028BB42`) |
| `+0x0C` | `0x01000C` | `u32ROM_END` | `0x002CBBC2` | `u32ROM_START + AP_LEN` (`0x00040080 + 0x0028BB42`) |
| `+0x14` | `0x010014` | `u32AP_CRC32` | `0x5DB76F65` | HW BDMA CRC32 of `AP_C.bin` (`0x040080..0x2CBBC2`) |
| `+0x20` | `0x010020` | `u32MergeLen` | `0x002DE860` | Total bytes before final 4-byte `WHOLE_CRC32` (`len(MERGE.BIN) - 4`) |
| `+0x24` | `0x010024` | `u32BootSize` | `0x00010000` | `sBoot` size (`64 KiB`); chunk header starts at `u32BootSize` |
| `+0x60` | `0x010060` | Reserved/Build ID | `0x1A021A0E` | Not read by `sBoot`, `BL2`, or USB updater |

### 1.2 AP Compression Header (`0x040080 + 0x1147` = Flash `0x0411C7`, DRAM `0x00201147`)

| AP Offset | Flash Addr | DRAM VA | Field | Value |
|---:|---:|---:|---|---:|
| `+0x1147` | `0x0411C7` | `0x00201147` | `u24_le Magic` | `0x00DEADBE` (`mscompress` raw DEFLATE) |
| `+0x114A` | `0x0411CA` | `0x0020114A` | `u32_le CompressedLenPlus6` | `0x0028BB42` (`2,669,378` B = `AP_LEN`) |
| `+0x114E` | `0x0411CE` | `0x0020114E` | `u32_le UncompressedLen` | `0x001B77D8` (`1,800,152` B) |
| `+0x28BB3C` | `0x2CBBBC` | *(tail trailer)* | `u32_le OriginalFileLength` | `0x001F8C08` (`2,067,464` B = `len(main_r2_full_decomp.bin)`) |
| `+0x28BB40` | `0x2CBBC0` | *(tail trailer)* | `u16_be CRC16` | `0x3CFB` (pre-BinIDPack build CRC16; unused by bootloader) |

### 1.3 Verified DRAM Memory Map & Cross-Check Against `main_r2_tail.bin`

- **Uncompressed Prefix:** Flash `0x040080..0x1F7858` (`1,800,152` B) -> **DRAM `0x00200000..0x003B77D8`** (copied directly by `DoMSDecompression` at `0x01000448`, containing exception vectors, entry at `0x00200100`, `ImgInfo` at `0x00201100`, `BinInfo` at `0x00202000`, OSD menu tables `0x00337xxx..0x00341xxx`, OSD string IDs/fonts `0x0038xxxx`, and initialized `.data`/`.rodata`).
- **Decompressed Body (`main_r2_full_decomp.bin`):** Flash `0x1F7858..0x2CBBBC` (`869,220` B raw DEFLATE `wbits=-15`) -> **DRAM `0x003B77D8..0x005B03E0`** (`2,067,464` B = `0x1F8C08` B).
- **Combined Main R2 Image:** **DRAM `0x00200000..0x005B03E0`** (`3,867,616` B = `0x3B03E0` B).
- **Cross-Check vs `main_r2_tail.bin` (`VA 0x003DAB6F`, `1,923,185` B):**
  - Offset in `main_r2_full_decomp.bin`: `0x003DAB6F - 0x003B77D8 = 0x23397` (`144,279` B).
  - Remaining length: `2,067,464 - 144,279 = 1,923,185` B — **exact byte-length match**.
  - Byte comparison across all `1,883,308` bytes with `clean_mask == 1`: **`0` differences**.
  - Exact 64-byte slice `main_r2_tail.bin[0x100000:0x100040]` matches at `main_r2_full_decomp.bin[0x123397]`, independently confirming `start_VA = 0x003DAB6F + 0x100000 - 0x123397 = 0x003B77D8`.

---

## 2. Prefix HDR Disassembly (`msSetHDREnable` & `SDP 0x87` / DRM InfoFrame Reception)

### 2.1 `msSetHDREnable` (`0x003BD834`) -> Real Body `0x004A46EF`

`0x003BD834` is a 6-instruction trampoline directly calling **`0x004A46EF(u8 win, u8 u8Mode)`**:

```asm
0x003BD834: bt.addi r1, -0x4
0x003BD836: bn.sw 0x0(r1), r9
0x003BD839: bg.jal 0x004a46ef      ; msSetHDREnable_impl(win, u8Mode)
0x003BD83D: bn.lwz r9, 0x0(r1)
0x003BD840: bt.addi r1, 0x4
0x003BD842: bt.jr r9
```

**All 9 callers of `0x003BD834` (`msSetHDREnable` trampoline):**
- `0x003BCE22`: MStar UART/ISP debug command switch (`0x003BC3D0`, jump table `0x00517200`) — passes `(r17, r12)`.
- `0x004ACDC9`, `0x004ACDD1`: PIP/PBP or SDR preset reset — calls `(0, 0)` and `(1, 0)`.
- `0x004B2DD0`: SDR preset / Uniformity / sRGB handler — calls `(win, UserPref->HDRMode != 0 ? 1 : 0)`.
- `0x004B3EB0`, `0x004B3F33`: `TempMenu` preview (`0x004B3997`) — calls `(win, 0)` and `(win, 1)`.
- `0x004B4507`, `0x004B4563`: `SetColorMode` (`0x004B40BB`) — calls `(win, 1)` (`msSetHDRELOW111111111`) and `(win, 0)` (`msSetHDREOFF111111111`).
- `0x004B49EE`: DCR/SDR reset — clears `UserPref[0x8A] = 0` and calls `(win, 0)`.

**All 8 direct callers of `0x004A46EF` (`msSetHDREnable_impl`):**
- `0x003BD839`: `msSetHDREnable` trampoline (`0x003BD834`).
- `0x004A4B50`, `0x004A4C12`, `0x004A4CEB`, `0x004A4F6C`, `0x004A5164`, `0x004A5186`, `0x004A51F1`: all inside `msHDR_ProcessWindow` (`0x004A499F`)!

### 2.2 Complete Side-Effect Audit of `msSetHDREnable_impl` (`0x004A46EF`) & `IsHdrDetected` (`0x003BE44B`)

#### `IsHdrDetected(u8 win)` (`0x003BE44B..0x003BE5A9`)
1. Clears **`[0x005B7C96] = 0`** (`g_u8HdrDetectType`).
2. Looks up active port (`0x0041E7F0(win)` -> `0x0033461C + port*0xC4`), calls `0x004D33FE(win, portByte0)` and `0x004D540C(win)` (updates normalized packet buffer via `mapi_combo_GetPacket(port, 0x87)`), then copies the 32-byte normalized `0x87` InfoFrame onto the stack via `0x004D57D7(sp, win)`.
3. Inspects `pkt[1]` (payload length, must equal `0x1A` = 26 bytes) and `pkt[3]` (EOTF):
   - If `(pkt[3] & 0x02) != 0` and `pkt[1] == 0x1A` (`0x003BE495..0x003BE49E` -> `0x003BE564`, i.e., **EOTF == 2 PQ** or **EOTF == 3 HLG**):
     - Sets **`[0x005B7C96] = 1`**.
     - If `(pkt[3] & 0x03) == 3` (HLG), sets bit 8 (`0x0100`) of **`[0x005B7C84]`**; else clears bit 8 (`& 0xFEFF`).
     - Returns `1`.
   - Otherwise clears bit 8 of `[0x005B7C84]` and checks secondary/Dolby-style port flags (`+0x04 & 0x20`/`0x08`, `+0x96`/`+0x97`, `0x004739AF`); if set, stores `[0x005B7C96] = 2` and returns `1`; else returns `0`.

#### `msSetHDREnable_impl(u8 win, u8 u8Mode)` (`0x004A46EF..0x004A499E`)
1. `0x004A470B`: `r15 = IsHDRSignal(win)` (`0x004D481B`, previous HDR active state).
2. `0x004A4714`: Calls `IsHdrDetected(win)` (`0x003BE44B`).
   - **Short-circuit (`0x004A4718..0x004A471B`):** If `IsHdrDetected == 0` AND `u8Mode == 1`, jumps to `0x004A4919` (`r10 = IsHDRSignal(win)` -> `0x004A47F9`, refusing to engage HDR without an active HDR InfoFrame).
3. `0x004A4721`: Calls **`0x003BE650(win)`**, which copies input timing (`H/V` from `0x0069E76C + win*0xAC + 0x2A/0x2C`), color format (`0x004202C6`), and port type into the HDR driver context (`0x004D4899`, `0x004D48AB`, `0x004D33FE`, `0x004D343A`, `0x003BE5AA`).
4. `0x004A4727..0x004A473C` / `0x004A487C..0x004A488F`: Re-checks `r14 = IsHdrDetected(win)` and sets (`| 1`) or clears (`& 0xFFFE`) **bit 0 of `[0x005B7C82]`** (`g_u16HdrDetectedFlag`).
5. `0x004A4740..0x004A4768`: Loads panel HDR PQ/luminance descriptor via `0x003BD93B(1)`, updates HDR color/TMO state (`0x004D3762`, `0x004D6F38`, `0x004A32C8`, `0x004A33CF(win, u8Mode, r10, r11)`, `0x0046A78C`).
6. `0x004A476C..0x004A4788`: If the active port is DisplayPort (`(portInfo[p].+4 & 0x20) != 0`), branches to `0x004A490D` to pump **`mapi_combo_Handler()` (`0x003CBDA3`)** + `0x004A437B(win)` so the DP SDP buffer is fresh.
7. `0x004A478C..0x004A47CF`: Copies the 32-byte normalized `0x87` InfoFrame (`0x004D57D7`) into **`0x005BA864 + win*0x20`** (`g_u8HdrPacketCache`).
8. `0x004A47D2..0x004A47DA`: Calls **`0x004D83D0(win, u8Mode)`** (`msAPI_HDR_Enable` — core PQ/HLG hardware color engine):
   - Writes **`g_u32HdrTargetMode[win]` (`0x005BAF80 + win*4`) = `u8Mode`**.
   - Programs hardware EOTF/OETF/gamut/TMO pipeline and returns resulting active mode `r10` (`0` = SDR, `1` = PQ, `0xB`/`0xC` = HLG/demo).
9. `0x004A47F2..0x004A4817`:
   - If `r10 != 0`: (`0x004A4967`) sets HDR backlight/LD baseline via `0x004A65DF(0x64)` -> `0x0046CD03`.
   - If `IsHDRSignal(win) != 0`: configures color space/CSC via `0x003BEDCA(win, 0/1)` (and `0x003C0B2F` / `0x00474400` for format `2`).
   - If `r10 != oldActive (r15)`: calls **`0x0046C6C6(win, r10)`** (loads HDR vs SDR gamma/color LUTs) and `0x004A3397(win, r10)`.
10. `0x004A4817..0x004A484C`: Compares `r10` with **`[0x005B7C97]`** (`g_u8LastHdrState`):
    - When entering HDR (`r10 != 0` **AND `UserPref->HDRMode (+0x8A) != 0`** at `0x004A482E`): if `[0x005B7CDE] == 0`, calls **`0x00479C75(1)`** (sets LED current boost `0x45` via `0x00479A54` and `[0x005B7CDE] = 1`) and **`0x00469C22(1)`** (updates `[0x00330B24]`).
    - When exiting HDR (`r10 == 0`, OR `UserPref->HDRMode == 0`): if `[0x005B7CDE] != 0`, calls `0x00479C75(0)` (restores SDR LED current) and `0x00469C22(0)` (`[0x00330B24] = 0x04920000`).
    - Saves **`[0x005B7C97] = r10`**.
11. `0x004A484C..0x004A4862`: If `r10 != 0` and `UserPref->HDRMode != 0`, clears `UserPref[portIdx*0x15 + 0xCF] = 0` and returns `1`; else returns `0`.

**Interaction with Option 1 (Auto-HDR):** Because Option 1 sets `UserPref->HDRMode = 1` (RAM-only) on enter before invoking `0x004A4F6C`/`0x004A4CEB` (`msSetHDREnable_impl`) and resets `UserPref->HDRMode = 0` on exit before `0x004A4D3B`/`0x004A4B50`, `0x004A482E` sees `HDRMode == 1` on enter (properly engaging LED boost `0x45` + `[0x005B7CDE] = 1` + `[0x00330B24]`) and `r10 == 0` / `HDRMode == 0` on exit (cleanly restoring SDR LED current, `[0x00330B24]`, and SDR gamma tables via `0x0046C6C6`).

### 2.3 `0x003CB33B` (`mapi_combo_GetPacket`) & Hardware `SDP 0x87` / DRM InfoFrame Reception

Disassembly of `0x003CB33B(u8 comboPort, u8 pktType, u8 len, u8 *buf)` and its complete hardware chains:

```
mapi_combo_GetPacket (0x003CB33B)
  ├─ Calls 0x003C944F(comboPort) -> r10 = portType
  ├─ portType <= 1 (VGA/Analog): returns 1 (no-op)
  ├─ portType == 2..3 (DisplayPort):
  │    └─ 0x0043197E -> 0x004329A9(dpPort, pktType, len, buf) [MDrv_DPRx_GetPacket]
  │         ├─ pktType == 0x87 (0x00432AA0 -> 0x00432B87):
  │         │    checks bit 16 (0x00010000) of g_dpPort[dpPort].+0x28 (base 0x00697278, stride 0x88)
  │         └─ Loops i = 0..len-1 calling 0x0043A2D7(dpPort, 0x00010000, i, buf+i, 0):
  │              └─ Case 0x00010000 (0x0043A4DC): reads DP RX hardware SDP 0x87 FIFO registers
  │                 at RIU offset (portBase + 0x00210D80 + (i & ~1)) via 0x00471D61!
  └─ portType == 4 (HDMI):
       └─ Maps pktType == 0x87 (0x003CB3FE -> 0x003CB4C3) to internal index r4 = 0x0F
            └─ 0x0040FC4C -> 0x003F74A2(hdmiPort, 0x0F, len, buf) [MDrv_HDMI_GetPacket]
                 └─ Jump table 0x00517B6C[0x0F] -> 0x003F77CA:
                      ├─ Calls 0x003D8AA4(hdmiPort, 0x0F, hdrBuf, buf, len) reading HDMI RX hardware
                      │  registers at RIU 0x00170C11 / 0x00170C20 / 0x00170C1C!
                      └─ Returns 1 iff bit 15 (0x8000) of g_hdmiPort[hdmiPort].+0x44 (base 0x00695388,
                         stride 0x8C, tested via lbz +0x45 >> 7 at 0x003F7811) is set!
```

**All 9 callers of `0x003CB33B`:** `0x0042B904`, `0x004739D1`, `0x00473A96`, `0x00478F88`, `0x0047B656`, `0x004D5467` (HDR wrapper), `0x004D55B8`, `0x004D5705` (HDR `0x87` reader), `0x004E38D9`.

**Who populates the DP (`+0x28` bit 16) and HDMI (`+0x44` bit 15) packet-received status bits?**
- **`mapi_combo_Handler()` (`0x003CBDA3`)** runs unconditionally on every main-loop iteration and invokes:
  1. **DisplayPort:** `0x003CBE4B` -> `0x004319AC` -> `0x00433DC5` (`MDrv_DPRx_Handler`) -> `0x00456B69` -> `0x0045568E`, which polls DP RX hardware SDP status registers into `g_dpDrv->u32PktStatus[dpPort]` (`[*(u32*)0x005B00D0 + 0x2C + dpPort*4]`). `0x004333BE` -> `0x00431A99` copies `g_dpDrv->+0x2C` directly into `g_dpPort[dpPort].+0x28`.
  2. **HDMI:** `0x003CBE4F` -> `0x004107C2` (`MDrv_HDMI_Handler`) -> `0x003FEFEA` (`0x003D2EF8` reads hardware packet status bits into `+0x40`) -> `0x003FF002` -> `0x003F6E6B` (`MDrv_HDMI_PacketStatusHandler`), which updates bit 15 (`0x8000`) of `g_hdmiPort[hdmiPort].+0x44` at `0x003F70B9..0x003F70E2` / `0x003F72BA`.
- **Exhaustive XRef Audit of HDMI (`0x003D0000..0x00411000`) and DP (`0x00431000..0x00457000`) Drivers for `UserPref` (`0x00335A84`) and HDR Globals (`0x005B7C82`, `0x005B7C84`, `0x005B7C96`, `0x005B7C97`):**
  - `0x003F5682` (HDMI): reads `[0x005B7C82] & 1` ONLY to set HDMI packet debounce/colorimetry counters (`+0x24 = 6, +0x26 = 3` vs `0xC, 3`) — **never disables DRM `0x87` reception**.
  - `0x003FA1C1` (HDMI): reads `UserPref[0x6F]` (HDMI EDID version `1.4/2.0/2.1`), unrelated to HDR.
  - `0x00456822` (DP): reads `UserPref[0x4F]` (`InputType` active port), unrelated to HDR.
  - **Zero references** to `UserPref->HDRMode (+0x8A)`, `[0x005B7C96]`, or `[0x005B7C97]` exist anywhere in the DP or HDMI RX drivers.

**Verdict:** Hardware DP `SDP 0x87` and HDMI `DRM InfoFrame 0x87` reception are **always enabled** regardless of `HDR = Off` or `msSetHDREnable(win, 0)`. No prefix patch is required.

---

## 3. USB Updater, OSD Menu Trigger & `sBoot` Dual-Image Selector

### 3.1 Full 8 MiB SPI Flash Backup Analysis (`firmware/32m2v-spi-backup.bin`)

| Flash Range | Size | Contents & Status in Backup |
|---|---:|---|
| `0x000000..0x00FFFF` | `64 KiB` | `sBoot` (1st-stage `0x0000..0x88AC` + 2nd-stage `BL2` `0x88AD..0xD3DC` + build tag `MST9U6` @ `0xFF00`) |
| `0x010000..0x01007F` | `128 B` | Bank A Chunk Header (`u32MergeLen = 0x002DE860`, `u32ROM_START = 0x00040080`) |
| `0x010080..0x01FFFF` | `~64 KiB` | Bank A PM51 (8051 standby MCU firmware) |
| `0x020000..0x03FFFF` | `128 KiB` | NVRAM / User settings / Factory calibration (4 non-`0xFF` 4 KiB sectors: `0x020000` [`Apr 11 2025`], `0x021000`, `0x030000`, `0x031000`) |
| `0x040080..0x2CBBC2` | `2,669,378 B` | Bank A Main R2 `AP_C.bin` (`1,800,152` B uncompressed prefix + `869,220` B raw DEFLATE + 4 B `OrigLen` + 2 B `CRC16`) |
| `0x2CBBC8..0x2DBBD0` | `65,544 B` | Bank A `BinID 0x610B`: `MST9U6_SECU` Secure R2 (HDCP 1.4/2.x) + BE `CRC16 = 0x8EEA` @ `0x2DBBCE` |
| `0x2DBBD0..0x2DE858` | `11,400 B` | Bank A `BinID 0xC00B`: `LDR6020` USB-PD firmware (XOR `0x9C`) + BE `CRC16 = 0x6139` @ `0x2DE856` |
| `0x2DE858..0x2DE85F` | `8 B` | Bank A `BinID 0xD000`: End Trailer `55 AA AB CD 00 00 BB B7` (`0xBBB7 = mstar_crc16(55 AA AB CD 00 00)`) |
| `0x2DE860..0x2DE863` | `4 B` | Bank A `WHOLE_CRC32` = `D4 EA 11 12` (BE HW BDMA CRC32 of `0x000000..0x2DE860`, making CRC32 of `0..0x2DE864 == 0`) |
| `0x2DE864..0x2DFFFF` | `6,044 B` | Erased (`0xFF`) |
| **`0x2E0000..0x7FFFFF`** | **`5,248 KiB`** | **Bank B + remainder: 100% erased (`0xFF`) — zero non-`0xFF` bytes anywhere `>= 0x2E0000`** |

Comparison of `32m2v-spi-backup.bin[0x000000:0x2DE864]` vs `/tmp/opencode/32m2v-fw/stock_MERGE.bin`: **`0` differences (bit-exact match)**.

### 3.2 `sBoot` (`0x000000..0x00FFFF`) & 2nd-Stage Bootloader (`BL2`) Disassembly

1. **No USB Updater Code Runs in `sBoot`:**
   - Although `sBoot` contains unreferenced `.rodata` strings at `0x006D0F..0x006EDC` (`"USB_Init_Configure"`, `"USB Port1 is detected."`, `"updated file in USB is found."`, `"CRC32 of original merge.bin PASS/FAIL"`), raw immediate and disassembly xref scans across the entire `64 KiB` `sBoot` prove **zero code references** to any of them (`0x006D0F..0x006EDC`). All USB flashing runs inside Main R2 (`DrawOsdMenuItem_USBReboot` / `MW_UsbDownload_*`).

2. **Exact Dual-Image Bank Selector (`CheckDualImageCRC` at `sBoot 0x00002000..0x00002196`):**
   - Called from `sBoot` main at `0x0000257B`.
   - **Warm Resume Path (`0x00002018..0x00002056`):** Reads PM sleep status `[0xA0003F00]`. If `== 0x80` (self-refresh resume), reconstructs active bank base from PM mailbox RIU `[0xA00021F0]:[0xA00021EC]` minus `0x00010080`, writes it to `[0xB0000AE8]` (`g_u32DualImageOffset`), and returns `1`.
   - **Cold Boot / Watchdog Reboot Path (`0x00002058..0x00002145`):**
     1. Initializes BDMA/MMIO (`0x00006332`, `0x0000682A`), sets `[0xB0000AEC] = 0` (`g_bFirstImageNewer`, never set to `1` anywhere in `sBoot`).
     2. Reads Bank A's `u32MergeLen` from flash `0x00010020` (`r10 = 0x002DE860` on stock) and computes Bank B's base address (`0x00002075..0x00002080`):
        ```c
        u32DualImageOffset = (u32MergeLen_BankA + 0x10003) & 0xFFFF0000;
        // Stock: (0x002DE860 + 0x10003) & 0xFFFF0000 = 0x002E0000
        ```
        Stores `0x002E0000` into **`[0xB0000AE8]`**.
     3. Reads Bank B's `u32MergeLen_B` from `flash[u32DualImageOffset + 0x00010020]` (`0x002F0020`). Computes `r11 = u32MergeLen_B + 4` and checks `0x1000 <= r11 <= 0x08000000` (`0x000020A2..0x000020B0`). (Erased `0xFFFFFFFF` fails immediately -> jumps to `0x00002131`.)
     4. Copies `flash[0x002E0000 : 0x002E0000 + u32MergeLen_B + 4]` to DRAM `0x01000100` (`0x000021F3`) and runs HW **BDMA CRC32** (`0x00006273`, `poly=0x04C11DB7, seed=0, reflect=0`):
        - **If CRC32 == 0 (`PASS`):** Prints `"CRC32 of dual image merge.bin PASS\r"` (`0x000020E5`), checks `[0xB0000AEC] == 0` (`0x000020ED`), and **keeps `[0xB0000AE8] = 0x002E0000` (BOOTS BANK B!)**.
        - **If CRC32 != 0 (`FAIL`):** At `0x00002131`, sets **`[0xB0000AE8] = 0x00000000`**, prints `"CRC32 of dual image merge.bin FAIL\r"`, and **AUTOMATICALLY FALLS BACK TO BANK A (`0x000000`)!**
     5. Writes `(g_u32DualImageOffset + 0x00010080)` (the selected bank's PM51 offset) into RIU `[0xA00021EC]` (lo16) and `[0xA00021F0]` (hi16) (`0x00002147..0x00002179`). (Main R2 reads this 32-bit RIU register at `0x10F6`!)

3. **2nd-Stage Bootloader (`BL2`, `sBoot[0x88AD : 0x88AD + 0x4B30]` -> DRAM `0x01000100`) & `DoMSDecompression` (`0x010003E8`):**
   - `sBoot` `0x000025C3..0x00002609` copies `BL2` from Bank A's `sBoot[0x88AD..0xD3DC]` to DRAM `0x01000100` and jumps to `0x01000100`.
   - `0x01000100`: Enables I/D caches, initializes bump allocator (`0x02100000`, size `0x00A00000`), calls `DoMSDecompression()` (`0x010003E8`).
   - `DoMSDecompression` (`0x010003E8..0x01000513`):
     1. Reads `bankBase = [0xB0000AE8]` (`0x002E0000` for Bank B or `0x00000000` for Bank A).
     2. Reads the **selected bank's** chunk header at `SPI_BASE + bankBase + 0x00010000`:
        - `u32ROM_START` (`+0x00`), `u32RAM_START` (`+0x04`), `u32RAM_END` (`+0x08`); computes `AP_LEN = u32RAM_END - u32RAM_START`.
     3. BDMA-copies `flash[bankBase + u32ROM_START : bankBase + u32ROM_START + AP_LEN]` -> DRAM `u32RAM_START` (`0x00200000`) (`0x01000448`).
     4. Checks 24-bit magic at `RAM_START + 0x1147 == 0x00DEADBE` (`0x0100044C..0x0100046E`; if mismatch, skips decompression and jumps straight to `0x00200100`).
     5. Reads `UncompressedLen` (`RAM_START + 0x114E`) -> `r10`; computes `decompDest = RAM_START + UncompressedLen` (`r12`).
     6. BDMA-copies the compressed portion `DRAM[decompDest : decompDest + (AP_LEN - UncompressedLen)]` -> scratch DRAM `0x01100000` (`0x01000496..0x010004A2`).
     7. Reads `CompressedLenPlus6` (`RAM_START + 0x114A`) -> `r5`; sets `inLen = CompressedLenPlus6 - 6` (`r11`).
     8. Reads `OriginalFileLength` (`u32_le`) at `0x01100000 + (CompressedLenPlus6 - 6) - UncompressedLen` (`0x010004CB..0x010004F2`) -> `r10`. *(Notice the trailing 2-byte `CRC16` at `+CompressedLenPlus6 - 2` is NOT checked!)*
     9. Calls `MsDecompress(src=0x01100000, dst=decompDest, inLen, outLen, &actualOut)` (`0x01000379` -> zlib `0.95P` `inflateInit2(&z, -15)` -> `inflate(&z, Z_FINISH)`).
     10. Calls `0x010001C2`, which sets `[0xA0201F68] = 0x20`, executes `bg.syncwritebuffer`, and jumps to **`0x00200100`**!

### 3.3 Exact Answers to All USB Update Questions

#### (a) Exact OSD Menu Path & Button Sequence
**No hidden factory/service menu is required!** USB Upgrade is a standard, unconditionally enabled user OSD menu item (confirmed at `0x00494C16` -> `0x004949AD`, which returns `0` = enabled/not grayed out for `Page 0x4F`):

- **OSD Hierarchy (`tblMenus[]` at `0x003405C8`, stride `0x1C`):**
  1. **Open Main OSD (`Page 7` Root -> `Page 13 / 0x0D` MainMenu):** Press the **Menu / Enter** button on the monitor.
  2. **Select the 6th Main Tab (`Page 13 Item[5]` @ `0x00339368`, `y=20` -> `NextPage = 19 / 0x13`):** Navigate Down 5 times to the bottom main tab (**Settings / Setup / Misc**), then press **Enter / Right** to enter `Page 19` (11 items across 2 scroll pages: `Item[0..5]` on scroll page 1, `Item[6..10]` on scroll page 2).
  3. **Select the 9th Item (`Page 19 Item[8]` @ `0x0033A4D0`, 3rd item on scroll page 2 -> `NextPage = 79 / 0x4F`):** Scroll down past the first 6 items onto scroll page 2, then select the 3rd item (**USB Upgrade**, located immediately above `Item[9]` = Reset [`0x004B2755`] and `Item[10]` = Information [`Page 81`]). Press **Enter / Right** to open `Page 79 (0x4F)`.
  4. **Confirm `Yes` (`Page 79 Item[1]` @ `0x0033DD08`):** `Page 79` displays the title (`Item[2]`, non-selectable) and two choices:
     - `Item[0]` (`0x0033DCD0`, `str_id 0x027E`) = **No** (returns to `Page 19`)
     - `Item[1]` (`0x0033DD08`, `str_id 0x027C`, `KeyEvent 0x00337D68`, action `0x004AF5F7`) = **Yes**
     Navigate Down to **Yes** and press **Menu / Enter**.
  5. `0x004AF5F7` checks re-entrancy guard `[0x005B7C6F] != 1`, sets `[0x005B7C6F] = 1`, and calls **`DrawOsdMenuItem_USBReboot(1)` (`0x004A7453`)**.

#### (b) Exact USB Port, Filesystem, Filename, Size & Checksum Requirements

1. **Physical USB Port & Hub Switching (`DrawOsdMenuItem_USBReboot` `0x004A747F..0x004A7532`):**
   - `DrawOsdMenuItem_USBReboot` drives **GPIO `0x420` bit 7 = `1`** (switching the internal USB hub mux from external PC upstream to the MST9U6 internal USB host controller, opposite of `0x004A75DF` which restores `0x420` bit 7 = `0` on failure!) and **`0x440`/`0x442` = `0, 0`** (matching `SetUSBHUB` `0x004AB4D9` default hub path), waits `350 ms` (`0x15E`), initializes MST9U6 **USB Host Port 1** (`u8USBPortNo = 1`, `0x004A7322` / `0x004A72F3` / `0x0045AE0F`), and polls up to `2000` iterations (`0x7D0` in `MW_UsbDownload_Search` `0x004C3CAE`) for a USB mass-storage device on the monitor's **downstream USB-A hub port(s)**.
   - **Operational note:** Insert the USB flash drive into one of the monitor's downstream USB-A ports **before** pressing **Yes**, because the port-1 detection timeout is short (~2 s).

2. **Partition Table & Filesystem (`0x004C3574`, `0x004BCBA0..0x004BD27B`, `0x004BF00C`):**
   - **Partition Table:** Standard **MBR** (`0x55AA` signature at sector 0 offset `0x1FE`, checked at `0x004BCBA6..0x004BCBB6`, partition entries at `+0x1BE` parsed at `0x004BCFBF`).
   - **GPT is REJECTED:** `0x004BCC00..0x004BCC2D` explicitly scans the 4 MBR partition entries for type `0xEE` (GPT protective MBR) and handles/rejects GPT disks; use a classic **MBR** partition table with a single primary partition!
   - **Filesystem (`0x004BF00C..0x004BF06A`):** Supports **`FAT12`**, **`FAT16`**, and **`FAT32`** only (`memcmp` against `"FAT12"`, `"FAT16"`, `"FAT32"`). **No exFAT, no NTFS.** Use **MBR + FAT32** (512-byte sectors).

3. **Exact Filename (`0x004C48C5..0x004C4907` & `_MW_UsbDownload_SearchFileInRoot` `0x004C3692`):**
   - Path/Filename: **`MERGE.BIN`** in the **root directory** (string at `0x0059FA14`, copied to `MW_UsbDownload_Init` with `bAPBinFlag = 0`).
   - **Case-insensitive:** `0x004C37A7..0x004C37CB` converts lowercase ASCII `'a'..'z'` (`0x61..0x7A`) to uppercase (`-0x20`) on both the target filename and the FAT directory entry before comparing. (`MERGE.BIN` uppercase is still recommended.)

4. **Exact Size & Integrity Checks Performed by the USB Updater (`0x004C3942..0x004C3A98`):**
   - **File Size Check (`0x004C39BA..0x004C39EC`):** Must satisfy `0 < file_size <= min(u32FlashSize, u32DRAMLen)` where:
     - `u32DRAMLen = 0x00400000` (`4,194,304` B = 4 MiB, DRAM staging buffer `0x0132A000..0x0172A000`)
     - `u32FlashSize = detected_spi_size - 0x20000` (`0x007E0000` on 8 MiB flash)
     - Effective USB updater cap: **`<= 4,194,304` B (`0x400000`)** (and since Bank B starts at `0x2E0000` on an 8 MiB chip, `0x2E0000 + 0x400000 = 0x6E0000 < 0x800000`, so any valid `<= 4 MiB` image fits safely inside Bank B!).
   - **Whole-File BDMA CRC32 Check (`0x004C3A2B..0x004C3A42`):** Calls `0x004C4D74(0x0132A000, file_size, 0x04C11DB7, 0, 0, 0)`. The HW BDMA CRC32 (`poly=0x04C11DB7, seed=0, reflect=0, xorout=0`) over the **entire `file_size` bytes** (including the 4-byte Big-Endian CRC32 appended at the end) **MUST equal `0x00000000`**.
   - **No other magic/CRC check** is executed by the Main R2 USB updater itself before flashing — however, `sBoot` and `BL2` strictly validate the chunk header, `0x00DEADBE`, DEFLATE stream, and `BinInfo` on reboot!

#### (c) CRITICAL SAFETY QUESTION: Does USB Update Flash ONLY Bank B, Leaving Bank A Untouched?

**YES — 100% DISASSEMBLY-PROVEN!**
1. `MW_UsbDownload_Entry` (`0x004C48B5`) passes **`bAPBinFlag = 0`** (`0x004C495A: bn.sw 0xc(r1), r0`) into `MW_UsbDownload_Init` (`0x004C3DFB`). Therefore `[0x005BA9D6]` remains **`0`**.
2. In `MW_UsbDownload_Start` (`0x004C3A9A`):
   - `0x004C3ABA`: `bg.beqi r7, 0x1, 0x004c3b45` (Cases 1/2/3) is **NOT TAKEN**. Execution always takes **Case 4** (`0x004C3AED`).
   - `0x004C3AD6`: Downloads `MERGE.BIN` to DRAM `0x0132A000` and verifies `BDMA_CRC32(file) == 0`. If CRC32 fails, prints `"Error> CRC32 Integrity Check failed !!"` and **returns immediately without erasing or writing a single byte of SPI flash**.
   - `0x004C3AFD`: Calls **`GetDualImageOffset()` (`0x004C34E9`)**:
     - Reads RIU `0x10F6` (`g_u32DualImageOffset + 0x00010080`), subtracts `0x5C` -> `currentBankBase + 0x00010024` (`u32BootSize`), reads `u32BootSize` (`0x00010000`) from flash, adds `0x20` -> **`0x00010020`** (**ALWAYS Bank A's `u32MergeLen`**, even when already booted from Bank B!), reads `0x002DE860`, and returns **`(0x002DE860 + 0x10003) & 0xFFFF0000 = 0x002E0000`**.
   - `0x004C3B1F..0x004C3B31`: Calls `0x00482083(1, r4 = 0x002E0000, r5 = 0x0132A000, r6 = file_size, r7 = 0)` -> `0x00481664(...)`:
     - Erases `ceil(file_size / 0x1000)` 4 KiB sectors starting at **`0x002E0000`** (`0x004816DB..0x00481754`).
     - Unprotects SPI flash (`0x004805DC`) and programs `file_size` bytes from DRAM `0x0132A000` starting at **`0x002E0000`** (`0x0048175F..0x00481F76`).
     - **Bank A (`0x000000..0x2DE864`) is NEVER erased or written.**
   - `0x004820BC..0x004820CB`: Arms the hardware watchdog timer (`RIU 0x2C08 = 0x00B71B00`) and spins (`bt.j 0x004820cb`), forcing a clean cold reset into `sBoot`.
3. **Failure Modes:**
   - **Bad CRC32 on USB stick:** Rejected in DRAM before flash erase; Bank A and Bank B untouched.
   - **Power loss / flash write error mid-update:** On next boot, `sBoot` `CheckDualImageCRC()` (`0x00002000`) sees Bank B's BDMA CRC32 != 0 and **automatically boots stock Bank A (`0x000000`)**!
   - **Important Caveat (Post-Boot Hang):** If a flashed Bank B image has a valid `WHOLE_CRC32` (passes `sBoot`) **and** crashes/hangs *after* `BL2` jumps to `0x00200100` (before OSD works), `sBoot` has **no** boot-attempt rollback counter — it will continue booting Bank B until recovered via SPI ISP (erasing just the first 4 KiB sector at `0x2E0000` or `0x2F0000` immediately restores stock Bank A!).

#### (d) Complete Header, `BinInfo`, and Trailer Requirements When DEFLATE Stream Length Changes

When `main_r2_full_decomp.bin` is patched and recompressed with raw DEFLATE (`wbits=-15`), the compressed length `D` (stock `869,220` B) may change. Let `U = 0x001B77D8` (`UncompressedLen`), `AP_LEN = U + D + 6`, `ROM_START = 0x00040080`, `RAM_START = 0x00200000`:

| Field | Location (in `MERGE.BIN`) | Required Value | Checked By |
|---|---|---|---|
| `u32ROM_START` | `0x010000` (LE u32) | `0x00040080` | `sBoot` `InitDataSection`, `BL2` `DoMSDecompression` |
| `u32RAM_START` | `0x010004` (LE u32) | `0x00200000` | `sBoot` `InitDataSection`, `BL2` `DoMSDecompression` |
| `u32RAM_END` | `0x010008` (LE u32) | `0x00200000 + AP_LEN` | `BL2` `0x01000428` (`AP_LEN = RAM_END - RAM_START`) |
| `u32ROM_END` | `0x01000C` (LE u32) | `0x00040080 + AP_LEN` | Metadata consistency (`ROM_START + AP_LEN`) |
| `u32AP_CRC32` | `0x010014` (LE u32) | `mstar_crc32(MERGE[0x040080 : ROM_END])` | Build/tooling integrity (update AFTER patching `BinInfo`!) |
| `u32MergeLen` | `0x010020` (LE u32) | `len(MERGE.BIN) - 4` (must be `0x1000 <= len <= 0x400000`) | `sBoot` `0x00002099` (`CheckDualImageCRC` reads `bankB + 0x10020`) |
| `u32BootSize` | `0x010024` (LE u32) | `0x00010000` | Main R2 `GetDualImageOffset` (`0x004C3503`) |
| `Magic` | `0x0411C7` (`+0x1147`, 3 B LE) | `0x00DEADBE` (`BE AD DE`) | `BL2` `0x0100044C..0x0100046E` |
| `CompressedLenPlus6` | `0x0411CA` (`+0x114A`, LE u32) | `AP_LEN` (`U + D + 6`) | `BL2` `0x010004A6..0x010004D4` |
| `UncompressedLen` | `0x0411CE` (`+0x114E`, LE u32) | `0x001B77D8` | `sBoot` `0x000023B2`, `BL2` `0x01000471` |
| **`BinInfo` Entry 0 (`0x610B`)** | **`0x042090` (`0x00202010`, BE u32)** | Flash offset of `MST9U6_SECU` (stock `0x002CBBC8`, len `0x10008`) | **Main R2 `GetBinInfo` (`0x004C49B8`) — HDCP 1.4/2.x!** |
| **`BinInfo` Entry 1 (`0xC00B`)** | **`0x04209B` (`0x0020201B`, BE u32)** | Flash offset of `LDR6020` (stock `0x002DBBD0`, len `0x2C88`) | **Main R2 `GetBinInfo` (`0x004C49B8`) — USB-PD!** |
| **`BinInfo` Entry 2 (`0xD000`)** | **`0x0420A6` (`0x00202026`, BE u32)** | Flash offset of End Trailer (stock `0x002DE858`, len `0x8`) | **Main R2 `GetBinInfo` (`0x004C49B8`)** |
| `OriginalFileLength` | `ROM_END - 6` (LE u32) | `0x001F8C08` (`2,067,464` B) | `BL2` `0x010004D7..0x010004F2` |
| `AP CRC16` | `ROM_END - 2` (BE u16) | `mstar_crc16(AP[:-2])` | Not verified by `sBoot`/`BL2`; keep updated cleanly |
| `0x2DE858` Trailer (`BinID 0xD000`) | `u32MergeLen - 8` (8 B) | `55 AA AB CD 00 00 BB B7` (`0xBBB7 = mstar_crc16(55 AA AB CD 00 00)`) | Constant 8-byte trailer block |
| `WHOLE_CRC32` | `u32MergeLen` (last 4 B, **BE u32**) | `mstar_crc32(MERGE[0 : u32MergeLen])` (so `mstar_crc32(MERGE) == 0`) | **USB updater (`0x004C3A3E`) AND `sBoot` (`0x000020D4`)!** |

**Recommended Zero-Shift Repacking Strategy (Important for `unpack_fw.py`):**
- `unpack_fw.py` currently shifts `MST9U6_SECU` and `LDR6020` without updating the 3 Big-Endian offsets in `0x00202000` (`0x042090`, `0x04209B`, `0x0420A6`), and aligns `SECU` to 64 B (`0x2CBC00`) instead of preserving the 8-byte-aligned `BinID 0x610B` start (`0x2CBBC8`, which includes 56 leading zero bytes before `0x2CBC00`).
- **Best practice:** If the recompressed `AP_C.bin` satisfies `0x040080 + AP_LEN <= 0x2CBBC8` (i.e., `D <= 869,226` B — easily achieved at zlib level 9 or zopfli), **zero-pad `ROM_END..0x2CBBC8`** and copy stock `MERGE[0x2CBBC8:0x2DE860]` verbatim! That preserves `BinInfo` (`0x00202000`), `MST9U6_SECU`, `LDR6020`, `BinID 0xD000`, and `u32MergeLen = 0x002DE860` bit-for-bit, requiring updates only to `u32RAM_END`, `u32ROM_END`, `u32AP_CRC32`, `CompressedLenPlus6`, `OriginalFileLength`, `AP CRC16`, and `WHOLE_CRC32`.
- If `0x040080 + AP_LEN > 0x2CBBC8`, align `secu_bin_start = (ROM_END + 7) & ~7`, copy `MERGE[0x2CBBC8:0x2DE860]` verbatim right there, and update all 3 Big-Endian offsets in `0x042090` (`secu_bin_start`), `0x04209B` (`secu_bin_start + 0x10008`), and `0x0420A6` (`secu_bin_start + 0x12C90`) **before** computing `u32AP_CRC32` and `WHOLE_CRC32` (and set `u32MergeLen = secu_bin_start + 0x12C98`).