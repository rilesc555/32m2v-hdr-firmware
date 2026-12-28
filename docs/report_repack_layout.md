# INNOCN 32M2V (MStar MST9U6, FW M001 20260226) — Image Layout, Pointer Audit, Repack Round-Trip & Option 1 Patch Review

**Scope:** 100% local read-only disk analysis of `/tmp/opencode/32m2v-fw/stock_MERGE.bin` (3,008,612 B), `/tmp/opencode/32m2v-fw/stock_000000_2E0000.bin` (3,014,656 B), `/tmp/opencode/32m2v-fw/main_r2_full_decomp.bin` (2,067,464 B), `/tmp/opencode/32m2v-fw/unpack_fw.py`, `/tmp/opencode/32m2v-fw/re_hdr_flow.py`, and `/tmp/opencode/32m2v-fw/report_hdr_flow.md`. No hardware was touched; stock files were not modified.

**Verification script:** `/tmp/opencode/32m2v-fw/verify_layout.py` (all checks PASS).

---

## Executive Summary of Critical Findings

1. **MStar `BinInfo` Table Discovered at AP `+0x2000` (Flash `0x042080`, DRAM `0x00202000`):**
   Main R2 does **not** hardcode `0x2CBC00` or `0x2DBBD4`. Instead, `Get_BinInfo()` (`0x004C49B8`) parses a 3-entry MStar BinIDPack table at DRAM `0x00202000` (`"TEL\x09"`, `BinCount = 3`, 11-byte BE entries `>HIIB`):
   - `Entry[0]` (`BinID = 0x610B`, `MST9U6_SECU`): **Flash `0x002CBBC8`**, **Len `0x00010008`** (`65,544 B`), `CRC16 = 0x8EEA`. Its AEON R2 reset vector sits at `0x2CBBC8 + 0x100 = 0x2CBCC8` and exception vector at `0x2CBBC8 + 0x200 = 0x2CBDC8`. Earlier assumptions that SECU started at `0x2CBC00` were off by +56 bytes!
   - `Entry[1]` (`BinID = 0xC00B`, `LDR6020` USB-PD): **Flash `0x002DBBD0`**, **Len `0x00002C88`** (`11,400 B`), `CRC16 = 0x6139`. The 4 zero bytes at `0x2DBBD0..0x2DBBD3` are the start of `BinID 0xC00B`, NOT an inter-section gap!
   - `Entry[2]` (`BinID = 0xD000`, End-of-BinPack sentinel): **Flash `0x002DE858`**, **Len `0x00000008`** (`8 B`), **`CRC16 = 0xBBB7`**.
2. **`0x0000BBB7` at `0x2DE85C` Solved 100%:**
   `0x2DE858..0x2DE85F` (`55 AA AB CD 00 00 BB B7`) is literally `BinInfo Entry[2]` (`BinID = 0xD000`, 8 bytes): 4-byte end magic `55 AA AB CD` + 2 zero pad bytes `00 00` + 2-byte MStar CRC16 (`poly=0x8005, init=0`) over those 6 bytes: `mstar_crc16(b"\x55\xaa\xab\xcd\x00\x00") == 0xBBB7` (residue `0x0000`). It is a **constant**, independent of the rest of the firmware.
3. **Verdict — KEEP `MST9U6_SECU` (`0x2CBBC8`), `LDR6020` (`0x2DBBD0`), and `0xD000` (`0x2DE858`) AT THEIR EXACT ORIGINAL OFFSETS:**
   - With `zlib.compressobj(level=9, wbits=-15, memLevel=7)` (instead of default `memLevel=8`!), unmodified `main_r2_full_decomp.bin` compresses to **868,389 B** (`-831 B` vs stock 869,220 B), giving **`+837 B` of headroom** before `0x2CBBC8` (and **`+830 B`** with Option 1 patches applied!).
   - Keeping `0x2CBBC8..0x2DE860` completely fixed (zero-padding `[new_ROM_END : 0x2CBBC8]` to match stock's 6-byte `0x00` pad `[0x2CBBC2 : 0x2CBBC8]`) leaves the `BinInfo` table at `AP +0x2000`, `MST9U6_SECU`, `LDR6020`, `0xD000`, `u32MergeLen = 0x2DE860`, total image size `0x2DE864`, and dual-image alignment (`0x2E0000`) **100% untouched and bit-exact**.
4. **Six Serious Bugs Found in `unpack_fw.py` Repacker:**
   - **(Critical #1) Shifts `MST9U6_SECU` and `LDR6020` without updating `BinInfo` (`AP +0x2000`)** — breaks HDCP (`0x610B`) and USB-PD (`0xC00B`) loading in Main R2!
   - **(Critical #2) Uses default `memLevel=8` in `zlib.compressobj(level=9, wbits=-15)`** — produces `870,692 B` (`+1,472 B` larger than stock), overflowing `0x2CBBC8` by `1,466 B`! Switching to `memLevel=7` gives `+837 B` headroom.
   - **(Critical #3) Wrong slice boundaries for `SECU` (`0x2CBC00..0x2DBBD0`, missing 56 leading bytes!) and `LDR6020` (`0x2DBBD4..0x2DE858`, missing 4 leading bytes!)** — shifts SECU's internal `SECU+0x1000` header read at `0x004BAC05` by 56 bytes!
   - **(Bug #4) `cmd_repack()` `assert unpacked2 == unpacked` fails whenever `AP_LEN` changes**, because `repack_ap_blob()` updates `prefix[+0x114A..+0x114D]` (`CompressedLenPlus6`).
   - **(Bug #5) `AP CRC16` (`0x3CFB` at `0x2CBBC0`) does NOT equal `mstar_crc16(AP[:-2])` (`0xCBF0`) on stock firmware** (because `BinIDPack` patched `+0x2000` after `mscompress` ran, and `sBoot` `DoMSDecompression` never checks `AP CRC16`). `cmd_verify()` prints `no` for stock AP CRC16.
   - **(Bug #6) `load_merge_image()` reads legacy split files (`dump_000000_020000.bin` + `dump_020000_200000.bin` + `dump_200000_2E0000.bin`)** instead of `stock_MERGE.bin`.
5. **Option 1 Patch Review Against `main_r2_full_decomp.bin` — Two Important Findings:**
   - **All 9 Option 1 patch sites match `main_r2_full_decomp.bin` 100% bit-for-bit**, and **neither Cave 1 (`0x004D8632..0x004D8680`) nor Cave 2 (`0x004D86D1..0x004D8720`) has any code or data reference anywhere in the entire 3.86 MiB `main_full` (`0x00200000..0x005B03E0`)** except jump table slots `0x0059FA54` and `0x0059FA4C`. Bit 15 (`0x8000`) of `g_Flags_5B7C82` (`0x005B7C82`) is verified 100% unused across the entire binary.
   - **CRITICAL CLEANUP (`0x003BD834`):** Inspecting the newly recovered prefix proves `0x003BD834` is **NOT** a hardware-enable function — it is a 14-byte thunk that literally calls `bg.jal 0x004a46ef` (`msHDR_SwitchState`) and returns! Cave 1's `bg.jal 0x003bd834(win, 1)` therefore invokes `msHDR_SwitchState(win, 1)` immediately before tail-calling `msHDR_SwitchState(win, 1|6)` (double-switching PQ, or switching PQ then HLG!). Removing that call makes Cave 1 **41 bytes** (down from 69 B, 38 B spare) and eliminates redundant/double state transitions.
   - **Edge cases verified:** (a) Stock `0x004A4D3F..0x004A4D46` (`LD_Set_GlobalGain(1, 0)`) **does** clobber non-zero SDR Local Dimming (`UserPref->LocalDimming[0] in 1..5`) after `msHDR_ExitToSDR` -> `SetColorMode()` has already restored the exact SDR LD gain from `0x00330B90[level]`; NOP'ing those 8 bytes preserves SDR LD cleanly. (b) Changing *any* OSD setting while Auto-HDR is active triggers `SaveMonitorSetting` (`0x004A8A92` -> `0x004A8A87`, saving `UserPref[0x38..0x2D5]`), which would persist RAM `UserPref->HDRMode = 1` to NVRAM; and manually changing OSD HDR via `AdjustHDR` (`0x004B2E08`) leaves `g_bAutoHdrEngaged` (bit 15) set unless cleared.

---

## 1. Exhaustive Image Layout & Pointer Audit (`stock_MERGE.bin`)

### 1.1 Complete Flash Map (`0x000000..0x2DE864`, 3,008,612 B)

`stock_MERGE.bin` is the exact first `0x2DE864` bytes of `stock_000000_2E0000.bin` (`0x2E0000` B); the remaining `6,044 B` (`0x2DE864..0x2DFFFF`) are all `0xFF`.

| Flash Range | Size | Region | Checksum / Verification |
|---|---:|---|---|
| `0x000000..0x00FFFF` | `0x10000` (65,536 B) | `sBoot` (Stage 1 `0x0000..0x88AC` + Stage 2 `0x88AD..0xD3DD`, loaded to `0x01000100`) | Covered by whole-image BDMA CRC32 |
| `0x010000..0x01007F` | `0x80` (128 B) | Chunk Header (LE dwords) | 8 non-zero dwords (table below) |
| `0x010080..0x01FFFF` | `0xFF80` (65,408 B) | PM51 8051 standby MCU (`0x010080..0x01B75B` code; `0x01B75C..0x01FFFF` `0xFF`) | Covered by whole-image BDMA CRC32 |
| `0x020000..0x03FFFF` | `0x20000` (131,072 B) | Secondary 8051 / PM banks (`0x020060..0x021E82` & `0x030080..0x031E82`, `"Apr 11 2025 21:21:41"`; rest `0xFF`) | Covered by whole-image BDMA CRC32 |
| `0x040000..0x04007F` | `0x80` (128 B) | Pre-AP `0xFF` pad | All `0xFF` |
| `0x040080..0x1F7857` | `0x1B77D8` (1,800,152 B) | Main R2 AP **Uncompressed Prefix** -> DRAM `0x00200000..0x003B77D7` | Contains `MS_IMG_INFO` (`+0x1100`) & `BinInfo` (`+0x2000`) |
| `0x1F7858..0x2CBBBB` | `0xD4364` (869,220 B) | Main R2 AP **Raw DEFLATE Stream** (`wbits=-15`) -> DRAM `0x003B77D8..0x005B03DF` (`main_r2_full_decomp.bin`, 2,067,464 B) | Bit-exact inflate (`unused_data = 0`) |
| `0x2CBBBC..0x2CBBC1` | `6 B` | AP Trailer: `u32_le OriginalFileLength = 0x001F8C08` + `u16_be CRC16 = 0x3CFB` | `AP CRC32` (`0x040080..0x2CBBC2`) = `0x5DB76F65` (PASS); `AP CRC16` ignored by `sBoot` |
| `0x2CBBC2..0x2CBBC7` | `6 B` | Inter-section zero pad to 8-byte alignment (`align8(0x2CBBC2) = 0x2CBBC8`) | All `0x00` |
| `0x2CBBC8..0x2DBBCF` | `0x10008` (65,544 B) | **`BinInfo[0]` (`BinID 0x610B`): `MST9U6_SECU`** Secure R2 (`+0x100` reset vector @ `0x2CBCC8`, `+0x1000` header @ `0x2CCBC8`, `0x2DBBC8..0x2DBBCD` 6B `0x00` pad) | `mstar_crc16(blob[:-2]) == 0x8EEA` @ `0x2DBBCE` (PASS, residue `0`) |
| `0x2DBBD0..0x2DE857` | `0x2C88` (11,400 B) | **`BinInfo[1]` (`BinID 0xC00B`): `LDR6020`** USB-PD FW (4B `0x00` header @ `0x2DBBD0`, `"LDR6020..."` @ `0x2DBBD4`, payload XOR `0x9C`) | `mstar_crc16(blob[:-2]) == 0x6139` @ `0x2DE856` (PASS, residue `0`) |
| `0x2DE858..0x2DE85F` | `0x8` (8 B) | **`BinInfo[2]` (`BinID 0xD000`): End Magic** `55 AA AB CD 00 00 BB B7` | `mstar_crc16(55 AA AB CD 00 00) == 0xBBB7` @ `0x2DE85E` (PASS, residue `0`) |
| `0x2DE860..0x2DE863` | `4 B` | Whole-image **BDMA CRC32** (BE): `D4 EA 11 12` | `mstar_crc32(merge[:-4]) == 0xD4EA1112`; `mstar_crc32(merge) == 0x00000000` (PASS) |

### 1.2 Every Non-Zero Field in Chunk Header (`0x010000..0x01007F`)

Every other dword in `0x010000..0x01007F` is `0x00000000`.

| Offset | Flash Addr | Value (LE `u32`) | Raw Bytes | Verified Reader(s) & Role |
|---|---:|---:|---|---|
| `+0x00` | `0x010000` | `0x00040080` | `80 00 04 00` | `u32ROM_START`: read by `sBoot` `InitDataSection` (`0x2398`) & `DoMSDecompression` (`0x8BE2`) |
| `+0x04` | `0x010004` | `0x00200000` | `00 00 20 00` | `u32RAM_START`: read by `sBoot` `InitDataSection` (`0x23A9`) & `DoMSDecompression` (`0x8BC3`) |
| `+0x08` | `0x010008` | `0x0048BB42` | `42 bb 48 00` | `u32RAM_END` (`RAM_START + AP_LEN`): read by `sBoot` `DoMSDecompression` (`0x8BD1`) to compute `AP_LEN = u32RAM_END - u32RAM_START` |
| `+0x0C` | `0x01000C` | `0x002CBBC2` | `c2 bb 2c 00` | `u32ROM_END` (`ROM_START + AP_LEN`): keep updated to `0x040080 + new_AP_LEN` |
| `+0x14` | `0x010014` | `0x5DB76F65` | `65 6f b7 5d` | `u32AP_CRC32` = `mstar_crc32(flash[ROM_START : ROM_END])` (verified exact match) |
| `+0x20` | `0x010020` | `0x002DE860` | `60 e8 2d 00` | `u32MergeLen`: read by `sBoot` `CheckDualImageCRC` (`0x2072`, `0x2095`) & Main R2 `0x004C350A` (`bin file size before align:0x%x`). Dual-image offset = `(u32MergeLen + 0x10003) & 0xFFFF0000 = 0x002E0000`. |
| `+0x24` | `0x010024` | `0x00010000` | `00 00 01 00` | `u32BootSize` (`64 KiB`) |
| `+0x60` | `0x010060` | `0x1A021A0E` | `0e 1a 02 1a` | Build timestamp `[hour=14, day=26, month=02, year=26]` = **2026-02-26 14:xx** (`FW M001 20260226`) |

### 1.3 AP Uncompressed Prefix Headers (`MS_IMG_INFO` & `BinInfo`)

**`MS_IMG_INFO` at AP `+0x1100..+0x1152` (Flash `0x041180..0x0411D2`, DRAM `0x00201100..0x00201152`):**
- `+0x1100` (`0x041180`): `78 56 aa 55` — `u32_le MAGIC_ID = 0x55AA5678` (checked by Main R2 `0x004C4A97`)
- `+0x110C` (`0x04118C`): `b9 14 00 00` (`0x000014B9`)
- `+0x1114` (`0x041194`): `01 00 01 00 01 00 dc fe 9e 02 4c 2d`
- `+0x1120` (`0x0411A0`): `"QMD55MWWAC-3333\0"`
- `+0x1132` (`0x0411B2`): `"PANEL_NAME\0"`
- `+0x1147` (`0x0411C7`): `be ad de` — `u24_le MAGIC_MSCOMPRESS = 0x00DEADBE` (checked by `sBoot` `0x8BF9..0x8C18`)
- `+0x114A` (`0x0411CA`): `42 bb 28 00` — `u32_le CompressedLenPlus6 = 0x0028BB42 == len(AP)` (read by `sBoot` `0x8C53..0x8C75`; `comp_end = CompressedLenPlus6 - 6`)
- `+0x114E` (`0x0411CE`): `d8 77 1b 00` — `u32_le UncompressedLen = 0x001B77D8` (1,800,152 B; read by `sBoot` `InitDataSection` `0x23B2` and `DoMSDecompression` `0x8C1E`)

**`BinInfo` Table at AP `+0x2000..+0x2039` (Flash `0x042080..0x0420B9`, DRAM `0x00202000..0x00202039`):**
```text
+0x2000: 54 45 4c 09 58 33 69 00 00 7b 00 00 00 03       ; Magic="TEL\x09", header, u16_be BinCount=0x0003
+0x200E: 61 0b  00 2c bb c8  00 01 00 08  00             ; Entry[0]: BinID=0x610B, Addr=0x002CBBC8, Len=0x00010008, Flag=0
+0x2019: c0 0b  00 2d bb d0  00 00 2c 88  00             ; Entry[1]: BinID=0xC00B, Addr=0x002DBBD0, Len=0x00002C88, Flag=0
+0x2024: d0 00  00 2d e8 58  00 00 00 08  00             ; Entry[2]: BinID=0xD000, Addr=0x002DE858, Len=0x00000008, Flag=0
+0x202F: f0 00  cc cc cc cc  cc cc cc cc  cc             ; Terminator: BinID=0xF000 + 9x 0xCC
```

### 1.4 AP DEFLATE Trailer & Why `0x3CFB` Differs from `mstar_crc16(AP[:-2])`

- At `ROM_END - 6` (`0x2CBBBC`): `u32_le OriginalFileLength = 0x001F8C08` (`2,067,464 B`, verified exact match to `len(main_r2_full_decomp.bin)`).
- At `ROM_END - 2` (`0x2CBBC0`): `u16_be = 0x3CFB`.
- Direct calculation gives `mstar_crc16(AP[:-2]) = 0xCBF0 != 0x3CFB`. Why? In MStar's build pipeline, `mscompress` runs **before** `BinIDPack` patches the `BinInfo` table (`+0x2000`) and image metadata inside the uncompressed prefix (because `BinInfo` entries like `0x002CBBC8 = align8(ROM_START + len(AP_C.bin))` can only be computed *after* compression!). `BinIDPack` then recomputes `u32AP_CRC32` (`+0x14`) and whole-image `BDMA_CRC32` (`0x2DE860`), leaving the earlier `mscompress` CRC16 untouched.
- **Disassembly proof (`sBoot 0x8C75..0x8CBC`):** `DoMSDecompression` subtracts `6` from `CompressedLenPlus6`, reads the 4-byte `OriginalFileLength` at `comp_end`, and **never reads or checks** the 2-byte `CRC16` at `comp_end + 4`. Writing `mstar_crc16(new_ap_body)` on repack is still clean and self-consistent.

### 1.5 Mystery Trailer `0x0000BBB7` (`0x2DE85C`) — Solved

`0x2DE858..0x2DE85F` (`55 AA AB CD 00 00 BB B7`) is **`BinInfo Entry[2]` (`BinID = 0xD000`, `Len = 8`)**:
- `0x2DE858..0x2DE85B`: `55 AA AB CD` (4-byte end-of-pack sentinel payload)
- `0x2DE85C..0x2DE85D`: `00 00` (2-byte zero pad to 8-byte alignment)
- `0x2DE85E..0x2DE85F`: `BB B7` = **`mstar_crc16(b"\x55\xaa\xab\xcd\x00\x00")`** (`poly=0x8005, init=0, non-reflected`), giving `mstar_crc16(b"\x55\xaa\xab\xcd\x00\x00\xbb\xb7") == 0x0000`.
- It is **not** a whole-image checksum; it is a fixed constant (`55 AA AB CD 00 00 BB B7`) that must simply remain intact at `0x2DE858`.

### 1.6 Pointer & Reference Audit Across `stock_MERGE.bin` & Full Main R2 (`main_full`)

Exhaustive raw LE/BE 32-bit scans and full AEON R2 disassembly scans across `sBoot` (`0x000000..0x00FFFF`), `PM51` + `0x20000..0x40000`, and the entire 3.86 MiB `main_full` (`0x00200000..0x005B03E0`):

- **`0x002CBBC8` (`MST9U6_SECU`), `0x002DBBD0` (`LDR6020`), `0x002DE858` (`0xD000`):** Appear **ONLY** in the `BinInfo` table (`0x042090`, `0x04209B`, `0x0420A6` BE). Zero occurrences in `sBoot`, `PM51`, `0x20000..0x40000`, or anywhere else in `main_full`.
- **`0x002CBC00`, `0x002DBBD4`:** **Zero** occurrences anywhere in `stock_MERGE.bin` or `main_full` (confirming they were not the real section starts!).
- **`0x00040080` (`ROM_START`), `0x0048BB42` (`RAM_END`), `0x002CBBC2` (`ROM_END`), `0x002DE860` (`u32MergeLen`):** Appear **ONLY** in Chunk Header (`0x010000`, `0x010008`, `0x01000C`, `0x010020`).
- **`0x0028BB42` (`AP_LEN`):** Appears **ONLY** at `MS_IMG_INFO + 0x114A` (flash `0x0411CA`).
- **How Main R2 actually loads `SECU` and `LDR6020`:**
  - `Get_BinInfo()` (`0x004C49B8`) reads `BinCount` at DRAM `0x0020200C..0x0020200D` and scans 11-byte BE entries at `0x0020200E + i * 11`, adding dual-image flash base (`r28`, `0` for image 0) and rounding length up to 8 bytes.
  - **`0x004BABBC` (SECU R2 loader):** Calls `Get_BinInfo(0x610B)` -> receives `FlashAddr = 0x002CBBC8`, `Len = 0x10008`; then reads `SECU+0x1000` (`0x2CCBC8`: `0xFFC0D1C0`, `0xFFC0EAF0`) directly from memory-mapped SPI flash!
  - **`0x0046B336` (LDR6020 USB-PD loader):** Calls `Get_BinInfo(0xC00B)` (`bg.addi r7, r0, -0x3ff5`) -> receives `FlashAddr = 0x002DBBD0`, `Len = 0x2C88`; subtracts 8 (`0x2C80`) and reads `0x2C80` bytes from flash `0x002DBBD0` via `0x004C515B`.
  - **`0x004BAF33` (generic `Get_BinInfo` wrapper):** Called by `0x0046A1B5`.

### 1.7 Architectural Decision: Keep Fixed Offsets (`0x2CBBC8` / `0x2DBBD0` / `0x2DE858`) vs Shift

**Verdict: KEEP `MST9U6_SECU` at `0x2CBBC8`, `LDR6020` at `0x2DBBD0`, and `0xD000` at `0x2DE858` (zero-padding `[new_ROM_END : 0x2CBBC8]`) — DO NOT SHIFT THEM.**

Hard binary evidence:
1. `zlib(level=9, wbits=-15, memLevel=7)` produces a DEFLATE stream **831 bytes smaller than stock** (unmodified) and **824 bytes smaller than stock** (Option 1 patched), leaving **`+830 B` of headroom** before `0x2CBBC8`. Shifting is completely unnecessary.
2. Keeping fixed offsets leaves `BinInfo` (`0x042080..0x0420B9`), `MST9U6_SECU` (`0x2CBBC8..0x2DBBD0`), `LDR6020` (`0x2DBBD0..0x2DE858`), `0xD000` (`0x2DE858..0x2DE860`), `u32MergeLen` (`0x002DE860`), total image length (`0x002DE864`), and dual-image alignment (`0x002E0000`) **100% bit-exact to stock**.
3. `0x00` padding in `[new_ROM_END : 0x2CBBC8]` matches stock's exact `0x00` fill in `[0x2CBBC2 : 0x2CBBC8]` and is fully covered by the recomputed whole-image `BDMA_CRC32` at `0x2DE860`. (Note: shifting would *only* ever be needed if a massive future patch overflowed `0x2CBBC8`, in which case `BinInfo` entries `0x042090`, `0x04209B`, `0x0420A6` AND `u32MergeLen` would all have to be updated together, with `SECU` aligned to 8 bytes!)

---

## 2. Round-Trip Repack Test & `unpack_fw.py` Bug Audit

### 2.1 `zlib.compressobj(wbits=-15)` Sweep on Unmodified `main_r2_full_decomp.bin`

Stock raw DEFLATE stream: **`869,220 B` (`0xD4364`)**, `ROM_END = 0x2CBBC2` (`6 B` before `SECU @ 0x2CBBC8`).
Every configuration below was round-trip decompressed via `zlib.decompressobj(-15)` and verified **100% bit-exact** to `main_r2_full_decomp.bin` (`2,067,464 B`, `unused_data = 0`).

| `level` | `memLevel` | Compressed Size | Delta vs Stock | New `ROM_END` | Headroom to `0x2CBBC8` | Fits Fixed Layout? |
|---:|---:|---:|---:|---:|---:|---|
| 6 | 7 | 870,608 B (`0xD48D0`) | `+1,388 B` | `0x2CC12E` | `-1,382 B` | NO (overflow) |
| 6 | 8 | 873,284 B (`0xD5344`) | `+4,064 B` | `0x2CCBA2` | `-4,058 B` | NO (overflow) |
| 6 | 9 | 876,050 B (`0xD5E12`) | `+6,830 B` | `0x2CD670` | `-6,824 B` | NO (overflow) |
| 7 | 7 | 869,700 B (`0xD4544`) | `+480 B` | `0x2CBDA2` | `-474 B` | NO (overflow) |
| 7 | 8 | 872,172 B (`0xD4EEC`) | `+2,952 B` | `0x2CC74A` | `-2,946 B` | NO (overflow) |
| 7 | 9 | 874,912 B (`0xD59A0`) | `+5,692 B` | `0x2CD1FE` | `-5,686 B` | NO (overflow) |
| 8 | 7 | 868,444 B (`0xD405C`) | `-776 B` | `0x2CB8BA` | **`+782 B`** | **YES** |
| 8 | 8 | 870,774 B (`0xD4976`) | `+1,554 B` | `0x2CC1D4` | `-1,548 B` | NO (overflow) |
| 8 | 9 | 873,513 B (`0xD5429`) | `+4,293 B` | `0x2CCC87` | `-4,287 B` | NO (overflow) |
| 9 | 6 | 868,838 B (`0xD41E6`) | `-382 B` | `0x2CBA44` | **`+388 B`** | **YES** |
| **9** | **7** | **868,389 B (`0xD4025`)** | **`-831 B`** | **`0x2CB883`** | **`+837 B`** | **YES (BEST)** |
| 9 | 8 *(default)* | 870,692 B (`0xD4924`) | `+1,472 B` | `0x2CC182` | `-1,466 B` | NO (overflow!) |
| 9 | 9 | 873,434 B (`0xD53DA`) | `+4,214 B` | `0x2CCC38` | `-4,208 B` | NO (overflow) |

**With Option 1 patches applied** (`171 B` modified in `main_r2_full_decomp.bin`):
- `level=9, memLevel=7`: **`868,396 B` (`0xD402C`)**, `new_ROM_END = 0x2CB88A`, **headroom to `0x2CBBC8` = `+830 B`** (PASS!).
- `level=9, memLevel=6`: `868,889 B` (`0xD4219`), `new_ROM_END = 0x2CBA77`, headroom `+337 B` (PASS).
- `level=9, memLevel=8`: `870,729 B`, **overflows by `-1,503 B`** (FAIL!).

*(Why `memLevel=7` beats `memLevel=8`: smaller deflate Huffman block size of 8,192 symbols instead of 16,384 adapts much better to transitions between AEON R2 code, string pools, and lookup tables.)*

### 2.2 Bugs Found in `/tmp/opencode/32m2v-fw/unpack_fw.py`

Do **NOT** use `unpack_fw.py repack` as-is to build a flashable image; it has 6 bugs:

1. **Shifts `SECU` & `LDR6020` without updating `BinInfo` (`build_merge_image`, lines 253–261):** Computes `secu_start = (len(out) + 0x3F) & ~0x3F` (64-byte alignment) and appends `SECU`/`LDR6020` after the new `ap_blob`, while leaving `BinInfo` at `AP +0x200E` pointing to `0x2CBBC8` / `0x2DBBD0` / `0x2DE858`! Main R2 would load corrupted SECU R2 (breaking HDCP) and corrupted LDR6020 (breaking USB-PD).
2. **Wrong `SECU` and `LDR6020` slice starts (`cmd_repack` lines 428–429, `cmd_selftest` lines 458–459, `cmd_unpack` lines 411–412):** Slices `secu_raw = b2[0x0CBC00:0x0DBBD0]` (missing the first 56 bytes `0x2CBBC8..0x2CBBFF`!) and `ldr_raw = b2[0x0DBBD4:0x0DE858]` (missing the first 4 bytes `0x2DBBD0..0x2DBBD3` and then re-adding 4 zero bytes in `build_merge_image`). Because `SECU` is sliced 56 bytes late, its `+0x100` reset vector and `+0x1000` header would be misaligned by 56 bytes even if `BinInfo` were updated!
3. **Default `memLevel=8` overflows `0x2CBBC8` (`repack_ap_blob`, line 206):** `zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=-15)` omits `memLevel=7`, causing compressed AP to grow by `+1,472 B` (`+1,503 B` with Option 1).
4. **Guaranteed assertion failure in `cmd_repack()` (line 448):** `assert unpacked2 == unpacked` compares the entire prefix+tail against the input `unpacked`, failing whenever the compressed length changes because `repack_ap_blob()` patches `prefix[0x114A:0x114E]` (`CompressedLenPlus6`)! (`cmd_selftest` worked around this on lines 494–496, `cmd_repack` forgot to.)
5. **`AP CRC16` false-negative on stock image (`cmd_verify`, line 373):** Checks `mstar_crc16(ap_blob[:-2]) == 0x3CFB`, which is `0xCBF0 != 0x3CFB` on stock firmware (expected, per §1.4).
6. **Hardcoded split-dump inputs (`load_merge_image`, lines 142–153):** Expects `dump_000000_020000.bin` + `dump_020000_200000.bin` + `dump_200000_2E0000.bin` instead of `stock_MERGE.bin`.

**Exact Required Fields to Update in a Safe Fixed-Offset Repacker:**
- Start from a copy of `stock_MERGE.bin` (keeps `sBoot`, `PM51`, `0x20000..0x4007F`, `BinInfo`, `SECU @ 0x2CBBC8`, `LDR6020 @ 0x2DBBD0`, `0xD000 @ 0x2DE858`, and `u32MergeLen = 0x2DE860` untouched).
- Compress patched `main_r2_full_decomp.bin` with `zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=7)` and assert `new_ROM_END <= 0x2CBBC8`.
- Update `MS_IMG_INFO +0x114A` (`u32_le CompressedLenPlus6 = new_AP_LEN`).
- Write `new_AP_C` (`prefix + deflate + u32_le(orig_tail_len) + u16_be(mstar_crc16(body))`) at `0x040080..new_ROM_END`, and fill `new_ROM_END..0x2CBBC8` with `0x00`.
- Update Chunk Header: `+0x08 u32RAM_END = 0x00200000 + new_AP_LEN`, `+0x0C u32ROM_END = new_ROM_END`, `+0x14 u32AP_CRC32 = mstar_crc32(new_AP_C)`. Leave `+0x20 u32MergeLen = 0x002DE860` unchanged.
- Write `u32_be mstar_crc32(out[:-4])` at `0x2DE860..0x2DE863` and assert `mstar_crc32(out) == 0`.

*(This exact algorithm is implemented and verified end-to-end in `/tmp/opencode/32m2v-fw/verify_layout.py` for both unmodified and Option 1 patched payloads.)*

---

## 3. Option 1 Patch Review Against Full Decompressed Binary (`main_r2_full_decomp.bin`)

### 3.1 Patch Site Verification

Every single Option 1 patch site in `re_hdr_flow.py` (`0x004A52DF`, `0x004A4F6C`, `0x004A4CEB`, `0x004A4B50`, `0x004A4D3B`, `0x0059FA4C`, `0x0059FA54`, `0x004D8632` [69 B], `0x004D86D1` [75 B]) and optional `0x004A4D3F..0x004A4D46` (8 B) was verified **100% byte-for-byte identical** between `main_r2_full_decomp.bin` and the earlier `main_r2_tail.bin`.

### 3.2 Cave XRef & Flag Bit Audit Across Entire 3.86 MiB `main_full` (`0x00200000..0x005B03E0`)

Previously, `0x00200000..0x003DAB6E` could not be scanned for xrefs to the caves. Scanning the **complete** `main_full` (`uncompressed prefix 0x00200000..0x003B77D7` + `full decomp 0x003B77D8..0x005B03DF`):

- **Cave 1 (`0x004D8632..0x004D8680`, 79 B):**
  - Raw 32-bit LE pointer hits in all 3.86 MiB: **ONLY `0x0059FA54` (`0x004D8632`, jump table `case 7`)**.
  - Disassembly hits: one false-positive at `0x003ADE3F` (`d4 95 40 3b` decoded as `bg.bf 0x004d8646`) — verified to be inside a monotonic 32-bit LUT/curve data table (`d6..d5..d4..d3..d2` high bytes every 4 bytes), **not code**.
  - **Result: 100% dead / safe.**
- **Cave 2 (`0x004D86D1..0x004D8720`, 80 B):**
  - Raw 32-bit LE pointer hits in all 3.86 MiB: **ONLY `0x0059FA4C` (`0x004D86D1`, jump table `case 5`)**.
  - External code xrefs: **ZERO**.
  - **Result: 100% dead / safe.**
- **Callers of `msAPI_HDR_Handler` (`0x004D83D0`):** Two additional callers exist in the newly recovered prefix (`0x003BE97E` and `0x003BE9EB`), besides `0x004A47D6`. `0x003BE9EB` passes `r4 = 0` (SDR); `0x003BE97E` passes runtime mode `r15` (never DEMO `5`/`7`, and repointing table slots `5`/`7` to no-op `0x004D848C` safely guards even hypothetical calls).
- **Flag bit 15 (`0x8000`) of `g_Flags_5B7C82` (`0x005B7C82`):** Across all 83 xrefs in the entire 3.86 MiB `main_full`, stock only uses bits `0` (`0x0001`), `2` (`0x0004`), `7` (`0x0080`), and `14` (`0x4000`). **Bit 15 (`0x8000`) has ZERO uses anywhere.**

### 3.3 Newly Recovered Prefix Helper Audit (`0x003BD834`, `0x003BE44B`, `0x003CB33B`)

1. **`0x003BD834` (`msSetHDREnable`) — CRITICAL SIMPLIFICATION FOUND:**
   Disassembly in `main_r2_full_decomp.bin`:
   ```asm
   0x003bd834: 9c3c      bt.addi r1, -0x4
   0x003bd836: 0d2100    bn.sw 0x0(r1), r9
   0x003bd839: e41cdd6c  bg.jal 0x004a46ef    ; literally just calls msHDR_SwitchState(win, mode)!
   0x003bd83d: 0d2102    bn.lwz r9, 0x0(r1)
   0x003bd840: 9c24      bt.addi r1, 0x4
   0x003bd842: 8529      bt.jr r9             ; ret
   ```
   - `0x003BD834` does **NOT** gate or enable any DP/HDMI hardware packet reception! It is purely a 14-byte wrapper around `msHDR_SwitchState` (`0x004A46EF`).
   - Therefore, Cave 1's call `bg.jal 0x003bd834(win, 1)` (`0x004D8657..0x004D8672`, 28 bytes) was **completely redundant** and caused a **double call** to `msHDR_SwitchState` (calling `(win, 1)` and then immediately tail-calling `(win, 1)` for PQ or `(win, 6)` for HLG!).
   - **Recommendation:** Drop `0x004D8657..0x004D8672` from Cave 1! Cave 1 shrinks from **69 B to 41 B** (38 bytes spare!), executes `msHDR_SwitchState(win, 1|6)` cleanly once, and needs zero stack frame.
2. **`0x003BE44B` (`IsHdrDetected`) & `0x003CB33B` (`mapi_combo_GetPacket`):**
   - `0x003BE44B` directly calls `msAPI_HDR_SetComboPort` (`0x004D33FE`), `msAPI_HDR_CheckPacket` (`0x004D540C`), and `msAPI_HDR_GetPacket` (`0x004D57D7`), checking `(eotf & 2 && len == 0x1A)` or `(eotf & 3) == 3`.
   - `0x003CB33B` dispatches straight to the HDMI (`0x0043197E`) or DP Rx packet FIFO reader without checking `UserPref->HDRMode`.
   - **Result:** Confirming `report_hdr_flow.md`'s prerequisite — DP `SDP 0x87` and HDMI `DRM 0x87` hardware reception works unconditionally when `UserPref->HDRMode == 0`!

### 3.4 Edge-Case Analysis

#### Edge Case A: Does `0x004A4D3F..0x004A4D46` (`LD_Set_GlobalGain(1, 0)`) Disable SDR Local Dimming?
- **YES — verified in `main_r2_full_decomp.bin`!**
- Trace on SDR exit (`0x004A4D3B..0x004A4D46`):
  1. `AutoHDR_Exit` restores `UserPref->HDRMode = 0`, calls `msHDR_SwitchState(win, 0)`, and tail-calls `msHDR_ExitToSDR(win)` (`0x004A46CD` -> `0x004A3E80` -> `0x004B40BB` `SetColorMode`).
  2. Inside `SetColorMode` (`0x004B4308..0x004B4332`), it reads `UserPref->LocalDimming[UserPref->HDRMode]` = `UserPref->LocalDimming[0]` (`+0x2CA`):
     - If `LocalDimming[0] == 0` (Off): calls `LD_Set_LocalDimming_Enable(0)` -> `0x0046ACEC(1, 0)` (LD Off).
     - If `LocalDimming[0] in 1..5` (Low..High): branches to `0x004B446A` -> calls `LD_Set_LocalDimming_Enable(1)` -> `0x0046ACEC(1, LUT[level])` where `LUT @ 0x00330B90 = [0x00, 0xC0, 0xE0, 0xE0, 0xFF, 0xFF]`.
  3. Immediately upon return, stock `0x004A4D3F..0x004A4D46` executes `bt.movi r3, 1; bt.movi r4, 0; bg.jal 0x0046acec`, which **unconditionally overwrites the LD hardware gain back to `0x00`**, disabling SDR Local Dimming!
- **Recommendation:** **NOP `0x004A4D3F..0x004A4D46` (8 B)** (e.g., `bn.nop` + `bn.nop` + `bt.nop` or 4× `bt.nop`). For Auto-HDR (`HDRMode` restored to `0`), `SetColorMode()` has already set `0x0046ACEC(1, 0)` if SDR LD is Off and `0x0046ACEC(1, LUT[level])` if SDR LD is On — preserving both cases cleanly! *(Note: in the non-Auto-HDR `dispatch_orig` path where the user manually set `HDR = Standard`, stock only called `0x0046ACEC(1, 0)` to work around its own bug at `0x0046CBB6`; if desired, Cave 2's `dispatch_orig` path can even preserve that call for manual HDR users.)*

#### Edge Case B: Manual OSD Changes While Auto-HDR Is Active
Audited all 8 stores to `UserPref->HDRMode (+0x8A)` in `main_full` (`0x004A7DA2`, `0x004A8494`, `0x004ACDB7`, `0x004B2DB8`, `0x004B2E3F` [`AdjustHDR`], `0x004B39FE`, `0x004B3D06`, `0x004B49E1`) and `SaveMonitorSetting` (`0x004A8A92` -> `0x004A8A87`):

1. **User opens OSD and changes `HDR` to `Movie (2)` or `Mode 3 (3)` during Auto-HDR:**
   - Because Auto-HDR sets RAM `UserPref->HDRMode = 1`, OSD displays `HDR = Standard`.
   - Selecting `Movie (2)` or `Mode 3 (3)` runs `AdjustHDR()` (`0x004B2E08`), which writes `UserPref->HDRMode = 2|3` and saves to NVRAM (`0x005B7CA2 |= 1`).
   - However, `g_bAutoHdrEngaged` (bit 15 of `0x005B7C82`) remains `1`, so when the HDR signal later ends, `AutoHDR_Exit` (Cave 2) will reset RAM `UserPref->HDRMode` back to `0` (overriding the user's manual HDR choice until reboot).
   - **Clean optional fix:** Hook `AdjustHDR` (`0x004B2E3F`, 4 B `bg.sb 0x8a(r7), r6`) to jump to the newly freed 38 B at the tail of Cave 1 (`0x004D865B`), clear bit 15 of `0x005B7C82`, execute `bg.sb 0x8a(r7), r6`, and jump back to `0x004B2E43`! That takes ~24 bytes in Cave 1's spare space and makes manual OSD HDR overrides cleanly hand off ownership from Auto-HDR to Manual HDR.
2. **User selects `HDR = Off (0)` in OSD while an HDR InfoFrame is still actively being transmitted:**
   - `AdjustHDR()` sets `HDRMode = 0` and exits HDR; on the next ~33 ms tick of `msHDRHandler()`, since `0x004A52DF` is NOP'd and the PQ/HLG InfoFrame is still present, Auto-HDR will immediately re-engage. This is expected/natural for an always-on Auto-HDR mod (the host OS controls HDR via the InfoFrame).
3. **Subtle NVRAM side effect — changing *any* other OSD setting while Auto-HDR is active:**
   - `SaveMonitorSetting` (`0x004A8A92` -> `0x004A8A87`) calls `0x00483C7A(offset=0x38, len=0x29E)`, writing the entire `UserPref[0x38..0x2D5]` block (which **includes `UserPref + 0x8A` = `HDRMode`**!) to NVRAM flash whenever *any* OSD setting (Volume, Input, Sharpness, etc.) is changed.
   - If the user changes an OSD setting *while* Auto-HDR is active (`UserPref->HDRMode == 1`), `HDRMode = 1` will be persisted to NVRAM, so after a cold power-off/on into SDR, the monitor would boot with manual `HDR = Standard` until changed back to `Off`.
   - **Verdict:** Either document this minor quirk ("don't save unrelated OSD settings while an HDR signal is active, or toggle OSD HDR -> Off once if you do") **OR** wrap `0x004A8A87` (`SaveMonitorSetting`) to temporarily zero `UserPref->HDRMode` around `0x00483C7A(0x38, 0x29E)` whenever `g_bAutoHdrEngaged` (bit 15 of `0x005B7C82`) is set — completely eliminating any accidental NVRAM pollution!