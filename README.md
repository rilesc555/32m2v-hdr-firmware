# INNOCN 32M2V Auto-HDR Firmware Patch

Firmware patch, MStar AEON R2 disassembler, and HDMI I2C-ISP flashing tools that make the **INNOCN 32M2V (2026 160 Hz revision)** switch automatically between SDR and HDR when the host OS sends or stops a DisplayPort or HDMI HDR InfoFrame.

Tested on live hardware over DisplayPort at `3840x2160 @ 160 Hz` (Linux / Hyprland / NVIDIA): automatic SDR ↔ HDR transitions, Mini-LED local dimming engagement in HDR, and clean restoration of SDR brightness, picture mode, and local dimming on exit.

## Compatibility

Built strictly for this exact revision and factory build:

- **Monitor:** INNOCN 32M2V (2026 160 Hz, 2,304-zone Mini-LED, panel `M320QAN02.9`)
- **Scaler / SPI Flash:** MediaTek/MStar `MST9U6` (`AEON R2`), Macronix `MX25L64xx` (8 MiB, `RDID c2 20 17`)
- **Stock firmware:** `FW/ M001`, build `20260226` (`stock_MERGE.bin` SHA-256 `8174bd57df8552b10c23d0de5b43bf513465ffec54b79b6b8d1534730391f449`)

Do not flash onto a different firmware build or panel revision (such as the older 144 Hz 1,152-zone 32M2V) without dumping your own flash and verifying addresses first.

## Root cause

Two behaviors in stock `FW/ M001` prevent automatic HDR switching:

1. In `App_ColorHandler()` (`0x004A52DF`), a single branch skips `msHDRHandler()` whenever OSD `HDR` is `Off`, so DisplayPort `SDP 0x87` and HDMI `DRM 0x87` InfoFrames are ignored.
2. Leaving OSD `HDR` on `Standard` runs the InfoFrame handler, but a bug in `LD_Set_LocalDimming_Enable()` (`0x0046CBB6..0x0046CBD9`) indexes `UserPref->LocalDimming[UserPref->HDRMode]` in both branches of `if (g_bHdrSignalActive)`, forcing HDR local dimming on during SDR desktop use.

## What the patch changes

`308` bytes across four unreachable demo cases in `msAPI_HDR_Handler()` (`0x004D854B..0x004D8780`), leaving `sBoot`, `PM51`, `BinInfo`, `MST9U6_SECU` (HDCP), and `LDR6020` (USB-PD) byte-for-byte identical to stock:

- Unblocks `msHDRHandler()` (`0x004A52DF`) while OSD `HDR` stays `Off`.
- Hooks HDR enter (`PQ`, `HLG`, `FreeSync2`, `HDR10+`) to set `UserPref->HDRMode = 1` in RAM only (tracked in unused bit 15 of `0x005B7C82`), engaging PQ/HLG tone mapping, HDR local dimming, and LED boost current (`0x45`).
- Hooks HDR exit, no-sync/DPMS sleep, and `SetColorMode()` to clear `HDRMode` back to `0` and restore SDR picture mode, brightness, LED current (`0x90`), and SDR local dimming (`LocalDimming[0]`).
- Masks `HDRMode` to `0` across `NVRam_WriteUserPref()` so changing unrelated OSD settings while Auto-HDR is active never writes `HDRMode = 1` to flash.
- Clears the Auto-HDR flag if you manually choose an OSD HDR preset (`Movie` / `Adobe`).

## Flashing (dual-bank safe)

The 32M2V's bootloader (`sBoot`, `0x000000..0x00FFFF`) checks Bank B (`0x2E0000`) with hardware BDMA CRC32 on cold boot and boots untouched stock **Bank A (`0x000000..0x2DE864`)** automatically if Bank B fails CRC32. Both methods below write **only to Bank B** and never touch Bank A.

### Option 1: USB flash drive (~30 seconds)

1. Format a USB-A drive as **MBR (`msdos`) + FAT32** (GPT, exFAT, and NTFS are rejected).
2. Copy the built `MERGE.BIN` to the root directory as `MERGE.BIN`.
3. Plug the drive into one of the monitor's downstream USB-A ports before confirming.
4. Open OSD → **6th tab (Settings)** → scroll to **USB Upgrade** (above Reset) → **Yes**.

### Option 2: Direct over HDMI I2C-ISP (no USB drive, no disassembly)

Connect a direct HDMI cable from a Linux host to the monitor's HDMI input (DisplayPort hides MStar ISP; HDMI exposes `0x49` and `0x59`). Adjust `I2C_DEV` in `tools/mstar_isp_bank_b.py` if your HDMI bus is not `/dev/i2c-3`.

```bash
# Back up stock firmware first (read-only)
python3 tools/mstar_isp_read.py probe

# Run a 4 KiB canary write/verify/erase check at unused 0x7F0000
python3 tools/mstar_isp_bank_b.py canary

# Flash Bank B (0x2E0000..0x5BE864) and verify full readback (~13-15 min)
python3 tools/mstar_isp_bank_b.py flash-bank-b firmware/MERGE.BIN \
  --expected-sha256 591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279
```

Unplug the 24V DC power barrel for 5 seconds and plug it back in so `sBoot` cold-boots Bank B. Keep OSD `HDR` set to `Off`.

## Rolling back to stock

- **Via USB:** Put your stock `stock_MERGE.bin` on the FAT32 drive as `MERGE.BIN` and run **OSD → Settings → USB Upgrade → Yes**.
- **Via HDMI ISP:** Erase Bank B's first 4 KiB sector (`0x2E0000`) so `sBoot` falls back to untouched Bank A:
  ```bash
  python3 tools/mstar_isp_bank_b.py rollback-bank-b
  ```
  Then power-cycle the 24V DC barrel.

## Building and auditing from your own dump

Firmware binaries are gitignored and not distributed in this repository. With your stock dump at `stock_MERGE.bin`:

```bash
python3 tools/build_auto_hdr.py
python3 tools/audit_auto_hdr.py
```

`tools/audit_auto_hdr.py` independently verifies all checksums (`WHOLE_CRC32`, `u32AP_CRC32`, `CRC16`), `BinInfo` offsets, every patched AEON R2 instruction, cave deadness across the 3.86 MiB binary, and concrete emulation of all cave control-flow paths.

## Repository contents

| Path | Purpose |
| --- | --- |
| `tools/mstar_isp_read.py` | Read-only MStar HDMI I2C-ISP (`0x49`) SPI flash reader |
| `tools/mstar_isp_bank_b.py` | Bank-B-only (`>= 0x2E0000`) SPI flasher and rollback script |
| `tools/r2_disasm.py` | 508-opcode MStar AEON R2 disassembler |
| `tools/build_auto_hdr.py` | Reproducible Auto-HDR `MERGE.BIN` builder |
| `tools/audit_auto_hdr.py` | Standalone zero-trust verifier and AEON R2 cave emulator |
| `tools/unpack_fw.py`, `tools/verify_layout.py` | Container unpacking and layout checks |
| `tools/re_*.py`, `tools/deflate_resync.c` | Reverse-engineering and raw DEFLATE resync scripts |
| `docs/` | Disassembly, layout, DDC/CI, USB updater, build, and audit reports |

## Reference SHA-256 hashes

- Stock `stock_MERGE.bin` (`3,008,612` B): `8174bd57df8552b10c23d0de5b43bf513465ffec54b79b6b8d1534730391f449`
- Patched `MERGE.BIN` (`3,008,612` B): `591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279`