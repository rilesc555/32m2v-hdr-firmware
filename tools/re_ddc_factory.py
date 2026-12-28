#!/usr/bin/env python3
"""
INNOCN 32M2V (MStar MST9U6) Main R2 Firmware Reverse-Engineering Tool
=====================================================================
Worker 3B: DDC/CI VCP & Factory Commands, Factory Menu & Keypad Combos,
HDR Zero-Flash Analysis, and USB Dual-Image Update Verification.

100% local offline binary analysis (no hardware or /dev/i2c-* access).
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

FW_DIR = Path("/tmp/opencode/32m2v-fw")
sys.path.insert(0, str(FW_DIR))
import r2_disasm  # noqa: E402

BASE = 0x003DAB6F


def load_images() -> tuple[bytes, bytes, bytes]:
    data = (FW_DIR / "main_r2_tail.bin").read_bytes()
    mask = (FW_DIR / "main_r2_tail_clean_mask.bin").read_bytes()
    pm_dump = (FW_DIR / "dump_000000_020000.bin").read_bytes()
    assert len(data) == len(mask) == 1_923_185
    return data, mask, pm_dump


def clean_stats(mask: bytes, va: int, end_va: int) -> tuple[int, int]:
    s = va - BASE
    e = end_va - BASE
    return mask[s:e].count(0), e - s


def parse_vcp_chain(data: bytes, mask: bytes, va: int, end_va: int) -> list[tuple[int, int, int, bool]]:
    insns = r2_disasm.disasm_bytes(
        data, base=BASE, start=va - BASE, length=end_va - va,
        annotate_strings=False, collapse_zeros=False,
    )
    out: list[tuple[int, int, int, bool]] = []
    i = 0
    while i < len(insns):
        ins = insns[i]
        t = ins.text()
        d = any(mask[ins.addr - BASE + k] == 0 for k in range(ins.size))
        m = re.match(r"b[ng]\.beqi\s+(r\d+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+)", t)
        if m:
            out.append((ins.addr, int(m.group(2), 16), int(m.group(3), 16), d))
            i += 1
            continue
        m = re.match(r"b[ng]\.sfnei\s+(r\d+),\s*(0x[0-9a-f]+)", t)
        if m and i + 1 < len(insns) and ".bnf " in insns[i + 1].text():
            nxt = insns[i + 1]
            d2 = d or any(mask[nxt.addr - BASE + k] == 0 for k in range(nxt.size))
            out.append((ins.addr, int(m.group(2), 16), nxt.target or 0, d2))
            i += 2
            continue
        m = re.match(r"b[ng]\.sfeqi\s+(r\d+),\s*(0x[0-9a-f]+)", t)
        if m and i + 1 < len(insns) and ".bf " in insns[i + 1].text():
            nxt = insns[i + 1]
            d2 = d or any(mask[nxt.addr - BASE + k] == 0 for k in range(nxt.size))
            out.append((ins.addr, int(m.group(2), 16), nxt.target or 0, d2))
            i += 2
            continue
        i += 1
    return out


def main() -> None:
    data, mask, pm_dump = load_images()

    print("=== 1. Clean-Mask Audit of Key Functions & Tables ===")
    regions = [
        ("DDC2Bi_Main entry (0x004b6ba6..0x004b6e3a)", 0x004B6BA6, 0x004B6E3A),
        ("GET_VCP dispatch (0x004b6f3c..0x004b709e)", 0x004B6F3C, 0x004B709E),
        ("SET_VCP dispatch (0x004b718a..0x004b7346)", 0x004B718A, 0x004B7346),
        ("GET VCP 0xE1 (0x004b85a9..0x004b85df)", 0x004B85A9, 0x004B85DF),
        ("SET VCP 0xE1 (0x004b8c08..0x004b8cf1)", 0x004B8C08, 0x004B8CF1),
        ("GET VCP 0xE3 (0x004b8ac8..0x004b8adb)", 0x004B8AC8, 0x004B8ADB),
        ("GET VCP 0xFD (0x004b87cc..0x004b87ea)", 0x004B87CC, 0x004B87EA),
        ("GET VCP 0xFA/0xFF (0x004b70b6..0x004b70c6)", 0x004B70B6, 0x004B70C6),
        ("GET VCP 0xC6/0xC8 (0x004b8815..0x004b8942)", 0x004B8815, 0x004B8942),
        ("DDC2Bi_Custom 0x004b9631..0x004ba2b0", 0x004B9631, 0x004BA2B0),
        ("DDC 0xC0 0x02 EEPROM Write (0x004b9e88..0x004b9f14)", 0x004B9E88, 0x004B9F14),
        ("DDC 0xC0 0x11 Factory Flag (0x004b9c95..0x004b9ce5)", 0x004B9C95, 0x004B9CE5),
        ("VCP 0x7B AlignControl dispatch (0x004b50bc..0x004b54cb)", 0x004B50BC, 0x004B54CB),
        ("MStar 0xCC handler JT (0x0059f2f8..0x0059f654)", 0x0059F2F8, 0x0059F654),
        ("MStar 0xCC whitelist (0x0059f654..0x0059f68a)", 0x0059F654, 0x0059F68A),
        ("Keypad scanner (0x004aec59..0x004af165)", 0x004AEC59, 0x004AF165),
        ("SET_FACTORY_MODE_FLAG (0x00499deb..0x0049a163)", 0x00499DEB, 0x0049A163),
        ("EnterFactoryMenu (0x004ab68e..0x004ab6bb)", 0x004AB68E, 0x004AB6BB),
        ("Factory Menu Action JT (0x0059efa8..0x0059f0b4)", 0x0059EFA8, 0x0059F0B4),
        ("AdjustHDR (0x004b2e08..0x004b2ea0)", 0x004B2E08, 0x004B2EA0),
        ("SaveUserPref (0x00483c7a..0x00483d30)", 0x00483C7A, 0x00483D30),
        ("ReadMonitorSetting (0x004a8aad..0x004a8b1f)", 0x004A8AAD, 0x004A8B1F),
        ("DrawOsdMenuItem_USBReboot (0x004a7453..0x004a7636)", 0x004A7453, 0x004A7636),
        ("MW_UsbDownload_Start/Search (0x004c3a9a..0x004c3dfb)", 0x004C3A9A, 0x004C3DFB),
    ]
    for name, s, e in regions:
        d, n = clean_stats(mask, s, e)
        status = "100% CLEAN" if d == 0 else f"{d}/{n} DIRTY"
        print(f"  {name:56s}: {status}")

    print("\n=== 2. Standard/Extended VCP Dispatch Tables (0x004b6ba6) ===")
    get_vcps = parse_vcp_chain(data, mask, 0x004B6F3C, 0x004B709E)
    set_vcps = parse_vcp_chain(data, mask, 0x004B71C7, 0x004B72D8)
    get_codes = [v for _, v, _, _ in get_vcps]
    print(f"  GET VCP count: {len(get_codes)} -> {[f'0x{v:02X}' for v in get_codes]}")
    # Note SET 0x02 is also early-checked at 0x004b718e; 0x6C/0x6E use xor+ff1 at 0x004b720a..0x004b722a
    set_codes = sorted({v for _, v, _, _ in set_vcps} | {0x02, 0x6C, 0x6E})
    print(f"  SET VCP count: {len(set_codes)} -> {[f'0x{v:02X}' for v in set_codes]}")

    print("\n=== 3. Every Write to UserPrefHDR (offset 0x8a) in monitor_ap ===")
    insns = r2_disasm.disasm_bytes(
        data, base=BASE, start=0x00490000 - BASE, length=0x38000,
        annotate_strings=False, collapse_zeros=False,
    )
    writes_8a = [ins for ins in insns if ".sb 0x8a(" in ins.text()]
    print(f"  Total sb 0x8a(...) in 0x00490000..0x004c8000: {len(writes_8a)}")
    for ins in writes_8a:
        in_ddc = (0x004B4A00 <= ins.addr <= 0x004BAB0C) or (0x004AD8DF <= ins.addr <= 0x004AEC59)
        print(f"    0x{ins.addr:08x}: {ins.text():24s} in_DDC={in_ddc}")

    print("\n=== 4. MStar 0xCC Subcommands (0x004ad8df JT @ 0x0059f2f8) ===")
    jt_off = 0x0059F2F8 - BASE
    cc_cmds = []
    for i in range(0xD7):
        tgt = struct.unpack_from("<I", data, jt_off + i * 4)[0]
        if tgt != 0x004AD982:
            cc_cmds.append((0x29 + i, tgt))
    print(f"  Active 0xCC subcommands: {len(cc_cmds)} -> {[f'0x{c:02X}' for c, _ in cc_cmds]}")
    wl = data[0x0059F654 - BASE : 0x0059F68A - BASE]
    print(f"  0x004ad63e whitelist ({len(wl)} B): {[f'0x{b:02X}' for b in wl]}")

    print("\n=== 5. PM51 Power-On Factory Combo Verification (dump_000000_020000.bin) ===")
    pm = pm_dump[0x10080:0x1B75B]
    for off in (0x14DAC, 0x195B4):
        rel = off - 0x10080
        print(f"  PM51 @ 0x{off:05X}: {pm[rel:rel+16].hex(' ')}")
    assert pm_dump[0x14DAC:0x14DB9] == bytes.fromhex("90 5f 80 e0 b4 0d 09 90 50 ec 74 0e f0")
    print("  Verified PM51 check: XDATA[0x5F80] == 0x0D -> XDATA[0x50EC] = 0x0E (ePM_WAKEUP_FACTORY)")

    print("\n=== 6. USB Update Filename Verification ===")
    fname = data[0x0059FA14 - BASE : 0x0059FA1E - BASE].rstrip(b"\x00").decode("ascii")
    print(f"  Primary USB filename @ 0x0059FA14 (dirty={mask[0x0059FA14-BASE:0x0059FA1E-BASE].count(0)}): {fname!r}")


if __name__ == "__main__":
    main()