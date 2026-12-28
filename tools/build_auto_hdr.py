#!/usr/bin/env python3
"""
INNOCN 32M2V (MStar MST9U6, FW M001 20260226) Auto-HDR Firmware Builder & Verifier.

100% local disk work ONLY. Never touches /dev/i2c-*, USB devices, or flashes anything.
Never modifies stock_MERGE.bin or main_r2_full_decomp.bin.

Implements Option 1 (True InfoFrame-Driven Auto-HDR when OSD HDR = Off) with all
Phase 2 engineering hardening verified against clean full-DRAM disassembly:
  1. Simplified Cave 1 (AutoHDR_Enter @ 0x004D8632, 45 B): zero-stack tail-jump
     directly to 0x004A46EF(win, mode), mirroring 1 to [0x005B7C07] (g_u8HdrModeMirror)
     for OSD color-preview consistency.
  2. Complete msHDR_ProcessWindow & SetColorMode call-site coverage:
     - Hooks PQ (1), HLG (6), FreeSync2 (0xC), HDR10+ (0xB), HDR10+ Game (0xE) enters
       -> AutoHDR_Enter; keeps internal HDR10+->PQ reset (0x004A51F1) stock.
     - Hooks SDR exit (0x004A4D3B) -> AutoHDR_Exit and PowerOff/NoSync exit (0x004A4B50)
       + SetColorMode msSetHDREnable(win, 0) (0x004B4563) -> AutoHDR_OffExit (clearing
       bit 15, bit 0, UserPref->HDRMode, and [0x005B7C07] before 0x004A46EF(win, 0)),
       eliminating the SetColorMode HDR->SDR race & stuck SDR LocalDimming[1] defect.
     - Hooks PQ metadata-compare call (0x004A4F4C) -> AutoHDR_PqNeedUpdate @ 0x004D872B
       (Cave 4, 34 B in dead case 2/3): if 0x004D3EE2 returns 0, checks HDR_GetState(win)
       (0x004D481B) and returns 1 when HDR is currently OFF, matching HLG's pattern so
       cold boot / DPMS wake / input switch / mode change into PQ and zero-metadata
       CTA-861.3 PQ streams all engage cleanly without steady-state flicker.
  3. Mini-LED Local Dimming preservation: NOPs stock band-aid 0x0046ACEC(1, 0) at
     0x004A4D3F..0x004A4D46 so SetColorMode() restores SDR LD cleanly (Off when
     LocalDimming[0]==0, Low/Med/High when LocalDimming[0]!=0).
  4. NVRAM persistence & manual OSD override protection:
     - AutoHDR_NvramGuard @ 0x004D854B (Cave 3, 65 B) hooks SaveMonitorSetting_MainBlock
       (0x004A8A8E) to temporarily hide Auto-HDR (HDRMode=0) across NVRam_WriteUserPref
       (0x38, 0x29E) so unrelated OSD saves never persist HDRMode=1 to flash.
     - AutoHDR_AdjustHdrHook @ 0x004D865F (Cave 1 tail, 25 B) hooks AdjustHDR
       (0x004B2E3F) to clear g_bAutoHdrEngaged (bit 15) whenever the user manually
       changes OSD -> HDR, so manual Movie/Adobe/Off choices take clean precedence.
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path

FW_DIR = Path("/tmp/opencode/32m2v-fw")
sys.path.insert(0, str(FW_DIR))

import r2_disasm as r2

STOCK_MERGE = FW_DIR / "stock_MERGE.bin"
DECOMP_BIN = FW_DIR / "main_r2_full_decomp.bin"
OUT_PRIMARY = FW_DIR / "MERGE_AUTO_HDR.BIN"
OUT_COPY = FW_DIR / "out" / "MERGE.BIN"

# Exact layout constants (verified against sBoot, BL2, Main R2 GetBinInfo)
ROM_START = 0x00040080
RAM_START = 0x00200000
UNCOMP_LEN = 0x001B77D8
DECOMP_BASE_VA = RAM_START + UNCOMP_LEN  # 0x003B77D8
DECOMP_EXPECTED_LEN = 0x001F8C08         # 2,067,464 B
STOCK_ROM_END = 0x002CBBC2
SECU_FLASH_ADDR = 0x002CBBC8
LDR_FLASH_ADDR = 0x002DBBD0
END_TRAILER_ADDR = 0x002DE858
MERGE_LEN = 0x002DE860
TOTAL_SIZE = 0x002DE864

STOCK_AP_CRC32 = 0x5DB76F65
STOCK_WHOLE_CRC32 = 0xD4EA1112


# ---------------------------------------------------------------------------
# MStar HW BDMA CRC32 & CRC16 (exact matches to sBoot/USB updater/BinInfo)
# ---------------------------------------------------------------------------

def mstar_crc32(data: bytes | bytearray | memoryview) -> int:
    """MStar BDMA CRC32: MSB-first, poly 0x04C11DB7, init 0, no reflect, no xorout."""
    crc = 0
    for b in data:
        crc ^= (b << 24)
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return crc


def mstar_crc16(data: bytes | bytearray | memoryview) -> int:
    """MStar CRC16: MSB-first, poly 0x8005, init 0, no reflect, no xorout."""
    crc = 0
    for b in data:
        crc ^= (b << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x8005) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


# ---------------------------------------------------------------------------
# AEON R2 Exact Instruction Encoder with decode_one() Round-Trip Verification
# ---------------------------------------------------------------------------

_FORMS_BY_NAME: dict[str, list] = {}
for _sz, _forms in r2._DISPATCH:
    for _f in _forms:
        _FORMS_BY_NAME.setdefault(_f.name, []).append(_f)


def _find_form(name: str, field_keys: set[str]):
    for f in _FORMS_BY_NAME[name]:
        if {k for k, _ in f.fields} == field_keys:
            return f
    avail = [tuple(k for k, _ in x.fields) for x in _FORMS_BY_NAME.get(name, [])]
    raise KeyError(f"No AEON R2 form for {name} with fields {field_keys}; available: {avail}")


def encode_insn(
    name: str,
    pc: int,
    fields: dict[str, int],
    expect_substr: str | None = None,
) -> bytes:
    """Encode an AEON R2 instruction directly from r2_disasm._DISPATCH and verify via decode_one()."""
    f = _find_form(name, set(fields.keys()))
    word = f.value
    for fname, bit_positions in f.fields:
        val = fields[fname]
        nbits = len(bit_positions)
        uval = val & ((1 << nbits) - 1)
        for bit_i, pos in enumerate(bit_positions):
            bit = (uval >> (nbits - 1 - bit_i)) & 1
            word |= (bit << pos)
    raw = word.to_bytes(f.length, "big")
    dec = r2.decode_one(raw, 0, pc=pc)
    if dec is None or dec.is_unknown:
        raise AssertionError(f"decode_one failed for {name} @ 0x{pc:08x}: raw={raw.hex()}")
    if dec.size != f.length or dec.name != name:
        raise AssertionError(
            f"Round-trip mismatch @ 0x{pc:08x}: expected {name}({f.length}B), "
            f"got {dec.name}({dec.size}B) -> {dec.text()}"
        )
    if expect_substr is not None and expect_substr not in dec.text():
        raise AssertionError(
            f"Decoded text mismatch @ 0x{pc:08x}: expected {expect_substr!r} in {dec.text()!r}"
        )
    return raw


def enc_bg_j(pc: int, target: int, jal: bool = False) -> bytes:
    disp = target - pc
    assert -(1 << 24) <= disp < (1 << 24), f"bg.j/jal target out of range: {disp}"
    name = "bg.jal" if jal else "bg.j"
    return encode_insn(name, pc, {"/": disp}, f"{name} 0x{target:08x}")


def enc_bt_j(pc: int, target: int) -> bytes:
    disp = target - pc
    assert -(1 << 9) <= disp < (1 << 9), f"bt.j target out of range: {disp}"
    return encode_insn("bt.j", pc, {"T": disp}, f"bt.j 0x{target:08x}")


def enc_bn_bxxi(name: str, pc: int, reg: int, imm: int, target: int) -> bytes:
    disp = target - pc
    assert -(1 << 7) <= disp < (1 << 7), f"{name} disp out of range: {disp}"
    return encode_insn(name, pc, {"A": reg, "%": imm, "`": disp}, f"0x{target:08x}")


def enc_bg_movhi(pc: int, rd: int, imm16: int) -> bytes:
    return encode_insn("bg.movhi", pc, {"D": rd, "U": imm16}, f"bg.movhi r{rd}, 0x{imm16:x}")


def enc_bg_lwz(pc: int, rd: int, ra: int, off: int) -> bytes:
    assert (off & 3) == 0
    return encode_insn("bg.lwz", pc, {"D": rd, "A": ra, "W": off >> 2}, f"bg.lwz r{rd}, 0x{off:x}(r{ra})")


def enc_bg_lbz(pc: int, rd: int, ra: int, off: int) -> bytes:
    return encode_insn("bg.lbz", pc, {"?": rd, "A": ra, "!": off}, f"bg.lbz r{rd}, 0x{off:x}(r{ra})")


def enc_bg_sb(pc: int, rb: int, ra: int, off: int) -> bytes:
    return encode_insn("bg.sb", pc, {"A": ra, "B": rb, "Y": off}, f"bg.sb 0x{off:x}(r{ra}), r{rb}")


def enc_bg_lhz(pc: int, rd: int, ra: int, off: int) -> bytes:
    assert (off & 1) == 0
    return encode_insn("bg.lhz", pc, {"D": rd, "A": ra, "X": off >> 1}, f"bg.lhz r{rd}, 0x{off:x}(r{ra})")


def enc_bg_sh(pc: int, rb: int, ra: int, off: int) -> bytes:
    assert (off & 1) == 0
    return encode_insn("bg.sh", pc, {"A": ra, "B": rb, "X": off >> 1}, f"bg.sh 0x{off:x}(r{ra}), r{rb}")


def enc_bn_sw(pc: int, rb: int, ra: int, off: int) -> bytes:
    assert (off & 3) == 0
    return encode_insn("bn.sw", pc, {"A": ra, "B": rb, ":": off >> 2}, f"bn.sw 0x{off:x}(r{ra}), r{rb}")


def enc_bn_lwz(pc: int, rd: int, ra: int, off: int) -> bytes:
    assert (off & 3) == 0
    return encode_insn("bn.lwz", pc, {"D": rd, "A": ra, ":": off >> 2}, f"bn.lwz r{rd}, 0x{off:x}(r{ra})")


def enc_bg_ori(pc: int, rd: int, ra: int, imm16: int) -> bytes:
    return encode_insn("bg.ori", pc, {"D": rd, "A": ra, "t": imm16}, f"bg.ori r{rd}, r{ra}, 0x{imm16:x}")


def enc_bn_srli(pc: int, rd: int, ra: int, sh: int) -> bytes:
    return encode_insn("bn.srli", pc, {"D": rd, "A": ra, "H": sh}, f"bn.srli r{rd}, r{ra}, 0x{sh:x}")


def enc_bn_and(pc: int, rd: int, ra: int, rb: int) -> bytes:
    return encode_insn("bn.and", pc, {"D": rd, "A": ra, "B": rb}, f"bn.and r{rd}, r{ra}, r{rb}")


def enc_bt_mov(pc: int, rd: int, ra: int) -> bytes:
    return encode_insn("bt.mov", pc, {"D": rd, "A": ra}, f"bt.mov r{rd}, r{ra}")


def enc_bt_movi(pc: int, rd: int, imm5: int) -> bytes:
    return encode_insn("bt.movi", pc, {"D": rd, "I": imm5}, f"bt.movi r{rd}, 0x{imm5:x}")


def enc_bt_addi(pc: int, rd: int, imm5: int) -> bytes:
    return encode_insn("bt.addi", pc, {"D": rd, "I": imm5})


def enc_bt_jr(pc: int, reg: int) -> bytes:
    return encode_insn("bt.jr", pc, {"A": reg}, f"bt.jr r{reg}")


def enc_bn_nop(pc: int) -> bytes:
    return encode_insn("bn.nop", pc, {"t": 0}, "bn.nop 0x0")


# ---------------------------------------------------------------------------
# Patch Definition & Assembly
# ---------------------------------------------------------------------------

@dataclass
class PatchEntry:
    name: str
    va: int
    expected_old: bytes | None
    new_bytes: bytes
    is_code: bool = True
    note: str = ""


def build_cave1() -> bytes:
    """
    Cave 1 @ 0x004D8632..0x004D8680 (79 B capacity, formerly HDR UHDA DEMO MODE):
      - 0x004D8632 (45 B): AutoHDR_Enter(r3=win, r4=mode) — sets UserPref->HDRMode=1,
        [0x005B7C07]=1 (g_u8HdrModeMirror), bit 15=1, and tail-jumps 0x004A46EF.
      - 0x004D865F (25 B): AutoHDR_AdjustHdrHook (replaces bg.sb 0x8a(r7), r6 @ 0x004B2E3F)
    Total = 70 B (9 B spare).
    """
    base = 0x004D8632
    buf = bytearray()

    def emit(b: bytes) -> None:
        buf.extend(b)

    # --- AutoHDR_Enter @ 0x004D8632 ---
    emit(enc_bg_movhi(base + len(buf), 7, 0x33))                     # 0x4d8632: r7 = 0x00330000
    emit(enc_bg_lwz(base + len(buf), 6, 7, 0x5A84))                  # 0x4d8636: r6 = UserPref
    emit(enc_bg_lbz(base + len(buf), 7, 6, 0x8A))                    # 0x4d863a: r7 = UserPref->HDRMode
    emit(enc_bn_bxxi("bn.bnei", base + len(buf), 7, 0, 0x004D865B))  # 0x4d863e: manual HDR != 0 -> pass through
    emit(enc_bt_movi(base + len(buf), 7, 1))                         # 0x4d8641: r7 = 1 (Standard)
    emit(enc_bg_sb(base + len(buf), 7, 6, 0x8A))                     # 0x4d8643: UserPref->HDRMode = 1 (RAM only)
    emit(enc_bg_movhi(base + len(buf), 6, 0x5B))                     # 0x4d8647: r6 = 0x005b0000
    emit(enc_bg_sb(base + len(buf), 7, 6, 0x7C07))                   # 0x4d864b: [0x005b7c07] = 1 (g_u8HdrModeMirror)
    emit(enc_bg_lhz(base + len(buf), 7, 6, 0x7C82))                  # 0x4d864f: r7 = *(u16*)0x005b7c82
    emit(enc_bg_ori(base + len(buf), 7, 7, 0x8000))                  # 0x4d8653: set bit 15 = g_bAutoHdrEngaged
    emit(enc_bg_sh(base + len(buf), 7, 6, 0x7C82))                   # 0x4d8657: store [0x005b7c82]
    assert base + len(buf) == 0x004D865B
    emit(enc_bg_j(base + len(buf), 0x004A46EF, jal=False))           # 0x4d865b: tail-call msHDR_SwitchState(win, mode)
    assert base + len(buf) == 0x004D865F

    # --- AutoHDR_AdjustHdrHook @ 0x004D865F ---
    # Called from AdjustHDR @ 0x004B2E3F (r7 = UserPref, r6 = new HDRMode; r5/r6/r7 scratch after call)
    emit(enc_bg_sb(base + len(buf), 6, 7, 0x8A))                     # 0x4d865f: original UserPref->HDRMode = r6
    emit(enc_bg_movhi(base + len(buf), 6, 0x5B))                     # 0x4d8663: r6 = 0x005b0000
    emit(enc_bg_lhz(base + len(buf), 7, 6, 0x7C82))                  # 0x4d8667: r7 = *(u16*)0x005b7c82
    emit(enc_bg_ori(base + len(buf), 5, 0, 0x7FFF))                  # 0x4d866b: r5 = 0x7fff (clear bit 15)
    emit(enc_bn_and(base + len(buf), 7, 7, 5))                       # 0x4d866f: r7 &= 0x7fff
    emit(enc_bg_sh(base + len(buf), 7, 6, 0x7C82))                   # 0x4d8672: store [0x005b7c82]
    emit(enc_bt_jr(base + len(buf), 9))                              # 0x4d8676: ret to 0x004B2E43
    assert base + len(buf) == 0x004D8678
    assert len(buf) <= 79, f"Cave 1 overflow: {len(buf)} > 79"
    return bytes(buf)


def build_cave2() -> bytes:
    """
    Cave 2 @ 0x004D86D1..0x004D8720 (80 B capacity, formerly HDR 10 DEMO MODE):
      - 0x004D86D1: AutoHDR_Exit(r3=win) — called from 0x004A4D3B (SDR InfoFrame exit)
      - 0x004D86D3: AutoHDR_OffExit(r3=win, r4=0) — called from 0x004A4B50 (PowerOff/NoSync exit)
        and 0x004B4563 (SetColorMode msSetHDREnable(win, 0))
    Clears bits 15 & 0, [0x005B7C07]=0 (g_u8HdrModeMirror), and UserPref->HDRMode=0 when auto-engaged.
    Total = 79 B (1 B spare).
    """
    base = 0x004D86D1
    buf = bytearray()

    def emit(b: bytes) -> None:
        buf.extend(b)

    L_exit_to_sdr = 0x004D8715
    L_stock = 0x004D8719
    L_off_tail = 0x004D871C

    emit(enc_bt_movi(base + len(buf), 4, 1))                           # 0x4d86d1: Entry A (SDR exit): r4 = 1
    assert base + len(buf) == 0x004D86D3
    emit(enc_bg_movhi(base + len(buf), 6, 0x5B))                       # 0x4d86d3: Entry B (Off/SetColorMode exit, r4=0)
    emit(enc_bg_lhz(base + len(buf), 7, 6, 0x7C82))                    # 0x4d86d7: r7 = *(u16*)0x005b7c82
    emit(enc_bn_srli(base + len(buf), 5, 7, 15))                       # 0x4d86db: r5 = g_bAutoHdrEngaged (bit 15)
    emit(enc_bn_bxxi("bn.beqi", base + len(buf), 5, 0, L_stock))       # 0x4d86de: not auto-engaged -> original target
    emit(enc_bg_ori(base + len(buf), 5, 0, 0x7FFE))                    # 0x4d86e1: clear bit 15 (auto) & bit 0 (active)
    emit(enc_bn_and(base + len(buf), 7, 7, 5))                         # 0x4d86e5: r7 &= 0x7ffe
    emit(enc_bg_sh(base + len(buf), 7, 6, 0x7C82))                     # 0x4d86e8: store [0x005b7c82]
    emit(enc_bg_sb(base + len(buf), 0, 6, 0x7C07))                     # 0x4d86ec: [0x005b7c07] = 0 (g_u8HdrModeMirror)
    emit(enc_bg_movhi(base + len(buf), 6, 0x33))                       # 0x4d86f0: r6 = 0x00330000
    emit(enc_bg_lwz(base + len(buf), 6, 6, 0x5A84))                    # 0x4d86f4: r6 = UserPref
    emit(enc_bg_sb(base + len(buf), 0, 6, 0x8A))                       # 0x4d86f8: UserPref->HDRMode = 0 (RAM only)
    emit(enc_bn_bxxi("bn.beqi", base + len(buf), 4, 0, L_off_tail))    # 0x4d86fc: Off/SetColorMode exit -> tail-call 0x4a46ef
    # SDR exit path (r4 == 1): call msHDR_SwitchState(win, 0) then tail-call msHDR_ExitToSDR(win)
    emit(enc_bt_addi(base + len(buf), 1, -8))                          # 0x4d86ff: sp -= 8
    emit(enc_bn_sw(base + len(buf), 9, 1, 4))                          # 0x4d8701: save r9
    emit(enc_bn_sw(base + len(buf), 3, 1, 0))                          # 0x4d8704: save winIdx
    emit(enc_bt_movi(base + len(buf), 4, 0))                           # 0x4d8707: r4 = 0
    emit(enc_bg_j(base + len(buf), 0x004A46EF, jal=True))              # 0x4d8709: msHDR_SwitchState(win, 0)
    emit(enc_bn_lwz(base + len(buf), 3, 1, 0))                         # 0x4d870d: restore winIdx
    emit(enc_bn_lwz(base + len(buf), 9, 1, 4))                         # 0x4d8710: restore r9
    emit(enc_bt_addi(base + len(buf), 1, 8))                           # 0x4d8713: sp += 8
    assert base + len(buf) == L_exit_to_sdr
    emit(enc_bg_j(base + len(buf), 0x004A46CD, jal=False))             # 0x4d8715: tail-call msHDR_ExitToSDR(win)
    assert base + len(buf) == L_stock
    emit(enc_bn_bxxi("bn.bnei", base + len(buf), 4, 0, L_exit_to_sdr)) # 0x4d8719: stock SDR exit -> 0x4a46cd
    assert base + len(buf) == L_off_tail
    emit(enc_bg_j(base + len(buf), 0x004A46EF, jal=False))             # 0x4d871c: tail-call msHDR_SwitchState(win, 0)
    assert base + len(buf) == 0x004D8720
    assert len(buf) <= 80, f"Cave 2 overflow: {len(buf)} > 80"
    return bytes(buf)


def build_cave3() -> bytes:
    """
    Cave 3 @ 0x004D854B..0x004D858B (65 B capacity, formerly dead case 13 in msAPI_HDR_Handler):
      - 0x004D854B (65 B): AutoHDR_NvramGuard(r3=0x38, r4=0x29e)
        Hooked from SaveMonitorSetting_MainBlock (0x004A8A8E: bg.j 0x00483c7a).
        If g_bAutoHdrEngaged (bit 15 of 0x005B7C82) != 0 AND UserPref->HDRMode != 0:
          temporarily writes 0 to UserPref->HDRMode across NVRam_WriteUserPref(0x38, 0x29e),
          then restores 1 to UserPref->HDRMode in RAM.
        Otherwise tail-jumps directly to 0x00483C7A with zero stack usage.
    Total = 65 / 65 B (exact fit).
    """
    base = 0x004D854B
    buf = bytearray()

    def emit(b: bytes) -> None:
        buf.extend(b)

    L_fast = 0x004D8588

    emit(enc_bg_movhi(base + len(buf), 5, 0x5B))                       # 0x4d854b: r5 = 0x005b0000
    emit(enc_bg_lhz(base + len(buf), 7, 5, 0x7C82))                    # 0x4d854f: r7 = *(u16*)0x005b7c82
    emit(enc_bn_srli(base + len(buf), 5, 7, 15))                       # 0x4d8553: r5 = g_bAutoHdrEngaged (bit 15)
    emit(enc_bn_bxxi("bn.beqi", base + len(buf), 5, 0, L_fast))        # 0x4d8556: not auto-engaged -> fast tail-jump
    emit(enc_bg_movhi(base + len(buf), 6, 0x33))                       # 0x4d8559: r6 = 0x00330000
    emit(enc_bg_lwz(base + len(buf), 6, 6, 0x5A84))                    # 0x4d855d: r6 = UserPref
    emit(enc_bg_lbz(base + len(buf), 7, 6, 0x8A))                      # 0x4d8561: r7 = UserPref->HDRMode
    emit(enc_bn_bxxi("bn.beqi", base + len(buf), 7, 0, L_fast))        # 0x4d8565: already 0 -> fast tail-jump
    emit(enc_bt_addi(base + len(buf), 1, -8))                          # 0x4d8568: sp -= 8
    emit(enc_bn_sw(base + len(buf), 9, 1, 4))                          # 0x4d856a: save r9
    emit(enc_bn_sw(base + len(buf), 6, 1, 0))                          # 0x4d856d: save UserPref ptr
    emit(enc_bg_sb(base + len(buf), 0, 6, 0x8A))                       # 0x4d8570: temporarily hide HDRMode = 0
    emit(enc_bg_j(base + len(buf), 0x00483C7A, jal=True))              # 0x4d8574: NVRam_WriteUserPref(0x38, 0x29e)
    emit(enc_bn_lwz(base + len(buf), 6, 1, 0))                         # 0x4d8578: restore UserPref ptr
    emit(enc_bt_movi(base + len(buf), 7, 1))                           # 0x4d857b: r7 = 1
    emit(enc_bg_sb(base + len(buf), 7, 6, 0x8A))                       # 0x4d857d: restore RAM HDRMode = 1
    emit(enc_bn_lwz(base + len(buf), 9, 1, 4))                         # 0x4d8581: restore r9
    emit(enc_bt_addi(base + len(buf), 1, 8))                           # 0x4d8584: sp += 8
    emit(enc_bt_jr(base + len(buf), 9))                                # 0x4d8586: ret
    assert base + len(buf) == L_fast
    emit(enc_bg_j(base + len(buf), 0x00483C7A, jal=False))             # 0x4d8588: tail-call NVRam_WriteUserPref
    assert base + len(buf) == 0x004D858C
    assert len(buf) == 65
    return bytes(buf)


def build_cave4() -> bytes:
    """
    Cave 4 @ 0x004D872B..0x004D8774 (74 B capacity, formerly dead case 2/3 in msAPI_HDR_Handler):
      - 0x004D872B (34 B): AutoHDR_PqNeedUpdate(r3=&prevInfoFrame, r4=&currInfoFrame; r11=winIdx)
        Hooked from msHDR_ProcessWindow PQ path (0x004A4F4C: bg.jal 0x004d3ee2).
        1. Calls 0x004D3EE2(r3, r4) to check if MaxDisplayMasteringLuminance/MaxCLL changed.
        2. If non-zero -> returns r3 immediately (metadata changed -> enter/update PQ).
        3. If zero -> calls HDR_GetState(r11) (0x004D481B):
           - If 0 (HDR currently OFF despite live PQ InfoFrame) -> returns 1 (enter PQ!).
           - Else (HDR already active and metadata unchanged) -> returns 0 (no flicker!).
    Total = 34 / 74 B (40 B spare).
    """
    base = 0x004D872B
    buf = bytearray()

    def emit(b: bytes) -> None:
        buf.extend(b)

    L_one = 0x004D8744
    L_ret = 0x004D8746

    emit(enc_bt_addi(base + len(buf), 1, -4))                          # 0x4d872b: sp -= 4
    emit(enc_bn_sw(base + len(buf), 9, 1, 0))                          # 0x4d872d: save r9
    emit(enc_bg_j(base + len(buf), 0x004D3EE2, jal=True))              # 0x4d8730: r3 = PQ_MetaChanged(r3, r4)
    emit(enc_bn_bxxi("bn.bnei", base + len(buf), 3, 0, L_ret))         # 0x4d8734: changed -> return r3 (!= 0)
    emit(enc_bt_mov(base + len(buf), 3, 11))                           # 0x4d8737: r3 = winIdx (r11 callee-saved)
    emit(enc_bg_j(base + len(buf), 0x004D481B, jal=True))              # 0x4d8739: r3 = HDR_GetState(winIdx)
    emit(enc_bn_bxxi("bn.beqi", base + len(buf), 3, 0, L_one))         # 0x4d873d: HDR OFF -> return 1 (enter PQ)
    emit(enc_bt_movi(base + len(buf), 3, 0))                           # 0x4d8740: HDR already ON -> return 0
    emit(enc_bt_j(base + len(buf), L_ret))                             # 0x4d8742: goto ret
    assert base + len(buf) == L_one
    emit(enc_bt_movi(base + len(buf), 3, 1))                           # 0x4d8744: return 1
    assert base + len(buf) == L_ret
    emit(enc_bn_lwz(base + len(buf), 9, 1, 0))                         # 0x4d8746: restore r9
    emit(enc_bt_addi(base + len(buf), 1, 4))                           # 0x4d8749: sp += 4
    emit(enc_bt_jr(base + len(buf), 9))                                # 0x4d874b: ret to 0x004A4F50
    assert base + len(buf) == 0x004D874D
    assert len(buf) <= 74, f"Cave 4 overflow: {len(buf)} > 74"
    return bytes(buf)


def build_patch_list() -> list[PatchEntry]:
    cave1 = build_cave1()
    cave2 = build_cave2()
    cave3 = build_cave3()
    cave4 = build_cave4()
    ld_nop = (
        enc_bt_j(0x004A4D3F, 0x004A4D47)
        + enc_bn_nop(0x004A4D41)
        + enc_bn_nop(0x004A4D44)
    )
    assert len(ld_nop) == 8

    return [
        PatchEntry(
            name="Unblock msHDRHandler when OSD HDR=Off",
            va=0x004A52DF,
            expected_old=bytes.fromhex("20e01c"),
            new_bytes=enc_bn_nop(0x004A52DF),
            note="App_ColorHandler: bn.beqi r7, 0x0, 0x004a52e6 -> bn.nop 0x0",
        ),
        PatchEntry(
            name="Hook PQ InfoFrame need-update check",
            va=0x004A4F4C,
            expected_old=bytes.fromhex("e405df2c"),
            new_bytes=enc_bg_j(0x004A4F4C, 0x004D872B, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004d3ee2 -> bg.jal 0x004d872b (AutoHDR_PqNeedUpdate)",
        ),
        PatchEntry(
            name="Hook PQ/HDR10 enter (r4=1)",
            va=0x004A4F6C,
            expected_old=bytes.fromhex("e7ffef06"),
            new_bytes=enc_bg_j(0x004A4F6C, 0x004D8632, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46ef -> bg.jal 0x004d8632 (AutoHDR_Enter)",
        ),
        PatchEntry(
            name="Hook HLG enter (r4=6)",
            va=0x004A4CEB,
            expected_old=bytes.fromhex("e7fff408"),
            new_bytes=enc_bg_j(0x004A4CEB, 0x004D8632, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46ef -> bg.jal 0x004d8632 (AutoHDR_Enter)",
        ),
        PatchEntry(
            name="Hook FreeSync2 HDR enter (r4=0xC)",
            va=0x004A4C12,
            expected_old=bytes.fromhex("e7fff5ba"),
            new_bytes=enc_bg_j(0x004A4C12, 0x004D8632, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46ef -> bg.jal 0x004d8632 (AutoHDR_Enter)",
        ),
        PatchEntry(
            name="Hook HDR10+ enter (r4=0xB)",
            va=0x004A5164,
            expected_old=bytes.fromhex("e7ffeb16"),
            new_bytes=enc_bg_j(0x004A5164, 0x004D8632, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46ef -> bg.jal 0x004d8632 (AutoHDR_Enter)",
        ),
        PatchEntry(
            name="Hook HDR10+ Game enter (r4=0xE)",
            va=0x004A5186,
            expected_old=bytes.fromhex("e7ffead2"),
            new_bytes=enc_bg_j(0x004A5186, 0x004D8632, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46ef -> bg.jal 0x004d8632 (AutoHDR_Enter)",
        ),
        PatchEntry(
            name="Hook SDR InfoFrame exit",
            va=0x004A4D3B,
            expected_old=bytes.fromhex("e7fff324"),
            new_bytes=enc_bg_j(0x004A4D3B, 0x004D86D1, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46cd -> bg.jal 0x004d86d1 (AutoHDR_Exit)",
        ),
        PatchEntry(
            name="Preserve SDR Local Dimming on exit",
            va=0x004A4D3F,
            expected_old=bytes.fromhex("98619880e7f8bf52"),
            new_bytes=ld_nop,
            note="Skip stock MDrv_LD_SetStrength(1,0) band-aid; SetColorMode restores SDR LD[0]",
        ),
        PatchEntry(
            name="Hook PowerOff/DPMS/NoSync exit (r4=0)",
            va=0x004A4B50,
            expected_old=bytes.fromhex("e7fff73e"),
            new_bytes=enc_bg_j(0x004A4B50, 0x004D86D3, jal=True),
            note="msHDR_ProcessWindow: bg.jal 0x004a46ef -> bg.jal 0x004d86d3 (AutoHDR_OffExit)",
        ),
        PatchEntry(
            name="Hook SetColorMode msSetHDREnable(win, 0)",
            va=0x004B4563,
            expected_old=bytes.fromhex("e7e125a2"),
            new_bytes=enc_bg_j(0x004B4563, 0x004D86D3, jal=True),
            note="SetColorMode: bg.jal 0x003bd834 -> bg.jal 0x004d86d3 (AutoHDR_OffExit)",
        ),
        PatchEntry(
            name="Hook manual OSD AdjustHDR write",
            va=0x004B2E3F,
            expected_old=bytes.fromhex("f8c7008a"),
            new_bytes=enc_bg_j(0x004B2E3F, 0x004D865F, jal=True),
            note="AdjustHDR: bg.sb 0x8a(r7), r6 -> bg.jal 0x004d865f (AutoHDR_AdjustHdrHook)",
        ),
        PatchEntry(
            name="Hook SaveMonitorSetting_MainBlock NVRAM write",
            va=0x004A8A8E,
            expected_old=bytes.fromhex("e7fb63d9"),
            new_bytes=enc_bg_j(0x004A8A8E, 0x004D854B, jal=False),
            note="SaveMonitorSetting_MainBlock: bg.j 0x00483c7a -> bg.j 0x004d854b (AutoHDR_NvramGuard)",
        ),
        PatchEntry(
            name="Jump table case 2 -> no-op",
            va=0x0059FA40,
            expected_old=struct.pack("<I", 0x004D872B),
            new_bytes=struct.pack("<I", 0x004D848C),
            is_code=False,
            note="msAPI_HDR_Handler jump table[2]: 0x004D872B -> 0x004D848C",
        ),
        PatchEntry(
            name="Jump table case 3 -> no-op",
            va=0x0059FA44,
            expected_old=struct.pack("<I", 0x004D872B),
            new_bytes=struct.pack("<I", 0x004D848C),
            is_code=False,
            note="msAPI_HDR_Handler jump table[3]: 0x004D872B -> 0x004D848C",
        ),
        PatchEntry(
            name="Jump table case 5 -> no-op",
            va=0x0059FA4C,
            expected_old=struct.pack("<I", 0x004D86D1),
            new_bytes=struct.pack("<I", 0x004D848C),
            is_code=False,
            note="msAPI_HDR_Handler jump table[5]: 0x004D86D1 -> 0x004D848C",
        ),
        PatchEntry(
            name="Jump table case 7 -> no-op",
            va=0x0059FA54,
            expected_old=struct.pack("<I", 0x004D8632),
            new_bytes=struct.pack("<I", 0x004D848C),
            is_code=False,
            note="msAPI_HDR_Handler jump table[7]: 0x004D8632 -> 0x004D848C",
        ),
        PatchEntry(
            name="Jump table case 13 -> no-op",
            va=0x0059FA6C,
            expected_old=struct.pack("<I", 0x004D854B),
            new_bytes=struct.pack("<I", 0x004D848C),
            is_code=False,
            note="msAPI_HDR_Handler jump table[13]: 0x004D854B -> 0x004D848C",
        ),
        PatchEntry(
            name="Cave 1: AutoHDR_Enter + AutoHDR_AdjustHdrHook",
            va=0x004D8632,
            expected_old=None,
            new_bytes=cave1,
            note="70 / 79 B used in dead case 7 (0x004D8632..0x004D8680)",
        ),
        PatchEntry(
            name="Cave 2: AutoHDR_Exit + AutoHDR_OffExit",
            va=0x004D86D1,
            expected_old=None,
            new_bytes=cave2,
            note="79 / 80 B used in dead case 5 (0x004D86D1..0x004D8720)",
        ),
        PatchEntry(
            name="Cave 3: AutoHDR_NvramGuard",
            va=0x004D854B,
            expected_old=None,
            new_bytes=cave3,
            note="65 / 65 B used in dead case 13 (0x004D854B..0x004D858B)",
        ),
        PatchEntry(
            name="Cave 4: AutoHDR_PqNeedUpdate",
            va=0x004D872B,
            expected_old=None,
            new_bytes=cave4,
            note="34 / 74 B used in dead case 2/3 (0x004D872B..0x004D8774)",
        ),
    ]


def check(cond: bool, msg: str) -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        raise AssertionError(msg)


def verify_stock_inputs(stock_merge: bytes, stock_decomp: bytes) -> None:
    print("========================================================================")
    print("1. VERIFYING STOCK INPUTS (READ-ONLY)")
    print("========================================================================")
    check(len(stock_merge) == TOTAL_SIZE, f"stock_MERGE.bin size == 0x{TOTAL_SIZE:X} ({TOTAL_SIZE:,} B)")
    check(len(stock_decomp) == DECOMP_EXPECTED_LEN, f"main_r2_full_decomp.bin size == 0x{DECOMP_EXPECTED_LEN:X} ({DECOMP_EXPECTED_LEN:,} B)")

    rom_start, ram_start, ram_end, rom_end = struct.unpack_from("<IIII", stock_merge, 0x10000)
    ap_crc32 = struct.unpack_from("<I", stock_merge, 0x10014)[0]
    merge_len, boot_size = struct.unpack_from("<II", stock_merge, 0x10020)
    check(rom_start == ROM_START and ram_start == RAM_START, "Chunk header ROM/RAM start match")
    check(rom_end == STOCK_ROM_END and ram_end == RAM_START + (STOCK_ROM_END - ROM_START), "Chunk header stock ROM/RAM end match")
    check(merge_len == MERGE_LEN and boot_size == 0x10000, "Chunk header u32MergeLen/u32BootSize match")

    stock_ap = stock_merge[ROM_START:STOCK_ROM_END]
    check(mstar_crc32(stock_ap) == ap_crc32 == STOCK_AP_CRC32, f"Stock AP_CRC32 == 0x{STOCK_AP_CRC32:08X}")
    check(mstar_crc32(stock_merge[:-4]) == STOCK_WHOLE_CRC32, f"Stock WHOLE_CRC32 == 0x{STOCK_WHOLE_CRC32:08X}")
    check(mstar_crc32(stock_merge) == 0, "Stock WHOLE_CRC32 residue == 0x00000000")

    stock_defl = stock_ap[UNCOMP_LEN:-6]
    dobj = zlib.decompressobj(-15)
    inflated = dobj.decompress(stock_defl) + dobj.flush()
    check(inflated == stock_decomp and len(dobj.unused_data) == 0, "Stock raw DEFLATE inflates bit-exact to main_r2_full_decomp.bin")


def apply_and_verify_patches(stock_decomp: bytes, patches: list[PatchEntry]) -> bytes:
    print("\n========================================================================")
    print("2. ASSEMBLING, ASSERTING OLD BYTES & APPLYING AUTO-HDR PATCH")
    print("========================================================================")
    cave_fingerprints = {
        0x004D8632: (79, bytes.fromhex("c0600b61fc63df4ce7ffa634")),
        0x004D86D1: (80, bytes.fromhex("c0600b61fc63df1be7ffa4f6")),
        0x004D854B: (65, bytes.fromhex("eceab1760ce100fccab174")),
        0x004D872B: (74, bytes.fromhex("f16bb194d160eaeaeceab176")),
    }

    patched = bytearray(stock_decomp)
    total_patched_bytes = 0

    for p in patches:
        off = p.va - DECOMP_BASE_VA
        assert 0 <= off and off + len(p.new_bytes) <= len(patched), f"Patch {p.name} out of decomp bounds"
        old_slice = bytes(patched[off : off + len(p.new_bytes)])
        if p.expected_old is not None:
            check(
                old_slice == p.expected_old,
                f"0x{p.va:08X} ({p.name}): old={old_slice.hex()} -> new={p.new_bytes.hex()} ({len(p.new_bytes)} B)",
            )
        else:
            cap, prefix = cave_fingerprints[p.va]
            check(
                old_slice.startswith(prefix) and len(p.new_bytes) <= cap,
                f"0x{p.va:08X} ({p.name}): stock cave prefix verified, writing {len(p.new_bytes)}/{cap} B",
            )
        patched[off : off + len(p.new_bytes)] = p.new_bytes
        total_patched_bytes += len(p.new_bytes)

    print("\n  --- Full decode_one() verification on patched binary ---")
    for p in patches:
        if not p.is_code:
            continue
        off = p.va - DECOMP_BASE_VA
        pos = 0
        lines = []
        while pos < len(p.new_bytes):
            dec = r2.decode_one(patched, off + pos, pc=p.va + pos)
            assert dec is not None and not dec.is_unknown, f"Bad decode @ 0x{p.va + pos:08x}"
            lines.append(f"0x{dec.addr:08x}: {dec.raw.hex():<8s} {dec.text()}")
            pos += dec.size
        assert pos == len(p.new_bytes), f"Length mismatch decoding {p.name}: {pos} != {len(p.new_bytes)}"
        print(f"  [OK] {p.name} ({len(p.new_bytes)} B):")
        for ln in lines:
            print(f"       {ln}")

    print(f"\n  Total patched bytes across {len(patches)} entries: {total_patched_bytes} B")
    return bytes(patched)


def build_image(stock_merge: bytes, patched_decomp: bytes) -> tuple[bytes, dict]:
    print("\n========================================================================")
    print("3. COMPRESSING, ZERO-SHIFT REPACKING & UPDATING HEADERS/CRCs")
    print("========================================================================")
    cobj = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=7)
    defl = cobj.compress(patched_decomp) + cobj.flush()
    new_ap_len = UNCOMP_LEN + len(defl) + 6
    new_rom_end = ROM_START + new_ap_len
    new_ram_end = RAM_START + new_ap_len
    headroom = SECU_FLASH_ADDR - new_rom_end
    check(
        new_rom_end <= SECU_FLASH_ADDR,
        f"new_ROM_END=0x{new_rom_end:06X} <= 0x{SECU_FLASH_ADDR:06X} (deflate={len(defl):,} B, headroom={headroom} B)",
    )

    prefix = bytearray(stock_merge[ROM_START : ROM_START + UNCOMP_LEN])
    struct.pack_into("<I", prefix, 0x114A, new_ap_len)   # CompressedLenPlus6 @ Flash 0x0411CA
    struct.pack_into("<I", prefix, 0x114E, UNCOMP_LEN)   # UncompressedLen    @ Flash 0x0411CE
    ap_body = bytes(prefix) + defl + struct.pack("<I", len(patched_decomp))
    ap_crc16 = mstar_crc16(ap_body)
    ap_new = ap_body + struct.pack(">H", ap_crc16)
    assert len(ap_new) == new_ap_len
    new_ap_crc32 = mstar_crc32(ap_new)

    out = bytearray(stock_merge)
    out[ROM_START:new_rom_end] = ap_new
    out[new_rom_end:SECU_FLASH_ADDR] = b"\x00" * headroom

    struct.pack_into("<I", out, 0x10008, new_ram_end)
    struct.pack_into("<I", out, 0x1000C, new_rom_end)
    struct.pack_into("<I", out, 0x10014, new_ap_crc32)

    new_whole_crc32 = mstar_crc32(out[:-4])
    struct.pack_into(">I", out, MERGE_LEN, new_whole_crc32)

    meta = {
        "deflate_len": len(defl),
        "new_ap_len": new_ap_len,
        "new_ram_end": new_ram_end,
        "new_rom_end": new_rom_end,
        "headroom": headroom,
        "ap_crc16": ap_crc16,
        "ap_crc32": new_ap_crc32,
        "whole_crc32": new_whole_crc32,
    }
    print(f"  CompressedLenPlus6 (0x0411CA): 0x{new_ap_len:08X} ({new_ap_len:,} B)")
    print(f"  u32RAM_END         (0x010008): 0x{new_ram_end:08X}")
    print(f"  u32ROM_END         (0x01000C): 0x{new_rom_end:08X} (zero-padded {headroom} B to 0x{SECU_FLASH_ADDR:06X})")
    print(f"  u32AP_CRC32        (0x010014): 0x{new_ap_crc32:08X}")
    print(f"  AP CRC16           (0x{new_rom_end - 2:06X}): 0x{ap_crc16:04X}")
    print(f"  WHOLE_CRC32        (0x{MERGE_LEN:06X}): 0x{new_whole_crc32:08X}")
    return bytes(out), meta


def post_write_self_verify(
    stock_merge: bytes,
    stock_decomp: bytes,
    patches: list[PatchEntry],
) -> tuple[str, str]:
    print("\n========================================================================")
    print("4. POST-WRITE SELF-VERIFICATION (READ-BACK BOTH OUTPUT FILES)")
    print("========================================================================")
    b1 = OUT_PRIMARY.read_bytes()
    b2 = OUT_COPY.read_bytes()
    check(b1 == b2, f"{OUT_PRIMARY.name} == out/{OUT_COPY.name} (byte-for-byte identical)")
    check(len(b1) == TOTAL_SIZE, f"Output size == 0x{TOTAL_SIZE:X} ({TOTAL_SIZE:,} B)")

    rom_start, ram_start, ram_end, rom_end = struct.unpack_from("<IIII", b1, 0x10000)
    ap_crc32 = struct.unpack_from("<I", b1, 0x10014)[0]
    merge_len, boot_size = struct.unpack_from("<II", b1, 0x10020)
    check(rom_start == ROM_START and ram_start == RAM_START, "sBoot/BL2 ROM_START/RAM_START unchanged")
    check(merge_len == MERGE_LEN and boot_size == 0x10000, "sBoot u32MergeLen (0x002DE860) & u32BootSize unchanged")
    check(ram_end - ram_start == rom_end - rom_start, "BL2 RAM_END - RAM_START == ROM_END - ROM_START")
    check(rom_end <= SECU_FLASH_ADDR, f"ROM_END 0x{rom_end:06X} <= SECU 0x{SECU_FLASH_ADDR:06X}")
    check(b1[rom_end:SECU_FLASH_ADDR] == b"\x00" * (SECU_FLASH_ADDR - rom_end), "Zero-padding ROM_END..0x2CBBC8 clean")

    ap = b1[rom_start:rom_end]
    ms_magic = ap[0x1147] | (ap[0x1148] << 8) | (ap[0x1149] << 16)
    comp_len_plus6, uncomp_len = struct.unpack_from("<II", ap, 0x114A)
    orig_len = struct.unpack_from("<I", ap, comp_len_plus6 - 6)[0]
    ap_crc16_stored = struct.unpack_from(">H", ap, comp_len_plus6 - 2)[0]
    check(ms_magic == 0x00DEADBE, "BL2 mscompress magic == 0x00DEADBE")
    check(comp_len_plus6 == len(ap), "BL2 CompressedLenPlus6 == len(AP)")
    check(uncomp_len == UNCOMP_LEN, "BL2 UncompressedLen == 0x001B77D8")
    check(orig_len == DECOMP_EXPECTED_LEN, "BL2 OriginalFileLength == 0x001F8C08")
    check(mstar_crc16(ap[:-2]) == ap_crc16_stored and mstar_crc16(ap) == 0, f"AP CRC16 == 0x{ap_crc16_stored:04X} (residue 0)")
    check(mstar_crc32(ap) == ap_crc32, f"u32AP_CRC32 == 0x{ap_crc32:08X}")
    check(mstar_crc32(b1) == 0, "WHOLE_CRC32 residue == 0x00000000 (sBoot & USB updater PASS)")

    check(b1[0x000000:0x010008] == stock_merge[0x000000:0x010008], "sBoot + ChunkHdr[0..8] bit-identical to stock")
    check(b1[0x010018:0x0411CA] == stock_merge[0x010018:0x0411CA], "ChunkHdr[+0x18..], PM51, NVRAM, prefix[0..0x114A] bit-identical")
    check(b1[0x0411CE : ROM_START + UNCOMP_LEN] == stock_merge[0x0411CE : ROM_START + UNCOMP_LEN], "Prefix[+0x114E..] including BinInfo @ 0x042080 bit-identical")
    check(b1[SECU_FLASH_ADDR:MERGE_LEN] == stock_merge[SECU_FLASH_ADDR:MERGE_LEN], "SECU + LDR6020 + 0xD000 trailer (0x2CBBC8..0x2DE860) bit-identical")

    for name, faddr, flen, ecrc in [
        ("MST9U6_SECU", 0x2CBBC8, 0x10008, 0x8EEA),
        ("LDR6020", 0x2DBBD0, 0x2C88, 0x6139),
        ("END_MAGIC_55AAABCD", 0x2DE858, 0x8, 0xBBB7),
    ]:
        blob = b1[faddr : faddr + flen]
        check(mstar_crc16(blob[:-2]) == ecrc and mstar_crc16(blob) == 0, f"{name} CRC16 == 0x{ecrc:04X} (residue 0)")

    dobj = zlib.decompressobj(-15)
    reinflated = dobj.decompress(ap[uncomp_len:-6]) + dobj.flush()
    check(len(dobj.unused_data) == 0 and len(reinflated) == len(stock_decomp), "BL2 DEFLATE stream inflates cleanly with 0 unused bytes")

    allowed_offsets: set[int] = set()
    for p in patches:
        for i in range(len(p.new_bytes)):
            allowed_offsets.add((p.va - DECOMP_BASE_VA) + i)

    diff_offsets = [i for i in range(len(stock_decomp)) if reinflated[i] != stock_decomp[i]]
    unexpected = [i for i in diff_offsets if i not in allowed_offsets]
    check(len(unexpected) == 0, f"Byte-diff audit: {len(diff_offsets)} changed bytes in reinflated body, 0 outside patch table")

    sha1 = hashlib.sha256(b1).hexdigest()
    sha2 = hashlib.sha256(b2).hexdigest()
    check(sha1 == sha2, f"SHA-256 verified: {sha1}")
    return sha1, sha2


def main() -> int:
    stock_merge = STOCK_MERGE.read_bytes()
    stock_decomp = DECOMP_BIN.read_bytes()

    verify_stock_inputs(stock_merge, stock_decomp)
    patches = build_patch_list()
    patched_decomp = apply_and_verify_patches(stock_decomp, patches)
    rebuilt, _meta = build_image(stock_merge, patched_decomp)

    OUT_PRIMARY.write_bytes(rebuilt)
    OUT_COPY.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(OUT_PRIMARY, OUT_COPY)
    print(f"\n  Wrote {OUT_PRIMARY} ({len(rebuilt):,} B)")
    print(f"  Copied {OUT_COPY} ({OUT_COPY.stat().st_size:,} B)")

    sha1, _sha2 = post_write_self_verify(stock_merge, stock_decomp, patches)
    print("\n========================================================================")
    print("BUILD & VERIFICATION SUCCEEDED")
    print(f"  MERGE_AUTO_HDR.BIN SHA-256: {sha1}")
    print(f"  out/MERGE.BIN      SHA-256: {sha1}")
    print("========================================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())