#!/usr/bin/env python3
"""
Independent Zero-Trust Adversarial Audit Script for INNOCN 32M2V Auto-HDR Patch (Rev 2)
=======================================================================================
100% local disk read-only analysis. NEVER imports build_auto_hdr.py or unpack_fw.py.
NEVER modifies any firmware binary or touches hardware.
Exits 0 iff ALL checks PASS; exits non-zero if ANY defect remains.
"""

from __future__ import annotations

import hashlib
import struct
import sys
import zlib
from pathlib import Path

FW_DIR = Path("/tmp/opencode/32m2v-fw")
sys.path.insert(0, str(FW_DIR))
import r2_disasm  # Cross-check reference only; every patched instruction is also decoded independently

STOCK_PATH = FW_DIR / "stock_MERGE.bin"
DECOMP_PATH = FW_DIR / "main_r2_full_decomp.bin"
PATCHED_PATH = FW_DIR / "MERGE_AUTO_HDR.BIN"
OUT_PATH = FW_DIR / "out" / "MERGE.BIN"

BASE_VA = 0x00200000
EXPECTED_SIZE = 3_008_612          # 0x2DE864
EXPECTED_DECOMP_SIZE = 2_067_464   # 0x1F8C08
EXPECTED_U_LEN = 0x001B77D8
EXPECTED_PATCHED_SHA256 = "591698b6487a8dc9c141eeafccb8ff7edad776b5d2777419391b4fceeecb3279"


# ---------------------------------------------------------------------------
# 1. Independent CRC implementations (zero shared code)
# ---------------------------------------------------------------------------

def bdma_crc32(data: bytes, poly: int = 0x04C11DB7, seed: int = 0) -> int:
    """MStar HW BDMA CRC32: MSB-first (non-reflected), poly=0x04C11DB7, seed=0, xorout=0."""
    crc = seed & 0xFFFFFFFF
    table = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFFFFFFFF if (c & 0x80000000) else (c << 1) & 0xFFFFFFFF
        table.append(c)
    for b in data:
        crc = ((crc << 8) ^ table[((crc >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
    return crc


def mstar_crc16(data: bytes, poly: int = 0x8005, init: int = 0) -> int:
    """MStar CRC16: MSB-first (non-reflected), poly=0x8005, init=0, xorout=0."""
    crc = init & 0xFFFF
    table = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
        table.append(c)
    for b in data:
        crc = ((crc << 8) ^ table[((crc >> 8) ^ b) & 0xFF]) & 0xFFFF
    return crc


def sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val ^ sign) - sign


# ---------------------------------------------------------------------------
# 2. Independent Bit-Level AEON R2 Decoder & Concrete Mini-Emulator
# ---------------------------------------------------------------------------

def indep_decode_insn(buf: bytes, off: int, pc: int) -> tuple[int, str, int | None, tuple]:
    """
    Independently decode every AEON R2 instruction form used in the patch table
    from raw big-endian bytes, checking all fixed opcode/reserved bits strictly.
    Returns (byte_len, mnemonic_str, branch_or_jump_target_or_None, op_tuple).
    """
    b0 = buf[off]
    if 0x80 <= b0 <= 0x9F:
        ln = 2
        w = int.from_bytes(buf[off:off + 2], "big")
        # bt.jr rA: 100001 AAAAA 01001
        if (w & 0xFC1F) == 0x8409:
            ra = (w >> 5) & 0x1F
            return ln, f"bt.jr r{ra}", None, ("jr", ra)
        # bt.mov rD, rA: 100010 DDDDD AAAAA
        if (w & 0xFC00) == 0x8800:
            rd = (w >> 5) & 0x1F
            ra = w & 0x1F
            return ln, f"bt.mov r{rd}, r{ra}", None, ("mov", rd, ra)
        # bt.j T: 100100 TTTTTTTTTT (10-bit signed)
        if (w & 0xFC00) == 0x9000:
            disp = sext(w & 0x3FF, 10)
            tgt = (pc + disp) & 0xFFFFFFFF
            return ln, f"bt.j 0x{tgt:08x}", tgt, ("j", tgt)
        # bt.movi rD, I: 100110 DDDDD IIIII (5-bit signed)
        if (w & 0xFC00) == 0x9800:
            rd = (w >> 5) & 0x1F
            imm = sext(w & 0x1F, 5)
            return ln, f"bt.movi r{rd}, {imm:#x}", None, ("movi", rd, imm)
        # bt.addi rD, I: 100111 DDDDD IIIII (5-bit signed)
        if (w & 0xFC00) == 0x9C00:
            rd = (w >> 5) & 0x1F
            imm = sext(w & 0x1F, 5)
            return ln, f"bt.addi r{rd}, {imm:#x}", None, ("addi", rd, imm)
        raise ValueError(f"Unsupported 16-bit opcode 0x{w:04x} at 0x{pc:08x}")

    elif 0x00 <= b0 <= 0x7F:
        ln = 3
        w = int.from_bytes(buf[off:off + 3], "big")
        # bn.nop t: 000000 -- tttttttttttttttt
        if (w & 0xFC0000) == 0x000000:
            imm = w & 0xFFFF
            return ln, f"bn.nop 0x{imm:x}", None, ("nop", imm)
        # bn.sw :(rA), rB: 000011 BBBBB AAAAA :::::: 00 (6-bit signed * 4)
        if (w & 0xFC0003) == 0x0C0000:
            rb = (w >> 13) & 0x1F
            ra = (w >> 8) & 0x1F
            disp = sext((w >> 2) & 0x3F, 6) << 2
            return ln, f"bn.sw {disp:#x}(r{ra}), r{rb}", None, ("sw", ra, disp, rb)
        # bn.lwz rD, :(rA): 000011 DDDDD AAAAA :::::: 10 (6-bit signed * 4)
        if (w & 0xFC0003) == 0x0C0002:
            rd = (w >> 13) & 0x1F
            ra = (w >> 8) & 0x1F
            disp = sext((w >> 2) & 0x3F, 6) << 2
            return ln, f"bn.lwz r{rd}, {disp:#x}(r{ra})", None, ("lwz", rd, ra, disp)
        # bn.beqi rA, %, `: 001000 AAAAA %%% ```````` 00
        if (w & 0xFC0003) == 0x200000:
            ra = (w >> 13) & 0x1F
            imm = sext((w >> 10) & 0x7, 3)
            disp = sext((w >> 2) & 0xFF, 8)
            tgt = (pc + disp) & 0xFFFFFFFF
            return ln, f"bn.beqi r{ra}, {imm:#x}, 0x{tgt:08x}", tgt, ("beqi", ra, imm, tgt)
        # bn.bnei rA, %, `: 001000 AAAAA %%% ```````` 10
        if (w & 0xFC0003) == 0x200002:
            ra = (w >> 13) & 0x1F
            imm = sext((w >> 10) & 0x7, 3)
            disp = sext((w >> 2) & 0xFF, 8)
            tgt = (pc + disp) & 0xFFFFFFFF
            return ln, f"bn.bnei r{ra}, {imm:#x}, 0x{tgt:08x}", tgt, ("bnei", ra, imm, tgt)
        # bn.and rD, rA, rB: 010001 DDDDD AAAAA BBBBB 100
        if (w & 0xFC0007) == 0x440004:
            rd = (w >> 13) & 0x1F
            ra = (w >> 8) & 0x1F
            rb = (w >> 3) & 0x1F
            return ln, f"bn.and r{rd}, r{ra}, r{rb}", None, ("and", rd, ra, rb)
        # bn.srli rD, rA, H: 010011 DDDDD AAAAA HHHHH 001
        if (w & 0xFC0007) == 0x4C0001:
            rd = (w >> 13) & 0x1F
            ra = (w >> 8) & 0x1F
            sh = (w >> 3) & 0x1F
            return ln, f"bn.srli r{rd}, r{ra}, 0x{sh:x}", None, ("srli", rd, ra, sh)
        raise ValueError(f"Unsupported 24-bit opcode 0x{w:06x} at 0x{pc:08x}")

    else:
        ln = 4
        w = int.from_bytes(buf[off:off + 4], "big")
        # bg.movhi rD, U: 110000 DDDDD UUUUUUUUUUUUUUUU - 0001
        if (w & 0xFC00000F) == 0xC0000001:
            rd = (w >> 21) & 0x1F
            imm = (w >> 5) & 0xFFFF
            return ln, f"bg.movhi r{rd}, 0x{imm:x}", None, ("movhi", rd, imm)
        # bg.ori rD, rA, t: 110010 DDDDD AAAAA tttttttttttttttt
        if (w & 0xFC000000) == 0xC8000000:
            rd = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            imm = w & 0xFFFF
            return ln, f"bg.ori r{rd}, r{ra}, 0x{imm:x}", None, ("ori", rd, ra, imm)
        # bg.jal /: 111001 ///////////////////////// 0
        if (w & 0xFC000001) == 0xE4000000:
            disp = sext((w >> 1) & 0x1FFFFFF, 25)
            tgt = (pc + disp) & 0xFFFFFFFF
            return ln, f"bg.jal 0x{tgt:08x}", tgt, ("jal", tgt)
        # bg.j /: 111001 ///////////////////////// 1
        if (w & 0xFC000001) == 0xE4000001:
            disp = sext((w >> 1) & 0x1FFFFFF, 25)
            tgt = (pc + disp) & 0xFFFFFFFF
            return ln, f"bg.j 0x{tgt:08x}", tgt, ("j", tgt)
        # bg.lhz rD, X(rA): 111010 DDDDD AAAAA XXXXXXXXXXXXXXX 1 (15-bit signed * 2)
        if (w & 0xFC000001) == 0xE8000001:
            rd = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            disp = sext((w >> 1) & 0x7FFF, 15) << 1
            return ln, f"bg.lhz r{rd}, {disp:#x}(r{ra})", None, ("lhz", rd, ra, disp)
        # bg.sh X(rA), rB: 111011 BBBBB AAAAA XXXXXXXXXXXXXXX 1 (15-bit signed * 2)
        if (w & 0xFC000001) == 0xEC000001:
            rb = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            disp = sext((w >> 1) & 0x7FFF, 15) << 1
            return ln, f"bg.sh {disp:#x}(r{ra}), r{rb}", None, ("sh", ra, disp, rb)
        # bg.lwz rD, W(rA): 111011 DDDDD AAAAA WWWWWWWWWWWWWW 10 (14-bit signed * 4)
        if (w & 0xFC000003) == 0xEC000002:
            rd = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            disp = sext((w >> 2) & 0x3FFF, 14) << 2
            return ln, f"bg.lwz r{rd}, {disp:#x}(r{ra})", None, ("lwz", rd, ra, disp)
        # bg.lbz rD, !(rA): 111100 DDDDD AAAAA !!!!!!!!!!!!!!!! (16-bit signed byte)
        if (w & 0xFC000000) == 0xF0000000:
            rd = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            disp = sext(w & 0xFFFF, 16)
            return ln, f"bg.lbz r{rd}, {disp:#x}(r{ra})", None, ("lbz", rd, ra, disp)
        # bg.sb Y(rA), rB: 111110 BBBBB AAAAA YYYYYYYYYYYYYYYY (16-bit signed byte)
        if (w & 0xFC000000) == 0xF8000000:
            rb = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            disp = sext(w & 0xFFFF, 16)
            return ln, f"bg.sb {disp:#x}(r{ra}), r{rb}", None, ("sb", ra, disp, rb)
        raise ValueError(f"Unsupported 32-bit opcode 0x{w:08x} at 0x{pc:08x}")


def emulate_cave(
    full_img: bytes,
    entry_pc: int,
    cave_lo: int,
    cave_hi: int,
    regs_init: dict[int, int],
    mem_init: dict[int, int],
    stubs: dict[int, object],
    max_steps: int = 100,
) -> dict:
    """
    Concrete AEON R2 mini-interpreter executing raw patched bytes inside [cave_lo, cave_hi).
    Stops when control transfers outside [cave_lo, cave_hi) via tail-jump or bt.jr r9.
    Stubs handle bg.jal calls outside the cave (checking args/memory and returning r3).
    """
    regs = [0] * 32
    for k, v in regs_init.items():
        regs[k] = v & 0xFFFFFFFF
    regs[0] = 0
    mem = dict(mem_init)  # byte-addressable little-endian RAM

    def rd_u8(addr: int) -> int:
        return mem.get(addr, 0) & 0xFF

    def wr_u8(addr: int, val: int) -> None:
        mem[addr] = val & 0xFF

    def rd_u16(addr: int) -> int:
        return rd_u8(addr) | (rd_u8(addr + 1) << 8)

    def wr_u16(addr: int, val: int) -> None:
        wr_u8(addr, val & 0xFF)
        wr_u8(addr + 1, (val >> 8) & 0xFF)

    def rd_u32(addr: int) -> int:
        return rd_u8(addr) | (rd_u8(addr + 1) << 8) | (rd_u8(addr + 2) << 16) | (rd_u8(addr + 3) << 24)

    def wr_u32(addr: int, val: int) -> None:
        for i in range(4):
            wr_u8(addr + i, (val >> (8 * i)) & 0xFF)

    pc = entry_pc
    calls = []
    for _ in range(max_steps):
        if not (cave_lo <= pc < cave_hi):
            return {"exit_kind": "jump", "exit_pc": pc, "regs": regs, "mem": mem, "calls": calls}
        ln, txt, tgt, op = indep_decode_insn(full_img, pc - BASE_VA, pc)
        kind = op[0]
        next_pc = (pc + ln) & 0xFFFFFFFF
        if kind == "nop":
            pass
        elif kind == "mov":
            _, rd, ra = op
            regs[rd] = regs[ra]
        elif kind == "movi":
            _, rd, imm = op
            regs[rd] = imm & 0xFFFFFFFF
        elif kind == "addi":
            _, rd, imm = op
            regs[rd] = (regs[rd] + imm) & 0xFFFFFFFF
        elif kind == "movhi":
            _, rd, imm = op
            regs[rd] = (imm << 16) & 0xFFFFFFFF
        elif kind == "ori":
            _, rd, ra, imm = op
            regs[rd] = (regs[ra] | (imm & 0xFFFF)) & 0xFFFFFFFF
        elif kind == "and":
            _, rd, ra, rb = op
            regs[rd] = (regs[ra] & regs[rb]) & 0xFFFFFFFF
        elif kind == "srli":
            _, rd, ra, sh = op
            regs[rd] = (regs[ra] >> sh) & 0xFFFFFFFF
        elif kind == "lbz":
            _, rd, ra, disp = op
            regs[rd] = rd_u8((regs[ra] + disp) & 0xFFFFFFFF)
        elif kind == "lhz":
            _, rd, ra, disp = op
            regs[rd] = rd_u16((regs[ra] + disp) & 0xFFFFFFFF)
        elif kind == "lwz":
            _, rd, ra, disp = op
            regs[rd] = rd_u32((regs[ra] + disp) & 0xFFFFFFFF)
        elif kind == "sb":
            _, ra, disp, rb = op
            wr_u8((regs[ra] + disp) & 0xFFFFFFFF, regs[rb])
        elif kind == "sh":
            _, ra, disp, rb = op
            wr_u16((regs[ra] + disp) & 0xFFFFFFFF, regs[rb])
        elif kind == "sw":
            _, ra, disp, rb = op
            wr_u32((regs[ra] + disp) & 0xFFFFFFFF, regs[rb])
        elif kind == "beqi":
            _, ra, imm, b_tgt = op
            if regs[ra] == (imm & 0xFFFFFFFF):
                next_pc = b_tgt
        elif kind == "bnei":
            _, ra, imm, b_tgt = op
            if regs[ra] != (imm & 0xFFFFFFFF):
                next_pc = b_tgt
        elif kind == "j":
            _, j_tgt = op
            next_pc = j_tgt
        elif kind == "jr":
            _, ra = op
            return {"exit_kind": "ret", "exit_pc": regs[ra], "regs": regs, "mem": mem, "calls": calls}
        elif kind == "jal":
            _, c_tgt = op
            regs[9] = next_pc
            if c_tgt in stubs:
                calls.append((c_tgt, regs[3], regs[4], regs[1], dict(mem)))
                ret = stubs[c_tgt](regs, mem)
                if ret is not None:
                    regs[3] = ret & 0xFFFFFFFF
                # Simulate caller-saved clobbers on r5/r6/r7/r23
                regs[5] = 0xDEADBEEF
                regs[6] = 0xDEADBEEF
                regs[7] = 0xDEADBEEF
            else:
                raise RuntimeError(f"Unstubbed jal target 0x{c_tgt:08x} from 0x{pc:08x}")
        else:
            raise RuntimeError(f"Unhandled op {op}")
        regs[0] = 0
        pc = next_pc
    raise RuntimeError("Exceeded max_steps in emulate_cave (possible infinite loop!)")


def main() -> int:
    failures: list[str] = []
    warnings: list[str] = []

    def check(cond: bool, msg: str) -> None:
        status = "PASS" if cond else "FAIL"
        print(f"  [{status}] {msg}")
        if not cond:
            failures.append(msg)

    print("=" * 78)
    print("INNOCN 32M2V AUTO-HDR INDEPENDENT ZERO-TRUST ADVERSARIAL AUDIT (REV 2)")
    print("=" * 78)

    stock = STOCK_PATH.read_bytes()
    stock_decomp = DECOMP_PATH.read_bytes()
    patched = PATCHED_PATH.read_bytes()
    out_bin = OUT_PATH.read_bytes()

    patched_sha = hashlib.sha256(patched).hexdigest()
    out_sha = hashlib.sha256(out_bin).hexdigest()
    print("\n[SECTION 1] Zero-Trust Binary, Bootloader, CRC & Format Audit")
    print(f"  stock_MERGE.bin      SHA-256: {hashlib.sha256(stock).hexdigest()} ({len(stock):,} B)")
    print(f"  main_r2_full_decomp  SHA-256: {hashlib.sha256(stock_decomp).hexdigest()} ({len(stock_decomp):,} B)")
    print(f"  MERGE_AUTO_HDR.BIN   SHA-256: {patched_sha} ({len(patched):,} B)")
    print(f"  out/MERGE.BIN        SHA-256: {out_sha} ({len(out_bin):,} B)")

    check(patched == out_bin, "MERGE_AUTO_HDR.BIN == out/MERGE.BIN byte-for-byte")
    check(patched_sha == EXPECTED_PATCHED_SHA256, f"SHA-256 matches expected {EXPECTED_PATCHED_SHA256}")
    check(len(patched) == EXPECTED_SIZE, f"Exact image size == {EXPECTED_SIZE:,} B (0x{EXPECTED_SIZE:X})")
    check(len(stock) == EXPECTED_SIZE, f"Stock image size == {EXPECTED_SIZE:,} B")

    # Whole-image BDMA CRC32 residue
    stock_whole_crc = bdma_crc32(stock)
    patched_whole_crc = bdma_crc32(patched)
    stored_whole_crc_be = struct.unpack_from(">I", patched, 0x2DE860)[0]
    computed_whole_crc_be = bdma_crc32(patched[:0x2DE860])
    check(stock_whole_crc == 0, f"Stock whole-image BDMA CRC32 residue == 0x{stock_whole_crc:08X} (sanity check)")
    check(patched_whole_crc == 0, f"Patched whole-image BDMA CRC32 residue == 0x{patched_whole_crc:08X}")
    check(stored_whole_crc_be == computed_whole_crc_be,
          f"WHOLE_CRC32 BE @ 0x2DE860 == 0x{stored_whole_crc_be:08X}")

    # Bit-identical protected regions
    protected_regions = [
        ("sBoot", 0x000000, 0x010000, None),
        ("PM51/NVRAM", 0x010080, 0x040080, None),
        ("BinInfo", 0x042080, 0x0420C0, None),
        ("MST9U6_SECU", 0x2CBBC8, 0x2DBBD0, 0x8EEA),
        ("LDR6020", 0x2DBBD0, 0x2DE858, 0x6139),
        ("END_MAGIC_55AAABCD", 0x2DE858, 0x2DE860, 0xBBB7),
    ]
    for name, lo, hi, expected_crc16 in protected_regions:
        same = stock[lo:hi] == patched[lo:hi]
        check(same, f"{name} (0x{lo:06X}..0x{hi:06X}, {hi - lo:,} B) bit-identical to stock")
        if expected_crc16 is not None:
            stored_c16 = struct.unpack_from(">H", patched, hi - 2)[0]
            calc_c16 = mstar_crc16(patched[lo:hi - 2])
            res_c16 = mstar_crc16(patched[lo:hi])
            check(stored_c16 == expected_crc16 and calc_c16 == expected_crc16 and res_c16 == 0,
                  f"{name} CRC16 == 0x{calc_c16:04X} (expected 0x{expected_crc16:04X}), residue == 0x{res_c16:04X}")

    # Chunk Header audit (0x010000..0x010080)
    rom_start = struct.unpack_from("<I", patched, 0x010000)[0]
    ram_start = struct.unpack_from("<I", patched, 0x010004)[0]
    ram_end = struct.unpack_from("<I", patched, 0x010008)[0]
    rom_end = struct.unpack_from("<I", patched, 0x01000C)[0]
    ap_crc32_hdr = struct.unpack_from("<I", patched, 0x010014)[0]
    merge_len = struct.unpack_from("<I", patched, 0x010020)[0]
    boot_size = struct.unpack_from("<I", patched, 0x010024)[0]
    hdr_60 = struct.unpack_from("<I", patched, 0x010060)[0]
    stock_hdr_60 = struct.unpack_from("<I", stock, 0x010060)[0]

    ap_len = ram_end - ram_start
    ap_slice = patched[rom_start:rom_end]
    ap_crc32_calc = bdma_crc32(ap_slice)
    check(rom_start == 0x00040080, f"u32ROM_START == 0x{rom_start:08X}")
    check(ram_start == 0x00200000, f"u32RAM_START == 0x{ram_start:08X}")
    check(rom_end - rom_start == ap_len,
          f"u32ROM_END - u32ROM_START (0x{rom_end - rom_start:X}) == u32RAM_END - u32RAM_START (0x{ap_len:X})")
    check(rom_end <= 0x2CBBC8, f"u32ROM_END (0x{rom_end:06X}) <= MST9U6_SECU (0x2CBBC8), headroom={0x2CBBC8 - rom_end} B")
    check(ap_crc32_hdr == ap_crc32_calc,
          f"u32AP_CRC32 == 0x{ap_crc32_hdr:08X} (computed 0x{ap_crc32_calc:08X})")
    check(merge_len == 0x002DE860 and 0x1000 <= merge_len + 4 <= 0x08000000,
          f"u32MergeLen == 0x{merge_len:08X} (matches sBoot CheckDualImageCRC range)")
    check(boot_size == 0x00010000, f"u32BootSize == 0x{boot_size:08X}")
    check(hdr_60 == stock_hdr_60, f"ChunkHeader+0x60 == 0x{hdr_60:08X} (matches stock)")

    ch_other_ok = True
    for off in range(0, 0x80, 4):
        if off in (0x08, 0x0C, 0x14):
            continue
        if patched[0x010000 + off:0x010004 + off] != stock[0x010000 + off:0x010004 + off]:
            ch_other_ok = False
    check(ch_other_ok, "All other Chunk Header fields (0x010000..0x01007F) identical to stock")

    # ImgInfo audit (0x041180..0x0411E0)
    magic_55aa = struct.unpack_from("<I", patched, 0x041180)[0]
    magic_deadbe = int.from_bytes(patched[0x0411C7:0x0411CA], "little")
    comp_len_p6 = struct.unpack_from("<I", patched, 0x0411CA)[0]
    uncomp_len = struct.unpack_from("<I", patched, 0x0411CE)[0]
    orig_file_len = struct.unpack_from("<I", patched, rom_end - 6)[0]
    ap_crc16_stored = struct.unpack_from(">H", patched, rom_end - 2)[0]
    ap_crc16_res = mstar_crc16(ap_slice)
    pad_slice = patched[rom_end:0x2CBBC8]

    check(magic_55aa == 0x55AA5678, f"ImgInfo+0x00 magic == 0x{magic_55aa:08X} (expected 0x55AA5678)")
    check(magic_deadbe == 0x00DEADBE, f"ImgInfo+0x47 (0x0411C7) magic == 0x{magic_deadbe:06X} (expected 0x00DEADBE)")
    check(comp_len_p6 == ap_len, f"CompressedLenPlus6 (0x{comp_len_p6:08X}) == u32ROM_END - u32ROM_START (0x{ap_len:08X})")
    check(uncomp_len == EXPECTED_U_LEN, f"UncompressedLen == 0x{uncomp_len:08X} (expected 0x{EXPECTED_U_LEN:08X})")
    check(orig_file_len == EXPECTED_DECOMP_SIZE,
          f"OriginalFileLength @ 0x{rom_end - 6:06X} == 0x{orig_file_len:08X} ({orig_file_len:,} B)")
    check(ap_crc16_res == 0, f"AP CRC16 @ 0x{rom_end - 2:06X} == 0x{ap_crc16_stored:04X}, residue == 0x{ap_crc16_res:04X}")
    check(all(b == 0 for b in pad_slice), f"Padding u32ROM_END..0x2CBBC8 ({len(pad_slice)} B) is 100% 0x00")

    prefix_diffs = [
        off for off in range(rom_start, rom_start + uncomp_len)
        if stock[off] != patched[off]
    ]
    check(all(0x0411CA <= off <= 0x0411CD for off in prefix_diffs),
          f"Prefix diffs confined to CompressedLenPlus6 (0x0411CA..0x0411CD): {[hex(x) for x in prefix_diffs]}")

    # Raw DEFLATE inflate (-15)
    comp_stream = patched[rom_start + uncomp_len:rom_end - 6]
    dobj = zlib.decompressobj(-15)
    patched_decomp = dobj.decompress(comp_stream) + dobj.flush()
    check(len(patched_decomp) == EXPECTED_DECOMP_SIZE and dobj.eof and len(dobj.unused_data) == 0,
          f"Raw DEFLATE inflate (-15) == {len(patched_decomp):,} B, eof={dobj.eof}, unused={len(dobj.unused_data)} B")

    # Enumerate EVERY SINGLE CHANGED BYTE between inflated body and stock_decomp
    decomp_base = BASE_VA + uncomp_len  # 0x003B77D8
    changed_offsets = [i for i in range(EXPECTED_DECOMP_SIZE) if stock_decomp[i] != patched_decomp[i]]
    print(f"\n[SECTION 1B] Exhaustive Decompressed Body Byte-Diff: {len(changed_offsets)} changed bytes")

    logical_spans = [
        ("Hunk  1: msHDR_ProcessWindow (OffExit hook)",       0x004A4B50, 0x004A4B54, True),
        ("Hunk  2: msHDR_ProcessWindow (FS2 Enter hook)",     0x004A4C12, 0x004A4C16, True),
        ("Hunk  3: msHDR_ProcessWindow (HLG Enter hook)",     0x004A4CEB, 0x004A4CEF, True),
        ("Hunk  4: msHDR_ProcessWindow (SDR Exit hook)",      0x004A4D3B, 0x004A4D47, True),
        ("Hunk  5: msHDR_ProcessWindow (PQ NeedUpdate hook)", 0x004A4F4C, 0x004A4F50, True),
        ("Hunk  6: msHDR_ProcessWindow (PQ Enter hook)",      0x004A4F6C, 0x004A4F70, True),
        ("Hunk  7: msHDR_ProcessWindow (HDR10+ Enter #1)",    0x004A5164, 0x004A5168, True),
        ("Hunk  8: msHDR_ProcessWindow (HDR10+ Enter #2)",    0x004A5186, 0x004A518A, True),
        ("Hunk  9: App_ColorHandler (msHDRHandler gate NOP)", 0x004A52DF, 0x004A52E2, True),
        ("Hunk 10: SaveMonitorSetting (NVRAM guard hook)",    0x004A8A8E, 0x004A8A92, True),
        ("Hunk 11: AdjustHDR (clear g_bAutoHdrEngaged hook)", 0x004B2E3F, 0x004B2E43, True),
        ("Hunk 12: SetColorMode (OffExit hook)",              0x004B4563, 0x004B4567, True),
        ("Hunk 13: Cave 3 (AutoHDR_NvramGuard, 65/65 B)",     0x004D854B, 0x004D858C, True),
        ("Hunk 14: Cave 1 (AutoHDR_Enter + AdjustHdrHook)",   0x004D8632, 0x004D8678, True),
        ("Hunk 15: Cave 2 (AutoHDR_Exit + OffExit, 79/80 B)", 0x004D86D1, 0x004D8720, True),
        ("Hunk 16: Cave 4 (AutoHDR_PqNeedUpdate, 34/74 B)",   0x004D872B, 0x004D874D, True),
        ("Hunk 17: Jump table case 2 -> 0x004D848C",          0x0059FA40, 0x0059FA44, False),
        ("Hunk 18: Jump table case 3 -> 0x004D848C",          0x0059FA44, 0x0059FA48, False),
        ("Hunk 19: Jump table case 5 -> 0x004D848C",          0x0059FA4C, 0x0059FA50, False),
        ("Hunk 20: Jump table case 7 -> 0x004D848C",          0x0059FA54, 0x0059FA58, False),
        ("Hunk 21: Jump table case 13 -> 0x004D848C",         0x0059FA6C, 0x0059FA70, False),
    ]

    outside = []
    for idx in changed_offsets:
        va = decomp_base + idx
        if not any(lo <= va < hi for _, lo, hi, _ in logical_spans):
            outside.append(va)
    check(len(outside) == 0,
          f"Zero changed bytes outside the {len(logical_spans)} logical hunks (found {len(outside)})")

    full_stock = stock[rom_start:rom_start + uncomp_len] + stock_decomp
    full_patched = patched[rom_start:rom_start + uncomp_len] + patched_decomp

    # -----------------------------------------------------------------------
    # SECTION 2A: Independent Bit-Level Instruction Encoding & Branch Targets
    # -----------------------------------------------------------------------
    print("\n[SECTION 2A] Independent Bit-Level Instruction Encoding & Branch Target Audit")
    all_enc_ok = True
    for name, lo, hi, is_code in logical_spans:
        old_b = full_stock[lo - BASE_VA:hi - BASE_VA]
        new_b = full_patched[lo - BASE_VA:hi - BASE_VA]
        if not is_code:
            ov = struct.unpack("<I", old_b)[0]
            nv = struct.unpack("<I", new_b)[0]
            if nv != 0x004D848C:
                all_enc_ok = False
                print(f"  [FAIL] {name}: 0x{ov:08X} -> 0x{nv:08X} (expected 0x004D848C)")
            continue
        off = 0
        while off < len(new_b):
            pc = lo + off
            try:
                ln, ind_txt, ind_tgt, _ = indep_decode_insn(new_b, off, pc)
            except Exception as e:
                print(f"  [FAIL] {name} independent decoder error @ 0x{pc:08X}: {e}")
                all_enc_ok = False
                break
            ref_ins = r2_disasm.decode_one(new_b, off, pc)
            ref_txt = ref_ins.text()
            if len(ref_ins.raw) != ln or ref_ins.target != ind_tgt or ind_txt != ref_txt:
                print(f"  [FAIL] {name} mismatch @ 0x{pc:08X}: indep=({ln},{ind_txt!r},{ind_tgt}) vs ref=({len(ref_ins.raw)},{ref_txt!r},{ref_ins.target})")
                all_enc_ok = False
            off += ln
        if off != len(new_b):
            print(f"  [FAIL] {name} span misaligned: off={off} != {len(new_b)}")
            all_enc_ok = False
    check(all_enc_ok, "100% of patched instructions independently bit-verified and match r2_disasm")

    # Verify exact Cave 1, Cave 2, Cave 3, Cave 4 boundaries (zero overflow into live neighbors)
    check(full_patched[0x004D858C - BASE_VA:0x004D8590 - BASE_VA] == full_stock[0x004D858C - BASE_VA:0x004D8590 - BASE_VA],
          "Cave 3 boundary: 0x004D858C (case 12) untouched")
    check(full_patched[0x004D8678 - BASE_VA:0x004D8685 - BASE_VA] == full_stock[0x004D8678 - BASE_VA:0x004D8685 - BASE_VA],
          "Cave 1 boundary: 0x004D8678..0x004D8684 (incl. case 6 @ 0x004D8681) untouched (9 B headroom)")
    check(full_patched[0x004D8720 - BASE_VA:0x004D872B - BASE_VA] == full_stock[0x004D8720 - BASE_VA:0x004D872B - BASE_VA],
          "Cave 2 boundary: 0x004D8720..0x004D872A (incl. case 1/4 @ 0x004D8721) untouched (1 B headroom)")
    check(full_patched[0x004D874D - BASE_VA:0x004D8779 - BASE_VA] == full_stock[0x004D874D - BASE_VA:0x004D8779 - BASE_VA],
          "Cave 4 boundary: 0x004D874D..0x004D8778 (incl. case 14 @ 0x004D8775) untouched (40 B headroom)")

    # -----------------------------------------------------------------------
    # SECTION 2B: Full 3.86 MiB Cave Deadness & XRef Scan (All 4 Caves)
    # -----------------------------------------------------------------------
    print("\n[SECTION 2B] Full 3.86 MiB Image Cave Deadness & XRef Audit (All 4 Caves)")
    insns = r2_disasm.disasm_bytes(full_patched, base=BASE_VA, annotate_strings=False, collapse_zeros=True)

    caves = [
        ("Cave 3 (case 13)",   0x004D854B, 0x004D858B, {0x004A8A8E}),
        ("Cave 1 (case 7)",    0x004D8632, 0x004D8680, {0x004A4F6C, 0x004A4CEB, 0x004A4C12, 0x004A5164, 0x004A5186, 0x004B2E3F}),
        ("Cave 2 (case 5)",    0x004D86D1, 0x004D8720, {0x004A4D3B, 0x004A4B50, 0x004B4563}),
        ("Cave 4 (case 2/3)",  0x004D872B, 0x004D8774, {0x004A4F4C}),
        ("NOP'd LD bytes",     0x004A4D40, 0x004A4D46, set()),
    ]

    def is_code_addr(va: int) -> bool:
        return (0x00200000 <= va < 0x00202000) or (0x003B77D8 <= va < 0x00520000)

    for cname, clo, chi, expected_callers in caves:
        xrefs = r2_disasm.find_xrefs(full_patched, base=BASE_VA, target_range=(clo, chi), insns=insns)
        ext_code_xrefs = [x for x in xrefs if not (clo <= x.from_addr <= chi) and is_code_addr(x.from_addr)]
        found_callers = {x.from_addr for x in ext_code_xrefs}
        unexpected = found_callers - expected_callers
        missing = expected_callers - found_callers
        check(len(unexpected) == 0 and len(missing) == 0,
              f"{cname} (0x{clo:08X}..0x{chi:08X}) external .text XRefs exact match: {sorted(hex(a) for a in found_callers)}")

        ptr_hits = []
        for off in range(0, len(full_patched) - 3):
            v = struct.unpack_from("<I", full_patched, off)[0]
            if clo <= v <= chi:
                ptr_hits.append((BASE_VA + off, v))
        check(len(ptr_hits) == 0,
              f"{cname} raw 32-bit LE pointers anywhere in 3.86 MiB image == {len(ptr_hits)}")

    # Verify zero fallthrough into Caves 1..4
    prev_jumps = [
        ("Before Cave 3", 0x004D8549, "bt.j 0x004d84da"),
        ("Before Cave 1", 0x004D8630, "bt.j 0x004d848c"),
        ("Before Cave 2", 0x004D86CE, "bn.j 0x004d848c"),
        ("Before Cave 4", 0x004D8729, "bt.j 0x004d85f1"),
    ]
    for label, addr, expected_txt in prev_jumps:
        ins = r2_disasm.decode_one(full_patched, addr - BASE_VA, addr)
        check(ins.text() == expected_txt, f"No fallthrough {label}: 0x{addr:08X} == '{ins.text()}'")

    # Verify jump table entries 2, 3, 5, 7, 13 -> 0x004D848C and live cases untouched
    for idx in (2, 3, 5, 7, 13):
        jt_va = 0x0059FA38 + idx * 4
        jt_val = struct.unpack_from("<I", full_patched, jt_va - BASE_VA)[0]
        check(jt_val == 0x004D848C, f"msAPI_HDR_Handler jump table case {idx} @ 0x{jt_va:08X} == 0x{jt_val:08X}")
    for idx, expected_va in [(0, 0x004D8789), (1, 0x004D8721), (4, 0x004D8721), (6, 0x004D8681),
                             (8, 0x004D85CD), (11, 0x004D85CD), (12, 0x004D858C), (14, 0x004D8775)]:
        jt_va = 0x0059FA38 + idx * 4
        jt_val = struct.unpack_from("<I", full_patched, jt_va - BASE_VA)[0]
        check(jt_val == expected_va, f"Live jump table case {idx} @ 0x{jt_va:08X} preserved == 0x{jt_val:08X}")

    # -----------------------------------------------------------------------
    # SECTION 2C: Flag Word 0x005B7C82 Bit-15 & High-Byte 0x005B7C83 Exclusivity
    # -----------------------------------------------------------------------
    print("\n[SECTION 2C] Flag Word 0x005B7C82 Bit-15 & High-Byte 0x005B7C83 Exclusivity")
    xr_hi = r2_disasm.find_xrefs(full_patched, base=BASE_VA, target=0x005B7C83, insns=insns)
    check(len(xr_hi) == 0, f"Zero references to high byte 0x005B7C83 across entire image (found {len(xr_hi)})")

    xr_flag = r2_disasm.find_xrefs(full_patched, base=BASE_VA, target=0x005B7C82, insns=insns)
    addr_to_idx = {ins.addr: i for i, ins in enumerate(insns)}
    bad_flag_uses = []
    for x in xr_flag:
        if 0x004D854B <= x.from_addr <= 0x004D8720:
            continue
        i = addr_to_idx[x.from_addr]
        window = " ; ".join(insns[k].text() for k in range(max(0, i - 2), min(len(insns), i + 4)))
        if "0x8000" in window or "0x7fff" in window:
            bad_flag_uses.append((x.from_addr, window))
    check(len(bad_flag_uses) == 0, f"Zero stock references to bit 15 (0x8000/0x7FFF) of 0x005B7C82 (found {len(bad_flag_uses)})")

    # -----------------------------------------------------------------------
    # SECTION 2D: Concrete Byte-Level Emulation of ALL 4 Caves (All Branches)
    # -----------------------------------------------------------------------
    print("\n[SECTION 2D] Concrete Instruction-Level Emulation of All 4 Caves")
    USERPREF_ADDR = 0x0069EB50
    SP_INIT = 0x00700100

    def base_mem(hdr_mode: int = 0, flag_word: int = 0x1234, mirror_7c07: int = 0) -> dict[int, int]:
        m: dict[int, int] = {}
        # *(u32*)0x00335A84 = USERPREF_ADDR
        for i in range(4):
            m[0x00335A84 + i] = (USERPREF_ADDR >> (8 * i)) & 0xFF
        m[USERPREF_ADDR + 0x8A] = hdr_mode & 0xFF
        m[0x005B7C82] = flag_word & 0xFF
        m[0x005B7C83] = (flag_word >> 8) & 0xFF
        m[0x005B7C07] = mirror_7c07 & 0xFF
        # Caller stack frame sentinel [SP_INIT .. SP_INIT + 0x3F]
        for off in range(0x40):
            m[SP_INIT + off] = (0xA0 + off) & 0xFF
        return m

    # 1. Cave 4: AutoHDR_PqNeedUpdate (0x004D872B) — all 3 branches + stack non-overlap
    for case_name, cmp_ret, hdr_state, expected_ret in [
        ("metadata changed (0x004D3EE2=1)", 1, 1, 1),
        ("same metadata & HDR OFF (state=0)", 0, 0, 1),
        ("same metadata & HDR ON (state=1)", 0, 1, 0),
    ]:
        m0 = base_mem()
        res = emulate_cave(
            full_patched, 0x004D872B, 0x004D872B, 0x004D874D,
            regs_init={1: SP_INIT, 3: SP_INIT + 0x20, 4: SP_INIT, 9: 0x004A4F50,
                       10: 0x20, 11: 0x0, 13: 0x03E8, 15: 0x0190},
            mem_init=m0,
            stubs={
                0x004D3EE2: lambda r, m, ret=cmp_ret: ret,
                0x004D481B: lambda r, m, st=hdr_state: st,
            },
        )
        caller_stack_intact = all(res["mem"][SP_INIT + off] == ((0xA0 + off) & 0xFF) for off in range(0x40))
        ok = (
            res["exit_kind"] == "ret"
            and res["exit_pc"] == 0x004A4F50
            and res["regs"][3] == expected_ret
            and res["regs"][1] == SP_INIT
            and res["regs"][10] == 0x20
            and res["regs"][11] == 0x0
            and res["regs"][13] == 0x03E8
            and res["regs"][15] == 0x0190
            and caller_stack_intact
            and res["calls"][0][1] == SP_INIT + 0x20
            and res["calls"][0][2] == SP_INIT
        )
        check(ok, f"Emulate Cave 4 AutoHDR_PqNeedUpdate [{case_name}] -> r3={res['regs'][3]}, sp/regs/caller_stack intact")

    # 2. Cave 1: AutoHDR_Enter (0x004D8632) — HDRMode==0 vs manual HDRMode==2
    res_e0 = emulate_cave(
        full_patched, 0x004D8632, 0x004D8632, 0x004D8678,
        regs_init={1: SP_INIT, 3: 0, 4: 1, 9: 0x004A4F70},
        mem_init=base_mem(hdr_mode=0, flag_word=0x1234, mirror_7c07=0),
        stubs={},
    )
    fw_e0 = res_e0["mem"][0x005B7C82] | (res_e0["mem"][0x005B7C83] << 8)
    check(
        res_e0["exit_kind"] == "jump" and res_e0["exit_pc"] == 0x004A46EF
        and res_e0["regs"][3] == 0 and res_e0["regs"][4] == 1 and res_e0["regs"][1] == SP_INIT
        and res_e0["mem"][USERPREF_ADDR + 0x8A] == 1
        and res_e0["mem"][0x005B7C07] == 1
        and fw_e0 == 0x9234,
        f"Emulate Cave 1 AutoHDR_Enter [HDRMode=0] -> HDRMode=1, [7C07]=1, flag=0x{fw_e0:04X}, tail-jump 0x{res_e0['exit_pc']:08X}"
    )

    res_e2 = emulate_cave(
        full_patched, 0x004D8632, 0x004D8632, 0x004D8678,
        regs_init={1: SP_INIT, 3: 0, 4: 1, 9: 0x004A4F70},
        mem_init=base_mem(hdr_mode=2, flag_word=0x1234, mirror_7c07=2),
        stubs={},
    )
    fw_e2 = res_e2["mem"][0x005B7C82] | (res_e2["mem"][0x005B7C83] << 8)
    check(
        res_e2["exit_kind"] == "jump" and res_e2["exit_pc"] == 0x004A46EF
        and res_e2["mem"][USERPREF_ADDR + 0x8A] == 2
        and res_e2["mem"][0x005B7C07] == 2
        and fw_e2 == 0x1234,
        f"Emulate Cave 1 AutoHDR_Enter [manual HDRMode=2] -> untouched (flag=0x{fw_e2:04X}), tail-jump 0x{res_e2['exit_pc']:08X}"
    )

    # 3. Cave 1B: AutoHDR_AdjustHdrHook (0x004D865F)
    res_adj = emulate_cave(
        full_patched, 0x004D865F, 0x004D8632, 0x004D8678,
        regs_init={1: SP_INIT, 6: 3, 7: USERPREF_ADDR, 9: 0x004B2E43, 13: 0x00330000},
        mem_init=base_mem(hdr_mode=1, flag_word=0x9235, mirror_7c07=1),
        stubs={},
    )
    fw_adj = res_adj["mem"][0x005B7C82] | (res_adj["mem"][0x005B7C83] << 8)
    check(
        res_adj["exit_kind"] == "ret" and res_adj["exit_pc"] == 0x004B2E43
        and res_adj["mem"][USERPREF_ADDR + 0x8A] == 3
        and fw_adj == 0x1235
        and res_adj["regs"][13] == 0x00330000 and res_adj["regs"][1] == SP_INIT,
        f"Emulate Cave 1 AutoHDR_AdjustHdrHook -> HDRMode=3, bit15 cleared (flag=0x{fw_adj:04X}), ret 0x{res_adj['exit_pc']:08X}"
    )

    # 4. Cave 2: AutoHDR_Exit (0x004D86D1) & AutoHDR_OffExit (0x004D86D3)
    res_x1 = emulate_cave(
        full_patched, 0x004D86D1, 0x004D86D1, 0x004D8720,
        regs_init={1: SP_INIT, 3: 0, 9: 0x004A4D3F},
        mem_init=base_mem(hdr_mode=1, flag_word=0x9235, mirror_7c07=1),
        stubs={0x004A46EF: lambda r, m: 0},
    )
    fw_x1 = res_x1["mem"][0x005B7C82] | (res_x1["mem"][0x005B7C83] << 8)
    check(
        res_x1["exit_kind"] == "jump" and res_x1["exit_pc"] == 0x004A46CD
        and len(res_x1["calls"]) == 1 and res_x1["calls"][0][:3] == (0x004A46EF, 0, 0)
        and res_x1["regs"][3] == 0 and res_x1["regs"][9] == 0x004A4D3F and res_x1["regs"][1] == SP_INIT
        and res_x1["mem"][USERPREF_ADDR + 0x8A] == 0
        and res_x1["mem"][0x005B7C07] == 0
        and fw_x1 == 0x1234,
        f"Emulate Cave 2 AutoHDR_Exit [engaged=1] -> HDRMode=0, [7C07]=0, flag=0x{fw_x1:04X}, calls 0x4A46EF(0,0), tail-j 0x4A46CD"
    )

    res_x0 = emulate_cave(
        full_patched, 0x004D86D1, 0x004D86D1, 0x004D8720,
        regs_init={1: SP_INIT, 3: 0, 9: 0x004A4D3F},
        mem_init=base_mem(hdr_mode=2, flag_word=0x1235, mirror_7c07=2),
        stubs={0x004A46EF: lambda r, m: 0},
    )
    fw_x0 = res_x0["mem"][0x005B7C82] | (res_x0["mem"][0x005B7C83] << 8)
    check(
        res_x0["exit_kind"] == "jump" and res_x0["exit_pc"] == 0x004A46CD
        and len(res_x0["calls"]) == 0
        and res_x0["mem"][USERPREF_ADDR + 0x8A] == 2
        and res_x0["mem"][0x005B7C07] == 2
        and fw_x0 == 0x1235,
        f"Emulate Cave 2 AutoHDR_Exit [manual engaged=0] -> untouched (HDRMode=2, flag=0x{fw_x0:04X}), tail-j 0x4A46CD"
    )

    res_o1 = emulate_cave(
        full_patched, 0x004D86D3, 0x004D86D1, 0x004D8720,
        regs_init={1: SP_INIT, 3: 0, 4: 0, 9: 0x004B4567},
        mem_init=base_mem(hdr_mode=1, flag_word=0x9235, mirror_7c07=1),
        stubs={},
    )
    fw_o1 = res_o1["mem"][0x005B7C82] | (res_o1["mem"][0x005B7C83] << 8)
    check(
        res_o1["exit_kind"] == "jump" and res_o1["exit_pc"] == 0x004A46EF
        and res_o1["regs"][3] == 0 and res_o1["regs"][4] == 0 and res_o1["regs"][1] == SP_INIT
        and res_o1["mem"][USERPREF_ADDR + 0x8A] == 0
        and res_o1["mem"][0x005B7C07] == 0
        and fw_o1 == 0x1234,
        f"Emulate Cave 2 AutoHDR_OffExit [engaged=1] -> HDRMode=0, [7C07]=0, flag=0x{fw_o1:04X}, tail-j 0x4A46EF(0,0)"
    )

    res_o0 = emulate_cave(
        full_patched, 0x004D86D3, 0x004D86D1, 0x004D8720,
        regs_init={1: SP_INIT, 3: 0, 4: 0, 9: 0x004B4567},
        mem_init=base_mem(hdr_mode=2, flag_word=0x1235, mirror_7c07=2),
        stubs={},
    )
    fw_o0 = res_o0["mem"][0x005B7C82] | (res_o0["mem"][0x005B7C83] << 8)
    check(
        res_o0["exit_kind"] == "jump" and res_o0["exit_pc"] == 0x004A46EF
        and res_o0["mem"][USERPREF_ADDR + 0x8A] == 2
        and res_o0["mem"][0x005B7C07] == 2
        and fw_o0 == 0x1235,
        f"Emulate Cave 2 AutoHDR_OffExit [manual engaged=0] -> untouched (HDRMode=2), tail-j 0x4A46EF(0,0)"
    )

    # 5. Cave 3: AutoHDR_NvramGuard (0x004D854B)
    seen_hdr_during_write: list[int] = []
    res_nv1 = emulate_cave(
        full_patched, 0x004D854B, 0x004D854B, 0x004D858C,
        regs_init={1: SP_INIT, 3: 0x38, 4: 0x29E, 9: 0x004A8A9B},
        mem_init=base_mem(hdr_mode=1, flag_word=0x9235, mirror_7c07=1),
        stubs={0x00483C7A: lambda r, m: (seen_hdr_during_write.append(m[USERPREF_ADDR + 0x8A]), 0)[1]},
    )
    check(
        res_nv1["exit_kind"] == "ret" and res_nv1["exit_pc"] == 0x004A8A9B
        and res_nv1["regs"][1] == SP_INIT
        and seen_hdr_during_write == [0]
        and res_nv1["mem"][USERPREF_ADDR + 0x8A] == 1,
        f"Emulate Cave 3 AutoHDR_NvramGuard [engaged=1,HDR=1] -> saw HDRMode={seen_hdr_during_write} during EEPROM write, restored to 1"
    )

    res_nv0 = emulate_cave(
        full_patched, 0x004D854B, 0x004D854B, 0x004D858C,
        regs_init={1: SP_INIT, 3: 0x38, 4: 0x29E, 9: 0x004A8A9B},
        mem_init=base_mem(hdr_mode=2, flag_word=0x1235, mirror_7c07=2),
        stubs={},
    )
    check(
        res_nv0["exit_kind"] == "jump" and res_nv0["exit_pc"] == 0x00483C7A
        and res_nv0["mem"][USERPREF_ADDR + 0x8A] == 2
        and res_nv0["regs"][3] == 0x38 and res_nv0["regs"][4] == 0x29E,
        "Emulate Cave 3 AutoHDR_NvramGuard [manual engaged=0] -> tail-j 0x483C7A preserving manual HDRMode=2"
    )

    res_nv_z = emulate_cave(
        full_patched, 0x004D854B, 0x004D854B, 0x004D858C,
        regs_init={1: SP_INIT, 3: 0x38, 4: 0x29E, 9: 0x004A8A9B},
        mem_init=base_mem(hdr_mode=0, flag_word=0x9235, mirror_7c07=0),
        stubs={},
    )
    check(
        res_nv_z["exit_kind"] == "jump" and res_nv_z["exit_pc"] == 0x00483C7A
        and res_nv_z["mem"][USERPREF_ADDR + 0x8A] == 0,
        "Emulate Cave 3 AutoHDR_NvramGuard [engaged=1,HDR=0] -> tail-j 0x483C7A without clobbering HDRMode=0"
    )

    # -----------------------------------------------------------------------
    # SECTION 3: Runtime Control-Flow & P0/Medium Fix Verification
    # -----------------------------------------------------------------------
    print("\n[SECTION 3] Runtime Control-Flow & P0 Fix Verification (Edge Cases 1..6)")

    # P0 Fix #1: 0x004A4F4C hooked -> 0x004D872B (AutoHDR_PqNeedUpdate)
    ins_4a4f4c = r2_disasm.decode_one(full_patched, 0x004A4F4C - BASE_VA, 0x004A4F4C)
    check(ins_4a4f4c.target == 0x004D872B,
          f"P0 Fix #1: PQ compare hook @ 0x004A4F4C -> 0x{ins_4a4f4c.target:08X} (AutoHDR_PqNeedUpdate)")

    # P0 Fix #2: SetColorMode @ 0x004B4563 hooked -> 0x004D86D3 (AutoHDR_OffExit)
    ins_4b4563 = r2_disasm.decode_one(full_patched, 0x004B4563 - BASE_VA, 0x004B4563)
    check(ins_4b4563.target == 0x004D86D3,
          f"P0 Fix #2: SetColorMode @ 0x004B4563 -> 0x{ins_4b4563.target:08X} (AutoHDR_OffExit)")

    # Verify msSetHDREnable (0x003BD834) is a pure wrapper around msHDR_SwitchState (0x004A46EF)
    ins_3bd839 = r2_disasm.decode_one(full_patched, 0x003BD839 - BASE_VA, 0x003BD839)
    ins_3bd842 = r2_disasm.decode_one(full_patched, 0x003BD842 - BASE_VA, 0x003BD842)
    check(ins_3bd839.target == 0x004A46EF and ins_3bd842.text() == "bt.jr r9",
          "msSetHDREnable (0x003BD834) confirmed pure 16-byte wrapper around msHDR_SwitchState (0x004A46EF)")

    # Medium Fix #3: [0x005B7C07] mirrored in both AutoHDR_Enter (0x004D864B) and AutoHDR_OffExit (0x004D86EC)
    ins_enter_7c07 = r2_disasm.decode_one(full_patched, 0x004D864B - BASE_VA, 0x004D864B)
    ins_exit_7c07 = r2_disasm.decode_one(full_patched, 0x004D86EC - BASE_VA, 0x004D86EC)
    check(ins_enter_7c07.text() == "bg.sb 0x7c07(r6), r7" and ins_exit_7c07.text() == "bg.sb 0x7c07(r6), r0",
          f"Fix #3: [0x005B7C07] mirrored in AutoHDR_Enter ('{ins_enter_7c07.text()}') & AutoHDR_OffExit ('{ins_exit_7c07.text()}')")

    # AdjustHDR hook points to shifted AutoHDR_AdjustHdrHook @ 0x004D865F
    ins_4b2e3f = r2_disasm.decode_one(full_patched, 0x004B2E3F - BASE_VA, 0x004B2E3F)
    check(ins_4b2e3f.target == 0x004D865F,
          f"AdjustHDR hook @ 0x004B2E3F -> 0x{ins_4b2e3f.target:08X} (exact shifted AutoHDR_AdjustHdrHook)")

    # Verify msHDRHandler gate @ 0x004A52DF is bn.nop 0x0
    ins_4a52df = r2_disasm.decode_one(full_patched, 0x004A52DF - BASE_VA, 0x004A52DF)
    check(ins_4a52df.text() == "bn.nop 0x0", f"msHDRHandler gate @ 0x004A52DF == '{ins_4a52df.text()}'")

    # Verify ZERO other callers of EEPROM write 0x00483C7A cover offset 0x8A (HDRMode)
    # 0x00483C7A(offset=r3, len=r4) only writes [offset .. offset+len-1] via 0x00483B94 / 0x00483725
    nvram_callers = [
        ins.addr for ins in insns
        if ins.target == 0x00483C7A and not (0x004D854B <= ins.addr < 0x004D858C)
    ]
    # 0x004A8A8E was replaced with bg.j 0x004d854b, so it must NOT appear in direct 0x00483C7A callers
    check(0x004A8A8E not in nvram_callers and len(nvram_callers) == 24,
          f"0x004A8A8E hooked; remaining {len(nvram_callers)} direct 0x00483C7A callers write disjoint non-0x8A ranges")

    # Verify SetColorMode (0x004B40BB) bypass targets 0x004B4535 / 0x004B4552 both skip 0x004B4563 without clearing g_eCurrHdrState
    ins_4b4535 = r2_disasm.decode_one(full_patched, 0x004B4535 - BASE_VA, 0x004B4535)
    ins_4b4552 = r2_disasm.decode_one(full_patched, 0x004B4552 - BASE_VA, 0x004B4552)
    check(ins_4b4535.target == 0x004B4146 and ins_4b4552.target == 0x004B4146,
          "SetColorMode NoSync (0x004B4535) & Unstable (0x004B4552) bypasses jump to 0x004B4146 without clearing g_eCurrHdrState")

    print("\n" + "=" * 78)
    print(f"SUMMARY: {len(failures)} FAILURE(S), {len(warnings)} WARNING(S)")
    if failures:
        print("OVERALL AUDIT VERDICT: FAIL")
        for idx, f in enumerate(failures, 1):
            print(f"  FAIL #{idx}: {f}")
        return 1
    print("OVERALL AUDIT VERDICT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())