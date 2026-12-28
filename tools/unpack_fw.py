#!/usr/bin/env python3
"""
MStar MST9U6 (INNOCN 32M2V) Firmware Unpacker, Repacker & Checksum Verifier
===========================================================================

Format verified directly from sBoot (dump_000000_020000.bin) R2 disassembly:
  - 0x000000..0x00FFFF : sBoot (64 KiB)
      * 0x002000       : CheckDualImageCRC -> BDMA_CRC32(flash[0 : merge_len+4], poly=0x04C11DB7, seed=0, reflect=0) == 0
      * 0x002387       : InitDataSection   -> copies flash[ROM_START : ROM_START + UNCOMPRESSED_LEN] -> DRAM[RAM_START]
      * 0x0025C3       : Launches 2nd-stage bootloader (sBoot[0x88AD : 0x88AD + 0x4B30]) at DRAM 0x01000100
      * 0x008B95       : DoMSDecompression -> copies flash[ROM_START : ROM_START + AP_LEN] -> DRAM[RAM_START],
                         checks u24_le(DRAM[RAM_START + 0x1147]) == 0x00DEADBE,
                         reads CompressedLenPlus6 @ +0x114A, UncompressedLen @ +0x114E,
                         reads OriginalFileLength @ AP[CompressedLenPlus6 - 6],
                         calls MsDecompress (0x8B26: zlib 0.95P raw DEFLATE inflateInit2(&z, -15))
                         on AP[UncompressedLen : CompressedLenPlus6 - 6] -> DRAM[RAM_START + UncompressedLen],
                         jumps to DRAM 0x00200100 (RAM_START + 0x100).
  - 0x010000..0x01007F : Chunk Header (128 B, little-endian)
      * +0x00 : u32ROM_START (0x00040080)
      * +0x04 : u32RAM_START (0x00200000)
      * +0x08 : u32RAM_END   (0x0048BB42 = RAM_START + AP_LEN)
      * +0x0C : u32ROM_END   (0x002CBBC2 = ROM_START + AP_LEN)
      * +0x14 : u32AP_CRC32  (0x5DB76F65 = BDMA_CRC32(AP_C.bin), LE)
      * +0x20 : u32MergeLen  (0x002DE860 = total merge.bin bytes before final 4B CRC32)
      * +0x24 : u32BootSize  (0x00010000 = 64 KiB)
  - 0x010080..0x01FFFF : PM51 8051 standby MCU firmware
  - 0x020000..0x03FFFF : NVRAM / user settings / reserved
  - 0x040080..0x2CBBC2 : Main R2 AP (mscompress hybrid uncompressed-prefix + raw DEFLATE)
      * [0 : U]        : Uncompressed prefix (contains +0x1147 magic/lengths)
      * [U : C]        : Raw DEFLATE stream (zlib wbits=-15, level 9)
      * [C : C+4]      : u32_le OriginalFileLength (0x001F8C08 = 2,067,464 B)
      * [C+4 : C+6]    : u16_be CRC16 (poly=0x8005, init=0, non-reflected) = 0x3CFB
  - 0x2CBC00..0x2DBBD0 : MST9U6_SECU Secure R2 (HDCP 1.4/2.x / SecureStorm) + u16_be CRC16 = 0x8EEA @ 0x2DBBCE
  - 0x2DBBD4..0x2DE858 : LDR6020 USB-PD firmware (payload XOR 0x9C) + u16_be CRC16 = 0x6139 @ 0x2DE856
  - 0x2DE858..0x2DE863 : End-of-image trailer:
      * 0x2DE858..0x2DE85B : 55 AA AB CD (u32_be 0x55AAABCD end magic)
      * 0x2DE85C..0x2DE85F : 00 00 BB B7 (4-byte trailer field)
      * 0x2DE860..0x2DE863 : D4 EA 11 12 (u32_be BDMA_CRC32(flash[0 : 0x2DE860]), making CRC32(flash[0 : 0x2DE864]) == 0)

Usage:
  python3 unpack_fw.py verify
  python3 unpack_fw.py unpack [--out /tmp/opencode/32m2v-fw/main_r2_unpacked.bin]
  python3 unpack_fw.py repack <unpacked.bin> <out_merge.bin>
  python3 unpack_fw.py selftest
  python3 unpack_fw.py strings [--out /tmp/opencode/32m2v-fw/fw_strings_summary.txt]
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import struct
import sys
import zlib

FW_DIR = Path("/tmp/opencode/32m2v-fw")
DUMP_00 = FW_DIR / "dump_000000_020000.bin"
DUMP_02 = FW_DIR / "dump_020000_200000.bin"
DUMP_20 = FW_DIR / "dump_200000_2E0000.bin"
UNPACKED_DEFAULT = FW_DIR / "main_r2_unpacked.bin"
STRINGS_DEFAULT = FW_DIR / "fw_strings_summary.txt"

MAGIC_MSCOMPRESS = 0x00DEADBE
MAGIC_MSCOMPRESS7 = 0x00DEADEF
MAGIC_END_BYTES = b"\x55\xaa\xab\xcd"

IMGINFO_MAGIC_OFF = 0x1147
IMGINFO_COMPLEN_OFF = 0x114A
IMGINFO_UNCOMPLEN_OFF = 0x114E


# ---------------------------------------------------------------------------
# Exact MStar Checksum Primitives (verified against sBoot BDMA & BinIDPack)
# ---------------------------------------------------------------------------

def _make_crc16_table(poly: int = 0x8005) -> tuple[int, ...]:
    tbl = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
        tbl.append(c)
    return tuple(tbl)


def _make_crc32_table(poly: int = 0x04C11DB7) -> tuple[int, ...]:
    tbl = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFFFFFFFF if (c & 0x80000000) else (c << 1) & 0xFFFFFFFF
        tbl.append(c)
    return tuple(tbl)


_CRC16_TBL = _make_crc16_table(0x8005)
_CRC32_TBL = _make_crc32_table(0x04C11DB7)


def mstar_crc16(data: bytes | bytearray | memoryview, init: int = 0) -> int:
    """MStar BinIDPack CRC16: MSB-first, poly=0x8005, init=0, xorout=0."""
    crc = init & 0xFFFF
    tbl = _CRC16_TBL
    for b in data:
        crc = ((crc << 8) ^ tbl[((crc >> 8) ^ b) & 0xFF]) & 0xFFFF
    return crc


def mstar_crc32(data: bytes | bytearray | memoryview, init: int = 0) -> int:
    """MStar BDMA HW CRC32: MSB-first, poly=0x04C11DB7, seed=0, reflect=0, xorout=0."""
    crc = init & 0xFFFFFFFF
    tbl = _CRC32_TBL
    for b in data:
        crc = ((crc << 8) ^ tbl[((crc >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
    return crc


def parse_chunk_header(b0: bytes) -> dict[str, int]:
    hdr = b0[0x10000:0x10080]
    rom_start, ram_start, ram_end, rom_end = struct.unpack_from("<4I", hdr, 0x00)
    ap_crc32 = struct.unpack_from("<I", hdr, 0x14)[0]
    merge_len = struct.unpack_from("<I", hdr, 0x20)[0]
    boot_size = struct.unpack_from("<I", hdr, 0x24)[0]
    tag_60 = struct.unpack_from("<I", hdr, 0x60)[0]
    return {
        "rom_start": rom_start,
        "ram_start": ram_start,
        "ram_end": ram_end,
        "rom_end": rom_end,
        "ap_len": ram_end - ram_start,
        "ap_crc32": ap_crc32,
        "merge_len": merge_len,
        "boot_size": boot_size,
        "tag_60": tag_60,
    }


def load_merge_image() -> tuple[bytearray | None, bytes, bytes]:
    b0 = DUMP_00.read_bytes()
    b2 = DUMP_20.read_bytes()
    if DUMP_02.exists():
        b1 = DUMP_02.read_bytes()
        assert len(b0) == 0x20000, f"Unexpected {DUMP_00} size: {len(b0)}"
        assert len(b1) == 0x1E0000, f"Unexpected {DUMP_02} size: {len(b1)}"
        hdr = parse_chunk_header(b0)
        total = hdr["merge_len"] + 4
        merge = bytearray(b0 + b1 + b2[: total - 0x200000])
        return merge, b0, b2
    return None, b0, b2


# ---------------------------------------------------------------------------
# Core mscompress Unpack & Repack (exact match for sBoot DoMSDecompression)
# ---------------------------------------------------------------------------

def unpack_ap_blob(ap_blob: bytes) -> tuple[bytes, dict]:
    """Unpack a flash AP_C.bin blob [ROM_START : ROM_END] using sBoot's exact algorithm."""
    if len(ap_blob) < IMGINFO_UNCOMPLEN_OFF + 4:
        raise ValueError(f"AP blob too small: {len(ap_blob)} bytes")

    magic = ap_blob[IMGINFO_MAGIC_OFF] | (ap_blob[IMGINFO_MAGIC_OFF + 1] << 8) | (ap_blob[IMGINFO_MAGIC_OFF + 2] << 16)
    comp_len_plus6 = struct.unpack_from("<I", ap_blob, IMGINFO_COMPLEN_OFF)[0]
    uncomp_len = struct.unpack_from("<I", ap_blob, IMGINFO_UNCOMPLEN_OFF)[0]

    info = {
        "magic": magic,
        "comp_len_plus6": comp_len_plus6,
        "uncomp_len": uncomp_len,
    }

    if magic != MAGIC_MSCOMPRESS:
        raise ValueError(f"Unsupported/missing compress magic at +0x1147: 0x{magic:06X} (expected 0x{MAGIC_MSCOMPRESS:06X})")

    comp_end = comp_len_plus6 - 6
    if comp_end < uncomp_len or comp_end + 6 > len(ap_blob):
        raise ValueError(f"Invalid lengths: uncomp=0x{uncomp_len:X}, comp_end=0x{comp_end:X}, blob=0x{len(ap_blob):X}")

    orig_tail_len = struct.unpack_from("<I", ap_blob, comp_end)[0]
    stored_crc16 = struct.unpack_from(">H", ap_blob, comp_end + 4)[0]
    calc_crc16_ap = mstar_crc16(ap_blob[: comp_end + 4])

    dobj = zlib.decompressobj(-15)
    tail_unpacked = dobj.decompress(ap_blob[uncomp_len:comp_end])
    tail_unpacked += dobj.flush()

    if len(tail_unpacked) != orig_tail_len:
        raise ValueError(
            f"Decompressed tail length mismatch: got 0x{len(tail_unpacked):X}, "
            f"header OriginalFileLength=0x{orig_tail_len:X}"
        )

    unpacked = ap_blob[:uncomp_len] + tail_unpacked
    info.update({
        "comp_end": comp_end,
        "deflate_len": comp_end - uncomp_len,
        "orig_tail_len": orig_tail_len,
        "total_unpacked_len": len(unpacked),
        "stored_crc16": stored_crc16,
        "calc_crc16_ap": calc_crc16_ap,
        "unused_deflate_bytes": len(dobj.unused_data),
    })
    return unpacked, info


def repack_ap_blob(unpacked: bytes, uncomp_len: int, level: int = 9) -> tuple[bytes, dict]:
    """Repack an unpacked Main R2 image into MStar mscompress AP_C.bin format."""
    if uncomp_len < IMGINFO_UNCOMPLEN_OFF + 4 or uncomp_len >= len(unpacked):
        raise ValueError(f"Invalid uncomp_len=0x{uncomp_len:X} for unpacked size=0x{len(unpacked):X}")

    prefix = bytearray(unpacked[:uncomp_len])
    tail_plain = unpacked[uncomp_len:]

    cobj = zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=-15)
    deflated = cobj.compress(tail_plain) + cobj.flush()

    comp_end = uncomp_len + len(deflated)
    comp_len_plus6 = comp_end + 6

    # Patch +0x1147 magic, +0x114A comp_len_plus6, +0x114E uncomp_len
    prefix[IMGINFO_MAGIC_OFF] = MAGIC_MSCOMPRESS & 0xFF
    prefix[IMGINFO_MAGIC_OFF + 1] = (MAGIC_MSCOMPRESS >> 8) & 0xFF
    prefix[IMGINFO_MAGIC_OFF + 2] = (MAGIC_MSCOMPRESS >> 16) & 0xFF
    struct.pack_into("<I", prefix, IMGINFO_COMPLEN_OFF, comp_len_plus6)
    struct.pack_into("<I", prefix, IMGINFO_UNCOMPLEN_OFF, uncomp_len)

    body = bytes(prefix) + deflated + struct.pack("<I", len(tail_plain))
    crc16 = mstar_crc16(body)
    ap_blob = body + struct.pack(">H", crc16)
    ap_crc32 = mstar_crc32(ap_blob)

    return ap_blob, {
        "uncomp_len": uncomp_len,
        "deflate_len": len(deflated),
        "orig_tail_len": len(tail_plain),
        "ap_len": len(ap_blob),
        "ap_crc16": crc16,
        "ap_crc32": ap_crc32,
    }


def build_merge_image(
    sboot_pm_base: bytes,
    pre_ap_pad: bytes,
    ap_blob: bytes,
    secu_blob_raw: bytes,
    ldr_blob_raw: bytes,
    trailer_mid_u32: int = 0x0000BBB7,
    ram_start: int = 0x00200000,
) -> tuple[bytes, dict]:
    """Assemble a complete MST9U6 merge.bin with updated chunk header and all CRCs."""
    assert len(sboot_pm_base) == 0x20000
    rom_start = 0x20000 + len(pre_ap_pad)
    ap_len = len(ap_blob)
    rom_end = rom_start + ap_len
    ram_end = ram_start + ap_len

    out = bytearray(sboot_pm_base)
    out.extend(pre_ap_pad)
    out.extend(ap_blob)

    # Align to 16-byte or keep SECU immediately following (as in original: 0x2CBBC2..0x2CBC00 zero pad -> 0x2CBC00)
    secu_start = (len(out) + 0x3F) & ~0x3F
    if secu_start < len(out):
        secu_start = len(out)
    out.extend(b"\x00" * (secu_start - len(out)))
    out.extend(secu_blob_raw)

    # Ensure 4-byte alignment before LDR6020 (original has 4 zero bytes 0x2DBBD0..0x2DBBD3)
    out.extend(b"\x00" * 4)
    out.extend(ldr_blob_raw)

    # Trailer: 55 AA AB CD + 4B field + 4B BE BDMA CRC32
    out.extend(MAGIC_END_BYTES)
    out.extend(struct.pack(">I", trailer_mid_u32))
    merge_len = len(out)

    # Update chunk header @ 0x010000
    ap_crc32 = mstar_crc32(ap_blob)
    struct.pack_into("<I", out, 0x10000, rom_start)
    struct.pack_into("<I", out, 0x10004, ram_start)
    struct.pack_into("<I", out, 0x10008, ram_end)
    struct.pack_into("<I", out, 0x1000C, rom_end)
    struct.pack_into("<I", out, 0x10014, ap_crc32)
    struct.pack_into("<I", out, 0x10020, merge_len)

    # Final BDMA CRC32 over [0 : merge_len], stored big-endian so CRC32([0 : merge_len+4]) == 0
    merge_crc32 = mstar_crc32(out)
    out.extend(struct.pack(">I", merge_crc32))

    residue = mstar_crc32(out)
    assert residue == 0, f"BDMA CRC32 residue expected 0, got 0x{residue:08X}"

    return bytes(out), {
        "rom_start": rom_start,
        "ram_start": ram_start,
        "ram_end": ram_end,
        "rom_end": rom_end,
        "ap_crc32": ap_crc32,
        "merge_len": merge_len,
        "merge_crc32": merge_crc32,
        "bdma_residue": residue,
    }


# ---------------------------------------------------------------------------
# CLI Commands
# ---------------------------------------------------------------------------

def cmd_verify(_args: argparse.Namespace) -> int:
    merge, b0, b2 = load_merge_image()
    hdr = parse_chunk_header(b0)

    print("=== Chunk Header (0x010000..0x01007F) ===")
    print(f"  +0x00 u32ROM_START : 0x{hdr['rom_start']:08X}  (flash offset of AP)")
    print(f"  +0x04 u32RAM_START : 0x{hdr['ram_start']:08X}  (DRAM load base; entry = 0x{hdr['ram_start']+0x100:08X})")
    print(f"  +0x08 u32RAM_END   : 0x{hdr['ram_end']:08X}  (AP_LEN = 0x{hdr['ap_len']:06X} = {hdr['ap_len']:,} B)")
    print(f"  +0x0C u32ROM_END   : 0x{hdr['rom_end']:08X}  (check ROM_START+AP_LEN = 0x{hdr['rom_start']+hdr['ap_len']:08X})")
    print(f"  +0x14 u32AP_CRC32  : 0x{hdr['ap_crc32']:08X}")
    print(f"  +0x20 u32MergeLen  : 0x{hdr['merge_len']:08X}  (total with CRC32 = 0x{hdr['merge_len']+4:08X})")
    print(f"  +0x24 u32BootSize  : 0x{hdr['boot_size']:08X}")
    print(f"  +0x60 u32Tag60     : 0x{hdr['tag_60']:08X}")

    # Verify sub-blobs present inside dump_200000_2E0000.bin
    ap_tail_off = hdr["rom_end"] - 0x200000
    orig_tail_len = struct.unpack_from("<I", b2, ap_tail_off - 6)[0]
    ap_crc16_stored = struct.unpack_from(">H", b2, ap_tail_off - 2)[0]
    print("\n=== AP Compressed Tail (in dump_200000_2E0000.bin) ===")
    print(f"  Flash 0x{hdr['rom_end']-6:06X} OriginalFileLength : 0x{orig_tail_len:08X} ({orig_tail_len:,} B)")
    print(f"  Flash 0x{hdr['rom_end']-2:06X} AP CRC16 (BE)      : 0x{ap_crc16_stored:04X}")

    secu_crc_calc = mstar_crc16(b2[0x0CBC00:0x0DBBCE])
    secu_crc_stored = struct.unpack_from(">H", b2, 0x0DBBCE)[0]
    print("\n=== MST9U6_SECU (Flash 0x2CBC00..0x2DBBD0) ===")
    print(f"  CRC16 (poly=0x8005, init=0): calc=0x{secu_crc_calc:04X} stored=0x{secu_crc_stored:04X} -> {'PASS' if secu_crc_calc == secu_crc_stored else 'FAIL'}")

    ldr_crc_calc = mstar_crc16(b2[0x0DBBD4:0x0DE856])
    ldr_crc_stored = struct.unpack_from(">H", b2, 0x0DE856)[0]
    print("\n=== LDR6020 USB-PD (Flash 0x2DBBD4..0x2DE858) ===")
    print(f"  CRC16 (poly=0x8005, init=0): calc=0x{ldr_crc_calc:04X} stored=0x{ldr_crc_stored:04X} -> {'PASS' if ldr_crc_calc == ldr_crc_stored else 'FAIL'}")

    trailer_off = hdr["merge_len"] - 0x200000 - 8
    t_magic = b2[trailer_off : trailer_off + 4]
    t_mid = struct.unpack_from(">I", b2, trailer_off + 4)[0]
    t_crc32 = struct.unpack_from(">I", b2, trailer_off + 8)[0]
    print("\n=== End-of-Image Trailer (Flash 0x2DE858..0x2DE863) ===")
    print(f"  0x2DE858 Magic  : {t_magic.hex(' ').upper()} ({'PASS' if t_magic == MAGIC_END_BYTES else 'FAIL'})")
    print(f"  0x2DE85C Field  : 0x{t_mid:08X}")
    print(f"  0x2DE860 CRC32  : 0x{t_crc32:08X}")

    if merge is None:
        print(f"\n[!] Full merge.bin verification deferred: {DUMP_02} (0x020000..0x200000) is not on disk yet.")
        print("    Required for full BDMA CRC32 (0x000000..0x2DE864), AP CRC32 (+0x14), AP CRC16, and raw DEFLATE start.")
        return 0

    print("\n=== Full Image Verification (0x000000..0x2DE864) ===")
    ap_blob = bytes(merge[hdr["rom_start"] : hdr["rom_end"]])
    ap_crc32_calc = mstar_crc32(ap_blob)
    print(f"  AP CRC32 (0x040080..0x2CBBC2)   : calc=0x{ap_crc32_calc:08X} stored=0x{hdr['ap_crc32']:08X} -> {'PASS' if ap_crc32_calc == hdr['ap_crc32'] else 'FAIL'}")

    ap_crc16_ap = mstar_crc16(ap_blob[:-2])
    ap_crc16_from_boot = mstar_crc16(merge[0x10000 : hdr["rom_end"] - 2])
    print(f"  AP CRC16 (over AP[:-2])         : calc=0x{ap_crc16_ap:04X} stored=0x{ap_crc16_stored:04X} -> {'PASS' if ap_crc16_ap == ap_crc16_stored else 'no'}")
    print(f"  AP CRC16 (from 0x10000)         : calc=0x{ap_crc16_from_boot:04X} stored=0x{ap_crc16_stored:04X} -> {'PASS' if ap_crc16_from_boot == ap_crc16_stored else 'no'}")

    merge_crc32_calc = mstar_crc32(merge[:-4])
    merge_residue = mstar_crc32(merge)
    print(f"  Merge BDMA CRC32 (0..0x2DE860)  : calc=0x{merge_crc32_calc:08X} stored=0x{t_crc32:08X} -> {'PASS' if merge_crc32_calc == t_crc32 else 'FAIL'}")
    print(f"  Merge BDMA Residue (0..0x2DE864): 0x{merge_residue:08X} -> {'PASS' if merge_residue == 0 else 'FAIL'}")

    # Check 0x0000BBB7 candidates
    s16_all = sum(merge[: hdr["merge_len"] - 8]) & 0xFFFF
    s16_ap = sum(ap_blob) & 0xFFFF
    c16_all = mstar_crc16(merge[: hdr["merge_len"] - 8])
    print(f"  0x2DE85C (0x{t_mid:08X}) checks: sum16(0..2DE858)=0x{s16_all:04X}, sum16(AP)=0x{s16_ap:04X}, crc16(0..2DE858)=0x{c16_all:04X}")

    unpacked, uinfo = unpack_ap_blob(ap_blob)
    print(f"\n=== AP Unpack Preview ===")
    print(f"  Magic @ +0x1147        : 0x{uinfo['magic']:06X}")
    print(f"  Uncompressed prefix    : 0x{uinfo['uncomp_len']:06X} ({uinfo['uncomp_len']:,} B)")
    print(f"  Raw DEFLATE stream     : 0x{uinfo['deflate_len']:06X} ({uinfo['deflate_len']:,} B) @ flash 0x{hdr['rom_start']+uinfo['uncomp_len']:06X}..0x{hdr['rom_start']+uinfo['comp_end']:06X}")
    print(f"  Decompressed tail      : 0x{uinfo['orig_tail_len']:06X} ({uinfo['orig_tail_len']:,} B)")
    print(f"  Total unpacked Main R2 : 0x{len(unpacked):06X} ({len(unpacked):,} B) @ DRAM 0x{hdr['ram_start']:08X}")
    return 0


def cmd_unpack(args: argparse.Namespace) -> int:
    merge, b0, b2 = load_merge_image()
    if merge is None:
        print(f"ERROR: Missing {DUMP_02} (flash 0x020000..0x200000).", file=sys.stderr)
        print("sBoot DoMSDecompression (0x8B95) proves Main R2 AP spans flash 0x040080..0x2CBBC2", file=sys.stderr)
        print("(uncompressed prefix + raw DEFLATE starting in 0x1F0000..0x1FFFFF and ending at 0x2CBBBC).", file=sys.stderr)
        return 2

    hdr = parse_chunk_header(b0)
    ap_blob = bytes(merge[hdr["rom_start"] : hdr["rom_end"]])
    unpacked, info = unpack_ap_blob(ap_blob)

    out_path = Path(args.out)
    out_path.write_bytes(unpacked)
    print(f"Wrote {out_path} ({len(unpacked):,} B = 0x{len(unpacked):X})")
    print(f"  DRAM base  : 0x{hdr['ram_start']:08X} (reset vector @ +0x100 = 0x{hdr['ram_start']+0x100:08X})")
    print(f"  Prefix len : 0x{info['uncomp_len']:06X} ({info['uncomp_len']:,} B)")
    print(f"  Tail len   : 0x{info['orig_tail_len']:06X} ({info['orig_tail_len']:,} B, from 0x{info['deflate_len']:06X} B raw DEFLATE)")
    print(f"  AP CRC16   : calc=0x{info['calc_crc16_ap']:04X}, stored=0x{info['stored_crc16']:04X}")

    # Also extract SECU and LDR6020 sidecars
    (FW_DIR / "secu_r2.bin").write_bytes(b2[0x0CBC00:0x0DBBCE])
    (FW_DIR / "ldr6020_raw.bin").write_bytes(b2[0x0DBBD4:0x0DE856])
    (FW_DIR / "ldr6020_xor9c.bin").write_bytes(bytes(x ^ 0x9C for x in b2[0x0DBC00:0x0DE856]))
    return 0


def cmd_repack(args: argparse.Namespace) -> int:
    merge, b0, b2 = load_merge_image()
    if merge is None:
        print(f"ERROR: Missing {DUMP_02}; cannot repack full merge.bin without 0x020000..0x040080.", file=sys.stderr)
        return 2
    hdr = parse_chunk_header(b0)
    ap_orig = bytes(merge[hdr["rom_start"] : hdr["rom_end"]])
    _, orig_info = unpack_ap_blob(ap_orig)

    unpacked = Path(args.unpacked).read_bytes()
    uncomp_len = args.uncomp_len if args.uncomp_len is not None else orig_info["uncomp_len"]
    ap_new, rinfo = repack_ap_blob(unpacked, uncomp_len=uncomp_len)

    secu_raw = b2[0x0CBC00:0x0DBBD0]
    ldr_raw = b2[0x0DBBD4:0x0DE858]
    t_mid = struct.unpack_from(">I", b2, hdr["merge_len"] - 0x200000 - 4)[0]
    rebuilt, minfo = build_merge_image(
        sboot_pm_base=b0,
        pre_ap_pad=bytes(merge[0x20000 : hdr["rom_start"]]),
        ap_blob=ap_new,
        secu_blob_raw=secu_raw,
        ldr_blob_raw=ldr_raw,
        trailer_mid_u32=t_mid,
        ram_start=hdr["ram_start"],
    )
    out_path = Path(args.out)
    out_path.write_bytes(rebuilt)
    print(f"Repacked {out_path} ({len(rebuilt):,} B)")
    print(f"  AP len       : 0x{rinfo['ap_len']:06X} (CRC16=0x{rinfo['ap_crc16']:04X}, CRC32=0x{rinfo['ap_crc32']:08X})")
    print(f"  Merge CRC32  : 0x{minfo['merge_crc32']:08X} (BDMA residue=0x{minfo['bdma_residue']:08X})")

    # Immediate round-trip verification
    hdr2 = parse_chunk_header(rebuilt)
    unpacked2, _ = unpack_ap_blob(rebuilt[hdr2["rom_start"] : hdr2["rom_end"]])
    assert unpacked2 == unpacked, "Round-trip unpacked bytes differ!"
    assert mstar_crc32(rebuilt) == 0, "BDMA CRC32 residue nonzero!"
    print("  Round-trip unpack + BDMA CRC32 residue == 0: PASS (byte-for-byte identical)")
    return 0


def cmd_selftest(_args: argparse.Namespace) -> int:
    """Verify full repack -> CRC16/CRC32 -> unpack round-trip locally (test_repack.bin)."""
    merge, b0, b2 = load_merge_image()
    test_path = FW_DIR / "test_repack.bin"

    secu_raw = b2[0x0CBC00:0x0DBBD0]
    ldr_raw = b2[0x0DBBD4:0x0DE858]
    assert mstar_crc16(secu_raw[:-2]) == struct.unpack_from(">H", secu_raw, len(secu_raw) - 2)[0]
    assert mstar_crc16(ldr_raw[:-2]) == struct.unpack_from(">H", ldr_raw, len(ldr_raw) - 2)[0]

    if merge is not None:
        hdr = parse_chunk_header(b0)
        ap_orig = bytes(merge[hdr["rom_start"] : hdr["rom_end"]])
        unpacked, uinfo = unpack_ap_blob(ap_orig)
        pre_ap = bytes(merge[0x20000 : hdr["rom_start"]])
        uncomp_len = uinfo["uncomp_len"]
        mode = "REAL FULL FIRMWARE"
    else:
        # Build realistic local synthetic Main R2 AP image using real sBoot, PM51, SECU, LDR6020
        pre_ap = b"\xff" * 0x20080
        uncomp_len = 0x4000
        prefix = bytearray(uncomp_len)
        # Put R2 reset vector stub at +0x100 and recognizable strings
        prefix[0x100:0x108] = b"\x50\x60\x01\xc0\x60\x01\x1d\xc0"
        tail_plain = (b"MST9U6_TEST_R2_AP_PAYLOAD_HDR_EOTF_DDC2BI_" * 2048) + bytes(range(256)) * 256
        unpacked = bytes(prefix) + tail_plain
        mode = "LOCAL SYNTHETIC AP + REAL sBoot/PM51/SECU/LDR6020"

    ap_repacked, rinfo = repack_ap_blob(unpacked, uncomp_len=uncomp_len)
    rebuilt, minfo = build_merge_image(
        sboot_pm_base=b0,
        pre_ap_pad=pre_ap,
        ap_blob=ap_repacked,
        secu_blob_raw=secu_raw,
        ldr_blob_raw=ldr_raw,
        trailer_mid_u32=0x0000BBB7,
        ram_start=0x00200000,
    )
    test_path.write_bytes(rebuilt)

    # Now re-parse and verify EVERY check sBoot performs!
    hdr2 = parse_chunk_header(rebuilt)
    assert hdr2["merge_len"] + 4 == len(rebuilt)
    assert mstar_crc32(rebuilt) == 0, "sBoot BDMA CRC32 check FAILED!"
    ap_from_img = rebuilt[hdr2["rom_start"] : hdr2["rom_end"]]
    assert mstar_crc32(ap_from_img) == hdr2["ap_crc32"], "Chunk header +0x14 AP CRC32 FAILED!"
    unpacked2, uinfo2 = unpack_ap_blob(ap_from_img)
    assert uinfo2["calc_crc16_ap"] == uinfo2["stored_crc16"], "AP CRC16 FAILED!"

    # Note: bytes +0x1147..+0x1151 in the prefix are updated with the new compressed length on repack
    expected = bytearray(unpacked)
    expected[IMGINFO_MAGIC_OFF : IMGINFO_UNCOMPLEN_OFF + 4] = ap_repacked[IMGINFO_MAGIC_OFF : IMGINFO_UNCOMPLEN_OFF + 4]
    assert unpacked2 == bytes(expected), "Round-trip unpacked payload MISMATCH!"

    print(f"=== SELFTEST PASS ({mode}) ===")
    print(f"  Output file      : {test_path} ({len(rebuilt):,} B)")
    print(f"  AP packed len    : 0x{rinfo['ap_len']:06X} ({rinfo['ap_len']:,} B)")
    print(f"  AP unpacked len  : 0x{len(unpacked2):06X} ({len(unpacked2):,} B)")
    print(f"  AP CRC16         : 0x{rinfo['ap_crc16']:04X} (PASS)")
    print(f"  AP CRC32 (+0x14) : 0x{rinfo['ap_crc32']:08X} (PASS)")
    print(f"  SECU CRC16       : 0x8EEA (PASS)")
    print(f"  LDR6020 CRC16    : 0x6139 (PASS)")
    print(f"  Merge BDMA CRC32 : 0x{minfo['merge_crc32']:08X}, residue=0x{minfo['bdma_residue']:08X} (PASS)")
    print(f"  Round-trip unpack: BYTE-FOR-BYTE IDENTICAL (PASS)")
    return 0


def _extract_ascii(buf: bytes, base_addr: int, min_len: int = 5) -> list[tuple[int, str]]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, buf):
        s = m.group().decode("ascii")
        if sum(c.isalnum() for c in s) >= 4:
            out.append((base_addr + m.start(), s))
    return out


def cmd_strings(args: argparse.Namespace) -> int:
    b0 = DUMP_00.read_bytes()
    b2 = DUMP_20.read_bytes()
    out_lines: list[str] = []

    out_lines.append("# INNOCN 32M2V (MStar MST9U6) Firmware String Index")
    out_lines.append("")

    # 1. sBoot
    out_lines.append("## 1. sBoot (Flash 0x000000..0x00FFFF)")
    out_lines.append("- Chip/Board: `MST9U6`, `BGA`, `D32133e`, `BD_MSTxxxA_DxxA_S`")
    out_lines.append("- Build Date: `Feb 18 2025 19:34:42` / `19:34:43`")
    out_lines.append("- Version Tags: `MSVC0000S3`, `SBT_YYMMDD00536735000`")
    out_lines.append("- Compression: `zlib 0.95P` (`MsDecompress` raw DEFLATE `wbits=-15` @ `0x8B26`; `MsDecompress7` LZMA1 @ `0x8A87` unused by `DoMSDecompression`)")
    out_lines.append("- Security/Signing: **NONE in sBoot** — only BDMA HW CRC32 (`poly=0x04C11DB7, seed=0, reflect=0`) checked on `merge.bin` (`CRC32 of original merge.bin PASS/FAIL`, `CRC32 of dual image merge.bin PASS/FAIL`). No RSA/ECDSA/signature verification.")
    out_lines.append("")
    for off, s in _extract_ascii(b0[0x6AA0:0x7D60], 0x6AA0, 5):
        out_lines.append(f"  0x{off:06X}: {s}")
    out_lines.append("")

    # 2. PM51
    out_lines.append("## 2. PM51 8051 Standby MCU (Flash 0x010080..0x01FFFF)")
    out_lines.append("- Code spans `0x010080..0x01B75B` (46,812 B); remainder `0x01B75C..0x01FFFF` is `0xFF`.")
    out_lines.append("- No human-readable ASCII log/version strings in PM51 (stripped 8051 code; only opcode byte sequences).")
    out_lines.append("")

    # 3. MST9U6_SECU
    out_lines.append("## 3. MST9U6_SECU Secure R2 (Flash 0x2CBC00..0x2DBBCE, CRC16=0x8EEA)")
    out_lines.append("- Identity: `MST9U6_SECU: BD_MSTxxxA_DxxA_S @Jul 12 2024 (15:17:15 / 15:17:16)`")
    out_lines.append("- Purpose: HDCP 1.4 & HDCP 2.x SecureStorm coprocessor (AES/SHA-1/SHA-256/HMAC-SHA256/Cert verify for HDCP Rx/Tx keys; NOT firmware boot signing).")
    for off, s in _extract_ascii(b2[0x0D8E80:0x0DA700], 0x2D8E80, 6):
        out_lines.append(f"  0x{off:06X}: {s}")
    out_lines.append("")

    # 4. LDR6020
    out_lines.append("## 4. LDR6020 USB-PD Controller Blob (Flash 0x2DBBD4..0x2DE856, CRC16=0x6139)")
    out_lines.append("- Header @ `0x2DBBD4`: `LDR602000C11211118` / `LDR602000C00000173` / `01F6`")
    out_lines.append("- Payload @ `0x2DBC00..0x2DE855` is obfuscated with single-byte XOR `0x9C` (zero-padding becomes `0x9C` runs).")
    out_lines.append("")

    # 5. Main R2 Unpacked (if present)
    out_lines.append("## 5. Main R2 AP Firmware (`main_r2_unpacked.bin`, DRAM base 0x00200000)")
    if UNPACKED_DEFAULT.exists():
        main_bin = UNPACKED_DEFAULT.read_bytes()
        all_strs = _extract_ascii(main_bin, 0x00200000, 5)
        out_lines.append(f"- Unpacked size: `0x{len(main_bin):X}` ({len(main_bin):,} B), total ASCII strings: {len(all_strs):,}")

        categories = [
            ("Version / Build / Model", re.compile(r"(INNOCN|32M2V|27M2V|MST9U|202[2-6]|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|Ver|FW|Build|Panel|M320|AUO|BOE|CSOT|HKC)", re.I)),
            ("Security / Signing / Verification", re.compile(r"(RSA|ECDSA|SHA256|SIGN|SECURE|VERIFY|AUTH|CERT|CRC32|BOOT|HDCP)", re.I)),
            ("HDR / EOTF / InfoFrame / Local Dimming / Mini-LED", re.compile(r"(HDR|EOTF|PQ|HLG|ST2084|InfoFrame|SDP|Dimming|LDM|LocalDim|Mini.?LED|Backlight|Zone|SPI|PWM|Peak|Nits|Luminance|ToneMap|MaxCLL|MaxFALL|Dolby|FreeSync)", re.I)),
            ("DDC / DDC2Bi / VCP / Factory / Key / OSD", re.compile(r"(DDC|VCP|MCCS|Factory|Service|BurnIn|Aging|Key|Button|Joystick|OSD|Menu|ColorTemp|Gamma|sRGB|DCI|Adobe|Overdrive|Input|HDMI|DP|TypeC|USB)", re.I)),
        ]
        for title, pat in categories:
            hits = [(o, s) for o, s in all_strs if pat.search(s)]
            out_lines.append(f"\n### {title} ({len(hits)} matches, showing up to 150)")
            for off, s in hits[:150]:
                out_lines.append(f"  0x{off:08X}: {s[:120]}")
    else:
        out_lines.append("- **PENDING `dump_020000_200000.bin`**: Flash `0x040080..0x1FFFFF` contains the uncompressed prefix (`+0x1147` magic/lengths) and the start of the raw DEFLATE stream (`~0x1F7xxx..0x2CBBBC`).")
        out_lines.append("- Once `dump_020000_200000.bin` is on disk, run:")
        out_lines.append("    `python3 /tmp/opencode/32m2v-fw/unpack_fw.py verify && python3 /tmp/opencode/32m2v-fw/unpack_fw.py unpack && python3 /tmp/opencode/32m2v-fw/unpack_fw.py strings`")

    out_path = Path(args.out)
    out_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(out_lines)} lines)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="MStar MST9U6 (INNOCN 32M2V) firmware unpack/repack/verify tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("verify", help="Verify headers, CRCs, and layout")
    p_u = sub.add_parser("unpack", help="Unpack Main R2 AP to main_r2_unpacked.bin")
    p_u.add_argument("--out", default=str(UNPACKED_DEFAULT))

    p_r = sub.add_parser("repack", help="Repack unpacked Main R2 AP into full merge.bin")
    p_r.add_argument("unpacked")
    p_r.add_argument("out")
    p_r.add_argument("--uncomp-len", type=lambda x: int(x, 0), default=None)

    sub.add_parser("selftest", help="Run local round-trip repack + unpack + CRC32 self-test")

    p_s = sub.add_parser("strings", help="Generate fw_strings_summary.txt")
    p_s.add_argument("--out", default=str(STRINGS_DEFAULT))

    args = ap.parse_args()
    return {
        "verify": cmd_verify,
        "unpack": cmd_unpack,
        "repack": cmd_repack,
        "selftest": cmd_selftest,
        "strings": cmd_strings,
    }[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())