#!/usr/bin/env python3
"""
Exhaustive Layout, Pointer, Repack & Option-1 Patch Verification Suite
for INNOCN 32M2V (MStar MST9U6, FW M001 20260226).

100% local read-only disk analysis. Never accesses hardware or modifies stock files.
"""
from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, "/tmp/opencode/32m2v-fw")
import r2_disasm as r2
import re_hdr_flow as rhf
import unpack_fw as ufw

FW_DIR = Path("/tmp/opencode/32m2v-fw")
STOCK_MERGE = FW_DIR / "stock_MERGE.bin"
STOCK_2E = FW_DIR / "stock_000000_2E0000.bin"
DECOMP_BIN = FW_DIR / "main_r2_full_decomp.bin"
OLD_TAIL_BIN = FW_DIR / "main_r2_tail.bin"


def check(cond: bool, msg: str) -> None:
    status = "PASS" if cond else "FAIL"
    print(f"  [{status}] {msg}")
    if not cond:
        raise AssertionError(f"Verification failed: {msg}")


def main() -> int:
    merge = STOCK_MERGE.read_bytes()
    full_2e = STOCK_2E.read_bytes()
    decomp = DECOMP_BIN.read_bytes()
    old_tail = OLD_TAIL_BIN.read_bytes()

    print("========================================================================")
    print("1. EXHAUSTIVE IMAGE LAYOUT & CHECKSUM AUDIT (stock_MERGE.bin)")
    print("========================================================================")
    check(len(merge) == 0x2DE864, f"stock_MERGE.bin size == 0x2DE864 ({len(merge):,} B)")
    check(len(full_2e) == 0x2E0000, f"stock_000000_2E0000.bin size == 0x2E0000 ({len(full_2e):,} B)")
    check(merge == full_2e[: len(merge)], "stock_MERGE.bin is exact prefix of stock_000000_2E0000.bin")
    check(set(full_2e[len(merge) :]) == {0xFF}, "Trailing 6,044 B after 0x2DE864 in 2E0000 dump are all 0xFF")

    # Chunk Header 0x010000..0x01007F
    hdr_raw = merge[0x10000:0x10080]
    nz_fields = [
        (off, struct.unpack_from("<I", hdr_raw, off)[0])
        for off in range(0, 0x80, 4)
        if struct.unpack_from("<I", hdr_raw, off)[0] != 0
    ]
    print("  Non-zero Chunk Header dwords (0x010000..0x01007F):")
    for off, val in nz_fields:
        print(f"    +0x{off:02X} (0x{0x10000 + off:06X}): 0x{val:08X}")
    check([off for off, _ in nz_fields] == [0x00, 0x04, 0x08, 0x0C, 0x14, 0x20, 0x24, 0x60],
          "Exact 8 non-zero Chunk Header dwords")

    hdr = ufw.parse_chunk_header(merge)
    rom_start, ram_start, ram_end, rom_end = hdr["rom_start"], hdr["ram_start"], hdr["ram_end"], hdr["rom_end"]
    check(rom_start == 0x00040080, "u32ROM_START == 0x00040080")
    check(ram_start == 0x00200000, "u32RAM_START == 0x00200000")
    check(ram_end == 0x0048BB42, "u32RAM_END   == 0x0048BB42")
    check(rom_end == 0x002CBBC2, "u32ROM_END   == 0x002CBBC2")
    check(ram_end - ram_start == rom_end - rom_start == 0x0028BB42, "AP_LEN == 0x0028BB42 (2,669,378 B)")
    check(hdr["merge_len"] == 0x002DE860, "u32MergeLen  == 0x002DE860")
    check(hdr["boot_size"] == 0x00010000, "u32BootSize  == 0x00010000")
    check(hdr["tag_60"] == 0x1A021A0E, "u32Timestamp (+0x60) == 0x1A021A0E (2026-02-26 14h)")

    # AP Prefix + ImgInfo (+0x1100..+0x1152)
    ap = merge[rom_start:rom_end]
    img_magic = struct.unpack_from("<I", ap, 0x1100)[0]
    mscomp_magic = ap[0x1147] | (ap[0x1148] << 8) | (ap[0x1149] << 16)
    comp_len_plus6 = struct.unpack_from("<I", ap, 0x114A)[0]
    uncomp_len = struct.unpack_from("<I", ap, 0x114E)[0]
    orig_tail_len = struct.unpack_from("<I", ap, comp_len_plus6 - 6)[0]
    ap_crc16_stored = struct.unpack_from(">H", ap, comp_len_plus6 - 2)[0]
    ap_crc16_calc = ufw.mstar_crc16(ap[:-2])

    check(img_magic == 0x55AA5678, "MS_IMG_INFO magic (+0x1100) == 0x55AA5678")
    check(mscomp_magic == 0x00DEADBE, "mscompress magic (+0x1147) == 0x00DEADBE")
    check(comp_len_plus6 == len(ap) == 0x0028BB42, "CompressedLenPlus6 (+0x114A) == len(AP) == 0x0028BB42")
    check(uncomp_len == 0x001B77D8, "UncompressedLen (+0x114E) == 0x001B77D8 (1,800,152 B)")
    check(orig_tail_len == len(decomp) == 0x001F8C08, "OriginalFileLength == 0x001F8C08 (2,067,464 B)")
    check(ufw.mstar_crc32(ap) == hdr["ap_crc32"] == 0x5DB76F65, "u32AP_CRC32 (+0x14) == 0x5DB76F65")
    print(f"  [INFO] AP trailing CRC16 @ 0x2CBBC0: stored=0x{ap_crc16_stored:04X}, mstar_crc16(AP[:-2])=0x{ap_crc16_calc:04X} (MISMATCH: sBoot never checks AP CRC16)")

    # Verify bit-exact decompression
    stock_deflate = ap[uncomp_len : comp_len_plus6 - 6]
    dobj = zlib.decompressobj(-15)
    inflated = dobj.decompress(stock_deflate) + dobj.flush()
    check(inflated == decomp and len(dobj.unused_data) == 0,
          f"Raw DEFLATE ({len(stock_deflate):,} B) inflates bit-exact to main_r2_full_decomp.bin ({len(decomp):,} B)")

    # BinInfo table @ AP +0x2000 (Flash 0x042080, DRAM 0x00202000)
    bin_magic = ap[0x2000:0x2004]
    bin_count = struct.unpack_from(">H", ap, 0x200C)[0]
    check(bin_magic == b"TEL\x09", "BinInfo magic @ AP+0x2000 == 'TEL\\x09' (0x54454C09)")
    check(bin_count == 3, f"BinInfo entry count @ AP+0x200C == {bin_count}")
    entries = [struct.unpack_from(">HIIB", ap, 0x200E + i * 11) for i in range(bin_count)]
    term_id = struct.unpack_from(">H", ap, 0x200E + bin_count * 11)[0]
    check(term_id == 0xF000, "BinInfo terminator == 0xF000")

    expected_entries = [
        (0x610B, 0x002CBBC8, 0x00010008, 0x00, 0x8EEA, "MST9U6_SECU"),
        (0xC00B, 0x002DBBD0, 0x00002C88, 0x00, 0x6139, "LDR6020"),
        (0xD000, 0x002DE858, 0x00000008, 0x00, 0xBBB7, "END_MAGIC_55AAABCD"),
    ]
    print("  BinInfo entries (AP +0x200E / Flash 0x04208E / DRAM 0x0020200E):")
    for idx, ((bid, faddr, flen, flag), (ebid, eaddr, elen, eflag, ecrc, ename)) in enumerate(zip(entries, expected_entries)):
        check((bid, faddr, flen, flag) == (ebid, eaddr, elen, eflag),
              f"Entry[{idx}] {ename}: BinID=0x{bid:04X}, Flash=0x{faddr:06X}, Len=0x{flen:X}, Flag={flag}")
        blob = merge[faddr : faddr + flen]
        crc_calc = ufw.mstar_crc16(blob[:-2])
        crc_stored = struct.unpack_from(">H", blob, flen - 2)[0]
        check(crc_calc == crc_stored == ecrc and ufw.mstar_crc16(blob) == 0,
              f"  {ename} CRC16 == 0x{ecrc:04X} (residue == 0x0000)")

    # Gap between ROM_END (0x2CBBC2) and SECU BinInfo start (0x2CBBC8)
    gap_ap_secu = merge[rom_end:0x2CBBC8]
    check(gap_ap_secu == b"\x00" * 6, "Gap 0x2CBBC2..0x2CBBC8 (6 B to 8-byte alignment) == all 0x00")
    check(merge[0x2CBBC8 + 0x100 : 0x2CBBC8 + 0x104] == b"\x50\x60\x01\xc0",
          "MST9U6_SECU R2 reset vector sits at 0x2CBBC8 + 0x100 = 0x2CBCC8 (NOT 0x2CBC00 + 0x100)")
    check(merge[0x2DE858:0x2DE860] == b"\x55\xaa\xab\xcd\x00\x00\xbb\xb7",
          "0x0000BBB7 SOLVED: BinID 0xD000 = 55 AA AB CD + 00 00 pad + mstar_crc16(55 AA AB CD 00 00) = 0xBBB7")
    check(ufw.mstar_crc32(merge[:-4]) == 0xD4EA1112 and ufw.mstar_crc32(merge) == 0,
          "Whole-image BDMA CRC32 (0..0x2DE860) == 0xD4EA1112, residue (0..0x2DE864) == 0x00000000")

    print("\n========================================================================")
    print("2. POINTER / REFERENCE AUDIT (stock_MERGE.bin & main_full)")
    print("========================================================================")
    main_full = ap[:uncomp_len] + decomp
    # Verify NO hardcoded pointers to 0x2CBBC8/0x2CBC00/0x2DBBD0/0x2DBBD4/0x2DE858 outside BinInfo table!
    for lbl, val in [
        ("SECU 0x2CBBC8", 0x002CBBC8),
        ("SECU 0x2CBC00", 0x002CBC00),
        ("LDR  0x2DBBD0", 0x002DBBD0),
        ("LDR  0x2DBBD4", 0x002DBBD4),
        ("END  0x2DE858", 0x002DE858),
    ]:
        hits_m = []
        for endian, fmt in (("LE", "<I"), ("BE", ">I")):
            pat = struct.pack(fmt, val)
            p = 0
            while (idx := merge.find(pat, p)) != -1:
                hits_m.append((endian, idx))
                p = idx + 1
        print(f"  {lbl}: stock_MERGE raw hits = {[(e, hex(o)) for e, o in hits_m]}")
        for e, o in hits_m:
            check(0x04208E <= o <= 0x0420AE, f"  {lbl} hit at 0x{o:06X} is inside BinInfo table")

    print("\n========================================================================")
    print("3. ROUND-TRIP DEFLATE SIZE SWEEP & IN-MEMORY FIXED-OFFSET REPACK TEST")
    print("========================================================================")
    print(f"  Stock DEFLATE: {len(stock_deflate):,} B (ROM_END=0x{rom_end:06X}, 6 B before SECU @ 0x2CBBC8)")
    for level in (6, 7, 8, 9):
        for ml in (7, 8, 9):
            c = zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=-15, memLevel=ml)
            comp = c.compress(decomp) + c.flush()
            rt = zlib.decompressobj(-15).decompress(comp)
            check(rt == decomp, f"zlib(level={level}, memLevel={ml}) bit-exact round-trip")
            new_rom_end = rom_start + uncomp_len + len(comp) + 6
            print(f"    level={level} memLevel={ml}: {len(comp):,} B (vs stock {len(comp)-len(stock_deflate):+d} B), "
                  f"new_ROM_END=0x{new_rom_end:06X}, headroom_to_0x2CBBC8={0x2CBBC8 - new_rom_end:+d} B")

    # Simulate SAFE fixed-offset repack with level=9, memLevel=7 (both unmodified and Option 1 patched)
    def safe_repack_in_memory(tail_plain: bytes, label: str) -> None:
        c = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=7)
        defl = c.compress(tail_plain) + c.flush()
        new_ap_len = uncomp_len + len(defl) + 6
        new_rom_end = rom_start + new_ap_len
        check(new_rom_end <= 0x2CBBC8,
              f"{label}: new_ROM_END 0x{new_rom_end:06X} <= 0x2CBBC8 (headroom={0x2CBBC8 - new_rom_end} B)")

        prefix = bytearray(ap[:uncomp_len])
        struct.pack_into("<I", prefix, 0x114A, new_ap_len)
        struct.pack_into("<I", prefix, 0x114E, uncomp_len)
        ap_body = bytes(prefix) + defl + struct.pack("<I", len(tail_plain))
        ap_new = ap_body + struct.pack(">H", ufw.mstar_crc16(ap_body))
        check(len(ap_new) == new_ap_len, f"{label}: AP len consistent")

        out = bytearray(merge)  # keeps sBoot, PM51, 0x20000..0x40080, SECU @ 0x2CBBC8, LDR @ 0x2DBBD0, 0xD000 @ 0x2DE858!
        out[rom_start:new_rom_end] = ap_new
        out[new_rom_end:0x2CBBC8] = b"\x00" * (0x2CBBC8 - new_rom_end)

        # Update Chunk Header
        struct.pack_into("<I", out, 0x10008, ram_start + new_ap_len)
        struct.pack_into("<I", out, 0x1000C, new_rom_end)
        struct.pack_into("<I", out, 0x10014, ufw.mstar_crc32(ap_new))
        # u32MergeLen (+0x20) stays 0x002DE860!
        new_crc32 = ufw.mstar_crc32(out[:-4])
        struct.pack_into(">I", out, 0x2DE860, new_crc32)

        # Verify ALL sBoot & Main R2 invariants on rebuilt image
        check(len(out) == len(merge) == 0x2DE864, f"{label}: total image size unchanged (0x2DE864)")
        check(ufw.mstar_crc32(out) == 0, f"{label}: BDMA CRC32 residue == 0x00000000")
        check(out[0x2CBBC8:0x2DE860] == merge[0x2CBBC8:0x2DE860],
              f"{label}: SECU + LDR6020 + 0xD000 100% bit-exact at original offsets")
        check(out[0x042080:0x0420C0] == merge[0x042080:0x0420C0],
              f"{label}: BinInfo table 100% unchanged")
        unp, uinfo = ufw.unpack_ap_blob(bytes(out[rom_start:new_rom_end]))
        check(unp[uncomp_len:] == tail_plain, f"{label}: sBoot-algorithm unpack matches payload bit-for-bit")
        check(uinfo["calc_crc16_ap"] == uinfo["stored_crc16"], f"{label}: repacked AP CRC16 self-consistent")

    safe_repack_in_memory(decomp, "Unmodified repack")

    print("\n========================================================================")
    print("4. OPTION 1 PATCH REVIEW AGAINST FULL DECOMPRESSED BINARY")
    print("========================================================================")
    patches, caves = rhf.build_option1_patches()
    DECOMP_BASE = ram_start + uncomp_len  # 0x003B77D8
    TAIL_BASE = 0x003DAB6F
    patched_decomp = bytearray(decomp)
    for name, va, new_bytes in patches:
        off_d = va - DECOMP_BASE
        off_t = va - TAIL_BASE
        check(decomp[off_d : off_d + len(new_bytes)] == old_tail[off_t : off_t + len(new_bytes)],
              f"{name} @ 0x{va:08X} ({len(new_bytes)} B): full_decomp == old_tail")
        patched_decomp[off_d : off_d + len(new_bytes)] = new_bytes

    safe_repack_in_memory(bytes(patched_decomp), "Option 1 patched repack")

    # Verify 0x003BD834 is literally a 14-byte thunk to 0x004A46EF
    insns_3bd834 = r2.disasm_bytes(main_full, base=ram_start, start=0x003BD834 - ram_start, length=0x10)
    check(len(insns_3bd834) >= 6 and insns_3bd834[2].target == 0x004A46EF and insns_3bd834[5].text() == "bt.jr r9",
          "0x003BD834 is a pure 14-byte thunk to 0x004A46EF (msHDR_SwitchState) -> Cave 1 call is redundant!")

    # Verify optional 0x004A4D3F..0x004A4D46 is LD_Set_GlobalGain(1, 0)
    insns_ld = r2.disasm_bytes(main_full, base=ram_start, start=0x004A4D3F - ram_start, length=8)
    check([i.text() for i in insns_ld] == ["bt.movi r3, 0x1", "bt.movi r4, 0x0", "bg.jal 0x0046acec"],
          "0x004A4D3F..0x004A4D46 == LD_Set_GlobalGain(1, 0) (clobbers non-zero SDR Local Dimming if un-NOP'd)")

    # Verify ZERO raw pointers to caves outside jump table 0x0059FA4C / 0x0059FA54 across ENTIRE main_full
    for cname, lo, hi, tbl_va in [
        ("Cave 1", 0x004D8632, 0x004D8680, 0x0059FA54),
        ("Cave 2", 0x004D86D1, 0x004D8720, 0x0059FA4C),
    ]:
        hits = []
        for va in range(lo, hi + 1):
            p = 0
            pat = struct.pack("<I", va)
            while (idx := main_full.find(pat, p)) != -1:
                hits.append(ram_start + idx)
                p = idx + 1
        check(hits == [tbl_va], f"{cname} (0x{lo:08X}..0x{hi:08X}) raw LE pointer hits == [0x{tbl_va:08X}] across entire 3.86 MiB main_full")

    # Verify bit 15 (0x8000) of 0x005B7C82 is unused across entire main_full
    insns_all = r2.disasm_bytes(main_full, base=ram_start, start=0, length=len(main_full),
                                annotate_strings=False, collapse_zeros=True)
    bit15_uses = []
    for i, ins in enumerate(insns_all):
        if ins.resolved_addr in (0x005B7C82, 0x005B7C83):
            ctx = " | ".join(insns_all[j].text() for j in range(i, min(len(insns_all), i + 5)))
            if "0x8000" in ctx or "0x7fff" in ctx or "srli" in ctx and "0xf" in ctx:
                bit15_uses.append((ins.addr, ctx))
    check(len(bit15_uses) == 0, "Bit 15 (0x8000) of g_Flags_5B7C82 (0x005B7C82) has ZERO uses in entire main_full")

    print("\nALL VERIFICATION CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())