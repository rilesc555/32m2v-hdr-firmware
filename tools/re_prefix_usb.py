#!/usr/bin/env python3
"""
Helper analysis tool for INNOCN 32M2V (MStar MST9U6) prefix HDR & USB/sBoot RE.
100% offline local disk analysis only.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys

FW_DIR = Path("/tmp/opencode/32m2v-fw")
sys.path.insert(0, str(FW_DIR))
import r2_disasm  # noqa: E402

DRAM_BASE = 0x00200000
UNCOMP_LEN = 0x001B77D8
DECOMP_BASE = DRAM_BASE + UNCOMP_LEN  # 0x003B77D8

KNOWN_SYMS: dict[int, str] = {
    0x003BD834: "msSetHDREnable",
    0x003BE44B: "IsHdrDetected",
    0x003CB33B: "func_003CB33B",
    0x0046CB9F: "LD_Set_LocalDimming_Enable",
    0x0047CD78: "ForceDelay1ms",
    0x00482039: "FlashWrite_00482039",
    0x004A499F: "msHDR_ProcessWindow",
    0x004A5226: "msHDRHandler",
    0x004A52C2: "App_ColorHandler",
    0x004A7453: "DrawOsdMenuItem_USBReboot",
    0x004B2E08: "AdjustHDR",
    0x004B40BB: "SetColorMode",
    0x004C34E9: "GetDualImageOffset",
    0x004C3A9A: "MW_UsbDownload_Start",
    0x004C3C44: "MW_UsbDownload_004C3C44",
    0x004C48B5: "MW_UsbDownload_Entry_004C48B5",
    0x004D3F8A: "HdrPacketNormalize_004D3F8A",
    0x004D481B: "IsHDRSignal",
    0x004D5467: "mapi_combo_GetPacket_wrapper1",
    0x004D5705: "mapi_combo_GetPacket",
}


def load_dram() -> bytes:
    merge = (FW_DIR / "stock_MERGE.bin").read_bytes()
    full_decomp = (FW_DIR / "main_r2_full_decomp.bin").read_bytes()
    rom_start = struct.unpack_from("<I", merge, 0x010000)[0]
    uncomp_len = struct.unpack_from("<I", merge, rom_start + 0x114E)[0]
    assert uncomp_len == UNCOMP_LEN
    return merge[rom_start : rom_start + uncomp_len] + full_decomp


def load_sboot() -> bytes:
    merge = (FW_DIR / "stock_MERGE.bin").read_bytes()
    return merge[:0x10000]


def disasm_range(
    data: bytes,
    base: int,
    start_va: int,
    length: int,
    strings: dict[int, str] | None = None,
    symbols: dict[int, str] | None = None,
    stop_at_ret: bool = False,
) -> str:
    if strings is None:
        strings = r2_disasm.extract_strings(data, base=base, min_len=4)
    off = start_va - base
    end_off = min(len(data), off + length)
    insns: list[r2_disasm.Insn] = []
    cur = off
    while cur < end_off:
        ins = r2_disasm.decode_one(data, cur, base + cur)
        if ins is None:
            break
        insns.append(ins)
        cur += ins.size
        if stop_at_ret and ins.is_return:
            break
    r2_disasm.annotate_insns(insns, symbols=symbols, strings=strings)
    lines = []
    for ins in insns:
        raw_hex = ins.raw.hex().ljust(8)
        txt = ins.text()
        cmt = f" ; {ins.comment}" if ins.comment else ""
        lines.append(f"  0x{ins.addr:08X}: {raw_hex}  {txt:<34s}{cmt}")
    return "\n".join(lines)


def find_calls_to(data: bytes, base: int, targets: set[int], scan_start: int | None = None, scan_end: int | None = None) -> dict[int, list[tuple[int, str]]]:
    """Fast scan for bn.jal / bg.jal / bn.j / bg.j instructions targeting `targets`."""
    res: dict[int, list[tuple[int, str]]] = {t: [] for t in targets}
    s_off = 0 if scan_start is None else max(0, scan_start - base)
    e_off = len(data) if scan_end is None else min(len(data), scan_end - base)
    # Linear decode isn't safe over data blocks, so we decode at every byte for exact jal/j opcodes,
    # or do a linear sweep over known code regions. Even better: check opcode prefixes for jal/j!
    # In AEON R2:
    #   bn.j / bn.jal: 24-bit, prefix 0x28..0x37? Let's verify via decode_one on every byte where target matches.
    # Actually let's first check which first bytes can be jump/call in r2_disasm._DISPATCH!
    jump_prefixes = set()
    for b0 in range(256):
        length, cands = r2_disasm._DISPATCH[b0]
        if any(f.mnemonic in ("j", "jal", "bf", "bnf", "beqi", "bnei", "bgtsi", "bgesi", "bltsi", "blesi", "bgtui", "bgeui", "bltui", "bleui", "beq", "bne", "bgts", "bges", "blts", "bles", "bgtu", "bgeu", "bltu", "bleu") for f in cands):
            jump_prefixes.add(b0)
    # Wait: only j / jal for direct calls/jumps
    call_prefixes = set()
    for b0 in range(256):
        length, cands = r2_disasm._DISPATCH[b0]
        if any(f.mnemonic in ("j", "jal") for f in cands):
            call_prefixes.add(b0)

    mv = memoryview(data)
    for off in range(s_off, e_off):
        if mv[off] in call_prefixes:
            ins = r2_disasm.decode_one(mv, off, base + off)
            if ins and ins.target in targets:
                res[ins.target].append((base + off, ins.text()))
    return res


def find_addr_refs(data: bytes, base: int, target_addrs: set[int], scan_start: int | None = None, scan_end: int | None = None) -> dict[int, list[tuple[int, str]]]:
    """Find movhi + ori/addi/load/store references to target_addrs by linear disassembly of code region."""
    res: dict[int, list[tuple[int, str]]] = {t: [] for t in target_addrs}
    s_off = 0 if scan_start is None else max(0, scan_start - base)
    e_off = len(data) if scan_end is None else min(len(data), scan_end - base)
    # Look for bg.movhi matching upper 16 bits (either hi or hi+1 for signed low 16 bits)
    hi_set = set()
    for t in target_addrs:
        hi = (t >> 16) & 0xFFFF
        lo = t & 0xFFFF
        hi_set.add(hi)
        if lo >= 0x8000:
            hi_set.add((hi + 1) & 0xFFFF)

    movhi_prefixes = set()
    for b0 in range(256):
        length, cands = r2_disasm._DISPATCH[b0]
        if any(f.mnemonic == "movhi" for f in cands):
            movhi_prefixes.add(b0)

    mv = memoryview(data)
    for off in range(s_off, e_off - 4):
        if mv[off] in movhi_prefixes:
            ins = r2_disasm.decode_one(mv, off, base + off)
            if ins and ins.mnemonic == "movhi":
                hi_val = None
                for k, v in ins.fields.items():
                    if k != "D":
                        hi_val = ((v >> 16) & 0xFFFF) if v > 0xFFFF else (v & 0xFFFF)
                        break
                if hi_val is not None and hi_val in hi_set:
                        # Disassemble next 8 instructions and annotate
                        sub = []
                        cur = off
                        for _ in range(8):
                            if cur >= e_off:
                                break
                            i2 = r2_disasm.decode_one(mv, cur, base + cur)
                            if not i2:
                                break
                            sub.append(i2)
                            cur += i2.size
                        r2_disasm.annotate_insns(sub)
                        for i2 in sub[1:]:
                            if i2.resolved_addr in target_addrs:
                                res[i2.resolved_addr].append((i2.addr, f"{ins.text()} ... {i2.text()}"))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["dis", "dis-sboot", "calls", "refs", "info"])
    ap.add_argument("--addr", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--len", type=lambda x: int(x, 0), default=0x200)
    ap.add_argument("--stop-ret", action="store_true")
    ap.add_argument("--sboot", action="store_true")
    args = ap.parse_args()

    if args.cmd == "dis":
        dram = load_dram()
        print(disasm_range(dram, DRAM_BASE, args.addr, args.len, symbols=KNOWN_SYMS, stop_at_ret=args.stop_ret))
    elif args.cmd == "dis-sboot":
        sb = load_sboot()
        print(disasm_range(sb, 0, args.addr, args.len, stop_at_ret=args.stop_ret))
    elif args.cmd == "calls":
        data = load_sboot() if args.sboot else load_dram()
        base = 0 if args.sboot else DRAM_BASE
        hits = find_calls_to(data, base, {args.addr})
        for addr, txt in hits[args.addr]:
            print(f"  0x{addr:08X}: {txt}")
    elif args.cmd == "refs":
        data = load_sboot() if args.sboot else load_dram()
        base = 0 if args.sboot else DRAM_BASE
        hits = find_addr_refs(data, base, {args.addr})
        for addr, txt in hits[args.addr]:
            print(f"  0x{addr:08X}: {txt}")
    elif args.cmd == "info":
        dram = load_dram()
        print(f"DRAM loaded: 0x{DRAM_BASE:08X}..0x{DRAM_BASE+len(dram):08X} ({len(dram)} B)")

if __name__ == "__main__":
    main()