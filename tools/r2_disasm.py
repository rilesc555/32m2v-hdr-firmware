#!/usr/bin/env python3
"""
MStar R2 / AEON R2 (aeonR2) Disassembler & XRef Analyzer
=========================================================

Supports the MST9U6 / MStar AEON R2 variable-length 16/24/32-bit ISA:
  - Instruction fetch: Big-endian byte stream, 1-byte alignment, NO delay slots.
    * 0x00..0x7F -> 24-bit `bn.*` instructions
    * 0x80..0x9F -> 16-bit `bt.*` instructions
    * 0xA0..0xFF -> 32-bit `bg.*` / `mv.*` instructions
  - Data memory: Little-endian (32-bit address space).
  - Full 508-form MStar GNU Binutils opcode table (core ALU, loads/stores,
    branches/jumps, movhi/ori/addi, SPR ops, cache ops, stack frames
    entri/reti/rtnei, bitfields, float, DSP/MAC, and vector mv.*).
  - Automatic 32-bit address resolution (movhi + ori/addi and load/store EA),
    SPR register naming, ASCII string annotation, MMIO/RIU tagging, and xref
    search for Phase 3 firmware analysis.

CLI examples:
  python3 r2_disasm.py peek_000000.bin --base 0x0 --start 0x100 --len 0x500
  python3 r2_disasm.py fw.bin --base 0x0 --xref 0xa0201f40
  python3 r2_disasm.py fw.bin --base 0x0 --xref-range 0xa0200000:0xa020ffff
  python3 r2_disasm.py fw.bin --base 0x0 --find-str "HDR"
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Iterable, Sequence
import zlib

# Compressed MStar AEON R2 508-form opcode table (from GNU Binutils aeon-opc).
_VENDOR_FORMS_ZLIB_B64 = (
    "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"
    "VIWZcX8GNMOfqHmaJfxnWLMND5r/+D9nkDkx"
)

# Reserved bits ignored by MStar objdump on specific forms.
_IGNORED_RESERVED_BITS: dict[str, int] = {
    "bg.btb": 0x02000000,
    "bg.amul16cn_lwq": 0x03000000,
    "bg.amac16cn_lwq": 0x03000000,
    "bg.amsb16cn_lwq": 0x03000000,
}

# OpenRISC 1000 / MStar AEON R2 Special-Purpose Register names.
SPR_NAMES: dict[int, str] = {
    0x0000: "VR",
    0x0001: "UPR",
    0x0002: "CPUCFGR",
    0x0003: "DMMUCFGR",
    0x0004: "IMMUCFGR",
    0x0005: "DCCFGR",
    0x0006: "ICCFGR",
    0x0007: "DCFGR",
    0x0008: "PCCFGR",
    0x0009: "VR2",
    0x000A: "AVR",
    0x000B: "EVBAR",
    0x000C: "AECR",
    0x000D: "AESR",
    0x0010: "NPC",
    0x0011: "SR",
    0x0012: "PPC",
    0x0014: "FPCSR",
    # Exception PC / Effective Address / Status registers (groups 0x20..0x4f)
    **{0x0020 + i: f"EPCR{i}" for i in range(16)},
    **{0x0030 + i: f"EEAR{i}" for i in range(16)},
    **{0x0040 + i: f"ESR{i}" for i in range(16)},
    # Group 5: MAC / MStar AEON R2 64/96-bit MAC & DSP SPRs
    0x2801: "MACLO",
    0x2802: "MACHI",
    0x2803: "MACHI2",
    0x280D: "AMAC_CTRL",
    0x2827: "CRC_POLY",
    # Group 6: Debug Unit
    0x3010: "DMR1",
    0x3011: "DMR2",
    0x3014: "DSR",
    0x3015: "DRR",
    # Group 9: PIC
    0x4800: "PICMR",
    0x4802: "PICSR",
    # Group 10: Tick Timer
    0x5000: "TTMR",
    0x5001: "TTCR",
}

# Field decoding rules:
#   branch PC-relative signed fields (1-byte granularity)
_BRANCH_SIGNED_FIELDS = frozenset({"T", "`", "~", "s", ";", "'", "/"})
#   branch PC-relative unsigned fields (bg.loop, bg.loopi, bg.btb)
_BRANCH_UNSIGNED_FIELDS = frozenset({"&", "P"})
#   signed scaled memory displacement fields: char -> shift
_SIGNED_SHIFT_FIELDS: dict[str, int] = {
    "_": 1,   # 7-bit signed * 2 (bn.lhs/lhz/sh)
    ":": 2,   # 6-bit signed * 4 (bn.lwz/sw)
    "X": 1,   # 15-bit signed * 2 (bg.lhs/lhz/sh)
    "W": 2,   # 14-bit signed * 4 (bg.lwz/sw)
    "R": 2,   # 11-bit signed * 4 (bg.ldww*)
    "*": 4,   # 12-bit signed * 16 (mv.ldv/sdv)
    "^": 2,   # 12-bit signed * 4 (mv.ldw/sdw)
}
#   unsigned scaled fields: char -> shift
_UNSIGNED_SHIFT_FIELDS: dict[str, int] = {
    "K": 2,   # 6-bit unsigned * 4 (bn.mlwz/msw)
}
#   signed unscaled immediate / byte offset fields
_SIGNED_IMM_FIELDS = frozenset({"z", "!", "=", "I", "L", "%", "O", "Y"})

_MEM_OP_RE = re.compile(r"^(.+)\(r([A-Z?])\)$")

_LOAD_MNEMONICS = frozenset({"lbz", "lbs", "lhz", "lhs", "lwz", "mlwz", "ldww", "ldwwx", "ldww2", "ldww2x", "pclwz"})
_STORE_MNEMONICS = frozenset({"sb", "sh", "sw", "msw"})
_COND_BRANCH_MNEMONICS = frozenset({
    "bf", "bnf",
    "beq", "bne", "bles", "bleu", "bgts", "bgtu",
    "beqi", "bnei", "blesi", "bleui", "bgtsi", "bgtui",
})
_STACK_FRAME_MNEMONICS = frozenset({"entri", "reti", "rtnei", "creti", "cnreti"})


def _sign_extend(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val ^ sign) - sign


def _fmt_signed(val: int) -> str:
    if val < 0:
        return f"-0x{-val:x}"
    return f"0x{val:x}"


@dataclass(frozen=True)
class _Form:
    name: str
    mnemonic: str
    operands_fmt: str
    length: int
    mask: int
    value: int
    fields: tuple[tuple[str, tuple[int, ...]], ...]

    @classmethod
    def compile(cls, name: str, operands_fmt: str, bits: str) -> "_Form":
        mask = 0
        value = 0
        fmap: dict[str, list[int]] = {}
        nbits = len(bits)
        for pos, ch in enumerate(bits):
            place = nbits - pos - 1
            if ch in "01-":
                mask |= 1 << place
                if ch == "1":
                    value |= 1 << place
            else:
                fmap.setdefault(ch, []).append(place)
        mask &= ~_IGNORED_RESERVED_BITS.get(name, 0)
        mnemonic = name.split(".", 1)[1] if "." in name else name
        fields = tuple((k, tuple(v)) for k, v in fmap.items())
        return cls(name, mnemonic, operands_fmt, nbits // 8, mask, value, fields)

    def extract_fields(self, word: int) -> dict[str, tuple[int, int]]:
        """Return {field_char: (decoded_value, bit_width)}."""
        out: dict[str, tuple[int, int]] = {}
        for ch, places in self.fields:
            raw = 0
            for p in places:
                raw = (raw << 1) | ((word >> p) & 1)
            width = len(places)
            if ch in _BRANCH_SIGNED_FIELDS or ch in _SIGNED_IMM_FIELDS:
                val = _sign_extend(raw, width)
            elif ch in _SIGNED_SHIFT_FIELDS:
                shift = _SIGNED_SHIFT_FIELDS[ch]
                val = _sign_extend(raw << shift, width + shift)
            elif ch in _UNSIGNED_SHIFT_FIELDS:
                val = raw << _UNSIGNED_SHIFT_FIELDS[ch]
            else:
                val = raw
            out[ch] = (val, width)
        return out


def _build_dispatch() -> tuple[tuple[int, tuple[_Form, ...]], ...]:
    raw_json = zlib.decompress(base64.b64decode(_VENDOR_FORMS_ZLIB_B64)).decode("utf-8")
    forms = [_Form.compile(row[0], row[1], row[2]) for row in json.loads(raw_json)]
    forms.sort(key=lambda f: f.mask.bit_count(), reverse=True)
    table: list[tuple[int, tuple[_Form, ...]]] = []
    for prefix in range(256):
        cands: list[_Form] = []
        length = 0
        for form in forms:
            shift = 8 * (form.length - 1)
            if (prefix & (form.mask >> shift)) == (form.value >> shift):
                length = form.length
                cands.append(form)
        table.append((length, tuple(cands)))
    return tuple(table)


_DISPATCH = _build_dispatch()


@dataclass
class Insn:
    """Decoded MStar AEON R2 instruction."""
    addr: int
    raw: bytes
    name: str
    mnemonic: str
    operands_str: str
    fields: dict[str, int] = field(default_factory=dict)
    target: int | None = None
    is_branch: bool = False
    is_call: bool = False
    is_return: bool = False
    is_uncond_jump: bool = False
    resolved_addr: int | None = None
    resolved_kind: str | None = None
    comment: str = ""

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def is_unknown(self) -> bool:
        return self.name == ".byte"

    def text(self, with_prefix: bool = True) -> str:
        mnem = self.name if with_prefix else self.mnemonic
        return f"{mnem} {self.operands_str}" if self.operands_str else mnem


@dataclass(frozen=True)
class XRef:
    """Cross-reference from code to an address (data, string, MMIO, or code)."""
    from_addr: int
    to_addr: int
    kind: str  # "const", "load", "store", "call", "jump", "branch"
    insn_text: str


def insn_length(first_byte: int) -> int:
    """Return expected AEON R2 instruction length (2, 3, or 4) or 0 if invalid prefix."""
    return _DISPATCH[first_byte][0]


def decode_one(data: bytes | bytearray | memoryview, offset: int = 0, pc: int = 0) -> Insn | None:
    """Decode a single AEON R2 instruction at `data[offset:]` with virtual address `pc`."""
    if offset < 0 or offset >= len(data):
        return None
    b0 = data[offset]
    length, cands = _DISPATCH[b0]
    if not length or offset + length > len(data):
        raw = bytes(data[offset:offset + 1])
        return Insn(addr=pc, raw=raw, name=".byte", mnemonic=".byte", operands_str=f"0x{b0:02x}")

    raw = bytes(data[offset:offset + length])
    word = int.from_bytes(raw, "big")
    form = next((f for f in cands if (word & f.mask) == f.value), None)
    if form is None:
        return Insn(addr=pc, raw=raw, name=".byte", mnemonic=".byte", operands_str=f"0x{b0:02x}")

    extracted = form.extract_fields(word)
    fvals = {k: v for k, (v, _) in extracted.items()}

    target: int | None = None
    op_parts: list[str] = []
    if form.operands_fmt:
        for tok in form.operands_fmt.split(","):
            m = _MEM_OP_RE.match(tok)
            if m:
                disp_ch, base_ch = m.group(1), m.group(2)
                disp = fvals[disp_ch]
                base = fvals[base_ch]
                op_parts.append(f"{_fmt_signed(disp)}(r{base})")
            elif len(tok) == 2 and tok[0] in ("r", "v", "a", "q") and tok[1] in fvals:
                prefix_map = {"r": "r", "v": "v", "a": "ac", "q": "q"}
                op_parts.append(f"{prefix_map[tok[0]]}{fvals[tok[1]]}")
            elif len(tok) == 1 and tok in fvals:
                ch = tok
                val = fvals[ch]
                if ch in _BRANCH_SIGNED_FIELDS or ch in _BRANCH_UNSIGNED_FIELDS:
                    t = (pc + val) & 0xFFFFFFFF
                    if target is None:
                        target = t
                    op_parts.append(f"0x{t:08x}")
                elif ch in _SIGNED_IMM_FIELDS:
                    op_parts.append(_fmt_signed(val))
                else:
                    op_parts.append(f"0x{val:x}")
            else:
                op_parts.append(tok)

    mnem = form.mnemonic
    is_call = mnem in ("jal", "jalr")
    is_uncond_jump = mnem in ("j", "jr")
    is_branch = mnem in _COND_BRANCH_MNEMONICS
    is_return = (
        mnem in ("rfe", "return", "reti", "creti", "cnreti")
        or (form.name == "bt.jr" and fvals.get("A") == 9)
    )

    comment = ""
    if form.name == "bt.jr" and fvals.get("A") == 9:
        comment = "ret"
    elif mnem in _STACK_FRAME_MNEMONICS:
        cnt = fvals.get("F", 0)
        locs = fvals.get("V", 0)
        frame_bytes = 4 * (cnt + locs)
        if mnem == "entri":
            regs_desc = f"r9..r{8 + cnt}" if cnt > 1 else ("r9" if cnt == 1 else "none")
            comment = f"sp -= 0x{frame_bytes:x}, save {regs_desc}"
        else:
            regs_desc = f"r9..r{8 + cnt}" if cnt > 1 else ("r9" if cnt == 1 else "none")
            ret_desc = " + ret" if mnem in ("reti", "creti", "cnreti") else ""
            comment = f"restore {regs_desc}, sp += 0x{frame_bytes:x}{ret_desc}"

    return Insn(
        addr=pc,
        raw=raw,
        name=form.name,
        mnemonic=mnem,
        operands_str=", ".join(op_parts),
        fields=fvals,
        target=target,
        is_branch=is_branch,
        is_call=is_call,
        is_return=is_return,
        is_uncond_jump=is_uncond_jump,
        comment=comment,
    )


def extract_strings(
    data: bytes | bytearray | memoryview,
    base: int = 0,
    min_len: int = 4,
    max_len: int = 256,
) -> dict[int, str]:
    """Scan binary for NUL-terminated printable ASCII strings, returning {va: string}."""
    strings: dict[int, str] = {}
    n = len(data)
    i = 0
    while i < n:
        b = data[i]
        if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D):
            j = i
            while j < n and (0x20 <= data[j] <= 0x7E or data[j] in (0x09, 0x0A, 0x0D)):
                j += 1
            if j < n and data[j] == 0 and (j - i) >= min_len:
                s = bytes(data[i:min(j, i + max_len)]).decode("ascii", errors="replace")
                strings[(base + i) & 0xFFFFFFFF] = s
            i = j + 1
        else:
            i += 1
    return strings


def _classify_addr(
    addr: int,
    symbols: dict[int, str] | None = None,
    strings: dict[int, str] | None = None,
) -> str:
    parts: list[str] = []
    if symbols and addr in symbols:
        parts.append(symbols[addr])
    if strings and addr in strings:
        s = strings[addr].replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
        if len(s) > 48:
            s = s[:45] + "..."
        parts.append(f'"{s}"')
    if 0xA0000000 <= addr <= 0xA0FFFFFF:
        # MStar RIU/QMEM/MMIO window (e.g. 0xa020xxxx = RIU / R2 reg space)
        parts.append("MMIO/RIU")
    elif 0xBF000000 <= addr <= 0xBFFFFFFF:
        parts.append("MMIO/RIU")
    return " ".join(parts)


def _spr_label(spr_num: int) -> str:
    name = SPR_NAMES.get(spr_num)
    if name:
        return f"SPR 0x{spr_num:x} ({name})"
    return f"SPR 0x{spr_num:x}"


def annotate_insns(
    insns: list[Insn],
    symbols: dict[int, str] | None = None,
    strings: dict[int, str] | None = None,
) -> list[Insn]:
    """
    Single-pass basic-block constant & address propagation.

    Resolves:
      - movhi + ori / movhi + addi paired 32-bit addresses (symbols, strings, MMIO)
      - load/store effective addresses offset(rA) when rA is known
      - mfspr / mtspr / mfspr1 / mtspr1 SPR register names (including dynamic rA)
      - branch/call target symbol names
    """
    branch_targets = {ins.target for ins in insns if ins.target is not None}

    regs: dict[int, int] = {0: 0}
    from_movhi: set[int] = set()

    def clear_state() -> None:
        regs.clear()
        regs[0] = 0
        from_movhi.clear()

    def set_reg(r: int, val: int, hi_only: bool = False) -> None:
        if r == 0:
            return
        regs[r] = val & 0xFFFFFFFF
        if hi_only:
            from_movhi.add(r)
        else:
            from_movhi.discard(r)

    def clobber(r: int) -> None:
        if r == 0:
            return
        regs.pop(r, None)
        from_movhi.discard(r)

    def add_note(ins: Insn, note: str) -> None:
        if not note:
            return
        ins.comment = f"{ins.comment}; {note}" if ins.comment else note

    for ins in insns:
        if ins.addr in branch_targets:
            clear_state()

        if ins.is_unknown:
            clear_state()
            continue

        mnem = ins.mnemonic
        f = ins.fields

        # Annotate branch/call target symbol if known
        if ins.target is not None and symbols and ins.target in symbols:
            add_note(ins, symbols[ins.target])

        if mnem == "movhi":
            rd = f.get("D", 0)
            hi_key = next((k for k in ("U", "$", "H") if k in f), None)
            if hi_key is not None:
                val = (f[hi_key] & 0xFFFF) << 16
                set_reg(rd, val, hi_only=True)
                add_note(ins, f"r{rd} = 0x{val:08x}")

        elif mnem == "movi":
            rd = f.get("D", 0)
            val = f.get("I", 0) & 0xFFFFFFFF
            set_reg(rd, val, hi_only=False)

        elif mnem == "mov":
            rd, ra = f.get("D", 0), f.get("A", 0)
            if ra in regs:
                set_reg(rd, regs[ra], hi_only=(ra in from_movhi))
            else:
                clobber(rd)

        elif mnem == "ori":
            rd, ra = f.get("D", 0), f.get("A", 0)
            imm = f.get("t", f.get("N", 0))
            if ra in regs:
                was_hi = ra in from_movhi
                val = (regs[ra] | imm) & 0xFFFFFFFF
                set_reg(rd, val, hi_only=False)
                if was_hi:
                    ins.resolved_addr = val
                    ins.resolved_kind = "const"
                    tag = _classify_addr(val, symbols, strings)
                    add_note(ins, f"r{rd} = 0x{val:08x}" + (f" [{tag}]" if tag else ""))
                elif ra == 0 and imm in SPR_NAMES:
                    # Often loaded right before bg.mfspr / bg.mtspr
                    pass
            else:
                clobber(rd)

        elif mnem == "addi":
            rd = f.get("D", 0)
            ra = f.get("A", rd)  # bt.addi rD, I uses rD as source
            imm = f.get("Y", f.get("O", f.get("I", 0)))
            if ra in regs:
                was_hi = ra in from_movhi
                val = (regs[ra] + imm) & 0xFFFFFFFF
                set_reg(rd, val, hi_only=False)
                if was_hi:
                    ins.resolved_addr = val
                    ins.resolved_kind = "const"
                    tag = _classify_addr(val, symbols, strings)
                    add_note(ins, f"r{rd} = 0x{val:08x}" + (f" [{tag}]" if tag else ""))
            else:
                clobber(rd)

        elif mnem == "or":
            rd, ra, rb = f.get("D", 0), f.get("A", 0), f.get("B", 0)
            if ra in regs and rb in regs:
                set_reg(rd, regs[ra] | regs[rb], hi_only=False)
            elif ra == 0 and rb in regs:
                set_reg(rd, regs[rb], hi_only=(rb in from_movhi))
            elif rb == 0 and ra in regs:
                set_reg(rd, regs[ra], hi_only=(ra in from_movhi))
            else:
                clobber(rd)

        elif mnem == "add":
            rd = f.get("D", 0)
            ra = f.get("A", rd)
            rb = f.get("B", f.get("A", 0))
            if ins.name == "bt.add":
                ra, rb = rd, f.get("A", 0)
            if ra in regs and rb in regs:
                set_reg(rd, regs[ra] + regs[rb], hi_only=False)
            else:
                clobber(rd)

        elif mnem == "andi":
            rd, ra = f.get("D", 0), f.get("A", 0)
            imm = f.get("t", f.get("N", 0))
            if ra in regs:
                set_reg(rd, regs[ra] & imm, hi_only=False)
            else:
                clobber(rd)

        elif mnem in ("mfspr", "mtspr", "mfspr1", "mtspr1"):
            if mnem in ("mfspr1", "mtspr1"):
                spr_num = f.get("U", 0)
                ins.resolved_addr = spr_num
                ins.resolved_kind = "spr"
                add_note(ins, _spr_label(spr_num))
                if mnem == "mfspr1":
                    clobber(f.get("D", 0))
            else:
                ra = f.get("A", 0)
                imm = f.get("|", 0)
                if ra in regs:
                    spr_num = (regs[ra] | imm) & 0xFFFF
                    ins.resolved_addr = spr_num
                    ins.resolved_kind = "spr"
                    add_note(ins, _spr_label(spr_num))
                if mnem == "mfspr":
                    clobber(f.get("D", 0))

        elif mnem in _LOAD_MNEMONICS:
            ra = f.get("A", 0)
            disp_key = next((k for k in ("W", ":", "X", "_", "!", "z", "Y", "K", "R") if k in f), None)
            if ra != 0 and ra in regs and disp_key is not None and regs[ra] >= 0x1000:
                ea = (regs[ra] + f[disp_key]) & 0xFFFFFFFF
                ins.resolved_addr = ea
                ins.resolved_kind = "load"
                tag = _classify_addr(ea, symbols, strings)
                add_note(ins, f"[0x{ea:08x}]" + (f" [{tag}]" if tag else ""))
            dest = f.get("D", f.get("?", 0))
            if dest:
                clobber(dest)

        elif mnem in _STORE_MNEMONICS:
            ra = f.get("A", 0)
            rb = f.get("B", 0)
            disp_key = next((k for k in ("W", ":", "X", "_", "Y", "z", "K") if k in f), None)
            if ra != 0 and ra in regs and disp_key is not None and regs[ra] >= 0x1000:
                ea = (regs[ra] + f[disp_key]) & 0xFFFFFFFF
                ins.resolved_addr = ea
                ins.resolved_kind = "store"
                tag = _classify_addr(ea, symbols, strings)
                val_note = f" = 0x{regs[rb]:x}" if rb in regs else ""
                add_note(ins, f"[0x{ea:08x}]{val_note}" + (f" [{tag}]" if tag else ""))

        else:
            # Clobber destination register if instruction writes rD or r?
            if "D" in f:
                clobber(f["D"])
            if "?" in f:
                clobber(f["?"])

        # Control flow boundaries
        if ins.is_call:
            # Reset volatile/caller-saved registers across function calls
            for r in (3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31):
                clobber(r)
        elif ins.is_uncond_jump or ins.is_return:
            clear_state()

    return insns


def disasm_bytes(
    data: bytes | bytearray | memoryview,
    base: int = 0,
    start: int = 0,
    length: int | None = None,
    symbols: dict[int, str] | None = None,
    annotate_strings: bool = True,
    collapse_zeros: bool = True,
    zero_run_min: int = 12,
    strings: dict[int, str] | None = None,
) -> list[Insn]:
    """
    Disassemble a slice of `data` starting at file offset `start` (mapped at `base`).

    Args:
        data: Full binary buffer.
        base: Virtual base address where `data[0]` is mapped.
        start: File offset into `data` to begin disassembling.
        length: Number of bytes to disassemble (None -> to end of `data`).
        symbols: Optional {va: name} symbol table.
        annotate_strings: Scan `data` for ASCII strings to annotate resolved pointers.
        collapse_zeros: Collapse runs of >= `zero_run_min` zero bytes (alignment padding)
                        into a single `.zero` pseudo-instruction.
        strings: Optional pre-extracted {va: str} dictionary.
    """
    end = len(data) if length is None else min(len(data), start + length)
    if strings is None and annotate_strings:
        strings = extract_strings(data, base=base)

    insns: list[Insn] = []
    pos = start
    while pos < end:
        if collapse_zeros and data[pos] == 0:
            z = pos
            while z < end and data[z] == 0:
                z += 1
            if (z - pos) >= zero_run_min:
                insns.append(Insn(
                    addr=(base + pos) & 0xFFFFFFFF,
                    raw=b"",
                    name=".zero",
                    mnemonic=".zero",
                    operands_str=f"0x{z - pos:x}",
                    comment=f"padding 0x{base + pos:08x}..0x{base + z - 1:08x}",
                ))
                pos = z
                continue

        pc = (base + pos) & 0xFFFFFFFF
        ins = decode_one(data, pos, pc)
        if ins is None:
            break
        insns.append(ins)
        pos += ins.size

    annotate_insns(insns, symbols=symbols, strings=strings)
    return insns


def format_disasm(
    insns: Sequence[Insn],
    symbols: dict[int, str] | None = None,
    with_prefix: bool = True,
) -> str:
    """Format decoded instructions into readable objdump-style disassembly text."""
    lines: list[str] = []
    for ins in insns:
        if symbols and ins.addr in symbols:
            lines.append(f"\n{ins.addr:08x} <{symbols[ins.addr]}>:")
        if ins.name == ".zero":
            lines.append(f"  {ins.addr:08x}:  {'...':<12s}  .zero   {ins.operands_str:<28s} ; {ins.comment}")
            continue
        hex_bytes = " ".join(f"{b:02x}" for b in ins.raw)
        mnem = ins.name if with_prefix else ins.mnemonic
        if ins.comment:
            lines.append(f"  {ins.addr:08x}:  {hex_bytes:<12s}  {mnem:<10s} {ins.operands_str:<26s} ; {ins.comment}")
        elif ins.operands_str:
            lines.append(f"  {ins.addr:08x}:  {hex_bytes:<12s}  {mnem:<10s} {ins.operands_str}")
        else:
            lines.append(f"  {ins.addr:08x}:  {hex_bytes:<12s}  {mnem}")
    return "\n".join(lines)


def find_xrefs(
    data: bytes | bytearray | memoryview,
    base: int = 0,
    start: int = 0,
    length: int | None = None,
    target: int | None = None,
    target_range: tuple[int, int] | None = None,
    symbols: dict[int, str] | None = None,
    insns: Sequence[Insn] | None = None,
) -> list[XRef]:
    """
    Find cross-references in code to `target` or within `[lo, hi]` (`target_range`).

    Detects:
      - movhi + ori / movhi + addi paired 32-bit addresses (`kind="const"`)
      - load/store effective addresses (`kind="load"` / `"store"`)
      - direct calls/jumps/branches (`kind="call"` / `"jump"` / `"branch"`)
    """
    if insns is None:
        insns = disasm_bytes(
            data, base=base, start=start, length=length,
            symbols=symbols, annotate_strings=False, collapse_zeros=True,
        )

    def matches(addr: int) -> bool:
        if target is not None and addr == target:
            return True
        if target_range is not None and target_range[0] <= addr <= target_range[1]:
            return True
        return target is None and target_range is None

    xrefs: list[XRef] = []
    for ins in insns:
        if ins.resolved_addr is not None and ins.resolved_kind in ("const", "load", "store"):
            if matches(ins.resolved_addr):
                xrefs.append(XRef(ins.addr, ins.resolved_addr, ins.resolved_kind, ins.text()))
        if ins.target is not None and matches(ins.target):
            kind = "call" if ins.is_call else ("branch" if ins.is_branch else "jump")
            xrefs.append(XRef(ins.addr, ins.target, kind, ins.text()))
    return xrefs


def find_string_xrefs(
    data: bytes | bytearray | memoryview,
    base: int = 0,
    pattern: str = "",
    start: int = 0,
    length: int | None = None,
    min_len: int = 4,
    case_sensitive: bool = False,
) -> list[tuple[int, str, list[XRef]]]:
    """Find strings matching `pattern` and every code xref pointing to each string VA."""
    strings = extract_strings(data, base=base, min_len=min_len)
    if pattern:
        if case_sensitive:
            matched = {va: s for va, s in strings.items() if pattern in s}
        else:
            pl = pattern.lower()
            matched = {va: s for va, s in strings.items() if pl in s.lower()}
    else:
        matched = strings

    if not matched:
        return []

    insns = disasm_bytes(
        data, base=base, start=start, length=length,
        annotate_strings=False, collapse_zeros=True,
    )
    by_target: dict[int, list[XRef]] = {va: [] for va in matched}
    for ins in insns:
        if ins.resolved_addr in by_target and ins.resolved_kind in ("const", "load", "store"):
            by_target[ins.resolved_addr].append(
                XRef(ins.addr, ins.resolved_addr, ins.resolved_kind, ins.text())
            )
    return [(va, matched[va], by_target[va]) for va in sorted(matched)]


def find_functions(
    data: bytes | bytearray | memoryview,
    base: int = 0,
    start: int = 0,
    length: int | None = None,
) -> list[int]:
    """Heuristically identify function entry points via `bn.entri` prologues and `jal` targets."""
    insns = disasm_bytes(
        data, base=base, start=start, length=length,
        annotate_strings=False, collapse_zeros=True,
    )
    end_va = (base + (len(data) if length is None else min(len(data), start + length))) & 0xFFFFFFFF
    start_va = (base + start) & 0xFFFFFFFF
    funcs: set[int] = set()
    for ins in insns:
        if ins.mnemonic == "entri":
            funcs.add(ins.addr)
        if ins.is_call and ins.target is not None and start_va <= ins.target < end_va:
            funcs.add(ins.target)
    return sorted(funcs)


def _load_symbols(path: str | Path) -> dict[int, str]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        obj = json.loads(text)
        return {int(k, 0): str(v) for k, v in obj.items()}
    syms: dict[int, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            syms[int(parts[0], 16 if not parts[0].startswith("0x") else 0)] = parts[1]
    return syms


def _parse_int(s: str) -> int:
    return int(s, 16)


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="MStar R2 (AEON R2) 16/24/32-bit disassembler and xref analyzer."
    )
    ap.add_argument("binary", help="Path to raw binary / firmware dump")
    ap.add_argument("--base", default="0x0", help="Virtual base address of file offset 0 (hex, default 0x0)")
    ap.add_argument("--start", default="0x0", help="File offset to start disassembly (hex, default 0x0)")
    ap.add_argument("--len", dest="length", default=None, help="Byte length to disassemble (hex)")
    ap.add_argument("--end", default=None, help="End file offset (hex; overrides --len)")
    ap.add_argument("--symbols", default=None, help="Optional symbol table (.json or 'hex_addr name' text)")
    ap.add_argument("--no-strings", action="store_true", help="Disable inline ASCII string annotation")
    ap.add_argument("--no-collapse-zeros", action="store_true", help="Do not collapse zero padding runs")
    ap.add_argument("--no-prefix", action="store_true", help="Omit bt./bn./bg. width prefix on mnemonics")
    ap.add_argument("--xref", default=None, help="Find all xrefs to a single target address (hex)")
    ap.add_argument("--xref-range", default=None, help="Find all xrefs into lo:hi address range (hex:hex)")
    ap.add_argument("--find-str", default=None, help="Find strings matching substring and all xrefs to them")
    ap.add_argument("--strings", action="store_true", help="List extracted ASCII strings with virtual addresses")
    ap.add_argument("--funcs", action="store_true", help="List detected function entries (entri / jal targets)")
    args = ap.parse_args(argv)

    data = Path(args.binary).read_bytes()
    base = _parse_int(args.base)
    start = _parse_int(args.start)
    if args.end is not None:
        length = max(0, _parse_int(args.end) - start)
    elif args.length is not None:
        length = _parse_int(args.length)
    else:
        length = None

    symbols = _load_symbols(args.symbols) if args.symbols else None

    if args.strings:
        for va, s in sorted(extract_strings(data, base=base).items()):
            print(f"0x{va:08x}: {s!r}")
        return 0

    if args.find_str is not None:
        hits = find_string_xrefs(data, base=base, pattern=args.find_str, start=start, length=length)
        for va, s, xrefs in hits:
            print(f"0x{va:08x}: {s!r} ({len(xrefs)} xrefs)")
            for x in xrefs:
                print(f"    <- 0x{x.from_addr:08x} [{x.kind}] {x.insn_text}")
        return 0

    if args.xref is not None or args.xref_range is not None:
        target = _parse_int(args.xref) if args.xref is not None else None
        trange = None
        if args.xref_range is not None:
            lo_s, hi_s = args.xref_range.split(":", 1)
            trange = (_parse_int(lo_s), _parse_int(hi_s))
        xrefs = find_xrefs(
            data, base=base, start=start, length=length,
            target=target, target_range=trange, symbols=symbols,
        )
        for x in xrefs:
            print(f"0x{x.from_addr:08x} -> 0x{x.to_addr:08x} [{x.kind:<6s}]  {x.insn_text}")
        return 0

    if args.funcs:
        for va in find_functions(data, base=base, start=start, length=length):
            label = f" <{symbols[va]}>" if symbols and va in symbols else ""
            print(f"0x{va:08x}{label}")
        return 0

    insns = disasm_bytes(
        data, base=base, start=start, length=length,
        symbols=symbols,
        annotate_strings=not args.no_strings,
        collapse_zeros=not args.no_collapse_zeros,
    )
    print(format_disasm(insns, symbols=symbols, with_prefix=not args.no_prefix))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
