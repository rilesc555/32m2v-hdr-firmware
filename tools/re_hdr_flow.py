#!/usr/bin/env python3
"""
Reverse-engineering & AEON R2 patch verification suite for INNOCN 32M2V Main R2
HDR InfoFrame (SDP 0x87 / DRM 0x87) & OSD HDR state machine.

100% local disk/CPU only. Never accesses hardware.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, "/tmp/opencode/32m2v-fw")
import r2_disasm as r2

FW_DIR = Path("/tmp/opencode/32m2v-fw")
BASE = 0x003DAB6F
DATA = (FW_DIR / "main_r2_tail.bin").read_bytes()
MASK = (FW_DIR / "main_r2_tail_clean_mask.bin").read_bytes()
END = BASE + len(DATA)
STRINGS: dict[int, str] | None = None


def get_strings() -> dict[int, str]:
    global STRINGS
    if STRINGS is None:
        STRINGS = r2.extract_strings(DATA, base=BASE, min_len=4)
    return STRINGS


def is_clean(va: int, length: int = 1) -> tuple[bool, int]:
    off = va - BASE
    if off < 0 or off + length > len(MASK):
        return False, -1
    bad = sum(1 for b in MASK[off : off + length] if b != 1)
    return bad == 0, bad


def disasm_range(start_va: int, end_va: int, symbols: dict[int, str] | None = None) -> str:
    off0 = start_va - BASE
    length = end_va - start_va
    insns = r2.disasm_bytes(
        DATA, base=BASE, start=off0, length=length,
        symbols=symbols, strings=get_strings(),
    )
    ok, bad = is_clean(start_va, length)
    lines = [f";;; Range 0x{start_va:08x}..0x{end_va:08x} (len=0x{length:x}) clean={ok} (dirty_bytes={bad})"]
    for ins in insns:
        i_ok, i_bad = is_clean(ins.addr, ins.size)
        flag = "" if i_ok else f" [DIRTY:{i_bad}]"
        raw_hex = ins.raw.hex()
        ann = f"  ; {ins.comment}" if ins.comment else ""
        lines.append(f"  0x{ins.addr:08x}: {raw_hex:<8s}  {ins.text():<36s}{ann}{flag}")
    return "\n".join(lines)


def find_code_insns():
    return r2.disasm_bytes(
        DATA, base=BASE, start=0, length=0x00518000 - BASE,
        annotate_strings=False, collapse_zeros=True,
    )


def scan_userpref():
    insns = find_code_insns()
    by_off = {0x8a: [], 0x38: [], 0x39: [], 0x2ca: [], 0x2d1: [], 0xbc: []}
    last_up_idx = -100
    for i, ins in enumerate(insns):
        if ins.resolved_addr == 0x00335a84 or (ins.mnemonic == "lwz" and "0x5a84(" in ins.text()):
            last_up_idx = i
        if i - last_up_idx <= 20:
            t = ins.text()
            for off in by_off:
                hx = f"0x{off:x}("
                if hx in t and ins.mnemonic in ("lbz", "lbs", "sb", "lhz", "sh", "lwz", "sw"):
                    ok, _ = is_clean(ins.addr, ins.size)
                    ctx = " | ".join(insns[j].text() for j in range(max(0, i - 1), min(len(insns), i + 4)))
                    by_off[off].append((ins.addr, ok, t, ctx))
    for off, items in by_off.items():
        print(f"\n=== UserPref + 0x{off:x} ({len(items)} hits) ===")
        for addr, ok, t, ctx in items:
            print(f"  0x{addr:08x} [clean={ok}]: {t:<24s} || {ctx}")


# ---------------------------------------------------------------------------
# Exact AEON R2 Instruction Encoder + decode_one() Round-Trip Verifier
# ---------------------------------------------------------------------------

_FORMS_BY_NAME: dict[str, list] = {}
for _sz, _forms in r2._DISPATCH:
    for _f in _forms:
        _FORMS_BY_NAME.setdefault(_f.name, []).append(_f)


def _find_form(name: str, field_keys: set[str]):
    for f in _FORMS_BY_NAME[name]:
        fkeys = {k for k, _ in f.fields}
        if fkeys == field_keys:
            return f
    raise KeyError(f"No form for {name} with fields {field_keys}; available: {[tuple(k for k,_ in x.fields) for x in _FORMS_BY_NAME.get(name, [])]}")


def encode_insn(name: str, pc: int, fields: dict[str, int], expect_substr: str | None = None) -> bytes:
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
        raise AssertionError(f"Round-trip failed for {name} @ 0x{pc:08x}: raw={raw.hex()} -> {dec}")
    if dec.size != f.length or dec.name != name:
        raise AssertionError(f"Round-trip mismatch @ 0x{pc:08x}: expected {name}({f.length}B), got {dec.name}({dec.size}B) {dec.text()}")
    if expect_substr and expect_substr not in dec.text():
        raise AssertionError(f"Text mismatch @ 0x{pc:08x}: expected {expect_substr!r} in {dec.text()!r}")
    return raw


class R2Asm:
    """Two-pass label-resolving AEON R2 mini-assembler with decode_one() verification."""

    def __init__(self, start_va: int):
        self.start_va = start_va
        self.items: list[tuple] = []
        self.labels: dict[str, int] = {}

    def label(self, name: str):
        self.items.append(("label", name))

    def emit(self, name: str, fields_fn, expect_substr: str | None = None):
        self.items.append(("insn", name, fields_fn, expect_substr))

    def _insn_len(self, name: str, sample_keys: set[str]) -> int:
        return _find_form(name, sample_keys).length

    def assemble(self) -> tuple[bytes, list[tuple[int, bytes, str]]]:
        # Pass 1: compute label addresses
        pc = self.start_va
        for item in self.items:
            if item[0] == "label":
                self.labels[item[1]] = pc
            else:
                _, name, fields_fn, _ = item
                # Evaluate with dummy labels = 0 to get form length
                fkeys = set(fields_fn(pc, {k: 0 for k in self.labels} | {"__dummy__": 0}).keys()) if False else None
                # All forms for a given mnemonic+field_keys have identical length (determined by prefix)
                lens = {f.length for f in _FORMS_BY_NAME[name]}
                assert len(lens) == 1, f"Ambiguous length for {name}: {lens}"
                pc += next(iter(lens))

        # Pass 2: encode + decode_one verify
        out = bytearray()
        listing = []
        pc = self.start_va
        for item in self.items:
            if item[0] == "label":
                continue
            _, name, fields_fn, expect_substr = item
            fields = fields_fn(pc, self.labels)
            raw = encode_insn(name, pc, fields, expect_substr=expect_substr)
            dec = r2.decode_one(raw, 0, pc=pc)
            listing.append((pc, raw, dec.text()))
            out.extend(raw)
            pc += len(raw)
        return bytes(out), listing


def _target_rel(pc: int, target: int, shift: int = 0) -> int:
    delta = target - pc
    assert (delta & ((1 << shift) - 1)) == 0, f"Unaligned delta {delta:#x} for shift {shift}"
    return delta >> shift


def build_option1_patches():
    """
    Option 1: True Auto-HDR on InfoFrame (DP SDP 0x87 / HDMI DRM 0x87) even when OSD HDR = Off.
    Uses 100%-clean caves inside msAPI_HDR_Handler unused DEMO cases:
      - Cave 1: 0x004d8632..0x004d8680 (79 B) -> AutoHDR_Enter(win=r3, mode=r4)
      - Cave 2: 0x004d86d1..0x004d8720 (80 B) -> AutoHDR_Exit(win=r3) @ +0, AutoHDR_OffExit(win=r3, r4=0) @ +2
    """
    CAVE1 = 0x004D8632
    CAVE2 = 0x004D86D1
    CAVE2_OFF = CAVE2 + 2  # skips `bt.movi r4, 1` when called with r4=0 from 0x004a4b50

    # --- Cave 1: AutoHDR_Enter(r3=winIdx, r4=hdrState) ---
    # Called from 0x004a4f6c (PQ r4=1) and 0x004a4ceb (HLG r4=6).
    a1 = R2Asm(CAVE1)
    a1.emit("bg.movhi", lambda pc, L: {"D": 7, "U": 0x0033})
    a1.emit("bg.lwz",   lambda pc, L: {"D": 6, "A": 7, "W": 0x5A84 >> 2})
    a1.emit("bg.lbz",   lambda pc, L: {"?": 7, "A": 6, "!": 0x8A})
    a1.emit("bn.bnei",  lambda pc, L: {"A": 7, "%": 0, "`": _target_rel(pc, L["tail_switch"])})
    # UserPref->HDRMode == 0 -> auto-engage HDRMode = 1 in RAM ONLY (zero NVRAM wear)
    a1.emit("bt.movi",  lambda pc, L: {"D": 7, "I": 1})
    a1.emit("bg.sb",    lambda pc, L: {"A": 6, "B": 7, "Y": 0x8A})
    # Set unused bit 15 (0x8000) of g_flags_5b7c82 = g_bAutoHdrEngaged
    a1.emit("bg.movhi", lambda pc, L: {"D": 6, "U": 0x005B})
    a1.emit("bg.lhz",   lambda pc, L: {"D": 7, "A": 6, "X": 0x7C82 >> 1})
    a1.emit("bg.ori",   lambda pc, L: {"D": 7, "A": 7, "t": 0x8000})
    a1.emit("bg.sh",    lambda pc, L: {"A": 6, "B": 7, "X": 0x7C82 >> 1})
    # Call msSetHDREnable(winIdx, 1) @ 0x003bd834 preserving r9, r3, r4
    a1.emit("bt.addi",  lambda pc, L: {"D": 1, "I": -12})
    a1.emit("bn.sw",    lambda pc, L: {"A": 1, "B": 9, ":": 8 >> 2})
    a1.emit("bn.sw",    lambda pc, L: {"A": 1, "B": 3, ":": 4 >> 2})
    a1.emit("bn.sw",    lambda pc, L: {"A": 1, "B": 4, ":": 0 >> 2})
    a1.emit("bt.movi",  lambda pc, L: {"D": 4, "I": 1})
    a1.emit("bg.jal",   lambda pc, L: {"/": _target_rel(pc, 0x003BD834)})
    a1.emit("bn.lwz",   lambda pc, L: {"D": 4, "A": 1, ":": 0 >> 2})
    a1.emit("bn.lwz",   lambda pc, L: {"D": 3, "A": 1, ":": 4 >> 2})
    a1.emit("bn.lwz",   lambda pc, L: {"D": 9, "A": 1, ":": 8 >> 2})
    a1.emit("bt.addi",  lambda pc, L: {"D": 1, "I": 12})
    a1.label("tail_switch")
    a1.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004A46EF)})

    cave1_bytes, cave1_list = a1.assemble()

    # --- Cave 2: AutoHDR_Exit(r3=winIdx) @ 0x004d86d1 / AutoHDR_OffExit(r3=winIdx, r4=0) @ 0x004d86d3 ---
    a2 = R2Asm(CAVE2)
    a2.emit("bt.movi",  lambda pc, L: {"D": 4, "I": 1})        # Entry A (0x004d86d1): normal SDR exit
    a2.label("off_entry")                                       # Entry B (0x004d86d3): power-off/no-sync (r4=0)
    a2.emit("bg.movhi", lambda pc, L: {"D": 6, "U": 0x005B})
    a2.emit("bg.lhz",   lambda pc, L: {"D": 7, "A": 6, "X": 0x7C82 >> 1})
    a2.emit("bn.srli",  lambda pc, L: {"D": 5, "A": 7, "H": 15})
    a2.emit("bn.beqi",  lambda pc, L: {"A": 5, "%": 0, "`": _target_rel(pc, L["dispatch_orig"])})
    # Clear bit 15 & bit 0 (0x7FFE) of g_flags_5b7c82
    a2.emit("bg.ori",   lambda pc, L: {"D": 5, "A": 0, "t": 0x7FFE})
    a2.emit("bn.and",   lambda pc, L: {"D": 7, "A": 7, "B": 5})
    a2.emit("bg.sh",    lambda pc, L: {"A": 6, "B": 7, "X": 0x7C82 >> 1})
    # Restore UserPref->HDRMode = 0 (RAM only!)
    a2.emit("bg.movhi", lambda pc, L: {"D": 6, "U": 0x0033})
    a2.emit("bg.lwz",   lambda pc, L: {"D": 6, "A": 6, "W": 0x5A84 >> 2})
    a2.emit("bg.sb",    lambda pc, L: {"A": 6, "B": 0, "Y": 0x8A})
    # If r4 == 0 (power-off/no-sync from 0x004a4b50), tail-call 0x004a46ef(win, 0) directly!
    a2.emit("bn.beqi",  lambda pc, L: {"A": 4, "%": 0, "`": _target_rel(pc, L["tail_off"])})
    # Normal SDR exit: call msHDR_SwitchState(win, 0) to clear TMO/LED boost/LD APL/g_eCurrHdrState, then tail-call 0x004a46cd(win)
    a2.emit("bt.addi",  lambda pc, L: {"D": 1, "I": -8})
    a2.emit("bn.sw",    lambda pc, L: {"A": 1, "B": 9, ":": 4 >> 2})
    a2.emit("bn.sw",    lambda pc, L: {"A": 1, "B": 3, ":": 0 >> 2})
    a2.emit("bt.movi",  lambda pc, L: {"D": 4, "I": 0})
    a2.emit("bg.jal",   lambda pc, L: {"/": _target_rel(pc, 0x004A46EF)})
    a2.emit("bn.lwz",   lambda pc, L: {"D": 3, "A": 1, ":": 0 >> 2})
    a2.emit("bn.lwz",   lambda pc, L: {"D": 9, "A": 1, ":": 4 >> 2})
    a2.emit("bt.addi",  lambda pc, L: {"D": 1, "I": 8})
    a2.label("tail_sdr")
    a2.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004A46CD)})
    a2.label("dispatch_orig")
    a2.emit("bn.bnei",  lambda pc, L: {"A": 4, "%": 0, "`": _target_rel(pc, L["tail_sdr"])})
    a2.label("tail_off")
    a2.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004A46EF)})

    cave2_bytes, cave2_list = a2.assemble()
    assert a2.labels["off_entry"] == CAVE2_OFF

    patches = [
        ("Opt1_Gate_4a52df",   0x004A52DF, encode_insn("bn.nop", 0x004A52DF, {"t": 0})),
        ("Opt1_PQ_4a4f6c",     0x004A4F6C, encode_insn("bg.jal", 0x004A4F6C, {"/": _target_rel(0x004A4F6C, CAVE1)})),
        ("Opt1_HLG_4a4ceb",    0x004A4CEB, encode_insn("bg.jal", 0x004A4CEB, {"/": _target_rel(0x004A4CEB, CAVE1)})),
        ("Opt1_Off_4a4b50",    0x004A4B50, encode_insn("bg.jal", 0x004A4B50, {"/": _target_rel(0x004A4B50, CAVE2_OFF)})),
        ("Opt1_Exit_4a4d3b",   0x004A4D3B, encode_insn("bg.jal", 0x004A4D3B, {"/": _target_rel(0x004A4D3B, CAVE2)})),
        ("Opt1_Tbl5_59fa4c",   0x0059FA4C, struct.pack("<I", 0x004D848C)),
        ("Opt1_Tbl7_59fa54",   0x0059FA54, struct.pack("<I", 0x004D848C)),
        ("Opt1_Cave1_Enter",   CAVE1,      cave1_bytes),
        ("Opt1_Cave2_Exit",    CAVE2,      cave2_bytes),
    ]
    return patches, {"Cave1_Enter": (cave1_bytes, 79, cave1_list), "Cave2_Exit": (cave2_bytes, 80, cave2_list)}

def build_option2_patches():
    """
    Option 2: Event-driven DDC/CI VCP 0xFA Get/Set HDR hook (invokes Innocn's native AdjustHDR @ 0x004b2e08).
    Uses the same 100%-clean caves:
      - Cave 1: 0x004d8632..0x004d8680 (79 B) -> SetVCP_HDR_Hook (VCP 0xFA write 0..3)
      - Cave 2: 0x004d86d1..0x004d8720 (80 B) -> GetVCP_HDR_Hook (VCP 0xFA read 0..3, max 3)
    """
    CAVE1 = 0x004D8632
    CAVE2 = 0x004D86D1

    # --- Cave 1: SetVCP_HDR_Hook (jumped from 0x004b72d8, VCP code in r6) ---
    s1 = R2Asm(CAVE1)
    s1.emit("bg.sfnei", lambda pc, L: {"A": 6, "Y": 0xFA})
    s1.emit("bn.bf",    lambda pc, L: {"~": _target_rel(pc, L["not_fa"])})
    # VCP 0xFA Set: read low byte value from [0x005b0217]
    s1.emit("bg.movhi", lambda pc, L: {"D": 7, "U": 0x005B})
    s1.emit("bg.lbz",   lambda pc, L: {"?": 5, "A": 7, "!": 0x0217})
    # Validate val <= 3; if > 3 -> unsupported (not_fa)
    s1.emit("bn.bgtui", lambda pc, L: {"A": 5, "%": 3, "`": _target_rel(pc, L["not_fa"])})
    # Store val into g_u8MenuTempValue [0x005ba801] (0x005c0000 - 0x57ff)
    s1.emit("bg.movhi", lambda pc, L: {"D": 7, "U": 0x005C})
    s1.emit("bg.sb",    lambda pc, L: {"A": 7, "B": 5, "Y": -0x57FF})
    # Call Innocn's native AdjustHDR() @ 0x004b2e08
    s1.emit("bg.jal",   lambda pc, L: {"/": _target_rel(pc, 0x004B2E08)})
    # Return success via existing Set VCP success epilogue at 0x004b7407
    s1.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004B7407)})
    s1.label("not_fa")
    s1.emit("bg.movhi", lambda pc, L: {"D": 7, "U": 0x0069})
    s1.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004B72DC)})

    c1_bytes, c1_list = s1.assemble()

    # --- Cave 2: GetVCP_HDR_Hook (jumped from 0x004b6fe6, VCP code in r5) ---
    s2 = R2Asm(CAVE2)
    s2.emit("bg.sfnei", lambda pc, L: {"A": 5, "Y": 0xFA})
    s2.emit("bn.bf",    lambda pc, L: {"~": _target_rel(pc, L["not_fa_get"])})
    # VCP 0xFA Get: load UserPref->HDRMode (0x8A)
    s2.emit("bg.movhi", lambda pc, L: {"D": 7, "U": 0x0033})
    s2.emit("bg.lwz",   lambda pc, L: {"D": 7, "A": 7, "W": 0x5A84 >> 2})
    s2.emit("bg.lbz",   lambda pc, L: {"?": 6, "A": 7, "!": 0x8A})
    # Store current val -> [0x005b0212], max (3) -> [0x005b0217], r5 = 0 (supported), jump 0x004b70c2
    s2.emit("bg.movhi", lambda pc, L: {"D": 4, "U": 0x005B})
    s2.emit("bg.sb",    lambda pc, L: {"A": 4, "B": 6, "Y": 0x0212})
    s2.emit("bt.movi",  lambda pc, L: {"D": 7, "I": 3})
    s2.emit("bg.sb",    lambda pc, L: {"A": 4, "B": 7, "Y": 0x0217})
    s2.emit("bt.movi",  lambda pc, L: {"D": 5, "I": 0})
    s2.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004B70C2)})
    s2.label("not_fa_get")
    s2.emit("bg.j",     lambda pc, L: {"/": _target_rel(pc, 0x004B6FED)})

    c2_bytes, c2_list = s2.assemble()

    get_hook_7b = (
        encode_insn("bg.j",   0x004B6FE6, {"/": _target_rel(0x004B6FE6, CAVE2)}) +
        encode_insn("bn.nop", 0x004B6FEA, {"t": 0})
    )
    patches = [
        ("Opt2_SetVCP_4b72d8", 0x004B72D8, encode_insn("bg.j", 0x004B72D8, {"/": _target_rel(0x004B72D8, CAVE1)})),
        ("Opt2_GetVCP_4b6fe6", 0x004B6FE6, get_hook_7b),
        ("Opt2_Tbl5_59fa4c",   0x0059FA4C, struct.pack("<I", 0x004D848C)),
        ("Opt2_Tbl7_59fa54",   0x0059FA54, struct.pack("<I", 0x004D848C)),
        ("Opt2_Cave1_SetFA",   CAVE1,      c1_bytes),
        ("Opt2_Cave2_GetFA",   CAVE2,      c2_bytes),
    ]
    return patches, {"Cave1_SetFA": (c1_bytes, 79, c1_list), "Cave2_GetFA": (c2_bytes, 80, c2_list)}

def verify_patches():
    for title, builder in [("OPTION 1: True Auto-HDR on InfoFrame", build_option1_patches),
                           ("OPTION 2: DDC/CI VCP 0xFA Get/Set HDR Hook", build_option2_patches)]:
        print(f"\n======================================================================")
        print(f" {title}")
        print(f"======================================================================")
        patches, caves = builder()
        total_bytes = 0
        for name, va, new_bytes in patches:
            off = va - BASE
            old_bytes = DATA[off : off + len(new_bytes)]
            ok, bad = is_clean(va, len(new_bytes))
            assert ok, f"PATCH SITE {name} @ 0x{va:08x} HAS {bad} DIRTY BYTES!"
            total_bytes += len(new_bytes)
            print(f"  [{name}] VA 0x{va:08x} ({len(new_bytes)} B, clean={ok}):")
            print(f"    OLD: {old_bytes.hex()}")
            print(f"    NEW: {new_bytes.hex()}")
            if "Tbl" not in name and "Cave" not in name:
                # Round-trip decode old and new
                o_txt, n_txt = [], []
                p = 0
                while p < len(old_bytes):
                    ins = r2.decode_one(old_bytes, p, pc=va + p)
                    o_txt.append(ins.text())
                    p += ins.size
                p = 0
                while p < len(new_bytes):
                    ins = r2.decode_one(new_bytes, p, pc=va + p)
                    n_txt.append(ins.text())
                    p += ins.size
                print(f"    OLD ASM: {' ; '.join(o_txt)}")
                print(f"    NEW ASM: {' ; '.join(n_txt)}")
        for cname, (cbytes, cap, clist) in caves.items():
            assert len(cbytes) <= cap, f"{cname} overflow: {len(cbytes)} > {cap}"
            print(f"\n  --- {cname}: {len(cbytes)} / {cap} bytes used (100% decode_one verified) ---")
            for pc, raw, txt in clist:
                print(f"    0x{pc:08x}: {raw.hex():<8s}  {txt}")
        print(f"  TOTAL PATCHED BYTES: {total_bytes} B (ALL 100% clean_mask==1, ALL decode_one verified!)")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify_patches"
    if cmd == "verify_patches":
        verify_patches()
    elif cmd == "dis":
        print(disasm_range(int(sys.argv[2], 16), int(sys.argv[3], 16)))
    elif cmd == "xref":
        targets = [int(x, 16) for x in sys.argv[2:]]
        insns = find_code_insns()
        for t in targets:
            hits = []
            for ins in insns:
                if ins.resolved_addr == t and ins.resolved_kind in ("const", "load", "store"):
                    hits.append((ins.addr, ins.resolved_kind, ins.text()))
                if ins.target == t:
                    kind = "call" if ins.is_call else ("branch" if ins.is_branch else "jump")
                    hits.append((ins.addr, kind, ins.text()))
            print(f"=== XRefs to 0x{t:08x} ({len(hits)}) ===")
            for addr, kind, txt in hits:
                ok, _ = is_clean(addr, 4)
                print(f"  0x{addr:08x} ({kind}): {txt} [clean={ok}]")
    elif cmd == "xref_range":
        lo, hi = int(sys.argv[2], 16), int(sys.argv[3], 16)
        insns = find_code_insns()
        hits = []
        for ins in insns:
            if ins.resolved_addr is not None and lo <= ins.resolved_addr <= hi:
                hits.append((ins.addr, ins.resolved_addr, ins.resolved_kind, ins.text()))
        print(f"=== XRefs to 0x{lo:08x}..0x{hi:08x} ({len(hits)}) ===")
        for addr, tgt, kind, txt in hits:
            ok, _ = is_clean(addr, 4)
            s = get_strings().get(tgt, "")
            s_ann = f"  str={s!r}" if s else ""
            print(f"  0x{addr:08x} -> 0x{tgt:08x} ({kind}): {txt}{s_ann} [clean={ok}]")
    elif cmd == "userpref":
        scan_userpref()


if __name__ == "__main__":
    main()