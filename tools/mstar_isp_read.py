#!/usr/bin/env python3
"""
STRICTLY READ-ONLY MStar/MediaTek I2C-ISP SPI Flash Reader for INNOCN 32M2V.

Hardware safety invariants (enforced in code):
  1. Only bus '/dev/i2c-3' and slave address 0x49 are allowed.
  2. Only read-only SPI commands are permitted:
       - 0x9F (RDID, 1 byte)
       - 0x05 (RDSR, 1 byte)
       - 0x03 (READ, 4 bytes: cmd + 24-bit addr)
     All write/erase/status-write commands are rejected before any I/O.
  3. Every ISP session is wrapped in try/finally that sends 0x12 (CS high)
     and 0x24 (EXIT ISP) so the monitor is never left stuck in ISP mode.

Protocol note (verified on hardware):
  - After sending [0x10, 0x03, a2, a1, a0], send [0x11] ONCE to enter SPI read
    mode, then call os.read(fd, chunk) repeatedly while CS remains low.
  - Resending [0x11] between chunks while CS is low causes the MStar I2C-to-SPI
    bridge to prefetch/skip 1 byte per extra [0x11] command!
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import hashlib
import os
import sys
import time
from typing import Callable, Optional

# Hardware constants
ALLOWED_BUS = "/dev/i2c-3"
ALLOWED_SLAVE_ADDR = 0x49
FLASH_SIZE = 0x800000  # 8 MiB (MX25L64xx)

# Linux i2c-dev ioctls
I2C_SLAVE = 0x0703
I2C_RDWR = 0x0707
I2C_M_RD = 0x0001

# MStar ISP bridge opcodes
ISP_ENTER_SEQ = b"MSTAR"
ISP_SPI_WRITE = 0x10
ISP_SPI_READ = 0x11
ISP_SPI_CS_HIGH = 0x12
ISP_EXIT = 0x24

# Strict allowlist of READ-ONLY SPI flash commands and exact TX lengths
ALLOWED_SPI_CMDS = {
    0x9F: 1,  # RDID
    0x05: 1,  # RDSR (Status Register 1)
    0x03: 4,  # READ (0x03 + 3-byte address)
}


class I2CMsg(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_uint16),
        ("flags", ctypes.c_uint16),
        ("len", ctypes.c_uint16),
        ("buf", ctypes.POINTER(ctypes.c_uint8)),
    ]


class I2CRdwrIoctlData(ctypes.Structure):
    _fields_ = [
        ("msgs", ctypes.POINTER(I2CMsg)),
        ("nmsgs", ctypes.c_uint32),
    ]


class SafetyError(RuntimeError):
    """Raised when a forbidden bus, address, or SPI command is attempted."""


def _validate_spi_payload(payload: bytes) -> None:
    if not payload:
        raise SafetyError("Empty SPI command payload rejected")
    cmd = payload[0]
    if cmd not in ALLOWED_SPI_CMDS:
        raise SafetyError(
            f"BLOCKED non-read-only SPI command 0x{cmd:02X}! "
            f"Allowed: {[f'0x{c:02X}' for c in sorted(ALLOWED_SPI_CMDS)]}"
        )
    expected_len = ALLOWED_SPI_CMDS[cmd]
    if len(payload) != expected_len:
        raise SafetyError(
            f"BLOCKED SPI command 0x{cmd:02X} with unexpected length {len(payload)} "
            f"(expected {expected_len})"
        )


class MStarISP:
    """Strictly read-only MStar ISP context manager over /dev/i2c-3 @ 0x49."""

    def __init__(
        self,
        bus: str = ALLOWED_BUS,
        addr: int = ALLOWED_SLAVE_ADDR,
        use_rdwr: bool = False,
        enter_delay: float = 0.005,
    ) -> None:
        if bus != ALLOWED_BUS:
            raise SafetyError(f"Refusing to open bus {bus!r}; only {ALLOWED_BUS!r} is allowed")
        if addr != ALLOWED_SLAVE_ADDR:
            raise SafetyError(
                f"Refusing to target I2C slave 0x{addr:02X}; only 0x{ALLOWED_SLAVE_ADDR:02X} is allowed"
            )
        self.bus = bus
        self.addr = addr
        self.use_rdwr = use_rdwr
        self.enter_delay = enter_delay
        self._fd: Optional[int] = None
        self._in_isp: bool = False

    def __enter__(self) -> "MStarISP":
        fd = os.open(self.bus, os.O_RDWR)
        try:
            fcntl.ioctl(fd, I2C_SLAVE, self.addr)
            self._fd = fd
            self._enter_isp()
            return self
        except BaseException:
            self._safe_cleanup()
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._safe_cleanup()

    def _enter_isp(self) -> None:
        assert self._fd is not None
        os.write(self._fd, ISP_ENTER_SEQ)
        self._in_isp = True
        if self.enter_delay > 0:
            time.sleep(self.enter_delay)

    def _safe_cleanup(self) -> None:
        fd = self._fd
        if fd is None:
            return
        try:
            if self._in_isp:
                try:
                    os.write(fd, bytes([ISP_SPI_CS_HIGH]))
                except OSError as e:
                    print(f"[warn] CS high (0x12) during cleanup failed: {e}", file=sys.stderr)
                try:
                    os.write(fd, bytes([ISP_EXIT]))
                except OSError as e:
                    print(f"[warn] EXIT ISP (0x24) during cleanup failed: {e}", file=sys.stderr)
                self._in_isp = False
        finally:
            try:
                os.close(fd)
            finally:
                self._fd = None

    def _cs_high(self) -> None:
        assert self._fd is not None
        os.write(self._fd, bytes([ISP_SPI_CS_HIGH]))

    def _spi_write(self, payload: bytes) -> None:
        _validate_spi_payload(payload)
        assert self._fd is not None
        os.write(self._fd, bytes([ISP_SPI_WRITE]) + payload)

    def _spi_enter_read_mode(self) -> None:
        assert self._fd is not None
        os.write(self._fd, bytes([ISP_SPI_READ]))

    def _i2c_read_raw(self, length: int) -> bytes:
        if length <= 0:
            raise ValueError(f"length must be > 0, got {length}")
        assert self._fd is not None
        if self.use_rdwr:
            rx_buf = (ctypes.c_uint8 * length)()
            msgs = (I2CMsg * 1)(
                I2CMsg(addr=self.addr, flags=I2C_M_RD, len=length, buf=rx_buf),
            )
            ioctl_data = I2CRdwrIoctlData(msgs=msgs, nmsgs=1)
            fcntl.ioctl(self._fd, I2C_RDWR, ioctl_data)
            return bytes(rx_buf)
        data = os.read(self._fd, length)
        if len(data) != length:
            raise OSError(errno.EIO, f"Short I2C read: got {len(data)} of {length} bytes")
        return data

    def _spi_read_first_chunk_rdwr(self, length: int) -> bytes:
        assert self._fd is not None
        tx_buf = (ctypes.c_uint8 * 1)(ISP_SPI_READ)
        rx_buf = (ctypes.c_uint8 * length)()
        msgs = (I2CMsg * 2)(
            I2CMsg(addr=self.addr, flags=0, len=1, buf=tx_buf),
            I2CMsg(addr=self.addr, flags=I2C_M_RD, len=length, buf=rx_buf),
        )
        ioctl_data = I2CRdwrIoctlData(msgs=msgs, nmsgs=2)
        fcntl.ioctl(self._fd, I2C_RDWR, ioctl_data)
        return bytes(rx_buf)

    def rdid(self) -> bytes:
        try:
            self._spi_write(bytes([0x9F]))
            if self.use_rdwr:
                return self._spi_read_first_chunk_rdwr(3)
            self._spi_enter_read_mode()
            return self._i2c_read_raw(3)
        finally:
            self._cs_high()

    def rdsr(self) -> int:
        try:
            self._spi_write(bytes([0x05]))
            if self.use_rdwr:
                return self._spi_read_first_chunk_rdwr(1)[0]
            self._spi_enter_read_mode()
            return self._i2c_read_raw(1)[0]
        finally:
            self._cs_high()

    def read_block(self, addr: int, length: int, chunk_size: int = 256) -> bytes:
        if addr < 0 or length <= 0 or addr + length > FLASH_SIZE:
            raise ValueError(
                f"Address range [0x{addr:06X}, 0x{addr + length:06X}) out of 8 MiB flash bounds"
            )
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be > 0, got {chunk_size}")
        cmd = bytes([0x03, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF])
        out = bytearray()
        try:
            self._spi_write(cmd)
            remaining = length
            if self.use_rdwr:
                first = min(chunk_size, remaining)
                out.extend(self._spi_read_first_chunk_rdwr(first))
                remaining -= first
            else:
                self._spi_enter_read_mode()
            while remaining > 0:
                n = min(chunk_size, remaining)
                out.extend(self._i2c_read_raw(n))
                remaining -= n
        finally:
            self._cs_high()
        return bytes(out)

    def read_range(
        self,
        addr: int,
        length: int,
        chunk_size: int = 1024,
        block_size: int = 65536,
        progress_cb: Optional[Callable[[int, int, float], None]] = None,
    ) -> bytearray:
        if addr < 0 or length <= 0 or addr + length > FLASH_SIZE:
            raise ValueError(
                f"Address range [0x{addr:06X}, 0x{addr + length:06X}) out of 8 MiB flash bounds"
            )
        if block_size <= 0:
            raise ValueError(f"block_size must be > 0, got {block_size}")
        out = bytearray()
        t0 = time.monotonic()
        pos = addr
        end = addr + length
        while pos < end:
            blk_len = min(block_size, end - pos)
            out.extend(self.read_block(pos, blk_len, chunk_size=chunk_size))
            pos += blk_len
            if progress_cb is not None:
                progress_cb(pos - addr, length, time.monotonic() - t0)
        return out


def decode_rdid(rdid: bytes) -> str:
    known = {
        b"\xc2\x20\x17": "Macronix MX25L64xx (64 Mbit / 8 MiB)",
    }
    return known.get(rdid, f"Unknown JEDEC ID ({rdid.hex(' ')})")


def cmd_probe(args: argparse.Namespace) -> int:
    with MStarISP(use_rdwr=args.rdwr) as isp:
        rdid = isp.rdid()
        sr1 = isp.rdsr()
    print(f"RDID (0x9F): {rdid.hex(' ')} -> {decode_rdid(rdid)}")
    print(f"SR1  (0x05): 0x{sr1:02X} (WIP={sr1 & 1}, WEL={(sr1 >> 1) & 1}, BP={(sr1 >> 2) & 0xF})")
    if rdid != b"\xc2\x20\x17":
        print("WARNING: Unexpected RDID!", file=sys.stderr)
        return 1
    return 0


def _run_bench_mode(
    use_rdwr: bool,
    block_size: int,
    chunk_sizes: list[int],
    ref_data: bytes,
) -> list[dict]:
    test_len = len(ref_data)
    mode_name = "I2C_RDWR" if use_rdwr else "write+read"
    print(f"\n=== Benchmark mode: {mode_name}, block_size={block_size} bytes, test_len={test_len} bytes ===")

    results = []
    for cs in chunk_sizes:
        rec = {
            "mode": mode_name,
            "block_size": block_size,
            "chunk_size": cs,
            "ok": False,
            "match_ref": False,
            "kbps": 0.0,
            "est_8m_s": 0.0,
            "note": "",
        }
        try:
            with MStarISP(use_rdwr=use_rdwr) as isp:
                t0 = time.monotonic()
                d1 = bytes(isp.read_range(0x000000, test_len, chunk_size=cs, block_size=block_size))
                t1 = time.monotonic()
                d2 = bytes(isp.read_range(0x000000, test_len, chunk_size=cs, block_size=block_size))
                t2 = time.monotonic()
            dt = (t2 - t0) / 2.0
            match1 = d1 == ref_data
            match2 = d2 == ref_data
            match_both = match1 and match2 and (d1 == d2)
            kbps = (test_len / 1024.0) / dt if dt > 0 else 0.0
            est_8m = (FLASH_SIZE / 1024.0) / kbps if kbps > 0 else 0.0
            rec["ok"] = True
            rec["match_ref"] = match_both
            rec["kbps"] = kbps
            rec["est_8m_s"] = est_8m
            if not match_both:
                diff_pos = next((i for i in range(test_len) if d1[i] != ref_data[i]), -1)
                rec["note"] = f"MISMATCH (pass1={match1}, pass2={match2}, first_diff=0x{diff_pos:X})"
            else:
                rec["note"] = "PASS (2/2 exact match)"
        except OSError as e:
            err_name = errno.errorcode.get(e.errno, str(e.errno)) if e.errno else "OSError"
            rec["note"] = f"ERR {err_name}: {e.strerror or e}"
        except Exception as e:
            rec["note"] = f"ERR {type(e).__name__}: {e}"
        results.append(rec)
        print(
            f"  chunk={cs:4d} | match={'PASS' if rec['match_ref'] else 'FAIL':4s} | "
            f"{rec['kbps']:7.2f} KiB/s | est 8MiB: {rec['est_8m_s']:6.1f}s | {rec['note']}"
        )
    return results


def cmd_bench(args: argparse.Namespace) -> int:
    test_len = 8192
    # Ground-truth reference: 128 independent 64-byte CS transactions (explicit 0x03 per 64B)
    print("Building ground-truth 8 KiB reference @ 0x000000 (128x independent 64B 0x03 reads)...")
    with MStarISP(use_rdwr=False) as isp:
        rdid = isp.rdid()
        sr1 = isp.rdsr()
        if rdid != b"\xc2\x20\x17":
            raise RuntimeError(f"Unexpected RDID before benchmark: {rdid.hex(' ')}")
        print(f"Verified RDID={rdid.hex(' ')}, SR1=0x{sr1:02X}")
        t0 = time.monotonic()
        ref1 = bytes(isp.read_range(0x000000, test_len, chunk_size=64, block_size=64))
        t1 = time.monotonic()
        ref2 = bytes(isp.read_range(0x000000, test_len, chunk_size=64, block_size=64))
        t2 = time.monotonic()
        if ref1 != ref2:
            raise RuntimeError("Ground-truth 64B independent reads did not match each other!")
        ref_kbps = (test_len / 1024.0) / ((t2 - t0) / 2.0)
        print(
            f"Ground-truth 8 KiB verified (2/2 match, {ref_kbps:.2f} KiB/s, "
            f"sha256={hashlib.sha256(ref1).hexdigest()[:16]}..., "
            f"non_ff={sum(b != 0xFF for b in ref1)}, non_00={sum(b != 0x00 for b in ref1)})"
        )

    chunk_sizes = [64, 128, 240, 255, 512, 1024, 2048, 4096]
    if args.test_8192:
        chunk_sizes.append(8192)
    all_results = []
    all_results.extend(_run_bench_mode(False, args.block_size, chunk_sizes, ref1))
    if args.also_rdwr:
        all_results.extend(_run_bench_mode(True, args.block_size, chunk_sizes, ref1))
    if args.compare_4k_block and args.block_size != 4096:
        passing = [r for r in all_results if r["match_ref"]]
        if passing:
            best = max(passing, key=lambda r: r["kbps"])
            all_results.extend(
                _run_bench_mode(
                    best["mode"] == "I2C_RDWR",
                    4096,
                    [min(best["chunk_size"], 4096)],
                    ref1,
                )
            )

    passing = [r for r in all_results if r["match_ref"]]
    if passing:
        best = max(passing, key=lambda r: r["kbps"])
        print(
            f"\nFASTEST VERIFIED: mode={best['mode']} chunk_size={best['chunk_size']} "
            f"block_size={best['block_size']} -> {best['kbps']:.2f} KiB/s "
            f"(est 8 MiB: {best['est_8m_s']:.1f}s / {best['est_8m_s']/60.0:.2f} min)"
        )
        return 0
    print("\nNO PASSING CHUNK SIZE FOUND!", file=sys.stderr)
    return 1


def cmd_read(args: argparse.Namespace) -> int:
    addr = int(args.addr, 16)
    length = int(args.length, 16)
    outpath = args.outfile

    os.makedirs(os.path.dirname(os.path.abspath(outpath)), exist_ok=True)
    last_print = [0.0]

    def progress(done: int, total: int, elapsed: float) -> None:
        now = time.monotonic()
        if done == total or (now - last_print[0]) >= 0.5:
            last_print[0] = now
            pct = 100.0 * done / total
            kbps = (done / 1024.0) / elapsed if elapsed > 0 else 0.0
            eta = ((total - done) / 1024.0) / kbps if kbps > 0 else 0.0
            print(
                f"\r  0x{addr:06X}+0x{done:06X} / 0x{total:06X} ({pct:5.1f}%) "
                f"{kbps:6.2f} KiB/s ETA {eta:5.1f}s",
                end="",
                flush=True,
            )

    t0 = time.monotonic()
    with MStarISP(use_rdwr=args.rdwr) as isp:
        rdid = isp.rdid()
        if rdid != b"\xc2\x20\x17":
            raise RuntimeError(f"Unexpected RDID: {rdid.hex(' ')}")
        data = isp.read_range(
            addr,
            length,
            chunk_size=args.chunk_size,
            block_size=args.block_size,
            progress_cb=progress,
        )
    elapsed = time.monotonic() - t0
    print()

    with open(outpath, "wb") as f:
        f.write(data)
    digest = hashlib.sha256(data).hexdigest()
    kbps = (len(data) / 1024.0) / elapsed if elapsed > 0 else 0.0
    print(
        f"Saved {len(data)} bytes (0x{addr:06X}..0x{addr + length:06X}) to {outpath} "
        f"in {elapsed:.2f}s ({kbps:.2f} KiB/s), sha256={digest}"
    )
    return 0


def cmd_scan_banks(args: argparse.Namespace) -> int:
    stride = int(args.stride, 16)
    sample_size = args.sample_size
    outpath = args.outfile
    os.makedirs(os.path.dirname(os.path.abspath(outpath)), exist_ok=True)

    num_banks = FLASH_SIZE // stride
    buf = bytearray()
    t0 = time.monotonic()
    statuses = []
    with MStarISP(use_rdwr=args.rdwr) as isp:
        rdid = isp.rdid()
        if rdid != b"\xc2\x20\x17":
            raise RuntimeError(f"Unexpected RDID: {rdid.hex(' ')}")
        for i in range(num_banks):
            addr = i * stride
            sample = isp.read_block(addr, sample_size, chunk_size=min(args.chunk_size, sample_size))
            buf.extend(sample)
            if all(b == 0xFF for b in sample):
                tag = "FF"
            elif all(b == 0x00 for b in sample):
                tag = "00"
            else:
                tag = "DATA"
            statuses.append((i, addr, tag, sample))
    elapsed = time.monotonic() - t0

    with open(outpath, "wb") as f:
        f.write(buf)

    print(f"Scanned {num_banks} banks ({sample_size}B each, total {len(buf)}B) in {elapsed:.2f}s -> {outpath}")
    sym = {"FF": ".", "00": "0", "DATA": "#"}
    print("\nBank map (1 char = 64 KiB; '#' = populated, '.' = 0xFF blank, '0' = 0x00):")
    for row in range(0, num_banks, 16):
        base = row * stride
        chars = "".join(sym[statuses[j][2]] for j in range(row, min(row + 16, num_banks)))
        print(f"  0x{base:06X}: {chars}")

    print("\nCoalesced bank ranges:")
    start = 0
    while start < num_banks:
        tag = statuses[start][2]
        end = start + 1
        while end < num_banks and statuses[end][2] == tag:
            end += 1
        a0 = start * stride
        a1 = end * stride
        count = end - start
        print(f"  0x{a0:06X} - 0x{a1 - 1:06X} ({count:3d} banks, {count * stride // 1024:4d} KiB): {tag}")
        start = end
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Strictly read-only MStar I2C-ISP SPI flash reader")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("probe", help="Verify RDID (0x9F) and SR1 (0x05)")
    sp.add_argument("--rdwr", action="store_true", help="Use I2C_RDWR ioctl instead of write+read")
    sp.set_defaults(func=cmd_probe)

    sb = sub.add_parser("bench", help="Benchmark chunk sizes and verify 8 KiB reads")
    sb.add_argument("--block-size", type=int, default=8192, help="CS block size in bytes (default: 8192)")
    sb.add_argument("--also-rdwr", action="store_true", help="Also benchmark I2C_RDWR ioctl")
    sb.add_argument("--compare-4k-block", action="store_true", help="Also compare 4 KiB CS block size")
    sb.add_argument("--test-8192", action="store_true", help="Also test 8192-byte chunk size")
    sb.set_defaults(func=cmd_bench)

    sr = sub.add_parser("read", help="Read arbitrary SPI flash range to file")
    sr.add_argument("addr", help="Start address in hex (e.g. 0x000000)")
    sr.add_argument("length", help="Length in hex (e.g. 0x1000)")
    sr.add_argument("outfile", help="Output binary path")
    sr.add_argument("--chunk-size", type=int, default=4096, help="I2C read chunk size (default: 4096)")
    sr.add_argument("--block-size", type=int, default=65536, help="CS block size (default: 65536)")
    sr.add_argument("--rdwr", action="store_true", help="Use I2C_RDWR ioctl")
    sr.set_defaults(func=cmd_read)

    ss = sub.add_parser("scan-banks", help="Sample every 64 KiB bank across 8 MiB flash")
    ss.add_argument("outfile", help="Output concatenated samples file")
    ss.add_argument("--chunk-size", type=int, default=64, help="I2C read chunk size (default: 64)")
    ss.add_argument("--sample-size", type=int, default=64, help="Bytes per bank (default: 64)")
    ss.add_argument("--stride", default="0x10000", help="Bank stride in hex (default: 0x10000)")
    ss.add_argument("--rdwr", action="store_true", help="Use I2C_RDWR ioctl")
    ss.set_defaults(func=cmd_scan_banks)

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())