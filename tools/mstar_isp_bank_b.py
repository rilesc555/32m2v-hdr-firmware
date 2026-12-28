#!/usr/bin/env python3
"""
Safe Bank-B-only MStar I2C-ISP SPI NOR flasher for Macronix MX25L64xx (c2 20 17).
HARD GUARDRAIL: Strictly refuses any erase or write below 0x2E0000 (Bank A is untouchable).
"""
import argparse, fcntl, hashlib, os, pathlib, sys, time

I2C_DEV = "/dev/i2c-3"
ISP_ADDR = 0x49
I2C_SLAVE = 0x0703

BANK_B_MIN = 0x2E0000
FLASH_SIZE = 0x800000

CMD_WREN = 0x06
CMD_RDSR = 0x05
CMD_READ = 0x03
CMD_PP   = 0x02
CMD_SE   = 0x20  # 4 KiB sector erase
CMD_BE64 = 0xD8  # 64 KiB block erase
CMD_RDID = 0x9F

class MStarISP:
    def __init__(self, dev=I2C_DEV):
        self.dev = dev
        self.fd = None
        self.entered = False

    def __enter__(self):
        self.fd = os.open(self.dev, os.O_RDWR)
        fcntl.ioctl(self.fd, I2C_SLAVE, ISP_ADDR)
        os.write(self.fd, b"MSTAR")
        self.entered = True
        rdid = self.rdid()
        if rdid != bytes([0xC2, 0x20, 0x17]):
            raise RuntimeError(f"Unexpected JEDEC RDID: {rdid.hex(' ')} (expected c2 20 17)")
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            if self.entered:
                try: os.write(self.fd, bytes([0x12]))
                except Exception: pass
                try: os.write(self.fd, bytes([0x24]))
                except Exception: pass
                self.entered = False
            os.close(self.fd)
            self.fd = None

    def cs_high(self):
        os.write(self.fd, bytes([0x12]))

    def spi_tx(self, data: bytes):
        os.write(self.fd, bytes([0x10]) + data)

    def spi_rx(self, n: int) -> bytes:
        os.write(self.fd, bytes([0x11]))
        return os.read(self.fd, n)

    def rdid(self) -> bytes:
        self.spi_tx(bytes([CMD_RDID]))
        out = self.spi_rx(3)
        self.cs_high()
        return out

    def rdsr(self) -> int:
        self.spi_tx(bytes([CMD_RDSR]))
        out = self.spi_rx(1)[0]
        self.cs_high()
        return out

    def wait_wip(self, timeout_s=10.0):
        t0 = time.monotonic()
        while True:
            sr = self.rdsr()
            if (sr & 0x01) == 0:
                return sr
            if time.monotonic() - t0 > timeout_s:
                raise TimeoutError(f"WIP timeout (SR1=0x{sr:02x})")
            time.sleep(0.005)

    def wren(self):
        self.spi_tx(bytes([CMD_WREN]))
        self.cs_high()

    def read_range(self, addr: int, length: int, chunk=4096, block=65536) -> bytes:
        out = bytearray()
        pos = addr
        end = addr + length
        while pos < end:
            b_end = min(end, pos + block)
            self.spi_tx(bytes([CMD_READ, (pos >> 16) & 0xFF, (pos >> 8) & 0xFF, pos & 0xFF]))
            while pos < b_end:
                n = min(chunk, b_end - pos)
                data = self.spi_rx(n)
                if len(data) != n:
                    raise IOError(f"Short SPI read at 0x{pos:06x}: got {len(data)}/{n}")
                out.extend(data)
                pos += n
            self.cs_high()
        return bytes(out)

    def _guard_bank_b(self, addr: int, length: int):
        if addr < BANK_B_MIN or length <= 0 or (addr + length) > FLASH_SIZE:
            raise ValueError(f"REFUSED: write/erase 0x{addr:06x}+0x{length:x} violates Bank-B-only guardrail (>= 0x{BANK_B_MIN:06x})")

    def erase_4k(self, addr: int):
        assert (addr & 0xFFF) == 0
        self._guard_bank_b(addr, 0x1000)
        self.wren()
        self.spi_tx(bytes([CMD_SE, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF]))
        self.cs_high()
        self.wait_wip(5.0)

    def erase_64k(self, addr: int):
        assert (addr & 0xFFFF) == 0
        self._guard_bank_b(addr, 0x10000)
        self.wren()
        self.spi_tx(bytes([CMD_BE64, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF]))
        self.cs_high()
        self.wait_wip(10.0)

    def page_program(self, addr: int, data: bytes):
        n = len(data)
        assert 1 <= n <= 256
        assert ((addr & 0xFF) + n) <= 256, "Page program cannot cross 256-byte page boundary"
        self._guard_bank_b(addr, n)
        self.wren()
        self.spi_tx(bytes([CMD_PP, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF]) + data)
        self.cs_high()
        self.wait_wip(2.0)

def cmd_canary(args):
    addr = 0x7F0000
    with MStarISP() as isp:
        print(f"RDID OK, SR1=0x{isp.rdsr():02x}")
        before = isp.read_range(addr, 4096, chunk=256)
        if before != b"\xff" * 4096:
            raise RuntimeError(f"Canary sector 0x{addr:06x} is NOT blank! Aborting.")
        print(f"Canary 0x{addr:06x} confirmed 100% 0xFF")

        # Test 256-byte page program & 128-byte page program
        for sz, off in [(128, 0), (256, 256)]:
            pat = bytes((i * 37 + sz) & 0xFF for i in range(sz))
            t0 = time.monotonic()
            try:
                isp.page_program(addr + off, pat)
                dt = (time.monotonic() - t0) * 1000
                got = isp.read_range(addr + off, sz, chunk=sz)
                ok = (got == pat)
                print(f"PP {sz}B @ 0x{addr+off:06x}: {dt:.1f}ms ({sz/(dt/1000)/1024:.2f} KiB/s) match={ok}")
            except Exception as e:
                print(f"PP {sz}B @ 0x{addr+off:06x}: FAILED ({e})")

        # Clean up canary sector
        t0 = time.monotonic()
        isp.erase_4k(addr)
        dt = (time.monotonic() - t0) * 1000
        after = isp.read_range(addr, 4096, chunk=256)
        assert after == b"\xff" * 4096, "Canary sector failed to erase back to 0xFF!"
        print(f"SE 4K @ 0x{addr:06x}: {dt:.1f}ms, verified back to 100% 0xFF")

def cmd_flash_bank_b(args):
    img = pathlib.Path(args.image).read_bytes()
    sha_img = hashlib.sha256(img).hexdigest()
    expected = args.expected_sha256
    if expected and sha_img != expected:
        raise RuntimeError(f"SHA256 mismatch: {sha_img} != {expected}")
    base = BANK_B_MIN
    page_sz = args.page_size
    assert page_sz in (128, 256)
    end = base + len(img)
    end_64k = (end + 0xFFFF) & ~0xFFFF
    n_blocks = (end_64k - base) // 0x10000
    print(f"Flashing {args.image} ({len(img)} B, sha256={sha_img}) -> Bank B 0x{base:06x}..0x{end:06x} (page={page_sz}B, blocks={n_blocks})")

    with MStarISP() as isp:
        sr = isp.rdsr()
        if sr != 0:
            raise RuntimeError(f"Unexpected SR1=0x{sr:02x} before flash (write-protect set?)")

        # 1. Check if Bank B is already erased; erase only non-0xFF 64K blocks (or always erase all 46 blocks? Quick 18s erase guarantees clean 0xFF!)
        t_erase = time.monotonic()
        for b in range(n_blocks):
            baddr = base + b * 0x10000
            isp.erase_64k(baddr)
            if (b + 1) % 10 == 0 or (b + 1) == n_blocks:
                print(f"  Erased {b+1}/{n_blocks} 64K blocks (0x{baddr:06x}) in {time.monotonic()-t_erase:.1f}s", flush=True)

        # 2. Program pages: write 0x2F0000..end FIRST, then 0x2E0000..0x2EFFFF LAST (atomic Bank B activation!)
        ranges = [(0x10000, len(img)), (0x0, min(0x10000, len(img)))]
        total_prog_pages = 0
        skipped_ff_pages = 0
        t_prog = time.monotonic()
        ff_page = b"\xff" * page_sz
        written_bytes = 0
        for r_start, r_end in ranges:
            pos = r_start
            while pos < r_end:
                chunk = img[pos:min(r_end, pos + page_sz)]
                if chunk == b"\xff" * len(chunk):
                    skipped_ff_pages += 1
                else:
                    isp.page_program(base + pos, chunk)
                    total_prog_pages += 1
                    written_bytes += len(chunk)
                    if total_prog_pages % 512 == 0:
                        elapsed = time.monotonic() - t_prog
                        rate = written_bytes / elapsed / 1024.0
                        pct = 100.0 * (total_prog_pages + skipped_ff_pages) / ((len(img) + page_sz - 1) // page_sz)
                        print(f"  Programmed {total_prog_pages} pages ({written_bytes/1024:.0f} KiB, {pct:.1f}%) @ {rate:.2f} KiB/s", flush=True)
                pos += len(chunk)
        t_prog_dur = time.monotonic() - t_prog
        print(f"Programmed {total_prog_pages} pages (skipped {skipped_ff_pages} blank 0xFF pages) in {t_prog_dur:.1f}s ({written_bytes/t_prog_dur/1024:.2f} KiB/s)", flush=True)

        # 3. Full readback verification of Bank B
        t_ver = time.monotonic()
        rb = isp.read_range(base, len(img), chunk=4096, block=4096)
        t_ver_dur = time.monotonic() - t_ver
        sha_rb = hashlib.sha256(rb).hexdigest()
        print(f"Verified readback ({len(rb)} B) in {t_ver_dur:.1f}s ({len(rb)/t_ver_dur/1024:.2f} KiB/s), sha256={sha_rb}", flush=True)
        if rb != img:
            mismatches = [i for i in range(len(img)) if rb[i] != img[i]]
            raise RuntimeError(f"READBACK MISMATCH! {len(mismatches)} differing bytes, first at +0x{mismatches[0]:06x}!")
        print("BANK B FLASH + FULL READBACK VERIFICATION: 100% PASS!", flush=True)

def cmd_rollback_bank_b(args):
    """Instantly revert to untouched stock Bank A by erasing Bank B's first 4K sector (0x2E0000)."""
    with MStarISP() as isp:
        isp.erase_4k(BANK_B_MIN)
        chk = isp.read_range(BANK_B_MIN, 4096, chunk=256)
        assert chk == b"\xff" * 4096
        print("Erased Bank B header (0x2E0000..0x2E1000) -> sBoot will boot untouched stock Bank A on next power cycle.")

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("canary")
    pf = sub.add_parser("flash-bank-b")
    pf.add_argument("image")
    pf.add_argument("--page-size", type=int, default=256)
    pf.add_argument("--expected-sha256", default="")
    sub.add_parser("rollback-bank-b")
    args = p.parse_args()
    if args.cmd == "canary":
        cmd_canary(args)
    elif args.cmd == "flash-bank-b":
        cmd_flash_bank_b(args)
    elif args.cmd == "rollback-bank-b":
        cmd_rollback_bank_b(args)

if __name__ == "__main__":
    main()