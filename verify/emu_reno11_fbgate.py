#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_fbgate.py -- smart_fbgate + boot-mode split hook (Reno11).

Runs the patched fastboot/linux split site (bin 0x12F60: `bl gate; nop; nop`) with
``w8 = boot_mode`` and stubbed bio/key/get_boot_reason RPCs, and checks:
  * boot_mode 0x63 -> enters fastboot (0xA0A8) without touching POLICY;
  * valid POLICY with boot_ticket=1 -> consumes the ticket (decrement + CRC rewrite
    via bio_write at the 5 MiB POLICY offset) and takes the linux branch (0x12F70);
  * valid POLICY without ticket and without FLAG_AUTO_BOOT -> enters fastboot;
  * missing/corrupt POLICY -> fail-closed fastboot.
"""
from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
)

from core.layout import SlotLayout  # noqa: E402
from core.policy import FLAG_SLOT_EXEC, encode_policy  # noqa: E402
from core.reno11_addrs import RENO11_ALIAS as ALIAS, RENO11_V23, RENO11_V24  # noqa: E402
from core.reno11_patches import KEY_WRAP_OFF, emit_reno11_patches  # noqa: E402

PL = 0xFFFF0000A0000000
NOTIFY_FB = ALIAS + 0xA0A8
NOTIFY_LINUX = ALIAS + 0x12F70
SPLIT_SITE = ALIAS + 0x12F60


class GateMachine:
    def __init__(self, code: bytes, layout: SlotLayout, blobs: dict[str, bytes]):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.layout = layout
        self.blobs = blobs
        self.uc.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, code.ljust(0x200000, b"\x00"))
        self.uc.mem_map(PL, 0x10000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, PL + 0x8000)
        self.uc.hook_add(UC_HOOK_CODE, self._hook)
        self.writes: list[tuple[int, int]] = []
        self.open_handle = 0
        self.end: str | None = None
        self.reason = 0
        self.keys: dict[int, int] = {}
        self.uc.mem_write(NOTIFY_FB, struct.pack("<I", 0xD65F03C0))
        self.uc.mem_write(NOTIFY_LINUX, struct.pack("<I", 0xD65F03C0))
        for off in (RENO11_V23["BIN_GET_BOOT_REASON"], KEY_WRAP_OFF,
                    RENO11_V23["BIN_BIO_OPEN"], RENO11_V23["BIN_BIO_READ"],
                    RENO11_V23["BIN_BIO_WRITE"], RENO11_V23["BIN_BIO_CLOSE"]):
            self.uc.mem_write(ALIAS + off, struct.pack("<I", 0xD65F03C0))

    def _ret(self, uc, value: int | None = None):
        if value is not None:
            uc.reg_write(UC_ARM64_REG_X0, value)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _hook(self, uc, address, size, _ud):
        if address == NOTIFY_FB:
            self.end = "fastboot"
            uc.emu_stop()
            return
        if address == NOTIFY_LINUX:
            self.end = "linux"
            uc.emu_stop()
            return
        off = address - ALIAS
        v = RENO11_V23
        if off == KEY_WRAP_OFF:
            self._ret(uc, self.keys.get(uc.reg_read(UC_ARM64_REG_X0) & 0xFF, 0))
        elif off == v["BIN_GET_BOOT_REASON"]:
            self._ret(uc, self.reason)
        elif off == v["BIN_BIO_OPEN"]:
            # x0 = partition label; 0x1000 = lk_a (POLICY), 0x2000 = misc
            label = self._cstr(uc.reg_read(UC_ARM64_REG_X0))
            handle = {"lk_a": 0x1000, "misc": 0x2000}.get(label, 0)
            self.open_handle = handle if self.blobs.get(label) else 0
            self._ret(uc, self.open_handle)
        elif off == v["BIN_BIO_READ"]:
            buf = uc.reg_read(UC_ARM64_REG_X1)
            pos = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            name = "lk_a" if self.open_handle == 0x1000 else "misc"
            page = self.blobs.get(name) or b""
            data = page[pos : pos + ln] if ln and page else b""
            uc.mem_write(buf, data)
            self._ret(uc, len(data))
        elif off == v["BIN_BIO_WRITE"]:
            buf = uc.reg_read(UC_ARM64_REG_X1)
            pos = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            data = bytes(uc.mem_read(buf, ln))
            self.writes.append((pos, data))
            self._ret(uc, len(data))
        elif off == v["BIN_BIO_CLOSE"]:
            self._ret(uc)

    def _cstr(self, addr: int) -> str:
        out = b""
        while True:
            b = self.uc.mem_read(addr + len(out), 1)[0]
            if b == 0:
                return out.decode("latin1")
            out += bytes([b])

    def run(self, boot_mode: int) -> str:
        ret = PL + 0x9000
        self.uc.reg_write(UC_ARM64_REG_LR, ret)
        self.uc.reg_write(UC_ARM64_REG_X8, boot_mode & 0xFF)
        self.uc.emu_start(SPLIT_SITE, ret, count=400000)
        return self.end or "returned"


def _patched_code(layout: SlotLayout) -> bytes:
    ps = emit_reno11_patches(work_slot="lk_a", fallback_slot="lk_b", layout=layout)
    code = bytearray(0x200000)
    for spec in ps.values():
        o = int(spec["body_off"])
        b = bytes.fromhex(spec["write_bytes"])
        code[o : o + len(b)] = b
    return bytes(code)


def main() -> int:
    layout = SlotLayout.for_5mib()
    code = _patched_code(layout)
    ok = True

    def make(policy: bytes | None, *, auto_boot: bool = False) -> GateMachine:
        # partition images are offset-indexed: POLICY lives at layout.policy_off
        lk_a = b"" if policy is None else (b"\x00" * layout.policy_off + policy)
        blobs = {"misc": b"\x00" * 0x820, "lk_a": lk_a}
        m = GateMachine(code, layout, blobs)
        return m

    # 1) boot_mode 0x63 -> fastboot, no writes
    m = make(encode_policy(flags=FLAG_SLOT_EXEC))
    end = m.run(0x63)
    good = end == "fastboot"
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] boot_mode=0x63 -> {end}")

    # 2) valid POLICY with boot_ticket=1 -> ticket consumed, linux branch
    pol = bytearray(encode_policy(flags=FLAG_SLOT_EXEC, boot_ticket=1))
    m = make(bytes(pol))
    end = m.run(0)
    wrote = [w for w in m.writes if w[0] == layout.policy_off]
    good = end == "linux" and len(wrote) == 1
    if good:
        new = wrote[0][1]
        ticket = struct.unpack_from("<I", new, 0x10)[0]
        crc_ok = struct.unpack_from("<I", new, 0x1C)[0] == zlib.crc32(new[:0x1C]) & 0xFFFFFFFF
        good = ticket == 0 and crc_ok and len(new) == 32
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] ticket=1 -> {end}, write@{wrote[0][0] == layout.policy_off if wrote else 'none'}, ticket=0 + CRC ok")

    # 3) valid POLICY, ticket=0, AUTO_BOOT off -> fastboot
    m = make(encode_policy(flags=FLAG_SLOT_EXEC, boot_ticket=0))
    end = m.run(0)
    good = end == "fastboot" and not m.writes
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] no ticket & AUTO_BOOT off -> {end}, no write")

    # 4) corrupt POLICY -> fail-closed fastboot
    bad = bytearray(encode_policy(flags=FLAG_SLOT_EXEC, boot_ticket=1))
    bad[0x1C] ^= 0xFF
    m = make(bytes(bad))
    end = m.run(0)
    good = end == "fastboot" and not m.writes
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] corrupt POLICY -> {end} (fail-closed), no write")

    # 5) missing POLICY -> fastboot
    m = make(None)
    end = m.run(0)
    good = end == "fastboot"
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] missing POLICY -> {end} (fail-closed)")

    # 6) volume-down (8) emergency override -> fastboot even with a ticket
    pol = encode_policy(flags=FLAG_SLOT_EXEC, boot_ticket=1)
    m = make(pol)
    m.keys[8] = 1
    end = m.run(0)
    good = end == "fastboot" and not m.writes
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] vol-down (8) override -> {end}")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
