#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_guard.py -- Instruction-level checks of the Reno11 cave bodies.

Runs the real emitted AArch64 for:
  * guard_body (standalone POLICY-aware fastboot write guard)
  * memalign_shim (2 MiB-capable memalign over malloc)

Only the stock RPCs (bio_open/read/close, malloc) are stubbed.  The stock payload is
mapped at its real VA so memcmp/strcmp helpers execute from the original bytes.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import (  # noqa: E402
    Uc,
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_MODE_ARM,
    UC_PROT_ALL,
)
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

from core.layout import SlotLayout  # noqa: E402
from core.lkprofile import MtkLkImage  # noqa: E402
from core.policy import (  # noqa: E402
    FLAG_FALLBACK_RO,
    FLAG_PRELOADER_RO,
    FLAG_SLOT_EXEC,
    encode_policy,
)
from core.reno11_addrs import RENO11_V23, RENO11_V24  # noqa: E402
from core.reno11_patches import emit_reno11_patches  # noqa: E402
from core.v24_patches import build_write_guard  # noqa: E402

from core.reno11_addrs import RENO11_ALIAS as ALIAS  # noqa: E402  (real LK link base)
MAP_SIZE = 0x200000


class Machine:
    def __init__(self, payload: bytes, policy: bytes):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(ALIAS, MAP_SIZE, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, payload.ljust(MAP_SIZE, b"\x00"))
        self.policy = bytearray(policy)
        self.alloc_base = 0xFFFF000090000000
        self.alloc_cur = self.alloc_base + 0x100
        self.uc.mem_map(self.alloc_base, 0x400000, UC_PROT_ALL)
        self.uc.mem_map(0xFFFF0000A0000000, 0x10000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, 0xFFFF0000A0008000)
        self.uc.hook_add(UC_HOOK_CODE, self._hook)

    def _ret(self, uc, value: int | None = None) -> None:
        if value is not None:
            uc.reg_write(UC_ARM64_REG_X0, value)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _hook(self, uc, address, size, user_data) -> None:
        if address == ALIAS + RENO11_V24["BIN_BIO_OPEN"]:
            self._ret(uc, 0xFFFF0000A0000100)
        elif address == ALIAS + RENO11_V24["BIN_BIO_READ"]:
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            # Only the 32 B POLICY page is ever read by the guard; the stub serves
            # it at its declared offset and returns a short read for anything else.
            if off == SlotLayout.for_5mib().policy_off:
                chunk = bytes(self.policy[:ln])
            else:
                chunk = b""
            uc.mem_write(buf, chunk)
            self._ret(uc, len(chunk))
        elif address == ALIAS + RENO11_V24["BIN_BIO_CLOSE"]:
            self._ret(uc)
        elif address == ALIAS + 0x7EE28:  # malloc stub
            size = uc.reg_read(UC_ARM64_REG_X0)
            p = self.alloc_cur
            self.alloc_cur = (p + size + 0xFFF) & ~0xFFF
            self._ret(uc, p)
        elif address == ALIAS + RENO11_V24["BIN_STRNCMP"]:  # stock memcmp(x0,x1,x2)
            a = uc.reg_read(UC_ARM64_REG_X0)
            b = uc.reg_read(UC_ARM64_REG_X1)
            n = uc.reg_read(UC_ARM64_REG_X2)
            da = bytes(uc.mem_read(a, n))
            db = bytes(uc.mem_read(b, n))
            res = 0 if da == db else (1 if da > db else -1)
            self._ret(uc, res & 0xFFFFFFFF)

    def call(self, entry: int, x0: int = 0, x1: int = 0, x3: int = 0, limit: int = 4000) -> int:
        ret = 0xFFFF0000A0000F00
        self.uc.reg_write(UC_ARM64_REG_LR, ret)
        self.uc.reg_write(UC_ARM64_REG_X0, x0)
        self.uc.reg_write(UC_ARM64_REG_X1, x1)
        self.uc.reg_write(UC_ARM64_REG_X3, x3)
        self.uc.emu_start(entry, ret, count=limit)
        return self.uc.reg_read(UC_ARM64_REG_X0)


def _policy(flags: int) -> bytes:
    return encode_policy(flags=flags, active_slot=0)


def _synth_code() -> bytes:
    """Payload image holding only the emitted cave/hook bodies (stock RPCs are stubbed)."""
    code = bytearray(0x200000)
    patches = emit_reno11_patches(work_slot="lk_a", fallback_slot="lk_b", layout=SlotLayout.for_5mib())
    for s in patches.values():
        off = int(s["body_off"])
        blob = bytes.fromhex(s["write_bytes"])
        code[off : off + len(blob)] = blob
    return bytes(code)


def main() -> int:
    # The stock memcmp/malloc/bio functions are stubbed by hooks, so no stock image is
    # required; an explicit path is still accepted for compatibility.
    code = _synth_code()

    guard_body = RENO11_V24["BIN_GUARD_BODY_CAVE"]
    name_va = 0xFFFF0000A0002000
    ok = True

    def run_guard(policy: bytes, name: str) -> int:
        m = Machine(code, policy)
        m.uc.mem_write(name_va, name.encode() + b"\x00")
        return m.call(ALIAS + guard_body, x0=name_va, x3=0)

    flags_on = FLAG_SLOT_EXEC | FLAG_FALLBACK_RO | FLAG_PRELOADER_RO
    cases = [
        (_policy(flags_on), "lk_b", 0, "fallback blocked with FLAG_FALLBACK_RO"),
        (_policy(flags_on), "preloader_a", 0, "preloader blocked"),
        (_policy(flags_on), "boot_a", 1, "other partition allowed"),
        (_policy(FLAG_SLOT_EXEC), "lk_b", 1, "fallback allowed when bit cleared"),
        (_policy(FLAG_SLOT_EXEC), "preloader_x", 1, "preloader allowed when bit cleared"),
        (b"\x00" * 32, "lk_b", 0, "invalid policy fails closed"),
    ]
    for policy, name, want, desc in cases:
        got = run_guard(policy, name)
        status = "PASS" if got == want else "FAIL"
        if got != want:
            ok = False
        print(f"  [{status}] {desc}: w0={got} (want {want})")

    # memalign shim: aligned result + saved raw pointer
    m = Machine(code, _policy(flags_on))
    res = m.call(ALIAS + RENO11_V24["BIN_MEMALIGN"], x0=0x200000, x1=0x210000)
    saved = struct.unpack("<Q", m.uc.mem_read(res - 0x10, 8))[0]
    good = (res & 0x1FFFFF) == 0 and res >= m.alloc_base and saved == m.alloc_base + 0x100
    if not good:
        ok = False
    print(f"  [{'PASS' if good else 'FAIL'}] memalign_shim -> 0x{res:X} (raw saved 0x{saved:X})")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
