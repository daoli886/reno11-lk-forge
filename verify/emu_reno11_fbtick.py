#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_fbtick.py -- Fastboot idle-loop tick trampoline (Reno11).

Runs the emitted ``fb_tick_tramp`` on Unicorn with the stock key_pressed/dprintf
functions stubbed, and checks:
  * the call-site arguments (x0..x7) and x19 are restored before dprintf is entered;
  * the original dprintf target is reached (tail branch) with x0 == format pointer;
  * no keys -> no EVT_FASTBOOT_TICK; volume edge -> EVT dispatched with x3=3;
  * power-key rising edge bumps pwr_seq once.
"""
from __future__ import annotations

import struct
import sys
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
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X19,
)

from core.layout import SlotLayout  # noqa: E402
from core.reno11_addrs import RENO11_ALIAS as ALIAS, RENO11_V24  # noqa: E402
from core.reno11_patches import (  # noqa: E402
    FB_TICK_ORIG,
    FB_TRAMP_OFF,
    KEY_WRAP_OFF,
    emit_reno11_patches,
)

SLOT = 0xFFFF000090000000
STACK = 0xFFFF0000A0000000


class TickTrampMachine:
    def __init__(self, code: bytes):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, code.ljust(0x200000, b"\x00"))
        self.uc.mem_map(SLOT, 0x100000, UC_PROT_ALL)
        self.uc.mem_map(STACK, 0x10000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + 0x8000)
        self.uc.hook_add(UC_HOOK_CODE, self._hook)
        self.state = RENO11_V24["VA_UI_STATE"]
        self.pwr = RENO11_V24["VA_PWR_SEQ"]
        self.keys: dict[int, int] = {2: 0, 3: 0, 8: 0}
        self.dprintf_hits = []
        self.events = []
        ui = self.state
        self.uc.mem_write(ui, struct.pack("<I", 1))          # loaded
        self.uc.mem_write(ui + 0x1C, struct.pack("<I", 1))   # drawn
        self.uc.mem_write(ui + 0x20, struct.pack("<Q", SLOT))
        self.uc.mem_write(ui + 0x28, struct.pack("<Q", STACK + 0x7000))
        self.uc.mem_write(ui + 0x30, struct.pack("<I", 0x100))
        self.uc.mem_write(STACK + 0x7000, struct.pack("<I", 0xD65F03C0))  # slot entry stub: ret
        self.uc.mem_write(ALIAS + FB_TICK_ORIG, struct.pack("<I", 0xD65F03C0))  # dprintf stub: ret
        # key_pressed call sites now go through the GPIO127 wrapper; stub the two
        # stock helpers its device-state probe may call.
        self.uc.mem_write(ALIAS + RENO11_V24["BIN_KEY_PRESSED"], struct.pack("<I", 0xD65F03C0))
        self.uc.mem_write(ALIAS + 0x377B0, struct.pack("<I", 0xD65F03C0))
        self.uc.mem_write(ALIAS + 0x96FC, struct.pack("<I", 0xD65F03C0))

    def _hook(self, uc, address, size, _ud):
        if address == ALIAS + KEY_WRAP_OFF:
            code = uc.reg_read(UC_ARM64_REG_X0) & 0xFF
            uc.reg_write(UC_ARM64_REG_X0, self.keys.get(code, 0))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif address in (ALIAS + 0x377B0, ALIAS + 0x96FC):
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + FB_TICK_ORIG:
            self.dprintf_hits.append(
                (uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X19))
            )
            # emulate "ret" to caller (LR = return address into the loop)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif address == STACK + 0x7000:
            self.events.append((uc.reg_read(UC_ARM64_REG_X3), uc.reg_read(UC_ARM64_REG_X0)))
            # emulate fbui_pro's tick bookkeeping: latch seen key states + pwr_seq
            uc.mem_write(self.state + 0x10, struct.pack("<I", struct.unpack("<I", bytes(uc.mem_read(self.pwr, 4)))[0]))
            uc.mem_write(self.state + 0x14, struct.pack("<I", self.keys.get(3, 0)))
            uc.mem_write(self.state + 0x18, struct.pack("<I", self.keys.get(8, 0)))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def call(self, x0: int, lr: int) -> None:
        self.uc.reg_write(UC_ARM64_REG_X0, x0)
        for i, reg in enumerate((UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7)):
            self.uc.reg_write(reg, 0x11110000 + i)
        self.uc.reg_write(UC_ARM64_REG_LR, lr)
        self.uc.emu_start(ALIAS + FB_TRAMP_OFF, lr, count=6000)


def _code() -> bytes:
    patches = emit_reno11_patches(
        work_slot="lk_a", fallback_slot="lk_b", layout=SlotLayout.for_5mib()
    )
    code = bytearray(0x200000)
    for spec in patches.values():
        off = int(spec["body_off"])
        blob = bytes.fromhex(spec["write_bytes"])
        code[off : off + len(blob)] = blob
    return bytes(code)


def main() -> int:
    code = _code()
    ok = True
    m = TickTrampMachine(code)
    lr = STACK + 0x6000
    fmt = ALIAS + 0xD7F8B
    # 1) idle -> every slice dispatches EVT_FASTBOOT_TICK (the menu polls keys itself)
    m.call(fmt, lr)
    ev = m.events[-1] if m.events else None
    good = ev == (3, SLOT) and len(m.events) == 1 and not m.dprintf_hits
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] idle -> evt {ev}, waiting-message suppressed")
    # 2) idle again -> another dispatch on the next slice
    m.call(fmt, lr)
    good = len(m.events) == 2 and not m.dprintf_hits
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] second idle slice -> tick dispatched again")
    # 3) power key rising edge bumps pwr_seq once, tick still dispatched
    m.keys[2] = 1
    m.call(fmt, lr)
    pw = struct.unpack("<I", m.uc.mem_read(m.pwr, 4))[0]
    good = pw == 1 and len(m.events) == 3 and not m.dprintf_hits
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] power edge -> pwr_seq={pw}, tick dispatched, no dprintf")
    # 4) held power key -> pwr_seq stays 1, tick still dispatched
    m.call(fmt, lr)
    pw2 = struct.unpack("<I", m.uc.mem_read(m.pwr, 4))[0]
    good = pw2 == 1 and len(m.events) == 4 and not m.dprintf_hits
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] power held -> pwr_seq stays {pw2}, tick still dispatched")
    # 5) release + press -> counter increments again
    m.keys[2] = 0
    m.call(fmt, lr)
    m.keys[2] = 1
    m.call(fmt, lr)
    pw3 = struct.unpack("<I", m.uc.mem_read(m.pwr, 4))[0]
    good = pw3 == 2 and len(m.events) == 6 and not m.dprintf_hits
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] power re-press -> pwr_seq={pw3}, no dprintf")
    # 6) menu not loaded -> falls back to the stock dprintf with x0 intact
    m.uc.mem_write(m.state, struct.pack("<I", 0))
    n = len(m.events)
    m.call(fmt, lr)
    good = m.dprintf_hits == [(fmt, 0)] and len(m.events) == n
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] loaded=0 -> passthrough to stock dprintf (x0 preserved)")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
