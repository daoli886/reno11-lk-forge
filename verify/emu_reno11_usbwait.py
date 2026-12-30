#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_usbwait.py -- USB fastboot event-wait wrapper (Reno11).

The fastboot read path blocks in event_wait(event, -1).  The wrapper polls the
event's signalled flag (u8 at +0x04); while it is clear it runs the key-poll /
EVT_FASTBOOT_TICK work, sleeps 10 ms, and repeats.  Once signalled it calls the
stock event_wait once to consume it and returns 0.

Checks:
  * flag clear -> tick work runs (slot entry called for the first frame);
  * flag set   -> the stock event_wait is called exactly once and 0 is returned;
  * menu not loaded -> no slot call, but the wrapper still completes.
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
)

from core.layout import SlotLayout  # noqa: E402
from core.reno11_addrs import RENO11_ALIAS as ALIAS, RENO11_V24  # noqa: E402
from core.reno11_patches import (  # noqa: E402
    BIN_EVENT_WAIT,
    KEY_WRAP_OFF,
    USBD_WAIT_WRAP_OFF,
    emit_reno11_patches,
)

SLOT = 0xFFFF000090000000
STACK = 0xFFFF0000A0000000
EVENT = 0xFFFF0000B0000000
DELAY_ORIG = 0x7E850


class WaitMachine:
    def __init__(self, code: bytes):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, code.ljust(0x200000, b"\x00"))
        self.uc.mem_map(SLOT, 0x100000, UC_PROT_ALL)
        self.uc.mem_map(STACK, 0x10000, UC_PROT_ALL)
        self.uc.mem_map(EVENT & ~0xFFF, 0x1000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + 0x8000)
        self.uc.hook_add(UC_HOOK_CODE, self._hook)
        self.state = RENO11_V24["VA_UI_STATE"]
        self.uc.mem_write(self.state, struct.pack("<I", 1))          # loaded
        self.uc.mem_write(self.state + 0x1C, struct.pack("<I", 1))   # drawn
        self.uc.mem_write(self.state + 0x20, struct.pack("<Q", SLOT))
        self.uc.mem_write(self.state + 0x28, struct.pack("<Q", STACK + 0x7000))
        self.uc.mem_write(self.state + 0x30, struct.pack("<I", 0x100))
        self.uc.mem_write(STACK + 0x7000, struct.pack("<I", 0xD65F03C0))
        self.uc.mem_write(ALIAS + RENO11_V24["BIN_KEY_PRESSED"], struct.pack("<I", 0xD65F03C0))
        self.uc.mem_write(ALIAS + DELAY_ORIG, struct.pack("<I", 0xD65F03C0))
        self.slot_calls = 0
        self.event_wait_calls = 0
        self.delay_calls = 0
        self.signal_after_delays = 1     # set flag after this many 10 ms sleeps
        self.uc.mem_write(EVENT + 4, b"\x00")

    def _ret(self, uc, value=None):
        if value is not None:
            uc.reg_write(UC_ARM64_REG_X0, value)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _hook(self, uc, address, size, _ud):
        off = address - ALIAS
        if off == BIN_EVENT_WAIT:
            self.event_wait_calls += 1
            self._ret(uc, 0)
        elif off == DELAY_ORIG:
            self.delay_calls += 1
            if self.delay_calls >= self.signal_after_delays:
                self.uc.mem_write(EVENT + 4, b"\x01")
            self._ret(uc)
        elif off == KEY_WRAP_OFF:
            # tick work now polls the power key through the GPIO127 wrapper
            self._ret(uc, 0)
        elif off in (0x377B0, 0x96FC):
            # device-state probe helpers called once per tick
            self._ret(uc, 0)
        elif address == STACK + 0x7000:
            self.slot_calls += 1
            self._ret(uc, 0)

    def call(self) -> int:
        ret = STACK + 0x9000
        self.uc.reg_write(UC_ARM64_REG_X0, EVENT)
        self.uc.reg_write(UC_ARM64_REG_X1, 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(UC_ARM64_REG_LR, ret)
        self.uc.emu_start(ALIAS + USBD_WAIT_WRAP_OFF, ret, count=6000)
        return self.uc.reg_read(UC_ARM64_REG_X0)


def _code() -> bytes:
    ps = emit_reno11_patches(
        work_slot="lk_a", fallback_slot="lk_b", layout=SlotLayout.for_5mib()
    )
    code = bytearray(0x200000)
    for spec in ps.values():
        off = int(spec["body_off"])
        blob = bytes.fromhex(spec["write_bytes"])
        code[off : off + len(blob)] = blob
    return bytes(code)


def main() -> int:
    code = _code()
    ok = True
    # 1) idle: 1 sleep passes, tick work runs (first frame -> slot call), then signal
    m = WaitMachine(code)
    r = m.call()
    good = r == 0 and m.slot_calls == 1 and m.event_wait_calls == 1 and m.delay_calls == 1
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] idle poll -> tick dispatched, stock wait consumes signal, ret={r} "
          f"slots={m.slot_calls} waits={m.event_wait_calls} delays={m.delay_calls}")
    # 2) flag already set: wrapper consumes without any tick work / sleep
    m = WaitMachine(code)
    m.uc.mem_write(EVENT + 4, b"\x01")
    m.signal_after_delays = 0
    r = m.call()
    good = r == 0 and m.slot_calls == 0 and m.event_wait_calls == 1 and m.delay_calls == 0
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] already signalled -> no tick, no sleep, ret={r}")
    # 3) menu not loaded: polling still happens but no slot call
    m = WaitMachine(code)
    m.uc.mem_write(m.state, struct.pack("<I", 0))
    r = m.call()
    good = r == 0 and m.slot_calls == 0 and m.event_wait_calls == 1 and m.delay_calls == 1
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] loaded=0 -> polled without slot call, ret={r}")
    # 4) multi-slice idle: 3 sleeps -> 3 tick-work rounds, still one slot call after first frame
    m = WaitMachine(code)
    m.signal_after_delays = 3
    r = m.call()
    good = r == 0 and m.delay_calls == 3 and m.event_wait_calls == 1
    ok &= good
    print(f"  [{'PASS' if good else 'FAIL'}] 3-slice idle -> delays={m.delay_calls}, waits={m.event_wait_calls}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
