#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_tick.py -- Power-key edge polling in the Reno11 slot loader.

Runs the emitted ``boot_slot_loader`` ui_tick_entry (entry offset 8) on Unicorn with
stubbed sleep / key_pressed / slot entry, and checks that the power key (code 2)
bumps the pwr_seq counter exactly once per press (rising edge only).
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
)

from core.layout import SlotLayout  # noqa: E402
from core.lkprofile import MtkLkImage  # noqa: E402
from core.reno11_addrs import RENO11_V24  # noqa: E402
from core.reno11_patches import KEY_WRAP_OFF, emit_reno11_patches  # noqa: E402

from core.reno11_addrs import RENO11_ALIAS as ALIAS  # noqa: E402  (real LK link base)
SLOT = 0xFFFF000090000000


class TickMachine:
    def __init__(self, code: bytes):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, code.ljust(0x200000, b"\x00"))
        self.uc.mem_map(SLOT, 0x100000, UC_PROT_ALL)
        self.uc.mem_map(0xFFFF0000A0000000, 0x10000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, 0xFFFF0000A0008000)
        self.uc.hook_add(UC_HOOK_CODE, self._hook)
        # UI_STATE is a zero BSS area on the stock image; point it into our map.
        self.state = 0xFFFF0000A0001000
        self.uc.mem_write(self.state, struct.pack("<I", 1))  # loaded=1
        self.uc.mem_write(self.state + 0x1C, struct.pack("<I", 1))  # drawn=1
        self.slot_calls = 0
        self.power = 0
        # Patch the loader's absolute UI_STATE/pwr counter references by mapping the
        # real page/offsets used by the emitted code.
        self.pwr_va = RENO11_V24["VA_PWR_SEQ"]
        self.state_va = RENO11_V24["VA_UI_STATE"]

    def _ret(self, uc, value=None):
        if value is not None:
            uc.reg_write(UC_ARM64_REG_X0, value)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _hook(self, uc, address, size, _ud):
        if address == ALIAS + RENO11_V24["BIN_TICK_ORIG"]:
            self._ret(uc)
        elif address == ALIAS + KEY_WRAP_OFF:
            # The generator redirects every key_pressed call site to the GPIO127
            # wrapper (KEY_WRAP_OFF); stub the wrapper here.
            code = uc.reg_read(UC_ARM64_REG_X0) & 0xFF
            self._ret(uc, self.power if code == 2 else 0)
        elif address == 0xFFFF0000A0007000:  # slot_entry stub
            self.slot_calls += 1
            # mirror fbui_pro: it latches the current pwr_seq into UI_STATE+0x10
            pwr = bytes(uc.mem_read(self.pwr_va, 4))
            uc.mem_write(self.state_va + 0x10, pwr)
            self._ret(uc, 0)

    def tick(self) -> None:
        self.uc.reg_write(UC_ARM64_REG_LR, 0xFFFF0000A0007F00)
        self.uc.emu_start(ALIAS + RENO11_V24["BIN_CAVE"] + 8, 0xFFFF0000A0007F00, count=4000)


def main() -> int:
    # Self-contained: only the emitted cave bodies are written; stock delay/key RPCs
    # are stubbed by hooks (an optional stock path argument is accepted and ignored).
    s = emit_reno11_patches(work_slot="lk_a", fallback_slot="lk_b", layout=SlotLayout.for_5mib())
    code = bytearray(0x200000)
    for spec in s.values():
        off = int(spec["body_off"])
        blob = bytes.fromhex(spec["write_bytes"])
        code[off : off + len(blob)] = blob
    # slot_entry stub + UI_STATE setup (the loader zeroes UI_STATE at early boot, so
    # for this tick-only harness we patch the loader's UI_STATE abs address to our map).
    state = 0xFFFF0000A0001000
    # patch the two adrp/add pairs: done by writing the real page contents instead
    # Simplest: map the real state page and put UI_STATE there.
    m = TickMachine(bytes(code))
    # The emitted code uses fixed VA from RENO11_V24; remap mapping by writing state there.
    page = RENO11_V24["VA_UI_STATE"] & ~0xFFF
    # Already mapped to ALIAS region; place UI_STATE at its real offset.
    st = RENO11_V24["VA_UI_STATE"]
    m.uc.mem_write(st, struct.pack("<I", 1))
    m.uc.mem_write(st + 0x1C, struct.pack("<I", 1))
    m.uc.mem_write(st + 0x28, struct.pack("<Q", 0xFFFF0000A0007000))  # slot_entry
    m.uc.mem_write(st + 0x20, struct.pack("<Q", SLOT))                # slot_base
    m.uc.mem_write(st + 0x30, struct.pack("<I", 0x100))               # slot_len
    m.uc.mem_write(st + 0x10, struct.pack("<I", 0))                   # last pwr seq

    def counter() -> int:
        return struct.unpack("<I", m.uc.mem_read(RENO11_V24["VA_PWR_SEQ"], 4))[0]

    ok = True
    for power_state, want in ((0, 0), (1, 1), (1, 1), (0, 1), (1, 2), (0, 2)):
        m.power = power_state
        m.tick()
        got = counter()
        good = got == want
        ok &= good
        print(f"  [{'PASS' if good else 'FAIL'}] power={power_state} -> counter={got} (want {want})")
    print("RESULT:", "PASS" if ok and m.slot_calls == 2 else "FAIL")
    if m.slot_calls != 2:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
