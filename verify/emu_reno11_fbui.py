#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_reno11_fbui.py -- End-to-end Check of the Reno11 Classic fbui_pro SLTX.

Builds the real menu-only fbui_pro SLTX (advanced=False, 5 MiB layout, key codes
3/8) and the real Reno11 L1 API table, then drives it through the same event ABI the
slot loader uses:

  EVT_FASTBOOT_LOGO (2)  -> claims the screen (returns 1)
  EVT_FASTBOOT_TICK (3)  -> first call renders the menu; idle tick does not redraw
  vol-down (8) edge      -> selection changes (UI_STATE.sel)
  power edge (pwr_seq+1) -> confirm dialog opens (UI_STATE.in_dialog)

LK RPCs (info / bio_* / disp_update / key_pressed / current_time) are stubbed.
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
    UC_ARM64_REG_X4,
)

from core.fbui_pro import build_fbui_pro_module  # noqa: E402
from core.layout import SlotLayout  # noqa: E402
from core.plat import platform_addrs  # noqa: E402
from core.policy import FLAG_SLOT_EXEC, decode_policy_flags, encode_policy  # noqa: E402
from core.reno11_addrs import RENO11_ALIAS as ALIAS, RENO11_V23, RENO11_V24  # noqa: E402
from core.slotfmt import pack_slot_module  # noqa: E402
from core.v24_patches import build_api_table  # noqa: E402

SLOT_VA = 0xFFFF000090000000
STACK = 0xFFFF0000A0000000
FB_VA = 0xFFFF0000B0000000
GD_VA = 0xFFFF0000B4000000


class MenuMachine:
    def __init__(self, code: bytes, api: bytes, layout: SlotLayout, policy: bytes):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.layout = layout
        self.uc.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        self.uc.mem_write(ALIAS, code.ljust(0x200000, b"\x00"))
        self.uc.mem_map(SLOT_VA, 0x300000, UC_PROT_ALL)
        self.uc.mem_map(STACK, 0x10000, UC_PROT_ALL)
        self.uc.mem_map(FB_VA, 0x800000, UC_PROT_ALL)
        self.uc.mem_map(GD_VA, 0x1000, UC_PROT_ALL)
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + 0x8000)
        # api table
        self.api = ALIAS + RENO11_V24["BIN_API_TBL"]
        self.uc.mem_write(self.api, api)
        # gd / fb globals
        self.gd = GD_VA
        self.fb = FB_VA
        W, H = 240, 320
        self.uc.mem_write(ALIAS + 0x1CB180, struct.pack("<Q", self.gd))   # gd_ptr
        self.uc.mem_write(ALIAS + 0x1CB178, struct.pack("<Q", self.fb))   # fbbase_ptr
        self.uc.mem_write(self.gd, struct.pack("<QIII", self.fb, 4, W, H))
        self.uc.mem_write(self.gd + 0x10, struct.pack("<III", 4, W, H))
        self.ui = RENO11_V24["VA_UI_STATE"]
        self.uc.mem_write(self.ui, struct.pack("<I", 1))               # loaded
        self.uc.mem_write(self.ui + 0x1C, struct.pack("<I", 1))        # drawn (set below)
        # Policy / blobs served over bio_*
        self.blobs = {
            "lk_a": b"\x00" * layout.policy_off + policy,
            "misc": b"\x00" * 0x820,
        }
        self.handle_name = {0x1000: "lk_a", 0x2000: "misc"}
        self.info: list[str] = []
        self.updates: list[tuple] = []
        self.keys = {3: 0, 8: 0}
        self.ms = 0
        self.writes: list[tuple[int, int]] = []
        self.disp = ALIAS + RENO11_V24["BIN_DISP_UPD"]
        self.uc.mem_write(self.disp, struct.pack("<I", 0xD65F03C0))
        self.uc.hook_add(UC_HOOK_CODE, self._hook)

    def _ret(self, uc, v=None):
        if v is not None:
            uc.reg_write(UC_ARM64_REG_X0, v)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _cstr(self, addr: int) -> str:
        out = b""
        while True:
            b = self.uc.mem_read(addr + len(out), 1)[0]
            if b == 0:
                return out.decode("latin1")
            out += bytes([b])

    def _hook(self, uc, address, size, _ud):
        off = address - ALIAS
        v24, v23 = RENO11_V24, RENO11_V23
        if off == v24["BIN_INFO"]:
            self.info.append(self._cstr(uc.reg_read(UC_ARM64_REG_X0)))
            self._ret(uc, 0)
        elif off == v24["BIN_BIO_OPEN"]:
            name = self._cstr(uc.reg_read(UC_ARM64_REG_X0))
            self._ret(uc, 0x1000 if name == "lk_a" else (0x2000 if name == "misc" else 0))
        elif off == v24["BIN_BIO_READ"]:
            buf = uc.reg_read(UC_ARM64_REG_X1)
            pos = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            name = self.handle_name[0x1000]  # only lk_a/misc are used in menu path
            blob = self.blobs[name]
            data = blob[pos : pos + ln]
            if not data:
                uc.mem_write(buf, b"\x00" * ln)
            else:
                uc.mem_write(buf, data)
                self._ret(uc, len(data))
                return
            self._ret(uc, len(data))
        elif off == v24["BIN_BIO_WRITE"]:
            buf = uc.reg_read(UC_ARM64_REG_X1)
            pos = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            self.writes.append((pos, ln))
            self._ret(uc, ln)
        elif off == v24["BIN_BIO_CLOSE"]:
            self._ret(uc, 0)
        elif off == v24["BIN_KEY_PRESSED"]:
            code = uc.reg_read(UC_ARM64_REG_X0) & 0xFF
            self._ret(uc, self.keys.get(code, 0))
        elif off == v24["BIN_CUR_TIME"]:
            self.ms += 10
            self._ret(uc, self.ms)
        elif off == v24["BIN_DISP_UPD"]:
            self.updates.append(
                (
                    uc.reg_read(UC_ARM64_REG_X0),
                    uc.reg_read(UC_ARM64_REG_X1),
                    uc.reg_read(UC_ARM64_REG_X2),
                    uc.reg_read(UC_ARM64_REG_X3),
                )
            )
            self._ret(uc, 0)
        elif off == v24["BIN_FASTBOOT_FAIL"]:
            self.info.append("FAIL:" + self._cstr(uc.reg_read(UC_ARM64_REG_X0)))
            self._ret(uc, 0)
        elif off == v24["BIN_MTK_HALT"]:
            self._ret(uc, 0)

    def event(self, evt: int, arg: int = 0) -> int:
        ret = STACK + 0x9000
        self.uc.reg_write(UC_ARM64_REG_LR, ret)
        self.uc.reg_write(UC_ARM64_REG_X0, SLOT_VA)
        self.uc.reg_write(UC_ARM64_REG_X1, self.slot_len)
        self.uc.reg_write(UC_ARM64_REG_X2, self.api)
        self.uc.reg_write(UC_ARM64_REG_X3, evt)
        self.uc.reg_write(UC_ARM64_REG_X4, arg)
        try:
            self.uc.emu_start(SLOT_VA + self.entry_off, ret, count=20_000_000)
        except Exception as exc:  # noqa: BLE001
            pc = self.uc.reg_read(UC_ARM64_REG_PC)
            print(f"  emu fault: {exc} pc=0x{pc:X} (slot+0x{pc - SLOT_VA:X})")
            raise
        return self.uc.reg_read(UC_ARM64_REG_X0)


def main() -> int:
    layout = SlotLayout.for_5mib()
    with platform_addrs({"v23": RENO11_V23, "v24": RENO11_V24}):
        body = build_fbui_pro_module(
            work_slot="lk_a",
            policy_off=layout.policy_off,
            vol_up=3,
            vol_down=8,
            advanced=False,
        )
        api = build_api_table(cap_flags=1)
    pkg = pack_slot_module(body)
    flags = (
        1 << 0 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 10
    )
    policy = encode_policy(flags=flags, active_slot=0)

    # synthetic LK image (the RPCs used by the menu are stubbed by hooks)
    m = MenuMachine(bytes(0x200000), api, layout, policy)
    # the loader maps the SLTX *body* (header stripped) at the arena base
    m.uc.mem_write(SLOT_VA, body)
    m.slot_len = len(body)
    m.entry_off = 0
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

    # EVT_FASTBOOT_LOGO -> returns 1 (claim screen)
    r = m.event(2)
    check("EVT_FASTBOOT_LOGO returns 1 (claims screen)", r == 1)

    # first tick: UI_STATE drawn=0 -> renders
    m.uc.mem_write(m.ui + 0x1C, struct.pack("<I", 0))
    n0 = len(m.updates)
    r = m.event(3)
    fb = bytes(m.uc.mem_read(m.fb, 0x20000))
    nz = sum(1 for b in fb if b)
    check("first EVT_FASTBOOT_TICK draws the menu (disp_update called)",
          r == 0 and len(m.updates) > n0 and
          struct.unpack("<I", m.uc.mem_read(m.ui + 0x1C, 4))[0] == 1)
    check(f"frame buffer has drawn pixels ({nz} non-zero bytes)", nz > 1000)

    # idle tick (no keys, no pwr change) -> no new disp_update
    n1 = len(m.updates)
    r = m.event(3)
    check("idle tick does not redraw (no disp_update)", r == 0 and len(m.updates) == n1)

    # vol-down edge -> selection moves (UI_STATE.sel)
    sel0 = struct.unpack("<I", m.uc.mem_read(m.ui + 0x04, 4))[0]
    m.keys[8] = 1
    r = m.event(3)
    sel1 = struct.unpack("<I", m.uc.mem_read(m.ui + 0x04, 4))[0]
    check(f"vol-down(8) edge changes sel {sel0} -> {sel1}", r == 0 and sel1 != sel0 and len(m.updates) > n1)

    # power edge: pwr_seq++ -> dialog opens
    pwr = RENO11_V24["VA_PWR_SEQ"]
    cur = struct.unpack("<I", m.uc.mem_read(pwr, 4))[0]
    m.uc.mem_write(pwr, struct.pack("<I", cur + 1))
    r = m.event(3)
    dlg = struct.unpack("<I", m.uc.mem_read(m.ui + 0x08, 4))[0]
    check(f"power edge (pwr_seq={cur + 1}) opens confirm dialog (in_dialog={dlg})", r == 0 and dlg == 1)

    print("disp_update calls:", len(m.updates), "sel after key:", sel1, "dialog:", dlg)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
