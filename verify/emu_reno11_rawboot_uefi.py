#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""执行 Reno11 RAWBOOT-UEFI 真实汇编载荷，验证成功、拒绝与透传路径。"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21,
    UC_ARM64_REG_X22, UC_ARM64_REG_X23, UC_ARM64_REG_X24,
)

from core.layout import SlotLayout  # noqa: E402
from core.reno11_addrs import RENO11_ALIAS as ALIAS  # noqa: E402
from core.reno11_patches import emit_reno11_patches  # noqa: E402
from core.reno11_rawboot import (  # noqa: E402
    RAWBOOT_BASE, RAWBOOT_BLOB, RAWBOOT_LIMIT, RAWBOOT_SHA256, RAWBOOT_SIZE,
    RAWBOOT_SYMS, emit_rawboot_patches,
)

SENTINEL = 0xFFFF0000C0000000
STACK_BASE = 0xFFFF0000B0000000
DL_BASE = 0xFFFF000020000000
MMIO_BASE = 0xFFFF000014000000
G_HDR = ALIAS + 0x114000
G_BOOTINFO = ALIAS + 0x115000
GATE, PB_MAGIC, PB_DLVA = 0x1D4, 0x240, 0x268
MAGIC = 0x31504252
DSI_GATE = MMIO_BASE + 0x1A4
DSI_CTRL = MMIO_BASE + 0x17010
TARGETS = {
    0xE314: "load_bootinfo", 0xF240: "valid", 0xF19C: "setimg",
    0x98F8: "info", 0x9998: "fail", 0x126C0: "mtboot",
    0x63684: "loader", 0x21FD8: "handoff", 0x1B5F8: "sanity",
    0x6A9B8: "setprop", 0xFF4C: "bootcfg",
}


class Machine:
    def __init__(self):
        u = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        u.mem_map(ALIAS, 0x200000, UC_PROT_ALL)
        u.mem_write(ALIAS + RAWBOOT_BASE, RAWBOOT_BLOB)
        u.mem_map(STACK_BASE, 0x10000, UC_PROT_ALL)
        u.mem_map(DL_BASE, 0x10000, UC_PROT_ALL)
        u.mem_map(MMIO_BASE, 0x20000, UC_PROT_ALL)
        u.mem_map(SENTINEL, 0x1000, UC_PROT_ALL)
        u.hook_add(UC_HOOK_CODE, self._hook)
        self.load_rc = 0
        self.calls: list[str] = []
        self.handoff_args: tuple[int, ...] | None = None
        self.last_target = ""

    def reset(self) -> None:
        self.uc.mem_write(G_HDR, b"\0" * 0x1000)
        self.uc.mem_write(G_BOOTINFO, b"\0" * 0x1000)
        self.uc.mem_write(DL_BASE, b"\0" * 0x10000)
        self.uc.mem_write(MMIO_BASE, b"\0" * 0x20000)
        self.load_rc = 0
        self.calls.clear()
        self.handoff_args = None
        self.last_target = ""
        self.uc.mem_write(G_BOOTINFO + 0x998, b"\x01")

    def _ret(self, value: int | None = None) -> None:
        if value is not None:
            self.uc.reg_write(UC_ARM64_REG_X0, value)
        self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_LR))

    def _hook(self, uc, address, _size, _ud) -> None:
        name = TARGETS.get(address - ALIAS)
        if name is None:
            return
        self.calls.append(name)
        self.last_target = name
        if name == "handoff":
            self.handoff_args = tuple(uc.reg_read(r) for r in (
                UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4))
            self._ret()
        elif name == "load_bootinfo":
            self._ret(self.load_rc)
        else:
            if name == "mtboot":
                self.mt_armed = self.armed()
            self._ret()

    def armed(self) -> tuple[int, int, int, int, int, int]:
        b = bytes(self.uc.mem_read(G_HDR, 0x300))
        return (struct.unpack_from("<I", b, GATE)[0], struct.unpack_from("<I", b, PB_MAGIC)[0],
                struct.unpack_from("<Q", b, PB_DLVA)[0], struct.unpack_from("<Q", b, 0x248)[0],
                struct.unpack_from("<Q", b, 0x250)[0], struct.unpack_from("<Q", b, 0x260)[0])

    def start(self, addr: int, regs: dict[int, int] | None = None) -> None:
        u = self.uc
        u.reg_write(UC_ARM64_REG_SP, STACK_BASE + 0xF000)
        u.reg_write(UC_ARM64_REG_LR, SENTINEL)
        for r, v in (regs or {}).items():
            u.reg_write(r, v)
        u.emu_start(addr, SENTINEL, count=50000)

    def mmio(self) -> tuple[int, int]:
        return (struct.unpack("<I", bytes(self.uc.mem_read(DSI_GATE, 4)))[0],
                struct.unpack("<I", bytes(self.uc.mem_read(DSI_CTRL, 4)))[0])

    def put_image(self, dl: int, name: bytes) -> None:
        hdr = bytearray(0x1000)
        hdr[:8] = b"ANDROID!"
        struct.pack_into("<I", hdr, 8, 0x123456)
        struct.pack_into("<I", hdr, 12, 0x40000000)
        struct.pack_into("<I", hdr, 32, 0x41F00000)
        hdr[48:64] = name.ljust(16, b"\0")
        self.uc.mem_write(dl, bytes(hdr))

    def boot(self, dl: int | None, *, ordinary: bool = False) -> tuple[int, int]:
        self.reset()
        u = self.uc
        if dl is not None:
            self.put_image(dl, b"LINUX-BOOTIMG" if ordinary else b"RAWBOOT-UEFI")
        saved = {r: 0x1111111100000000 + i for i, r in enumerate((UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23, UC_ARM64_REG_X24))}
        self.start(ALIAS + RAWBOOT_BASE, {UC_ARM64_REG_X1: dl or 0, UC_ARM64_REG_X2: 0x1000, **saved})
        assert {r: u.reg_read(r) for r in saved} == saved, "boot_handler 未恢复 x19..x24"
        return (struct.unpack("<I", bytes(u.mem_read(G_HDR + GATE, 4)))[0],
                struct.unpack("<I", bytes(u.mem_read(G_HDR + PB_MAGIC, 4)))[0])

    def call_hook(self, sym: str, x0: int = 0x55AA) -> tuple[int, str, tuple[int, int]]:
        self.uc.mem_write(DSI_GATE, b"\0" * 4)
        self.uc.mem_write(DSI_CTRL, b"\0" * 4)
        self.last_target = ""
        self.start(ALIAS + RAWBOOT_BASE + RAWBOOT_SYMS[sym], {UC_ARM64_REG_X0: x0})
        return self.uc.reg_read(UC_ARM64_REG_X0), self.last_target, self.mmio()

    def call_handoff(self, x0: int = 0x1234) -> tuple[tuple[int, ...] | None, tuple[int, int]]:
        self.uc.mem_write(DSI_GATE, b"\0" * 4)
        self.uc.mem_write(DSI_CTRL, b"\0" * 4)
        self.handoff_args = None
        vals = (x0, 0x2222, 0x3333, 0x4444, 0x5555)
        regs = dict(zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4), vals))
        self.start(ALIAS + RAWBOOT_BASE + RAWBOOT_SYMS["p_ho"], regs)
        return self.handoff_args, self.mmio()


def main() -> int:
    state = {"ok": True}

    def check(name: str, cond: bool, detail: str = "") -> None:
        state["ok"] &= bool(cond)
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))

    check("载荷长度与摘要", len(RAWBOOT_BLOB) == RAWBOOT_SIZE == 713 and hashlib.sha256(RAWBOOT_BLOB).hexdigest() == RAWBOOT_SHA256)
    check("落点不碰 video_printf stub", RAWBOOT_BASE + RAWBOOT_SIZE <= RAWBOOT_LIMIT,
          f"0x{RAWBOOT_BASE:X}..0x{RAWBOOT_BASE + RAWBOOT_SIZE:X} <= 0x{RAWBOOT_LIMIT:X}")
    rb = emit_rawboot_patches()
    check("补丁数量", len(rb) == 10 and rb["rawboot_payload_0x1C40"]["write_bytes"] == RAWBOOT_BLOB.hex())
    base = emit_reno11_patches(work_slot="lk_a", fallback_slot="lk_b", layout=SlotLayout.for_5mib())
    def patch_range(spec: dict) -> tuple[int, int]:
        off = int(spec["body_off"]) if "body_off" in spec else int(spec["file"]) - 0x200
        return off, off + len(bytes.fromhex(spec["write_bytes"]))
    conflicts = []
    for rn, rs in rb.items():
        a, b = patch_range(rs)
        for bn, bs in base.items():
            c, d = patch_range(bs)
            if a < d and c < b:
                conflicts.append((rn, bn))
    check("与既有 20 个生成补丁无区间重叠", not conflicts, str(conflicts))

    m = Machine()
    st = m.boot(DL_BASE)
    check("RAWBOOT-UEFI 进入 mt_boot", st == (1, MAGIC) and m.mt_armed[2] == DL_BASE,
          f"state={st}, mtboot 前 DLVA=0x{m.mt_armed[2]:X}")
    check("载入序列", m.calls[:5] == ["load_bootinfo", "valid", "setimg", "info", "mtboot"], str(m.calls))
    args, mm = m.call_handoff()
    check("p_ho 改交棒入口到 BootShim", args == (DL_BASE + 0x800, 0x2222, 0x3333, 0x4444, 0x5555), str(args))
    check("p_ho 保留显示上电序列", mm == (1, 2), str(mm))
    x0, target, mm = m.call_hook("h1")
    check("h1 跳过原厂完整性检查", x0 == 0 and target == "" and mm == (1, 2), f"x0={x0}, target={target}, mmio={mm}")
    x0, target, mm = m.call_hook("h3")
    check("h3 跳过原厂 bootconfig", x0 == 0 and target == "" and mm == (0, 0), f"x0={x0}, target={target}")
    check("h2 始终透传", m.call_hook("h2")[1] == "setprop")
    check("h4 始终透传", m.call_hook("h4")[1] == "setprop")
    check("loader 始终透传", m.call_hook("load_wrapper")[1] == "loader")

    st = m.boot(DL_BASE, ordinary=True)
    check("普通 ANDROID! 不置 RAWBOOT 状态", st == (0, 0) and m.mt_armed[:2] == (0, 0),
          f"state={st}, mtboot 前={m.mt_armed[:2]}")
    args, mm = m.call_handoff(0x1234)
    check("普通 ANDROID! handoff 参数原样", args == (0x1234, 0x2222, 0x3333, 0x4444, 0x5555) and mm == (0, 0), str(args))
    x0, target, mm = m.call_hook("h1")
    check("普通 ANDROID! h1 回原厂", target == "sanity" and mm == (0, 0), target)
    x0, target, mm = m.call_hook("h3")
    check("普通 ANDROID! h3 回原厂", target == "bootcfg" and mm == (0, 0), target)

    st = m.boot(None)
    check("空下载指针 fail-closed", st[0] == 0 and "mtboot" not in m.calls and "fail" in m.calls, str(m.calls))
    m.reset(); m.uc.mem_write(DL_BASE, b"NOTANDR!" + b"\0" * 128)
    m.start(ALIAS + RAWBOOT_BASE, {UC_ARM64_REG_X1: DL_BASE, UC_ARM64_REG_X2: 0x1000})
    st = struct.unpack("<I", bytes(m.uc.mem_read(G_HDR + GATE, 4)))[0]
    check("非 ANDROID! 头 fail-closed", st == 0 and "mtboot" not in m.calls and "fail" in m.calls, str(m.calls))

    m.reset(); m.put_image(DL_BASE, b"RAWBOOT-UEFI"); m.load_rc = 1
    m.start(ALIAS + RAWBOOT_BASE, {UC_ARM64_REG_X1: DL_BASE, UC_ARM64_REG_X2: 0x1000})
    st = struct.unpack("<I", bytes(m.uc.mem_read(G_HDR + GATE, 4)))[0]
    check("bootinfo 失败不置 armed", st == 0 and m.calls == ["load_bootinfo", "fail"], str(m.calls))

    m.reset(); m.put_image(DL_BASE, b"RAWBOOT-UEFI"); m.uc.mem_write(G_BOOTINFO + 0x998, b"\0")
    m.start(ALIAS + RAWBOOT_BASE, {UC_ARM64_REG_X1: DL_BASE, UC_ARM64_REG_X2: 0x1000})
    st = struct.unpack("<I", bytes(m.uc.mem_read(G_HDR + GATE, 4)))[0]
    check("valid 标志为 0 时不置 armed", st == 0 and "valid" in m.calls and "mtboot" not in m.calls, str(m.calls))

    m.reset(); m.uc.mem_write(G_HDR + GATE, struct.pack("<I", 1)); m.uc.mem_write(G_HDR + PB_DLVA, struct.pack("<Q", DL_BASE))
    args, mm = m.call_handoff(0x7777)
    check("半状态 handoff 透传", args[0] == 0x7777 and mm == (0, 0), str(args))
    check("半状态 h1 透传", m.call_hook("h1")[1:] == ("sanity", (0, 0)))
    check("半状态 h3 透传", m.call_hook("h3")[1] == "bootcfg")

    print("RESULT:", "PASS" if state["ok"] else "FAIL")
    return 0 if state["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
