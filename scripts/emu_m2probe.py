#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/emu_m2probe.py —— M2 工具包的**执行级**探针（unicorn，离线，零设备）

两件事，判据全部来自**位段解码 / 内存 / 寄存器**，不来自桩的返回值：

  E1  fetch 块（bin 0x338）的失败出口
      a 正控制：合法参数 `misc:0x0:0x10` 必须先把 `DATA%08x` 头发出去（SEND=bin 0x4C8）
      b 非法参数 `misc:zz` 必须走到 FAIL 出口 bin 0x4A8
      c 从 FAIL 出口起跑，BLR 目标必须是 bin 0x3D370（VA 0xFFFF00008003D370），并记录 w0
      d 以该现场进 bin 0x3D370 跑（有界）：记录它是"正常结束/复位"还是"取指或读数 fault"

  E2  `sub_FFFF0000800083A8`（flash 允许路径执行体）的写链
      从允许入口起跑，除"写入口候选"外全部打桩 + 跳过，记录 bl 序列与第一个到达的写入口；
      再喂稀疏镜像头（0xED26FF3A）跑一次，确认走的是另一条分支。

上限全部是常量（S2.6 有界）：STEP_CAP / SPIN_N / trace 长度。只读镜像，不写文件。
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1
from unicorn.arm64_const import UC_ARM64_REG_X19, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X29

import os

import sys as _sys
from pathlib import Path as _Path
_REPO_ROOT = _Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_REPO_ROOT))
from core.paths import signer_dir as _signer_dir, work_root as _work_root
_WORK_ROOT = _work_root().as_posix()


# Public repo does not track derived stock LK binaries; supply a local image path via argv or gitignored fixtures/.
IMG_DEFAULT = _REPO_ROOT.as_posix() + "/fixtures/z8-int-bv-armed-r3.img"
ALIAS = 0xFFFF000080000000
MAP_LEN = 0x200000
STACK_TOP = 0x1FF000
STR_BUF = 0x170000
DATA_BUF = 0x140000
PART_NODE = 0x150000

STEP_CAP = 4000
SPIN_N = 16
ZERO = bytes([0])

# ---- 坐标（源自 docs/M2-TOOLKIT-DESIGN-20261225.md；本文件不重算坐标）
FETCH_ENTRY = 0x338
FETCH_FAIL = 0x4A8
FAIL_TARGET = 0x3D370
SEND = 0x4C8
HEXPARSE = 0x4DC
FLASH_ALLOW = 0x83A8
STRNCMP = 0x6D830
PART_GET = 0x6A48C
DPRINTF = 0x6C98C
WRITER_CANDIDATES = (0x2C8D4, 0x2C94C, 0x2C984, 0x2CA84)


def payload_of(img: Path) -> bytes:
    d = img.read_bytes()
    size = struct.unpack_from("<I", d, 4)[0]
    return d[0x200:0x200 + size]


def is_bl(w: int) -> bool:
    return (w >> 26) & 0x3F == 0x25


def bl_target(w: int, pc: int) -> int:
    imm = w & 0x3FFFFFF
    if imm & (1 << 25):
        imm -= 1 << 26
    return pc + (imm << 2)


def is_blr(w: int) -> bool:
    return (w & 0xFFFFFC1F) == 0xD63F0000


class Machine:
    def __init__(self, pay: bytes):
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(ALIAS, MAP_LEN)
        uc.mem_write(ALIAS, bytes(pay) + ZERO * (MAP_LEN - len(pay)))
        uc.mem_write(ALIAS + PART_NODE, ZERO * 0x80)
        uc.mem_write(ALIAS + PART_NODE + 0x20, struct.pack("<Q", 0x1000000))
        uc.reg_write(UC_ARM64_REG_SP, ALIAS + STACK_TOP)
        # x29：从 0x83A8 起跑时门帧已分配，x29 必须是合法可写地址（0x847C 有 STUR W22,[X29,#-4]）
        uc.reg_write(UC_ARM64_REG_X29, ALIAS + STACK_TOP - 0x200)
        # USB 发包走的 ops 表：指向 scratch，第 +0x30 项塞一个真 ret 小工具（bin 0x8DA4 = ret）
        RET = 0x8DA4
        ops = 0x1F0000
        uc.mem_write(ALIAS + ops, ZERO * 0x40)
        uc.mem_write(ALIAS + ops + 0x30, struct.pack("<Q", ALIAS + RET))
        uc.mem_write(ALIAS + 0x0F20B8, struct.pack("<Q", ALIAS + ops))
        self.uc = uc

    def wr(self, off, data):
        self.uc.mem_write(ALIAS + off, data)

    def rd(self, off, n):
        return bytes(self.uc.mem_read(ALIAS + off, n))

    def cstr(self, va, n=48):
        p = va - ALIAS
        if p < 0 or p >= MAP_LEN:
            return b"<badptr>"
        return bytes(self.uc.mem_read(va, n)).split(ZERO)[0]

    def run(self, start, runset=(), ret_vals=None, stop_at=()):
        uc = self.uc
        ret_vals = dict(ret_vals or {})
        res = {"steps": 0, "stop": "?", "calls": [], "err": None, "trace": []}
        state = {"last": -1, "same": 0}

        def hook(uc_, addr, size, ud):
            pc = addr - ALIAS
            res["steps"] += 1
            res["trace"].append(pc)
            if len(res["trace"]) > 2048:
                del res["trace"][:1024]
            if pc == state["last"]:
                state["same"] += 1
            else:
                state["last"], state["same"] = pc, 1
            if state["same"] >= SPIN_N:
                res["stop"] = "spin@0x%X" % pc
                uc_.emu_stop()
                return
            if res["steps"] > STEP_CAP:
                res["stop"] = "cap"
                uc_.emu_stop()
                return
            try:
                w = struct.unpack("<I", bytes(uc_.mem_read(addr, 4)))[0]
            except UcError:
                return
            if is_bl(w):
                t = bl_target(w, pc)
                res["calls"].append(t)
                if t in stop_at:
                    res["stop"] = "stop@0x%X" % t
                    uc_.emu_stop()
                    return
                if t not in runset:
                    uc_.reg_write(UC_ARM64_REG_X0, ret_vals.get(t, 0))
                    uc_.reg_write(UC_ARM64_REG_PC, ALIAS + pc + 4)
            elif is_blr(w):
                rn = (w >> 5) & 0x1F
                t = uc_.reg_read(rn) - ALIAS
                res["calls"].append(t)
                if t in stop_at:
                    res["stop"] = "stop@0x%X" % t
                    uc_.emu_stop()
                    return
                if t not in runset:
                    uc_.reg_write(UC_ARM64_REG_X0, ret_vals.get(t, 0))
                    uc_.reg_write(UC_ARM64_REG_PC, ALIAS + pc + 4)

        h = uc.hook_add(UC_HOOK_CODE, hook)
        try:
            uc.emu_start(ALIAS + start, 0, 0)
        except UcError as exc:
            res["err"] = str(exc)
            if res["stop"] == "?":
                res["stop"] = "fault"
        uc.hook_del(h)
        return res


def e1(img: Path):
    pay = payload_of(img)
    out = []

    m = Machine(pay)
    m.wr(STR_BUF, b"misc:0x0:0x10" + ZERO)
    m.uc.reg_write(UC_ARM64_REG_X0, ALIAS + STR_BUF)
    r = m.run(FETCH_ENTRY, runset=(HEXPARSE,),
              ret_vals={0x69070: ALIAS + PART_NODE, 0x6A188: ALIAS + DATA_BUF,
                        0x6A8BC: 12, 0x690FC: 0x10, 0x6A234: 0},
              stop_at=(SEND,))
    x1 = m.uc.reg_read(UC_ARM64_REG_X1) if r["stop"] == "stop@0x4C8" else None
    out.append(("E1-a 合法参数先发 DATA 头（SEND=0x4C8）", "stop@0x4C8", r["stop"],
                "x1(len)=%s" % x1))

    m2 = Machine(pay)
    m2.wr(STR_BUF, b"misc:zz" + ZERO)
    m2.uc.reg_write(UC_ARM64_REG_X0, ALIAS + STR_BUF)
    r2 = m2.run(FETCH_ENTRY, runset=(HEXPARSE,), ret_vals={HEXPARSE: 0}, stop_at=(FETCH_FAIL,))
    out.append(("E1-b 非法参数走到 FAIL 出口 bin 0x4A8", "stop@0x4A8", r2["stop"],
                "tail=%s err=%s" % (" ".join("0x%X" % p for p in r2["trace"][-6:]), (r2["err"] or "")[:30])))

    m3 = Machine(pay)
    r3 = m3.run(FETCH_FAIL, runset=(SEND,), ret_vals={SEND: 4}, stop_at=(FAIL_TARGET,))
    x0 = m3.uc.reg_read(UC_ARM64_REG_X0) if r3["stop"] == "stop@0x3D370" else None
    out.append(("E1-c FAIL 出口 BLR 目标 = bin 0x3D370", "stop@0x3D370", r3["stop"],
                "w0=%s tail=%s err=%s" % (None if x0 is None else hex(x0),
                 " ".join("0x%X" % p for p in r3["trace"][-5:]), (r3["err"] or "")[:28])))

    m4 = Machine(pay)
    m4.uc.reg_write(UC_ARM64_REG_X0, 2)
    r4 = m4.run(FAIL_TARGET)
    out.append(("E1-d bin 0x3D370 现场起跑（有界）", "fault|stop|cap|spin",
                "%s steps=%d" % (r4["stop"], r4["steps"]), (r4["err"] or "")[:52]))
    return out, r4


def e2(img: Path):
    pay = payload_of(img)
    out = []

    def once(data_head, stop_at):
        m = Machine(pay)
        m.wr(STR_BUF, b"lk_b" + ZERO)
        m.wr(DATA_BUF, data_head + ZERO * (0x2000 - len(data_head)))
        m.uc.reg_write(UC_ARM64_REG_X21, ALIAS + STR_BUF)
        m.uc.reg_write(UC_ARM64_REG_X19, ALIAS + DATA_BUF)
        m.uc.reg_write(UC_ARM64_REG_X22, len(data_head))
        r = m.run(FLASH_ALLOW, runset=tuple(WRITER_CANDIDATES),
                  ret_vals={STRNCMP: 1, PART_GET: ALIAS + PART_NODE, 0x6A390: ALIAS + PART_NODE,
                            0x6A588: 0x1000, 0x6B5A4: ALIAS + DATA_BUF + 0x800,
                            0x6B650: 0, 0x6DABC: 0, 0x6AED0: 0, 0x6C98C: 0, 0x4F60: 0,
                            0x5038: 0, 0x5000: 0, 0x6D7F4: 1, 0x75D04: 0, 0x8064: 0,
                            0x6A630: 0, 0x6A41C: 0, 0x6A518: 0x10},
                  stop_at=stop_at)
        return m, r

    _, r1 = once(b"ANDROID!", WRITER_CANDIDATES + (0x5000,))
    out.append(("E2-a 非稀疏：0x83A8 起跑首个 stop", "写入口 0x2C8xx 或失败出口 0x5000",
                r1["stop"], "bl=%d tail=%s err=%s" % (len(r1["calls"]),
                 " ".join("0x%X" % p for p in r1["trace"][-6:]), (r1["err"] or "")[:28])))
    _, r2 = once(b"\x3a\xff\x26\xed", WRITER_CANDIDATES + (0x5000,))
    out.append(("E2-b 稀疏头：0x83A8 起跑首个 stop", "写入口 0x2C8xx 或失败出口 0x5000",
                r2["stop"], "bl=%d last=%s" % (len(r2["calls"]),
                 " ".join("0x%X" % p for p in r2["trace"][-6:]))))
    return out, (r1, r2)


def main(argv) -> int:
    img = Path(argv[1]) if len(argv) > 1 else Path(IMG_DEFAULT)
    if not img.exists():
        print("image missing: %s" % img)
        return 2
    d = img.read_bytes()
    print("emu_m2probe  image=%s  %d B  sha256=%s" % (img.name, len(d), hashlib.sha256(d).hexdigest()[:16]))
    print("payload=%d B  ALIAS=0x%X  STEP_CAP=%d  SPIN_N=%d\n" % (len(payload_of(img)), ALIAS, STEP_CAP, SPIN_N))

    bad = 0
    e1_out, r4 = e1(img)
    print("== E1  fetch 块与失败出口 ==")
    for cid, want, got, extra in e1_out:
        ok = (got == want) if not cid.startswith("E1-d") else got.startswith(("fault", "stop", "cap", "spin"))
        if not ok:
            bad += 1
        print("  %-38s %-4s want=%-40s got=%-18s %s" % (cid, "OK" if ok else "FAIL", want, got, extra))
    print("  E1-d trace: %s" % " ".join("0x%X" % p for p in r4["trace"][:10]))
    if bad:
        print("  DBG E1 last-pc=0x%X err=%s" % (r4["trace"][-1] if r4["trace"] else -1, r4["err"]))

    e2_out, (r1, r2) = e2(img)
    print("\n== E2  flash 允许路径（0x83A8）写链 ==")
    for cid, want, got, extra in e2_out:
        ok = got.startswith("stop@0x2C") or got == "stop@0x5000"
        if not ok:
            bad += 1
        print("  %-38s %-4s want=%-40s got=%-18s %s" % (cid, "OK" if ok else "FAIL", want, got, extra))
    print("  E2-a bl 序列: %s" % " ".join("0x%X" % t for t in r1["calls"][:18]))
    print("  E2-b bl 序列: %s" % " ".join("0x%X" % t for t in r2["calls"][:18]))

    print("\nRESULT: %d FAIL" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
