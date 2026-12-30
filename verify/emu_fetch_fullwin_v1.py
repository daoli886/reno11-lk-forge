#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""emu_fetch_fullwin_v1.py — fetch 块「全窗口」执行级仿真（v2.1 字节，0x1000 / 0x8000 两档）
## 为什么新开一个文件（不改既有 emu）
既有 `tools/emu_os5_fetch_a2.v6.py` 覆盖的是 A2 件（已做 14 处常量替换）+ getvar 尾段，
S5/S6 只跑到 `bl send` 那一步、且 A2 件的 5 条外部 bl 目标已改对。本单要看的是
**v2.1 件（bd3f9138）：块的 5 条外部 bl 仍是 OS3 地址**这种状态下，0x1000 与 0x8000
两个窗口在真实镜像字节上的行为差异。既有 emu 的桩会把这两个地址当成对的，反而把缺陷藏掉。
⇒ 新文件名，不改既有文件；判据/坐标写在下面常量里。
## 两种模式
  A  faithful（默认）：**不打任何外部桩**，只有包发送函数 `bin 0x4C8` 打桩（它经
     [0xFFFF0000801020B8+0xB8]→+0x30 走 UDC，没有硬件跑不了）。5 条外部 bl 目标
     原样执行镜像里的字节 —— 这正是真机上的行为。
  B  fixed：把 5 条外部 bl 的**目标地址**在内存里改到 +0x141C 的 m3 地址（0x6A48C /
     0x6A518 / 0x6B5A4 / 0x6B650 / 0x6BCD8），并打桩 —— 作为正对照：
     如果 B 在 0x8000 上也不出错，说明"块本身对 32 KiB 没有尺寸敏感性"，
     于是 A 档里任何差异都只能归因于目标地址，而不是块逻辑。
## 断言（每条都打到指令坐标）
  W1 包发送调用点 `bin 0x4C8`：记录 (x0=buf VA, x1=len)。窗口 0x1000 档应出现
     `len=0xC`（DATA 头）+ `len=0x1000`；窗口 0x8000 档应出现 `len=0xC` + `len=0x8000`。
  W2 `bin 0x398 / 0x3D8 / 0x3F8 / 0x430 / 0x480 / 0x4A4` 六条 bl：记录静态解码出的
     目标地址，并与"该地址在镜像里是不是函数入口"分开报告（函数入口由 IDA 侧判定，
     本脚本只报地址与"进入该地址后前几条指令"）。
  W3 首次异常（未映射访问 / 非法取指 / 自旋 / 超步数）：记录 PC + 故障地址 + 宽度。
  W4 循环计数：`bin 0x410..0x478` 这一段（bio_read + 写包）被走几次。
## 用法
    python verify/emu_fetch_fullwin_v1.py --img <v21.img> --win 0x1000 --mode A
    python verify/emu_fetch_fullwin_v1.py --img <v21.img> --win 0x8000 --mode A
    python verify/emu_fetch_fullwin_v1.py --img <img> --both           # 四组全跑
    python verify/emu_fetch_fullwin_v1.py --negctl                    # 负控制（必须红）
退出码：0 = 四组判据全绿；1 = 有红；2 = 环境/镜像不可用。
坐标：bin = file - 0x200；VA = 0xFFFF000080000000 + bin。只读镜像，不写文件、不碰设备。
"""
from __future__ import annotations
import argparse
import hashlib
import pathlib
import struct
import sys
try:  # 控制台硬化（GBK 下中文会 UnicodeEncodeError）
    for _s in (sys.stdout, sys.stderr):
        _s.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
try:
    from unicorn import (Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM,
                         UC_HOOK_CODE, UC_HOOK_MEM_INVALID)
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
        UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X8, UC_ARM64_REG_X9,
        UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21,
        UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4,
    )
except Exception as exc:  # pragma: no cover
    print("[FATAL] 需要 unicorn：%s" % exc)
    raise SystemExit(2)
# ---------------------------------------------------------------- 坐标常量
ALIAS = 0xFFFF000080000000
FILE_OFF = 0x200
MAP_LEN = 0x2B0000              # 覆盖整个 payload（0x2A4E00）+ 余量
STACK_BASE = 0x1800000
STACK_LEN = 0x40000
SP_TOP = STACK_BASE + 0x3F000
PART_NODE = 0x1801000           # 假分区结点：+0x20 放分区大小
PART_SIZE = 0x2000000           # 32 MiB（lk_b 级）
DATA_BUF = 0x1808000            # memalign 返回缓冲
STR_BUF = 0x1C0000              # 命令串缓冲（块会往串里塞 NUL，必须可写）
RET_SENTINEL = 0x1FF000         # 假 LR：函数 ret 到这里 = "回到调用者没炸"
BLOCK = 0x338                   # 块入口
SEND = 0x4C8                    # 包发送：adrp x8,#0xf2000; ldr x8,[x8,#0xb8]; ldr x9,[x8,#0x30]; br x9
SEND_RET = 0x4CC                # 该 bl 的返回点
CHUNK_CONST_PC = 0x414          # mov x9,#0x8000（分块常量）
CHUNK_CMP_PC = 0x41C            # csel x9, x21, x9, lo ⇒ 实际 chunk
LOOP_HEAD = 0x410               # 循环头（cbz x21）
LOOP_BODY_LO, LOOP_BODY_HI = 0x410, 0x478
# 块内六条外部调用（call site -> 静态目标）
EXT_CALLS = {
    0x398: ("bio_open", 0x69070),
    0x3D8: ("memalign", 0x6A188),
    0x3F8: ("snprintf", 0x6A8BC),
    0x430: ("bio_read", 0x690FC),
    0x480: ("free",     0x6A234),
    0x4A4: ("free",     0x6A234),
}
# m3 件（0fdc3580）把这些目标改成 +0x141C
FIXED = {0x398: 0x6A48C, 0x3D8: 0x6B5A4, 0x3F8: 0x6BCD8, 0x430: 0x6A518,
         0x480: 0x6B650, 0x4A4: 0x6B650}
# 冻结的参考路径长度（本次实测值写进来做漂移判据；改判据必须出新文件名）
REF = {
    ("A", 0x1000): None,   # A 档在 v2.1 上走到哪里由本轮实测决定（见报告）
    ("A", 0x8000): None,
    ("B", 0x1000): None,
    ("B", 0x8000): None,
}
HARD_CAP = 200000
SPIN_N = 8
def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
# ---------------------------------------------------------------- 位段解码
def bl_target(w: int, pc: int) -> int:
    imm26 = w & 0x3FFFFFF
    if imm26 & 0x2000000:
        imm26 -= 0x4000000
    return (pc + imm26 * 4) & 0xFFFFFFFFFFFFFFFF
def word_at(pay: bytes, bin_off: int) -> int:
    return struct.unpack_from("<I", pay, bin_off)[0]
class Machine:
    def __init__(self, pay: bytes):
        self.pay = pay
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(ALIAS, MAP_LEN)
        uc.mem_write(ALIAS, bytes(pay) + b"\x00" * (MAP_LEN - len(pay)))
        uc.mem_map(ALIAS + STACK_BASE, STACK_LEN)
        self.uc = uc
    def wr(self, bin_off, data: bytes):
        self.uc.mem_write(ALIAS + bin_off, data)
    def rd(self, bin_off, n):
        return bytes(self.uc.mem_read(ALIAS + bin_off, n))
    def rd64(self, bin_off):
        return struct.unpack("<Q", self.rd(bin_off, 8))[0]
class Run:
    def __init__(self, mode: str, win: int):
        self.mode = mode
        self.win = win
        self.steps = 0
        self.sends: list[tuple[int, int]] = []      # (buf VA, len)
        self.entered: dict[int, int] = {}           # 进入过的外部目标 -> 次数
        self.loop_iters = 0
        self.stop = "?"
        self.err = ""
        self.pc = -1
        self.fault_pc = -1
        self.fault_addr = -1
        self.fault_kind = ""
        self.trace: list[int] = []
        self.max_same = 0
        self.head: list[str] = []
        self.hit: dict[int, int] = {}
        self._last = -1
        self.stub_calls: list[tuple[str, int]] = []
        self.memalign_args: list[tuple[int, int]] = []
        self.bio_read_args: list[int] = []
def dis_one(pay: bytes, addr: int) -> str:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        it = next(md.disasm(pay[addr:addr + 4], addr))
        return "%s %s" % (it.mnemonic, it.op_str)
    except StopIteration:
        return "<undecodable>"

# ---- v2.2 候选补丁规格：m3 的 13 个常量站点（**不含** 0x4B4/0x4B8 的坏出口改道，
#      v2.1 已把那条指到自己的 cave stub bin 0x239C，本规格保留它）
# 每条 (bin, expect_4B, write_4B)；expect 不符 ⇒ 拒绝打补丁（gate 纪律）
V22_SITES = [
    (0x398, "36a30194", "3da80194"),   # bl bio_open  0x69070 -> 0x6A48C
    (0x3D8, "6ca70194", "73ac0194"),   # bl memalign  0x6A188 -> 0x6B5A4
    (0x3E4, "b6070090", "160800d0"),   # adrp x22 0x800F4000 -> 0x80102000（DATA 头缓冲页）
    (0x3E8, "c0023391", "c0020791"),   # add #0xCC0 -> #0x1C0（DATA 头缓冲偏移）
    (0x3F8, "31a90194", "38ae0194"),   # bl snprintf  0x6A8BC -> 0x6BCD8
    (0x3FC, "c0023391", "c0020791"),   # 第二次 add（同上）
    (0x430, "33a30194", "3aa80194"),   # bl bio_read  0x690FC -> 0x6A518
    (0x480, "6da70194", "74ac0194"),   # bl free（成功路径）0x6A234 -> 0x6B650
    (0x484, "890700d0", "090800d0"),   # adrp x9 0x800F2000 -> 0x80102000（fb_state/fb_ctx 页）
    (0x4A4, "64a70194", "6bac0194"),   # bl free（失败路径）
    (0x4C8, "880700d0", "080800d0"),   # adrp x8 0x800F2000 -> 0x80102000
    (0x534, "21d00254", "21580254"),   # b.ne 0x5F38 -> 0x5038（getvar 续行：fastboot_okay）
    (0x53C, "7f160014", "bf120014"),   # b    0x5F38 -> 0x5038
]


def apply_v22(pay: bytes) -> tuple[bytes, list[str]]:
    b = bytearray(pay)
    notes = []
    for off, exp, wr in V22_SITES:
        cur = bytes(b[off:off + 4]).hex()
        if cur != exp:
            raise SystemExit("[REFUSE] bin 0x%X expect %s 实读 %s（不是 v2.1 字节，拒绝打补丁）"
                             % (off, exp, cur))
        b[off:off + 4] = bytes.fromhex(wr)
        notes.append("0x%X %s->%s" % (off, exp, wr))
    return bytes(b), notes


M3_STUBS = {0x6A48C: "bio_open", 0x6B5A4: "memalign", 0x6BCD8: "snprintf",
            0x6A518: "bio_read", 0x6B650: "free"}
def emulate(pay: bytes, mode: str, win: int, verbose: bool = False, x1_fixture: int = 0) -> Run:
    m = Machine(pay)
    uc = m.uc
    r = Run(mode, win)
    # 假 fb_ctx 全局：0x1020B8 → 结点，结点 +0x30 → 桩地址（0x4C8 里 br x9 用）
    if mode == "B":
        for site, tgt in FIXED.items():
            pass  # 目标地址在字节里就已经是 m3 的（由调用方传 m3 字节），A/B 的差别见下
    fake_node = 0x1C1000
    m.wr(0x1020B8, struct.pack("<Q", ALIAS + fake_node))
    m.wr(fake_node + 0x30, struct.pack("<Q", ALIAS + 0x1C2000))  # 不会真的执行到（SEND 前打桩）
    # 参数串：fetch:<part>:<off>:<len> —— 块收到的是前缀之后的剩余串
    arg = b"misc:0x0:0x%x\x00" % win
    m.wr(STR_BUF, arg)
    # 寄存器夹具
    uc.reg_write(UC_ARM64_REG_X0, ALIAS + STR_BUF)
    uc.reg_write(UC_ARM64_REG_X1, x1_fixture)
    uc.reg_write(UC_ARM64_REG_X2, 0)
    uc.reg_write(UC_ARM64_REG_X3, 0)
    uc.reg_write(UC_ARM64_REG_LR, ALIAS + RET_SENTINEL)
    uc.reg_write(UC_ARM64_REG_SP, ALIAS + SP_TOP)
    m.wr(PART_NODE, b"\x00" * 0x40)
    m.wr(PART_NODE + 0x20, struct.pack("<Q", PART_SIZE))
    def code_hook(uc, addr, size, ud):
        binpc = addr - ALIAS
        r.steps += 1
        r.trace.append(binpc)
        if len(r.trace) > 32:
            r.trace.pop(0)
        r.hit[binpc] = r.hit.get(binpc, 0) + 1
        if verbose and len(r.head) < 200:
            r.head.append("%04X  %s" % (binpc, dis_one(pay, binpc)))
        if binpc == r._last:
            r.max_same += 1
        else:
            r.max_same = 1
            r._last = binpc
        if r.max_same >= SPIN_N:
            r.stop, r.pc = "spin", binpc
            uc.emu_stop()
            return
        if LOOP_BODY_LO <= binpc <= LOOP_BODY_HI and binpc == LOOP_HEAD:
            r.loop_iters += 1
        # 外部调用点：记录目标是否被"真进入"
        if binpc in EXT_CALLS:
            pass
        # 包发送打桩
        if binpc == SEND:
            buf = uc.reg_read(UC_ARM64_REG_X0)
            ln = uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            r.sends.append((buf, ln))
            lr = uc.reg_read(UC_ARM64_REG_LR)
            uc.reg_write(UC_ARM64_REG_X0, ln)      # 假设整包发出
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        if mode in ("B", "C") and binpc in M3_STUBS:
            kind = M3_STUBS[binpc]
            lr = uc.reg_read(UC_ARM64_REG_LR)
            r.stub_calls.append((kind, binpc))
            if kind == "bio_open":
                uc.reg_write(UC_ARM64_REG_X0, ALIAS + PART_NODE)
            elif kind == "memalign":
                r.memalign_args.append((uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                                        uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF))
                uc.reg_write(UC_ARM64_REG_X0, ALIAS + DATA_BUF)
            elif kind == "snprintf":
                dst = uc.reg_read(UC_ARM64_REG_X0)
                total = uc.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF
                hdr = b"DATA%08x" + bytes([0])
                uc.mem_write(dst, hdr)
                uc.reg_write(UC_ARM64_REG_X0, len(hdr) - 1)
            elif kind == "bio_read":
                n = uc.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF
                dst = uc.reg_read(UC_ARM64_REG_X1)
                uc.mem_write(dst, bytes((i * 7 + 3) & 0xFF for i in range(n)))
                r.bio_read_args.append(n)
                uc.reg_write(UC_ARM64_REG_X0, n)
            elif kind == "free":
                uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        if binpc == RET_SENTINEL:
            r.stop, r.pc = "exit", binpc
            uc.emu_stop()
    def mem_hook(uc, access, addr, size, value, ud):
        if access in (7, 9):   # UC_MEM_*_UNMAPPED 实际由 err hook 报
            pass
    def err_hook(uc, access, address, size, value, ud):
        r.fault_addr, r.fault_kind = address, "mem-%d" % access
    hs = [uc.hook_add(UC_HOOK_CODE, code_hook),
          uc.hook_add(UC_HOOK_MEM_INVALID, err_hook)]
    try:
        uc.emu_start(ALIAS + BLOCK, ALIAS + RET_SENTINEL, 0, HARD_CAP)
        if r.stop == "?":
            pc = (uc.reg_read(UC_ARM64_REG_PC) - ALIAS) & 0xFFFFFFFFFFFFFFFF
            r.pc = pc
            r.stop = "exit" if pc == RET_SENTINEL else "end"
    except UcError as exc:
        r.stop, r.err = "ucerror", str(exc)
        r.fault_pc = uc.reg_read(UC_ARM64_REG_PC) - ALIAS
    finally:
        for h in hs:
            uc.hook_del(h)
    return r
def summarize(r: Run, mode: str, win: int) -> dict:
    """把一次运行压成判据需要的几个数。"""
    hdr = [s for s in r.sends]
    return {
        "mode": mode,
        "win": win,
        "stop": r.stop,
        "steps": r.steps,
        "sends": [(hex(b), hex(n)) for b, n in r.sends],
        "n_sends": len(r.sends),
        "loop_iters": r.loop_iters,
        "fault_pc": hex(r.fault_pc) if r.fault_pc >= 0 else None,
        "fault_addr": hex(r.fault_addr) if (r.fault_addr or -1) >= 0 else None,
        "err": r.err,
        "tail": " ".join("%X" % p for p in r.trace[-10:]),
        "memalign": [(hex(a), hex(b)) for a, b in r.memalign_args],
        "bio_read": [hex(x) for x in r.bio_read_args],
        "stubs": ["%s@%X" % (k, a) for k, a in r.stub_calls],
    }
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", default=None)
    ap.add_argument("--win", default=None, help="0x1000 / 0x8000")
    ap.add_argument("--mode", default="A", choices=["A", "B", "C"])
    ap.add_argument("--both", action="store_true")
    ap.add_argument("--negctl", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--x1", default="0", help="进入块时 x1 的夹具值（真机上由派发器残留决定）")
    a = ap.parse_args()
    if a.img is None:
        print("[FATAL] 必须给 --img")
        return 2
    p = pathlib.Path(a.img)
    if not p.exists():
        print("[FATAL] 镜像不存在：%s" % a.img)
        return 2
    raw = p.read_bytes()
    pay = raw[FILE_OFF:]
    print("IMG  %s  %d B  sha256=%s  (payload %d B)" % (p.name, len(raw), sha256(raw), len(pay)))
    # 块本身自检：入口必须是 stp x29,x30,[sp,#-0x60]!
    if word_at(pay, BLOCK) != 0xA9BA7BFD:
        print("[FATAL] bin 0x338 不是块首 stp x29,x30,[sp,#-0x60]!（实读 %08x）" % word_at(pay, BLOCK))
        return 2
    # 静态：六条外部 bl 的目标（这决定 A 档会跳到哪）
    print("\n== 静态：块内六条外部 bl 的目标（从镜像字节解码） ==")
    targets = {}
    for site, (name, _doc) in EXT_CALLS.items():
        w = word_at(pay, site)
        t = bl_target(w, site)
        targets[site] = t
        print("  bin 0x%03X  bl -> bin 0x%05X   %s" % (site, t, name))
    # 五条 `b 0x5F38`
    for site in (0x534, 0x53C):
        w = word_at(pay, site)
        if (w & 0xFF000010) == 0x54000000:          # b.cond
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            cond = w & 0xF
            print("  bin 0x%03X  b.cond(#%d) -> bin 0x%05X   getvar 未命中续行"
                  % (site, cond, (site + imm * 4) & 0xFFFFFFFF))
        else:
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            print("  bin 0x%03X  b  -> bin 0x%05X   getvar 未命中续行"
                  % (site, (site + imm * 4) & 0xFFFFFFFF))
    if a.negctl:
        print("\n== 负控制：把块首改成 b . ⇒ 必须被判成自旋/红 ==")
        bad = bytearray(pay)
        struct.pack_into("<I", bad, BLOCK, 0x14000000)  # b .
        r = emulate(bytes(bad), "A", 0x1000)
        s = summarize(r, "NEG", 0x1000)
        print("  stop=%s steps=%d sends=%s" % (s["stop"], s["steps"], s["sends"]))
        ok = s["stop"] == "spin" and s["n_sends"] == 0
        print("  负控制 %s" % ("红（正确）" if ok else "**未红 ⇒ 本仿真无效**"))
        return 0 if ok else 1
    wins = [0x1000, 0x8000] if (a.both or a.win is None) else [int(a.win, 0)]
    modes = ["A", "B", "C"] if a.both else [a.mode]
    rows = []
    for mode in modes:
        for win in wins:
            # B 档：把五条 bl 的目标改到 m3 地址（就地改镜像副本的字节）
            pay2 = pay
            if mode == "C":
                pay2, notes = apply_v22(pay)
                print("  [C] v2.2 候选补丁：%d 个站点全部 expect 命中" % len(notes))
            elif mode == "B":
                b = bytearray(pay)
                nfix = 0
                for site, tgt in FIXED.items():
                    cur = bl_target(struct.unpack_from("<I", b, site)[0], site)
                    if cur == tgt:
                        continue
                    delta = (tgt - site) // 4
                    w = 0x94000000 | (delta & 0x3FFFFFF)
                    struct.pack_into("<I", b, site, w)
                    nfix += 1
                pay2 = bytes(b)
                print("  [B] 需要就地改写的外部 bl 站点数 = %d / 6（m3 件应为 0）" % nfix)
            r = emulate(pay2, mode, win, verbose=a.verbose,
                        x1_fixture=int(a.x1, 0) if isinstance(a.x1, str) else a.x1)
            s = summarize(r, mode, win)
            rows.append(s)
            print("\n== mode %s  win 0x%X ==" % (mode, win))
            for k in ("stop", "steps", "n_sends", "sends", "loop_iters", "fault_pc", "fault_addr", "err", "tail"):
                print("  %-11s %s" % (k, s[k]))
            if a.trace:
                for ln in r.head:
                    print("    " + ln)
    # ---------------- 判据
    print("\n== 判据 ==")
    bad = [0]

    def chk(cond, msg):
        print("  [%s] %s" % ("PASS" if cond else "FAIL", msg))
        if not cond:
            bad[0] += 1

    d = {(row["mode"], row["win"]): row for row in rows}
    os3_set = {0x69070, 0x690FC, 0x6A188, 0x6A234, 0x6A8BC}
    m3_set = {0x6A48C, 0x6A518, 0x6B5A4, 0x6B650, 0x6BCD8}
    tg = set(targets.values())
    family = "os3-const" if tg == os3_set else ("m3-const" if tg == m3_set else "mixed")
    print("  [INFO] 块内外部目标的家族判定：%s（%s）"
          % (family, "OS3 原常量，未替换" if family == "os3-const"
             else ("已换成 m3 的 +0x141C" if family == "m3-const" else "混用/待查")))

    if len(wins) == 2 and ("A", 0x1000) in d and ("A", 0x8000) in d:
        a1, a8 = d[("A", 0x1000)], d[("A", 0x8000)]
        for tag, row in (("0x1000", a1), ("0x8000", a8)):
            print("  [INFO] A 档 %s: stop=%s steps=%d fault_pc=%s sends=%d tail=%s"
                  % (tag, row["stop"], row["steps"], row["fault_pc"],
                     row["n_sends"], row["tail"]))
        same = (a1["steps"] == a8["steps"] and a1["stop"] == a8["stop"]
                and a1["fault_pc"] == a8["fault_pc"] and a1["n_sends"] == a8["n_sends"]
                and a1["tail"] == a8["tail"])
        chk(same, "C1 A 档 0x1000 与 0x8000 完全同构（步数/停点/故障 PC/发包数/尾迹）"
                  " => 块内不存在尺寸敏感性")
        if family == "os3-const":
            for tag, row in (("0x1000", a1), ("0x8000", a8)):
                fp = int(row["fault_pc"], 16) if row["fault_pc"] else -1
                chk(0x69070 <= fp <= 0x69078,
                    "C2 A 档 %s 失败点钉在**被调歪的 bio_open 体内**（fault_pc=0x%X，期望 0x69070..0x69078）"
                    % (tag, fp))
                chk(row["n_sends"] == 0,
                    "C2b A 档 %s 一个包都没发出去（实测 %d）" % (tag, row["n_sends"]))
        else:
            print("  [INFO] 家族=%s ⇒ C2/C2b 不适用（A 档没有外部桩，真 bio 层要硬件）" % family)

    for win in wins:
        row = d.get(("B", win))
        if row:
            lens = [int(n, 16) for _b, n in row["sends"]]
            chk(row["stop"] == "exit" and 0xC in lens and win in lens,
                "C3 正对照 B 档 0x%X 正常收工（stop=%s sends=%s）" % (win, row["stop"], row["sends"]))

    # C4 v2.2 候选：DATA 头必须从 OS5 的 DATA 缓冲页发出（0xFFFF0000801021C0）
    for win in wins:
        row = d.get(("C", win))
        if row and row["sends"]:
            buf0 = int(row["sends"][0][0], 16)
            chk(buf0 == 0xFFFF0000801021C0,
                "C4 v2.2 候选 0x%X 的 DATA 头缓冲 == OS5 页 0xFFFF0000801021C0（实测 0x%X）"
                % (win, buf0))
            lens = [int(n, 16) for _b, n in row["sends"]]
            chk(row["stop"] == "exit" and 0xC in lens and win in lens,
                "C4b v2.2 候选 0x%X 正常收工（stop=%s sends=%s）"
                % (win, row["stop"], row["sends"]))

    print("\nRESULT: %s（红 %d 条）" % ("GREEN" if bad[0] == 0 else "RED", bad[0]))
    return 0 if bad[0] == 0 else 1
if __name__ == "__main__":
    raise SystemExit(main())
