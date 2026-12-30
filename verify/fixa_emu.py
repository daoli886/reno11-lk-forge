#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fixa_emu.py —— 修 A 的**执行级**判据（unicorn 跑真实镜像字节）。

一句话：把修 A 的三处补丁 + 两个蹦床放进**真镜像字节**里，用 unicorn 执行
「reboot-bootloader handler → mtk_halt → sw_reset → 蹦床①」与「oem stg1 返回」两条真路径，
断言狗的三个寄存器（MODE/LENGTH/PET）在**该武装的时刻**真的是武装的。

四场景（设计件 §6）：
  S1 正常 reboot 链（SWRST 生效）→ 走到 SWRST 写；蹦床只武装、不改结局
  S2 SWRST 静默失效            → 蹦床①三写全部落地（MODE.EN=1 / LENGTH=0x16808 / PET=0x1971）
  S3 notifier 链挂死            → 指令上限截停，蹦床②三写已落地
  S4 oem stg1 一次性路径返回    → MODE 回到 boot 期武装态（与 stock 开机武装逐位相同）

负控制（必须真红）：
  N1 拆掉蹦床①（落点回原厂）→ S2 断言必红
  N2 把蹦床①的 LENGTH 写成错值（n=10）→ 必红
  N3 拆掉蹦床② → S3 必红
  N4（设计自带，额外）stg1 不改（0x0C00 保持原厂 w0=0）→ S4 必红

指令上限（AGENTS.md「有界循环」/ 宪法 S2.6）：每条路径都带上限，超限即判「挂死」并停；
S3 的**合格判据**就是「在上限处截停」。

零设备：只用文件字节 + unicorn 内存模型；不碰 adb/fastboot、不写任何镜像文件。

用法：
    python verify/fixa_emu.py --all              # 四场景 + 四负控，全绿 exit 0
    python verify/fixa_emu.py --one S2           # 单场景：绿 exit 0 / 红 exit 1
    python verify/fixa_emu.py --one N1           # 单负控：**红 exit 0**（负控合格）/ 没红 exit 1
    python verify/fixa_emu.py --all -v           # 附带 MMIO 写轨迹
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import (
    UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_ARM64_REG_X30, UC_ARM64_REG_PC,
    UC_ARM64_REG_LR,
)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixa_patchlib as PL  # noqa: E402

_X = __import__("unicorn.arm64_const", fromlist=["x"])
XREG = {n: getattr(_X, f"UC_ARM64_REG_X{n}") for n in range(0, 31)}

# ---------------------------------------------------------------- 地址空间
IMG_VA = PL.VA_BASE                    # 0xFFFF000080000000
IMG_MAP = 0x00100000                   # 1 MiB（payload 0xD20A8）
RAM_VA = IMG_VA + IMG_MAP              # 0xFFFF000080100000  LK 的 DRAM（全局 0x80102000…）
RAM_MAP = 0x00200000
SCRATCH = RAM_VA + 0x001F0000          # 0xFFFF0000802F0000  注入用
STACK_TOP = RAM_VA + 0x000F0000        # 0xFFFF0000801F0000
TOPRGU = 0xFFFF00001C007000
TOPRGU_MAP = 0x1000

# ---------------------------------------------------------------- 常量
MODE0 = 0xB300004D                     # 上电态：带保留位，用来验证 mask 行为
LENGTH0 = 0x00000008                   # 复位默认（stock 开机不动 LENGTH）
PET0 = 0x00000000
BUDGET = 400_000                       # 每场景指令上限

HANDLER_RBBL = 0x6070
MTK_HALT = 0x1F430
SPIN = 0x1F55C
PRINTF = 0x6C98C
OKAY = 0x5038
BOOT_ARM = 0x3E41C
ARM_RET = 0x3E08C
STG1_ARM_PRE = 0x0BDC
STG1_STOP = 0x0C10

O_MODE, O_LENGTH, O_PET, O_SWRST, O_BOOTMODE, O_DFD = 0x00, 0x04, 0x08, 0x14, 0x24, 0x48
MODEMASK = PL.MODE_MASK                # 0xDDFFFFB0
MODE_ARM = PL.MODE_ARM                 # 0x2200004D
MODE_DISARM = PL.MODE_DISARM           # 0x22000000
LEN_VAL = PL.LEN_VAL                   # 0x16808
PET_VAL = PL.PET_VAL                   # 0x1971
SWRST_VAL = 0x1209


class Emu:
    """一个场景一个 Emu；代码全部来自真实镜像字节（只换补丁变体）。"""

    def __init__(self, variant, swrst="reset", notifier="empty",
                 mode0=MODE0, length0=LENGTH0, pet0=PET0, verbose=False):
        self.variant, self.verbose = variant, verbose
        self.img = PL.build(variant)
        self.pay = PL.payload(self.img)
        self.swrst_mode = swrst
        self.notifier = notifier
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(IMG_VA, IMG_MAP)
        self.uc.mem_map(RAM_VA, RAM_MAP)
        self.uc.mem_map(TOPRGU, TOPRGU_MAP)
        self.uc.mem_write(IMG_VA, self.pay)
        self.writes = []
        self.writes_since = {}
        self._mark = {}
        self.regs = {O_MODE: mode0, O_LENGTH: length0, O_PET: pet0,
                     O_SWRST: 0, O_BOOTMODE: 0, O_DFD: 0}
        for off, val in self.regs.items():
            self.uc.mem_write(TOPRGU + off, PL.le(val))
        self.stop_reason = None
        self.reset_value = None
        self.spin_hits = 0
        self.insn = 0
        self.snaps = {}
        self.visits = {}
        self._stop_at_arm_ret = False
        self._budget = BUDGET
        self._setup_notifier()
        self._setup_hooks()

    # ---------------- 注入（只写 emu 内存，不进镜像文件）
    def _setup_notifier(self):
        HEAD = 0x000B4B28            # notifier 链表头 bin@0xB4B28（VA 0xFFFF0000800B4B28）
        if self.notifier == "empty":
            self.uc.mem_write(IMG_VA + HEAD + 0, PL.le64(IMG_VA + HEAD))
            self.uc.mem_write(IMG_VA + HEAD + 8, PL.le64(IMG_VA + HEAD))
            self.hang_addr = None
        elif self.notifier == "hang":
            node, hang, name = SCRATCH, SCRATCH + 0x200, SCRATCH + 0x40
            self.uc.mem_write(hang, PL.le(0x14000000))              # b .  ← 注入的死循环
            self.uc.mem_write(name, b"inject\x00")
            self.uc.mem_write(node + 0x00, PL.le64(IMG_VA + HEAD))
            self.uc.mem_write(node + 0x08, PL.le64(IMG_VA + HEAD))
            self.uc.mem_write(node + 0x10, PL.le64(name))
            self.uc.mem_write(node + 0x18, PL.le64(0))
            self.uc.mem_write(node + 0x20, PL.le64(hang))
            self.uc.mem_write(IMG_VA + HEAD + 0, PL.le64(IMG_VA + HEAD))
            self.uc.mem_write(IMG_VA + HEAD + 8, PL.le64(node))
            self.hang_addr = hang
        else:
            raise SystemExit(f"STOP: 未知 notifier 模型 {self.notifier}")

    def _setup_hooks(self):
        uc = self.uc

        def on_code(u, addr, size, ud):
            self.insn += 1
            if self.insn > self._budget:
                self.stop_reason = self.stop_reason or "budget"
                u.emu_stop()
                return
            self.visits[addr] = self.visits.get(addr, 0) + 1
            if addr in (IMG_VA + PRINTF, IMG_VA + OKAY):
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
                return
            if addr == IMG_VA + SPIN:
                self.spin_hits += 1
                if self.spin_hits >= 2:
                    self.stop_reason = "spin"
                    u.emu_stop()
                return
            if addr == IMG_VA + PL.T1_BIN:
                self._mark["T1"] = len(self.writes)
            if addr == IMG_VA + PL.T2_BIN:
                self._mark["T2"] = len(self.writes)
            if addr in (IMG_VA + PL.T1_BIN, IMG_VA + PL.T2_BIN,
                        IMG_VA + PL.T1_BIN + 0x18, IMG_VA + PL.T2_BIN + 0x18):
                self.snaps[addr] = self._snap()
                for tid in ("T1", "T2"):
                    if addr == IMG_VA + (PL.T1_BIN if tid == "T1" else PL.T2_BIN) + 0x18:
                        self.writes_since[tid] = [(o, v) for (_pc, o, v) in self.writes[self._mark.get(tid, 0):]]
            if addr == IMG_VA + STG1_STOP:
                self.stop_reason = "stg1_stop"
                u.emu_stop()
                return
            if addr == IMG_VA + ARM_RET and self._stop_at_arm_ret:
                self.stop_reason = "arm_ret"
                u.emu_stop()

        def on_write(u, access, addr, size, value, ud):
            if TOPRGU <= addr < TOPRGU + TOPRGU_MAP:
                off = addr - TOPRGU
                pc = u.reg_read(UC_ARM64_REG_PC) - IMG_VA
                self.writes.append((pc, off, value))
                if off == O_SWRST:
                    if self.swrst_mode == "reset":
                        self.reset_value = value
                        self.stop_reason = "swrst_reset"
                        u.emu_stop()
                        return
                    # 'noeffect'：写下去也不生效 ⇒ 立即回滚
                    u.mem_write(addr, PL.le(self.regs[O_SWRST]))
                    return
                self.regs[off] = value

        uc.hook_add(UC_HOOK_CODE, on_code)
        uc.hook_add(UC_HOOK_MEM_WRITE, on_write)

    def _snap(self):
        u = self.uc
        d = dict(sp=u.reg_read(UC_ARM64_REG_SP), x29=u.reg_read(UC_ARM64_REG_X29),
                 lr=u.reg_read(UC_ARM64_REG_X30), w0=u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF)
        for n in range(19, 29):
            d[f"x{n}"] = u.reg_read(XREG[n])
        return d

    # ---------------- 运行
    def run(self, begin, sp=STACK_TOP, x16=None, budget=None, w0=0):
        uc = self.uc
        if budget is not None:
            self._budget = budget
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_X29, 0)
        uc.reg_write(UC_ARM64_REG_X30, 0)
        for n in range(0, 19):
            uc.reg_write(XREG[n], 0)
        uc.reg_write(UC_ARM64_REG_X0, w0)
        if x16 is not None:
            uc.reg_write(XREG[16], x16)
        self.stop_reason = None
        self.insn = 0
        try:
            uc.emu_start(IMG_VA + begin, 0, 0, self._budget * 2)
        except UcError as e:
            pc = uc.reg_read(UC_ARM64_REG_PC) - IMG_VA
            self.stop_reason = f"uc_error:{e}@bin{pc:#x}"
            if self.verbose:
                print(f"    !! UcError {e} pc=bin{pc:#x}")
        if self.stop_reason is None:
            self.stop_reason = "fell_off"
        return self

    def reg(self, off):
        return self.regs[off]

    def mode_en(self):
        return self.regs[O_MODE] & 1

    def swrst_writes(self):
        return [(pc, v) for (pc, o, v) in self.writes if o == O_SWRST]

    def arm_triplet_last(self):
        """最近三次 (LENGTH,PET,MODE) 写，按发生顺序。"""
        return [(o, v) for (_pc, o, v) in self.writes if o in (O_MODE, O_LENGTH, O_PET)][-3:]


class Report:
    def __init__(self, name):
        self.name, self.lines, self.ok = name, [], True

    def chk(self, cond, msg, detail=""):
        self.lines.append((bool(cond), msg, detail))
        if not cond:
            self.ok = False
        return bool(cond)

    def dump(self):
        print(f"\n===== {self.name} =====")
        for good, msg, detail in self.lines:
            print(f"  [{'PASS' if good else 'FAIL'}] {msg}" + (f"   {{{detail}}}" if detail else ""))
        print(f"  → {'GREEN' if self.ok else 'RED'}")
        return self.ok


# ---------------------------------------------------------------- S1
def s1():
    r = Report("S1 正常 reboot 链（SWRST 生效）：走到 SWRST 写，蹦床只武装不改结局")
    fx = Emu("fixa", swrst="reset").run(HANDLER_RBBL)
    st = Emu("stock", swrst="reset").run(HANDLER_RBBL)
    r.chk(fx.stop_reason == "swrst_reset", "fixa：执行停在 SWRST 写（= 复位点）", f"stop={fx.stop_reason}, insn={fx.insn}")
    r.chk(st.stop_reason == "swrst_reset", "stock 基线：同样停在 SWRST 写", f"stop={st.stop_reason}, insn={st.insn}")
    r.chk(fx.reset_value == SWRST_VAL, f"SWRST 值 == {SWRST_VAL:#x}", f"实测 {fx.reset_value}")
    r.chk(st.reset_value == SWRST_VAL, f"stock 基线 SWRST 值 == {SWRST_VAL:#x}", f"实测 {st.reset_value}")
    r.chk(fx.visits.get(IMG_VA + PL.T2_BIN, 0) == 1, "蹦床②在复位前进入**恰好一次**")
    r.chk(fx.visits.get(IMG_VA + PL.T1_BIN, 0) == 0, "蹦床①**未**进入（SWRST 生效 ⇒ 到不了自旋）")
    # 结局不变：到达 SWRST 时 MODE 已被 stock 的 0x3E168 撤掉（T2 武装 → stock 撤 → 写 SWRST 的顺序成立）
    armed_mode = (MODE0 & MODEMASK) | MODE_ARM
    disarmed = ((armed_mode & 0xDDFFFFB6) | MODE_DISARM) & 0xFFFFFFFF
    r.chk(fx.reg(O_MODE) == disarmed,
          "到 SWRST 时 MODE == (蹦床②武装值 & 0xDDFFFFB6) | 0x22000000（stock 撤狗顺序未变）",
          f"MODE={fx.reg(O_MODE):#010x} 应 {disarmed:#010x}")
    r.chk(fx.reg(O_LENGTH) == LEN_VAL, f"LENGTH == {LEN_VAL:#x}（只有蹦床②会写这个值）", f"{fx.reg(O_LENGTH):#x}")
    r.chk(fx.reg(O_PET) == PET_VAL, f"PET == {PET_VAL:#x}", f"{fx.reg(O_PET):#x}")
    r.chk(len(fx.swrst_writes()) == 1, "SWRST 只写一次（蹦床没制造第二次复位）", str(fx.swrst_writes()))
    r.chk(fx.reset_value == st.reset_value, "结局（复位值）与 stock 基线完全相同")
    r.chk(st.reg(O_LENGTH) == LENGTH0, "stock 基线：LENGTH 仍是复位默认（证明 0x16808 只能来自蹦床）",
          f"{st.reg(O_LENGTH):#x}")
    return r


# ---------------------------------------------------------------- S2
def s2():
    r = Report("S2 SWRST 静默失效：蹦床①的武装三写必须全部落地")
    e = Emu("fixa", swrst="noeffect").run(HANDLER_RBBL)
    r.chk(bool(e.swrst_writes()) and e.swrst_writes()[-1][1] == SWRST_VAL,
          "SWRST 写确实发生过（0x1209）但设备没复位", str(e.swrst_writes()[-1:]))
    r.chk(e.stop_reason == "spin", "执行到达 mtk_halt 的 `b .` 自旋点", f"stop={e.stop_reason}, insn={e.insn}")
    r.chk(e.visits.get(IMG_VA + PL.T1_BIN, 0) == 1, "蹦床①进入恰好一次")
    r.chk(e.mode_en() == 1, "★ 读回 MODE.EN == 1（狗被武装）", f"MODE={e.reg(O_MODE):#010x}")
    r.chk(e.reg(O_LENGTH) == LEN_VAL, f"★ 读回 LENGTH == {LEN_VAL:#x}", f"{e.reg(O_LENGTH):#x}")
    r.chk(e.reg(O_PET) == PET_VAL, f"★ 读回 PET == {PET_VAL:#x}", f"{e.reg(O_PET):#x}")
    tri = e.writes_since.get("T1", [])
    r.chk([o for o, _v in tri] == [O_LENGTH, O_PET, O_MODE, O_PET],
          "写序 = LENGTH → PET → MODE →（arm 内部补一拍）PET（AGENTS.md 武装顺序）",
          str([(hex(o), hex(v)) for o, v in tri]))
    r.chk(e.reg(O_MODE) == ((MODE0 & MODEMASK) | MODE_ARM),
          f"MODE == (上电态 & {MODEMASK:#x}) | {MODE_ARM:#x}（mask 行为正确）",
          f"{e.reg(O_MODE):#010x}")
    r.chk(e.visits.get(IMG_VA + PL.T1_BIN + 0x14, 0) == 1,
          "重放的 `msr daifset,#2` 被执行（emu 不建模 DAIF，故只认 PC+字节）",
          f"该处字节={PL.le(PL.MSR_DAIFSET2).hex(' ')}")
    si = e.snaps.get(IMG_VA + PL.T1_BIN)
    so = e.snaps.get(IMG_VA + PL.T1_BIN + 0x18)
    same = bool(si and so) and all(si[k] == so[k] for k in si if k not in ("lr", "w0"))
    r.chk(same, "蹦床不碰 sp/x19–x28/x29（「零寄存器保存」的自证）", f"in={si} out={so}")
    return r


# ---------------------------------------------------------------- S3
def s3():
    r = Report("S3 notifier 链挂死：指令上限截停时，蹦床②的三写已落地")
    e = Emu("fixa", swrst="noeffect", notifier="hang").run(HANDLER_RBBL)
    r.chk(e.stop_reason == "budget", "在上限处截停（挂在注入回调里，不往下跑）",
          f"stop={e.stop_reason}, insn={e.insn}")
    r.chk(e.visits.get(e.hang_addr, 0) > 1, "确实停在注入的死循环地址",
          f"hits={e.visits.get(e.hang_addr, 0)}")
    r.chk(e.visits.get(IMG_VA + PL.T2_BIN, 0) == 1, "蹦床②在挂死前已进入一次")
    r.chk(e.mode_en() == 1, "★ 挂死时 MODE.EN == 1", f"MODE={e.reg(O_MODE):#010x}")
    r.chk(e.reg(O_LENGTH) == LEN_VAL, f"★ LENGTH == {LEN_VAL:#x}", f"{e.reg(O_LENGTH):#x}")
    r.chk(e.reg(O_PET) == PET_VAL, f"★ PET == {PET_VAL:#x}", f"{e.reg(O_PET):#x}")
    r.chk(e.visits.get(IMG_VA + PL.T1_BIN, 0) == 0, "蹦床①未进入（还没走到 halt 尾 ⇒ 两落点分工互斥）")
    return r


# ---------------------------------------------------------------- S4
def _boot_ref(mode0=MODE0, length0=LENGTH0, pet0=PET0):
    """stock 开机武装链 0x3E41C(1)（真字节）→ 返回时读 MODE/PET。"""
    e = Emu("stock", mode0=mode0, length0=length0, pet0=pet0)
    e._stop_at_arm_ret = True
    e.run(BOOT_ARM, w0=1)
    return e


def _stg1(variant):
    e = Emu(variant, swrst="noeffect")
    stub = SCRATCH + 0x100
    e.uc.mem_write(stub, PL.le(0xD2824680) + PL.le(0xD65F03C0))   # movz x0,#0x1234 ; ret（载荷桩）
    e.run(STG1_ARM_PRE, sp=STACK_TOP - 0x400, x16=stub)
    return e


def s4():
    r = Report("S4 oem stg1 一次性路径返回：MODE 回到 boot 期武装态")
    e = _stg1("fixa")
    ref = _boot_ref()
    r.chk(e.stop_reason == "stg1_stop", "停在返回路径 msr sctlr_el1 之前", f"stop={e.stop_reason}, insn={e.insn}")
    r.chk(ref.stop_reason == "arm_ret", "参考链（stock 开机武装 0x3E41C(1)）跑完", f"stop={ref.stop_reason}")
    r.chk(e.visits.get(IMG_VA + 0x0C00, 0) == 1, "返回路径的 0x0C00 被执行一次")
    r.chk(e.mode_en() == 1, "★ 返回后 MODE.EN == 1（还狗了）", f"MODE={e.reg(O_MODE):#010x}")
    r.chk(e.reg(O_LENGTH) == LEN_VAL, f"★ 返回后 LENGTH == {LEN_VAL:#x}", f"{e.reg(O_LENGTH):#x}")
    r.chk(e.reg(O_PET) == PET_VAL, f"★ 返回后 PET == {PET_VAL:#x}", f"{e.reg(O_PET):#x}")
    r.chk(e.reg(O_MODE) == ref.reg(O_MODE),
          "MODE 与 stock 开机武装态**逐位相同**（同一函数同一入参，不是抄来的常量）",
          f"stg1={e.reg(O_MODE):#010x} boot={ref.reg(O_MODE):#010x}")
    r.chk(e.reg(O_PET) == ref.reg(O_PET), "PET 与 stock 开机武装态相同",
          f"{e.reg(O_PET):#x} vs {ref.reg(O_PET):#x}")
    r.chk(e.uc.reg_read(UC_ARM64_REG_X0) == 0x1234,
          "载荷返回值 x0 未被还狗改动（0x0C08 从栈上取回）", f"x0={e.uc.reg_read(UC_ARM64_REG_X0):#x}")
    return r


# ---------------------------------------------------------------- 负控制
def n1():
    r = Report("N1 拆掉蹦床① → S2 的武装断言必红")
    e = Emu("n1", swrst="noeffect").run(HANDLER_RBBL)
    r.chk(e.stop_reason == "spin", "仍走到自旋点（链没变）", f"stop={e.stop_reason}")
    r.chk(e.visits.get(IMG_VA + PL.T1_BIN, 0) == 0, "蹦床①确实没跑")
    # S2 的判别断言是 MODE.EN：蹦床②先武装 → stock 0x3E168 撤 → 只有蹦床①能把 EN 再拉起来
    r.chk(e.mode_en() == 0, "★ S2 的判别断言（MODE.EN==1）红：实测 EN==0（撤狗后无人再武装 = 原缺陷复现）",
          f"MODE={e.reg(O_MODE):#010x}")
    return r


def n2():
    r = Report("N2 蹦床① LENGTH 写成 n=10 → S2 的 LENGTH 断言必红")
    e = Emu("n2", swrst="noeffect").run(HANDLER_RBBL)
    r.chk(e.stop_reason == "spin", "仍走到自旋点", f"stop={e.stop_reason}")
    r.chk(e.reg(O_LENGTH) == PL.N2_LEN_VAL, f"LENGTH 实测为错值 {PL.N2_LEN_VAL:#x}", f"{e.reg(O_LENGTH):#x}")
    r.chk(e.reg(O_LENGTH) != LEN_VAL, "S2 的 LENGTH 断言红（≠ 0x16808）")
    r.chk(e.mode_en() == 1, "MODE.EN 仍为 1（红的是 LENGTH 那条，不是别的原因）")
    return r


def n3():
    r = Report("N3 拆掉蹦床② → S3 的武装断言必红")
    e = Emu("n3", swrst="noeffect", notifier="hang").run(HANDLER_RBBL)
    r.chk(e.stop_reason == "budget", "仍在挂死处被上限截停", f"stop={e.stop_reason}")
    r.chk(e.visits.get(IMG_VA + PL.T2_BIN, 0) == 0, "蹦床②确实没跑")
    # S3 的判别断言是 LENGTH/PET：没有②就没人把窗口写成 45（LENGTH 停在复位默认）与补 PET
    r.chk(e.reg(O_LENGTH) != LEN_VAL,
          f"★ S3 的判别断言（LENGTH=={LEN_VAL:#x}）红：实测 {e.reg(O_LENGTH):#x}（复位默认，非设计窗口）")
    r.chk(e.reg(O_PET) != PET_VAL, f"★ S3 的判别断言（PET=={PET_VAL:#x}）红：实测 {e.reg(O_PET):#x}")
    return r


def n4():
    r = Report("N4 stg1 不改（0x0C00 保持原厂 w0=0）→ S4 的还狗断言必红")
    e = _stg1("n4")
    r.chk(e.stop_reason == "stg1_stop", "同样停在 0x0C10 之前", f"stop={e.stop_reason}")
    r.chk(e.mode_en() == 0, "S4 的 MODE.EN 断言红（返回后被撤狗 ⇒ ==0）", f"MODE={e.reg(O_MODE):#010x}")
    r.chk(e.reg(O_LENGTH) == LEN_VAL, "LENGTH 仍在（红的是 EN 那条）", f"{e.reg(O_LENGTH):#x}")
    return r


POSITIVE = {"S1": s1, "S2": s2, "S3": s3, "S4": s4}
NEGATIVE = {"N1": n1, "N2": n2, "N3": n3, "N4": n4}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--one", choices=sorted(list(POSITIVE) + list(NEGATIVE)))
    ap.add_argument("--all", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    if a.one:
        if a.one in POSITIVE:
            ok = POSITIVE[a.one]().dump()
            print(f"EXIT {a.one}: {'0 (GREEN)' if ok else '1 (RED)'}")
            return 0 if ok else 1
        ok = NEGATIVE[a.one]().dump()
        print(f"EXIT {a.one}: {'0 (负控合格：真红)' if ok else '1 (负控不合格：没红)'}")
        return 0 if ok else 1

    if not a.all:
        ap.print_help()
        return 2

    res = {}
    for name, fn in list(POSITIVE.items()) + list(NEGATIVE.items()):
        res[name] = fn().dump()

    print("\n===== 汇总 =====")
    print("| 项 | 期望 | 结果 |")
    print("|---|---|---|")
    for n in POSITIVE:
        print(f"| {n} | 绿 | {'PASS' if res[n] else 'FAIL'} |")
    for n in NEGATIVE:
        print(f"| {n} | 红（负控合格） | {'PASS' if res[n] else 'FAIL'} |")
    allok = all(res.values())
    print("\nALL GREEN: 4 场景 + 4 负控全部符合预期" if allok else "\nFAILED: 见上表")
    return 0 if allok else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
