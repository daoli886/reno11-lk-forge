#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fixa_patchlib.py —— 修 A（halt 兜底狗双蹦床 + stg1 还狗）的**字节层**。

一工具一件事（AGENTS.md「工具架构」）：
    本件只做「坐标表 + 编码器 + 打补丁/回退 + 差分清点 + 洞台账」。
    * 仿真            → verify/fixa_emu.py
    * 差异段闸门判定  → verify/fixa_gate.py
    * 设计文书        → docs/FIXA-DESIGN-20261229.md

坐标系（与主仓 logs/REPORT-20261225-reboot-halt-chain.md 一致）：
    bin  = file - 0x200
    VA   = 0xFFFF000080000000 + bin
    file = bin + 0x200

纪律：
    * 只读基座镜像；除 --out 指定的候选件外不写任何东西。
    * 每个坐标都带「原厂 expect 字节」；expect 不符即 STOP（不猜、不覆盖）。
    * 每条指令的编码**自己算**（下面 bl()/b()/movz_w0() 三个式子），
      再与 keystone 独立对账、与 capstone 反解对账；三路不一致即 STOP。
      （本仓教训：只抄工具输出 = 把工具的 bug 当结论。）

用法：
    python verify/fixa_patchlib.py --selftest          # 静态自检 + 打字节表
    python verify/fixa_patchlib.py --dump-table        # 只打字节表
    python verify/fixa_patchlib.py --build fixa --out x.img
    python verify/fixa_patchlib.py --build stock --out x.img     # 变体：原厂
    变体名：fixa / stock / n1(拆①) / n2(①LENGTH 错值) / n3(拆②) / n4(stg1 不改)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import os

import sys as _sys
from pathlib import Path as _Path
_REPO_ROOT = _Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_REPO_ROOT))
from core.paths import signer_dir as _signer_dir, work_root as _work_root
_WORK_ROOT = _work_root().as_posix()


# ---------------------------------------------------------------- 基座（已验）
# 公开仓不提交原厂派生 LK 二进制；手动运行本遗留脚本时请将本地基座置于 fixtures/（gitignored）或传入路径。
BASE_IMG = _REPO_ROOT.as_posix() + "/fixtures/z8-int-bv-armed-r3.img"
BASE_SHA256 = "fc84d03d80cfd41cf601e0bd50ece6628d0401afe4b0ff73bf17adf64d96b571"
BASE_SIZE = 2772992                 # 0x2A5000
HDR = 0x200                         # 容器头：payload 首字节 = file 0x200
PAYLOAD_LEN = 0xD20A8               # bin 0 .. 0xD20A8
TEXT_END = 0x87000                  # .text/.rodata 边界（mkelf 的 --split，与 os4_lk.elf 同值）
VA_BASE = 0xFFFF000080000000

# ------------------------------------------------- 已占地址（不许重叠的邻居）
# claims.json 的 bin 区间 + 两条本批邻居（A4 守卫 / lk-generalized spare_b）。
EXTRA_CLAIMS = [
    (0x1B40, 0x22C4, "lk-generalized spare_b（claims.json note 2026-12-24 红队 B2）"),
    (0x22D8, 0x2398, "A4 守卫（本批设计件 M2-TOOLKIT-DESIGN-20261225 §2.3，占 193 B）"),
    # 修 A 自己（本件）
    (0x1348, 0x1380, "修A cave V7：T1+T2（本件）"),
]

# ---------------------------------------------------------------- 洞台账 / 选家
# 全镜像零洞清点结果（见 --selftest 打印的表）：
#   .text 内、4 对齐后 >=28 B、未被 claims/A4/spare_b 占用的洞共 16 个，
#   其中 15 个落在异常向量表 0x1000..0x1800 的每条入口尾巴里（每条 0x80 B 的填充），
#   第 16 个是 .text 尾部 0x86EF9..0x87000（260 B）——**不可用**：
#   它是一张 0x20 B 一条、以 "GNU\0" 结尾的记录表的尾部（0x86E10..0x86EF8 实读非零），
#   写进去会被“读表”的代码当数据读到 ⇒ 判为数据洞，弃用。
CAVE_HOLE = (0x1348, 0x1380, "异常向量表 0x1300 号入口（VBAR=0x…1000，0x80 一条）的尾部填充")
T1_BIN = 0x1348                     # 28 B : 0x1348..0x1364
T2_BIN = 0x1364                     # 28 B : 0x1364..0x1380
T_SIZE = 28

# ---------------------------------------------------------------- 编码器（自算）
MSR_DAIFSET2 = 0xD50342DF           # df 42 03 d5（原厂 0x1F558 / 0x1F46C 同一编码）
MOV_W0_0 = 0x52800000               # mov w0,#0   （原厂 0x0C00）
MOV_W0_1 = 0x52800020               # mov w0,#1   （原厂 0x6098 / 0x0BE8）


def movz_w0(imm16: int) -> int:
    """MOVZ W0,#imm16 = sf=0 opc=10 100101 hw=00 imm16 Rd=0 → 0x52800000|imm16<<5."""
    assert 0 <= imm16 <= 0xFFFF
    return 0x52800000 | ((imm16 & 0xFFFF) << 5)


def _branch(op: int, at: int, tgt: int) -> int:
    off = tgt - at
    assert off % 4 == 0, f"branch to unaligned target: {tgt:#x} from {at:#x}"
    assert -(1 << 27) <= off < (1 << 27), f"branch out of +-128MiB: {off:#x}"
    imm26 = (off >> 2) & 0x3FFFFFF
    return op | imm26


def bl(at: int, tgt: int) -> int:
    """BL  imm26 = (tgt-at)>>2  → 0x94000000|imm26."""
    return _branch(0x94000000, at, tgt)


def b(at: int, tgt: int) -> int:
    """B   imm26 = (tgt-at)>>2  → 0x14000000|imm26."""
    return _branch(0x14000000, at, tgt)


def le(word: int) -> bytes:
    return struct.pack("<I", word & 0xFFFFFFFF)


def le64(word: int) -> bytes:
    """8 B 小端（emu 注入链表节点用；不是指令编码）。"""
    return struct.pack("<Q", word & 0xFFFFFFFFFFFFFFFF)


# ---------------------------------------------------------------- 原厂原语地址
LEN_FN = 0x3E0A8                    # LENGTH 0x3E0A8(n)：[+0x04]=(n<<11)|8
PET_FN = 0x3E090                    # PET    0x3E090()：[+0x08]=0x1971
ARM_FN = 0x3E048                    # ARM    0x3E048(w0)：bit0=1 武装 / 0 撤防
SWRST_FN = 0x3E0C4                  # sw_reset(reason)
MTK_HALT = 0x1F430
PRINTF = 0x6C98C

# 武装期的三个常量（**实读镜像**得来，不是转抄）：
#   MODE   = (old & 0xDDFFFFB0) | 0x2200004D    ← 0x3E05C mov w12,#0x4D ; 0x3E06C movk w12,#0x2200
#   LENGTH = (45<<11)|8 = 0x16808               ← 0x3E0B4 bfi w8,w0,#11,#21 ; w8 初值 8
#   PET    = 0x1971                             ← 0x3E084 mov w9,#0x1971
MODE_MASK = 0xDDFFFFB0
MODE_ARM = 0x2200004D
MODE_DISARM = 0x22000000
LEN_N = 45
LEN_VAL = ((LEN_N << 11) | 8) & 0xFFFFFFFF     # 0x16808
PET_VAL = 0x1971

# ---------------------------------------------------------------- 蹦床（自算）
# 体 = [最少寄存器保存=0] → LENGTH → PET → arm → 重放原指令 → 跳回
# 为什么保存 0 个寄存器（逐站点论证，见设计件 §4.3）：
#   * 站点①（0x1F558）后继唯一指令是 0x1F55C 的 `b .`，无任何活跃寄存器；
#   * 站点②（0x6098）后继 `mov w1,#7` + `bl mtk_halt` 只读 w0/w1；
#   * 两个蹦床都以 `b <site+4>` **尾跳**回，x30 从不被消费 ⇒ 不必保存；
#   * 不碰 sp / x29 / x19–x28（stock 三个原语只动 x8–x12 / w8–w12）。
def _tramp(base: int, replay_word: int, replay_asm: str, back_bin: int):
    """7 条：LENGTH → PET → arm → 重放 → 尾跳回。带 keystone 文本供三路对账。"""
    e = [
        (base + 0x00, movz_w0(LEN_N), f"mov w0,#{LEN_N}", f"mov w0, #{LEN_N}",
         "LENGTH 的 n=45（与 stock 同值）"),
        (base + 0x04, bl(base + 0x04, LEN_FN), f"bl {LEN_FN:#x}", f"bl #0x{VA_BASE+LEN_FN:x}",
         "LENGTH → 0x16808"),
        (base + 0x08, bl(base + 0x08, PET_FN), f"bl {PET_FN:#x}", f"bl #0x{VA_BASE+PET_FN:x}",
         "PET → 0x1971"),
        (base + 0x0C, MOV_W0_1, "mov w0,#1", "mov w0, #1", "武装入参"),
        (base + 0x10, bl(base + 0x10, ARM_FN), f"bl {ARM_FN:#x}", f"bl #0x{VA_BASE+ARM_FN:x}",
         "MODE EN=1（+ 内置补一拍 PET）"),
        (base + 0x14, replay_word, replay_asm, replay_asm, "顶掉的那条原样重放（同 kind）"),
        (base + 0x18, b(base + 0x18, back_bin), f"b {back_bin:#x}", f"b #0x{VA_BASE+back_bin:x}",
         "尾跳回原落点 +4"),
    ]
    return [dict(off=o, word=w, asm=a, ks=k, note=n) for (o, w, a, k, n) in e]


TRAMP_T1 = _tramp(T1_BIN, MSR_DAIFSET2, "msr daifset,#2", 0x1F55C)   # 站点①：重放 msr daifset,#2
TRAMP_T2 = _tramp(T2_BIN, MOV_W0_1, "mov w0,#1", 0x609C)             # 站点②：重放 mov w0,#1

# ---------------------------------------------------------------- 三个落点
SITES = [
    dict(id="FIXA-1", name="halt_tail_hook", bin_=0x1F558,
         kind="bl（顶替非分支指令 msr daifset,#2，重放在体内）",
         expect=le(MSR_DAIFSET2), write=le(bl(0x1F558, T1_BIN)), tramp="T1",
         note="mtk_halt 尾：0x3E168 撤狗之后、`b .` 之前 ⇒ 兜 SWRST 静默失效"),
    dict(id="FIXA-2", name="rbbl_entry_hook", bin_=0x6098,
         kind="bl（顶替 mov w0,#1，重放在体内）",
         expect=le(MOV_W0_1), write=le(bl(0x6098, T2_BIN)), tramp="T2",
         note="reboot-bootloader handler：notifier 链之前 ⇒ 兜关机回调挂死"),
    dict(id="FIXA-3", name="stg1_rearm_arg", bin_=0x0C00,
         kind="movz 立即数改值（00 00 80 52 → 20 00 80 52，同 kind 同宽）",
         expect=le(MOV_W0_0), write=le(MOV_W0_1), tramp=None,
         note="oem stg1 返回路径：w0=0(撤狗) → w0=1(还狗)；LENGTH 已在 0x0BFC 写好 45"),
]

VARIANTS = {
    "fixa":  dict(drop=(), t1_len=LEN_N, fixa3=True),
    "stock": dict(drop=("FIXA-1", "FIXA-2"), t1_len=LEN_N, fixa3=False),
    "n1":    dict(drop=("FIXA-1",), t1_len=LEN_N, fixa3=True),
    "n2":    dict(drop=(), t1_len=10, fixa3=True),          # LENGTH 错值（10<<11|8 = 0x5008）
    "n3":    dict(drop=("FIXA-2",), t1_len=LEN_N, fixa3=True),
    "n4":    dict(drop=(), t1_len=LEN_N, fixa3=False),
}
N2_LEN_VAL = ((10 << 11) | 8) & 0xFFFFFFFF


# ---------------------------------------------------------------- 镜像 I/O
def load_base(path: str = BASE_IMG) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise SystemExit(
            f"STOP: 基座镜像不存在（{p}）—— 公开仓不入库原厂派生 LK 二进制，请提供本地基座文件。"
        )
    d = p.read_bytes()
    got = hashlib.sha256(d).hexdigest()
    if len(d) != BASE_SIZE or got != BASE_SHA256:
        raise SystemExit(f"STOP: 基座不符 —— size={len(d)} sha256={got}")
    return d


def payload(img: bytes) -> bytes:
    return img[HDR:HDR + PAYLOAD_LEN]


def read_bin(img: bytes, bin_off: int, n: int = 4) -> bytes:
    o = HDR + bin_off
    if bin_off < 0 or bin_off + n > PAYLOAD_LEN:
        raise SystemExit(f"STOP: bin@{bin_off:#x}+{n} 越出 payload")
    return img[o:o + n]


def build(variant: str, img: bytes | None = None) -> bytes:
    """返回打了该变体的整镜像字节（基座不动）。"""
    if variant not in VARIANTS:
        raise SystemExit(f"STOP: 未知变体 {variant}")
    v = VARIANTS[variant]
    out = bytearray(img if img is not None else load_base())
    # 三个落点
    for s in SITES:
        if s["id"] in v["drop"]:
            continue
        if s["id"] == "FIXA-3" and not v["fixa3"]:
            continue
        cur = bytes(out[HDR + s["bin_"]:HDR + s["bin_"] + 4])
        if cur != s["expect"]:
            raise SystemExit(f"STOP: {s['id']} bin@{s['bin_']:#x} 现状 {cur.hex(' ')} != expect {s['expect'].hex(' ')}")
        w = s["write"]
        if s["id"] == "FIXA-1" and v["t1_len"] != LEN_N:
            w = le(bl(0x1F558, T1_BIN))     # 落点不变，只改蹦床里的立即数
        out[HDR + s["bin_"]:HDR + s["bin_"] + 4] = w
    # 蹦床字节（按变体可选替换 T1 的 LENGTH 立即数）
    for tid, ins in (("T1", TRAMP_T1), ("T2", TRAMP_T2)):
        if tid == "T1" and "FIXA-1" in v["drop"]:
            continue
        if tid == "T2" and "FIXA-2" in v["drop"]:
            continue
        for it in ins:
            off, word = it["off"], it["word"]
            if tid == "T1" and v["t1_len"] != LEN_N and off == T1_BIN:
                word = movz_w0(v["t1_len"])
            cur = bytes(out[HDR + off:HDR + off + 4])
            if set(cur) != {0}:
                raise SystemExit(f"STOP: cave {tid} bin@{off:#x} 原厂非零（{cur.hex(' ')}）")
            out[HDR + off:HDR + off + 4] = le(word)
    return bytes(out)


def tramp_bytes(ins) -> bytes:
    return b"".join(le(i["word"]) for i in ins)


def cave_sha() -> str:
    return hashlib.sha256(tramp_bytes(TRAMP_T1) + tramp_bytes(TRAMP_T2)).hexdigest()


# ---------------------------------------------------------------- 差分清点
def diff_census(a: bytes, b: bytes):
    """逐字节比较两个整镜像，返回 [(offset, old, new)]。"""
    assert len(a) == len(b)
    return [(i, a[i], b[i]) for i in range(len(a)) if a[i] != b[i]]


def expected_diff(variant: str):
    """该变体**应收**改动的 bin 偏移集合（含 cave）。"""
    v = VARIANTS[variant]
    s = set()
    for st in SITES:
        if st["id"] in v["drop"]:
            continue
        if st["id"] == "FIXA-3" and not v["fixa3"]:
            continue
        s |= set(range(st["bin_"], st["bin_"] + 4))
    for tid, ins in (("T1", TRAMP_T1), ("T2", TRAMP_T2)):
        if (tid == "T1" and "FIXA-1" in v["drop"]) or (tid == "T2" and "FIXA-2" in v["drop"]):
            continue
        for it in ins:
            s |= set(range(it["off"], it["off"] + 4))
    return s


# ---------------------------------------------------------------- 洞清点
def zero_runs(pay: bytes, min_len: int = 28):
    runs, i, n = [], 0, len(pay)
    while i < n:
        if pay[i] == 0:
            j = i
            while j < n and pay[j] == 0:
                j += 1
            if j - i >= min_len:
                runs.append((i, j, j - i))
            i = j
        else:
            i += 1
    return runs


MAIN_REPO = Path(_WORK_ROOT + "/iqooz8-uefi-2026-11-02")
DEFAULT_CLAIMS = str(MAIN_REPO / "tools" / "claims.json")


def excluded_ranges(claims_path: str = DEFAULT_CLAIMS):
    """已占区间：claims.json + 本批邻居。claims 相对**主仓**根。"""
    out = list(EXTRA_CLAIMS)
    p = Path(claims_path)
    if not p.exists():
        raise SystemExit(f"STOP: claims 台账不存在（{p}）—— 不许在没台账的情况下选家")
    if p.exists():
        try:
            js = json.loads(p.read_text(encoding="utf-8"))
            for c in js.get("claims", []):
                b = c.get("bin")
                if isinstance(b, list) and len(b) == 2 and b[1] > b[0]:
                    out.append((b[0], b[1], f"claims.json:{c.get('task')}"))
        except Exception as e:      # 台账读不出来 = 不许选家
            raise SystemExit(f"STOP: claims.json 读不出（{e}）")
    # 本件自己的 cave 只允许与自身重叠 → 从邻居集合里剔掉
    return [r for r in out if r[2] != "修A cave V7：T1+T2（本件）"]


def hole_inventory(pay: bytes, claims_path=DEFAULT_CLAIMS):
    excl = excluded_ranges(claims_path)
    rows = []
    for s, e, L in zero_runs(pay):
        if e > TEXT_END:
            continue
        a = (s + 3) & ~3
        if e - a < 28:
            continue
        hit = [r for r in excl if r[0] < e and s < r[1]]
        rows.append(dict(bin_start=a, bin_end=e, usable=e - a, zero_from=s, taken=hit))
    return rows


# ---------------------------------------------------------------- 自检
def _three_way(rows):
    """三路对账：自算 word == keystone(文本) ；capstone(word) 反解出同样的助记符与目标。"""
    import capstone
    import keystone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    ks = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)
    bad = []
    for off, word, ks_text, mnem, want_tgt in rows:
        kb = bytes(ks.asm(ks_text, VA_BASE + off)[0])
        kw = int.from_bytes(kb[:4], "little")
        d = list(md.disasm(le(word), VA_BASE + off))
        ok_ks = (kw == word)
        ok_dis = bool(d)
        tgt = None
        if ok_dis:
            ops = d[0].op_str
            if "#" in ops:
                try:
                    tgt = int(ops.split("#")[-1], 16)
                except ValueError:
                    tgt = None
        ok_mn = ok_dis and d[0].mnemonic == mnem
        ok_tg = (want_tgt is None) or (tgt == VA_BASE + want_tgt)
        line = (f"bin@{off:#07x} {mnem:<8} word={word:#010x} 字节={le(word).hex(' ')} "
                f"keystone={kw:#010x} 反解={' '.join([d[0].mnemonic, d[0].op_str]) if ok_dis else '?'}")
        print(f"  [{'PASS' if (ok_ks and ok_mn and ok_tg) else 'FAIL'}] {line}")
        if not (ok_ks and ok_mn and ok_tg):
            bad.append(f"三路不一致 {off:#x}: ks={ok_ks} mn={ok_mn} tgt={ok_tg} ({tgt} vs {want_tgt})")
    return bad


def selftest(verbose=True) -> int:
    img = load_base()
    pay = payload(img)
    bad = []

    def chk(ok, msg):
        if not ok:
            bad.append(msg)
        if verbose:
            print(f"  [{'PASS' if ok else 'FAIL'}] {msg}")

    print("== 0. 基座 ==")
    chk(len(img) == BASE_SIZE, f"size == {BASE_SIZE} ({len(img)})")
    chk(hashlib.sha256(img).hexdigest() == BASE_SHA256, f"sha256 == {BASE_SHA256}")

    print("== 1. 落点 expect 字节（原厂现状）==")
    for s in SITES:
        cur = read_bin(img, s["bin_"])
        chk(cur == s["expect"],
            f"{s['id']} bin@{s['bin_']:#x} 现状 {cur.hex(' ')} == expect {s['expect'].hex(' ')}")

    print("== 2. cave 洞（原厂必须全零、且不与任何 claim 重叠）==")
    a, e, what = CAVE_HOLE
    chk(pay[a:e] == bytes(e - a), f"洞 {what} bin@{a:#x}..{e:#x} 全零（{e-a}B）")
    for tid, base in (("T1", T1_BIN), ("T2", T2_BIN)):
        chk(a <= base and base + T_SIZE <= e, f"{tid} bin@{base:#x}..{base+T_SIZE:#x} 落在洞内")
    for r in excluded_ranges():
        if r[0] < e and a < r[1]:
            chk(False, f"洞与已占区间重叠：{r[2]} bin@{r[0]:#x}..{r[1]:#x}")

    print("== 3. 三路对账（自算 word / keystone 汇编 / capstone 反解）==")
    rows = [(0x1F558, le(bl(0x1F558, T1_BIN)) and bl(0x1F558, T1_BIN),
             f"bl #0x{VA_BASE+T1_BIN:x}", "bl", T1_BIN),
            (0x6098, bl(0x6098, T2_BIN), f"bl #0x{VA_BASE+T2_BIN:x}", "bl", T2_BIN),
            (0x0C00, MOV_W0_1, "mov w0, #1", "mov", None)]
    for it in TRAMP_T1 + TRAMP_T2:
        want = None
        if it["asm"].startswith("bl "):
            want = int(it["asm"].split()[1], 16)
        elif it["asm"].startswith("b "):
            want = int(it["asm"].split()[1], 16)
        rows.append((it["off"], it["word"], it["ks"], it["asm"].split()[0].replace(",", ""), want))
    bad += _three_way(rows)

    print("== 4. 目标地址语义（每条分支反解必须等于设计目标）==")
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for name, off, word, tgt in [
            ("FIXA-1 → T1", 0x1F558, bl(0x1F558, T1_BIN), T1_BIN),
            ("FIXA-2 → T2", 0x6098, bl(0x6098, T2_BIN), T2_BIN),
            ("T1.back → 自旋点", T1_BIN + 0x18, b(T1_BIN + 0x18, 0x1F55C), 0x1F55C),
            ("T2.back → 重放后继", T2_BIN + 0x18, b(T2_BIN + 0x18, 0x609C), 0x609C)]:
        d = list(md.disasm(le(word), VA_BASE + off))[0]
        got = int(d.op_str.split("#")[-1], 16)
        chk(got == VA_BASE + tgt, f"{name}: bin@{off:#x} → {got:#x}（应 {VA_BASE+tgt:#x}）")

    print("== 5. 差分清点（fixa 变体只动 3 落点 + 56 B cave，共 68 B）==")
    dif = diff_census(img, build("fixa", img))
    got = {i - HDR for (i, _o, _n) in dif}
    want = expected_diff("fixa")
    chk(got <= want, f"改动集合 ⊆ 设计写入集合（实测变 {len(got)} B / 写入窗口 {len(want)} B）")
    chk(all(HDR <= i < HDR + PAYLOAD_LEN for (i, _o, _n) in dif),
        "所有改动都在 payload 内（容器头 0..0x1FF 与尾部一字节未动）")
    # 逐字节：写入窗口内的每个字节必须等于设计值（不受“恰好同为 0”影响）
    fx = build("fixa", img)
    bad_w = []
    for st in SITES:
        if bytes(fx[HDR + st["bin_"]:HDR + st["bin_"] + 4]) != st["write"]:
            bad_w.append(st["id"])
    for tid, ins, base in (("T1", TRAMP_T1, T1_BIN), ("T2", TRAMP_T2, T2_BIN)):
        if bytes(fx[HDR + base:HDR + base + T_SIZE]) != tramp_bytes(ins):
            bad_w.append(tid)
    chk(not bad_w, f"落点与 cave 的逐字节值 == 设计表（不符项：{bad_w or '无'}）")
    print(f"     改动字节数 = {len(dif)}（落点 3×4 = 12 B + cave 2×{T_SIZE} = {2*T_SIZE} B）")

    print("== 6. 变体可构建性（stock 必须与基座逐字节相同 = 回退件判据）==")
    chk(build("stock", img) == img, "build('stock') == 基座原样")
    for v in VARIANTS:
        build(v, img)
    print(f"     {len(VARIANTS)} 个变体全部可构建：{', '.join(sorted(VARIANTS))}")

    print("== 7. 洞清点（不许与 A4/spare_b/claims 重叠）==")
    inv = hole_inventory(pay)
    print(f"     .text 内可用零洞 {len(inv)} 个；其中被已占区间压掉 "
          f"{sum(1 for r in inv if r['taken'])} 个")
    hit = [r for r in inv if r["bin_start"] == T1_BIN]
    chk(len(hit) == 1 and not hit[0]["taken"], "T1 洞在清点表里且无占用")

    print("== 8. cave 内容 sha256 ==")
    print(f"     T1+T2 共 {2*T_SIZE} B sha256 = {cave_sha()}")

    print()
    print("== 结果 ==")
    if bad:
        print(f"FAIL: {len(bad)} 条")
        for m in bad:
            print("  - " + m)
        return 1
    print("PASS: 全部静态断言通过")
    return 0


def dump_table():
    load_base()
    print("# 修 A 字节表（自算；VA = 0xFFFF000080000000 + bin，file = bin + 0x200）"); print()
    print("## 落点（3 处，12 B）"); print()
    print("| # | 名 | bin@ | file@ | kind | expect（原厂现状） | write（修 A） |")
    print("|---|---|---|---|---|---|---|")
    for s in SITES:
        print(f"| {s['id']} | `{s['name']}` | {s['bin_']:#07x} | {s['bin_']+HDR:#07x} | {s['kind']} | "
              f"`{s['expect'].hex(' ')}` | `{s['write'].hex(' ')}` |")
    for tid, ins in (("T1", TRAMP_T1), ("T2", TRAMP_T2)):
        print()
        print(f"## 蹦床 {tid}（bin {ins[0]['off']:#07x}..{ins[-1]['off']+4:#07x}，{len(ins)*4} B）")
        print()
        print("| bin@ | file@ | word | 字节（落盘 LE） | 指令 | 作用 |")
        print("|---|---|---|---|---|---|")
        for it in ins:
            print(f"| {it['off']:#07x} | {it['off']+HDR:#07x} | `{it['word']:#010x}` | `{le(it['word']).hex(' ')}` | {it['asm']} | {it['note']} |")
        print()
        print(f"整段字节（{len(ins)*4} B）：`{tramp_bytes(ins).hex(' ')}`")
        print(f"sha256：`{hashlib.sha256(tramp_bytes(ins)).hexdigest()}`")
    print()
    print(f"## cave 整段 sha256（T1+T2 = {2*T_SIZE} B）")
    print()
    print(f"`{cave_sha()}`")
    print()
    print("## stg1 还狗（不占 cave）")
    print()
    print("| bin@ | file@ | 原厂 | 修为 | 语义 |")
    print("|---|---|---|---|---|")
    print(f"| 0x00c00 | 0x00e00 | `{MOV_W0_0:#010x}` = `{le(MOV_W0_0).hex(' ')}` | "
          f"`{MOV_W0_1:#010x}` = `{le(MOV_W0_1).hex(' ')}` | "
          f"`0x3E048(w0)` bit0：0=撤狗(EN=0)，1=还狗(EN=1 + 补一拍 PET) |")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--dump-table", action="store_true")
    ap.add_argument("--build", choices=sorted(VARIANTS))
    ap.add_argument("--out")
    ap.add_argument("--inventory", action="store_true", help="打印全镜像零洞清点")
    ap.add_argument("--claims", default=DEFAULT_CLAIMS)
    a = ap.parse_args(argv)
    if a.inventory:
        img = load_base()
        rows = hole_inventory(payload(img), a.claims)
        print(f"# .text(0..{TEXT_END:#x}) 内、4 对齐后 >=28 B 的零洞（已剔除 claims/A4/spare_b）：{len(rows)} 个\n")
        print("| # | bin 起 | bin 止 | 可用 | 零起 | 判 |")
        print("|---|---|---|---|---|---|")
        for i, r in enumerate(rows, 1):
            if r["taken"]:
                verdict = "已占：" + ";".join(x[2] for x in r["taken"])
            elif r["bin_start"] == T1_BIN:
                verdict = "**修A T1+T2**"
            else:
                verdict = "空闲"
            print(f"| {i} | {r['bin_start']:#07x} | {r['bin_end']:#07x} | {r['usable']} | {r['zero_from']:#07x} | {verdict} |")
        return 0
    if a.dump_table:
        dump_table()
        return 0
    if a.build:
        out = Path(a.out or "fixa-out.img")
        out.write_bytes(build(a.build))
        print(f"built variant={a.build} -> {out} sha256={hashlib.sha256(out.read_bytes()).hexdigest()}")
        return 0
    return selftest()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
