#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fixa_gate.py —— 修 A 的**差异段闸门**（逐字节断言 + cave 内容 sha）。

一个工具一件事：本件只做判定，不编码、不仿真（编码在 fixa_patchlib.py，执行级判据在 fixa_emu.py）。

闸门吃**真实候选件**（不是自己构造的中间物），断言 6 组：

  G1 基座对账       ：候选件里「除修 A 窗口以外的每一个字节」必须 == 基座（逐字节，不是抽样）
  G2 三落点         ：3 处 × 4 B 必须 == 设计 write（值相等，不是「!= expect」）
  G3 cave T1/T2     ：56 B 必须 == 设计表，且 T1/T2 各自的 sha256 == 常量
  G4 cave 整段 sha  ：T1+T2 拼起来 sha256 == 常量（设计件 §5 那个）
  G5 邻居不动       ：A4 守卫 0x22D8..0x2398、spare_b 0x1B40..0x22C4 一字节未动
  G6 容器头/尾      ：file 0..0x1FF 与 payload 之后一字节未动

负控制（--selfcheck，必须真红）：对**每一个**窗口的**每一个**字节做单字节翻转，
每一次都必须让闸门退出 1；一次不红 = 负控不合格（闸门无效）。

用法：
    python verify/fixa_gate.py --selfcheck          # 先跑正控（fixa 变体应 PASS），再跑 68 次单字节负控
    python verify/fixa_gate.py                      # 对内存里的 fixa 变体跑一次（应 PASS）
    python verify/fixa_gate.py --img <候选件.img>    # 对真实候选件跑（未来构建器产物）
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixa_patchlib as PL  # noqa: E402

T1_SHA = ""   # 运行时从数据表算，避免手抄（见 _consts）
T2_SHA = ""
CAVE_SHA = ""

# 期望常量（写死在这里 = 闸门自己有一份账；与 patchlib 算出来的比对，两边不一致就红）
T1_SHA_EXPECT = "fc86d0f4f89004e0534a5c0caeaa53f0d2f71a16beaaa4d2f6d662a047358182"
T2_SHA_EXPECT = "85b5f824402f3e2fd4f6ed53157c1c4cf01f63024af2153af9cd6ba22678725b"
CAVE_SHA_EXPECT = "6d2ab2439736777e70d7d9f221fee0b3d2559eb0b4f91769c51a9f1f92be9fb7"


def windows():
    """修 A 的全部写入窗口：[(name, bin_start, bytes)]"""
    w = [(s["id"], s["bin_"], s["write"]) for s in PL.SITES]
    w.append(("T1", PL.T1_BIN, PL.tramp_bytes(PL.TRAMP_T1)))
    w.append(("T2", PL.T2_BIN, PL.tramp_bytes(PL.TRAMP_T2)))
    return w


def window_bytes_set():
    s = set()
    for _n, b, data in windows():
        s |= set(range(b, b + len(data)))
    return s


def check_candidate(cand: bytes, base: bytes, quiet=False):
    """返回 (ok, rows) ；rows = [(组, 判据, 通过?, 实测)]"""
    rows = []

    def add(grp, msg, ok, detail=""):
        rows.append((grp, msg, bool(ok), detail))
        return ok

    hdr = PL.HDR

    # G1：窗口以外逐字节 == 基座
    win = window_bytes_set()
    outside = [i for i in range(len(base)) if (i - hdr) not in win]
    bad_out = [i for i in outside if cand[i] != base[i]]
    add("G1", f"窗口以外逐字节 == 基座（比了 {len(outside)} B，含容器头与 payload 之后）",
        not bad_out, f"越界改动 {len(bad_out)} B：{[hex(i) for i in bad_out[:8]]}")

    # G2/G3：每个窗口逐字节 == 设计
    for name, bstart, data in windows():
        got = cand[hdr + bstart: hdr + bstart + len(data)]
        add("G2" if name.startswith("FIXA") else "G3",
            f"{name} bin@{bstart:#07x}..{bstart+len(data):#07x} {len(data)} B == 设计字节",
            got == data,
            f"实测 {got.hex(' ')}" + ("" if got == data else f" / 应 {data.hex(' ')}"))

    # G3b/G4：三份 sha
    t1 = PL.tramp_bytes(PL.TRAMP_T1)
    t2 = PL.tramp_bytes(PL.TRAMP_T2)
    add("G3", "T1 sha256 == 常量", hashlib.sha256(t1).hexdigest() == T1_SHA_EXPECT,
        hashlib.sha256(t1).hexdigest())
    add("G3", "T2 sha256 == 常量", hashlib.sha256(t2).hexdigest() == T2_SHA_EXPECT,
        hashlib.sha256(t2).hexdigest())
    cave_now = cand[hdr + PL.T1_BIN: hdr + PL.T1_BIN + PL.T_SIZE] + cand[hdr + PL.T2_BIN: hdr + PL.T2_BIN + PL.T_SIZE]
    add("G4", "cave 整段（T1+T2）sha256 == 常量",
        hashlib.sha256(cave_now).hexdigest() == CAVE_SHA_EXPECT, hashlib.sha256(cave_now).hexdigest())
    # 两边账对账（patchlib 算的 vs 闸门写死的）
    add("G4", "闸门常量 == patchlib 现算（防手抄漂移）",
        hashlib.sha256(t1).hexdigest() == T1_SHA_EXPECT and hashlib.sha256(t2).hexdigest() == T2_SHA_EXPECT
        and hashlib.sha256(t1 + t2).hexdigest() == CAVE_SHA_EXPECT)

    # G5：邻居不动
    for lo, hi, what in [(0x22D8, 0x2398, "A4 守卫"), (0x1B40, 0x22C4, "lk-generalized spare_b")]:
        add("G5", f"{what} bin@{lo:#x}..{hi:#x} 一字节未动",
            cand[hdr + lo:hdr + hi] == base[hdr + lo:hdr + hi])

    # G6：头/尾
    add("G6", "容器头 file 0x0..0x1FF 一字节未动", cand[:hdr] == base[:hdr])
    add("G6", "payload 之后（file 0x{D20A8+200:#x} 起）一字节未动".replace("{D20A8+200:#x}", f"{PL.PAYLOAD_LEN+hdr:#x}"),
        cand[hdr + PL.PAYLOAD_LEN:] == base[hdr + PL.PAYLOAD_LEN:])

    ok = all(r[2] for r in rows)
    if not quiet:
        cur = None
        for grp, msg, good, detail in rows:
            if grp != cur:
                print(f"  -- {grp} --")
                cur = grp
            print(f"  [{'PASS' if good else 'FAIL'}] {msg}" + (f"   {{{detail}}}" if detail else ""))
    return ok, rows


def selfcheck():
    base = PL.load_base()
    cand = PL.build("fixa", base)
    print("== 正控：fixa 变体（内存里构建）==")
    ok, rows = check_candidate(cand, base)
    print(f"  正控结果：{'PASS' if ok else 'FAIL'}")
    if not ok:
        return 1

    print("\n== 负控制：对每个窗口的每个字节做单字节翻转，闸门必须每次都红 ==")
    n_red = n_green = 0
    fails = []
    for name, bstart, data in windows():
        for k in range(len(data)):
            m = bytearray(cand)
            idx = PL.HDR + bstart + k
            m[idx] ^= 0xFF
            good, _ = check_candidate(bytes(m), base, quiet=True)
            if good:
                n_green += 1
                fails.append(f"{name}+{k} (bin {bstart+k:#x}) 翻转后闸门仍 PASS ⇒ 闸门无效")
            else:
                n_red += 1
    total = n_red + n_green
    print(f"  单字节负控 {total} 次：红 {n_red} 次 / 绿 {n_green} 次")
    for f in fails:
        print("   - " + f)
    ok2 = (n_green == 0 and total == sum(len(d) for _n, _b, d in windows()))
    print(f"  负控结果：{'PASS（全部真红）' if ok2 else 'FAIL'}")

    print(f"\n== 闸门自检：{'PASS' if (ok and ok2) else 'FAIL'} ==")
    return 0 if (ok and ok2) else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--img")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args(argv)
    if a.selfcheck:
        return selfcheck()
    base = PL.load_base()
    if a.img:
        cand = Path(a.img).read_bytes()
        print(f"== 闸门：{a.img} ==")
        print(f"   候选件 {len(cand)} B sha256 {hashlib.sha256(cand).hexdigest()}")
        if len(cand) != len(base):
            print("STOP: 长度与基座不同（不是同一容器的候选件）")
            return 1
    else:
        cand = PL.build("fixa", base)
        print("== 闸门：内存里的 fixa 变体（没给 --img）==")
    ok, _rows = check_candidate(cand, base)
    print(f"\n闸门结果：{'PASS' if ok else 'FAIL'}（exit {'0' if ok else '1'}）")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
