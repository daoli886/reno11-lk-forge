#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""builds/body_asm.py — 槽载具（`partition_slot`）用的**按位置**汇编器。

为什么不用 `orchestrate.assemble()`：那个函数是给"代码在前、`.asciz` 数据统一搬到尾部"的
短模块写的（它的 `data_off` 假设会重排数据）。OS3 的 `fbui` body 是**代码 + 数据交错**的
（`magic:` / `s_base:` / `texts:` … 紧跟在 `ret` 之后，`adr` 的偏移全靠这个顺序），
用那套重排会把数据搬走 ⇒ 字节立刻不对。所以这里单独实现一遍**保位置**的线性汇编：

  * 标签指向"紧随其后的那一项"，偏移 = 已经产出的字节数（不做对齐填充，原 `.S` 也没有 `.p2align`）；
  * `b / bl / b.cc / cbz / cbnz <label>` → 绝对 VA，交给 keystone；
  * `adr xN, <label>` → **相对本条指令的字节偏移**（keystone 把 adr 的立即数当偏移，见
    `builds/orchestrate.py` 里同一条注释与 `tools/build_fetchfb.py` 的实证）；
  * `.byte 0x.., 0x..` 与 `.asciz ".."` 原样按位置产出；
  * 其余指令逐条交给 keystone，`addr` 传当前 VA（`adrp` 会用页号，本模块目前没有 adrp）。

退出条件：任何一条汇编不出来就抛 ValueError（带行号），绝不留半成品。
"""
from __future__ import annotations

import re

RE_COMMENT = re.compile(r"//.*$")
RE_LABEL = re.compile(r"^\s*([A-Za-z_.][\w.]*)\s*:\s*(.*)$")
RE_BYTE = re.compile(r"^\.byte\s+(.+)$")
RE_ASCIZ = re.compile(r'^\.asciz\s+"(.*)"$')
RE_BR = re.compile(r"^(bl|b|b\.[a-z]{2}|cbz|cbnz|tbz|tbnz)\s+(.+)$")
RE_ADR = re.compile(r"^adr\s+(x\d+|w\d+)\s*,\s*([A-Za-z_.][\w.]*)$")


def _keystone():
    import keystone as K
    return K.Ks(K.KS_ARCH_ARM64, K.KS_MODE_LITTLE_ENDIAN)


def parse(text: str) -> list[tuple[int, str, str, str]]:
    """→ [(行号, 标签|'', 助记符|伪指令, 参数)]；空行/纯注释丢弃。"""
    out = []
    for no, raw in enumerate(text.splitlines(), 1):
        ln = RE_COMMENT.sub("", raw).strip()
        if not ln:
            continue
        label = ""
        m = RE_LABEL.match(ln)
        if m:
            label, ln = m.group(1), m.group(2).strip()
            if not ln:
                out.append((no, label, "", ""))
                continue
        parts = ln.split(None, 1)
        out.append((no, label, parts[0], parts[1] if len(parts) > 1 else ""))
    return out


def assemble(text: str, base_va: int, size: int | None = None, strict_size: bool = True) -> bytes:
    """把 `.S` 文本按位置汇编成 bytes（`base_va` 只影响 adr/分支的编码，不影响长度）。"""
    items = parse(text)

    # ---- 第一遍：偏移与标签（指令 4 B；.byte 数个数；.asciz = len+1）
    labels: dict[str, int] = {}
    sized: list[tuple[int, str, str, str, int]] = []
    off = 0
    for no, label, mn, args in items:
        if label:
            if label in labels:
                raise ValueError("第 %d 行：标签重复 %r" % (no, label))
            labels[label] = off
        if not mn:
            continue
        if RE_BYTE.match("." + mn.lstrip(".")) or mn == ".byte":
            n = len([x for x in args.split(",") if x.strip()])
        elif mn == ".asciz":
            m = RE_ASCIZ.match(".asciz " + args)
            if not m:
                raise ValueError("第 %d 行：.asciz 参数不合法：%r" % (no, args))
            n = len(m.group(1).encode("latin-1")) + 1
        else:
            n = 4
        sized.append((no, label, mn, args, off))
        off += n

    # ---- 第二遍：编码
    ks = _keystone()
    out = bytearray()
    for no, label, mn, args, at in sized:
        if len(out) != at:
            raise ValueError("第 %d 行：偏移算错了（%d ≠ %d）" % (no, len(out), at))
        if mn == ".byte":
            for x in args.split(","):
                out += bytes([int(x.strip(), 0) & 0xFF])
            continue
        if mn == ".asciz":
            m = RE_ASCIZ.match(".asciz " + args)
            out += m.group(1).encode("latin-1") + b"\x00"
            continue
        line = (mn + " " + args).strip()
        m = RE_ADR.match(line)
        if m:
            reg, lab = m.group(1), m.group(2)
            if lab not in labels:
                raise ValueError("第 %d 行：adr 引用了未知标签 %r" % (no, lab))
            # adr **手编**：keystone 在 `addr=` 非 0 时会把 adr 的操作数当绝对地址算，
            # 编出来是错的（实测：`adr x1, #2436` + addr=0x81000128 → 0x10BFCC21，
            # 正确应为 0x10004C21）。ADR 的编码规则本身很简单：
            #   immlo = imm & 3（bit30:29）  immhi = (imm >> 2) & 0x7FFFF（bit23:5）
            imm = labels[lab] - at
            if not (-(1 << 20) <= imm < (1 << 20)):
                raise ValueError("第 %d 行：adr 偏移 %d 超出 ±1 MB" % (no, imm))
            if not reg.startswith("x"):
                raise ValueError("第 %d 行：adr 只接受 x 寄存器：%r" % (no, line))
            rd = int(reg[1:])
            word = (0x10 << 24) | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd
            out += word.to_bytes(4, "little")
            continue
        else:
            m = RE_BR.match(line)
            if m:
                op, rest = m.group(1), m.group(2)
                tail = rest.split(",")[-1].strip()
                if tail in labels:
                    pre = rest.rsplit(",", 1)[0] + "," if "," in rest else ""
                    line = "%s %s #0x%X" % (op, pre, base_va + labels[tail])
        try:
            enc, _n = ks.asm(line, addr=base_va + at)
        except Exception as e:
            raise ValueError("第 %d 行汇编失败：%r（%s）" % (no, line, e))
        if not enc:
            raise ValueError("第 %d 行汇编失败：%r" % (no, line))
        if len(enc) != 4:
            raise ValueError("第 %d 行产出 %d B（不是 4 B 指令）：%r" % (no, len(enc), line))
        out += bytes(enc)

    if strict_size and size is not None and len(out) != size:
        raise ValueError("汇编长度 %d ≠ 声明 size %d" % (len(out), size))
    return bytes(out)


def expand(text: str, consts: dict) -> str:
    """把 `{{...}}` 占位符换成常量（**唯一来源**是 consts 表）。

    两种占位符：
      * `{{NAME}}`                     —— 直接换成 `consts["text"][NAME]`（多行文本）；
      * `{{ABS_<reg>_<NAME>}}`         —— 由 `consts["addr"][NAME]` 的 64 位地址现算出
                                          `movz/movk/movk` 三行（寄存器取 `<reg>`）。
    这样"同一个地址在源码里出现 N 次"就变成"表里只有一条"，而生成的机器码一个字节不变。
    """
    import re as _re

    def abs_triple(reg: str, va: int) -> str:
        return ("movz {r}, #0x{lo:04x}\n    movk {r}, #0x{mi:04x}, lsl #16\n"
                "    movk {r}, #0x{hi:04x}, lsl #48").format(
                    r=reg, lo=va & 0xFFFF, mi=(va >> 16) & 0xFFFF, hi=(va >> 48) & 0xFFFF)

    def sub(mo):
        key = mo.group(1)
        if key.startswith("ABS_"):
            _, reg, name = key.split("_", 2)
            if name not in consts.get("addr", {}):
                raise ValueError("占位符 %r：常量表里没有 addr.%s" % (key, name))
            return abs_triple(reg, int(consts["addr"][name]))
        if key in consts.get("text", {}):
            return consts["text"][key]
        raise ValueError("占位符 %r 在常量表里没有对应项" % (key,))

    return _re.sub(r"\{\{([A-Za-z0-9_]+)\}\}", sub, text)
