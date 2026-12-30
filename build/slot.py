#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""builds/slot.py — 载具 `partition_slot`（MTK 容器**之外**的分区槽）的机制部分。

为什么单独拆一个文件：`plan.py` 只算计划、`orchestrate.py` 只写镜像，两者都必须判断
"这个槽能不能放"。把判断写在一处，闸门 `gates/g_slot.py` 再**独立**实现一遍
（它自己 struct.unpack、自己算 crc32、自己解析容器）——两边结论不一致就是发现 bug。
共用同一个函数会让闸门恒真，那正是 §M13 那种自我盖章。

槽的形态（2026-12-27 自己复看取证，回显见 docs/REPORT-20261227-carrier-slot.md §1）：
  * 槽 = 一个 4 KiB 窗口，位于 MTK 四子镜像容器**之外**（容器的头与数据都不许被覆盖）；
  * 窗口里是 32 B `STG2` 头 + body：
        magic(u32) ver(u32) size(u32) entry_off(u32) crc32(u32) reserved(12 B)
    crc32 用 `zlib.crc32(body) & 0xFFFFFFFF`（与 tmp/stage2-20261210/build_stage2.py 的
    `payload_blob()` 同口径：同一份 body 必须得到同一个 crc，否则装载器判失败）；
  * body 上限由**装载器**决定：`bin 0x6E0: cmp w9, #0x200, lsl #12` ⇒ 0x200000
    （派活单给的 `body_max` 不是拍脑袋的常量，是可回指的指令）；
  * 槽起点在镜像里只有一条 `mov x20, #imm`（MOVZ）⇒ 立即数**必须**是 64 KiB 的倍数，
    否则这条指令根本编不出来 —— 这就是"对齐约束"的物理来源，不是风格要求。

本文件不写任何文件（唯一写者仍是 orchestrate.py）。
"""
from __future__ import annotations

import zlib
import struct

# 32 B 头：8 个 u32（前 5 个有含义，后 3 个保留 = 12 B）
SLOT_HDR_LEN = 32
SLOT_HDR_FMT = "<IIIIIIII"
SLOT_HDR_RESERVED = 12

# MTK 子镜像容器的 part 链表（与 sign_mtk_cert.py 同格式，这里自己解析一遍：
# 容器尾是**镜像的性质**，不该从配置里读一个"我以为"的数字）
CTR_PART_MAGIC = 0x58881688
CTR_PART_HDR_SIZE = 512
CTR_PART_FMT = "<II32sIIIIIIIIII"      # magic,dsize,name[32],maddr,mode,ext_magic,hdr_sz,
                                       # hdr_ver,img_type,img_list_end,align_sz,dsize_extend,maddr_extend


def as_int(v, what: str) -> int:
    """profile 里同一个量可能写成整数或 "0x…" 字符串（历史两种写法都有），这里统一。"""
    if isinstance(v, bool):
        raise ValueError("%s 不能是布尔 %r" % (what, v))
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 0)
        except ValueError:
            raise ValueError("%s 不是整数：%r" % (what, v))
    raise ValueError("%s 不是整数：%r" % (what, v))


def norm_slots(prof: dict) -> list[dict]:
    """profile 的 `[[slot]]` / `[slot]` → list[dict]；形状不对就抛 ValueError。

    为什么要"必须显式声明"而不是给默认值：`file/size/body_max/align` 是机型的物理事实，
    给默认值等于让编排器自己编一个地址，那就是自我盖章。`header.entry_off` 例外（默认 0），
    因为 0 是"直接从 body 第 0 字节开始执行"，与 build_stage2.py 一致。
    """
    raw = prof.get("slot")
    if raw is None:
        return []
    items = [raw] if isinstance(raw, dict) else list(raw)
    out = []
    for i, s in enumerate(items):
        if not isinstance(s, dict):
            raise ValueError("[[slot]] 第 %d 项不是表" % i)
        name = str(s.get("name") or "slot%d" % i)
        for k in ("file", "size", "body_max", "align"):
            if k not in s:
                raise ValueError("slot %r 缺字段 %r（槽的四个硬约束必须显式声明，"
                                 "给默认值就成了'编排器自己编地址'）" % (name, k))
        h = s.get("header")
        if not isinstance(h, dict):
            raise ValueError("slot %r 缺 [slot.header]（至少要 magic 与 ver）" % name)
        for k in ("magic", "ver"):
            if k not in h:
                raise ValueError("slot %r 的 header 缺 %r" % (name, k))
        out.append(dict(
            name=name,
            file=as_int(s["file"], "slot.file"),
            size=as_int(s["size"], "slot.size"),
            body_max=as_int(s["body_max"], "slot.body_max"),
            align=as_int(s["align"], "slot.align"),
            container_end=(as_int(s["container_end"], "slot.container_end")
                           if "container_end" in s else None),
            header=dict(magic=as_int(h["magic"], "slot.header.magic") & 0xFFFFFFFF,
                        ver=as_int(h["ver"], "slot.header.ver") & 0xFFFFFFFF,
                        entry_off=as_int(h.get("entry_off", 0), "slot.header.entry_off") & 0xFFFFFFFF),
        ))
    return out


def pick_slot(slots: list[dict], name: str | None) -> tuple[dict | None, str | None]:
    """按名字选槽。没有名字而槽不止一个 ⇒ 返回错误（多解 = 无解，不许取第一个候选）。"""
    if not slots:
        return None, "profile 没有 [[slot]]：载具 partition_slot 的坐标只许来自 profile"
    if name is None:
        if len(slots) > 1:
            return None, ("profile 声明了 %d 个槽（%s），没给 --slot：多解 = 无解，"
                          "不许取第一个候选" % (len(slots), ", ".join(s["name"] for s in slots)))
        return slots[0], None
    hit = [s for s in slots if s["name"] == name]
    if len(hit) != 1:
        return None, "槽名 %r 在 profile 里命中 %d 次（要么改名，要么补 [[slot]]）" % (name, len(hit))
    return hit[0], None


def compose(body: bytes, slot: dict) -> bytes:
    """32 B `STG2` 头 + body。

    crc32 覆盖**只有 body**（不含头）：build_stage2.py 的 payload_blob() 就是这么算的，
    装载器也按这个口径校验；头里 12 B 保留必须全零（留有旧值 ⇒ 装载器可能按别的版本解释）。
    """
    h = slot["header"]
    crc = zlib.crc32(body) & 0xFFFFFFFF
    hdr = struct.pack(SLOT_HDR_FMT, h["magic"], h["ver"], len(body), h["entry_off"], crc, 0, 0, 0)
    assert len(hdr) == SLOT_HDR_LEN, "内部错误：头长 %d ≠ %d" % (len(hdr), SLOT_HDR_LEN)
    return hdr + bytes(body)


def container_end(img: bytes) -> int | None:
    """镜像里 MTK 子镜像容器的尾 = 最后一个 part 的末端；链首不是 part 头则 None。

    为什么不用现成常量：容器尾是**这份镜像**算出来的（part 头逐条走完），
    写死数字就是把"我以为"写成事实。闸门会用厂商解析器再算一遍交叉验证。
    """
    off, end = 0, None
    while off + CTR_PART_HDR_SIZE <= len(img):
        v = struct.unpack_from(CTR_PART_FMT, img, off)
        if v[0] != CTR_PART_MAGIC:
            break
        dsize, align, list_end = v[1], v[10], v[9]
        pad = ((dsize + align - 1) // align) * align if align else dsize
        if off + CTR_PART_HDR_SIZE + dsize > len(img):
            break                      # 头在、数据被截断 ⇒ 不算一个完整 part
        off = off + CTR_PART_HDR_SIZE + pad
        end = off
        if list_end:
            break
    return end


def check_placement(slot: dict, blob_len: int, img_len: int | None = None,
                    measured_end: int | None = None) -> str | None:
    """槽能不能放的**唯一判据集合**；返回 None = 过，否则返回中文原因。

    `img_len` / `measured_end` 为 None 表示"手上没有镜像"（plan.py 可能没给 --img）——
    此时越界与容器检查记 UNVERIFIED，由调用方打印；不许当成通过。
    """
    f, win, align = slot["file"], slot["size"], slot["align"]
    name = slot["name"]
    if align <= 0:
        return "slot %r 的 align=%d 非法（对齐粒度必须为正）" % (name, align)
    if f % align:
        return ("slot %r 起 file 0x%X 没按 0x%X 对齐（余 0x%X）：镜像里那条 `mov x20,#imm` 是 MOVZ，"
                "非 64 KiB 倍数的立即数编不出来" % (name, f, align, f % align))
    if blob_len > slot["body_max"]:
        return ("slot %r 的 body %d B 超过上限 0x%X（装载器 `bin 0x6E0 cmp w9,#0x200,lsl#12`，"
                "超出即走失败分支）" % (name, blob_len, slot["body_max"]))
    if blob_len > win:
        return ("slot %r：头+body %d B 装不进槽窗口 0x%X（窗口是 4 KiB 级的固定槽）"
                % (name, blob_len, win))
    if img_len is not None and f + win > img_len:
        return "slot %r：file 0x%X..0x%X 越出镜像 %d B" % (name, f, f + win, img_len)
    # 容器：声明与实测都要满足；实测更权威（声明偏小 ⇒ 槽会压进容器；声明偏大 ⇒ 声明在骗人）
    if measured_end is not None and f < measured_end:
        return ("slot %r 压到容器范围内：file 0x%X < 实测容器尾 0x%X（容器是镜像的合法载荷，"
                "槽必须在它之外）" % (name, f, measured_end))
    if slot.get("container_end") is not None:
        if f < slot["container_end"]:
            return ("slot %r 压到声明容器范围内：file 0x%X < profile 的 container_end 0x%X"
                    % (name, f, slot["container_end"]))
        if measured_end is not None and slot["container_end"] != measured_end:
            return ("slot %r 的 container_end 声明 0x%X ≠ 镜像实测 0x%X"
                    "（声明不许偏离实测；改声明前先重新算一遍容器尾）"
                    % (name, slot["container_end"], measured_end))
    return None
