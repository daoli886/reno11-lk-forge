#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""builds/slot_fbui.py —— 把 fbui 载荷装进宿主件的 `partition_slot`（第 6 轮）。

一件只干一件事：**只做"把 STG2 槽写进宿主镜像的指定 file 偏移"**。
判据不在这里（唯一判据源 = gates/g_slot.py + verify_mtk_image），本文件只写文件。

用法：python builds/slot_fbui.py --host <宿主件> --payload <载荷> --out <出件> \
        --profile profiles/z8-os5-fbui-slot.toml [--slot fbui]
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "build")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from core.profile_loader import load_profile          # noqa: E402
import slot as SLOT                                  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--payload", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--slot", default="fbui")
    a = ap.parse_args()

    prof = load_profile(Path(a.profile))
    sl, err = SLOT.pick_slot(SLOT.norm_slots(prof), a.slot)
    if sl is None:
        print("REFUSE: %s" % err)
        return 2
    body = Path(a.payload).read_bytes()
    blob = SLOT.compose(body, sl)

    img = bytearray(Path(a.host).read_bytes())
    measured = SLOT.container_end(img)
    why = SLOT.check_placement(sl, len(body), img_len=None, measured_end=measured)
    if why:
        print("REFUSE: %s" % why)
        return 2
    need = sl["file"] + sl["size"]
    if len(img) < need:                              # 延长（新增字节 = 槽窗口，全零）
        img.extend(bytes(need - len(img)))
    if len(img) > need:
        print("REFUSE: 宿主件 %d B 已超过窗口末端 %d B（不截断别人的字节）" % (len(img), need))
        return 2
    img[sl["file"]:sl["file"] + len(blob)] = blob
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_bytes(bytes(img))
    print("host   %s  %d B  sha256=%s" % (a.host, len(Path(a.host).read_bytes()),
                                         hashlib.sha256(Path(a.host).read_bytes()).hexdigest()))
    print("slot   file=0x%X size=0x%X  实测容器尾=%s" % (sl["file"], sl["size"],
                                                    hex(measured) if measured else None))
    print("body   %d B  crc32=0x%08X" % (len(body), int.from_bytes(blob[16:20], "little")))
    print("out    %s  %d B  sha256=%s" % (a.out, len(img), hashlib.sha256(bytes(img)).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
