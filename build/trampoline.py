#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""builds/trampoline.py — 同 kind 蹦床注入（不依赖任何"已证可执行洞"）。

做四件事，全部参数来自 `profiles/<device>.toml` 的 `[[trampoline]]`：
  1. 把站点那条 `bl <target>` 的目标改成 `<home>`（**kind 必须仍是 bl**）；
  2. 在 `home` 处写入蹦床（保存 x0–x7/x29/x30 → 按 flag 决定是否调模块 → **补跑原 bl** → ret）；
  3. 在 `module_bin` 处写入 hello 模块（INFO HELLO）；
  4. 在 `flag_bin` 写 0（未启用 = 失败直通）。

用法：
    python builds/trampoline.py --profile profiles/z8.toml --out out.img --base <stock.img>
退出码：0 成功；2 REFUSE；3 闸门红。
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestrate as O            # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

PAY = 0x200
BL_MASK, BL_OP = 0xFC000000, 0x94000000
B_MASK, B_OP = 0xFC000000, 0x14000000


def enc_bl(pc: int, target: int) -> bytes:
    off = (target - pc) >> 2
    assert -(1 << 25) <= off < (1 << 25), "bl 超出 ±128 MiB"
    return struct.pack("<I", BL_OP | (off & 0x03FFFFFF))


def dec_branch(word: int, pc: int):
    if (word & BL_MASK) == BL_OP:
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        return "bl", pc + imm * 4
    if (word & B_MASK) == B_OP:
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        return "b", pc + imm * 4
    return "other", None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="同 kind 蹦床注入")
    ap.add_argument("--profile", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--base", default=None)
    ap.add_argument("--signer", default=str(O.SIGNER_DEFAULT))
    a = ap.parse_args(argv)

    prof = O.load_toml(ROOT / a.profile)
    base_path = O.norm_path(a.base or prof["image"].get("path") or "")
    if not base_path or not base_path.exists():
        return O.refuse("找不到基座镜像（给 --base 或用 profile.image.path）")
    base = base_path.read_bytes()
    alias = int(prof["image"]["alias_base"])
    syms = O.symbol_map(prof)
    signer = Path(a.signer)

    all_tres = prof.get("trampoline") or []
    if not all_tres:
        return O.refuse("profile 里没有 [[trampoline]] 段")
    # 只做 builder="self"（本文件这套：core/trampoline/trampoline.S + hello 模块 + flag 直通）。
    # builder="module" 的条目其蹦床住在模块 blob 内的固定偏移，目标必须随落点算 —— 那是
    # builds/orchestrate.py 的 apply_hooks() 的活。这里跳过（否则会拿 hello 模板去套模块条目，
    # 在 t["module"]/"module_bin" 上 KeyError，连带 T-Z8-tramp 红）。
    tres = [t for t in all_tres if t.get("builder", "self") == "self"]
    skipped = [t.get("name", "?") for t in all_tres if t.get("builder", "self") != "self"]
    if skipped:
        print("SKIP  非本文件的蹦床条目（builder!=self，归 orchestrate.apply_hooks）：%s"
              % ", ".join(skipped))
    if not tres:
        return O.refuse("profile 里没有 builder=\"self\" 的 [[trampoline]] 段")

    img = bytearray(base)
    for t in tres:
        site, home, mbin, flag = (int(t["site_bin"]), int(t["home_bin"]),
                                  int(t["module_bin"]), int(t["flag_bin"]))
        target = int(t["target"])
        kind = t.get("kind", "bl")
        if kind != "bl":
            return O.refuse("%s: 本轮只支持 kind=bl 的站点（拿到 %r）" % (t.get("name"), kind))

        # ---- 站点核对（expect_bytes 必须逐字节相等）
        exp = bytes.fromhex(t["expect_bytes"])
        got = bytes(img[PAY + site:PAY + site + 4])
        if got != exp:
            return O.refuse("%s: 站点 0x%X 原字节不符：期望 %s 实得 %s"
                            % (t.get("name"), site, exp.hex(), got.hex()))
        old_kind, old_tgt = dec_branch(struct.unpack("<I", exp)[0], site)
        if old_kind != "bl" or old_tgt != target:
            return O.refuse("%s: 站点不是 bl→0x%X（解出 kind=%s target=%s）"
                            % (t.get("name"), target, old_kind, old_tgt))

        # ---- 模块（hello）：先算字节数，再核对 manifest.size
        man = O.load_toml(ROOT / "modules" / t["module"] / "manifest.toml")
        man["_bin"] = mbin
        tva = int((prof.get("selfreport") or {}).get("target_va", 0)) & 0xFFFFFFFF
        fva = (alias + flag) & 0xFFFFFFFF
        mva2 = (alias + int(t.get("marker_bin", 0))) & 0xFFFFFFFF
        blob = O.module_blob(t["module"], man, prof, extra={
            "TARGET_VA_LO": tva & 0xFFFF, "TARGET_VA_HI": (tva >> 16) & 0xFFFF,
            "FLAG_LO": fva & 0xFFFF, "FLAG_HI": (fva >> 16) & 0xFFFF,
            "MAGIC_LO": int(t["flag_magic"]) & 0xFFFF,
            "MAGIC_HI": (int(t["flag_magic"]) >> 16) & 0xFFFF,
            "MARK_LO": mva2 & 0xFFFF, "MARK_HI": (mva2 >> 16) & 0xFFFF})
        if len(blob) != int(man["size"]):
            return O.refuse("%s 代码 %d B ≠ manifest.size %d" % (t["module"], len(blob), int(man["size"])))

        # ---- 蹦床：占位符全部来自 profile
        ts = dict(syms)
        mva = (alias + mbin) & 0xFFFFFFFF          # VA 低 32 位（含 alias 的 0x80000000 位）
        fva = (alias + flag) & 0xFFFFFFFF
        ts.update({
            "MODULE_ENTRY_LO": mva & 0xFFFF, "MODULE_ENTRY_HI": (mva >> 16) & 0xFFFF,
            "FLAG_VA_LO": fva & 0xFFFF, "FLAG_VA_HI": (fva >> 16) & 0xFFFF,
            "FLAG_MAGIC_LO": int(t["flag_magic"]) & 0xFFFF,
            "FLAG_MAGIC_HI": (int(t["flag_magic"]) >> 16) & 0xFFFF,
            "ORIG_TARGET_VA": alias + target,
        })
        tpl = (ROOT / "core" / "trampoline" / "trampoline.S").read_text(encoding="utf-8")
        tramp = O.assemble(tpl, alias + home, ts, None)
        if home + len(tramp) > home + int(t.get("home_len", 0x60)):
            return O.refuse("蹦床 %d B 超出 home_len 0x%X" % (len(tramp), int(t.get("home_len", 0x60))))

        img[PAY + home:PAY + home + len(tramp)] = tramp
        img[PAY + mbin:PAY + mbin + len(blob)] = blob
        img[PAY + site:PAY + site + 4] = enc_bl(alias + site, alias + home)
        struct.pack_into("<I", img, PAY + flag, 0)          # 未启用

        new_kind, new_tgt = dec_branch(struct.unpack("<I", img[PAY + site:PAY + site + 4])[0], site)
        print("SITE  %-11s bin 0x%05X  %s→0x%X（原 kind=%s target=0x%X）"
              % (t["name"], site, new_kind, new_tgt, old_kind, target))
        print("TRAMP %-11s bin 0x%05X..0x%05X  %d B" % (t["name"], home, home + len(tramp), len(tramp)))
        print("MOD   %-11s bin 0x%05X..0x%05X  %d B"
              % (t["module"], mbin, mbin + len(blob), len(blob)))
        print("FLAG  %-11s bin 0x%05X = 0（未启用 ⇒ 失败直通）" % (t["name"], flag))
        if new_kind != "bl":
            return O.refuse("注入后站点 kind 变了：%s（必须仍是 bl）" % new_kind)

    try:
        img, info = O.rehash_override(img, signer, len(base))
    except Exception as e:                                     # noqa: BLE001
        return O.refuse("证书摘要处理失败：%s" % e)
    print("HASH  %s（%s）  size %d -> %d" % (info["mode"], info["hash"],
                                             info["size_before"], info["size_after"]))
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(img))
    print("OUT   %s  %d B  sha256=%s" % (out, len(img), hashlib.sha256(bytes(img)).hexdigest()))

    ok5, why5 = O.gate_g5(out, signer)
    print("G5    %s : %s" % ("PASS" if ok5 else "RED", why5))
    return 0 if ok5 else 3


if __name__ == "__main__":
    sys.exit(main())
