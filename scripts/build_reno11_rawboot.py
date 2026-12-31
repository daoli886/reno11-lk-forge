#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""重编 Reno11 RAWBOOT-UEFI 汇编并核对 core/reno11_rawboot.py 中的静态载荷。"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.reno11_rawboot import RAWBOOT_BASE, RAWBOOT_BLOB, RAWBOOT_SHA256, RAWBOOT_SIZE

LDLINK_SCRIPT = """ENTRY(boot_handler)
SECTIONS {{
  . = 0x{base:X};
  .text : {{ *(.text) *(.text.*) *(.rodata) *(.rodata.*) }}
  /DISCARD/ : {{ *(.comment) *(.note*) *(.llvm_addrsig) }}
}}
"""


# 原厂目标固定为本机 PJH110 16.0.3.500 的 bin 偏移；直接 PC 相对分支。
SYMBOLS = tuple("--defsym=%s=0x%X" % (name, off) for name, off in {
    "G_BOOTINFO": 0x115000, "G_HDR": 0x114000,
    "F_LOAD_BOOTINFO": 0xE314, "F_VALID": 0xF240, "F_SETIMG": 0xF19C,
    "F_INFO": 0x98F8, "F_FAIL": 0x9998, "F_MTBOOT": 0x126C0,
    "F_LOADER": 0x63684, "F_HANDOFF": 0x21FD8, "T_SANITY": 0x1B5F8,
    "T_SETPROP": 0x6A9B8, "T_BOOTCFG": 0xFF4C,
}.items())


def _tool(name: str, explicit: str | None = None) -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    found = shutil.which(name)
    if found:
        candidates.append(found)
    candidates.extend(
        str(p)
        for p in (
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "LLVM" / "bin" / (name + ".exe"),
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "LLVM" / "bin" / name,
        )
    )
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    raise SystemExit(f"找不到 {name}；请安装 LLVM 并加入 PATH")


def build(out_bin: Path, *, clang: str | None = None, ld_lld: str | None = None,
          objcopy: str | None = None) -> bytes:
    with tempfile.TemporaryDirectory(prefix="reno11-rawboot-") as td:
        tmp = Path(td)
        obj, elf, ld = tmp / "rawboot.o", tmp / "rawboot.elf", tmp / "rawboot.ld"
        ld.write_text(LDLINK_SCRIPT.format(base=RAWBOOT_BASE), encoding="ascii")
        commands = (
            [_tool("clang", clang), "--target=aarch64-none-elf", "-c", str(ROOT / "core" / "reno11_rawboot.S"), "-o", str(obj)],
            [_tool("ld.lld", ld_lld), "-T", str(ld), *SYMBOLS, "-o", str(elf), str(obj)],
            [_tool("llvm-objcopy", objcopy), "-O", "binary", "-j", ".text", str(elf), str(out_bin)],
        )
        for cmd in commands:
            subprocess.run(cmd, check=True)
    return out_bin.read_bytes()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--emit", type=Path, help="额外保存重编后的原始二进制")
    ap.add_argument("--clang")
    ap.add_argument("--ld-lld")
    ap.add_argument("--objcopy")
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="reno11-rawboot-check-") as td:
        built = build(Path(td) / "rawboot.bin", clang=a.clang, ld_lld=a.ld_lld, objcopy=a.objcopy)
    if a.emit:
        a.emit.parent.mkdir(parents=True, exist_ok=True)
        a.emit.write_bytes(built)
    digest = hashlib.sha256(built).hexdigest()
    ok = len(built) == RAWBOOT_SIZE and digest == RAWBOOT_SHA256 and built == RAWBOOT_BLOB
    print(f"源码重编: {len(built)} B sha256={digest}")
    print(f"仓库静态: {len(RAWBOOT_BLOB)} B sha256={RAWBOOT_SHA256}")
    if not ok:
        print("FAIL: core/reno11_rawboot.py 的 RAWBOOT_SIZE/RAWBOOT_SHA256/RAWBOOT_BLOB_HEX 需要同步")
        return 1
    print("PASS: 源码重编与仓库静态载荷逐字节一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
