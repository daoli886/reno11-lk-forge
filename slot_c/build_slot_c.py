#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""slot_c/build_slot_c.py -- Compile ONE freestanding C source to BOTH ARM64 and ARMv7 SLTX payloads,
verify SLTX package integrity, and execute comprehensive positive + negative Unicorn simulations
on BOTH architectures (ARM64 + ARM32).

Usage:
  python slot_c/build_slot_c.py
  python slot_c/build_slot_c.py --arch arm64
  python slot_c/build_slot_c.py --no-emu --out-dir out/slot_c
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from core.paths import find_llvm_tool  # noqa: E402
from core.policy import (  # noqa: E402
    FLAG_BOOT_BANNER,
    FLAG_SLOT_EXEC,
    POLICY_DEFAULT_OFF,
    decode_policy,
    encode_policy,
)
from core.slotfmt import pack_slot_module, verify_slot_package  # noqa: E402

DEFAULT_OUT_DIR = ROOT / "out"

API_MAGIC_A64 = 0x0000315650414B4C
API_MAGIC_A32 = 0x31414B4C


def _find_tool(name: str) -> str:
    found, checked = find_llvm_tool(name)
    if found:
        return found
    raise FileNotFoundError(
        f"required toolchain binary {name!r} not found (checked: {', '.join(checked[:6])}...). "
        "Install LLVM/clang + lld (e.g. MSYS2 `pacman -S mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-lld` "
        "or apt `clang lld llvm`) and add it to PATH or set LLVM_DIR / MSYS2_ROOT."
    )


def compile_arch(arch: str, src: Path, out_dir: Path = DEFAULT_OUT_DIR) -> tuple[bytes, bytes]:
    clang = _find_tool("clang")
    lld = _find_tool("lld")
    objcopy = _find_tool("llvm-objcopy")
    out_dir.mkdir(parents=True, exist_ok=True)
    obj = out_dir / f"{src.stem}_{arch}.o"
    elf = out_dir / f"{src.stem}_{arch}.elf"
    raw = out_dir / f"{src.stem}_{arch}.bin"
    sltx_path = out_dir / f"{src.stem}_{arch}.sltx"

    env = os.environ.copy()
    tool_dir = str(Path(clang).parent)
    env["PATH"] = tool_dir + os.pathsep + env.get("PATH", "")

    if arch == "arm64":
        target_flags = ["--target=aarch64-none-elf", "-mgeneral-regs-only"]
        ld_emul = "aarch64elf"
    elif arch == "armv7":
        target_flags = ["--target=armv7a-none-eabihf", "-marm", "-mfloat-abi=soft"]
        ld_emul = "armelf"
    else:
        raise ValueError(f"unsupported arch: {arch!r}")

    cmd_cc = [
        clang,
        *target_flags,
        "-std=c11",
        "-ffreestanding",
        "-nostdlib",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fPIC",
        "-Os",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        str(ROOT / "include"),
        "-c",
        str(src),
        "-o",
        str(obj),
    ]
    r = subprocess.run(cmd_cc, cwd=str(ROOT), capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"clang ({arch}) failed:\n{r.stdout}\n{r.stderr}")

    cmd_ld = [
        lld,
        "-flavor",
        "gnu",
        "-m",
        ld_emul,
        "-T",
        str(ROOT / "link.ld"),
        "--no-dynamic-linker",
        "-Bstatic",
        str(obj),
        "-o",
        str(elf),
    ]
    r_ld = subprocess.run(cmd_ld, cwd=str(ROOT), capture_output=True, text=True, env=env)
    if r_ld.returncode != 0:
        raise RuntimeError(f"ld.lld ({arch}) failed:\n{r_ld.stdout}\n{r_ld.stderr}")

    r2 = subprocess.run(
        [objcopy, "-O", "binary", str(elf), str(raw)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=env,
    )
    if r2.returncode != 0:
        raise RuntimeError(f"llvm-objcopy ({arch}) failed:\n{r2.stderr}")

    code = raw.read_bytes()
    sltx = pack_slot_module(code)
    verified = verify_slot_package(sltx)
    assert verified["valid"], f"SLTX package verification failed for {arch}: {verified}"
    sltx_path.write_bytes(sltx)
    print(
        f"[BUILD] {arch:5s}: code={len(code):4d} B, sltx={len(sltx):4d} B, "
        f"sha256={hashlib.sha256(code).hexdigest()[:16]} (SLTX CRC OK)"
    )
    return code, sltx


def _make_bcab(tries_a: int = 1, tries_b: int = 0, *, corrupt_crc: bool = False) -> bytes:
    bcab = bytearray(32)
    bcab[4:8] = b"\x00BCA"
    bcab[0x0C] = (tries_a << 4) | 7
    bcab[0x0E] = (tries_b << 4) | 6
    crc = zlib.crc32(bcab[:28]) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0x1
    struct.pack_into("<I", bcab, 28, crc)
    return bytes(bcab)


def _make_pe_efi(size: int = 0x400) -> bytes:
    buf = bytearray(size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    return bytes(buf)


def _emu_verify_arch(arch: str, code: bytes) -> None:
    is_a64 = arch == "arm64"
    BASE = 0x10000000
    API = 0x10080000
    UI_STATE = 0x10082000
    ARGS_ADDR = 0x10084000
    DL_ADDR = 0x10088000
    ALLOC_BASE = 0x100A0000
    STACK = 0x100F0000
    STUB_BASE = 0x10090000
    SENTINEL = 0x10098000

    INFO_STUB = STUB_BASE + 0x00
    OPEN_STUB = STUB_BASE + 0x10
    READ_STUB = STUB_BASE + 0x20
    CLOSE_STUB = STUB_BASE + 0x30
    KEY_STUB = STUB_BASE + 0x40
    WRITE_STUB = STUB_BASE + 0x50
    MEMALIGN_STUB = STUB_BASE + 0x60
    FAIL_STUB = STUB_BASE + 0x70

    mu = Uc(UC_ARCH_ARM64 if is_a64 else UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(BASE, 0x100000)
    mu.mem_write(BASE, code)

    ret_insn = struct.pack("<I", 0xD65F03C0 if is_a64 else 0xE12FFF1E)
    for stub in (INFO_STUB, OPEN_STUB, READ_STUB, CLOSE_STUB, KEY_STUB, WRITE_STUB, MEMALIGN_STUB, FAIL_STUB):
        mu.mem_write(stub, ret_insn)

    ptr_fmt = "<Q" if is_a64 else "<I"
    pair_fmt = "<QQ" if is_a64 else "<II"
    ptr_sz = 8 if is_a64 else 4

    def write_api(magic: int) -> None:
        tbl = bytearray(26 * ptr_sz)
        entries = {
            0: magic,
            1: INFO_STUB,
            2: OPEN_STUB,
            3: READ_STUB,
            4: CLOSE_STUB,
            9: KEY_STUB,
            17: WRITE_STUB,
            19: UI_STATE,
            24: MEMALIGN_STUB,
            25: FAIL_STUB,
        }
        for idx, val in entries.items():
            struct.pack_into(ptr_fmt, tbl, idx * ptr_sz, val)
        mu.mem_write(API, bytes(tbl))

    write_api(API_MAGIC_A64 if is_a64 else API_MAGIC_A32)

    state: dict[str, object] = {
        "infos": [],
        "fails": [],
        "writes": [],
        "handles": {},
        "next_h": 0x100,
        "misc_bcab": _make_bcab(1, 0),
        "policy_raw": encode_policy(flags=FLAG_SLOT_EXEC, active_slot=0, boot_ticket=2),
        "expdb_page0": b"parse g_rgu_status: 0x0\n[AB] ab_suffix: _a\x00\x01tail_bytes_ok!",
        "keys": {1: 0, 2: 0},
        "alloc_ptr": ALLOC_BASE,
    }

    def read_cstr(uc: Uc, ptr: int, maxlen: int = 96) -> str:
        return bytes(uc.mem_read(ptr, maxlen)).split(b"\x00", 1)[0].decode("ascii", "replace")

    def hook(uc: Uc, addr: int, _size: int, _ud: object) -> None:
        if addr == INFO_STUB:
            sptr = uc.reg_read(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0)
            state["infos"].append(read_cstr(uc, sptr))
        elif addr == FAIL_STUB:
            sptr = uc.reg_read(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0)
            state["fails"].append(read_cstr(uc, sptr))
        elif addr == KEY_STUB:
            code_k = uc.reg_read(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0)
            v = int(state["keys"].get(code_k, 0))
            uc.reg_write(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0, v)
        elif addr == OPEN_STUB:
            sptr = uc.reg_read(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0)
            label = read_cstr(uc, sptr, 32)
            h = int(state["next_h"])
            state["next_h"] = h + 1
            state["handles"][h] = label
            uc.reg_write(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0, h)
        elif addr == READ_STUB:
            if is_a64:
                h = uc.reg_read(UC_ARM64_REG_X0)
                dst = uc.reg_read(UC_ARM64_REG_X1)
                off = uc.reg_read(UC_ARM64_REG_X2)
                n = uc.reg_read(UC_ARM64_REG_X3)
            else:
                h = uc.reg_read(UC_ARM_REG_R0)
                dst = uc.reg_read(UC_ARM_REG_R1)
                off = uc.reg_read(UC_ARM_REG_R2) | (uc.reg_read(UC_ARM_REG_R3) << 32)
                sp = uc.reg_read(UC_ARM_REG_SP)
                n = struct.unpack("<I", bytes(uc.mem_read(sp, 4)))[0]
            label = state["handles"].get(h, "")
            if label == "misc" and off == 0x800:
                blob = bytes(state["misc_bcab"])[:n]
            elif label in ("lk_a", "lk_b") and off == POLICY_DEFAULT_OFF:
                blob = bytes(state["policy_raw"])[:n]
            elif label == "expdb" and off == 0x7E00000:
                blob = bytes(state["expdb_page0"]).ljust(n, b"\x00")[:n]
            else:
                blob = b""
            if blob:
                uc.mem_write(dst, blob)
            uc.reg_write(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0, len(blob))
        elif addr == WRITE_STUB:
            if is_a64:
                h = uc.reg_read(UC_ARM64_REG_X0)
                src = uc.reg_read(UC_ARM64_REG_X1)
                off = uc.reg_read(UC_ARM64_REG_X2)
                n = uc.reg_read(UC_ARM64_REG_X3)
            else:
                h = uc.reg_read(UC_ARM_REG_R0)
                src = uc.reg_read(UC_ARM_REG_R1)
                off = uc.reg_read(UC_ARM_REG_R2) | (uc.reg_read(UC_ARM_REG_R3) << 32)
                sp = uc.reg_read(UC_ARM_REG_SP)
                n = struct.unpack("<I", bytes(uc.mem_read(sp, 4)))[0]
            label = state["handles"].get(h, "")
            data = bytes(uc.mem_read(src, n))
            state["writes"].append((label, off, data))
            uc.reg_write(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0, n)
        elif addr == MEMALIGN_STUB:
            if is_a64:
                align = uc.reg_read(UC_ARM64_REG_X0)
                sz = uc.reg_read(UC_ARM64_REG_X1)
            else:
                align = uc.reg_read(UC_ARM_REG_R0)
                sz = uc.reg_read(UC_ARM_REG_R1)
            cur = int(state["alloc_ptr"])
            if align > 0 and (cur % align) != 0:
                cur = (cur + align - 1) & ~(align - 1)
            state["alloc_ptr"] = cur + sz
            uc.reg_write(UC_ARM64_REG_X0 if is_a64 else UC_ARM_REG_R0, cur)

    mu.hook_add(UC_HOOK_CODE, hook, begin=STUB_BASE, end=FAIL_STUB + 4)

    def call(event: int, arg: int = 0) -> int:
        state["infos"].clear()
        state["fails"].clear()
        state["writes"].clear()
        state["alloc_ptr"] = ALLOC_BASE
        if is_a64:
            mu.reg_write(UC_ARM64_REG_SP, STACK)
            mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
            mu.reg_write(UC_ARM64_REG_X0, BASE)
            mu.reg_write(UC_ARM64_REG_X1, len(code))
            mu.reg_write(UC_ARM64_REG_X2, API)
            mu.reg_write(UC_ARM64_REG_X3, event)
            mu.reg_write(UC_ARM64_REG_X4, arg)
            mu.emu_start(BASE, SENTINEL, count=100000)
            return mu.reg_read(UC_ARM64_REG_X0)
        mu.mem_write(STACK, struct.pack("<I", arg & 0xFFFFFFFF))
        mu.reg_write(UC_ARM_REG_SP, STACK)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL)
        mu.reg_write(UC_ARM_REG_R0, BASE)
        mu.reg_write(UC_ARM_REG_R1, len(code))
        mu.reg_write(UC_ARM_REG_R2, API)
        mu.reg_write(UC_ARM_REG_R3, event)
        mu.emu_start(BASE, SENTINEL, count=100000)
        return mu.reg_read(UC_ARM_REG_R0)

    tag = "A64" if is_a64 else "A32"

    # 1. Negative control: invalid API magic fails closed
    write_api(0xDEADBEEF)
    assert call(0, 0) == 0 and not state["infos"]
    # On ARM64, high 16 bits of api->magic carry runtime capability flags (e.g. LK_CAP_WRITE_GUARD = 1<<0)
    write_api((API_MAGIC_A64 | (1 << 48)) if is_a64 else API_MAGIC_A32)

    # 2. EVT_LEGACY_STG1 (0)
    assert call(0, 0) == 1 and state["infos"] == [f"SLTX-C:{tag}_ALIVE"], state["infos"]

    # 3. EVT_EARLY_INIT (1) & EVT_FASTBOOT_LOGO (2)
    ui = bytearray(64)
    struct.pack_into("<I", ui, 0x1C, 99)  # drawn = 99
    struct.pack_into("<I", ui, 0x34, FLAG_SLOT_EXEC | FLAG_BOOT_BANNER)
    mu.mem_write(UI_STATE, bytes(ui))
    assert call(1, 0) == 1 and state["infos"] == ["SLTX-C:EARLY_INIT"]
    assert struct.unpack_from("<I", bytes(mu.mem_read(UI_STATE, 64)), 0x1C)[0] == 0
    assert call(2, 0) == 1 and state["infos"] == ["SLTX-C:LOGO_OK"]
    assert struct.unpack_from("<I", bytes(mu.mem_read(UI_STATE, 64)), 0x1C)[0] == 1
    # Negative logo: POLICY_FLAG_SLOT_EXEC cleared -> returns 0 (fallback to stock)
    struct.pack_into("<I", ui, 0x34, 0)
    mu.mem_write(UI_STATE, bytes(ui))
    assert call(2, 0) == 0

    # 4. EVT_FASTBOOT_TICK (3): Vol-Dn rising edge advances sel; dual-vol combo returns 2
    state["keys"] = {1: 0, 2: 1}
    assert call(3, 0) == 1
    assert struct.unpack_from("<I", bytes(mu.mem_read(UI_STATE, 64)), 0x04)[0] == 1
    # Holding same key does not double-advance
    assert call(3, 0) == 0
    state["keys"] = {1: 1, 2: 1}
    assert call(3, 0) == 2 and state["infos"] == ["SLTX-C:COMBO_VOL"]

    # 5. EVT_BOOT_BANNER (4): off -> 0, on -> 1
    assert call(4, 0) == 0
    struct.pack_into("<I", ui, 0x34, FLAG_SLOT_EXEC | FLAG_BOOT_BANNER)
    mu.mem_write(UI_STATE, bytes(ui))
    assert call(4, 0) == 1 and state["infos"] == ["SLTX-C:BANNER_OK"]

    # 6. EVT_FASTBOOT_BOOT (5): ANDROID!, PE/COFF MZ+PE, and negative bad-magic
    boot_img = b"ANDROID!" + b"\xAB" * (0x1000 - 8)
    mu.mem_write(DL_ADDR, boot_img)
    mu.mem_write(ARGS_ADDR, struct.pack(pair_fmt, DL_ADDR, len(boot_img)))
    assert call(5, ARGS_ADDR) == 1 and state["infos"] == ["C-SLOT:FBBOOT_OK"]
    assert bytes(mu.mem_read(ALLOC_BASE, 16)) == boot_img[:16]

    efi_img = _make_pe_efi(0x400)
    mu.mem_write(DL_ADDR, efi_img)
    mu.mem_write(ARGS_ADDR, struct.pack(pair_fmt, DL_ADDR, len(efi_img)))
    assert call(5, ARGS_ADDR) == 1 and state["infos"] == ["C-SLOT:FBBOOT_EFI_OK"]

    # Negative: 4-byte "ANDR" without "OID!" must fail-closed with fastboot_fail
    bad_img = b"ANDRXXXX" + b"\x00" * (0x1000 - 8)
    mu.mem_write(DL_ADDR, bad_img)
    mu.mem_write(ARGS_ADDR, struct.pack(pair_fmt, DL_ADDR, len(bad_img)))
    assert call(5, ARGS_ADDR) == 0 and state["fails"] == ["c-slot:bad-magic"]

    # 7. EVT_ISSUE_TICKET (6): valid PLCY -> ticket 2->3; corrupt PLCY CRC -> rejected (0 writes)
    assert call(6, 0) == 1 and len(state["writes"]) == 1
    w_part, w_off, w_data = state["writes"][0]
    assert w_part == "lk_a" and w_off == POLICY_DEFAULT_OFF
    dec = decode_policy(w_data)
    assert dec["valid"] and dec["boot_ticket"] == 3, dec

    bad_pol = bytearray(encode_policy(flags=FLAG_SLOT_EXEC, boot_ticket=2))
    bad_pol[28] ^= 0xFF
    state["policy_raw"] = bytes(bad_pol)
    assert call(6, 0) == 0 and not state["writes"]

    # 8. EVT_REMOTE_CMD (7): PING, STATUS, RESET_AB_RETRY (+ negative corrupt CRC), EXPDB_PAGE (+ OOB)
    assert call(7, 1) == 1 and state["infos"] == [f"REMOTE:PONG_{tag}"]
    assert call(7, 3) == 1 and state["infos"] == [f"REMOTE:STATUS_{tag}"]

    state["misc_bcab"] = _make_bcab(1, 0)
    assert call(7, 2) == 1 and len(state["writes"]) == 1
    out_bcab = state["writes"][0][2]
    assert (out_bcab[0x0C] >> 4) & 7 == 7 and (out_bcab[0x0E] >> 4) & 7 == 7
    assert struct.unpack_from("<I", out_bcab, 28)[0] == (zlib.crc32(out_bcab[:28]) & 0xFFFFFFFF)

    # Negative: corrupt BCAB CRC must refuse write
    state["misc_bcab"] = _make_bcab(1, 0, corrupt_crc=True)
    assert call(7, 2) == 0 and not state["writes"]

    # EXPDB_PAGE page 0 succeeds and sanitizes non-printable bytes to '.'
    assert call(7, 0x100) == 1 and len(state["infos"]) == 1
    assert state["infos"][0].startswith("parse g_rgu_status: 0x0.[AB] ab_suffix: _a..tail_bytes_ok!")
    # Negative: out-of-bounds expdb page (>= 32768) rejected fail-closed
    assert call(7, 0x100 + 32768) == 0 and not state["infos"]

    print(f"[EMU-{tag}] PASS: all 8 events + negative controls verified (ARM64/ARM32 parity)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compile & Unicorn-verify cross-arch freestanding C SLTX slot")
    ap.add_argument("--arch", choices=("all", "arm64", "armv7"), default="all")
    ap.add_argument("--src", default=str(ROOT / "src" / "slot_universal.c"))
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    ap.add_argument("--no-emu", action="store_true", help="Compile & pack SLTX only (skip Unicorn checks)")
    a = ap.parse_args(argv)

    src = Path(a.src)
    out_dir = Path(a.out_dir)
    arches = ("arm64", "armv7") if a.arch == "all" else (a.arch,)

    for arch in arches:
        code, _sltx = compile_arch(arch, src, out_dir=out_dir)
        if not a.no_emu:
            _emu_verify_arch(arch, code)

    print(f"CROSS-ARCH FREESTANDING C SLTX: ALL PASS ({' + '.join(arches)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
