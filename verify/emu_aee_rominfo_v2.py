#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""emu_aee_rominfo_v2.py -- Unicorn on real aee ROMINFO V2 bytes.

A1 = aee body+0x061A80  cbnz x9, panic     empty/mismatch magic => x9 != 0 => taken
A2 = aee body+0x061A8C  b.ne panic         version != 2 => taken

 patched NOP must fall through on the failing inputs.
 Negative control: restore one NOP to the original branch; the failing input must jump again.

Exit 0 = PASS. Exit 1 = FAIL.
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_PC,
    UC_ARM64_REG_PSTATE,
    UC_ARM64_REG_X9,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASE = ROOT / "out" / "lk_b-patha-v25-ticket.img"
DEFAULT_IMG = ROOT / "out" / "lk_b-patha-v25-ticket-aee-rominfo.img"

AEE_BODY_OFF = 0x16DE30
A1_BODY = 0x061A80
A2_BODY = 0x061A8C
NOP = bytes.fromhex("1f2003d5")
A1_ORIG = bytes.fromhex("890200b5")
A2_ORIG = bytes.fromhex("01040054")
MAP = 0x10000000
WINDOW = 0x2000


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def branch_target(pc: int, insn: int) -> int | None:
    # CBNZ Xt: 1 011010 1 imm19 Rt
    if (insn & 0xFF000000) == 0xB5000000:
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        return pc + (imm19 << 2)
    # B.cond: 01010100 imm19 0 cond
    if (insn & 0xFF000010) == 0x54000000:
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        return pc + (imm19 << 2)
    return None


def load_aee(path: Path) -> bytes:
    blob = path.read_bytes()
    return blob[AEE_BODY_OFF:AEE_BODY_OFF + 0xE4368]


def step_one(code: bytes, pc_off: int, *, x9: int | None = None, z_flag: int | None = None) -> int:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    start = pc_off & ~0xFFF
    mu.mem_map(MAP, WINDOW)
    mu.mem_write(MAP, code[start:start + WINDOW])
    pc = MAP + (pc_off - start)
    mu.reg_write(UC_ARM64_REG_PC, pc)
    if x9 is not None:
        mu.reg_write(UC_ARM64_REG_X9, x9)
    if z_flag is not None:
        pstate = mu.reg_read(UC_ARM64_REG_PSTATE)
        if z_flag:
            pstate |= 1 << 30
        else:
            pstate &= ~(1 << 30)
        mu.reg_write(UC_ARM64_REG_PSTATE, pstate)
    try:
        mu.emu_start(pc, 0, count=1)
    except UcError as exc:
        raise RuntimeError("unicorn failed at body 0x%X: %s" % (pc_off, exc)) from exc
    return mu.reg_read(UC_ARM64_REG_PC) - MAP + start


def expect(name: str, got: int, want: int, rows: list) -> bool:
    ok = got == want
    rows.append((ok, name, got, want))
    print("  %s  %s  pc_body=0x%06X want=0x%06X" % ("PASS" if ok else "FAIL", name, got, want))
    return ok


def run_suite(base_aee: bytes, img_aee: bytes) -> bool:
    rows: list = []
    ok = True

    a1_insn = u32(base_aee, A1_BODY)
    a2_insn = u32(base_aee, A2_BODY)
    a1_tgt = branch_target(A1_BODY, a1_insn)
    a2_tgt = branch_target(A2_BODY, a2_insn)
    print("decode A1 insn=0x%08X target=0x%06X fall=0x%06X bytes=%s" % (
        a1_insn, a1_tgt or 0, A1_BODY + 4, base_aee[A1_BODY:A1_BODY + 4].hex()))
    print("decode A2 insn=0x%08X target=0x%06X fall=0x%06X bytes=%s" % (
        a2_insn, a2_tgt or 0, A2_BODY + 4, base_aee[A2_BODY:A2_BODY + 4].hex()))

    if base_aee[A1_BODY:A1_BODY + 4] != A1_ORIG or base_aee[A2_BODY:A2_BODY + 4] != A2_ORIG:
        print("FAIL base A1/A2 are not original branches")
        return False
    if img_aee[A1_BODY:A1_BODY + 4] != NOP or img_aee[A2_BODY:A2_BODY + 4] != NOP:
        print("FAIL product A1/A2 are not NOP")
        return False
    if a1_tgt is None or a2_tgt is None:
        print("FAIL could not decode branch targets")
        return False

    print("== original image, failing inputs must jump")
    ok &= expect("base A1 x9=1 taken", step_one(base_aee, A1_BODY, x9=1), a1_tgt, rows)
    ok &= expect("base A2 Z=0 taken", step_one(base_aee, A2_BODY, z_flag=0), a2_tgt, rows)

    print("== original image, passing inputs must fall through")
    ok &= expect("base A1 x9=0 fall", step_one(base_aee, A1_BODY, x9=0), A1_BODY + 4, rows)
    ok &= expect("base A2 Z=1 fall", step_one(base_aee, A2_BODY, z_flag=1), A2_BODY + 4, rows)

    print("== product NOP, failing inputs must fall through")
    ok &= expect("img A1 x9=1 fall", step_one(img_aee, A1_BODY, x9=1), A1_BODY + 4, rows)
    ok &= expect("img A2 Z=0 fall", step_one(img_aee, A2_BODY, z_flag=0), A2_BODY + 4, rows)

    print("== negative control: restore A1 NOP to cbnz, failing input must jump")
    mut = bytearray(img_aee)
    mut[A1_BODY:A1_BODY + 4] = A1_ORIG
    nc_pc = step_one(bytes(mut), A1_BODY, x9=1)
    nc_red = nc_pc == a1_tgt
    print("  %s  NC A1 restored x9=1  pc_body=0x%06X want_taken=0x%06X" % (
        "TRUE-RED" if nc_red else "FALSE-GREEN", nc_pc, a1_tgt))
    ok &= nc_red

    print("== negative control: restore A2 NOP to b.ne, failing input must jump")
    mut = bytearray(img_aee)
    mut[A2_BODY:A2_BODY + 4] = A2_ORIG
    nc_pc = step_one(bytes(mut), A2_BODY, z_flag=0)
    nc_red = nc_pc == a2_tgt
    print("  %s  NC A2 restored Z=0  pc_body=0x%06X want_taken=0x%06X" % (
        "TRUE-RED" if nc_red else "FALSE-GREEN", nc_pc, a2_tgt))
    ok &= nc_red
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, default=DEFAULT_BASE)
    ap.add_argument("--img", type=Path, default=DEFAULT_IMG)
    args = ap.parse_args()
    print("BASE", args.base)
    print("IMG ", args.img)
    ok = run_suite(load_aee(args.base), load_aee(args.img))
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
