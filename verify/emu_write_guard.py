#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_write_guard.py -- Self-contained Unicorn ARM64 test for Block 3A fastboot write guard.

Zero external binary dependency (exercises real assembled build_write_guard + shared IEEE CRC32):
  - G1: Default POLICY (bit8=1, bit9=1) blocks fallback_slot & preloader* (flash & erase), allows work_slot & boot_a.
  - G2: POLICY bit8=0, bit9=1 allows fallback_slot, still blocks preloader*.
  - G3: POLICY bit8=1, bit9=0 blocks fallback_slot, allows preloader*.
  - G4: Corrupt POLICY CRC32 / zeroed POLICY / bio_open failure all fail CLOSED (block fallback & preloader, allow boot_a).
  - G5: Swapped [slot_policy] (work="lk_b", fallback="lk_a") reads POLICY from lk_b, blocks lk_a & preloader, allows lk_b.
  - G6: AAPCS64 callee-saved registers (x19..x28, x29, sp) preserved across both allow and block paths.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X25,
    UC_ARM64_REG_X26,
    UC_ARM64_REG_X27,
    UC_ARM64_REG_X28,
    UC_ARM64_REG_X29,
)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.policy import (  # noqa: E402
    DEFAULT_POLICY_FLAGS,
    FLAG_FALLBACK_RO,
    FLAG_PRELOADER_RO,
    POLICY_DEFAULT_OFF,
    encode_policy,
)
from core.v23_patches import build_smart_fbgate  # noqa: E402
from core.v24_patches import (  # noqa: E402
    ALIAS,
    BIN_BIO_CLOSE,
    BIN_BIO_OPEN,
    BIN_BIO_READ,
    BIN_GUARD_BODY_CAVE,
    BIN_GUARD_ERASE_FAIL,
    BIN_GUARD_FLASH_FAIL,
    BIN_GUARD_POL_CAVE,
    BIN_STRNCMP,
    build_write_guard,
)

RET_INSN = struct.pack("<I", 0xD65F03C0)
NOP_INSN = struct.pack("<I", 0xD503201F)
STACK_TOP = ALIAS + 0x1E0000
ARG_VA = ALIAS + 0x1C0000
RET_SENTINEL = ALIAS + 0x1F0000
CALLEE_REGS = (
    UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22,
    UC_ARM64_REG_X23, UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26,
    UC_ARM64_REG_X27, UC_ARM64_REG_X28, UC_ARM64_REG_X29,
)


def _read_cstr(mu: Uc, va: int, limit: int = 128) -> str:
    raw = bytes(mu.mem_read(va, limit))
    end = raw.find(b"\x00")
    return (raw if end < 0 else raw[:end]).decode("ascii", errors="replace")


def run_guard_case(
    *,
    work_slot: str,
    fallback_slot: str,
    part_name: str,
    mode: str,  # "flash" | "erase"
    pol_blob: bytes | None,
    bio_fail: bool = False,
) -> dict:
    fbgate = build_smart_fbgate(work_slot=work_slot)
    crc_rel = fbgate.index(bytes.fromhex("e2033f2a"))
    crc_bin = 0x007D0 + crc_rel
    pol_code, body_code = build_write_guard(
        work_slot=work_slot,
        fallback_slot=fallback_slot,
        crc32_bin=crc_bin,
    )

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ALIAS, 0x200000)
    mu.mem_write(ALIAS + 0x007D0, fbgate)
    mu.mem_write(ALIAS + BIN_GUARD_POL_CAVE, pol_code)
    mu.mem_write(ALIAS + BIN_GUARD_BODY_CAVE, body_code)

    for stub in (BIN_STRNCMP, BIN_BIO_OPEN, BIN_BIO_READ, BIN_BIO_CLOSE):
        mu.mem_write(ALIAS + stub, RET_INSN)
    for stop in (BIN_GUARD_FLASH_FAIL, BIN_GUARD_ERASE_FAIL):
        mu.mem_write(ALIAS + stop, NOP_INSN)
    mu.mem_write(RET_SENTINEL, NOP_INSN)

    mu.mem_write(ARG_VA, part_name.encode("ascii") + b"\x00")

    opened_parts: list[str] = []
    faults: list[str] = []
    fail_msg: list[str] = []
    stopped_at: list[int] = []

    def on_mem_invalid(uc: Uc, acc: int, addr: int, sz: int, val: int, ud: object) -> bool:
        faults.append(f"mem_invalid acc={acc} addr=0x{addr:X} pc=0x{uc.reg_read(UC_ARM64_REG_PC):X}")
        return False

    def on_code(uc: Uc, addr: int, sz: int, ud: object) -> None:
        if addr == ALIAS + BIN_STRNCMP:
            n = uc.reg_read(UC_ARM64_REG_X2)
            a = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0), n))
            b = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), n))
            res = 0
            for i in range(n):
                if a[i] != b[i]:
                    res = a[i] - b[i]
                    break
                if a[i] == 0:
                    break
            uc.reg_write(UC_ARM64_REG_X0, res & 0xFFFFFFFF)
        elif addr == ALIAS + BIN_BIO_OPEN:
            nm = _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            opened_parts.append(nm)
            if bio_fail or nm != work_slot:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0xCAFE0001)
        elif addr == ALIAS + BIN_BIO_READ:
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            cnt = uc.reg_read(UC_ARM64_REG_X3)
            if h == 0xCAFE0001 and off == POLICY_DEFAULT_OFF and pol_blob is not None and cnt <= len(pol_blob):
                uc.mem_write(buf, pol_blob[:cnt])
                uc.reg_write(UC_ARM64_REG_X0, cnt)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
        elif addr == ALIAS + BIN_BIO_CLOSE:
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif addr in (ALIAS + BIN_GUARD_FLASH_FAIL, ALIAS + BIN_GUARD_ERASE_FAIL):
            stopped_at.append(addr - ALIAS)
            fail_msg.append(_read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0)))
            uc.emu_stop()
        elif addr == RET_SENTINEL:
            stopped_at.append(RET_SENTINEL)
            uc.emu_stop()

    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)
    for hook_addr in (
        ALIAS + BIN_STRNCMP,
        ALIAS + BIN_BIO_OPEN,
        ALIAS + BIN_BIO_READ,
        ALIAS + BIN_BIO_CLOSE,
        ALIAS + BIN_GUARD_FLASH_FAIL,
        ALIAS + BIN_GUARD_ERASE_FAIL,
        RET_SENTINEL,
    ):
        mu.hook_add(UC_HOOK_CODE, on_code, begin=hook_addr, end=hook_addr)

    sentinels = {r: 0x1111000000000000 | (idx << 8) | 0x5A for idx, r in enumerate(CALLEE_REGS, 1)}
    for r, v in sentinels.items():
        mu.reg_write(r, v)
    mu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, ARG_VA)

    entry = ALIAS + BIN_GUARD_BODY_CAVE + (0 if mode == "flash" else 8)
    mu.emu_start(entry, 0, count=20000)

    callee_ok = (
        mu.reg_read(UC_ARM64_REG_SP) == STACK_TOP
        and all(mu.reg_read(r) == v for r, v in sentinels.items())
    )
    want_fail_bin = BIN_GUARD_FLASH_FAIL if mode == "flash" else BIN_GUARD_ERASE_FAIL
    allowed = stopped_at == [RET_SENTINEL] and (mu.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF) == 1
    blocked = stopped_at == [want_fail_bin] and bool(fail_msg) and "protected" in fail_msg[0]
    return {
        "allowed": allowed,
        "blocked": blocked,
        "callee_ok": callee_ok,
        "opened_parts": opened_parts,
        "fail_msg": fail_msg[0] if fail_msg else None,
        "faults": faults,
    }


def main() -> int:
    fails = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal fails
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<46s} {detail}")
        if not ok:
            fails += 1

    pol_def = encode_policy(DEFAULT_POLICY_FLAGS)
    pol_no_fb = encode_policy(DEFAULT_POLICY_FLAGS & ~FLAG_FALLBACK_RO)
    pol_no_pre = encode_policy(DEFAULT_POLICY_FLAGS & ~FLAG_PRELOADER_RO)
    pol_bad_crc = bytearray(pol_def)
    pol_bad_crc[28] ^= 0xFF
    pol_bad_crc_b = bytes(pol_bad_crc)

    # G1: Default POLICY (bit8=1, bit9=1)
    g1_ok = True
    for mode in ("flash", "erase"):
        for p in ("lk_b", "preloader", "preloader_a", "preloader_b"):
            r = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name=p, mode=mode, pol_blob=pol_def)
            g1_ok &= r["blocked"] and r["callee_ok"] and not r["faults"] and r["opened_parts"] == ["lk_a"]
        for p in ("boot_a", "lk_a", "vendor_boot_a"):
            r = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name=p, mode=mode, pol_blob=pol_def)
            g1_ok &= r["allowed"] and r["callee_ok"] and not r["faults"] and r["opened_parts"] == []
    check("G1 Default POLICY blocks lk_b & preloader*", g1_ok, "flash+erase")

    # G2: bit8=0, bit9=1 -> lk_b allowed, preloader blocked
    g2_fb = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="lk_b", mode="flash", pol_blob=pol_no_fb)
    g2_pre = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="preloader_a", mode="erase", pol_blob=pol_no_fb)
    check(
        "G2 FLAG_FALLBACK_RO=0 allows lk_b only",
        g2_fb["allowed"] and g2_pre["blocked"] and g2_fb["callee_ok"] and g2_pre["callee_ok"],
        f"lk_b_allow={g2_fb['allowed']} pre_block={g2_pre['blocked']}",
    )

    # G3: bit8=1, bit9=0 -> preloader allowed, lk_b blocked
    g3_pre = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="preloader", mode="flash", pol_blob=pol_no_pre)
    g3_fb = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="lk_b", mode="erase", pol_blob=pol_no_pre)
    check(
        "G3 FLAG_PRELOADER_RO=0 allows preloader only",
        g3_pre["allowed"] and g3_fb["blocked"] and g3_pre["callee_ok"] and g3_fb["callee_ok"],
        f"pre_allow={g3_pre['allowed']} lk_b_block={g3_fb['blocked']}",
    )

    # G4: Corrupt CRC32 / zeroed POLICY / bio_open fail -> fail-closed
    g4_crc_fb = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="lk_b", mode="flash", pol_blob=pol_bad_crc_b)
    g4_crc_pre = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="preloader", mode="erase", pol_blob=pol_bad_crc_b)
    g4_zero = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="lk_b", mode="flash", pol_blob=b"\x00" * 32)
    g4_bio = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="lk_b", mode="flash", pol_blob=pol_no_fb, bio_fail=True)
    g4_boot = run_guard_case(work_slot="lk_a", fallback_slot="lk_b", part_name="boot_a", mode="flash", pol_blob=pol_bad_crc_b)
    check(
        "G4 Corrupt/zero/I/O-err POLICY fails closed",
        g4_crc_fb["blocked"] and g4_crc_pre["blocked"] and g4_zero["blocked"] and g4_bio["blocked"] and g4_boot["allowed"],
        f"crc_fb={g4_crc_fb['blocked']} zero={g4_zero['blocked']} bio={g4_bio['blocked']} boot={g4_boot['allowed']}",
    )

    # G5: Swapped [slot_policy] (work="lk_b", fallback="lk_a")
    g5_lka = run_guard_case(work_slot="lk_b", fallback_slot="lk_a", part_name="lk_a", mode="flash", pol_blob=pol_def)
    g5_lkb = run_guard_case(work_slot="lk_b", fallback_slot="lk_a", part_name="lk_b", mode="flash", pol_blob=pol_def)
    g5_pre = run_guard_case(work_slot="lk_b", fallback_slot="lk_a", part_name="preloader_b", mode="erase", pol_blob=pol_def)
    check(
        "G5 Swapped slot_policy (work=lk_b, fb=lk_a)",
        g5_lka["blocked"]
        and g5_lka["opened_parts"] == ["lk_b"]
        and g5_lkb["allowed"]
        and g5_lkb["opened_parts"] == []
        and g5_pre["blocked"]
        and g5_pre["opened_parts"] == ["lk_b"],
        f"lka_blk={g5_lka['blocked']} pol_src={g5_lka['opened_parts']} lkb_allow={g5_lkb['allowed']}",
    )

    print("VERDICT:", "PASS" if fails == 0 else f"FAIL ({fails})")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
