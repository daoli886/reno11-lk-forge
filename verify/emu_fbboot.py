#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_fbboot.py -- Self-contained Unicorn ARM64 unit test for fastboot boot mirror dispatcher.

Zero external binary dependency (runs on synthetic memory image):
  - T1: reg_boot_tramp chains to original registration trampoline then registers "boot" -> disp.
  - T2: loaded==0 -> calls fastboot_fail("bad") without jumping to cmd_continue.
  - T3: loaded==1 & slot returns 0 -> calls fastboot_fail("bad") (negative control).
  - T4: loaded==1 & slot returns 1 -> forwards real UI_STATE slot fields and stack boot args,
        then tail-jumps cleanly to cmd_continue.
  - T5: dputc_cb at UI_STATE+0x38 stays unchanged across the boot dispatch (negative control).
"""
from __future__ import annotations

import struct
import sys
import tomllib
from pathlib import Path

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from core.v24_patches import (  # noqa: E402
    ALIAS,
    BIN_API_TBL,
    BIN_CMD_CONTINUE,
    BIN_FASTBOOT_FAIL,
    BIN_FASTBOOT_REG,
    BIN_FBBOOT_DISP_CAVE,
    BIN_FBBOOT_REG_CAVE,
    VA_UI_STATE,
    build_api_table,
    build_fastboot_boot_dispatch,
)

KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

UI_LOADED = 0x00
UI_SLOT_BASE = 0x20
UI_SLOT_ENTRY = 0x28
UI_SLOT_LEN = 0x30
UI_DPUTC_CB = 0x38
DPUTC_SENTINEL = 0xA5A5A5A5A5A5A5A5


def _asm(src: str) -> bytes:
    enc, _ = KS.asm(src)
    return bytes(enc)


def write_ui_state(mu: Uc, *, loaded: int, slot_base: int, slot_entry: int, slot_len: int) -> None:
    blob = bytearray(64)
    struct.pack_into("<I", blob, UI_LOADED, loaded)
    struct.pack_into("<Q", blob, UI_SLOT_BASE, slot_base)
    struct.pack_into("<Q", blob, UI_SLOT_ENTRY, slot_entry)
    struct.pack_into("<I", blob, UI_SLOT_LEN, slot_len)
    struct.pack_into("<Q", blob, UI_DPUTC_CB, DPUTC_SENTINEL)
    mu.mem_write(VA_UI_STATE, bytes(blob))


def read_dputc_cb(mu: Uc) -> int:
    return struct.unpack("<Q", mu.mem_read(VA_UI_STATE + UI_DPUTC_CB, 8))[0]


def main() -> int:
    disp_blob, reg_blob = build_fastboot_boot_dispatch()
    api_blob = build_api_table()
    assert len(disp_blob) == 84, len(disp_blob)
    assert len(reg_blob) <= 68, len(reg_blob)
    assert len(api_blob) == 208, len(api_blob)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ALIAS, 0x200000)
    mu.mem_write(ALIAS + BIN_API_TBL, api_blob)
    mu.mem_write(ALIAS + BIN_FBBOOT_DISP_CAVE, disp_blob)
    mu.mem_write(ALIAS + BIN_FBBOOT_REG_CAVE, reg_blob)

    STACK = ALIAS + 0x1E0000
    MOCK_SLOT = ALIAS + 0x1A0000
    MOCK_BASE = ALIAS + 0x190000
    SENTINEL = ALIAS + 0x1F0000
    ORIG_CMD_STR = ALIAS + 0x1B0000
    DL_BASE = 0x80A66020
    DL_SIZE = 0x6000000

    # Load REAL reg_tramp_0x680 & oem_stg1_strings_0x700 from profiles/z8-v24-public.toml
    # (never stub 0x680 with a synthetic `ret`: missing reg_tramp_0x680 must fail true-red!)
    prof = tomllib.loads((REPO / "profiles" / "z8-v24-public.toml").read_text(encoding="utf-8-sig"))
    by_name = {p["name"]: p for p in prof.get("patch", [])}
    for req_name in ("reg_tramp_0x680", "oem_stg1_strings_0x700"):
        assert req_name in by_name, f"missing required registration patch {req_name!r} in z8-v24-public.toml"
        p = by_name[req_name]
        mu.mem_write(ALIAS + int(p["body_off"]), bytes.fromhex(p["write_bytes"]))
    mu.mem_write(ALIAS + BIN_FASTBOOT_REG, _asm("ret"))
    mu.mem_write(ORIG_CMD_STR, b"stock-cmd\x00")

    reg_calls: list[tuple[str, int, int, int]] = []

    def on_reg(uc: Uc, addr: int, size: int, _user: object) -> None:
        raw = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0), 32))
        end = raw.find(b"\x00")
        nm = (raw if end < 0 else raw[:end]).decode("ascii", errors="replace")
        reg_calls.append((
            nm,
            uc.reg_read(UC_ARM64_REG_X1),
            uc.reg_read(UC_ARM64_REG_X2),
            uc.reg_read(UC_ARM64_REG_X3),
        ))

    reg_hook = mu.hook_add(UC_HOOK_CODE, on_reg, begin=ALIAS + BIN_FASTBOOT_REG, end=ALIAS + BIN_FASTBOOT_REG)
    mu.reg_write(UC_ARM64_REG_SP, STACK)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, ORIG_CMD_STR)
    mu.reg_write(UC_ARM64_REG_X1, ALIAS + 0x12340)
    mu.reg_write(UC_ARM64_REG_X2, 1)
    mu.reg_write(UC_ARM64_REG_X3, 0)
    mu.emu_start(ALIAS + BIN_FBBOOT_REG_CAVE, SENTINEL, count=4000)
    mu.hook_del(reg_hook)
    assert mu.reg_read(UC_ARM64_REG_PC) == SENTINEL
    assert reg_calls == [
        ("stock-cmd", ALIAS + 0x12340, 1, 0),
        ("oem panic", ALIAS + 0x00580, 1, 0),
        ("oem stg1", ALIAS + 0x00A30, 1, 0),
        ("boot", ALIAS + BIN_FBBOOT_DISP_CAVE, 1, 0),
    ], f"unexpected registration chain: {reg_calls}"
    print("[PASS] T1 reg_boot_tramp chains real reg_tramp_0x680 (oem panic/stg1) + registers 'boot'")

    write_ui_state(mu, loaded=0, slot_base=MOCK_BASE, slot_entry=MOCK_SLOT, slot_len=0x8000)
    mu.reg_write(UC_ARM64_REG_SP, STACK)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X1, DL_BASE)
    mu.reg_write(UC_ARM64_REG_X2, DL_SIZE)
    mu.emu_start(ALIAS + BIN_FBBOOT_DISP_CAVE, ALIAS + BIN_FASTBOOT_FAIL, count=2000)
    assert mu.reg_read(UC_ARM64_REG_PC) == ALIAS + BIN_FASTBOOT_FAIL
    assert read_dputc_cb(mu) == DPUTC_SENTINEL
    print("[PASS] T2 loaded==0 fails closed via fastboot_fail")

    mu.mem_write(MOCK_SLOT, _asm("mov w0, #0\nret"))
    write_ui_state(mu, loaded=1, slot_base=MOCK_BASE, slot_entry=MOCK_SLOT, slot_len=0x8000)
    mu.reg_write(UC_ARM64_REG_SP, STACK)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X1, DL_BASE)
    mu.reg_write(UC_ARM64_REG_X2, DL_SIZE)
    mu.emu_start(ALIAS + BIN_FBBOOT_DISP_CAVE, ALIAS + BIN_FASTBOOT_FAIL, count=2000)
    assert mu.reg_read(UC_ARM64_REG_PC) == ALIAS + BIN_FASTBOOT_FAIL
    assert read_dputc_cb(mu) == DPUTC_SENTINEL
    print("[PASS] T3 slot reject (w0==0) fails closed via fastboot_fail")

    MOCK_SLOT_OK = MOCK_SLOT + 0x100
    mu.mem_write(MOCK_SLOT_OK, _asm("mov w0, #1\nret"))
    write_ui_state(mu, loaded=1, slot_base=MOCK_BASE, slot_entry=MOCK_SLOT_OK, slot_len=0x8000)
    seen: dict[str, int] = {}

    def on_slot(uc: Uc, addr: int, size: int, _user: object) -> None:
        if addr != MOCK_SLOT_OK:
            return
        seen["x0"] = uc.reg_read(UC_ARM64_REG_X0)
        seen["x1"] = uc.reg_read(UC_ARM64_REG_X1)
        seen["x2"] = uc.reg_read(UC_ARM64_REG_X2)
        seen["x3"] = uc.reg_read(UC_ARM64_REG_X3)
        seen["x4"] = uc.reg_read(UC_ARM64_REG_X4)
        dl_b, dl_s = struct.unpack("<QQ", uc.mem_read(seen["x4"], 16))
        seen["dl_base"] = dl_b
        seen["dl_size"] = dl_s

    hook = mu.hook_add(UC_HOOK_CODE, on_slot, begin=MOCK_SLOT_OK, end=MOCK_SLOT_OK + 4)
    mu.reg_write(UC_ARM64_REG_SP, STACK)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
    mu.reg_write(UC_ARM64_REG_X1, DL_BASE)
    mu.reg_write(UC_ARM64_REG_X2, DL_SIZE)
    mu.emu_start(ALIAS + BIN_FBBOOT_DISP_CAVE, ALIAS + BIN_CMD_CONTINUE, count=2000)
    mu.hook_del(hook)
    assert mu.reg_read(UC_ARM64_REG_PC) == ALIAS + BIN_CMD_CONTINUE
    assert seen["x0"] == MOCK_BASE
    assert seen["x1"] == 0x8000
    assert seen["x2"] == ALIAS + BIN_API_TBL
    assert seen["x3"] == 5
    assert (seen["dl_base"], seen["dl_size"]) == (DL_BASE, DL_SIZE)
    print("[PASS] T4 slot accept forwards real UI_STATE fields and stack boot args")

    assert read_dputc_cb(mu) == DPUTC_SENTINEL
    # Negative control: the live crash wrote download_size over dputc_cb.
    assert read_dputc_cb(mu) != DL_SIZE
    print("[PASS] T5 dputc_cb preserved (TRUE-RED if download_size lands on UI_STATE+0x38)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
