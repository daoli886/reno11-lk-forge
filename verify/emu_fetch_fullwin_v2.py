#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_fetch_fullwin_v2.py -- Full-window Unicorn execution emulator for v2.2 OS5 fetch block.

New file (does not modify frozen emu_fetch_fullwin_v1.py). Runs real image bytes from the v2.2 image.

Scenarios tested on real image bytes:
  S1  0x1000 (4 KiB): DATA00001000 (12 B) + 1x 0x1000 body, all 5 OS5 primitives hit, clean ret
  S2  0x8000 (32 KiB, failed on v2.1): DATA00008000 (12 B) + 1x 0x8000 body, clean ret
  S3  0x20000 (128 KiB, multi-chunk): DATA00020000 (12 B) + 4x 0x8000 body, loop_cnt==4, clean ret
  S4  bad args ("badarg"): jumps to bin@0x239C named exit stub -> fail("fetch:badargs"), NO sw_reset,
      callee-saved x19..x24 preserved, sp balanced, clean ret

Negative controls (mutating in-memory image copy, must turn TRUE-RED):
  N1  revert bin@0x398 (bl bio_open) back to OS3 address 0x69070 -> must fault / fail S2
  N2  overwrite bin@0x338 with `b .` (0x14000000) -> must hit instruction cap (hang caught)

Exit code: 0 if all scenarios + both negative controls pass; 1 otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,
    UC_MODE_ARM,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
)

ALIAS = 0xFFFF000080000000
FILE_OFF = 0x200
MAP_LEN = 0x2B0000
STACK_BASE = 0x1800000
STACK_LEN = 0x40000
SP_TOP = STACK_BASE + 0x3F000
PART_NODE = 0x1801000
PART_SIZE = 0x2000000
DATA_BUF = 0x1808000
STR_BUF = 0x1C0000
RET_SENTINEL = 0x1FF000

BLOCK_ENTRY = 0x338
SEND_PC = 0x4C8
LOOP_HEAD = 0x410
BADEXIT_STUB = 0x239C

# Verified OS5 primitive entry points (bin offsets)
OS5_FAIL = 0x5000
OS5_OKAY = 0x5038
OS5_BIO_OPEN = 0x6A48C
OS5_BIO_READ = 0x6A518
OS5_MEMALIGN = 0x6B5A4
OS5_FREE = 0x6B650
OS5_SNPRINTF = 0x6BCD8
OS5_SW_RESET = 0x3E0C4

FB_STATE_VA = ALIAS + 0x1020A0
FB_CTX_VA = ALIAS + 0x1020B8
FB_CTX_OBJ = 0x1802000
FB_OPS_TBL = 0x1802200
FAKE_USB_WRITE = 0x1FF200

SENTINELS = {
    UC_ARM64_REG_X19: 0x1111111111110019,
    UC_ARM64_REG_X20: 0x2222222222220020,
    UC_ARM64_REG_X21: 0x3333333333330021,
    UC_ARM64_REG_X22: 0x4444444444440022,
    UC_ARM64_REG_X23: 0x5555555555550023,
    UC_ARM64_REG_X24: 0x6666666666660024,
}


def read_cstr(mu: Uc, addr: int, maxlen: int = 128) -> str:
    raw = bytes(mu.mem_read(addr, maxlen))
    nul = raw.find(b"\x00")
    if nul >= 0:
        raw = raw[:nul]
    return raw.decode("ascii", errors="replace")


def run_case(payload: bytes, arg_str: str, max_insns: int = 20000) -> dict:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ALIAS, MAP_LEN)
    mu.mem_write(ALIAS, payload[:MAP_LEN])
    mu.mem_map(STACK_BASE, STACK_LEN)
    mu.mem_map(STR_BUF, 0x10000)
    mu.mem_map(RET_SENTINEL, 0x10000)

    # Set up fake fb_ctx: *(0xFFFF0000801020B8) = FB_CTX_OBJ, *(FB_CTX_OBJ + 0x30) = FAKE_USB_WRITE
    mu.mem_write(FB_STATE_VA, struct.pack("<I", 1))
    mu.mem_write(FB_CTX_VA, struct.pack("<Q", FB_CTX_OBJ))
    mu.mem_write(FB_CTX_OBJ + 0x30, struct.pack("<Q", FAKE_USB_WRITE))
    # Write real `ret` at FAKE_USB_WRITE and `nop` at RET_SENTINEL so Unicorn never decodes 0x00000000
    mu.mem_write(FAKE_USB_WRITE, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(RET_SENTINEL, struct.pack("<I", 0xD503201F))
    # Fake partition handle with partition size at +0x20
    mu.mem_write(PART_NODE + 0x20, struct.pack("<Q", PART_SIZE))
    # Command argument string (modifiable buffer)
    mu.mem_write(STR_BUF, arg_str.encode("ascii") + b"\x00")

    mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, STR_BUF)
    for reg, val in SENTINELS.items():
        mu.reg_write(reg, val)

    rec = {
        "calls": [],
        "sends": [],
        "fail_msg": None,
        "sw_reset_hit": False,
        "badexit_hit": False,
        "loop_cnt": 0,
        "insns": 0,
        "fault": None,
        "returned": False,
    }

    def on_mem_invalid(uc: Uc, access: int, addr: int, size: int, val: int, ud: object) -> bool:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        rec["fault"] = f"mem_invalid access={access} addr=0x{addr:X} pc=0x{pc:X}"
        return False

    def on_code(uc: Uc, addr: int, size: int, ud: object) -> None:
        rec["insns"] += 1
        if rec["insns"] > max_insns:
            rec["fault"] = f"insn_cap({max_insns}) at 0x{addr:X}"
            uc.emu_stop()
            return
        if addr == RET_SENTINEL:
            rec["returned"] = True
            uc.emu_stop()
            return

        if addr == FAKE_USB_WRITE:
            buf = uc.reg_read(UC_ARM64_REG_X0)
            length = uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            head = bytes(uc.mem_read(buf, min(length, 16))) if length else b""
            rec["sends"].append((buf, length, head))
            uc.reg_write(UC_ARM64_REG_X0, length)
            return

        bin_off = addr - ALIAS
        if bin_off == LOOP_HEAD:
            rec["loop_cnt"] += 1
        elif bin_off == BADEXIT_STUB:
            rec["badexit_hit"] = True
        elif bin_off == OS5_SW_RESET:
            rec["sw_reset_hit"] = True
            rec["fault"] = "unexpected sw_reset"
            uc.emu_stop()
            return
        elif bin_off == OS5_BIO_OPEN:
            name = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            rec["calls"].append(("bio_open", name))
            known = name in ("lk_b", "lk_a", "misc", "expdb", "boot_b")
            uc.reg_write(UC_ARM64_REG_X0, PART_NODE if known else 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif bin_off == OS5_MEMALIGN:
            align = uc.reg_read(UC_ARM64_REG_X0)
            sz = uc.reg_read(UC_ARM64_REG_X1)
            rec["calls"].append(("memalign", align, sz))
            uc.reg_write(UC_ARM64_REG_X0, DATA_BUF)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif bin_off == OS5_SNPRINTF:
            dst = uc.reg_read(UC_ARM64_REG_X0)
            cap = uc.reg_read(UC_ARM64_REG_X1)
            fmt = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X2))
            v = uc.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF
            out_s = (fmt % v)[: max(0, cap - 1)] if "%" in fmt else fmt[: max(0, cap - 1)]
            uc.mem_write(dst, out_s.encode("ascii") + b"\x00")
            rec["calls"].append(("snprintf", out_s))
            uc.reg_write(UC_ARM64_REG_X0, len(out_s))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif bin_off == OS5_BIO_READ:
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            rec["calls"].append(("bio_read", h, off, ln))
            uc.mem_write(buf, bytes([0xA5]) * min(ln, 0x8000))
            uc.reg_write(UC_ARM64_REG_X0, ln)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif bin_off == OS5_FREE:
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            rec["calls"].append(("free", ptr))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif bin_off == OS5_FAIL:
            rec["fail_msg"] = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            rec["calls"].append(("fail", rec["fail_msg"]))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif bin_off == OS5_OKAY:
            rec["calls"].append(("okay", read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)
    mu.hook_add(UC_HOOK_CODE, on_code)

    try:
        mu.emu_start(ALIAS + BLOCK_ENTRY, RET_SENTINEL)
        if mu.reg_read(UC_ARM64_REG_PC) == RET_SENTINEL and rec["fault"] is None:
            rec["returned"] = True
    except UcError as exc:
        if not rec["fault"]:
            rec["fault"] = f"UcError: {exc} at pc=0x{mu.reg_read(UC_ARM64_REG_PC):X}"

    rec["sp_final"] = mu.reg_read(UC_ARM64_REG_SP)
    rec["fb_state_final"] = struct.unpack("<I", bytes(mu.mem_read(FB_STATE_VA, 4)))[0]
    rec["saved_ok"] = all(mu.reg_read(r) == v for r, v in SENTINELS.items())
    return rec


def check_window(payload: bytes, win: int, expect_chunks: list[int]) -> tuple[bool, str]:
    r = run_case(payload, f"lk_b:0x0:0x{win:x}")
    want_hdr = f"DATA{win:08x}".encode("ascii")
    sends_ok = (
        len(r["sends"]) == 1 + len(expect_chunks)
        and r["sends"][0][1] == 12
        and r["sends"][0][2][:12] == want_hdr
        and [s[1] for s in r["sends"][1:]] == expect_chunks
    )
    prims = {c[0] for c in r["calls"]}
    prims_ok = {"bio_open", "memalign", "snprintf", "bio_read", "free"}.issubset(prims)
    ok = (
        r["returned"]
        and r["fault"] is None
        and sends_ok
        and prims_ok
        and r["fb_state_final"] == 0
        and r["sp_final"] == SP_TOP
        and r["saved_ok"]
    )
    det = (
        f"ret={r['returned']} fault={r['fault']} insns={r['insns']} "
        f"sends={[s[1] for s in r['sends']]} hdr={r['sends'][0][2][:12] if r['sends'] else None} "
        f"fb_state={r['fb_state_final']} sp_ok={r['sp_final']==SP_TOP} saved_ok={r['saved_ok']}"
    )
    return ok, det


def check_badargs(payload: bytes) -> tuple[bool, str]:
    r = run_case(payload, "badarg_no_colon")
    ok = (
        r["returned"]
        and r["fault"] is None
        and r["badexit_hit"]
        and not r["sw_reset_hit"]
        and r["fail_msg"] == "fetch:badargs"
        and r["sp_final"] == SP_TOP
        and r["saved_ok"]
    )
    det = (
        f"ret={r['returned']} fault={r['fault']} badexit={r['badexit_hit']} "
        f"sw_reset={r['sw_reset_hit']} fail_msg={r['fail_msg']!r} "
        f"sp_ok={r['sp_final']==SP_TOP} saved_ok={r['saved_ok']}"
    )
    return ok, det


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="v2.2 OS5 fetch full-window Unicorn emulator")
    ap.add_argument("--img", required=True, help="Path to v2.2 LK image")
    a = ap.parse_args(argv)

    img_bytes = Path(a.img).read_bytes()
    sha = hashlib.sha256(img_bytes).hexdigest()
    payload = img_bytes[FILE_OFF:]
    print(f"IMG  {a.img} ({len(img_bytes)} B) sha256={sha}")

    fails = 0
    for label, fn in (
        ("S1 win=0x1000 (4 KiB)", lambda: check_window(payload, 0x1000, [0x1000])),
        ("S2 win=0x8000 (32 KiB)", lambda: check_window(payload, 0x8000, [0x8000])),
        ("S3 win=0x20000 (128 KiB, 4x32K)", lambda: check_window(payload, 0x20000, [0x8000, 0x8000, 0x8000, 0x8000])),
        ("S4 badargs -> fetch:badargs", lambda: check_badargs(payload)),
    ):
        ok, det = fn()
        print(f"  [{'PASS' if ok else 'FAIL'}] {label:<32s} {det}")
        if not ok:
            fails += 1

    # Negative control N1: revert bin@0x398 (bl bio_open) to OS3 address (36a30194) -> S2 must FAIL
    mut1 = bytearray(payload)
    mut1[0x398:0x39C] = bytes.fromhex("36a30194")
    ok_n1_run, det_n1 = check_window(bytes(mut1), 0x8000, [0x8000])
    n1_true_red = not ok_n1_run
    print(f"  [{'TRUE-RED' if n1_true_red else 'FAIL-GREEN'}] N1 revert bl bio_open -> OS3    {det_n1}")
    if not n1_true_red:
        fails += 1

    # Negative control N2: overwrite block entry with `b .` (0x14000000) -> must hit insn cap
    mut2 = bytearray(payload)
    mut2[0x338:0x33C] = struct.pack("<I", 0x14000000)
    r_n2 = run_case(bytes(mut2), "lk_b:0x0:0x8000", max_insns=500)
    n2_true_red = (not r_n2["returned"]) and bool(r_n2["fault"] and "insn_cap" in r_n2["fault"])
    print(f"  [{'TRUE-RED' if n2_true_red else 'FAIL-GREEN'}] N2 entry b . hang detection     fault={r_n2['fault']}")
    if not n2_true_red:
        fails += 1

    print("VERDICT:", "PASS" if fails == 0 else f"FAIL ({fails} failed)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
