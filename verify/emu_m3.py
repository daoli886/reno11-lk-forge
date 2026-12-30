#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_m3.py -- Full Unicorn execution test suite for M3 two-zone platform.

Tests real assembled ARM64 bytes for:
  T1  policy.py & slotfmt.py positive + negative controls
  T2  slotwrite positive control + host/runtime mirror-protection fence negative control
  T3  slotrun fail-closed negative controls (POLICY off / bad POLICY CRC / bad SLTX body CRC)
  T4  slotrun end-to-end hot-swap (Module A -> Module B) with real TTBR1 PTE flip & restore
  T5  fbui_min PIC slot module full rendering in Unicorn (1080x2388, stride=4352) + PNG preview

Exit code: 0 iff all tests + negative controls pass.
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
)

from core.m3_payloads import (
    build_fbui_min_module,
    build_info_module,
    build_slotrun_payload,
    build_slotwrite_payload,
    load_syms_from_profile,
)
from core.policy import FLAG_SLOT_EXEC, POLICY_DEFAULT_OFF, encode_policy, selftest as policy_selftest
from core.slotfmt import SLTX_DEFAULT_OFF, pack_slot_module, selftest as slotfmt_selftest

ALIAS = 0xFFFF000080000000
PA_ALIAS = 0xFFFF000000000000

# Synthetic memory map mirroring Z8 OS5 LK layout
LK_VA = ALIAS
LK_LEN = 0x2B0000            # 0x80000000..0x802B0000 (code + BSS + gd + ptables)
DL_VA = ALIAS + 0x600000     # 0x80600000..0x80A00000 (4 MiB: 0x80600000 payload + 0x80800000 exec block)
DL_LEN = 0x400000
DL_BASE_ADDR = ALIAS + 0x656010
EXEC_BLOCK_VA = ALIAS + 0x800000

STACK_VA = 0x1800000
STACK_LEN = 0x40000
SP_TOP = STACK_VA + 0x3F000
HEAP_VA = 0x1900000
HEAP_LEN = 0x40000
RET_VA = 0x1FF000
BIO_HANDLE = 0x1801000

# Synthetic TTBR1 tables inside LK_VA (0x800E0000 L0, 0x80235000 L1, 0x80236000 L2)
TTBR1_PA = 0x800E0000
L1_PA = 0x80235000
L2_PA = 0x80236000
# VA 0xFFFF000080800000 -> L0[0] -> L1[2] -> L2[4] (4 * 2MiB = 0x800000)
EXEC_PTE_VA = PA_ALIAS + L2_PA + 4 * 8
ORIG_EXEC_PTE = 0x0060000080800709
WANT_ROX_PTE = (ORIG_EXEC_PTE & 0xFF9FFFFFFFFFFFFF) | 0x80

# Framebuffer for T5 (1080x2388, stride=4352 => ~10.4 MiB)
FB_W, FB_H = 1080, 2388
FB_STRIDE = ((FB_W + 31) & ~31) * 4
FB_VA = 0x20000000
FB_MAP_LEN = ((FB_STRIDE * FB_H) + 0xFFFF) & ~0xFFFF
GD_OBJ_VA = 0x1802000

# System-register instructions we emulate cleanly in Unicorn (mrs ttbr1/tcr, dc/ic/tlbi)
INSN_MRS_TTBR1_X1 = 0xD5382021
INSN_MRS_TCR_X2 = 0xD5382042
SYS_NOP_PREFIXES = (0xD50B7E20, 0xD508871F, 0xD508711F)  # dc civac, tlbi vmalle1, ic ialluis


def read_cstr(mu: Uc, addr: int, maxlen: int = 128) -> str:
    raw = bytes(mu.mem_read(addr, maxlen))
    nul = raw.find(b"\x00")
    return (raw[:nul] if nul >= 0 else raw).decode("ascii", errors="replace")


def run_stg1_payload(
    syms: dict[str, int],
    payload: bytes,
    flash_store: dict[int, bytes],
    enable_fb: bool = False,
    max_insns: int = 200000,
) -> dict:
    assert payload[:8] == b"STG1RUN\x00"
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(LK_VA, LK_LEN)
    mu.mem_map(DL_VA, DL_LEN)
    mu.mem_map(STACK_VA, STACK_LEN)
    mu.mem_map(HEAP_VA, HEAP_LEN)
    mu.mem_map(RET_VA, 0x10000)
    if enable_fb:
        mu.mem_map(FB_VA, FB_MAP_LEN)

    # Populate dl_base / dl_max
    mu.mem_write(syms["dl_base"], struct.pack("<Q", DL_BASE_ADDR))
    mu.mem_write(syms["dl_max"], struct.pack("<I", 0x08000000))  # 128 MiB

    # Populate synthetic TTBR1 page tables covering EXEC_BLOCK_VA (L0[0]->L1[2]->L2[4])
    mu.mem_write(PA_ALIAS + TTBR1_PA + 0 * 8, struct.pack("<Q", L1_PA | 0x3))
    mu.mem_write(PA_ALIAS + L1_PA + 2 * 8, struct.pack("<Q", L2_PA | 0x3))
    mu.mem_write(EXEC_PTE_VA, struct.pack("<Q", ORIG_EXEC_PTE))

    # Populate display gd / fb_base if requested
    if enable_fb:
        mu.mem_write(syms["gd_ptr"], struct.pack("<Q", GD_OBJ_VA))
        mu.mem_write(syms["fbbase_ptr"], struct.pack("<Q", FB_VA))
        mu.mem_write(GD_OBJ_VA + 0x00, struct.pack("<Q", FB_VA))
        mu.mem_write(GD_OBJ_VA + 0x10, struct.pack("<III", 4, FB_W, FB_H))

    # Load STG1RUN payload at DL_BASE_ADDR
    mu.mem_write(DL_BASE_ADDR, payload)
    mu.mem_write(RET_VA, struct.pack("<I", 0xD503201F))  # nop

    # Write `ret` at every stubbed OS5 primitive VA so Unicorn never decodes 0x0
    stub_addrs = {
        syms["bio_open_label"]: "bio_open",
        syms["bio_read"]: "bio_read",
        syms["bio_write"]: "bio_write",
        syms["bio_close"]: "bio_close",
        syms["memalign"]: "memalign",
        syms["free"]: "free",
        syms["info"]: "info",
        syms["disp_update"]: "disp_update",
    }
    for addr in stub_addrs:
        mu.mem_write(addr, struct.pack("<I", 0xD65F03C0))

    mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(UC_ARM64_REG_LR, RET_VA)
    sentinels = {
        UC_ARM64_REG_X19: 0xAA0019,
        UC_ARM64_REG_X20: 0xAA0020,
        UC_ARM64_REG_X21: 0xAA0021,
        UC_ARM64_REG_X22: 0xAA0022,
        UC_ARM64_REG_X23: 0xAA0023,
        UC_ARM64_REG_X24: 0xAA0024,
    }
    for r, v in sentinels.items():
        mu.reg_write(r, v)

    heap_ptr = [HEAP_VA]
    rec = {
        "infos": [],
        "writes": [],
        "disp_updates": [],
        "pte_during_exec": None,
        "exec_entered": False,
        "insns": 0,
        "fault": None,
        "returned": False,
        "fb_bytes": None,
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
        if addr == RET_VA:
            rec["returned"] = True
            uc.emu_stop()
            return

        if addr == EXEC_BLOCK_VA:
            rec["exec_entered"] = True
            rec["pte_during_exec"] = struct.unpack("<Q", bytes(uc.mem_read(EXEC_PTE_VA, 8)))[0]

        # Intercept privileged system instructions that Unicorn EL0/EL1 mode rejects
        w = struct.unpack("<I", bytes(uc.mem_read(addr, 4)))[0]
        if w == INSN_MRS_TTBR1_X1:
            uc.reg_write(UC_ARM64_REG_X1, TTBR1_PA)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
            return
        if w == INSN_MRS_TCR_X2:
            uc.reg_write(UC_ARM64_REG_X2, 0x00000002B5103590)  # real Z8 TCR_EL1 (T1SZ=16)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
            return
        if (w & 0xFFFFFFE0) == 0xD50B7E20 or w in (0xD508871F, 0xD508711F):
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
            return

        kind = stub_addrs.get(addr)
        if not kind:
            return
        if kind == "info":
            rec["infos"].append(read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0)))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif kind == "bio_open":
            name = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            uc.reg_write(UC_ARM64_REG_X0, BIO_HANDLE if name in ("lk_a", "lk_b") else 0)
        elif kind == "bio_write":
            _h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            raw = bytes(uc.mem_read(buf, ln))
            flash_store[off] = raw
            rec["writes"].append((off, ln))
            uc.reg_write(UC_ARM64_REG_X0, ln)
        elif kind == "bio_read":
            _h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            # Find containing slice in flash_store
            data = b"\x00" * ln
            for k, v in flash_store.items():
                if k <= off and off + ln <= k + len(v):
                    rel = off - k
                    data = v[rel : rel + ln]
                    break
            uc.mem_write(buf, data)
            uc.reg_write(UC_ARM64_REG_X0, ln)
        elif kind == "bio_close":
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif kind == "memalign":
            align = max(16, uc.reg_read(UC_ARM64_REG_X0))
            sz = uc.reg_read(UC_ARM64_REG_X1)
            cur = (heap_ptr[0] + align - 1) & ~(align - 1)
            heap_ptr[0] = cur + sz
            uc.reg_write(UC_ARM64_REG_X0, cur)
        elif kind == "free":
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif kind == "disp_update":
            rec["disp_updates"].append((
                uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF,
            ))
            uc.reg_write(UC_ARM64_REG_X0, 0)

    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)
    mu.hook_add(UC_HOOK_CODE, on_code)

    try:
        mu.emu_start(DL_BASE_ADDR + 8, RET_VA)
        if mu.reg_read(UC_ARM64_REG_PC) == RET_VA and rec["fault"] is None:
            rec["returned"] = True
    except UcError as exc:
        if not rec["fault"]:
            rec["fault"] = f"UcError: {exc} at pc=0x{mu.reg_read(UC_ARM64_REG_PC):X}"

    rec["sp_ok"] = mu.reg_read(UC_ARM64_REG_SP) == SP_TOP
    rec["saved_ok"] = all(mu.reg_read(r) == v for r, v in sentinels.items())
    rec["pte_final"] = struct.unpack("<Q", bytes(mu.mem_read(EXEC_PTE_VA, 8)))[0]
    if enable_fb and rec["returned"]:
        rec["fb_bytes"] = bytes(mu.mem_read(FB_VA, FB_STRIDE * FB_H))
    return rec


def save_fb_preview(fb_bytes: bytes, out_png: Path) -> None:
    from PIL import Image

    # Convert BGRA/ARGB 0xAARRGGBB little-endian (bytes: B, G, R, A) to RGB
    img = Image.frombuffer("RGBX", (FB_STRIDE // 4, FB_H), fb_bytes, "raw", "BGRX", 0, 1)
    img = img.crop((0, 0, FB_W, FB_H)).convert("RGB")
    img.thumbnail((360, 800))
    img.save(out_png)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="M3 two-zone platform Unicorn test suite")
    ap.add_argument("--profile", default="profiles/z8-v24-public.toml")
    ap.add_argument("--preview-png", default=None, help="Optional path to save T5 fbui_min preview PNG")
    a = ap.parse_args(argv)

    syms = load_syms_from_profile(ROOT / a.profile)
    fails = 0

    def chk(name: str, ok: bool, detail: str) -> None:
        nonlocal fails
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<36s} {detail}")
        if not ok:
            fails += 1

    # T1: pure Python format tests
    policy_selftest()
    slotfmt_selftest()
    chk("T1 policy & slotfmt selftests", True, "encode/decode + CRC/magic negctls OK")

    # T2a: slotwrite positive control
    flash: dict[int, bytes] = {}
    pol_on = encode_policy(flags=FLAG_SLOT_EXEC, active_slot=0)
    pl_wr = build_slotwrite_payload(syms, POLICY_DEFAULT_OFF, pol_on)
    r = run_stg1_payload(syms, pl_wr, flash)
    chk(
        "T2a slotwrite POLICY -> 0x7F0000",
        r["returned"] and r["infos"] == ["M3WR:OK"] and flash.get(POLICY_DEFAULT_OFF) == pol_on and r["sp_ok"] and r["saved_ok"],
        f"infos={r['infos']} writes={r['writes']} insns={r['insns']}",
    )

    # T2b: slotwrite host fence negative control (attempt write to mirror 0x1000)
    host_blocked = False
    try:
        build_slotwrite_payload(syms, 0x1000, b"\xAA" * 16)
    except ValueError:
        host_blocked = True
    chk("T2b negctl host fence (<0x300000)", host_blocked, "ValueError raised as expected")

    # T3: slotrun fail-closed negative controls (3 independent cases)
    pl_run = build_slotrun_payload(syms)
    pkg_a = pack_slot_module(build_info_module("M3:MOD-A ALIVE"))

    # T3a: POLICY flags=0
    f_off = {POLICY_DEFAULT_OFF: encode_policy(flags=0), SLTX_DEFAULT_OFF: pkg_a}
    r_off = run_stg1_payload(syms, pl_run, f_off)
    chk(
        "T3a negctl POLICY flags=0",
        r_off["returned"] and r_off["infos"] == ["PLCY:DENY"] and not r_off["exec_entered"],
        f"infos={r_off['infos']} exec={r_off['exec_entered']}",
    )

    # T3b: POLICY bad CRC (1-bit flip)
    bad_pol = bytearray(pol_on)
    bad_pol[8] ^= 0x02
    f_badp = {POLICY_DEFAULT_OFF: bytes(bad_pol), SLTX_DEFAULT_OFF: pkg_a}
    r_badp = run_stg1_payload(syms, pl_run, f_badp)
    chk(
        "T3b negctl POLICY bad CRC",
        r_badp["returned"] and r_badp["infos"] == ["PLCY:DENY"] and not r_badp["exec_entered"],
        f"infos={r_badp['infos']} exec={r_badp['exec_entered']}",
    )

    # T3c: SLTX bad body CRC (1-bit flip)
    bad_pkg = bytearray(pkg_a)
    bad_pkg[32] ^= 0x01
    f_badc = {POLICY_DEFAULT_OFF: pol_on, SLTX_DEFAULT_OFF: bytes(bad_pkg)}
    r_badc = run_stg1_payload(syms, pl_run, f_badc)
    chk(
        "T3c negctl SLTX bad body CRC",
        r_badc["returned"] and r_badc["infos"] == ["SLTX:BADCRC"] and not r_badc["exec_entered"],
        f"infos={r_badc['infos']} exec={r_badc['exec_entered']}",
    )

    # T4: End-to-end hot-swap (Module A -> Module B) via slotwrite + identical slotrun
    r_wr_a = run_stg1_payload(syms, build_slotwrite_payload(syms, SLTX_DEFAULT_OFF, pkg_a), flash)
    r_run_a = run_stg1_payload(syms, pl_run, flash)
    ok_a = (
        r_wr_a["infos"] == ["M3WR:OK"]
        and r_run_a["returned"]
        and r_run_a["exec_entered"]
        and r_run_a["infos"] == ["M3:MOD-A ALIVE", "SLTX:DONE"]
        and r_run_a["pte_during_exec"] == WANT_ROX_PTE
        and r_run_a["pte_final"] == ORIG_EXEC_PTE
        and r_run_a["sp_ok"]
        and r_run_a["saved_ok"]
    )
    chk(
        "T4a slotrun Module A + PTE flip/rest",
        ok_a,
        f"infos={r_run_a['infos']} pte_exec=0x{r_run_a['pte_during_exec'] or 0:X} pte_end=0x{r_run_a['pte_final']:X}",
    )

    pkg_b = pack_slot_module(build_info_module("M3:MOD-B UPDATED"))
    r_wr_b = run_stg1_payload(syms, build_slotwrite_payload(syms, SLTX_DEFAULT_OFF, pkg_b), flash)
    r_run_b = run_stg1_payload(syms, pl_run, flash)
    ok_b = (
        r_wr_b["infos"] == ["M3WR:OK"]
        and r_run_b["returned"]
        and r_run_b["infos"] == ["M3:MOD-B UPDATED", "SLTX:DONE"]
        and r_run_b["pte_final"] == ORIG_EXEC_PTE
    )
    chk("T4b hot-swap -> Module B (0 mirror)", ok_b, f"infos={r_run_b['infos']}")

    # T5: fbui_min slot module full rendering (requires ~15M insns for 1080x2388 fill)
    fbui_body = build_fbui_min_module()
    pkg_fb = pack_slot_module(fbui_body)
    flash_fb = {POLICY_DEFAULT_OFF: pol_on, SLTX_DEFAULT_OFF: pkg_fb}
    r_fb = run_stg1_payload(syms, pl_run, flash_fb, enable_fb=True, max_insns=25_000_000)
    nonzero_px = 0
    if r_fb["fb_bytes"]:
        # Count distinct non-background pixels (text + banner)
        bg = struct.pack("<I", 0xFF101828)
        raw = r_fb["fb_bytes"]
        # Sample every 4th pixel for speed
        nonzero_px = sum(1 for i in range(0, len(raw), 16) if raw[i : i + 4] != bg and raw[i : i + 4] != b"\x00\x00\x00\x00")
    ok_fb = (
        r_fb["returned"]
        and r_fb["fault"] is None
        and r_fb["infos"] == ["FBUI:DRAWN", "SLTX:DONE"]
        and r_fb["disp_updates"] == [(0, 0, FB_W, FB_H)]
        and r_fb["pte_final"] == ORIG_EXEC_PTE
        and nonzero_px > 5000
    )
    chk(
        "T5 fbui_min slot module render",
        ok_fb,
        f"body={len(fbui_body)}B infos={r_fb['infos']} upd={r_fb['disp_updates']} fg_sample={nonzero_px} insns={r_fb['insns']}",
    )
    if ok_fb and a.preview_png and r_fb["fb_bytes"]:
        save_fb_preview(r_fb["fb_bytes"], Path(a.preview_png))
        print(f"  [INFO] preview PNG saved -> {a.preview_png}")

    print("VERDICT:", "PASS" if fails == 0 else f"FAIL ({fails} failed)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
