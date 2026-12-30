#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_v23.py -- Exhaustive Unicorn emulator on real z8-int-v23.img bytes.

Tests:
  Smart forced-FB gate (11 branches starting from bin@0xE044):
    G1   boot_mode == 0x63                  -> notify_enter_fastboot (0x5840), 0 bio_open
    G2   Vol-Down pressed (key_pressed 6=1) -> notify_enter_fastboot (0x5840)
    G3   boot_reason == 4 (WDT/AEE)         -> notify_enter_fastboot (0x5840)
    G4   POLICY bad CRC / zeroed            -> fail-closed -> 0x5840
    G5   POLICY valid, default (no ticket)  -> 0x5840
    G6   POLICY boot_ticket=1               -> tears ticket to 0 w/ valid CRC -> 0xE050;
                                               second boot w/ same flash -> 0x5840!
    G7   POLICY boot_ticket=1, bio_write=0  -> fail-closed -> 0x5840
    G8   AUTO_BOOT + misc successful_boot=1 -> 0xE050
    G9   AUTO_BOOT + misc tries=3 (succ=0)  -> 0xE050
    G10  AUTO_BOOT + misc tries=1 (succ=0)  -> caught early -> 0x5840
    G11  AUTO_BOOT + misc bad CRC           -> fail-closed -> 0x5840
  Power-key interceptor:
    P1   both action-table ptrs (0x89350/0x89368) -> 0x22C4; pwr_seq 0->1->2; x19..x28 intact
  Unified mtk_halt WDT trampoline:
    H1   enter mtk_halt (daif.I=0) -> hits T2 (0x1364) -> WDT(45,PET,arm1) -> x24==0xB4000
    H2   enter mtk_halt (daif.I=1) -> ALSO hits T2 (universal merge 0x1F47C)
  Negative controls (in-memory mutation of real bytes, must turn TRUE-RED):
    N1   nop POLICY CRC branch -> G4 must fail
    N2   restore pwrkey_ptr_1 to 0x7F04 -> P1 must fail
    N3   restore halt_entry_hook (0x1F47C) to stock adrp -> H1 must fail
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_MODE_ARM, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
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
)

from core.policy import FLAG_AUTO_BOOT, FLAG_SLOT_EXEC, decode_policy, encode_policy

ALIAS = 0xFFFF000080000000
FILE_OFF = 0x200
MAP_LEN = 0x2B0000
STACK_VA = 0x1800000
STACK_LEN = 0x40000
SP_TOP = STACK_VA + 0x3F000
RET_VA = 0x1FF000

BIN_NOTIFY_FB = 0x05840
BIN_NOTIFY_LINUX = 0x0E050
BIN_KEY_PRESSED = 0x23D4C
BIN_GET_BOOT_REASON = 0x02A50
BIN_BIO_OPEN = 0x6A48C
BIN_BIO_READ = 0x6A518
BIN_BIO_WRITE = 0x6A588
BIN_BIO_CLOSE = 0x6A41C
BIN_DPRINTF = 0x6C98C
BIN_WDT_SETLEN = 0x3E0A8
BIN_WDT_PET = 0x3E090
BIN_WDT_ARM = 0x3E048

VA_PWR_SEQ = ALIAS + 0x102674
VA_BOOT_REASON = ALIAS + 0x10203C
VA_RC_READY = ALIAS + 0x124168
VA_RC_WDT_STATUS = ALIAS + 0x12416C
VA_RC_EXP_TYPE = ALIAS + 0x124174


def make_misc_block(slot_a_b0: int, slot_b_b0: int, corrupt_crc: bool = False) -> bytes:
    head = bytearray(28)
    head[0:4] = b"_a\x00\x00"
    struct.pack_into("<I", head, 4, 0x42414342)  # "BCAB"
    head[8] = 1
    head[9] = 2
    head[0x0C] = slot_a_b0 & 0xFF
    head[0x0E] = slot_b_b0 & 0xFF
    crc = zlib.crc32(bytes(head)) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 1
    return bytes(head) + struct.pack("<I", crc)


def read_cstr(mu: Uc, addr: int, maxlen: int = 64) -> str:
    raw = bytes(mu.mem_read(addr, maxlen))
    nul = raw.find(b"\x00")
    return (raw[:nul] if nul >= 0 else raw).decode("ascii", errors="replace")


def sim_smart_gate(
    payload: bytes,
    boot_mode: int = 0,
    vol_down: int = 0,
    boot_reason: int = 0,
    rc_ready: int = 1,
    rc_wdt_status: int = 0,
    rc_exp_type: int = 0,
    policy_bytes: bytes = b"\x00" * 32,
    misc_bytes: bytes = b"\x00" * 32,
    allow_write: bool = True,
) -> dict:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ALIAS, MAP_LEN)
    mu.mem_write(ALIAS, payload[:MAP_LEN])
    mu.mem_map(STACK_VA, STACK_LEN)
    mu.mem_map(RET_VA, 0x10000)

    mu.mem_write(VA_BOOT_REASON, struct.pack("<I", boot_reason))
    mu.mem_write(VA_RC_READY, struct.pack("<B", rc_ready))
    mu.mem_write(VA_RC_WDT_STATUS, struct.pack("<I", rc_wdt_status))
    mu.mem_write(VA_RC_EXP_TYPE, struct.pack("<I", rc_exp_type))
    mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(UC_ARM64_REG_LR, RET_VA)
    mu.reg_write(UC_ARM64_REG_X8, boot_mode)
    mu.reg_write(UC_ARM64_REG_X19, 0x12345678)
    mu.reg_write(UC_ARM64_REG_X20, 0x22345678)
    mu.reg_write(UC_ARM64_REG_X21, 0x32345678)
    mu.reg_write(UC_ARM64_REG_X22, 0x42345678)

    store = {"lk_b": bytearray(policy_bytes), "misc": bytearray(misc_bytes)}
    handles = {0x1001: "lk_b", 0x1002: "misc"}
    rec = {"dest": None, "bio_opens": [], "policy_written": None, "insns": 0, "fault": None}

    def on_mem(uc: Uc, acc: int, addr: int, sz: int, val: int, ud: object) -> bool:
        rec["fault"] = f"mem_invalid addr=0x{addr:X} pc=0x{uc.reg_read(UC_ARM64_REG_PC):X}"
        return False

    def on_code(uc: Uc, addr: int, sz: int, ud: object) -> None:
        rec["insns"] += 1
        if rec["insns"] > 50000:
            rec["fault"] = f"insn_cap at 0x{addr:X}"
            uc.emu_stop()
            return
        b = addr - ALIAS
        if b == BIN_NOTIFY_FB:
            rec["dest"] = "FASTBOOT"
            uc.emu_stop()
            return
        if b == BIN_NOTIFY_LINUX:
            rec["dest"] = "LINUX"
            uc.emu_stop()
            return
        if b == BIN_KEY_PRESSED:
            kc = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            uc.reg_write(UC_ARM64_REG_X0, 1 if (kc == 6 and vol_down) else 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_BIO_OPEN:
            nm = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            rec["bio_opens"].append(nm)
            h = 0x1001 if nm in ("lk_a", "lk_b") else (0x1002 if nm == "misc" else 0)
            uc.reg_write(UC_ARM64_REG_X0, h)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_BIO_READ:
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            nm = handles.get(h)
            if nm in ("lk_a", "lk_b") and off == 0x7F0000 and ln == 32:
                uc.mem_write(buf, bytes(store["lk_b"][:32]))
                uc.reg_write(UC_ARM64_REG_X0, 32)
            elif nm == "misc" and off == 0x800 and ln == 32:
                uc.mem_write(buf, bytes(store["misc"][:32]))
                uc.reg_write(UC_ARM64_REG_X0, 32)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_BIO_WRITE:
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            nm = handles.get(h)
            if allow_write and nm in ("lk_a", "lk_b") and off == 0x7F0000 and ln == 32:
                raw = bytes(uc.mem_read(buf, 32))
                store["lk_b"][:] = raw
                rec["policy_written"] = raw
                uc.reg_write(UC_ARM64_REG_X0, 32)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_BIO_CLOSE:
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem)
    mu.hook_add(UC_HOOK_CODE, on_code)
    try:
        mu.emu_start(ALIAS + 0x0E044, RET_VA)
    except UcError as exc:
        if not rec["fault"]:
            rec["fault"] = str(exc)

    rec["sp_ok"] = mu.reg_read(UC_ARM64_REG_SP) == SP_TOP
    rec["regs_ok"] = (
        mu.reg_read(UC_ARM64_REG_X19) == 0x12345678
        and mu.reg_read(UC_ARM64_REG_X20) == 0x22345678
        and mu.reg_read(UC_ARM64_REG_X21) == 0x32345678
        and mu.reg_read(UC_ARM64_REG_X22) == 0x42345678
    )
    rec["lr_ok"] = (mu.reg_read(UC_ARM64_REG_LR) == ALIAS + 0x0E04C) if rec["dest"] == "FASTBOOT" else True
    return rec


def sim_pwrkey(payload: bytes) -> tuple[bool, str]:
    p1 = struct.unpack_from("<Q", payload, 0x89350)[0]
    p2 = struct.unpack_from("<Q", payload, 0x89368)[0]
    if p1 != ALIAS + 0x22C4 or p2 != ALIAS + 0x22C4:
        return False, f"ptrs mismatch p1=0x{p1:X} p2=0x{p2:X}"

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ALIAS, MAP_LEN)
    mu.mem_write(ALIAS, payload[:MAP_LEN])
    mu.mem_map(STACK_VA, STACK_LEN)
    mu.mem_map(RET_VA, 0x10000)
    mu.mem_write(RET_VA, struct.pack("<I", 0xD503201F))
    mu.mem_write(VA_PWR_SEQ, struct.pack("<I", 0))

    callee = [
        UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22,
        UC_ARM64_REG_X23, UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26,
        UC_ARM64_REG_X27, UC_ARM64_REG_X28,
    ]
    for i, r in enumerate(callee):
        mu.reg_write(r, 0x9000 + i)

    for want in (1, 2):
        mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
        mu.reg_write(UC_ARM64_REG_LR, RET_VA)
        mu.emu_start(p1, RET_VA)
        seq = struct.unpack("<I", bytes(mu.mem_read(VA_PWR_SEQ, 4)))[0]
        if seq != want:
            return False, f"pwr_seq got {seq}, want {want}"

    saved = all(mu.reg_read(r) == 0x9000 + i for i, r in enumerate(callee))
    return saved and mu.reg_read(UC_ARM64_REG_SP) == SP_TOP, f"ptrs=0x{p1:X} seq=0->1->2 saved_ok={saved}"


def sim_halt_entry(payload: bytes, daif_irq_masked: bool) -> tuple[bool, str]:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ALIAS, MAP_LEN)
    mu.mem_write(ALIAS, payload[:MAP_LEN])
    mu.mem_map(STACK_VA, STACK_LEN)
    mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(UC_ARM64_REG_X0, 1)  # action = 1
    mu.reg_write(UC_ARM64_REG_X1, 7)  # reason = 7

    wdt_ops: list[tuple] = []
    t2_hit = [False]
    done = [False]
    fault = [None]

    def on_code(uc: Uc, addr: int, sz: int, ud: object) -> None:
        b = addr - ALIAS
        if b == 0x01364:
            t2_hit[0] = True
        if b == 0x1F480:
            done[0] = True
            uc.emu_stop()
            return
        w = struct.unpack("<I", bytes(uc.mem_read(addr, 4)))[0]
        # Emulate mrs x8, daif (0xD53B4228) and msr daifset,#2 (0xD50342DF)
        if w == 0xD53B4228:
            uc.reg_write(UC_ARM64_REG_X8, (1 << 7) if daif_irq_masked else 0)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
            return
        if w == 0xD50342DF:
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
            return
        if b == BIN_DPRINTF:
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_WDT_SETLEN:
            wdt_ops.append(("setlen", uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_WDT_PET:
            wdt_ops.append(("pet",))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == BIN_WDT_ARM:
            wdt_ops.append(("arm", uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    mu.hook_add(UC_HOOK_CODE, on_code)
    try:
        mu.emu_start(ALIAS + 0x1F430, ALIAS + 0x1F480, count=200)
        if mu.reg_read(UC_ARM64_REG_PC) == ALIAS + 0x1F480:
            done[0] = True
    except UcError as exc:
        fault[0] = str(exc)

    x24 = mu.reg_read(UC_ARM64_REG_X24)
    x19 = mu.reg_read(UC_ARM64_REG_X19)
    x20 = mu.reg_read(UC_ARM64_REG_X20)
    ok = (
        done[0]
        and fault[0] is None
        and t2_hit[0]
        and wdt_ops == [("setlen", 45), ("pet",), ("arm", 1)]
        and x24 == ALIAS + 0xB4000
        and x19 == 7
        and x20 == 1
    )
    return ok, f"t2={t2_hit[0]} wdt={wdt_ops} x24=0x{x24:X} x19={x19} x20={x20} fault={fault[0]}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="v2.3 full-path Unicorn emulator")
    ap.add_argument("--img", required=True)
    a = ap.parse_args(argv)

    raw = Path(a.img).read_bytes()
    pay = raw[FILE_OFF : FILE_OFF + 0xD20A8]
    print(f"IMG  {a.img} ({len(raw)} B) sha256={hashlib.sha256(raw).hexdigest()}")

    fails = 0

    def chk(name: str, ok: bool, det: str) -> None:
        nonlocal fails
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<38s} {det}")
        if not ok:
            fails += 1

    # G1..G11: smart_fbgate
    r = sim_smart_gate(pay, boot_mode=0x63)
    chk("G1 boot_mode=0x63 -> FASTBOOT", r["dest"] == "FASTBOOT" and not r["bio_opens"] and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    r = sim_smart_gate(pay, boot_mode=0, vol_down=1, policy_bytes=encode_policy(FLAG_AUTO_BOOT, 0, 1))
    chk("G2 Vol-Down override -> FASTBOOT", r["dest"] == "FASTBOOT" and not r["bio_opens"] and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    # G3a: normal software reboot (boot_reason=4, exp_type=0, wdt_status=0) must NOT trap ticket!
    r = sim_smart_gate(pay, boot_mode=0, boot_reason=4, rc_ready=1, rc_wdt_status=0, rc_exp_type=0,
                       policy_bytes=encode_policy(FLAG_SLOT_EXEC, 0, 1))
    chk("G3a normal soft-reboot (br=4,0/0)->LX", r["dest"] == "LINUX" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    # G3b: real crash with br=4 + exp_type=0xA -> catch into FASTBOOT
    r = sim_smart_gate(pay, boot_mode=0, boot_reason=4, rc_ready=1, rc_wdt_status=0, rc_exp_type=0xA,
                       policy_bytes=encode_policy(FLAG_AUTO_BOOT, 0, 1))
    chk("G3b crash (br=4, exp_type=0xA) -> FB", r["dest"] == "FASTBOOT" and not r["bio_opens"] and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    # G3c: real hardware WDT crash (br=10 BR_WDT_HW) -> catch into FASTBOOT
    r = sim_smart_gate(pay, boot_mode=0, boot_reason=10, rc_ready=1, rc_wdt_status=5, rc_exp_type=0,
                       policy_bytes=encode_policy(FLAG_AUTO_BOOT, 0, 1))
    chk("G3c crash (br=10, WDT_HW) -> FB", r["dest"] == "FASTBOOT" and not r["bio_opens"] and r["sp_ok"] and r["regs_ok"], str(r["dest"]))
    # G3e: normal MTK software reboot (br=4, wdt_status=0x5 real silicon value, exp_type=0) -> LINUX
    r = sim_smart_gate(pay, boot_mode=2, boot_reason=4, rc_ready=1, rc_wdt_status=5, rc_exp_type=0,
                       policy_bytes=encode_policy(FLAG_AUTO_BOOT, 0, 1))
    chk("G3e sw-reboot(br=4,wdt=5,exp=0)->LX", r["dest"] == "LINUX" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    # G3d: BR_REBOOT_EXCEPTION (33) -> catch into FASTBOOT
    r = sim_smart_gate(pay, boot_mode=0, boot_reason=33, policy_bytes=encode_policy(FLAG_AUTO_BOOT, 0, 1))
    chk("G3d BR_REBOOT_EXCEPTION (33) -> FB", r["dest"] == "FASTBOOT" and not r["bio_opens"] and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    bad_pol = bytearray(encode_policy(FLAG_SLOT_EXEC, 0, 1))
    bad_pol[0x10] ^= 0x02
    r = sim_smart_gate(pay, policy_bytes=bytes(bad_pol))
    chk("G4 POLICY bad CRC -> fail-closed FB", r["dest"] == "FASTBOOT" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    r = sim_smart_gate(pay, policy_bytes=encode_policy(FLAG_SLOT_EXEC, 0, 0))
    chk("G5 default POLICY (no ticket) -> FB", r["dest"] == "FASTBOOT" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    r = sim_smart_gate(pay, policy_bytes=encode_policy(FLAG_SLOT_EXEC, 0, 1))
    torn = decode_policy(r["policy_written"] or b"")
    r_second = sim_smart_gate(pay, policy_bytes=r["policy_written"] or b"\x00" * 32)
    chk(
        "G6 one-shot ticket=1 -> tear & LINUX",
        r["dest"] == "LINUX" and torn["valid"] and torn["boot_ticket"] == 0 and r_second["dest"] == "FASTBOOT" and r["sp_ok"] and r["regs_ok"],
        f"1st={r['dest']} torn_ticket={torn.get('boot_ticket')} crc_ok={torn['valid']} 2nd={r_second['dest']}",
    )

    r = sim_smart_gate(pay, policy_bytes=encode_policy(FLAG_SLOT_EXEC, 0, 1), allow_write=False)
    chk("G7 ticket tear write-fail -> FB", r["dest"] == "FASTBOOT" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    pol_auto = encode_policy(FLAG_SLOT_EXEC | FLAG_AUTO_BOOT, 0, 0)
    r = sim_smart_gate(pay, policy_bytes=pol_auto, misc_bytes=make_misc_block(0x66, 0x87))  # succ=1, prio=7
    chk("G8 AUTO_BOOT + succ=1 -> LINUX", r["dest"] == "LINUX" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    r = sim_smart_gate(pay, policy_bytes=pol_auto, misc_bytes=make_misc_block(0x66, 0x37))  # tries=3, prio=7
    chk("G9 AUTO_BOOT + tries=3 -> LINUX", r["dest"] == "LINUX" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    r = sim_smart_gate(pay, policy_bytes=pol_auto, misc_bytes=make_misc_block(0x66, 0x17))  # tries=1, prio=7
    chk("G10 AUTO_BOOT + tries=1 -> catch FB", r["dest"] == "FASTBOOT" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    r = sim_smart_gate(pay, policy_bytes=pol_auto, misc_bytes=make_misc_block(0x66, 0x87, corrupt_crc=True))
    chk("G11 AUTO_BOOT + misc bad CRC -> FB", r["dest"] == "FASTBOOT" and r["sp_ok"] and r["regs_ok"], str(r["dest"]))

    # P1: pwrkey
    ok_p, det_p = sim_pwrkey(pay)
    chk("P1 pwrkey ptrs + seq 0->1->2 + regs", ok_p, det_p)

    # H1 / H2: unified mtk_halt WDT trampoline
    ok_h1, det_h1 = sim_halt_entry(pay, daif_irq_masked=False)
    chk("H1 mtk_halt (IRQ on) -> T2 WDT 45s", ok_h1, det_h1)
    ok_h2, det_h2 = sim_halt_entry(pay, daif_irq_masked=True)
    chk("H2 mtk_halt (IRQ off)-> T2 WDT 45s", ok_h2, det_h2)

    # H3: bin@0x1F558 MUST remain stock `msr daifset, #2` (0xD50342DF) so SWRST is never cancelled by T1!
    w_tail = struct.unpack_from("<I", pay, 0x1F558)[0]
    chk("H3 halt tail 0x1F558 == stock msr", w_tail == 0xD50342DF, f"word=0x{w_tail:08X}")

    # Negative controls (must turn TRUE-RED)
    # N1: nop out the POLICY CRC b.ne inside smart_fbgate -> bad CRC (with ticket=1) would leak to LINUX
    bad_pol_t1 = bytearray(encode_policy(FLAG_SLOT_EXEC, 0, 1))
    bad_pol_t1[0x1C] ^= 0xFF  # corrupt stored CRC while keeping boot_ticket=1
    mut1 = bytearray(pay)
    # Locate the first `bl crc32_fn` followed by `ldr w9,[sp,#0x4c]; cmp w0,w9; b.ne` and nop b.ne
    patched_n1 = False
    for off in range(0x7D0, 0x960, 4):
        w0 = struct.unpack_from("<I", mut1, off)[0]
        w1 = struct.unpack_from("<I", mut1, off + 4)[0]
        if w0 == 0x6B09001F and (w1 & 0xFF00001F) == 0x54000001:  # cmp w0,w9; b.ne
            struct.pack_into("<I", mut1, off + 4, 0xD503201F)
            patched_n1 = True
            break
    r_n1 = sim_smart_gate(bytes(mut1), policy_bytes=bytes(bad_pol_t1))
    chk("N1 negctl nop POLICY CRC -> TRUE-RED", patched_n1 and r_n1["dest"] != "FASTBOOT", f"leaked_to={r_n1['dest']}")

    # N2: revert pwrkey_ptr_1 -> P1 must fail
    mut2 = bytearray(pay)
    struct.pack_into("<Q", mut2, 0x89350, ALIAS + 0x7F04)
    ok_n2, det_n2 = sim_pwrkey(bytes(mut2))
    chk("N2 negctl revert pwrkey -> TRUE-RED", not ok_n2, det_n2)

    # N3: revert halt_entry_hook (0x1F47C) -> H1 must fail
    mut3 = bytearray(pay)
    struct.pack_into("<I", mut3, 0x1F47C, 0xB00004B8)  # stock adrp x24,#0xB4000
    ok_n3, det_n3 = sim_halt_entry(bytes(mut3), daif_irq_masked=False)
    chk("N3 negctl revert halt -> TRUE-RED", not ok_n3, det_n3)

    print("VERDICT:", "PASS" if fails == 0 else f"FAIL ({fails} failed)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
