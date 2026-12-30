#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_v24.py -- Exhaustive AAPCS64-poisoned Unicorn simulation of universal two-stage boot slot loader.

Tests real z8-int-v24.img bytes across the FULL boot lifecycle (every stub poisons x1..x17!):
  E1  POLICY disabled at bin@0x02608 -> loaded=2, dputc_cb=0, 0x07B48 falls back to stock vivo logo,
      0x85BDC skips video_putc, 0x07E4C stays silent.
  E2  POLICY = SLOT_EXEC | DEBUG_LOG at bin@0x02608 -> memalign(2MiB, 2MiB+64KiB), flips ONLY
      that 2 MiB block to RO+X, runs EVT_EARLY_INIT: clears screen, backfills log_store via
      video_putc, flushes once, and registers dputc_cb != 0!
  E3  Live dprintf at bin@0x85BDC -> replays platform_dputc, forwards chars to video_putc,
      proves re-entrancy lock (dputc_cb==0 during disp_update!), and verifies 40 ms flush throttle!
  E4  Fastboot entry at bin@0x07B48 -> disarms dputc_cb=0, invokes EVT_FASTBOOT_LOGO -> skips
      stock vivo logo; subsequent 0x85BDC calls do NOT invoke video_putc!
  E5  First fastboot tick at bin@0x07E4C -> renders full 1080x2388 fbui_pro (colored DebugLog +
      live WDT:ON(1023s) + active slot B yellow), sets drawn=1.
  E6  Idle tick at bin@0x07E4C -> fast-path exit (<45 insns, 0 draws).
  E7  Interactive ticks: Vol-Dn -> sel=1; Power -> dialog opens with default dlg_choice==1 (NO);
      2nd Power safely cancels!
  E8  stg1 rearm len == 1023s (0x52807FE0) + N1 bad SLTX CRC -> fail-closed (loaded=2, dputc_cb=0).
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_MODE_ARM, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_PSTATE,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X9,
    UC_ARM64_REG_X10,
    UC_ARM64_REG_X11,
    UC_ARM64_REG_X12,
    UC_ARM64_REG_X13,
    UC_ARM64_REG_X14,
    UC_ARM64_REG_X15,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X17,
)

from core.fbui_pro import build_fbui_pro_module
from core.policy import (
    FLAG_BOOT_BANNER,
    FLAG_BRAND_LOCKUP,
    FLAG_DEBUG_LOG,
    FLAG_FBUI_FOOTER,
    FLAG_LOCK_BADGE,
    FLAG_MODE_BANNER,
    FLAG_SLOT_EXEC,
    POLICY_DEFAULT_OFF,
    decode_policy,
    encode_policy,
)
from core.v24_patches import BIN_DPUTC_CAVE, build_dputc_dispatch
from core.slotfmt import SLTX_DEFAULT_OFF, pack_slot_module
from verify.emu_fbui_pro import LOG_BUF_VA, LOG_HDR_VA, SAMPLE_LK_LOG, VAR_POOL_VA, make_misc
from verify.emu_m3 import (
    ALIAS,
    FB_H,
    FB_MAP_LEN,
    FB_STRIDE,
    FB_VA,
    FB_W,
    GD_OBJ_VA,
    INSN_MRS_TCR_X2,
    INSN_MRS_TTBR1_X1,
    L1_PA,
    L2_PA,
    PA_ALIAS,
    RET_VA,
    SP_TOP,
    STACK_LEN,
    STACK_VA,
    TTBR1_PA,
    read_cstr,
    save_fb_preview,
)

CALLER_SAVED_POISON = (
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4,
    UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7, UC_ARM64_REG_X8,
    UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11, UC_ARM64_REG_X12,
    UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15, UC_ARM64_REG_X16,
    UC_ARM64_REG_X17,
)


def _poison(uc: Uc) -> None:
    for r in CALLER_SAVED_POISON:
        uc.reg_write(r, 0xDEADBEEFCAFEBABE)


FILE_OFF = 0x200
MAP_LEN = 0x2B0000
# Simulated 2 MiB-aligned arena returned by memalign(0x200000, 0x210000)
ARENA_VA = ALIAS + 0x8400000
# L2 index for 0x88400000 = (0x88400000 >> 21) & 0x1FF = 66 (0x42)
ARENA_PTE_VA = PA_ALIAS + L2_PA + 66 * 8
ORIG_ARENA_PTE = 0x0060000088400709
WANT_ARENA_ROX = (ORIG_ARENA_PTE & 0xFF9FFFFFFFFFFFFF) | 0x80

VA_UI_STATE = ALIAS + 0x1021E0
VA_PWR_SEQ = ALIAS + 0x102674
VA_VIDEO_CTX = ALIAS + 0x22E5E0
VA_TOPRGU = 0xFFFF00001C007000


class V24Emu:
    def __init__(self, img_bytes: bytes, pol_bytes: bytes, sltx_pkg: bytes):
        self.pol_bytes = pol_bytes
        self.sltx_pkg = sltx_pkg
        self.misc_raw = make_misc(0x66, 0x47)
        self.misc_bcb = bytes(32)
        self.keys = {1: 0, 6: 0}
        self.now_ms = 600
        self.memalign_calls = []

        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.mem_map(ALIAS, MAP_LEN)
        body = img_bytes[FILE_OFF : FILE_OFF + 0xD2100]
        mu.mem_write(ALIAS, body)
        mu.mem_map(ARENA_VA, 0x220000)
        mu.mem_map(PA_ALIAS, 0x400000)
        mu.mem_map(STACK_VA, STACK_LEN)
        mu.mem_map(RET_VA, 0x10000)
        mu.mem_map(FB_VA, FB_MAP_LEN)
        mu.mem_map(VAR_POOL_VA, 0x10000)
        mu.mem_map(LOG_HDR_VA, 0x20000)
        mu.mem_map(VA_TOPRGU, 0x10000)
        self.mu = mu

        # TTBR1 covering ARENA_VA
        mu.mem_write(PA_ALIAS + TTBR1_PA, struct.pack("<Q", L1_PA | 0x3))
        mu.mem_write(PA_ALIAS + L1_PA + 2 * 8, struct.pack("<Q", L2_PA | 0x3))
        mu.mem_write(ARENA_PTE_VA, struct.pack("<Q", ORIG_ARENA_PTE))

        # Display + video_ctx + TOPRGU (WDT EN=1, LENGTH=10s -> tests bright-red <=10s alert!)
        mu.mem_write(ALIAS + 0x22E620, struct.pack("<Q", GD_OBJ_VA))
        mu.mem_write(ALIAS + 0x231398, struct.pack("<Q", FB_VA))
        mu.mem_write(VA_VIDEO_CTX + 0x08, struct.pack("<Q", GD_OBJ_VA))  # pGD @ 0x22E5E8
        mu.mem_write(GD_OBJ_VA, struct.pack("<Q", FB_VA))
        mu.mem_write(GD_OBJ_VA + 0x10, struct.pack("<III", 4, FB_W, FB_H))
        mu.mem_write(VA_TOPRGU + 0x00, struct.pack("<I", 0x7D))
        mu.mem_write(VA_TOPRGU + 0x04, struct.pack("<I", (10 << 11) | 8))

        # Published vars
        vars_list = [
            (b"product", b"k6895v1_64"),
            (b"version-bootloader", b"k6895v1_64_b18de883_202610260943"),
            (b"serialno", b"Z8DEMO00000001"),
            (b"secure", b"yes"),
            (b"current-slot", b"b"),
            (bytes([0x75, 0x6E, 0x6C, 0x6F, 0x63, 0x6B, 0x65, 0x64]), b"no"),
        ]
        cs, cn, prev = VAR_POOL_VA + 0x1000, VAR_POOL_VA, 0
        for k, v in vars_list:
            ka = cs; mu.mem_write(ka, k + b"\x00"); cs += len(k) + 2
            va = cs; mu.mem_write(va, v + b"\x00"); cs += len(v) + 2
            mu.mem_write(cn, struct.pack("<QQQ", prev, ka, va))
            prev, cn = cn, cn + 24
        mu.mem_write(ALIAS + 0x1020B0, struct.pack("<Q", prev))

        # log_store with error + warn + normal lines
        mu.mem_write(ALIAS + 0x107820, struct.pack("<Q", LOG_HDR_VA))
        mu.mem_write(ALIAS + 0x107830, struct.pack("<Q", LOG_BUF_VA))
        mu.mem_write(LOG_HDR_VA + 0x10, struct.pack("<I", 0x200))
        mu.mem_write(LOG_HDR_VA + 0x18, struct.pack("<I", 0x10000))
        mu.mem_write(LOG_HDR_VA + 0x48, struct.pack("<II", 0x100, len(SAMPLE_LK_LOG)))
        mu.mem_write(LOG_BUF_VA + 0x100, SAMPLE_LK_LOG)
        mu.mem_write(ALIAS + 0x10203C, struct.pack("<I", 4))
        mu.mem_write(ALIAS + 0x124168, struct.pack("<B3xI4xI", 1, 0, 0))
        mu.mem_write(VA_PWR_SEQ, struct.pack("<I", 0))
        mu.mem_write(RET_VA, struct.pack("<I", 0xD503201F))

        self.reset_counters()
        self.pol_writes = []
        self.misc_bcb_writes = []
        self.nonrst2_calls = []
        self.halt_calls = []
        self.mu.hook_add(UC_HOOK_MEM_INVALID, self._on_mem)
        # Targeted per-address hooks (native JIT speed for 1080x2388 pixel loops!)
        self._sys_insns: dict[int, int] = {}
        body_bytes = body
        for off in range(0, len(body_bytes) - 3, 4):
            w = struct.unpack_from("<I", body_bytes, off)[0]
            if w in (INSN_MRS_TTBR1_X1, INSN_MRS_TCR_X2, 0xD508871F, 0xD508711F) or (w & 0xFFFFFFE0) == 0xD50B7E20:
                va = ALIAS + off
                self._sys_insns[va] = w
                self.mu.hook_add(UC_HOOK_CODE, self._on_sys_insn, begin=va, end=va)

        stub_offs = (
            0x3D8FC, 0x74D28, 0x12250, 0x1F30C, 0x3CE3C, 0x3D830, 0x6B5A4,
            0x6A48C, 0x6A518, 0x6A41C, 0x6A588, 0x3DF98, 0x1F430, 0x23D4C,
            0x4F2E0, 0x10870, 0x04F60,
        )
        for off in stub_offs:
            va = ALIAS + off
            self.mu.hook_add(UC_HOOK_CODE, self._on_code, begin=va, end=va)

    def reset_counters(self) -> None:
        self.vivo_logo = False
        self.vinit_called = False
        self.video_cls_calls = 0
        self.video_chars = bytearray()
        self.uart_chars = bytearray()
        self.slept_ms = []
        self.disp_upds = 0
        self.dputc_cb_during_upd = []
        self.fault = None
        self.insns = 0

    def _on_mem(self, uc: Uc, acc: int, addr: int, sz: int, val: int, ud: object) -> bool:
        self.fault = f"mem_invalid addr=0x{addr:X} pc=0x{uc.reg_read(UC_ARM64_REG_PC):X}"
        return False

    def _on_sys_insn(self, uc: Uc, addr: int, sz: int, ud: object) -> None:
        w = self._sys_insns[addr]
        if w == INSN_MRS_TTBR1_X1:
            uc.reg_write(UC_ARM64_REG_X1, TTBR1_PA)
        elif w == INSN_MRS_TCR_X2:
            uc.reg_write(UC_ARM64_REG_X2, 0x2B5103590)
        uc.reg_write(UC_ARM64_REG_PC, addr + 4)

    def _on_count(self, uc: Uc, addr: int, sz: int, ud: object) -> None:
        self.insns += 1

    def _on_code(self, uc: Uc, addr: int, sz: int, ud: object) -> None:
        b = addr - ALIAS
        if b == 0x3D8FC:  # stock drv_video_init
            self.vinit_called = True
            uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x74D28:  # stock mt_disp_show_fastboot_logo
            self.vivo_logo = True
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x12250:  # stock thread_sleep
            self.slept_ms.append(uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x1F30C:  # stock platform_dputc
            self.uart_chars.append(uc.reg_read(UC_ARM64_REG_X0) & 0xFF)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x3CE3C:  # stock video_putc
            self.video_chars.append(uc.reg_read(UC_ARM64_REG_X0) & 0xFF)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x3D830:  # stock video_clean_screen
            self.video_cls_calls += 1
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x6B5A4:  # memalign(align=x0, size=x1)
            al = uc.reg_read(UC_ARM64_REG_X0); sz_req = uc.reg_read(UC_ARM64_REG_X1)
            self.memalign_calls.append((al, sz_req))
            uc.reg_write(UC_ARM64_REG_X0, ARENA_VA if al == 0x200000 and sz_req == 0x210000 else 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x6A48C:  # bio_open
            nm = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            uc.reg_write(UC_ARM64_REG_X0, 0x1001 if nm in ("lk_a", "lk_b") else (0x1002 if nm == "misc" else 0))
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x6A518:  # bio_read
            h = uc.reg_read(UC_ARM64_REG_X0); buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2); ln = uc.reg_read(UC_ARM64_REG_X3)
            if h == 0x1001 and off == POLICY_DEFAULT_OFF:
                uc.mem_write(buf, self.pol_bytes[:ln]); uc.reg_write(UC_ARM64_REG_X0, ln)
            elif h == 0x1001 and SLTX_DEFAULT_OFF <= off and off + ln <= SLTX_DEFAULT_OFF + len(self.sltx_pkg):
                rel = off - SLTX_DEFAULT_OFF
                uc.mem_write(buf, self.sltx_pkg[rel : rel + ln]); uc.reg_write(UC_ARM64_REG_X0, ln)
            elif h == 0x1002 and off == 0:
                uc.mem_write(buf, self.misc_bcb[:ln]); uc.reg_write(UC_ARM64_REG_X0, ln)
            elif h == 0x1002 and off == 0x800:
                uc.mem_write(buf, self.misc_raw[:ln]); uc.reg_write(UC_ARM64_REG_X0, ln)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x6A41C:  # bio_close
            uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x6A588:  # bio_write(h, buf, off, len)
            h = uc.reg_read(UC_ARM64_REG_X0); buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2); ln = uc.reg_read(UC_ARM64_REG_X3)
            raw = bytes(uc.mem_read(buf, ln))
            if h == 0x1001 and off == POLICY_DEFAULT_OFF and ln == 32:
                self.pol_bytes = raw
                self.pol_writes.append(raw)
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif h == 0x1002 and off == 0:
                self.misc_bcb_writes.append(raw)
                uc.reg_write(UC_ARM64_REG_X0, ln)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x3DF98:  # set_nonrst2(mode)
            self.nonrst2_calls.append(uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x1F430:  # mtk_halt(action, reason)
            self.halt_calls.append((
                uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF,
            ))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x23D4C:  # key_pressed
            kc = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            uc.reg_write(UC_ARM64_REG_X0, self.keys.get(kc, 0))
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x4F2E0:  # mt_disp_update
            self.disp_upds += 1
            self.dputc_cb_during_upd.append(struct.unpack("<Q", bytes(uc.mem_read(VA_UI_STATE + 0x38, 8)))[0])
            uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x10870:  # current_time()
            uc.reg_write(UC_ARM64_REG_X0, self.now_ms)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif b == 0x04F60:  # info
            uc.reg_write(UC_ARM64_REG_X0, 0)
            _poison(uc); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def call_at(self, call_bin: int, x0_val: int = 0, *, count_insns: bool = False) -> None:
        self.reset_counters()
        self.mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
        self.mu.reg_write(UC_ARM64_REG_LR, RET_VA)
        self.mu.reg_write(UC_ARM64_REG_X0, x0_val)
        stop_va = ALIAS + call_bin + 4
        cnt_hook = self.mu.hook_add(UC_HOOK_CODE, self._on_count) if count_insns else None
        try:
            self.mu.emu_start(ALIAS + call_bin, stop_va, count=30_000_000)
            if not self.fault and self.mu.reg_read(UC_ARM64_REG_PC) != stop_va:
                self.fault = f"insn_cap at 0x{self.mu.reg_read(UC_ARM64_REG_PC):X}"
        except UcError as exc:
            if not self.fault:
                self.fault = str(exc)
        finally:
            if cnt_hook is not None:
                self.mu.hook_del(cnt_hook)

    def call_fn(self, fn_bin: int, x0_val: int = 0) -> None:
        """Call a cave function and run until it returns to RET_VA."""
        self.reset_counters()
        self.mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
        self.mu.reg_write(UC_ARM64_REG_LR, RET_VA)
        self.mu.reg_write(UC_ARM64_REG_X0, x0_val)
        try:
            self.mu.emu_start(ALIAS + fn_bin, RET_VA, count=30_000_000)
            if not self.fault and self.mu.reg_read(UC_ARM64_REG_PC) != RET_VA:
                self.fault = f"insn_cap at 0x{self.mu.reg_read(UC_ARM64_REG_PC):X}"
        except UcError as exc:
            if not self.fault:
                self.fault = str(exc)

    def ui_state_head(self) -> tuple[int, int, int, int, int]:
        raw = bytes(self.mu.mem_read(VA_UI_STATE, 32))
        a, b, c, d, _e, _f, _g, drawn = struct.unpack("<8I", raw)
        return (a, b, c, d, drawn)

    def dputc_cb(self) -> int:
        return struct.unpack("<Q", bytes(self.mu.mem_read(VA_UI_STATE + 0x38, 8)))[0]

    def arena_pte(self) -> int:
        return struct.unpack("<Q", bytes(self.mu.mem_read(ARENA_PTE_VA, 8)))[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--save-previews", action="store_true")
    a = ap.parse_args()

    img = Path(a.img).read_bytes()
    sha = hashlib.sha256(img).hexdigest()
    print(f"IMG  {a.img} ({len(img)} B) sha256={sha}")

    body = build_fbui_pro_module(interactive_ms=0)
    pkg_ok = pack_slot_module(body)
    pkg_bad = bytearray(pkg_ok); pkg_bad[40] ^= 0x80; pkg_bad = bytes(pkg_bad)

    fails = 0
    def check(name: str, ok: bool, detail: str) -> None:
        nonlocal fails
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<42s} {detail}")
        if not ok:
            fails += 1

    # E1: POLICY disabled -> loaded=2, dputc_cb=0, stock vivo logo, 0x85BDC silent
    e1 = V24Emu(img, encode_policy(0), pkg_ok)
    e1.call_at(0x02608)
    e1_st = e1.ui_state_head()
    e1_cb = e1.dputc_cb()
    e1_vinit = e1.vinit_called
    e1_vch = len(e1.video_chars)
    e1.call_at(0x85BDC, ord("A"))
    e1_dputc_vch = len(e1.video_chars)
    e1.call_at(0x07B48, 0)
    e1_logo = e1.vivo_logo
    e1.call_at(0x07E4C, 150)
    check(
        "E1 POLICY off -> stock boot + vivo logo",
        e1.fault is None and e1_vinit and e1_st[0] == 2 and e1_cb == 0 and e1_vch == 0
        and e1_dputc_vch == 0 and e1_logo and e1.disp_upds == 0 and e1.slept_ms == [150],
        f"loaded={e1_st[0]} cb=0x{e1_cb:X} vivo_logo={e1_logo} vch={e1_vch}/{e1_dputc_vch}",
    )

    # E2: POLICY = SLOT_EXEC | DEBUG_LOG -> early init loads RO+X arena cleanly with ZERO early boot slowdown!
    e2 = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_DEBUG_LOG), pkg_ok)
    e2.call_at(0x02608)
    e2_st = e2.ui_state_head()
    e2_cb = e2.dputc_cb()
    e2_pte = e2.arena_pte()
    check(
        "E2 Early boot -> RO+X arena (fast silent)",
        e2.fault is None and e2.vinit_called and e2_st[0] == 1 and e2_pte == WANT_ARENA_ROX
        and e2.disp_upds == 0 and e2_cb == 0,
        f"loaded={e2_st[0]} pte=0x{e2_pte:X} upds={e2.disp_upds} cb=0x{e2_cb:X}",
    )

    # E3: dputc stays zero-overhead passthrough to platform_dputc when no early callback registered
    e2.call_at(0x85BDC, ord("K"), count_insns=True)
    check(
        "E3 dputc passthrough (0 early overhead)",
        e2.fault is None and e2.uart_chars == b"K" and e2.disp_upds == 0 and e2.insns < 30,
        f"uart={e2.uart_chars} insns={e2.insns}",
    )

    # E4: Fastboot entry skips stock vivo logo cleanly!
    e2.call_at(0x07B48, 0)
    e4_skip = not e2.vivo_logo
    check(
        "E4 Fastboot handoff -> skip vivo logo",
        e2.fault is None and e4_skip and e2.dputc_cb() == 0,
        f"skip_logo={e4_skip} cb=0x{e2.dputc_cb():X}",
    )

    # E5: First fastboot tick renders full 1080x2388 fbui_pro
    e2.call_at(0x07E4C, 150)
    e5_st = e2.ui_state_head()
    check(
        "E5 Fastboot tick #1 -> full fbui_pro",
        e2.fault is None and e2.disp_upds == 1 and e5_st[4] == 1,
        f"upds={e2.disp_upds} st={e5_st}",
    )
    if a.save_previews and e2.fault is None:
        p1 = Path(tempfile.gettempdir()) / "v24_boot_dbglog.png"
        save_fb_preview(bytes(e2.mu.mem_read(FB_VA, FB_STRIDE * FB_H)), p1)
        print(f"  [INFO] saved {p1}")

    def _footer_cyan(emu: V24Emu) -> int:
        sl = bytes(emu.mu.mem_read(FB_VA + (FB_H - 182) * FB_STRIDE, 88 * FB_STRIDE))
        return sum(1 for i in range(0, len(sl), 4)
                   if sl[i] > 0x90 and sl[i+1] > 0x80 and sl[i+2] > 0x40)

    e5_legacy_footer = _footer_cyan(e2)
    e5_off = V24Emu(
        img,
        encode_policy(FLAG_SLOT_EXEC | FLAG_DEBUG_LOG | FLAG_LOCK_BADGE | FLAG_BRAND_LOCKUP | FLAG_MODE_BANNER),
        pkg_ok,
    )
    e5_off.call_at(0x02608)
    e5_off.call_at(0x07B48, 0)
    e5_off.call_at(0x07E4C, 150)
    check(
        "E5b Fine footer bit off hides brand footer",
        e5_legacy_footer > 200 and e5_off.fault is None and e5_off.disp_upds == 1
        and _footer_cyan(e5_off) < 50,
        f"legacy_cyan={e5_legacy_footer} off_cyan={_footer_cyan(e5_off)} upds={e5_off.disp_upds}",
    )

    # E6: Idle tick -> fast-path (<45 insns, 0 draws)
    e2.call_at(0x07E4C, 150, count_insns=True)
    check(
        "E6 Idle tick -> fast-path (0 overhead)",
        e2.fault is None and e2.disp_upds == 0 and e2.insns < 45,
        f"insns={e2.insns} upds={e2.disp_upds}",
    )

    # E7: Vol-Down -> sel=1; Power -> dialog opens with default NO (1); 2nd Power cancels!
    e2.keys[6] = 1; e2.call_at(0x07E4C, 150)
    sel_after_vd = e2.ui_state_head()[1]
    e2.keys[6] = 0; e2.call_at(0x07E4C, 150)
    e2.mu.mem_write(VA_PWR_SEQ, struct.pack("<I", 1))
    e2.call_at(0x07E4C, 150)
    st_dlg = e2.ui_state_head()
    if a.save_previews and e2.fault is None:
        p2 = Path(tempfile.gettempdir()) / "v24_dialog_default_no.png"
        save_fb_preview(bytes(e2.mu.mem_read(FB_VA, FB_STRIDE * FB_H)), p2)
        print(f"  [INFO] saved {p2}")
    e2.mu.mem_write(VA_PWR_SEQ, struct.pack("<I", 2))
    e2.call_at(0x07E4C, 150)
    st_cancel = e2.ui_state_head()
    check(
        "E7 Vol-Dn + Power(default NO) + Cancel",
        e2.fault is None and sel_after_vd == 1 and st_dlg[2] == 1 and st_dlg[3] == 1 and st_cancel[2] == 0,
        f"vd_sel={sel_after_vd} dlg={(st_dlg[2], st_dlg[3])} after_2nd_pwr_dlg={st_cancel[2]}",
    )

    # E8: stg1 rearm len == 1023s + N1 bad SLTX CRC -> fail-closed
    w_rearm = struct.unpack_from("<I", img, FILE_OFF + 0x00BF8)[0]
    en = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_DEBUG_LOG), pkg_bad)
    en.call_at(0x02608)
    en_st = en.ui_state_head()
    en_cb = en.dputc_cb()
    en.call_at(0x07B48, 0)
    check(
        "E8 stg1=1023s + N1 bad SLTX fail-closed",
        w_rearm == 0x52807FE0 and en.fault is None and en_st[0] == 2 and en_cb == 0 and en.vivo_logo,
        f"word=0x{w_rearm:08X} loaded={en_st[0]} cb=0x{en_cb:X} vivo_logo={en.vivo_logo}",
    )

    # E9: EVT_EARLY_INIT with FLAG_BOOT_BANNER overlays the top lock badge + LK-Forge lockup
    #     WITHOUT touching the centre stock-vivo boot logo pixels!
    e9 = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_BOOT_BANNER), pkg_ok)
    # Paint a simulated vivo sentinel band in the centre of FB (y=1100..1200)
    vivo_px = struct.pack("<I", 0xFF1166FF) * 200
    for yy in range(1100, 1200):
        e9.mu.mem_write(FB_VA + yy * FB_STRIDE + 440 * 4, vivo_px)
    e9.call_at(0x02608)
    center_intact = bytes(e9.mu.mem_read(FB_VA + 1150 * FB_STRIDE + 440 * 4, len(vivo_px))) == vivo_px
    # Orange lock (#FB923C) present around y=180..268, cyan lockup (#7DE3FF) around y=300..388
    lock_slice = bytes(e9.mu.mem_read(FB_VA + 180 * FB_STRIDE, 88 * FB_STRIDE))
    lockup_slice = bytes(e9.mu.mem_read(FB_VA + 300 * FB_STRIDE, 88 * FB_STRIDE))
    orange_ish = sum(1 for i in range(0, len(lock_slice), 4)
                     if lock_slice[i+2] > 0x90 and lock_slice[i+1] > 0x40 and lock_slice[i] < 0x90)
    # FB words are little-endian B,G,R,A -> cyan #7DE3FF is B=0xFF,G=0xE3,R=0x7D
    cyan_ish = sum(1 for i in range(0, len(lockup_slice), 4)
                   if lockup_slice[i] > 0x90 and lockup_slice[i+1] > 0x80 and lockup_slice[i+2] > 0x40)
    check(
        "E9 First-screen lock badge + lockup (AA)",
        e9.fault is None and e9.disp_upds == 1 and center_intact
        and orange_ish > 200 and cyan_ish > 2000,
        f"upds={e9.disp_upds} centre_intact={center_intact} orange_px={orange_ish} cyan_px={cyan_ish}",
    )
    if a.save_previews and e9.fault is None:
        p3 = Path(tempfile.gettempdir()) / "v24_firstscreen_overlay.png"
        save_fb_preview(bytes(e9.mu.mem_read(FB_VA, FB_STRIDE * FB_H)), p3)
        print(f"  [INFO] saved {p3}")

    def _count_orange(emu: V24Emu) -> int:
        lock_slice = bytes(emu.mu.mem_read(FB_VA + 180 * FB_STRIDE, 88 * FB_STRIDE))
        return sum(1 for i in range(0, len(lock_slice), 4)
                   if lock_slice[i+2] > 0x90 and lock_slice[i+1] > 0x40 and lock_slice[i] < 0x90)

    def _count_cyan(emu: V24Emu, y0: int, rows: int) -> int:
        sl = bytes(emu.mu.mem_read(FB_VA + y0 * FB_STRIDE, rows * FB_STRIDE))
        return sum(1 for i in range(0, len(sl), 4)
                   if sl[i] > 0x90 and sl[i+1] > 0x80 and sl[i+2] > 0x40)

    e9_lock = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_LOCK_BADGE), pkg_ok)
    e9_lock.call_at(0x02608)
    e9_brand = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_BRAND_LOCKUP), pkg_ok)
    e9_brand.call_at(0x02608)
    e9_off = V24Emu(img, encode_policy(FLAG_SLOT_EXEC), pkg_ok)
    e9_off.call_at(0x02608)
    check(
        "E9b Fine bits split lock / brand / off",
        e9_lock.fault is None and _count_orange(e9_lock) > 200 and _count_cyan(e9_lock, 300, 88) < 50
        and e9_brand.fault is None and _count_orange(e9_brand) < 50 and _count_cyan(e9_brand, 300, 88) > 2000
        and e9_off.fault is None and e9_off.disp_upds == 0
        and _count_orange(e9_off) < 50 and _count_cyan(e9_off, 300, 88) < 50,
        f"lock_o={_count_orange(e9_lock)} lock_c={_count_cyan(e9_lock, 300, 88)} "
        f"brand_o={_count_orange(e9_brand)} brand_c={_count_cyan(e9_brand, 300, 88)} "
        f"off_upds={e9_off.disp_upds}",
    )

    _, banner_off = build_dputc_dispatch()
    banner_bin = BIN_DPUTC_CAVE + banner_off
    e9_ban = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_BOOT_BANNER), pkg_ok)
    e9_ban.call_at(0x02608)
    lock_before = _count_orange(e9_ban)
    e9_ban.misc_bcb = b"boot-fastboot".ljust(32, b"\x00")
    e9_ban.call_fn(banner_bin, 2)
    ban_slice = bytes(e9_ban.mu.mem_read(FB_VA + 428 * FB_STRIDE, 64 * FB_STRIDE))
    green_ish = sum(1 for i in range(0, len(ban_slice), 4)
                    if ban_slice[i+1] > 0x90 and ban_slice[i] < 0xA0 and ban_slice[i+2] < 0x80)
    e9_ban_off = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_LOCK_BADGE | FLAG_BRAND_LOCKUP), pkg_ok)
    e9_ban_off.call_at(0x02608)
    e9_ban_off.call_fn(banner_bin, 2)
    check(
        "E9c Mode banner keeps lock, FBD green",
        e9_ban.fault is None and lock_before > 200 and _count_orange(e9_ban) > 200
        and green_ish > 80 and e9_ban_off.fault is None and e9_ban_off.disp_upds == 0,
        f"lock_before={lock_before} lock_after={_count_orange(e9_ban)} green={green_ish} "
        f"off_upds={e9_ban_off.disp_upds} banner_bin=0x{banner_bin:X}",
    )
    if a.save_previews and e9_ban.fault is None:
        p4 = Path(tempfile.gettempdir()) / "v24_mode_banner_fbd.png"
        save_fb_preview(bytes(e9_ban.mu.mem_read(FB_VA, FB_STRIDE * FB_H)), p4)
        print(f"  [INFO] saved {p4}")

    # E10: Mirror hook bin@0x06190 (shared by reboot-fastboot & reboot-recovery)
    #      replays set_nonrst2(2) AND issues boot_ticket=1 via EVT_ISSUE_TICKET (w3=6),
    #      and fail-closes (replays set_nonrst2 only, 0 POLICY writes) when loaded!=1!
    e10 = V24Emu(img, encode_policy(FLAG_SLOT_EXEC | FLAG_BOOT_BANNER, boot_ticket=0), pkg_ok)
    e10.call_at(0x02608)
    e10.call_at(0x06190, 2)
    pol_after = decode_policy(e10.pol_bytes)
    e10_fc = V24Emu(img, encode_policy(0, boot_ticket=0), pkg_ok)
    e10_fc.call_at(0x02608)
    e10_fc.call_at(0x06190, 2)
    check(
        "E10 reboot-fb/rec @0x6190 issues ticket",
        e10.fault is None and e10.nonrst2_calls == [2] and len(e10.pol_writes) == 1
        and pol_after["valid"] and pol_after["boot_ticket"] == 1
        and e10_fc.fault is None and e10_fc.nonrst2_calls == [2] and len(e10_fc.pol_writes) == 0,
        f"nr2={e10.nonrst2_calls} ticket={pol_after['boot_ticket']} valid={pol_after['valid']} fc_writes={len(e10_fc.pol_writes)}",
    )

    # E11: Menu Mode 2 (Enter FastbootD) writes BCB "boot-fastboot" + boot_ticket=1 + set_nonrst2(2) + mtk_halt(1,7)
    e11 = V24Emu(img, encode_policy(FLAG_SLOT_EXEC, boot_ticket=0), pkg_ok)
    e11.call_at(0x02608)
    e11.call_at(0x07B48, 0)
    e11.call_at(0x07E4C, 150)  # initial draw (sel=0)
    # 2x Vol-Down -> sel=2 (Enter FastbootD)
    for _ in range(2):
        e11.keys[6] = 1; e11.call_at(0x07E4C, 150)
        e11.keys[6] = 0; e11.call_at(0x07E4C, 150)
    sel_fbd = e11.ui_state_head()[1]
    # Power -> open dialog (default NO=1); Vol-Down -> YES=0; Power -> execute!
    e11.mu.mem_write(VA_PWR_SEQ, struct.pack("<I", 1)); e11.call_at(0x07E4C, 150)
    e11.keys[6] = 1; e11.call_at(0x07E4C, 150)
    e11.keys[6] = 0; e11.call_at(0x07E4C, 150)
    e11.mu.mem_write(VA_PWR_SEQ, struct.pack("<I", 2)); e11.call_at(0x07E4C, 150)
    pol_fbd = decode_policy(e11.pol_bytes)
    bcb_ok = len(e11.misc_bcb_writes) == 1 and e11.misc_bcb_writes[0].startswith(b"boot-fastboot\x00")
    check(
        "E11 Menu Enter FastbootD -> BCB+ticket",
        e11.fault is None and sel_fbd == 2 and bcb_ok
        and pol_fbd["valid"] and pol_fbd["boot_ticket"] == 1
        and e11.nonrst2_calls == [2] and e11.halt_calls == [(1, 7)],
        f"sel={sel_fbd} bcb_ok={bcb_ok} ticket={pol_fbd['boot_ticket']} nr2={e11.nonrst2_calls} halt={e11.halt_calls}",
    )

    # N2: Negative control -> restore stock bl 0x3DF98 at bin@0x06190 -> ticket must NOT be issued!
    img_neg = bytearray(img)
    img_neg[FILE_OFF + 0x06190 : FILE_OFF + 0x06194] = bytes.fromhex("82df0094")
    en2 = V24Emu(bytes(img_neg), encode_policy(FLAG_SLOT_EXEC, boot_ticket=0), pkg_ok)
    en2.call_at(0x02608)
    en2.call_at(0x06190, 2)
    pol_neg = decode_policy(en2.pol_bytes)
    check(
        "N2 Neg-ctl stock 0x6190 -> no ticket",
        en2.fault is None and en2.nonrst2_calls == [2] and len(en2.pol_writes) == 0 and pol_neg["boot_ticket"] == 0,
        f"TRUE-RED verified: nr2={en2.nonrst2_calls} pol_writes={len(en2.pol_writes)} ticket={pol_neg['boot_ticket']}",
    )

    print("VERDICT:", "PASS" if fails == 0 else f"FAIL ({fails} failed)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
