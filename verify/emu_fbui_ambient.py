#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_fbui_ambient.py -- Offline ARM64 Unicorn verification & visual render suite for Ambient FBUI v9.2.

Exercises the split two-part package (`core/fbui_ambient.py` SLTX + external AMBA v2 at work_slot@0x720000)
through the exact 26-entry LK L1 API table, verifying:
  - SLTX <= 65,536 B cap, AMBA v2 CRC32 integrity, and slot_ctl <=64 KiB chunked install plan
  - POLICY bit8..10 gates (FLAG_FALLBACK_RO, FLAG_PRELOADER_RO, FLAG_UI_CLASSIC)
  - Portrait 1080x2388 Normal / Debug / Crash states (1:1 v9.2 fidelity)
  - Tablet Landscape 2560x1600 adaptive split layout (Normal + Debug)
  - Interactive resident key FSM: Tools -> Boot Config -> live POLICY bio_write ->
    VOL+&VOL- dual-key force-back -> Slot Switch Modal -> live misc@0x800 bio_write ->
    Theme switch to Classic ABL
  - Fail-closed negative controls: FLAG_UI_CLASSIC=1, missing AMBA, corrupted AMBA CRC32,
    and small-screen (480x800 / 800x600) geometry guards
  - Generalization: runtime getvar("product") priority vs compile-time profile fallback,
    custom SoC injection, and parameterized asset_off
  - EVT_EARLY_INIT RLE 4bpp pixel-parity check against Classic ABL
  - End-to-end SLTX loader (`build_slotrun_payload`) execution + external AMBA load + PTE restoration
"""
from __future__ import annotations

import argparse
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
    UC_ARM64_REG_X4,
)

from core.fbui_ambient import (
    AMBIENT_ASSET_OFF,
    build_ambient_asset_blob,
    build_fbui_ambient_module,
    load_device_info_from_profile,
)
from core.fbui_pro import build_fbui_pro_module
from core.fbui_pro_parts.symbols import (
    API_BIO_CLOSE,
    API_BIO_OPEN,
    API_BIO_READ,
    API_BIO_WRITE,
    API_BOOT_REASON,
    API_CUR_TIME,
    API_DISP_UPD,
    API_FBBASE_PTR,
    API_FB_FAIL,
    API_GD_PTR,
    API_INFO,
    API_KEY_PRESSED,
    API_LOG_BUF_PTR,
    API_LOG_HDR_PTR,
    API_MEMALIGN,
    API_MTK_HALT,
    API_PWR_SEQ_PTR,
    API_RC_BASE,
    API_SET_NONRST2,
    API_UI_STATE,
    API_VARLIST_PTR,
    API_WDT_BASE,
    Z8_OS5_SYMBOLS,
)
from core.m3_payloads import build_slotrun_payload, load_syms_from_profile
from core.policy import (
    CAP_WRITE_GUARD,
    DEFAULT_POLICY_FLAGS,
    FLAG_AUTO_BOOT,
    FLAG_DEBUG_LOG,
    FLAG_FALLBACK_RO,
    FLAG_FBUI_FOOTER,
    FLAG_LOCK_BADGE,
    FLAG_PRELOADER_RO,
    FLAG_UI_CLASSIC,
    POLICY_DEFAULT_OFF,
    decode_policy,
    decode_policy_flags,
    encode_policy,
)
from core.v24_patches import API_MAGIC
from core.slotfmt import SLTX_DEFAULT_OFF, SLTX_MAX_BODY, pack_slot_module, verify_slot_package
from scripts.slot_ctl import SLOTWRITE_CHUNK_MAX, build_ambient_install_plan
from verify.emu_m3 import (
    DL_BASE_ADDR,
    DL_LEN,
    DL_VA,
    EXEC_PTE_VA,
    FB_H,
    FB_MAP_LEN,
    FB_VA,
    FB_W,
    GD_OBJ_VA,
    HEAP_LEN,
    HEAP_VA,
    INSN_MRS_TCR_X2,
    INSN_MRS_TTBR1_X1,
    L1_PA,
    L2_PA,
    LK_LEN,
    LK_VA,
    ORIG_EXEC_PTE,
    PA_ALIAS,
    RET_VA,
    SP_TOP,
    STACK_LEN,
    STACK_VA,
    TTBR1_PA,
    read_cstr,
)

# Direct L1-API harness memory layout (high-speed targeted stub hooks, no per-insn Python overhead)
MOD_VA = 0x10000000
RW_ARENA_BASE = 0x10200000  # MOD_VA + 0x200000
STUB_VA = 0x10400000
DATA_VA = 0x10500000
DIR_STACK_VA = 0x10600000
DIR_STACK_TOP = DIR_STACK_VA + 0x3F000
DIR_HEAP_VA = 0x10800000
DIR_HEAP_LEN = 0x200000     # 2 MiB bump heap for memalign(AMBA v2 payload)
DIR_FB_VA = 0x12000000

SAMPLE_LK_LOG = (
    "[0.012] LK-Forge SLTX loaded @ 0x700000 (64 KiB cap)\n"
    "[0.019] FB-GATE @0x0E244 == 1f2003d5 [INTACT]\n"
    "[0.025] SLOT_A active tries=7 | SLOT_B [RO-ON]\n"
    "[0.031] PRELOADER write-guard [OK]\n"
    "[0.039] POLICY=0x377 (AUTO=1 DBG=1 RO=1 PL=1)\n"
    "[0.044] DISP nt36672c_fhdp_dsi_vdo ready\n"
    "[0.048] TOPRGU WDT clean boot (reset_reason=0x00)\n"
    "[0.052] USB2 HS gadget enumerated\n"
    "[0.056] fastboot transport ready, awaiting host...\n"
).encode("ascii")

_DEFAULT_AMBA_BLOB = build_ambient_asset_blob()


def make_misc(slot_suffix: bytes = b"_a", slot_a: int = 0x7F, slot_b: int = 0x7E) -> bytes:
    h = bytearray(28)
    h[0:2] = slot_suffix[:2]
    struct.pack_into("<I", h, 4, 0x42414342)
    h[8], h[9] = 1, 2
    h[0x0C], h[0x0E] = slot_a, slot_b
    return bytes(h) + struct.pack("<I", zlib.crc32(bytes(h)) & 0xFFFFFFFF)


class DirectAmbientHarness:
    """Fast native-JIT Unicorn ARM64 harness calling the SLTX module directly via the 26-entry L1 API."""

    def __init__(
        self,
        module_bytes: bytes,
        *,
        width: int = 1080,
        height: int = 2388,
        pol_bytes: bytes | None = None,
        misc_bytes: bytes | None = None,
        amba_bytes: bytes | None = _DEFAULT_AMBA_BLOB,
        asset_off: int = AMBIENT_ASSET_OFF,
        product: str | None = "iQOO Z8",
        boot_reason: int = 0,
        rc_exp_type: int = 0,
        bl_open: bool = True,
        resident: bool = True,
        fail_rowbuf_alloc: bool = False,
        cap_flags: int = CAP_WRITE_GUARD,
    ) -> None:
        self.width = width
        self.height = height
        self.stride_px = (width + 31) & ~31
        self.stride_bytes = self.stride_px * 4
        self.fb_bytes_len = self.stride_bytes * height
        self.fb_map_len = (self.fb_bytes_len + 0xFFFF) & ~0xFFFF

        self.pol_bytes = bytearray(pol_bytes if pol_bytes is not None else encode_policy(DEFAULT_POLICY_FLAGS))
        self.misc_bytes = bytearray(misc_bytes if misc_bytes is not None else make_misc())
        self.amba_bytes = bytes(amba_bytes) if amba_bytes is not None else None
        self.asset_off = asset_off
        self.fail_rowbuf_alloc = fail_rowbuf_alloc
        self.memalign_calls = 0
        self.heap_cur = DIR_HEAP_VA
        self.infos: list[str] = []
        self.upd_count = 0
        self.fault: str | None = None
        self.key_state = {1: 0, 6: 0}
        self.pwr_seq = 0
        self.now_ms = 0
        self.nonrst2_calls: list[int] = []
        self.halt_calls: list[tuple[int, int]] = []
        self.bio_writes: list[tuple[str, int, bytes]] = []

        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.mu = mu

        # Map code + RW arena, stubs, data, stack, bump heap, framebuffer
        mu.mem_map(MOD_VA, 0x240000)
        mu.mem_map(STUB_VA, 0x10000)
        mu.mem_map(DATA_VA, 0x80000)
        mu.mem_map(DIR_STACK_VA, 0x40000)
        mu.mem_map(DIR_HEAP_VA, DIR_HEAP_LEN)
        mu.mem_map(DIR_FB_VA, self.fb_map_len)

        # Also map 4 KiB RET stub at Z8_OS5_SYMBOLS.memalign for manual (non-resident) mode
        memalign_page = Z8_OS5_SYMBOLS.memalign & ~0xFFF
        mu.mem_map(memalign_page, 0x1000)
        mu.mem_write(Z8_OS5_SYMBOLS.memalign, struct.pack("<I", 0xD65F03C0))

        mu.mem_write(MOD_VA, module_bytes)

        self.api_va = DATA_VA + 0x0000
        self.ui_state_va = DATA_VA + 0x0200
        self.pwr_seq_va = DATA_VA + 0x0340

        gd_ptr_va = DATA_VA + 0x0100
        fbbase_ptr_va = DATA_VA + 0x0110
        gd_obj_va = DATA_VA + 0x0120
        mu.mem_write(gd_ptr_va, struct.pack("<Q", gd_obj_va))
        mu.mem_write(fbbase_ptr_va, struct.pack("<Q", DIR_FB_VA))
        mu.mem_write(gd_obj_va + 0x00, struct.pack("<Q", DIR_FB_VA))
        mu.mem_write(gd_obj_va + 0x10, struct.pack("<III", 4, width, height))

        # UI_STATE: +0x20 = slot_base (MOD_VA), +0x34 = cached POLICY.flags
        pol_flags = struct.unpack_from("<I", self.pol_bytes, 8)[0]
        mu.mem_write(self.ui_state_va + 0x20, struct.pack("<Q", MOD_VA))
        mu.mem_write(self.ui_state_va + 0x34, struct.pack("<I", pol_flags))

        boot_reason_va = DATA_VA + 0x0300
        rc_base_va = DATA_VA + 0x0310
        mu.mem_write(boot_reason_va, struct.pack("<I", boot_reason))
        mu.mem_write(rc_base_va, struct.pack("<B3xI4xI", 1, 0, rc_exp_type))
        mu.mem_write(self.pwr_seq_va, struct.pack("<I", 0))

        # Fastboot varlist
        varlist_ptr_va = DATA_VA + 0x0350
        lock_key = bytes([0x75, 0x6E, 0x6C, 0x6F, 0x63, 0x6B, 0x65, 0x64])
        vars_list: list[tuple[bytes, bytes]] = [
            (b"version", b"1.9"),
            (b"serialno", b"Z8OFFLINE001"),
            (b"secure", b"yes"),
            (b"current-slot", b"a"),
            (lock_key, b"yes" if bl_open else b"no"),
        ]
        if product is not None:
            vars_list.insert(0, (b"product", product.encode("utf-8")))
        cur_node = DATA_VA + 0x0400
        cur_str = DATA_VA + 0x0500
        prev_node = 0
        for k, v in vars_list:
            ka = cur_str
            mu.mem_write(ka, k + b"\x00")
            cur_str += len(k) + 2
            va = cur_str
            mu.mem_write(va, v + b"\x00")
            cur_str += len(v) + 2
            mu.mem_write(cur_node, struct.pack("<QQQ", prev_node, ka, va))
            prev_node = cur_node
            cur_node += 24
        mu.mem_write(varlist_ptr_va, struct.pack("<Q", prev_node))

        # PL_LOG_STORE header & DRAM ring
        log_hdr_ptr_va = DATA_VA + 0x0800
        log_buf_ptr_va = DATA_VA + 0x0810
        log_hdr_va = DATA_VA + 0x0820
        log_buf_va = DATA_VA + 0x1000
        mu.mem_write(log_hdr_ptr_va, struct.pack("<Q", log_hdr_va))
        mu.mem_write(log_buf_ptr_va, struct.pack("<Q", log_buf_va))
        mu.mem_write(log_hdr_va + 0x10, struct.pack("<I", 0x200))
        mu.mem_write(log_hdr_va + 0x18, struct.pack("<I", 0x10000))
        mu.mem_write(log_hdr_va + 0x48, struct.pack("<II", 0x100, len(SAMPLE_LK_LOG)))
        mu.mem_write(log_buf_va + 0x100, SAMPLE_LK_LOG)

        # Build RET stubs + targeted per-address hooks
        stub_names = [
            ("info", API_INFO),
            ("bio_open", API_BIO_OPEN),
            ("bio_read", API_BIO_READ),
            ("bio_write", API_BIO_WRITE),
            ("bio_close", API_BIO_CLOSE),
            ("disp_update", API_DISP_UPD),
            ("key_pressed", API_KEY_PRESSED),
            ("current_time", API_CUR_TIME),
            ("set_nonrst2", API_SET_NONRST2),
            ("mtk_halt", API_MTK_HALT),
            ("fb_fail", API_FB_FAIL),
            ("memalign", API_MEMALIGN),
        ]
        self.ret_va = STUB_VA + 0x0000
        mu.mem_write(self.ret_va, struct.pack("<I", 0xD503201F))  # NOP sentinel

        self._stub_map: dict[int, str] = {Z8_OS5_SYMBOLS.memalign: "memalign"}
        mu.hook_add(UC_HOOK_CODE, self._on_stub, begin=Z8_OS5_SYMBOLS.memalign, end=Z8_OS5_SYMBOLS.memalign)

        for idx, (name, api_off) in enumerate(stub_names, 1):
            sa = STUB_VA + idx * 0x10
            mu.mem_write(sa, struct.pack("<I", 0xD65F03C0))  # RET
            mu.mem_write(self.api_va + api_off, struct.pack("<Q", sa))
            self._stub_map[sa] = name
            mu.hook_add(UC_HOOK_CODE, self._on_stub, begin=sa, end=sa)

        # L1 API magic (low 48 bits) + runtime capability bitmask (high 16 bits, [api+0x06])
        mu.mem_write(self.api_va + 0, struct.pack("<Q", API_MAGIC | ((cap_flags & 0xFFFF) << 48)))

        # Data pointers in L1 API table
        mu.mem_write(self.api_va + API_GD_PTR, struct.pack("<Q", gd_ptr_va))
        mu.mem_write(self.api_va + API_FBBASE_PTR, struct.pack("<Q", fbbase_ptr_va))
        mu.mem_write(self.api_va + API_VARLIST_PTR, struct.pack("<Q", varlist_ptr_va))
        mu.mem_write(self.api_va + API_LOG_HDR_PTR, struct.pack("<Q", log_hdr_ptr_va))
        mu.mem_write(self.api_va + API_LOG_BUF_PTR, struct.pack("<Q", log_buf_ptr_va))
        mu.mem_write(self.api_va + API_BOOT_REASON, struct.pack("<Q", boot_reason_va))
        mu.mem_write(self.api_va + API_RC_BASE, struct.pack("<Q", rc_base_va))
        mu.mem_write(self.api_va + API_PWR_SEQ_PTR, struct.pack("<Q", self.pwr_seq_va))
        mu.mem_write(self.api_va + API_WDT_BASE, struct.pack("<Q", 0))
        mu.mem_write(self.api_va + API_UI_STATE, struct.pack("<Q", self.ui_state_va if resident else 0))

        mu.hook_add(UC_HOOK_MEM_INVALID, self._on_mem_invalid)

    def _on_mem_invalid(self, uc: Uc, acc: int, addr: int, sz: int, val: int, ud: object) -> bool:
        self.fault = f"mem_invalid acc={acc} addr=0x{addr:X} sz={sz} pc=0x{uc.reg_read(UC_ARM64_REG_PC):X}"
        return False

    def _on_stub(self, uc: Uc, addr: int, sz: int, ud: object) -> None:
        name = self._stub_map.get(addr)
        if name == "info":
            self.infos.append(read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0)))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "memalign":
            self.memalign_calls += 1
            align = max(16, uc.reg_read(UC_ARM64_REG_X0))
            size = uc.reg_read(UC_ARM64_REG_X1)
            if self.fail_rowbuf_alloc and self.memalign_calls >= 2:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                ptr = (self.heap_cur + align - 1) & ~(align - 1)
                if ptr + size <= DIR_HEAP_VA + DIR_HEAP_LEN:
                    self.heap_cur = ptr + size
                    uc.reg_write(UC_ARM64_REG_X0, ptr)
                else:
                    uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "bio_open":
            nm = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            uc.reg_write(UC_ARM64_REG_X0, 0x1001 if nm in ("lk_a", "lk_b") else (0x1002 if nm == "misc" else 0))
        elif name == "bio_read":
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            if h == 0x1001 and off == POLICY_DEFAULT_OFF:
                uc.mem_write(buf, bytes(self.pol_bytes[:ln]))
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif (
                h == 0x1001
                and self.amba_bytes is not None
                and self.asset_off <= off
                and off + ln <= self.asset_off + len(self.amba_bytes)
            ):
                rel = off - self.asset_off
                uc.mem_write(buf, self.amba_bytes[rel : rel + ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif h == 0x1002 and off == 0x800:
                uc.mem_write(buf, bytes(self.misc_bytes[:ln]))
                uc.reg_write(UC_ARM64_REG_X0, ln)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "bio_write":
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            data = bytes(uc.mem_read(buf, ln))
            part = "lk_a" if h == 0x1001 else ("misc" if h == 0x1002 else "?")
            self.bio_writes.append((part, off, data))
            if h == 0x1001 and off == POLICY_DEFAULT_OFF and ln == 32:
                self.pol_bytes[:] = data
            elif h == 0x1002 and off == 0x800 and ln == 32:
                self.misc_bytes[:] = data
            uc.reg_write(UC_ARM64_REG_X0, ln)
        elif name == "bio_close":
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "disp_update":
            self.upd_count += 1
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "key_pressed":
            k = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            uc.reg_write(UC_ARM64_REG_X0, self.key_state.get(k, 0))
        elif name == "current_time":
            self.now_ms += 10
            uc.reg_write(UC_ARM64_REG_X0, self.now_ms)
        elif name == "set_nonrst2":
            self.nonrst2_calls.append(uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif name == "mtk_halt":
            self.halt_calls.append((uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF, uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(UC_ARM64_REG_X0, 0)

    def call(self, event_id: int = 3, arg: int = 0) -> int:
        mu = self.mu
        mu.reg_write(UC_ARM64_REG_SP, DIR_STACK_TOP)
        mu.reg_write(UC_ARM64_REG_LR, self.ret_va)
        mu.reg_write(UC_ARM64_REG_X0, 0)
        mu.reg_write(UC_ARM64_REG_X1, 0)
        mu.reg_write(UC_ARM64_REG_X2, self.api_va)
        mu.reg_write(UC_ARM64_REG_X3, event_id)
        mu.reg_write(UC_ARM64_REG_X4, arg)
        try:
            mu.emu_start(MOD_VA, self.ret_va)
        except UcError as exc:
            if not self.fault:
                self.fault = str(exc)
        return mu.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    def press_vol_up(self) -> None:
        self.key_state[1] = 1
        self.call(3)
        self.key_state[1] = 0
        self.call(3)

    def press_vol_down(self) -> None:
        self.key_state[6] = 1
        self.call(3)
        self.key_state[6] = 0
        self.call(3)

    def press_dual_vol(self) -> None:
        self.key_state[1] = 1
        self.key_state[6] = 1
        self.call(3)
        self.key_state[1] = 0
        self.key_state[6] = 0
        self.call(3)

    def press_power(self) -> None:
        self.pwr_seq += 1
        self.mu.mem_write(self.pwr_seq_va, struct.pack("<I", self.pwr_seq))
        self.call(3)

    def read_rw_u32(self, off: int) -> int:
        return struct.unpack("<I", bytes(self.mu.mem_read(RW_ARENA_BASE + off, 4)))[0]

    def read_rw_u64(self, off: int) -> int:
        return struct.unpack("<Q", bytes(self.mu.mem_read(RW_ARENA_BASE + off, 8)))[0]

    def read_audit_ring(self) -> tuple[int, list[tuple[int, bytes, int, int]]]:
        cnt = self.read_rw_u32(0x188)
        entries: list[tuple[int, bytes, int, int]] = []
        n = min(cnt, 16)
        start = cnt - n
        for idx in range(start, cnt):
            slot = idx & 15
            raw = bytes(self.mu.mem_read(RW_ARENA_BASE + 0x200 + slot * 16, 16))
            seq, tag_b, arg0, arg1 = struct.unpack("<I4sII", raw)
            entries.append((seq, tag_b, arg0, arg1))
        return cnt, entries

    def read_ui_u32(self, off: int) -> int:
        return struct.unpack("<I", bytes(self.mu.mem_read(self.ui_state_va + off, 4)))[0]

    def read_fb_bgra(self) -> bytes:
        return bytes(self.mu.mem_read(DIR_FB_VA, self.fb_bytes_len))

    def read_fb_px(self, x: int, y: int) -> int:
        off = y * self.stride_bytes + x * 4
        return struct.unpack("<I", bytes(self.mu.mem_read(DIR_FB_VA + off, 4)))[0]

    def write_fb_px(self, x: int, y: int, val: int) -> None:
        off = y * self.stride_bytes + x * 4
        self.mu.mem_write(DIR_FB_VA + off, struct.pack("<I", val & 0xFFFFFFFF))

    def poison_fb(self) -> None:
        self.mu.mem_write(DIR_FB_VA, b"\x5A\xA5\x5A\xA5" * (self.fb_bytes_len // 4))

    def to_pil_image(self):
        from PIL import Image

        raw = self.read_fb_bgra()
        img = Image.frombuffer("RGBA", (self.stride_px, self.height), raw, "raw", "BGRA", 0, 1)
        return img.crop((0, 0, self.width, self.height)).convert("RGB")


def run_sltx_loader_e2e(
    syms: dict[str, int],
    body: bytes,
    pol_bytes: bytes,
    *,
    amba_bytes: bytes = _DEFAULT_AMBA_BLOB,
    asset_off: int = AMBIENT_ASSET_OFF,
) -> dict:
    """Verify full build_slotrun_payload -> SLTX unpack -> external AMBA load -> PTE restore -> Ambient execution."""
    pl_run = build_slotrun_payload(syms)
    pkg = pack_slot_module(body)
    misc_raw = make_misc()

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(LK_VA, LK_LEN)
    mu.mem_map(DL_VA, DL_LEN)
    mu.mem_map(STACK_VA, STACK_LEN)
    mu.mem_map(HEAP_VA, max(HEAP_LEN, 0x200000))
    mu.mem_map(RET_VA, 0x10000)
    mu.mem_map(FB_VA, FB_MAP_LEN)

    mu.mem_write(syms["dl_base"], struct.pack("<Q", DL_BASE_ADDR))
    mu.mem_write(syms["dl_max"], struct.pack("<I", 0x08000000))
    mu.mem_write(PA_ALIAS + TTBR1_PA, struct.pack("<Q", L1_PA | 0x3))
    mu.mem_write(PA_ALIAS + L1_PA + 2 * 8, struct.pack("<Q", L2_PA | 0x3))
    mu.mem_write(EXEC_PTE_VA, struct.pack("<Q", ORIG_EXEC_PTE))

    mu.mem_write(syms["gd_ptr"], struct.pack("<Q", GD_OBJ_VA))
    mu.mem_write(syms["fbbase_ptr"], struct.pack("<Q", FB_VA))
    mu.mem_write(GD_OBJ_VA + 0x00, struct.pack("<Q", FB_VA))
    mu.mem_write(GD_OBJ_VA + 0x10, struct.pack("<III", 4, FB_W, FB_H))
    mu.mem_write(syms["boot_reason_ptr"], struct.pack("<I", 0))
    mu.mem_write(syms["rc_base"], struct.pack("<B3xI4xI", 1, 0, 0))
    mu.mem_write(syms["pwr_seq_ptr"], struct.pack("<I", 0))
    mu.mem_write(DL_BASE_ADDR, pl_run)
    mu.mem_write(RET_VA, struct.pack("<I", 0xD503201F))

    stubs = {
        syms["bio_open_label"]: "bio_open",
        syms["bio_read"]: "bio_read",
        syms["bio_close"]: "bio_close",
        syms["info"]: "info",
        syms["disp_update"]: "disp_update",
        syms["key_pressed"]: "key_pressed",
        syms["current_time"]: "current_time",
        syms["memalign"]: "memalign",
    }
    for a in stubs:
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))

    rec = {"infos": [], "fault": None, "returned": False, "heap_cur": HEAP_VA + 0x20000}
    handles = {0x1001: "lk_a", 0x1002: "misc"}

    def on_mem(uc: Uc, acc: int, addr: int, sz: int, val: int, ud: object) -> bool:
        rec["fault"] = f"mem_invalid addr=0x{addr:X} pc=0x{uc.reg_read(UC_ARM64_REG_PC):X}"
        return False

    def on_loader_code(uc: Uc, addr: int, sz: int, ud: object) -> None:
        w = struct.unpack("<I", bytes(uc.mem_read(addr, 4)))[0]
        if w == INSN_MRS_TTBR1_X1:
            uc.reg_write(UC_ARM64_REG_X1, TTBR1_PA)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
        elif w == INSN_MRS_TCR_X2:
            uc.reg_write(UC_ARM64_REG_X2, 0x2B5103590)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
        elif (w & 0xFFFFFFE0) == 0xD50B7E20 or w in (0xD508871F, 0xD508711F):
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)

    def on_stub(uc: Uc, addr: int, sz: int, ud: object) -> None:
        k = stubs[addr]
        if k == "info":
            rec["infos"].append(read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0)))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif k == "memalign":
            align = max(16, uc.reg_read(UC_ARM64_REG_X0))
            size = uc.reg_read(UC_ARM64_REG_X1)
            ptr = (rec["heap_cur"] + align - 1) & ~(align - 1)
            rec["heap_cur"] = ptr + size
            uc.reg_write(UC_ARM64_REG_X0, ptr)
        elif k == "bio_open":
            nm = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            uc.reg_write(UC_ARM64_REG_X0, 0x1001 if nm in ("lk_a", "lk_b") else (0x1002 if nm == "misc" else 0))
        elif k == "bio_read":
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            nm = handles.get(h)
            if nm in ("lk_a", "lk_b") and off == POLICY_DEFAULT_OFF:
                uc.mem_write(buf, pol_bytes[:ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif nm in ("lk_a", "lk_b") and SLTX_DEFAULT_OFF <= off and off + ln <= SLTX_DEFAULT_OFF + len(pkg):
                rel = off - SLTX_DEFAULT_OFF
                uc.mem_write(buf, pkg[rel : rel + ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif nm in ("lk_a", "lk_b") and asset_off <= off and off + ln <= asset_off + len(amba_bytes):
                rel = off - asset_off
                uc.mem_write(buf, amba_bytes[rel : rel + ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif nm == "misc" and off == 0x800:
                uc.mem_write(buf, misc_raw[:ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(UC_ARM64_REG_X0, 0)

    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem)
    mu.hook_add(UC_HOOK_CODE, on_loader_code, begin=DL_BASE_ADDR, end=DL_BASE_ADDR + len(pl_run))
    for a in stubs:
        mu.hook_add(UC_HOOK_CODE, on_stub, begin=a, end=a)

    mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(UC_ARM64_REG_LR, RET_VA)
    try:
        mu.emu_start(DL_BASE_ADDR + 8, RET_VA)
        if mu.reg_read(UC_ARM64_REG_PC) == RET_VA and rec["fault"] is None:
            rec["returned"] = True
    except UcError as exc:
        if not rec["fault"]:
            rec["fault"] = str(exc)

    rec["pte_ok"] = struct.unpack("<Q", bytes(mu.mem_read(EXEC_PTE_VA, 8)))[0] == ORIG_EXEC_PTE
    return rec


def _build_fullscreen_ref_module(
    *,
    device_model: str,
    device_soc: str,
    asset_off: int,
) -> bytes:
    """Assemble an independent reference binary that always calls amb_draw_active_ui instead of amb_redraw_dirty."""
    from core.fbui_ambient import _KS
    from core.fbui_ambient_parts import (
        emit_ambient_event_loop,
        emit_ambient_gfx,
        emit_ambient_rodata,
        emit_ambient_screens,
    )
    from core.fbui_pro_parts import (
        emit_fb_boot,
        emit_gfx_primitives,
        emit_menu_ui,
        emit_uefi_launch,
        resolve_fbui_symbols,
    )

    syms = resolve_fbui_symbols(None)
    ev = emit_ambient_event_loop(
        interactive_ms=0,
        hard_cap_ms=32000,
        initial_page=0,
        initial_sel=0,
        memalign_va=syms.memalign,
        asset_off=asset_off,
    ).replace("bl amb_redraw_dirty", "bl amb_draw_active_ui")
    src = "".join(
        (
            ev,
            emit_uefi_launch(syms),
            emit_fb_boot(syms, "lk_a"),
            emit_ambient_screens(),
            emit_ambient_gfx(),
            emit_menu_ui(),
            emit_gfx_primitives(),
            emit_ambient_rodata("lk_a", device_model=device_model, device_soc=device_soc),
        )
    )
    enc, _cnt = _KS.asm(src, 0)
    assert enc is not None
    return bytes(enc)


def _count_diff_pixels(fb_a: bytes, fb_b: bytes, width: int, height: int, stride_bytes: int) -> tuple[int, tuple[int, int] | None]:
    if fb_a == fb_b:
        return 0, None
    diffs = 0
    first: tuple[int, int] | None = None
    row_bytes = width * 4
    for y in range(height):
        base = y * stride_bytes
        ra = fb_a[base : base + row_bytes]
        rb = fb_b[base : base + row_bytes]
        if ra == rb:
            continue
        for x in range(width):
            px_off = x * 4
            if ra[px_off : px_off + 4] != rb[px_off : px_off + 4]:
                if first is None:
                    first = (x, y)
                diffs += 1
    return diffs, first


def _make_contact_sheet(images: list, titles: list[str], out_path: Path, *, cols: int, cell_w: int) -> None:
    from PIL import Image, ImageDraw

    resized = []
    for im in images:
        scale = cell_w / im.width
        nh = max(1, int(round(im.height * scale)))
        resized.append(im.resize((cell_w, nh), Image.Resampling.LANCZOS))

    pad = 28
    hdr_h = 36
    rows = (len(resized) + cols - 1) // cols
    row_h = max(im.height for im in resized) + hdr_h + pad
    sheet_w = cols * cell_w + (cols + 1) * pad
    sheet_h = rows * row_h + pad
    canvas = Image.new("RGB", (sheet_w, sheet_h), (14, 17, 24))
    draw = ImageDraw.Draw(canvas)

    for idx, (im, title) in enumerate(zip(resized, titles)):
        r = idx // cols
        c = idx % cols
        x = pad + c * (cell_w + pad)
        y = pad + r * row_h
        draw.text((x + 6, y + 6), title, fill=(210, 224, 248))
        canvas.paste(im, (x, y + hdr_h))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_path, optimize=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline ARM64 Unicorn verification for Ambient FBUI v9.2")
    ap.add_argument("--render-dir", type=Path, default=None, help="Directory to write 3 visual preview contact sheets")
    args = ap.parse_args(argv)

    fails = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal fails
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {name:<46s} {detail}")
        if not ok:
            fails += 1

    print("=" * 78)
    print("lk-forge Ambient FBUI (#6 Deep Space Aurora v9.2) Offline Verification")
    print("=" * 78)

    profile_path = ROOT / "profiles" / "z8-v24-public.toml"
    syms = load_syms_from_profile(profile_path)
    dev_info = load_device_info_from_profile(profile_path)

    # 1. Policy bit8..10 contract
    pol_def = decode_policy(encode_policy(DEFAULT_POLICY_FLAGS))
    fv = decode_policy_flags(pol_def["flags"])
    check(
        "1. POLICY bit8..10 defaults",
        fv["fallback_ro"] and fv["preloader_ro"] and (not fv["ui_classic"]) and fv["ui_theme"] == "ambient",
        f"flags=0x{pol_def['flags']:X} ui={fv['ui_theme']}",
    )

    # 2. Build module, check SLTX cap, AMBA v2 CRC32, and slot_ctl chunked install plan
    mod_amb = build_fbui_ambient_module(
        interactive_ms=0,
        device_model=str(dev_info["model"]),
        device_soc=str(dev_info["soc"]),
        asset_off=int(dev_info["ambient_asset_off"]),
    )
    pkg = pack_slot_module(mod_amb)
    ver = verify_slot_package(pkg)
    amba_blob = build_ambient_asset_blob()
    plan = build_ambient_install_plan(
        syms,
        work_slot="lk_a",
        wait_ms=0,
        device_model=str(dev_info["model"]),
        device_soc=str(dev_info["soc"]),
        asset_off=int(dev_info["ambient_asset_off"]),
    )
    plan_ok = (
        len(plan) >= 2
        and plan[-1][1] == SLTX_DEFAULT_OFF
        and all(off >= AMBIENT_ASSET_OFF and off + SLOTWRITE_CHUNK_MAX <= POLICY_DEFAULT_OFF for _l, off, _p in plan[:-1])
    )
    check(
        "2. SLTX cap + AMBA v2 + chunked plan",
        len(mod_amb) <= SLTX_MAX_BODY and ver["valid"] and ver["body"] == mod_amb and plan_ok,
        f"SLTX={len(mod_amb)} B (headroom {SLTX_MAX_BODY - len(mod_amb)} B), AMBA={len(amba_blob)} B, steps={len(plan)}",
    )

    # 3. Portrait 1080x2388 Normal / Debug / Crash states
    h_norm = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        misc_bytes=make_misc(b"_a", 0x7F, 0x7E),
        product=str(dev_info["model"]),
    )
    h_norm.call(3)
    img_norm = h_norm.to_pil_image() if h_norm.fault is None else None
    check(
        "3. Portrait Normal (1080x2388)",
        h_norm.fault is None and h_norm.upd_count == 1 and h_norm.read_rw_u32(0x164) == 0,
        f"upd={h_norm.upd_count} theme={h_norm.read_rw_u32(0x164)} fault={h_norm.fault}",
    )

    h_dbg = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS | FLAG_DEBUG_LOG),
        misc_bytes=make_misc(b"_a", 0x7F, 0x7E),
        product=str(dev_info["model"]),
    )
    h_dbg.call(3)
    img_dbg = h_dbg.to_pil_image() if h_dbg.fault is None else None
    check(
        "4. Portrait Debug superset (1080x2388)",
        h_dbg.fault is None and h_dbg.upd_count == 1 and h_dbg.read_rw_u32(0x164) == 0,
        f"upd={h_dbg.upd_count} fault={h_dbg.fault}",
    )

    h_crash = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        misc_bytes=make_misc(b"_a", 0x6F, 0x7E),  # tries=6/7
        product=str(dev_info["model"]),
        boot_reason=4,
        rc_exp_type=1,  # panic/WDT crash detected
    )
    h_crash.call(3)
    h_crash.press_vol_up()  # highlight Tools & Settings (sel=4)
    img_crash = h_crash.to_pil_image() if h_crash.fault is None else None
    check(
        "5. Portrait Crash summary (1080x2388)",
        h_crash.fault is None and h_crash.read_ui_u32(0x04) == 4,
        f"sel={h_crash.read_ui_u32(0x04)} upd={h_crash.upd_count} fault={h_crash.fault}",
    )

    # 6. Interactive Resident Key State Machine
    h_fsm = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        misc_bytes=make_misc(b"_a", 0x7F, 0x7E),
        product=str(dev_info["model"]),
    )
    h_fsm.call(3)
    h_fsm.press_vol_up()
    h_fsm.press_power()
    h_fsm.press_vol_down()  # row 1 ("Boot Config")
    img_tools = h_fsm.to_pil_image() if h_fsm.fault is None else None
    tools_ok = h_fsm.fault is None and h_fsm.read_rw_u32(0x154) == 1 and h_fsm.read_ui_u32(0x04) == 1
    check("6a. FSM Main -> Tools & Settings", tools_ok, f"page={h_fsm.read_rw_u32(0x154)} sel={h_fsm.read_ui_u32(0x04)}")

    h_fsm.press_power()     # Enter Boot Config (page=2, sel=0 Back bar)
    h_fsm.press_vol_down()  # sel=1 (Auto Boot)
    h_fsm.press_vol_down()  # sel=2 (Debug)
    img_cfg = h_fsm.to_pil_image() if h_fsm.fault is None else None
    h_fsm.press_power()     # Toggle FLAG_DEBUG_LOG ON -> real bio_write to lk_a@0x7F0000
    pol_after_dbg = decode_policy(bytes(h_fsm.pol_bytes))
    cfg_ok = h_fsm.fault is None and h_fsm.read_rw_u32(0x154) == 2 and bool(pol_after_dbg["flags"] & FLAG_DEBUG_LOG)
    check(
        "6b. FSM Boot Config live POLICY write",
        cfg_ok,
        f"page={h_fsm.read_rw_u32(0x154)} flags=0x{pol_after_dbg['flags']:X} writes={len(h_fsm.bio_writes)}",
    )

    h_fsm.press_dual_vol()  # VOL+&VOL- dual-key force-back -> Tools (page=1)
    dual_ok = h_fsm.fault is None and h_fsm.read_rw_u32(0x154) == 1
    check("6c. FSM VOL+&VOL- dual-key force-back", dual_ok, f"page={h_fsm.read_rw_u32(0x154)}")

    h_fsm.press_power()     # Open Slot Switch Modal (page=3, choice=0 Cancel)
    img_modal = h_fsm.to_pil_image() if h_fsm.fault is None else None
    h_fsm.press_vol_down()  # choice=1 Confirm
    h_fsm.press_power()     # Execute A -> B switch in misc@0x800
    misc_crc_ok = struct.unpack_from("<I", h_fsm.misc_bytes, 28)[0] == (zlib.crc32(bytes(h_fsm.misc_bytes[:28])) & 0xFFFFFFFF)
    slot_ok = h_fsm.fault is None and h_fsm.misc_bytes[0:2] == b"_b" and misc_crc_ok and h_fsm.read_rw_u32(0x154) == 1
    check(
        "6d. FSM Slot Switch Modal -> misc@0x800",
        slot_ok,
        f"suffix={bytes(h_fsm.misc_bytes[0:2])!r} crc_ok={misc_crc_ok} page={h_fsm.read_rw_u32(0x154)}",
    )

    h_fsm.press_vol_down()
    h_fsm.press_vol_down()
    h_fsm.press_vol_down()  # row 3 (Theme Style)
    h_fsm.press_power()
    pol_after_theme = decode_policy(bytes(h_fsm.pol_bytes))
    theme_ok = (
        h_fsm.fault is None
        and bool(pol_after_theme["flags"] & FLAG_UI_CLASSIC)
        and h_fsm.read_rw_u32(0x164) == 1
        and "FBUI:THEME_CLASSIC" in h_fsm.infos
    )
    check(
        "6e. FSM Theme toggle -> Classic ABL",
        theme_ok,
        f"flags=0x{pol_after_theme['flags']:X} theme={h_fsm.read_rw_u32(0x164)} infos={h_fsm.infos}",
    )

    # 7. Boot-time FLAG_UI_CLASSIC=1 selects Classic ABL directly
    h_cl = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC),
        resident=False,
    )
    h_cl.call(3)
    cl_px = h_cl.read_fb_bgra()[:4]
    check(
        "7. FLAG_UI_CLASSIC=1 -> Classic ABL",
        h_cl.fault is None and "FBUI:PRO_DONE" in h_cl.infos and cl_px == b"\x00\x00\x00\xff",
        f"infos={h_cl.infos} top_px={cl_px.hex()}",
    )

    # 8a. Negative control: Missing AMBA@0x720000 fails closed to Classic ABL
    h_miss = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        amba_bytes=None,
        resident=False,
    )
    h_miss.call(3)
    check(
        "8a. NEGATIVE: Missing AMBA -> fail-closed",
        h_miss.fault is None and "FBUI:AMB_FALLBACK_CLASSIC" in h_miss.infos and "FBUI:PRO_DONE" in h_miss.infos,
        f"infos={h_miss.infos}",
    )

    # 8b. Negative control: Corrupt AMBA CRC32 fails closed to Classic ABL
    h_bad = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        amba_bytes=build_ambient_asset_blob(corrupt_crc=True),
        resident=False,
    )
    h_bad.call(3)
    check(
        "8b. NEGATIVE: Corrupt AMBA CRC -> fail-closed",
        h_bad.fault is None and "FBUI:AMB_FALLBACK_CLASSIC" in h_bad.infos and "FBUI:PRO_DONE" in h_bad.infos,
        f"infos={h_bad.infos}",
    )

    # 8c. Negative control: Small screen (480x800 portrait & 800x600 landscape) fails closed to Classic ABL
    h_sm_p = DirectAmbientHarness(mod_amb, width=480, height=800, resident=False)
    h_sm_p.call(3)
    h_sm_l = DirectAmbientHarness(mod_amb, width=800, height=600, resident=False)
    h_sm_l.call(3)
    check(
        "8c. NEGATIVE: Small screen -> fail-closed",
        h_sm_p.fault is None
        and h_sm_l.fault is None
        and "FBUI:AMB_FALLBACK_CLASSIC" in h_sm_p.infos
        and "FBUI:PRO_DONE" in h_sm_p.infos
        and "FBUI:AMB_FALLBACK_CLASSIC" in h_sm_l.infos
        and "FBUI:PRO_DONE" in h_sm_l.infos,
        f"portrait={h_sm_p.infos} landscape={h_sm_l.infos}",
    )

    # 9. Generalization: runtime getvar("product") override vs fallback + custom SoC + custom asset_off
    custom_off = 0x730000
    mod_gen = build_fbui_ambient_module(
        interactive_ms=0,
        device_model="FallbackPhone",
        device_soc="MT6989",
        asset_off=custom_off,
    )
    h_rt = DirectAmbientHarness(mod_gen, asset_off=custom_off, product="RuntimeDev-X")
    h_rt.call(3)
    h_fb = DirectAmbientHarness(mod_gen, asset_off=custom_off, product="unknown")
    h_fb.call(3)
    # Hero model pixel region (x=168..620, y=220..290) must differ between RuntimeDev-X and FallbackPhone
    rt_img = h_rt.to_pil_image() if h_rt.fault is None else None
    fb_img = h_fb.to_pil_image() if h_fb.fault is None else None
    hero_differs = (
        rt_img is not None
        and fb_img is not None
        and rt_img.crop((168, 220, 620, 290)).tobytes() != fb_img.crop((168, 220, 620, 290)).tobytes()
    )
    check(
        "9. Generalization: getvar(product) + asset_off",
        h_rt.fault is None and h_fb.fault is None and hero_differs,
        f"off=0x{custom_off:X} rt_fault={h_rt.fault} fb_fault={h_fb.fault} hero_diff={hero_differs}",
    )

    # 10. EVT_EARLY_INIT RLE 4bpp pixel parity against Classic ABL
    mod_pro = build_fbui_pro_module(interactive_ms=0)
    h_ee_amb = DirectAmbientHarness(mod_amb, pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS))
    h_ee_pro = DirectAmbientHarness(mod_pro, pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS))
    h_ee_amb.call(1)
    h_ee_pro.call(1)
    fb_ee_amb = h_ee_amb.read_fb_bgra()
    fb_ee_pro = h_ee_pro.read_fb_bgra()
    nz_pixels = sum(1 for i in range(0, len(fb_ee_amb), 16) if fb_ee_amb[i : i + 4] != b"\x00\x00\x00\x00")
    check(
        "10. EVT_EARLY_INIT RLE 4bpp pixel parity",
        h_ee_amb.fault is None and h_ee_pro.fault is None and fb_ee_amb == fb_ee_pro and nz_pixels > 0,
        f"exact_match={fb_ee_amb == fb_ee_pro} sample_nz={nz_pixels}",
    )

    # 11. Tablet Landscape 2560x1600 Adaptive Split Layout (runtime getvar("product")="iQOO Pad")
    h_tab_n = DirectAmbientHarness(
        mod_amb,
        width=2560,
        height=1600,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        product="iQOO Pad",
    )
    h_tab_n.call(3)
    img_tab_n = h_tab_n.to_pil_image() if h_tab_n.fault is None else None
    check(
        "11a. Tablet Landscape Normal (2560x1600)",
        h_tab_n.fault is None and h_tab_n.upd_count == 1,
        f"upd={h_tab_n.upd_count} fault={h_tab_n.fault}",
    )

    h_tab_d = DirectAmbientHarness(
        mod_amb,
        width=2560,
        height=1600,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS | FLAG_DEBUG_LOG),
        product="iQOO Pad",
    )
    h_tab_d.call(3)
    img_tab_d = h_tab_d.to_pil_image() if h_tab_d.fault is None else None
    check(
        "11b. Tablet Landscape Debug (2560x1600)",
        h_tab_d.fault is None and h_tab_d.upd_count == 1,
        f"upd={h_tab_d.upd_count} fault={h_tab_d.fault}",
    )

    # 12. End-to-end SLTX loader (build_slotrun_payload + external AMBA@0x720000 + PTE restore)
    e2e = run_sltx_loader_e2e(syms, mod_amb, encode_policy(DEFAULT_POLICY_FLAGS))
    check(
        "12. SLTX loader e2e + AMBA@0x720000 + PTE",
        e2e["returned"] and e2e["fault"] is None and e2e["pte_ok"] and e2e["infos"] == ["FBUI:AMBIENT_DONE", "SLTX:DONE"],
        f"infos={e2e['infos']} pte_ok={e2e['pte_ok']} fault={e2e['fault']}",
    )

    # 13. Dirty-row 0-diff-pixel equivalence vs fresh full-screen redraw + canary proof (all pages/modals)
    mod_ref_full = _build_fullscreen_ref_module(
        device_model=str(dev_info["model"]),
        device_soc=str(dev_info["soc"]),
        asset_off=int(dev_info["ambient_asset_off"]),
    )

    def run_dirty_equiv(
        label: str,
        *,
        setup_steps: list[str],
        dirty_steps: list[str],
        canary_xy: tuple[int, int] = (20, 20),
        width: int = 1080,
        height: int = 2388,
        pol_flags: int = DEFAULT_POLICY_FLAGS,
        boot_reason: int = 0,
        rc_exp_type: int = 0,
        product: str = str(dev_info["model"]),
        fail_rowbuf_alloc: bool = False,
        check_rowbuf: bool = True,
    ) -> tuple[DirectAmbientHarness, bool]:
        kw = dict(
            width=width,
            height=height,
            pol_bytes=encode_policy(pol_flags),
            misc_bytes=make_misc(b"_a", 0x6F if rc_exp_type else 0x7F, 0x7E),
            product=product,
            boot_reason=boot_reason,
            rc_exp_type=rc_exp_type,
        )
        hd = DirectAmbientHarness(mod_amb, fail_rowbuf_alloc=fail_rowbuf_alloc, **kw)
        hf = DirectAmbientHarness(mod_ref_full, **kw)
        hd.call(3)
        hf.call(3)

        def apply_step(h: DirectAmbientHarness, st: str) -> None:
            if st == "vup":
                h.press_vol_up()
            elif st == "vdn":
                h.press_vol_down()
            elif st == "pwr":
                h.press_power()
            elif st == "dual":
                h.press_dual_vol()
            else:
                raise ValueError(st)

        for st in setup_steps:
            apply_step(hd, st)
            apply_step(hf, st)

        # Plant canary pixel outside dirty band to prove zero full-screen clear/redraw
        cx, cy = canary_xy
        orig_canary = hd.read_fb_px(cx, cy)
        canary_val = (orig_canary ^ 0x0055AA33) | 0xFF000000
        hd.write_fb_px(cx, cy, canary_val)

        # Poison full-screen reference FB before final step to guarantee it redraws every pixel from scratch
        for idx, st in enumerate(dirty_steps):
            apply_step(hd, st)
            if idx == len(dirty_steps) - 1:
                hf.poison_fb()
            apply_step(hf, st)

        canary_intact = hd.read_fb_px(cx, cy) == canary_val
        hd.write_fb_px(cx, cy, orig_canary)  # restore canary pixel before full-FB byte comparison

        diffs, first_xy = _count_diff_pixels(hd.read_fb_bgra(), hf.read_fb_bgra(), width, height, hd.stride_bytes)
        rb_ptr = hd.read_rw_u64(0x178)
        rb_oom = hd.read_rw_u32(0x184)
        if check_rowbuf:
            rb_ok = (rb_ptr == 0 and rb_oom == 1) if fail_rowbuf_alloc else (rb_ptr != 0 and rb_oom == 0)
        else:
            rb_ok = True
        ok = hd.fault is None and hf.fault is None and canary_intact and diffs == 0 and rb_ok
        check(
            label,
            ok,
            f"diffs={diffs} first={first_xy} canary={canary_intact} rb=0x{rb_ptr:X} oom={rb_oom} fault={hd.fault}",
        )
        return hd, ok

    run_dirty_equiv(
        "13a. Dirty 0-diff: Portrait Main Normal",
        setup_steps=[],
        dirty_steps=["vdn", "vdn", "vup"],
        canary_xy=(24, 24),
    )
    run_dirty_equiv(
        "13b. Dirty 0-diff: Portrait Main Debug+KEYS",
        setup_steps=[],
        dirty_steps=["vdn", "vup"],
        canary_xy=(24, 24),
        pol_flags=DEFAULT_POLICY_FLAGS | FLAG_DEBUG_LOG,
    )
    run_dirty_equiv(
        "13c. Dirty 0-diff: Portrait Main Crash",
        setup_steps=[],
        dirty_steps=["vup", "vdn"],
        canary_xy=(24, 24),
        boot_reason=4,
        rc_exp_type=1,
    )
    run_dirty_equiv(
        "13d. Dirty 0-diff: Tools & Settings",
        setup_steps=["vup", "pwr"],
        dirty_steps=["vdn", "vdn", "vup"],
        canary_xy=(24, 24),
    )
    run_dirty_equiv(
        "13e. Dirty 0-diff: Boot Config focus+toggle",
        setup_steps=["vup", "pwr", "vdn", "pwr"],
        dirty_steps=["vdn", "vdn", "pwr", "vup", "pwr"],
        canary_xy=(24, 24),
    )
    run_dirty_equiv(
        "13f. Dirty 0-diff: Slot Switch Modal",
        setup_steps=["vup", "pwr", "pwr"],
        dirty_steps=["vdn", "vup", "vdn"],
        canary_xy=(24, 24),
    )
    run_dirty_equiv(
        "13g. Dirty 0-diff: Action Confirm Modal",
        setup_steps=["vup", "pwr", "vdn", "vdn", "vdn", "vdn", "pwr"],
        dirty_steps=["vdn", "vup", "vdn"],
        canary_xy=(24, 24),
    )
    run_dirty_equiv(
        "13h. Dirty 0-diff: Tablet Landscape Normal",
        setup_steps=[],
        dirty_steps=["vdn", "vdn", "vup"],
        canary_xy=(32, 32),
        width=2560,
        height=1600,
        product="iQOO Pad",
    )
    run_dirty_equiv(
        "13i. Dirty 0-diff: Tablet Landscape Debug+KEYS",
        setup_steps=[],
        dirty_steps=["vdn", "vup"],
        canary_xy=(32, 32),
        width=2560,
        height=1600,
        pol_flags=DEFAULT_POLICY_FLAGS | FLAG_DEBUG_LOG,
        product="iQOO Pad",
    )
    run_dirty_equiv(
        "13j. Dirty 0-diff: Classic Boot Config (1080p)",
        setup_steps=["vup", "pwr"],
        dirty_steps=["vdn", "pwr", "vup", "pwr", "vdn", "vdn"],
        canary_xy=(24, 24),
        pol_flags=DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC,
        check_rowbuf=False,
    )
    run_dirty_equiv(
        "13k. Dirty 0-diff: Classic Boot Config (Tablet)",
        setup_steps=["vup", "pwr"],
        dirty_steps=["vdn", "pwr", "vdn", "vup"],
        canary_xy=(32, 32),
        width=2560,
        height=1600,
        pol_flags=DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC,
        product="iQOO Pad",
        check_rowbuf=False,
    )

    # 14. OOM fallback: memalign returns 0 for rowbuf -> direct-to-FB fallback with 0 diff pixels & zero faults
    run_dirty_equiv(
        "14a. OOM fallback: Main Debug+KEYS (0-diff)",
        setup_steps=[],
        dirty_steps=["vdn", "vup"],
        canary_xy=(24, 24),
        pol_flags=DEFAULT_POLICY_FLAGS | FLAG_DEBUG_LOG,
        fail_rowbuf_alloc=True,
    )
    run_dirty_equiv(
        "14b. OOM fallback: Boot Config toggle (0-diff)",
        setup_steps=["vup", "pwr", "vdn", "pwr"],
        dirty_steps=["vdn", "pwr"],
        canary_xy=(24, 24),
        fail_rowbuf_alloc=True,
    )
    run_dirty_equiv(
        "14c. OOM fallback: Slot Switch Modal (0-diff)",
        setup_steps=["vup", "pwr", "pwr"],
        dirty_steps=["vdn"],
        canary_xy=(24, 24),
        fail_rowbuf_alloc=True,
    )

    # 15. Audit ring verification (PLCY, SLOT, THME from Test 6 + RSET via Reset Retries)
    audit_cnt, audit_entries = h_fsm.read_audit_ring()
    tags = [e[1] for e in audit_entries]
    seqs = [e[0] for e in audit_entries]
    h_rset = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        misc_bytes=make_misc(b"_a", 0x3F, 0x3E),
        product=str(dev_info["model"]),
    )
    h_rset.call(3)
    h_rset.press_vol_up()
    h_rset.press_power()  # Tools
    for _ in range(4):
        h_rset.press_vol_down()  # row 4 = Reset Retries
    h_rset.press_power()  # Action Confirm Modal
    h_rset.press_vol_down()  # Confirm
    h_rset.press_power()  # Execute Reset Retries
    rset_cnt, rset_entries = h_rset.read_audit_ring()
    audit_ok = (
        audit_cnt == 4
        and seqs == [1, 2, 3, 4]
        and tags == [b"PLCY", b"SLOT", b"PLCY", b"THME"]
        and rset_cnt == 1
        and rset_entries[0][1] == b"RSET"
        and rset_entries[0][2] == 7
        and "FBUI:RESET_TRIES" in h_rset.infos
        and (h_rset.misc_bytes[0x0C] & 0x70) == 0x70
    )
    check(
        "15. Audit ring (PLCY/SLOT/THME/RSET + INFO)",
        audit_ok,
        f"fsm_tags={tags} rset={rset_entries} infos={h_rset.infos}",
    )

    # 16a. End-to-end round-trip: Ambient -> Classic -> Boot Config -> toggle POLICY -> Switch to Modern UI -> Ambient
    h_rt_ui = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS),
        misc_bytes=make_misc(b"_a", 0x7F, 0x7E),
        product=str(dev_info["model"]),
    )
    h_rt_ui.call(3)
    # Ambient Main -> Tools -> row 3 (Theme Style) -> Power -> Classic ABL
    h_rt_ui.press_vol_up()
    h_rt_ui.press_power()
    for _ in range(3):
        h_rt_ui.press_vol_down()
    h_rt_ui.press_power()
    rt_classic_ok = (
        h_rt_ui.fault is None
        and h_rt_ui.read_rw_u32(0x164) == 1
        and "FBUI:THEME_CLASSIC" in h_rt_ui.infos
        and bool(decode_policy(bytes(h_rt_ui.pol_bytes))["flags"] & FLAG_UI_CLASSIC)
    )
    # Classic carousel: VOL+ wraps 0 -> 4 (Boot Config), Power enters Boot Config (in_dialog=2, row=0)
    h_rt_ui.press_vol_up()
    h_rt_ui.press_power()
    rt_in_cfg = h_rt_ui.read_ui_u32(0x04) == 4 and h_rt_ui.read_ui_u32(0x08) == 2 and h_rt_ui.read_ui_u32(0x0C) == 0
    # Toggle row 0 (AUTO_BOOT) and row 1 (DEBUG_MODE)
    h_rt_ui.press_power()
    h_rt_ui.press_vol_down()
    h_rt_ui.press_power()
    pol_mid = decode_policy(bytes(h_rt_ui.pol_bytes))
    rt_toggles_ok = (
        pol_mid["valid"]
        and bool(pol_mid["flags"] & FLAG_AUTO_BOOT)
        and bool(pol_mid["flags"] & FLAG_DEBUG_LOG)
        and bool(pol_mid["flags"] & FLAG_FBUI_FOOTER)
    )
    # Navigate row 1 -> row 7 (Switch to Modern UI) and press Power
    for _ in range(6):
        h_rt_ui.press_vol_down()
    h_rt_ui.press_power()
    pol_back = decode_policy(bytes(h_rt_ui.pol_bytes))
    rt_audit_cnt, rt_audit_entries = h_rt_ui.read_audit_ring()
    rt_tags = [e[1] for e in rt_audit_entries]
    rt_modern_ok = (
        h_rt_ui.fault is None
        and pol_back["valid"]
        and (pol_back["flags"] & FLAG_UI_CLASSIC) == 0
        and bool(pol_back["flags"] & FLAG_AUTO_BOOT)
        and bool(pol_back["flags"] & FLAG_DEBUG_LOG)
        and h_rt_ui.read_rw_u32(0x164) == 0
        and h_rt_ui.read_rw_u32(0x154) == 0
        and h_rt_ui.read_ui_u32(0x08) == 0
        and "FBUI:THEME_AMBIENT" in h_rt_ui.infos
        and rt_audit_cnt == 6
        and rt_tags == [b"PLCY", b"THME", b"PLCY", b"PLCY", b"PLCY", b"THME"]
    )
    check(
        "16a. Round-trip Ambient<->Classic Boot Config",
        rt_classic_ok and rt_in_cfg and rt_toggles_ok and rt_modern_ok,
        f"theme={h_rt_ui.read_rw_u32(0x164)} flags=0x{pol_back['flags']:X} tags={rt_tags} infos={h_rt_ui.infos}",
    )

    # 16b. Fail-closed Switch to Modern UI in Classic Boot Config when AMBA is missing
    h_fc_miss = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC),
        amba_bytes=None,
        product=str(dev_info["model"]),
    )
    h_fc_miss.call(3)
    h_fc_miss.press_vol_up()   # sel = 4 (Boot Config)
    h_fc_miss.press_power()    # enter Boot Config (in_dialog = 2, row = 0)
    for _ in range(7):
        h_fc_miss.press_vol_down()  # row 7 = Switch to Modern UI
    h_fc_miss.press_power()
    pol_fc_miss = decode_policy(bytes(h_fc_miss.pol_bytes))
    fc_miss_ok = (
        h_fc_miss.fault is None
        and pol_fc_miss["valid"]
        and (pol_fc_miss["flags"] & FLAG_UI_CLASSIC) == 0
        and h_fc_miss.read_rw_u32(0x164) == 1
        and h_fc_miss.read_ui_u32(0x08) == 2
        and h_fc_miss.read_ui_u32(0x0C) == 7
        and "FBUI:AMB_FALLBACK_CLASSIC" in h_fc_miss.infos
        and "FBUI:THEME_AMBIENT" not in h_fc_miss.infos
    )
    check(
        "16b. NEGATIVE: Classic->Modern missing AMBA",
        fc_miss_ok,
        f"theme={h_fc_miss.read_rw_u32(0x164)} dlg={h_fc_miss.read_ui_u32(0x08)} row={h_fc_miss.read_ui_u32(0x0C)} flags=0x{pol_fc_miss['flags']:X}",
    )

    # 16c. Fail-closed Switch to Modern UI in Classic Boot Config when AMBA CRC32 is corrupt
    h_fc_crc = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC),
        amba_bytes=build_ambient_asset_blob(corrupt_crc=True),
        product=str(dev_info["model"]),
    )
    h_fc_crc.call(3)
    h_fc_crc.press_vol_up()
    h_fc_crc.press_power()
    for _ in range(7):
        h_fc_crc.press_vol_down()
    h_fc_crc.press_power()
    pol_fc_crc = decode_policy(bytes(h_fc_crc.pol_bytes))
    fc_crc_ok = (
        h_fc_crc.fault is None
        and pol_fc_crc["valid"]
        and (pol_fc_crc["flags"] & FLAG_UI_CLASSIC) == 0
        and h_fc_crc.read_rw_u32(0x164) == 1
        and h_fc_crc.read_ui_u32(0x08) == 2
        and h_fc_crc.read_ui_u32(0x0C) == 7
        and "FBUI:AMB_FALLBACK_CLASSIC" in h_fc_crc.infos
        and "FBUI:THEME_AMBIENT" not in h_fc_crc.infos
    )
    check(
        "16c. NEGATIVE: Classic->Modern corrupt AMBA",
        fc_crc_ok,
        f"theme={h_fc_crc.read_rw_u32(0x164)} dlg={h_fc_crc.read_ui_u32(0x08)} row={h_fc_crc.read_ui_u32(0x0C)} flags=0x{pol_fc_crc['flags']:X}",
    )

    # 17. Runtime CAP_WRITE_GUARD=0 hides & skips FALLBACK_RO (bit8) and PRELOADER_RO (bit9)
    #     in BOTH Ambient Page 2 and embedded Classic Boot Config
    init_cap0 = DEFAULT_POLICY_FLAGS
    h_cap0 = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(init_cap0),
        product=str(dev_info["model"]),
        cap_flags=0,
    )
    h_cap0.call(3)
    # Enter Tools (sel=4 on Main) -> row 1 (Boot Config)
    h_cap0.press_vol_up()
    h_cap0.press_power()
    h_cap0.press_vol_down()
    h_cap0.press_power()
    amb_dn_seq = [h_cap0.read_ui_u32(0x04)]
    for _ in range(6):
        h_cap0.press_vol_down()
        amb_dn_seq.append(h_cap0.read_ui_u32(0x04))
    amb_up_seq = [h_cap0.read_ui_u32(0x04)]
    for _ in range(6):
        h_cap0.press_vol_up()
        amb_up_seq.append(h_cap0.read_ui_u32(0x04))
    # Navigate to LOCK_BADGE (row 5) and toggle it; verify bit8/bit9 untouched
    for _ in range(3):
        h_cap0.press_vol_down()  # 0 -> 1 -> 2 -> 5
    sel_at_lock = h_cap0.read_ui_u32(0x04)
    h_cap0.press_power()
    pol_cap0 = decode_policy(bytes(h_cap0.pol_bytes))
    amb_cap0_ok = (
        h_cap0.fault is None
        and amb_dn_seq == [0, 1, 2, 5, 6, 7, 0]
        and amb_up_seq == [0, 7, 6, 5, 2, 1, 0]
        and sel_at_lock == 5
        and pol_cap0["valid"]
        and (pol_cap0["flags"] & FLAG_LOCK_BADGE) == 0
        and (pol_cap0["flags"] & (FLAG_FALLBACK_RO | FLAG_PRELOADER_RO))
        == (init_cap0 & (FLAG_FALLBACK_RO | FLAG_PRELOADER_RO))
    )
    # Also test embedded Classic ABL Boot Config with cap_flags=0
    h_cl0 = DirectAmbientHarness(
        mod_amb,
        pol_bytes=encode_policy(init_cap0 | FLAG_UI_CLASSIC),
        product=str(dev_info["model"]),
        cap_flags=0,
    )
    h_cl0.call(3)
    h_cl0.press_vol_up()
    h_cl0.press_power()  # enter Classic Boot Config (row 0)
    cl_dn_seq = [h_cl0.read_ui_u32(0x0C)]
    for _ in range(7):
        h_cl0.press_vol_down()
        cl_dn_seq.append(h_cl0.read_ui_u32(0x0C))
    cl_up_seq = [h_cl0.read_ui_u32(0x0C)]
    for _ in range(7):
        h_cl0.press_vol_up()
        cl_up_seq.append(h_cl0.read_ui_u32(0x0C))
    cl_cap0_ok = (
        h_cl0.fault is None
        and cl_dn_seq == [0, 1, 4, 5, 6, 7, 8, 0]
        and cl_up_seq == [0, 8, 7, 6, 5, 4, 1, 0]
    )
    check(
        "17. CAP_WRITE_GUARD=0 hides bit8/bit9 (Amb+Cl)",
        amb_cap0_ok and cl_cap0_ok,
        f"amb_dn={amb_dn_seq} cl_dn={cl_dn_seq} flags=0x{pol_cap0['flags']:X}",
    )

    # Optional: save the 3 visual preview contact sheets from REAL ARM64 Unicorn framebuffers
    if args.render_dir is not None and all(
        x is not None for x in (img_norm, img_dbg, img_crash, img_tools, img_cfg, img_modal, img_tab_n, img_tab_d)
    ):
        _make_contact_sheet(
            [img_norm, img_dbg, img_crash],
            ["Normal (Slot A, 1080x2388)", "Debug Superset (LOG_STORE + KEYS)", "Crash Summary (Ruby + Forensics)"],
            args.render_dir / "ambient-main-3states.png",
            cols=3,
            cell_w=420,
        )
        _make_contact_sheet(
            [img_tools, img_cfg, img_modal],
            ["Tools & Settings (6 items)", "Boot Config (Grouped + Back Bar)", "Slot Switch Modal (Narrow 752x740)"],
            args.render_dir / "ambient-submenus-3up.png",
            cols=3,
            cell_w=420,
        )
        _make_contact_sheet(
            [img_tab_n, img_tab_d],
            ["Tablet Landscape Normal (2560x1600)", "Tablet Landscape Debug (2560x1600)"],
            args.render_dir / "ambient-tablet-2up.png",
            cols=1,
            cell_w=1120,
        )
        print(f"\nSaved 3 ARM64 Unicorn preview contact sheets to {args.render_dir}")

    print("=" * 78)
    print(f"VERDICT: {'PASS' if fails == 0 else f'FAIL ({fails})'}")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
