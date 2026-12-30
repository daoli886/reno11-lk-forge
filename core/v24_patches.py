#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/v24_patches.py -- Universal two-stage boot slot loader & live dputc dispatcher (M4).

Zero business logic in mirror caves: ALL early-boot logging, logos, menus, and tools live in
hot-swappable slot modules on the declared work slot at 0x700000.

Layout (zero overlap, all verified .text zero caves):
  1. Static 208 B L1 API table @ bin 0x005B0..0x00680 (26 x u64, passed in x2).
  2. Universal 3-entry boot_slot_loader @ bin 0x00C90..0x01000 (<=880 B, reuses crc32@0x9BC):
     - Entry 0 (+0x00, hooks bin@0x02608 `bl 0x3D8FC` drv_video_init):
         Replays drv_video_init(). Verifies POLICY@work_slot:0x7F0000 + SLTX@work_slot:0x700000 double
         CRC32. Allocates an exclusive 2 MiB-aligned arena via memalign(0x200000, 0x210000):
           [arena + 0x000000 .. +0x200000) -> flipped ONCE to RO+X (zero per-tick TLB flush!)
           [arena + 0x200000 .. +0x210000) -> 64 KiB exclusive RW scratch RAM for slot modules
         Invokes slot_entry(base, len, &api_tbl, x3=1 /* EVT_EARLY_INIT */).
     - Entry 1 (+0x04, hooks bin@0x07B48 `bl 0x74D28` mt_disp_show_fastboot_logo):
         Disarms dputc_cb immediately. If loaded==1, invokes slot_entry(..., x3=2 /* EVT_FB_LOGO */);
         if slot returns non-zero -> skips stock vivo logo; otherwise tail-jumps to 0x74D28.
     - Entry 2 (+0x08, hooks bin@0x07E4C `bl 0x12250` selectkeydetect thread_sleep):
         Replays thread_sleep(150). Fast-path exits (~30 insns) when loaded!=1 or no key changed.
         Otherwise invokes slot_entry(..., x3=3 /* EVT_FB_TICK */) directly in RO+X arena!
  3. Minimal dputc dispatcher @ bin 0x86EFC..0x87000 (<=260 B, uses ~68 B):
     - Hooks bin@0x85BDC `bl 0x1F30C` (platform_dputc inside console_write).
     - Always replays platform_dputc(ch) first. If UI_STATE.dputc_cb != 0, locks re-entrancy
       by clearing dputc_cb, invokes cb(w0=ch, x1=ui_state, x2=&api_tbl), and restores dputc_cb
       when cb returns 0.
  4. Fixes `stg1` post-return WDT length (bin@0x00BF8: 45s -> 1023s).
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path
from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core.layout import mov_asm as _mov_asm, mov_off_asm as _mov_off_asm
from core.policy import CAP_WRITE_GUARD, POLICY_DEFAULT_OFF
from core.slot_policy import (
    DEFAULT_FALLBACK_SLOT,
    DEFAULT_WORK_SLOT,
    load_slot_policy,
    normalize_slot,
)
from core.slotfmt import SLTX_DEFAULT_OFF
from core.v23_patches import _enc_bl

ALIAS = 0xFFFF000080000000
_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

BIN_API_TBL = 0x005B0           # 208 B (0x005B0..0x00680), 8-byte aligned zero cave
BIN_CRC32_FN = 0x009BC          # Shared IEEE CRC32 inside smart_fbgate (verified)
BIN_CAVE = 0x00C90
CAVE_MAX = 880                  # 0x00C90..0x01000
BIN_DPUTC_CAVE = 0x86EFC
DPUTC_CAVE_MAX = 156            # 0x86EFC..0x86F98 (0x86F98..0x86FC8 reserved alignment padding)
BIN_RBTICKET_CAVE = 0x86FC8
RBTICKET_CAVE_MAX = 56          # 0x86FC8..0x87000 (.text tail zero cave)
BIN_FBBOOT_DISP_CAVE = 0x01FB0  # 84 B (0x01FB0..0x02004; 0x02004..0x02084 reserved cave padding)
BIN_FBBOOT_REG_CAVE = 0x023BC   # 68 B (0x023BC..0x02400)
BIN_FBBOOT_REG_HOOK = 0x05AD8   # bl 0x00680 (command registration tail)

BIN_VINIT_CALL = 0x02608        # bl 0x3D8FC (drv_video_init right after disp_sw_init)
BIN_VINIT_ORIG = 0x3D8FC
BIN_LOGO_CALL = 0x07B48         # bl 0x74D28 (mt_disp_show_fastboot_logo)
BIN_LOGO_ORIG = 0x74D28
BIN_TICK_CALL = 0x07E4C         # bl 0x12250 (thread_sleep(150) in selectkeydetect)
BIN_TICK_ORIG = 0x12250
BIN_DPUTC_CALL = 0x85BDC        # bl 0x1F30C (platform_dputc inside console_write)
BIN_DPUTC_ORIG = 0x1F30C
BIN_RBTICKET_CALL = 0x06190     # bl 0x3DF98 (set_nonrst2(2) shared by reboot-fastboot & reboot-recovery)
BIN_STG1_REARM_LEN = 0x00BF8    # mov w0, #0x2d -> mov w0, #0x3ff
BIN_FBGATE_NOP = 0x0E044        # b.ne 0xE050 -> nop (force-fastboot gate G2)
BIN_FLASH_DOOR = 0x0836C        # bl 0x759C -> mov w0, #0 (Block 1 mandatory)
BIN_ERASE_DOOR = 0x08A7C        # bl 0x759C -> mov w0, #0 (Block 1 mandatory)
BIN_GUARD_POL_CAVE = 0x01880    # 124 B (0x01880..0x018FC) conflict-free zero cave outside spare_b (0x1B40..0x22C4)
GUARD_POL_CAVE_MAX = 124
BIN_GUARD_BODY_CAVE = 0x022D8   # 196 B (0x022D8..0x0239C) conflict-free zero cave
GUARD_BODY_CAVE_MAX = 196
BIN_GUARD_FLASH_CALL = 0x08364  # bl 0x8DA0 in cmd_flash
BIN_GUARD_ERASE_CALL = 0x08A74  # bl 0x8DA0 in cmd_erase
BIN_GUARD_ORIG_FN = 0x08DA0
BIN_GUARD_FLASH_FAIL = 0x08388
BIN_GUARD_ERASE_FAIL = 0x08A98
BIN_STRNCMP = 0x6D830

# Verified OS5 primitives (bin offsets)
BIN_INFO = 0x04F60
BIN_BIO_OPEN = 0x6A48C
BIN_BIO_READ = 0x6A518
BIN_BIO_WRITE = 0x6A588
BIN_BIO_CLOSE = 0x6A41C
BIN_MEMALIGN = 0x6B5A4          # void *memalign(size_t align, size_t size)
BIN_KEY_PRESSED = 0x23D4C
BIN_DISP_UPD = 0x4F2E0
BIN_MTK_HALT = 0x1F430
BIN_SET_NONRST2 = 0x3DF98
BIN_CUR_TIME = 0x10870
BIN_VIDEO_PUTC = 0x3CE3C
BIN_VIDEO_CLS = 0x3D830
BIN_FASTBOOT_REG = 0x04C8C
BIN_FASTBOOT_FAIL = 0x05000
BIN_CMD_CONTINUE = 0x0624C

# Verified OS5 globals (full VA)
VA_UI_STATE = ALIAS + 0x1021E0  # 64 B verified zero-ref BSS
VA_PWR_SEQ = ALIAS + 0x102674
VA_VIDEO_CTX = ALIAS + 0x22E5E0 # col(+0), pGD(+8), row(+0x10), fg(+0x14), bg(+0x18), fb(+0x30), rows(+0x48), cols(+0x50)
VA_GD = ALIAS + 0x22E620
VA_FBBASE = ALIAS + 0x231398
VA_VARLIST = ALIAS + 0x1020B0
VA_LOG_HDR = ALIAS + 0x107820
VA_LOG_BUF = ALIAS + 0x107830
VA_BOOT_REASON = ALIAS + 0x10203C
VA_RC_BASE = ALIAS + 0x124168
VA_TOPRGU = 0xFFFF00001C007000

API_MAGIC = 0x0000315650414B4C  # "LKAPV1\0\0"

# The 26 L1ApiTable qwords are assembled inside build_api_table() from the module
# globals declared above, so a port can rebind them (core/plat.py) before building.


def build_api_table(cap_flags: int = 0) -> bytes:
    """Build 208 B L1ApiTable; bits[63:48] of slot 0 carry runtime cap_flags ([api+0x06]).

    The words are resolved from the module globals at call time so a port can rebind
    the platform symbols (see core/plat.py) without re-importing the module.
    """
    q0 = API_MAGIC | ((int(cap_flags) & 0xFFFF) << 48)
    words = [q0] + [
        ALIAS + BIN_INFO,           # +0x08 info
        ALIAS + BIN_BIO_OPEN,       # +0x10 bio_open
        ALIAS + BIN_BIO_READ,       # +0x18 bio_read
        ALIAS + BIN_BIO_CLOSE,      # +0x20 bio_close
        VA_GD,                      # +0x28 gd_ptr
        VA_FBBASE,                  # +0x30 fbbase_ptr
        ALIAS + BIN_DISP_UPD,       # +0x38 disp_update
        VA_VARLIST,                 # +0x40 varlist_ptr
        ALIAS + BIN_KEY_PRESSED,    # +0x48 key_pressed
        VA_PWR_SEQ,                 # +0x50 pwr_seq_ptr
        VA_LOG_HDR,                 # +0x58 log_hdr_ptr
        VA_LOG_BUF,                 # +0x60 log_buf_ptr
        VA_BOOT_REASON,             # +0x68 boot_reason_ptr
        VA_RC_BASE,                 # +0x70 rc_base
        ALIAS + BIN_MTK_HALT,       # +0x78 mtk_halt
        ALIAS + BIN_SET_NONRST2,    # +0x80 set_nonrst2
        ALIAS + BIN_BIO_WRITE,      # +0x88 bio_write
        ALIAS + BIN_CUR_TIME,       # +0x90 current_time
        VA_UI_STATE,                # +0x98 ui_state (64 B shared state)
        VA_TOPRGU,                  # +0xA0 wdt_base (TOPRGU)
        ALIAS + BIN_VIDEO_PUTC,     # +0xA8 video_putc (native 16x32 console)
        ALIAS + BIN_VIDEO_CLS,      # +0xB0 video_cls (native clear screen)
        VA_VIDEO_CTX,               # +0xB8 video_ctx (0x22E5E0 console globals base)
        ALIAS + BIN_MEMALIGN,       # +0xC0 memalign(align, size)
        ALIAS + BIN_FASTBOOT_FAIL,  # +0xC8 fastboot_fail(reason)
    ]
    blob = b"".join(struct.pack("<Q", v) for v in words)
    assert len(blob) == 208
    return blob


def build_write_guard(
    work_slot: str = DEFAULT_WORK_SLOT,
    fallback_slot: str = DEFAULT_FALLBACK_SLOT,
    crc32_bin: int = BIN_CRC32_FN,
    policy_off: int = POLICY_DEFAULT_OFF,
    standalone_return: bool = False,
) -> tuple[bytes, bytes]:
    """Assemble Block 3A POLICY-aware & [slot_policy]-aware fastboot write guard.

    Returns (pol_helper_blob @ BIN_GUARD_POL_CAVE <= 124 B,
             guard_body_blob @ BIN_GUARD_BODY_CAVE <= 196 B).

    Behavior on fastboot flash (0x08364) / erase (0x08A74):
      - Any partition prefixed "preloader" checks POLICY bit9 (FLAG_PRELOADER_RO).
      - Exact match against declared fallback_slot checks POLICY bit8 (FLAG_FALLBACK_RO).
      - All other partitions immediately return w0=1 (allowed).
      - Reads 32 B POLICY from declared work_slot@0x7F0000 and verifies magic, version=1,
        and IEEE CRC32 (shared crc32_fn). Any read/CRC error fails closed (blocked).
      - Only when POLICY is valid AND the corresponding bit is 0 is the write permitted.
    """
    work_slot = normalize_slot(work_slot)
    fallback_slot = normalize_slot(fallback_slot)
    if work_slot == fallback_slot:
        raise ValueError(f"work_slot and fallback_slot must differ (both {work_slot!r})")

    # Helper @ BIN_GUARD_POL_CAVE (0x01880..0x018FC, max 124 B):
    #   x0 = work_slot cstr -> returns x0 = POLICY flags (u32, >=0) or -1 on error/invalid
    pol_src = f"""
    stp x19, x30, [sp, #-0x40]!
    bl #{BIN_BIO_OPEN}
    cbz x0, grp_fail
    mov x19, x0
    add x1, sp, #0x20
    {_mov_asm("x2", policy_off)}
    mov x3, #32
    bl #{BIN_BIO_READ}
    str x0, [sp, #0x10]
    mov x0, x19
    bl #{BIN_BIO_CLOSE}
    ldr x8, [sp, #0x10]
    cmp x8, #32
    b.ne grp_fail
    ldr x8, [sp, #0x20]
    movz x9, #0x4C50
    movk x9, #0x5943, lsl #16
    movk x9, #1, lsl #32
    cmp x8, x9
    b.ne grp_fail
    add x0, sp, #0x20
    mov w1, #28
    bl #{crc32_bin}
    ldr w8, [sp, #0x3C]
    cmp w0, w8
    ldr w0, [sp, #0x28]
    csinv x0, x0, xzr, eq
    b grp_done
grp_fail:
    mov x0, #-1
grp_done:
    ldp x19, x30, [sp], #0x40
    ret
"""
    enc_pol, _ = _KS.asm(pol_src, addr=BIN_GUARD_POL_CAVE)
    pol_blob = bytes(enc_pol)
    assert len(pol_blob) <= GUARD_POL_CAVE_MAX, (
        f"guard_policy_read {len(pol_blob)} B > {GUARD_POL_CAVE_MAX} B"
    )

    # Guard body @ BIN_GUARD_BODY_CAVE (0x022D8..0x0239C, max 196 B):
    #   +0x00: flash hook entry (fail epilogue = 0x08388 -> unwinds cmd_flash & tail-calls fastboot_fail)
    #   +0x08: erase hook entry (fail epilogue = 0x08A98 -> unwinds cmd_erase & tail-calls fastboot_fail)
    s_pre = b"preloader\x00"
    s_fb = fallback_slot.encode("ascii") + b"\x00"
    s_wk = work_slot.encode("ascii") + b"\x00"
    s_msg = b"platform: protected slot/pre\x00"

    def _db(bs: bytes) -> str:
        return ".byte " + ", ".join(str(b) for b in bs)

    def _adr_word(pc: int, target: int, rd: int) -> int:
        imm = target - pc
        assert -(1 << 20) <= imm < (1 << 20), f"adr out of range: {imm:#x}"
        return ((imm & 0x3) << 29) | (0x10 << 24) | (((imm >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)

    w_adr_flash = _adr_word(BIN_GUARD_BODY_CAVE, BIN_GUARD_FLASH_FAIL, 3)
    w_adr_erase = _adr_word(BIN_GUARD_BODY_CAVE + 8, BIN_GUARD_ERASE_FAIL, 3)

    if standalone_return:
        # Called directly in place of a boolean predicate (e.g. a `mov w0,#1; ret`
        # allow thunk): both entries run the same body and return w0 = 1/0.
        # `b` immediate is in 4-byte instruction units: entry0 -> +0x10 = 4,
        # entry1 (+0x08) -> +0x08 = 2.
        w_adr_flash = 0x14000004
        w_adr_erase = 0x14000002
        epilogue_block = """    mov w0, #0
    ldr x21, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret"""
    else:
        epilogue_block = """    mov x3, x20
    adr x0, s_g_msg
    ldr x21, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    br x3"""

    body_src = f"""
    .word {w_adr_flash:#x}
    b gc_start
    .word {w_adr_erase:#x}
    b gc_start
gc_start:
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    str x21, [sp, #0x20]
    mov x19, x0
    mov x20, x3
    adr x1, s_g_pre
    mov w2, #9
    bl #{BIN_STRNCMP}
    mov w21, #9
    cbz w0, gc_chk
    mov x0, x19
    adr x1, s_g_fb
    mov w2, #{len(s_fb)}
    bl #{BIN_STRNCMP}
    mov w21, #8
    cbz w0, gc_chk
gc_allow:
    mov w0, #1
    ldr x21, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret
gc_chk:
    adr x0, s_g_wk
    bl #{BIN_GUARD_POL_CAVE}
    tbnz x0, #63, gc_block
    lsr w8, w0, w21
    tbz w8, #0, gc_allow
gc_block:
{epilogue_block}
s_g_pre:
    {_db(s_pre)}
s_g_fb:
    {_db(s_fb)}
s_g_wk:
    {_db(s_wk)}
s_g_msg:
    {_db(s_msg)}
"""
    enc_body, _ = _KS.asm(body_src, addr=BIN_GUARD_BODY_CAVE)
    body_blob = bytes(enc_body)
    assert len(body_blob) <= GUARD_BODY_CAVE_MAX, (
        f"guard_body {len(body_blob)} B > {GUARD_BODY_CAVE_MAX} B"
    )
    return pol_blob, body_blob


def build_boot_slot_ui(
    crc32_bin: int = BIN_CRC32_FN,
    work_slot: str = DEFAULT_WORK_SLOT,
    *,
    policy_off: int = POLICY_DEFAULT_OFF,
    slot_off: int = SLTX_DEFAULT_OFF,
    vol_up: int = 1,
    vol_down: int = 6,
    power_key: int | None = None,
    pwr_seq_va: int | None = None,
    trace_va: int | None = None,
    canary_va: int | None = None,
) -> tuple[bytes, int, int]:
    """Assemble universal 3-entry boot_slot_loader at bin@0x00C90 (<=880 B).

    UI_STATE @ 0xFFFF0000801021E0 (64 B):
      +0x00 u32 loaded        (0=init, 1=ready, 2=disabled)
      +0x04 u32 sel           (also reusable during early boot before fastboot!)
      +0x08 u32 dlg_open
      +0x0C u32 dlg_choice
      +0x10 u32 last_pwr_seq
      +0x14 u32 last_vol_up
      +0x18 u32 last_vol_dn
      +0x1C u32 drawn
      +0x20 u64 slot_base     (2 MiB-aligned RO+X arena; [base+0x200000..+0x210000) is 64 KiB RW!)
      +0x28 u64 slot_entry
      +0x30 u32 slot_len
      +0x34 u32 policy_flags
      +0x38 u64 dputc_cb      (slot-registered live dprintf hook; 0=off/locked)
    """
    work_slot = normalize_slot(work_slot)
    if (power_key is None) != (pwr_seq_va is None):
        raise ValueError("power_key and pwr_seq_va must be given together")
    if power_key is None:
        pwr_poll = ""
    else:
        pwr_poll = f"""
    // Optional: poll the power key for an edge and bump pwr_seq (menu confirm)
    mov  w0, #{int(power_key)}
    bl   #{ALIAS + BIN_KEY_PRESSED}
    and  w8, w0, #1
    adrp x10, #{pwr_seq_va & ~0xFFF}
    add  x10, x10, #{pwr_seq_va & 0xFFF}
    ldr  w12, [x10, #8]                // previous key state (VA_PWR_SEQ+8; +4 is log_hdr_ptr in profile)
    cmp  w8, w12
    b.eq pwr_chk_done
    str  w8, [x10, #8]
    cbz  w8, pwr_chk_done
    ldr  w11, [x10]
    add  w11, w11, #1
    str  w11, [x10]
pwr_chk_done:
"""
    def _tr(code: int) -> str:
        if trace_va is None:
            return ""
        return (
            f"\n    adrp x16, #{trace_va & ~0xFFF}"
            f"\n    add  x16, x16, #{trace_va & 0xFFF}"
            f"\n    mov  w17, #{code}"
            "\n    str  w17, [x16]\n"
        )

    if canary_va is None:
        canary = ""
    else:
        canary = (
            f"\n    adrp x16, #{canary_va & ~0xFFF}"
            f"\n    add  x16, x16, #{canary_va & 0xFFF}"
            "\n    mov  w17, #0xAA"
            "\n    str  w17, [x16]\n"
        )

    src = f"""
    b early_boot_entry                 // +0x00 (bin@0x00C90, hooks 0x02608 drv_video_init)
    b boot_logo_entry                  // +0x04 (bin@0x00C94, hooks 0x07B48 mt_disp_show_fastboot_logo)
    b ui_tick_entry                    // +0x08 (bin@0x00C98, hooks 0x07E4C selectkeydetect sleep)

// ---- Entry 0: early_boot_entry (replaces bl 0x3D8FC at bin@0x02608) ----
// Stack frame (0x80 B):
//   +0x00..0x3F saved regs (x29,x30,x19..x25)
//   +0x40..0x5F 32 B scratch (POLICY / SLTX header)
//   +0x60       bio_read return count (safe across bl bio_close!)
//   +0x68       saved drv_video_init() return value
early_boot_entry:
    stp x29, x30, [sp, #-0x80]!
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]

    // 1) Replay stock drv_video_init() and preserve its return value
    bl #{ALIAS + BIN_VINIT_ORIG}
    str x0, [sp, #0x68]
{_tr(1)}
    // 2) Clear entire 64 B UI_STATE
    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    stp xzr, xzr, [x19, #0x00]
    stp xzr, xzr, [x19, #0x10]
    stp xzr, xzr, [x19, #0x20]
    stp xzr, xzr, [x19, #0x30]

    // 3) Open the declared work slot once for both POLICY and SLTX
    adr  x0, s_lkb
    bl #{ALIAS + BIN_BIO_OPEN}
    cbz  x0, early_disable
    mov  x21, x0
{_tr(2)}
    // 4) Read & verify POLICY @ work_slot:0x7F0000
    add  x1, sp, #0x40
    {_mov_asm("x2", policy_off)}
    mov  x3, #32
    bl #{ALIAS + BIN_BIO_READ}
    cmp  x0, #32
    b.ne close_disable
    ldr  w8, [sp, #0x40]
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16
    cmp  w8, w9
    b.ne close_disable
    ldr  w8, [sp, #0x44]
    cmp  w8, #1
    b.ne close_disable
    add  x0, sp, #0x40
    mov  x1, #0x1C
    bl #{ALIAS + crc32_bin}
    ldr  w9, [sp, #0x5C]
    cmp  w0, w9
    b.ne close_disable
    ldr  w8, [sp, #0x48]
    tbz  w8, #0, close_disable         // FLAG_SLOT_EXEC must be set
    str  w8, [x19, #0x34]              // cache policy_flags
{_tr(3)}
    // 5) Read & verify SLTX header @ work_slot:0x700000
    mov  x0, x21
    add  x1, sp, #0x40
    {_mov_asm("x2", slot_off)}
    mov  x3, #32
    bl #{ALIAS + BIN_BIO_READ}
    cmp  x0, #32
    b.ne close_disable
    ldr  w8, [sp, #0x40]
    movz w9, #0x4C53
    movk w9, #0x5854, lsl #16
    cmp  w8, w9
    b.ne close_disable
    ldr  w8, [sp, #0x44]
    cmp  w8, #1
    b.ne close_disable
    add  x0, sp, #0x40
    mov  x1, #0x18
    bl #{ALIAS + crc32_bin}
    ldr  w9, [sp, #0x58]
    cmp  w0, w9
    b.ne close_disable
{_tr(4)}
    ldr  w22, [sp, #0x4C]              // body_len
    ldr  w23, [sp, #0x50]              // entry_off
    ldr  w24, [sp, #0x54]              // body_crc32
    cmp  w22, #4
    b.lo close_disable
    movz w9, #1, lsl #16               // max 64 KiB (easily raised later)
    cmp  w22, w9
    b.hi close_disable
    cmp  w23, w22
    b.hs close_disable

    // 6) Allocate exclusive 2 MiB-aligned arena: 2 MiB RO+X + 64 KiB RW scratch!
    movz x0, #0x20, lsl #16            // align = 0x200000 (2 MiB)
    movz x1, #0x21, lsl #16            // size  = 0x210000 (2 MiB + 64 KiB)
    bl #{ALIAS + BIN_MEMALIGN}
    cbz  x0, close_disable
    tst  x0, #0x1FFFFF                 // defensive: must be 2 MiB-aligned
    b.ne close_disable
    mov  x20, x0
{_tr(5)}

    // 7) Read SLTX body into arena, close the work slot, verify body CRC32
    mov  x0, x21
    mov  x1, x20
    {_mov_off_asm("x2", slot_off, 32)}
    mov  x3, x22
    bl #{ALIAS + BIN_BIO_READ}
    str  x0, [sp, #0x60]               // save across bio_close!
    mov  x0, x21
    bl #{ALIAS + BIN_BIO_CLOSE}
    ldr  x8, [sp, #0x60]
    cmp  x8, x22
    b.ne early_disable

    mov  x0, x20
    mov  x1, x22
    bl #{ALIAS + crc32_bin}
    cmp  w0, w24
    b.ne early_disable
{_tr(6)}
    // 8) Clean D-cache over [x20, x20+x22)
    mov  x12, x20
    add  x13, x20, x22
dc_lp:
    dc civac, x12
    add  x12, x12, #0x40
    cmp  x12, x13
    b.lo dc_lp
    dsb sy

    // 9) Walk TTBR1_EL1 and flip ONLY this 2 MiB L2 block to RO+X permanently
    mrs  x1, ttbr1_el1
    and  x3, x1, #0xfffffffff000
    mrs  x2, tcr_el1
    ubfx x2, x2, #16, #6
    mov  x8, #55
    sub  x8, x8, x2
    movz x6, #0xFFFF, lsl #48
wlk_lp:
    lsr  x5, x20, x8
    and  x5, x5, #0x1FF
    add  x11, x3, x5, lsl #3
    add  x11, x11, x6
    ldr  x7, [x11]
    and  x9, x7, #3
    cmp  x9, #1
    b.eq wlk_blk
    cmp  x9, #3
    b.ne early_disable
    and  x3, x7, #0xfffffffff000
    sub  x8, x8, #9
    cmp  x8, #12
    b.hs wlk_lp
    b    early_disable

wlk_blk:
    and  x7, x7, #0xff9fffffffffffff   // clear PXN & UXN
    orr  x7, x7, #0x80                 // set AP[2] (RO+X)
    str  x7, [x11]
    dsb sy
    tlbi vmalle1
    dsb sy
    ic ialluis
    dsb sy
    isb
{_tr(7)}
    // 10) Commit UI_STATE and dispatch EVT_EARLY_INIT (x3 = 1)
    str  x20, [x19, #0x20]
    add  x9, x20, x23
    str  x9,  [x19, #0x28]
    str  w22, [x19, #0x30]
    mov  w8, #1
    str  w8,  [x19, #0x00]             // loaded = 1
{canary}
    mov  x0, x20
    mov  w1, w22
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    mov  w3, #1                        // EVT_EARLY_INIT
{_tr(8)}
    blr  x9
    b    early_ret

close_disable:
    mov  x0, x21
    bl #{ALIAS + BIN_BIO_CLOSE}
early_disable:
    mov  w8, #2
    str  w8, [x19, #0x00]
early_ret:
    ldr  x0, [sp, #0x68]
    ldp  x23, x24, [sp, #0x30]
    ldp  x21, x22, [sp, #0x20]
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x80
    ret

// ---- Entry 1: boot_logo_entry (replaces bl 0x74D28 at bin@0x07B48) ----
boot_logo_entry:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]

    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    str  xzr, [x19, #0x38]             // immediately disarm early dputc_cb!
    ldr  w8, [x19, #0x00]
    cmp  w8, #1
    b.ne fallback_vivo_logo

    // Reset menu fields (+0x04..0x1F) while preserving loaded=1 and arena pointers!
    str  wzr, [x19, #0x04]
    str  xzr, [x19, #0x08]
    stp  xzr, xzr, [x19, #0x10]

    ldr  x0, [x19, #0x20]              // slot_base
    ldr  w1, [x19, #0x30]              // slot_len
    ldr  x9, [x19, #0x28]              // slot_entry
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    mov  w3, #2                        // EVT_FASTBOOT_LOGO
    blr  x9
    cbz  w0, fallback_vivo_logo        // slot returns 0 -> show stock vivo logo; !=0 -> skip!

    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

fallback_vivo_logo:
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    b #{ALIAS + BIN_LOGO_ORIG}

// ---- Entry 2: ui_tick_entry (replaces bl 0x12250 at bin@0x07E4C) ----
ui_tick_entry:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]

    bl #{ALIAS + BIN_TICK_ORIG}        // replay thread_sleep(150)

    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    ldr  w8, [x19, #0x00]
    cmp  w8, #1
    b.ne tick_ret
{pwr_poll}
    // First frame (drawn==0) always runs; after that fast-path exits unless a key changed
    ldr  w8, [x19, #0x1C]
    cbz  w8, tick_call

    mov  w0, #{vol_up}
    bl #{ALIAS + BIN_KEY_PRESSED}
    ldr  w8, [x19, #0x14]
    eor  w9, w0, w8
    tbnz w9, #0, tick_call

    mov  w0, #{vol_down}
    bl #{ALIAS + BIN_KEY_PRESSED}
    ldr  w8, [x19, #0x18]
    eor  w9, w0, w8
    tbnz w9, #0, tick_call

    adrp x8, #{VA_PWR_SEQ & ~0xFFF}
    ldr  w9, [x8, #{VA_PWR_SEQ & 0xFFF}]
    ldr  w10, [x19, #0x10]
    cmp  w9, w10
    b.eq tick_ret

tick_call:
    ldr  x0, [x19, #0x20]
    ldr  w1, [x19, #0x30]
    ldr  x9, [x19, #0x28]
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    mov  w3, #3                        // EVT_FASTBOOT_TICK
    blr  x9

tick_ret:
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

    .balign 4
s_lkb: .asciz "{work_slot}"
    .balign 4
"""
    enc, _cnt = _KS.asm(src, ALIAS + BIN_CAVE)
    if enc is None:
        raise RuntimeError("failed to assemble boot_slot_loader")
    code = bytes(enc)
    assert len(code) <= CAVE_MAX, f"boot_slot_loader {len(code)} B > {CAVE_MAX} B"
    return code, 4, 8


def build_dputc_dispatch() -> tuple[bytes, int]:
    """Assemble dputc dispatcher + boot_banner dispatcher at bin@0x86EFC (<=260 B)."""
    src_dputc = f"""
dputc_dispatch:
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    str x21, [sp, #0x20]

    mov  w19, w0
    bl #{ALIAS + BIN_DPUTC_ORIG}       // always replay platform_dputc(ch) first

    adrp x20, #{VA_UI_STATE & ~0xFFF}
    add  x20, x20, #{VA_UI_STATE & 0xFFF}
    ldr  x21, [x20, #0x38]             // dputc_cb registered by slot module
    cbz  x21, dputc_ret                // zero overhead when off or re-entering!

    str  xzr, [x20, #0x38]             // re-entrancy lock
    mov  w0, w19
    mov  x1, x20                       // x1 = ui_state
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}        // x2 = &api_tbl
    blr  x21
    cbnz w0, dputc_ret                 // slot can return non-zero to self-disarm!
    str  x21, [x20, #0x38]             // restore callback

dputc_ret:
    ldr  x21, [sp, #0x20]
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x30
    ret
"""
    enc1, _ = _KS.asm(src_dputc, ALIAS + BIN_DPUTC_CAVE)
    if enc1 is None:
        raise RuntimeError("failed to assemble dputc_dispatch")
    c1 = bytes(enc1)
    banner_off = len(c1)

    # boot_banner_dispatch(w0=boot_mode): sets w3=4 then falls through into slot_event_dispatch(w0=arg, w3=evt)
    src_banner = f"""
boot_banner_dispatch:
    mov w3, #4                         // EVT_BOOT_BANNER
slot_event_dispatch:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w4, w0                         // x4 = arg (boot_mode)
    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    ldr  w8, [x19, #0x00]
    cmp  w8, #1
    b.ne bb_ret
    ldr  x0, [x19, #0x20]              // slot_base
    ldr  w1, [x19, #0x30]              // slot_len
    ldr  x9, [x19, #0x28]              // slot_entry
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    blr  x9
bb_ret:
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
"""
    enc2, _ = _KS.asm(src_banner, ALIAS + BIN_DPUTC_CAVE + banner_off)
    if enc2 is None:
        raise RuntimeError("failed to assemble boot_banner_dispatch")
    code = c1 + bytes(enc2)
    assert len(code) <= DPUTC_CAVE_MAX, f"dputc+banner {len(code)} B > {DPUTC_CAVE_MAX} B"
    return code, banner_off


def build_reboot_ticket_dispatch(slot_dispatch_bin: int) -> bytes:
    """Assemble 40 B reboot-fastboot / reboot-recovery ticket dispatcher at bin@0x86FC8 (<=56 B)."""
    src = f"""
reboot_ticket_dispatch:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w19, w0                        // preserve mode arg (2)
    bl  #{ALIAS + BIN_SET_NONRST2}     // replay stock set_nonrst2(2)
    mov w0, w19                        // arg = mode (2)
    mov w3, #6                         // EVT_ISSUE_TICKET
    bl  #{ALIAS + slot_dispatch_bin}   // fail-closed no-op if loaded != 1
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
"""
    enc, _ = _KS.asm(src, ALIAS + BIN_RBTICKET_CAVE)
    if enc is None:
        raise RuntimeError("failed to assemble reboot_ticket_dispatch")
    code = bytes(enc)
    assert len(code) <= RBTICKET_CAVE_MAX, f"reboot_ticket_dispatch {len(code)} B > {RBTICKET_CAVE_MAX} B"
    return code


def emit_all_v24_patches(
    work_slot: str = DEFAULT_WORK_SLOT,
    *,
    fallback_slot: str = DEFAULT_FALLBACK_SLOT,
    enable_write_guard: bool = True,
    policy_off: int = POLICY_DEFAULT_OFF,
    slot_off: int = SLTX_DEFAULT_OFF,
    vol_down: int = 6,
) -> dict[str, dict]:
    from core.v23_patches import build_smart_fbgate

    work_slot = normalize_slot(work_slot)
    fallback_slot = normalize_slot(fallback_slot)
    cap_flags = CAP_WRITE_GUARD if enable_write_guard else 0
    api_blob = build_api_table(cap_flags=cap_flags)
    dputc_code, banner_off = build_dputc_dispatch()
    slot_dispatch_bin = BIN_DPUTC_CAVE + banner_off + 4  # right after `mov w3, #4`
    rbticket_code = build_reboot_ticket_dispatch(slot_dispatch_bin)
    fbgate_code = build_smart_fbgate(
        wdt_sw_ok=True,
        banner_dispatch_bin=BIN_DPUTC_CAVE + banner_off,
        work_slot=work_slot,
        policy_off=policy_off,
        vol_down_key=vol_down,
    )
    # Locate crc32_fn ("mvn w2, wzr" = e2033f2a) dynamically inside smart_fbgate so it can never drift!
    crc_rel = fbgate_code.index(bytes.fromhex("e2033f2a"))
    crc_bin = 0x007D0 + crc_rel
    loader_code, logo_off, tick_off = build_boot_slot_ui(
        crc32_bin=crc_bin,
        work_slot=work_slot,
        policy_off=policy_off,
        slot_off=slot_off,
    )
    out = {
        "fbgate_nop_0xE044": {
            "body_off": BIN_FBGATE_NOP,
            "file": BIN_FBGATE_NOP + 0x200,
            "expect": "61000054",
            "write": "1f2003d5",
            "kind": "patch",
        },
        # Block 1 (mandatory public): open stock fastboot flash/erase doors
        "flash_door_open": {
            "body_off": BIN_FLASH_DOOR,
            "file": BIN_FLASH_DOOR + 0x200,
            "expect": "8cfcff97",
            "write": "00008052",
            "kind": "patch",
        },
        "erase_door_open": {
            "body_off": BIN_ERASE_DOOR,
            "file": BIN_ERASE_DOOR + 0x200,
            "expect": "c8faff97",
            "write": "00008052",
            "kind": "patch",
        },
        "smart_fbgate_0x7D0": {
            "body_off": 0x007D0,
            "file": 0x007D0 + 0x200,
            "expect": bytes(len(fbgate_code)).hex(),
            "write": fbgate_code.hex(),
            "kind": "cave",
        },
        "l1_api_table_0x5B0": {
            "body_off": BIN_API_TBL,
            "file": BIN_API_TBL + 0x200,
            "expect": bytes(len(api_blob)).hex(),
            "write": api_blob.hex(),
            "kind": "cave",
        },
        "boot_slot_ui_0xC90": {
            "body_off": BIN_CAVE,
            "file": BIN_CAVE + 0x200,
            "expect": bytes(len(loader_code)).hex(),
            "write": loader_code.hex(),
            "kind": "cave",
        },
        "early_boot_hook": {
            "body_off": BIN_VINIT_CALL,
            "file": BIN_VINIT_CALL + 0x200,
            "expect": _enc_bl(BIN_VINIT_CALL, BIN_VINIT_ORIG).hex(),
            "write": _enc_bl(BIN_VINIT_CALL, BIN_CAVE).hex(),
            "kind": "patch",
        },
        "boot_logo_hook": {
            "body_off": BIN_LOGO_CALL,
            "file": BIN_LOGO_CALL + 0x200,
            "expect": _enc_bl(BIN_LOGO_CALL, BIN_LOGO_ORIG).hex(),
            "write": _enc_bl(BIN_LOGO_CALL, BIN_CAVE + logo_off).hex(),
            "kind": "patch",
        },
        "ui_tick_hook": {
            "body_off": BIN_TICK_CALL,
            "file": BIN_TICK_CALL + 0x200,
            "expect": _enc_bl(BIN_TICK_CALL, BIN_TICK_ORIG).hex(),
            "write": _enc_bl(BIN_TICK_CALL, BIN_CAVE + tick_off).hex(),
            "kind": "patch",
        },
        "dputc_dispatch_0x86EFC": {
            "body_off": BIN_DPUTC_CAVE,
            "file": BIN_DPUTC_CAVE + 0x200,
            "expect": bytes(len(dputc_code)).hex(),
            "write": dputc_code.hex(),
            "kind": "cave",
        },
        "dputc_hook": {
            "body_off": BIN_DPUTC_CALL,
            "file": BIN_DPUTC_CALL + 0x200,
            "expect": _enc_bl(BIN_DPUTC_CALL, BIN_DPUTC_ORIG).hex(),
            "write": _enc_bl(BIN_DPUTC_CALL, BIN_DPUTC_CAVE).hex(),
            "kind": "patch",
        },
        "reboot_ticket_dispatch_0x86FC8": {
            "body_off": BIN_RBTICKET_CAVE,
            "file": BIN_RBTICKET_CAVE + 0x200,
            "expect": bytes(len(rbticket_code)).hex(),
            "write": rbticket_code.hex(),
            "kind": "cave",
        },
        "reboot_ticket_hook": {
            "body_off": BIN_RBTICKET_CALL,
            "file": BIN_RBTICKET_CALL + 0x200,
            "expect": _enc_bl(BIN_RBTICKET_CALL, BIN_SET_NONRST2).hex(),
            "write": _enc_bl(BIN_RBTICKET_CALL, BIN_RBTICKET_CAVE).hex(),
            "kind": "patch",
        },
        # Stock reboot-fastboot/recovery zeros 0x1800 B from misc@0x000, wiping BCAB @ misc@0x800!
        # Clamp to 0x800 B (standard bootloader_message size) so A/B slot metadata stays intact.
        "reboot_bcb_alloc_0x800": {
            "body_off": 0x060D8,
            "file": 0x060D8 + 0x200,
            "expect": "00008352",
            "write": "00008152",
            "kind": "patch",
        },
        "reboot_bcb_zero_0x800": {
            "body_off": 0x060E4,
            "file": 0x060E4 + 0x200,
            "expect": "02008352",
            "write": "02008152",
            "kind": "patch",
        },
        "reboot_bcb_write_0x800": {
            "body_off": 0x0610C,
            "file": 0x0610C + 0x200,
            "expect": "03008352",
            "write": "03008152",
            "kind": "patch",
        },
        # Replace stock Orange State 5s text warning (sub_53C3C) with immediate return 0;
        # the smooth anti-aliased open-padlock badge is rendered by fbui_pro EVT_EARLY_INIT.
        "orange_skip_0x53C3C": {
            "body_off": 0x53C3C,
            "file": 0x53C3C + 0x200,
            "expect": "fd7bbfa9fd030091",
            "write": "00008052c0035fd6",
            "kind": "patch",
        },
    }
    if enable_write_guard:
        # Block 3A (optional public): POLICY-aware & [slot_policy]-aware write guard
        pol_blob, guard_blob = build_write_guard(
            work_slot=work_slot,
            fallback_slot=fallback_slot,
            crc32_bin=crc_bin,
            policy_off=policy_off,
        )
        out["guard_policy_read_0x1880"] = {
            "body_off": BIN_GUARD_POL_CAVE,
            "file": BIN_GUARD_POL_CAVE + 0x200,
            "expect": bytes(len(pol_blob)).hex(),
            "write": pol_blob.hex(),
            "kind": "cave",
            "feature": "write_guard",
        }
        out["guard_body_0x22D8"] = {
            "body_off": BIN_GUARD_BODY_CAVE,
            "file": BIN_GUARD_BODY_CAVE + 0x200,
            "expect": bytes(len(guard_blob)).hex(),
            "write": guard_blob.hex(),
            "kind": "cave",
            "feature": "write_guard",
        }
        out["guard_flash_hook"] = {
            "body_off": BIN_GUARD_FLASH_CALL,
            "file": BIN_GUARD_FLASH_CALL + 0x200,
            "expect": _enc_bl(BIN_GUARD_FLASH_CALL, BIN_GUARD_ORIG_FN).hex(),
            "write": _enc_bl(BIN_GUARD_FLASH_CALL, BIN_GUARD_BODY_CAVE).hex(),
            "kind": "patch",
            "feature": "write_guard",
        }
        out["guard_erase_hook"] = {
            "body_off": BIN_GUARD_ERASE_CALL,
            "file": BIN_GUARD_ERASE_CALL + 0x200,
            "expect": _enc_bl(BIN_GUARD_ERASE_CALL, BIN_GUARD_ORIG_FN).hex(),
            "write": _enc_bl(BIN_GUARD_ERASE_CALL, BIN_GUARD_BODY_CAVE + 8).hex(),
            "kind": "patch",
            "feature": "write_guard",
        }
    return out


def _enc_adr_word(rd: int, cur_bin: int, target_bin: int) -> str:
    imm = target_bin - cur_bin
    assert -(1 << 20) <= imm < (1 << 20), f"adr out of range: {imm}"
    imm_u = imm & 0x1FFFFF
    word = 0x10000000 | ((imm_u & 3) << 29) | (((imm_u >> 2) & 0x7FFFF) << 5) | (rd & 31)
    return f".word 0x{word:08X}"


def build_fastboot_boot_dispatch(
    disp_bin: int = BIN_FBBOOT_DISP_CAVE,
    reg_bin: int = BIN_FBBOOT_REG_CAVE,
    orig_reg_tramp: int = 0x00680,
) -> tuple[bytes, bytes]:
    """Build mirror-side `fastboot boot` event forwarder (zero business logic in mirror).

    Forwards `fastboot boot` (dl_base=x1, dl_size=x2) to resident slot module via
    EVT_FASTBOOT_BOOT (x3=5). Boot args stay on the caller stack and x4 points at
    that pair. UI_STATE+0x20/+0x28/+0x30 supply slot_base, slot_entry, and slot_len.
    UI_STATE+0x38 (dputc_cb) is left untouched. Leaves reserved cave padding untouched.
    """
    s_boot_off = reg_bin + 40
    s_bad_off = s_boot_off + 5
    str_tail = b"boot\x00bad\x00"

    reg_src = f"""
    stp x29, x30, [sp, #-0x10]!
    mov x29, sp
    bl #{orig_reg_tramp}
    {_enc_adr_word(0, reg_bin + 0x0C, s_boot_off)}
    {_enc_adr_word(1, reg_bin + 0x10, disp_bin)}
    mov w2, #1
    mov w3, wzr
    bl #{BIN_FASTBOOT_REG}
    ldp x29, x30, [sp], #0x10
    ret
"""
    enc_reg, _ = _KS.asm(reg_src, addr=reg_bin)
    reg_blob = bytes(enc_reg) + str_tail
    assert len(reg_blob) <= 68, len(reg_blob)

    ui_bin = VA_UI_STATE - ALIAS
    # fail_boot adr sits at +0x48 in the 84 B cave; keep the string in the reg cave.
    disp_src = f"""
    stp x29, x30, [sp, #-0x20]!
    stp x1, x2, [sp, #0x10]
    adrp x9, #{ui_bin & ~0xFFF}
    add x9, x9, #{ui_bin & 0xFFF}
    ldr w8, [x9]
    cmp w8, #1
    b.ne fail_boot
    ldr x0, [x9, #0x20]
    ldr w1, [x9, #0x30]
    adrp x2, #{BIN_API_TBL & ~0xFFF}
    add x2, x2, #{BIN_API_TBL & 0xFFF}
    mov w3, #5
    add x4, sp, #0x10
    ldr x9, [x9, #0x28]
    blr x9
    cbz w0, fail_boot
    ldp x29, x30, [sp], #0x20
    b #{BIN_CMD_CONTINUE}
fail_boot:
    {_enc_adr_word(0, disp_bin + 0x48, s_bad_off)}
    ldp x29, x30, [sp], #0x20
    b #{BIN_FASTBOOT_FAIL}
"""
    enc_disp, _ = _KS.asm(disp_src, addr=disp_bin)
    disp_blob = bytes(enc_disp)
    assert len(disp_blob) == 84, len(disp_blob)
    return disp_blob, reg_blob


def emit_all_v24_profile_patches(
    work_slot: str = DEFAULT_WORK_SLOT,
    *,
    fallback_slot: str = DEFAULT_FALLBACK_SLOT,
    enable_write_guard: bool = True,
    policy_off: int = POLICY_DEFAULT_OFF,
    slot_off: int = SLTX_DEFAULT_OFF,
    vol_down: int = 6,
) -> dict[str, dict]:
    """Emit all Python-generated patches carried in profiles/z8-v24-public.toml.

    Combines the shared v23 base patches (watchdog T2 trampoline, pwrkey stub/ptrs,
    halt/smart_fbgate hooks), the v24 boot-slot/dputc/ticket/Block-1/Block-3A patches,
    and the 3 RAM fastboot-boot dispatcher patches (expecting pure stock bytes).
    """
    from core.v23_patches import BIN_T2, build_t1t2_trampoline, emit_all_v23_patches

    work_slot = normalize_slot(work_slot)
    fallback_slot = normalize_slot(fallback_slot)
    v23 = emit_all_v23_patches(work_slot=work_slot)
    t2_blob = build_t1t2_trampoline()[28:]

    out: dict[str, dict] = {
        "dog_tramp_T2_0x1364": {
            "body_off": BIN_T2,
            "file": BIN_T2 + 0x200,
            "expect": bytes(len(t2_blob)).hex(),
            "write": t2_blob.hex(),
            "kind": "cave",
        }
    }
    for name in (
        "pwrkey_stub_0x22C4",
        "pwrkey_ptr_1",
        "pwrkey_ptr_2",
        "halt_entry_hook",
        "smart_fbgate_hook",
    ):
        out[name] = v23[name]

    out.update(
        emit_all_v24_patches(
            work_slot=work_slot,
            fallback_slot=fallback_slot,
            enable_write_guard=enable_write_guard,
            policy_off=policy_off,
            slot_off=slot_off,
            vol_down=vol_down,
        )
    )

    disp_blob, reg_blob = build_fastboot_boot_dispatch()
    out["fb_boot_dispatch_0x1FB0"] = {
        "body_off": BIN_FBBOOT_DISP_CAVE,
        "file": BIN_FBBOOT_DISP_CAVE + 0x200,
        "expect": bytes(len(disp_blob)).hex(),
        "write": disp_blob.hex(),
        "kind": "cave",
    }
    out["reg_boot_tramp_0x23BC"] = {
        "body_off": BIN_FBBOOT_REG_CAVE,
        "file": BIN_FBBOOT_REG_CAVE + 0x200,
        "expect": bytes(len(reg_blob)).hex(),
        "write": reg_blob.hex(),
        "kind": "cave",
    }
    out["reg_boot_hook"] = {
        "body_off": BIN_FBBOOT_REG_HOOK,
        "file": BIN_FBBOOT_REG_HOOK + 0x200,
        "expect": _enc_bl(BIN_FBBOOT_REG_HOOK, BIN_FASTBOOT_REG).hex(),
        "write": _enc_bl(BIN_FBBOOT_REG_HOOK, BIN_FBBOOT_REG_CAVE).hex(),
        "kind": "patch",
    }
    return out


def verify_profile_patch_parity(
    profile_path: Path,
    work_slot: str | None = None,
    *,
    fallback_slot: str | None = None,
    enable_write_guard: bool | None = None,
) -> list[str]:
    """Compare Python-generated v23/v24 patches against a TOML profile; return drift list."""
    from core.profile_loader import load_profile
    prof = load_profile(profile_path)
    pol = load_slot_policy(profile_path)
    ws = normalize_slot(work_slot) if work_slot is not None else pol["work"]
    fb = normalize_slot(fallback_slot) if fallback_slot is not None else pol["fallback"]
    wg = (
        bool(enable_write_guard)
        if enable_write_guard is not None
        else bool(prof.get("features", {}).get("write_guard", True))
    )
    expected = emit_all_v24_profile_patches(
        work_slot=ws, fallback_slot=fb, enable_write_guard=wg
    )
    by_name = {p["name"]: p for p in prof.get("patch", [])}
    mismatches: list[str] = []
    for name, spec in expected.items():
        if name not in by_name:
            mismatches.append(f"{name}: missing from {profile_path.name}")
            continue
        p = by_name[name]
        if int(p["body_off"]) != int(spec["body_off"]):
            mismatches.append(
                f"{name}: body_off TOML=0x{int(p['body_off']):X} != gen=0x{int(spec['body_off']):X}"
            )
        if p["expect_bytes"].lower() != spec["expect"].lower():
            mismatches.append(f"{name}: expect_bytes mismatch vs Python generator")
        if p["write_bytes"].lower() != spec["write"].lower():
            mismatches.append(f"{name}: write_bytes mismatch vs Python generator")
    return mismatches


def assert_profile_patch_parity(
    profile_path: Path,
    work_slot: str | None = None,
    *,
    fallback_slot: str | None = None,
    enable_write_guard: bool | None = None,
) -> int:
    """Assert 100% parity between v23/v24 Python generators and profile TOML patches."""
    mismatches = verify_profile_patch_parity(
        profile_path,
        work_slot=work_slot,
        fallback_slot=fallback_slot,
        enable_write_guard=enable_write_guard,
    )
    if mismatches:
        raise ValueError(
            f"Patch drift between Python generators and {profile_path.name}:\n  - "
            + "\n  - ".join(mismatches)
        )
    from core.profile_loader import load_profile
    prof = load_profile(profile_path)
    pol = load_slot_policy(profile_path)
    ws = normalize_slot(work_slot) if work_slot is not None else pol["work"]
    fb = normalize_slot(fallback_slot) if fallback_slot is not None else pol["fallback"]
    wg = (
        bool(enable_write_guard)
        if enable_write_guard is not None
        else bool(prof.get("features", {}).get("write_guard", True))
    )
    return len(
        emit_all_v24_profile_patches(
            work_slot=ws, fallback_slot=fb, enable_write_guard=wg
        )
    )


if __name__ == "__main__":
    ps = emit_all_v24_patches()
    for k, v in ps.items():
        print(f"  {k:24s} bin@0x{v['body_off']:05X}  len={len(v['write'])//2:3d} B  expect={v['expect'][:16]}.. write={v['write'][:16]}..")
    print("OK core/v24_patches.py")
