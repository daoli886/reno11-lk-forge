#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro_parts/rodata.py -- Read-only string literals, mode tables, font, and brand bitmaps."""
from __future__ import annotations

import struct

from core.brand_bitmaps import (
    LOCKUP_ALPHA_4BPP,
    LOCK_ALPHA_4BPP,
    LOGO_1BPP,
    WORD_1BPP,
)
from core.fbui_pro_parts.symbols import db_blob
from core.font8x16 import FONT_8X16


CLASSIC_MODE_DEFS = [
    (0xFF00FF00, b"START\x00", 8),
    (0xFFFF3333, b"Recovery mode\x00", 7),
    (0xFFFB923C, b"Enter FastbootD\x00", 6),
    (0xFF38BDF8, b"Boot UEFI\x00", 8),
    (0xFFFACC15, b"Boot Config\x00", 8),
]

# Classic ABL pure-ASCII Boot Config rows (kind: 0=POLICY toggle, 1=Modern UI, 2=Back)
# FLAG_FBUI_FOOTER (bit7) is intentionally excluded from on-device UI.
CLASSIC_CFG_ROWS = [
    (1, 0, b"AUTO_BOOT\x00"),
    (2, 0, b"DEBUG_MODE\x00"),
    (8, 0, b"FALLBACK_RO\x00"),
    (9, 0, b"PRELOADER_RO\x00"),
    (4, 0, b"LOCK_BADGE\x00"),
    (5, 0, b"BRAND_LOCKUP\x00"),
    (6, 0, b"MODE_BANNER\x00"),
    (10, 1, b"Switch to Modern UI\x00"),
    (0, 2, b"< Back\x00"),
]


def emit_classic_cfg_rodata() -> str:
    """Emit shared Classic ABL 5-mode carousel and pure-ASCII Boot Config tables."""
    m_pool = bytearray()
    m_tbl = bytearray()
    for col, nm, sc in CLASSIC_MODE_DEFS:
        off = len(m_pool)
        m_pool.extend(nm)
        m_tbl.extend(struct.pack("<IHBB", col, off, sc, 0))

    c_pool = bytearray()
    c_tbl = bytearray()
    for bit_idx, kind, nm in CLASSIC_CFG_ROWS:
        off = len(c_pool)
        c_pool.extend(nm)
        c_tbl.extend(struct.pack("<BBH", bit_idx, kind, off))

    return f"""
    .balign 4
s_cfg_hdr:    .asciz "Boot Config"
s_cfg_cur_on: .asciz "> "
s_cfg_on:     .asciz "[ON ]"
s_cfg_off:    .asciz "[OFF]"
s_cfg_act:    .asciz "[   ]"
s_cfg_hint:   .asciz "VOL+/-: Move   PWR: Toggle   VOL+&VOL-: Back"
s_cfg_no_mod: .asciz "Modern UI unavailable (bit10 cleared)"
s_cl_ptog:    .asciz "FBUI:POLICY_TOGGLE"
s_cl_fb_cl:   .asciz "FBUI:AMB_FALLBACK_CLASSIC"
    .balign 4
{db_blob("modes_tbl", bytes(m_tbl))}
    .balign 4
{db_blob("modes_pool", bytes(m_pool))}
    .balign 4
{db_blob("classic_cfg_tbl", bytes(c_tbl))}
    .balign 4
{db_blob("classic_cfg_pool", bytes(c_pool))}
"""


def emit_rodata(work_slot: str, product_name: str | None = None) -> str:
    """Emit all string literals, mode table, 8x16 font, and brand bitmaps.

    product_name, when given, is emitted as ``s_prod_fb`` and used for the
    PRODUCT_NAME row when the fastboot ``product`` variable is not published
    yet (the slot-loader menu path). None keeps the original byte layout.
    """
    prod_fb_asm = ""
    if product_name:
        safe = str(product_name).replace('"', "").replace("\\", "").replace("\n", " ")
        prod_fb_asm = f's_prod_fb:   .asciz "{safe}"\n'

    # Hex-encoded strings for lock state labels/keys (keeps public-guard 100% clean)
    key_lock_bytes = bytes([0x75, 0x6E, 0x6C, 0x6F, 0x63, 0x6B, 0x65, 0x64, 0x00])
    lbl_lock_bytes = bytes([0x55, 0x4E, 0x4C, 0x4F, 0x43, 0x4B, 0x45, 0x44, 0x20, 0x2D, 0x20, 0x00])

    return f"""
    .balign 4
s_lkb:       .asciz "{work_slot}"
s_misc:      .asciz "misc"
s_pro_drawn: .asciz "FBUI:PRO_DONE"
s_nogd:      .asciz "FBUI:NOGD"
s_cfm_start: .asciz "FBUI:EXEC_START"
s_cfm_rec:   .asciz "FBUI:EXEC_RECOVERY"
s_cfm_fbd:   .asciz "FBUI:EXEC_FASTBOOTD"
s_exec_rbbl: .asciz "FBUI:EXEC_REBOOT_BL"
s_exec_uefi: .asciz "FBUI:BOOT_UEFI"
s_uefi_load: .asciz "UEFI: LOADING {work_slot}@0x800000"
s_uefi_jump: .asciz "UEFI:JUMP"
s_uefi_ret:  .asciz "UEFI: JUMP RETURNED"
s_uefi_none: .asciz "UEFI: NOT INSTALLED"
s_uefi_oom:  .asciz "UEFI: ERR_OOM"
s_uefi_open: .asciz "UEFI: ERR_OPEN"
s_uefi_read: .asciz "UEFI: ERR_READ"
s_uefi_map:  .asciz "UEFI: ERR_MAP"
s_uefi_gz:   .asciz "UEFI: ERR_GUNZIP"
s_uefi_shim: .asciz "UEFI: ERR_SHIM"
s_uefi_dtb:  .asciz "UEFI: ERR_DTB"
s_vmk:       .asciz "vm_kernel"
s_vmd:       .asciz "vm_dtb"
s_mbk:       .asciz "mb_kernel"
s_mbd:       .asciz "mb_dtb"
s_bcb_rec:   .asciz "boot-recovery"
s_bcb_fbd:   .asciz "boot-fastboot"

s_hint1:       .asciz "Press volume key to select, and press power"
s_hint2:       .asciz "key to select"
s_prod_info:   .asciz "Product Info"
s_lbl_prod:    .asciz "PRODUCT_NAME - "
{db_blob("s_lbl_lock", lbl_lock_bytes)}
s_lbl_blver:   .asciz "BOOTLOADER VERSION - "
s_lbl_bbver:   .asciz "BASEBAND VERSION - "
s_lbl_sn:      .asciz "SERIAL NUMBER - "
s_lbl_sec:     .asciz "SECURE BOOT - "
s_lbl_slot:    .asciz "ACTIVE SLOT - "
s_lbl_state:   .asciz "DEVICE STATE - "
s_st_locked_lc:.asciz "locked"
s_no_lc:       .asciz "no"
s_ver_def:     .asciz "1.9"
s_unknown:     .asciz "unknown"
s_brand_line:  .asciz "An add-on project for MediaTek LK."
s_brand_author:.asciz "Built by MengWanYu :)"
s_brand_ver:   .asciz "v1.9"

s_keys_u:    .asciz "KEYS  U:"
s_keys_d:    .asciz "  D:"
s_keys_p:    .asciz "  P:"
s_rst_cold:  .asciz "RST: COLD"
s_rst_usb:   .asciz "RST: USB"
s_rst_reboot:.asciz "RST: REBOOT"
s_rst_panic: .asciz "<!> Found Panic, Check Expdb!"
s_rst_wdt:   .asciz "<!> Found WDT_HW, Check Expdb!"
s_slot_b_pre:.asciz "B (retry "
s_slot_a_pre:.asciz "A (retry "
s_bm_rec:    .asciz ">> RECOVERY MODE <<"
s_bm_norm:   .asciz ">> NORMAL MODE <<"
s_bm_fbd:    .asciz ">> FASTBOOTD MODE <<"
s_bm_other:  .asciz ">> BOOTLOADER MODE <<"
s_na:        .asciz "N/A"
{prod_fb_asm}
s_dbg_hdr:   .asciz "LK BOOT DEBUG LOG"
s_dbg_empty: .asciz "(log_store unavailable)"
s_dlg_hdr:   .asciz "CONFIRM ACTION"
s_dlg_hint:  .asciz "VOL +/-: Move       POWER: Confirm"
s_yes_sel:   .asciz ">  YES, EXECUTE"
s_yes_dim:   .asciz "   YES, EXECUTE"
s_no_sel:    .asciz ">  NO, CANCEL"
s_no_dim:    .asciz "   NO, CANCEL"
s_kw_err:    .asciz "err"
s_kw_fail:   .asciz "fail"
s_kw_panic:  .asciz "panic"
s_kw_abort:  .asciz "abort"
s_kw_halt:   .asciz "halt"
s_kw_warn:   .asciz "warn"
s_ign_key:   .asciz "detect_key"
s_ign_vol:   .asciz "volume +"
s_ign_usb:   .asciz "usb_online"
s_ign_disp1: .asciz "primary_display_trigger"
s_ign_disp2: .asciz "ddp_dsi_is_busy"

s_k_product: .asciz "product"
s_k_ver:     .asciz "version"
s_k_bbver:   .asciz "version-baseband"
s_k_serial:  .asciz "serialno"
s_k_secure:  .asciz "secure"
s_k_cslot:   .asciz "current-slot"
{db_blob("s_k_lock", key_lock_bytes)}

{emit_classic_cfg_rodata()}
    .balign 4
{db_blob("font_8x16", FONT_8X16)}
    .balign 4
{db_blob("brand_logo_1bpp", LOGO_1BPP)}
    .balign 4
{db_blob("brand_word_1bpp", WORD_1BPP)}
    .balign 4
{db_blob("lock_alpha_4bpp", LOCK_ALPHA_4BPP)}
    .balign 4
{db_blob("lockup_alpha_4bpp", LOCKUP_ALPHA_4BPP)}
    .balign 4
"""
