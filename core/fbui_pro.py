#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro.py -- Full-featured PIC 8x16 ABL-style slot UI + crisp early boot log.

Public entry point assembled from modular section emitters under ``core/fbui_pro_parts/``.

Portability contract:
  - Menu/UI rendering, early boot overlay, boot banner, and key input are 100% PIC and
    call LK solely through the 26-entry L1 API table passed in ``x2``.
  - Advanced paths — Mode 3 (Boot UEFI) and EVT_FASTBOOT_BOOT (mblock staging,
    AvbOps->get_preloaded_partition hook, and EFI1 mailbox handoff) — require explicit
    platform addresses via ``FbuiProSymbols`` (``symbols=...``). Passing a custom mapping
    or profile that omits any required symbol fails closed with ``SymbolConfigError``;
    ``symbols=None`` selects the verified iQOO Z8 OS5 preset (``Z8_OS5_SYMBOLS``).

Events handled:
  - EVT_EARLY_INIT (x3=1): anti-aliased open padlock & LK-Forge brand lockup on stock logo.
  - EVT_FASTBOOT_LOGO (x3=2): returns 1 to replace stock logo cleanly.
  - EVT_FASTBOOT_TICK (x3=3) / EVT_LEGACY_STG1 (x3=0): 4-mode ABL menu, key counters,
    filtered LK Boot DebugLog, confirm dialog, and Mode 3 Boot UEFI launcher.
  - EVT_BOOT_BANNER (x3=4): centered mode banner under the lockup.
  - EVT_FASTBOOT_BOOT (x3=5): mblock + AvbOps boot staging with auto AVB0/AVBf synthesis
    and PE/COFF .efi EFI1 mailbox handoff.
  - EVT_ISSUE_TICKET (x3=6): one-shot POLICY boot_ticket persistence.
"""
from __future__ import annotations

from collections.abc import Mapping

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

from core.fbui_pro_parts import (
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
    FB_BOOT_STAGE_MAX,
    FB_BOOT_STAGE_MIN,
    REQUIRED_FBUI_PRO_SYMBOLS,
    VA_AVB_OPS,
    VA_KERNEL_ASPACE,
    VA_MBLOCK_ALLOC,
    VA_VMM_ALLOC_PHYS,
    Z8_OS5_SYMBOLS,
    FbuiProSymbols,
    SymbolConfigError,
    db_blob as _db_blob,
    emit_early_events,
    emit_entry_and_event_loop,
    emit_fb_boot,
    emit_gfx_primitives,
    emit_menu_ui,
    emit_rodata,
    emit_uefi_launch,
    mov64 as _mov64,
    resolve_fbui_symbols,
)
from core.policy import POLICY_DEFAULT_OFF
from core.slot_policy import DEFAULT_WORK_SLOT, normalize_slot

_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# Exclusive 64 KiB RW scratch arena layout @ [slot_base + 0x200000]:
#   +0x000 u64 early_fb_base
#   +0x008 u32 early_w
#   +0x00C u32 early_h
#   +0x010 u32 early_stride
#   +0x014 u32 early_row          (0..63)
#   +0x018 u32 early_len          (0..61)
#   +0x01C u32 early_last_ms
#   +0x020..+0x07F char early_line[96]
#   +0x100..+0x11F cached misc@0x800 (32 B)
#   +0x120..+0x13F cached POLICY@0x7F0000 (32 B)
#   +0x140 u32 cache_valid        (bit0=misc_valid, bit1=pol_valid)
#   +0x144 u32 cnt_vol_up
#   +0x148 u32 cnt_vol_dn
#   +0x14C u32 cnt_pwr
#   +0x150 u32 status_banner_on   (1 if showing transient notice like UEFI not installed)


def build_fbui_pro_module(
    interactive_ms: int = 15000,
    hard_cap_ms: int = 32000,
    force_demo_dialog: bool = False,
    work_slot: str = DEFAULT_WORK_SLOT,
    symbols: FbuiProSymbols | Mapping[str, int] | None = None,
    policy_off: int = POLICY_DEFAULT_OFF,
    vol_up: int = 1,
    vol_down: int = 6,
    advanced: bool = True,
    stride_align: int = 32,
    early_hold_ms: int = 0,
    product_name: str | None = None,
) -> bytes:
    """Assemble the full PIC 8x16 ABL fbui + first-screen logo overlay + ticket handler.

    Parameters
    ----------
    interactive_ms:
        Manual-mode key-polling idle timeout in ms (0 = draw once and return).
    hard_cap_ms:
        Manual-mode hard timeout cap in ms.
    force_demo_dialog:
        When True, open the YES/NO confirmation dialog immediately in manual mode.
    work_slot:
        Declared work slot partition name (``lk_a`` or ``lk_b``).
    policy_off:
        Absolute offset of the 32 B POLICY page inside the work slot.
    symbols:
        Optional platform symbol configuration (``FbuiProSymbols`` or mapping).
        When ``None``, uses the verified iQOO Z8 OS5 preset (``Z8_OS5_SYMBOLS``).
        Custom mappings missing any required symbol fail closed with ``SymbolConfigError``.
    early_hold_ms:
        Hold the EVT_EARLY_INIT first screen (padlock/lockup) for this many
        milliseconds before returning. 0 = no hold.
    product_name:
        Static fallback shown on the PRODUCT_NAME row when the fastboot
        ``product`` variable is not published yet. None keeps "N/A".
    """
    work_slot = normalize_slot(work_slot)
    if advanced:
        syms = resolve_fbui_symbols(symbols)
        advanced_src = (emit_uefi_launch(syms), emit_fb_boot(syms, work_slot))
    else:
        from core.fbui_pro_parts.fb_boot import emit_fb_boot_stub
        from core.fbui_pro_parts.uefi_boot import emit_uefi_launch_stub

        # Menu-only build: UEFI / RAM fastboot boot fail closed, no platform symbols needed.
        advanced_src = (emit_uefi_launch_stub(), emit_fb_boot_stub())

    # Stack frame layout (0x340 bytes):
    #   +0x00..+0x5F  saved x29..x30, x19..x28
    #   +0x60..+0x7F  32 B misc@0x800 block
    #   +0x80..+0x9F  32 B POLICY@0x7F0000 block
    #   +0xA0..+0x11F 128 B dynamic line formatting buffer
    #   +0x120..+0x1DF 24 * 8 B log line start pointers (up to 16 lines)
    #   +0x1E0  u32 sel (0..3)
    #   +0x1E4  u32 in_dialog (0/1)
    #   +0x1E8  u32 dlg_choice (0=YES, 1=NO)
    #   +0x1EC  u32 last_pwr_seq
    #   +0x1F0  u32 prev_vol_up
    #   +0x1F4  u32 prev_vol_dn
    #   +0x1F8  u32 t_start
    #   +0x1FC  u32 t_last_act
    #   +0x200  u32 policy_valid
    #   +0x204  u32 misc_valid
    #   +0x208..+0x27F 120 B log single-line scratch buffer
    #   +0x280  u64 rw_arena (slot_base + 0x200000 if resident, else 0)
    src = "".join(
        (
            emit_entry_and_event_loop(
                interactive_ms=interactive_ms,
                hard_cap_ms=hard_cap_ms,
                force_demo_dialog=force_demo_dialog,
                vol_up=vol_up,
                vol_down=vol_down,
                stride_align=stride_align,
            ),
            *advanced_src,
            emit_early_events(policy_off, early_hold_ms),
            emit_menu_ui(policy_off, "s_prod_fb" if product_name else "s_na"),
            emit_gfx_primitives(),
            emit_rodata(work_slot, product_name),
        )
    )
    enc, _cnt = _KS.asm(src, 0)
    if enc is None:
        raise RuntimeError("failed to assemble fbui_pro")
    return bytes(enc)


__all__ = [
    "API_BIO_CLOSE",
    "API_BIO_OPEN",
    "API_BIO_READ",
    "API_BIO_WRITE",
    "API_BOOT_REASON",
    "API_CUR_TIME",
    "API_DISP_UPD",
    "API_FBBASE_PTR",
    "API_FB_FAIL",
    "API_GD_PTR",
    "API_INFO",
    "API_KEY_PRESSED",
    "API_LOG_BUF_PTR",
    "API_LOG_HDR_PTR",
    "API_MEMALIGN",
    "API_MTK_HALT",
    "API_PWR_SEQ_PTR",
    "API_RC_BASE",
    "API_SET_NONRST2",
    "API_UI_STATE",
    "API_VARLIST_PTR",
    "API_WDT_BASE",
    "FB_BOOT_STAGE_MAX",
    "FB_BOOT_STAGE_MIN",
    "FbuiProSymbols",
    "REQUIRED_FBUI_PRO_SYMBOLS",
    "SymbolConfigError",
    "VA_AVB_OPS",
    "VA_KERNEL_ASPACE",
    "VA_MBLOCK_ALLOC",
    "VA_VMM_ALLOC_PHYS",
    "Z8_OS5_SYMBOLS",
    "_db_blob",
    "_mov64",
    "build_fbui_pro_module",
]
