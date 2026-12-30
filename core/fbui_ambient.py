#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_ambient.py -- Modern Ambient FBUI (#6 Deep Space Aurora v9.2) with Classic ABL fallback.

Builds a split two-part package with zero v24 LK loader changes:
  1. PIC ARM64 SLTX module (<= 65,536 B at work_slot@0x700000) handling all 6 LK events:
     - EVT_EARLY_INIT (1): RLE-decoded anti-aliased open padlock & LK-Forge brand lockup.
     - EVT_FASTBOOT_LOGO (2): returns 1 to replace stock logo cleanly.
     - EVT_FASTBOOT_TICK (3) / EVT_LEGACY_STG1 (0):
         * Modern Ambient UI (portrait phone + tablet landscape adaptive split, Tools & Settings,
           compact grouped Boot Config with live POLICY bit1..10 persistence, narrow Slot Switch
           modal, Crash Forensics detail view, and VOL+/VOL- dual-key hardware force-back).
         * Runtime loads & CRC32-verifies the external AMBA v2 asset pack from work_slot@0x720000.
         * Automatic fail-closed fallback to Classic ABL when POLICY.FLAG_UI_CLASSIC (bit10) is set
           OR when the external AMBA v2 asset pack is missing or fails magic/version/CRC32 checks.
     - EVT_BOOT_BANNER (4): centered mode banner under the lockup.
     - EVT_FASTBOOT_BOOT (5): mblock + AvbOps boot staging and PE/COFF .efi EFI1 mailbox handoff.
     - EVT_ISSUE_TICKET (6): one-shot POLICY boot_ticket persistence.
  2. External AMBA v2 binary asset pack (work_slot@0x720000, CRC32-verified):
     - 41 full-color 3D Win11/Android/UEFI/TWRP icons + lossless circular avatars + 4x keycaps.
     - 9 multi-size 4bpp anti-aliased CJK/Latin/Mono font faces.
     - Smooth anti-aliased phone (480pt) & tablet (620pt) giant A/B masks + bloom + top rim.
"""
from __future__ import annotations

from collections.abc import Mapping

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

from core.fbui_ambient_parts import (
    AMBIENT_ASSET_MAGIC,
    AMBIENT_ASSET_MAX_LEN,
    AMBIENT_ASSET_OFF,
    AMBIENT_ASSET_VERSION,
    DEFAULT_DEVICE_MODEL,
    DEFAULT_DEVICE_SOC,
    build_ambient_asset_blob,
    emit_ambient_event_loop,
    emit_ambient_gfx,
    emit_ambient_rodata,
    emit_ambient_screens,
    load_device_info_from_profile,
    validate_ambient_asset_off,
)
from core.fbui_pro_parts import (
    FbuiProSymbols,
    emit_fb_boot,
    emit_gfx_primitives,
    emit_menu_ui,
    emit_uefi_launch,
    resolve_fbui_symbols,
)
from core.slot_policy import DEFAULT_WORK_SLOT, normalize_slot
from core.slotfmt import SLTX_MAX_BODY

_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)


def build_fbui_ambient_module(
    interactive_ms: int = 15000,
    hard_cap_ms: int = 32000,
    work_slot: str = DEFAULT_WORK_SLOT,
    symbols: FbuiProSymbols | Mapping[str, int] | None = None,
    *,
    initial_page: int = 0,
    initial_sel: int = 0,
    device_model: str = DEFAULT_DEVICE_MODEL,
    device_soc: str = DEFAULT_DEVICE_SOC,
    asset_off: int = AMBIENT_ASSET_OFF,
) -> bytes:
    """Assemble the unified Ambient + Classic fallback PIC ARM64 SLTX module."""
    work_slot = normalize_slot(work_slot)
    asset_off = validate_ambient_asset_off(asset_off)
    syms = resolve_fbui_symbols(symbols)
    rodata_asm = emit_ambient_rodata(
        work_slot,
        device_model=device_model,
        device_soc=device_soc,
    )

    src = "".join(
        (
            emit_ambient_event_loop(
                interactive_ms=interactive_ms,
                hard_cap_ms=hard_cap_ms,
                initial_page=initial_page,
                initial_sel=initial_sel,
                memalign_va=syms.memalign,
                asset_off=asset_off,
            ),
            emit_uefi_launch(syms),
            emit_fb_boot(syms, work_slot),
            emit_ambient_screens(),
            emit_ambient_gfx(),
            emit_menu_ui(),
            emit_gfx_primitives(),
            rodata_asm,
        )
    )
    enc, _cnt = _KS.asm(src, 0)
    if enc is None:
        raise RuntimeError("failed to assemble fbui_ambient")
    raw = bytes(enc)
    if len(raw) > SLTX_MAX_BODY:
        raise RuntimeError(
            f"fbui_ambient module too large: {len(raw)} B > SLTX_MAX_BODY ({SLTX_MAX_BODY} B)"
        )
    return raw


__all__ = [
    "AMBIENT_ASSET_MAGIC",
    "AMBIENT_ASSET_MAX_LEN",
    "AMBIENT_ASSET_OFF",
    "AMBIENT_ASSET_VERSION",
    "DEFAULT_DEVICE_MODEL",
    "DEFAULT_DEVICE_SOC",
    "build_ambient_asset_blob",
    "build_fbui_ambient_module",
    "load_device_info_from_profile",
    "validate_ambient_asset_off",
]
