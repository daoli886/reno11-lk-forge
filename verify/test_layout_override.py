#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/test_layout_override.py -- SlotLayout override tests (Z8 defaults + 5 MiB slot)."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.layout import SlotLayout, mov_asm, mov_off_asm
from core.policy import POLICY_DEFAULT_OFF
from core.slotfmt import SLTX_DEFAULT_OFF
from core.v23_patches import build_smart_fbgate
from core.v24_patches import (
    build_boot_slot_ui,
    build_write_guard,
    emit_all_v24_patches,
)


def _has_movz(blob: bytes, rd: int, imm16: int, shift: int) -> bool:
    """True if blob contains movz rd,#imm16,lsl#shift (AArch64 wide move)."""
    sa = (shift // 16) & 3
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0xFF800000) == 0xD2800000 and (w & 0x1F) == rd:
            if ((w >> 21) & 0x3) == sa and ((w >> 5) & 0xFFFF) == imm16:
                return True
    return False


def test_defaults_unchanged() -> None:
    lay = SlotLayout()
    assert (lay.slot_off, lay.asset_off, lay.policy_off) == (
        SLTX_DEFAULT_OFF,
        0x720000,
        POLICY_DEFAULT_OFF,
    )
    assert mov_asm("x2", 0x7F0000) == "movz x2, #0x7f, lsl #16"
    assert mov_off_asm("x2", 0x700000, 32) == "movz x2, #0x70, lsl #16\n    add x2, x2, #0x20"
    # default generator output is byte-identical to the implicit-default call
    assert build_smart_fbgate() == build_smart_fbgate(policy_off=0x7F0000)
    assert build_boot_slot_ui()[0] == build_boot_slot_ui(
        policy_off=0x7F0000, slot_off=0x700000
    )[0]
    assert build_write_guard() == build_write_guard(policy_off=0x7F0000)


def test_layout_validation() -> None:
    lay = SlotLayout.for_5mib()
    assert lay.slot_off == 0x3B0000 and lay.asset_off == 0x3D0000 and lay.policy_off == 0x4F0000
    assert lay.policy_off + 32 <= 0x500000
    for bad in (
        dict(slot_off=0x7F0000, asset_off=0x720000, policy_off=0x700000),
        dict(slot_off=0x700000, asset_off=0x7F0000, policy_off=0x7F0000),
        dict(slot_off=0x700100, asset_off=0x720000, policy_off=0x7F0000),  # not 4 KiB aligned
        dict(slot_off=0x700000, asset_off=0x720000, policy_off=0x700000),
    ):
        try:
            SlotLayout(**bad)
        except ValueError:
            continue
        raise AssertionError(f"invalid layout accepted: {bad}")
    try:
        lay.validate(partition_size=0x400000)
    except ValueError:
        pass
    else:
        raise AssertionError("partition size overflow not rejected")


def test_5mib_generators() -> None:
    lay = SlotLayout.for_5mib()
    loader, logo_off, tick_off = build_boot_slot_ui(
        policy_off=lay.policy_off, slot_off=lay.slot_off
    )
    assert len(loader) <= 880 and logo_off == 4 and tick_off == 8
    # POLICY 0x4F0000 = 0x4F << 16 ; SLTX 0x3B0000 = 0x3B << 16 ; body read +32 uses add #32
    assert _has_movz(loader, 2, 0x4F, 16)
    assert _has_movz(loader, 2, 0x3B, 16)
    # SLTX body read offset = slot_off + 32 -> `add x2, x2, #32` (0x91008042)
    assert struct.pack("<I", 0x91008042) in loader
    gate = build_smart_fbgate(policy_off=lay.policy_off)
    assert _has_movz(gate, 2, 0x4F, 16)
    pol_blob, guard_blob = build_write_guard(policy_off=lay.policy_off)
    assert _has_movz(pol_blob, 2, 0x4F, 16)
    assert len(pol_blob) <= 124 and len(guard_blob) <= 196

    patches = emit_all_v24_patches(
        policy_off=lay.policy_off, slot_off=lay.slot_off
    )
    assert set(patches) == set(emit_all_v24_patches())
    assert patches["boot_slot_ui_0xC90"]["body_off"] == 0xC90


def main() -> int:
    test_defaults_unchanged()
    test_layout_validation()
    test_5mib_generators()
    print("PASS layout override: upstream defaults byte-identical, 5 MiB layout validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
