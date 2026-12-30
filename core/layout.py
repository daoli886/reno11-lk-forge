#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/layout.py -- Parameterised work-slot layout (POLICY / SLTX / AMBA asset offsets).

The upstream layout (Z8) reserves a 16 MiB slot:
  SLTX  @ 0x700000, AMBA asset @ 0x720000, POLICY @ 0x7F0000.

Smaller partitions (e.g. a 5 MiB ``lk_a``) need the same three regions moved into the
tail of the partition.  Every generator keeps its historical defaults and accepts an
explicit ``SlotLayout``; nothing in this module mutates a global default.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.policy import POLICY_DEFAULT_OFF, POLICY_SIZE
from core.slotfmt import SLTX_DEFAULT_OFF, SLTX_HDR_SIZE, SLTX_MAX_BODY

AMBIENT_ASSET_OFF = 0x720000
AMBIENT_ASSET_MAX_LEN = 0x7CCA4

# Region sizes used only for layout validation (header + max body, rounded up).
SLTX_WINDOW = SLTX_HDR_SIZE + SLTX_MAX_BODY
POLICY_WINDOW = POLICY_SIZE


def mov_asm(reg: str, value: int) -> str:
    """Return movz/movk instruction text that materialises a non-negative constant."""
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value >= (1 << 64):
        raise ValueError(f"invalid immediate {value!r}")
    chunks = [(value >> shift) & 0xFFFF for shift in (0, 16, 32, 48)]
    lines: list[str] = []
    for idx, chunk in enumerate(chunks):
        if chunk == 0:
            continue
        shift = idx * 16
        if not lines:
            lines.append(
                f"movz {reg}, #{chunk:#x}" if shift == 0 else f"movz {reg}, #{chunk:#x}, lsl #{shift}"
            )
        else:
            lines.append(
                f"movk {reg}, #{chunk:#x}" if shift == 0 else f"movk {reg}, #{chunk:#x}, lsl #{shift}"
            )
    if not lines:
        lines.append(f"movz {reg}, #0")
    return "\n    ".join(lines)


def mov_off_asm(reg: str, base: int, plus: int = 0) -> str:
    """Materialise ``base + plus`` in the canonical movz(+add) form when possible.

    ``+32`` is emitted as a separate ``add`` to keep the historical Z8 instruction
    stream byte-identical; any other value falls back to ``mov_asm``.
    """
    if 0 <= plus < 0x1000 and base % 0x10000 == 0 and 0 <= base <= 0xFFFF0000:
        hi = base >> 16
        first = f"movz {reg}, #{hi:#x}, lsl #16" if hi else f"movz {reg}, #0"
        if plus == 0:
            return first
        add = f"add {reg}, {reg}, #{plus:#x}" if plus >= 8 else f"add {reg}, {reg}, #{plus}"
        return first + "\n    " + add
    return mov_asm(reg, base + plus)


@dataclass(frozen=True)
class SlotLayout:
    """Absolute offsets inside the work slot partition."""

    slot_off: int = SLTX_DEFAULT_OFF
    asset_off: int = AMBIENT_ASSET_OFF
    policy_off: int = POLICY_DEFAULT_OFF

    def __post_init__(self) -> None:
        for name in ("slot_off", "asset_off", "policy_off"):
            val = getattr(self, name)
            if not isinstance(val, int) or isinstance(val, bool):
                raise ValueError(f"{name} must be an int")
            if val < 0 or val & 0xFFF:
                raise ValueError(f"{name} 0x{val:X} must be 4 KiB-aligned")
        self.validate()

    def validate(self, partition_size: int | None = None) -> "SlotLayout":
        s0, s1 = self.slot_off, self.slot_off + SLTX_WINDOW
        a0, a1 = self.asset_off, self.asset_off + AMBIENT_ASSET_MAX_LEN
        p0, p1 = self.policy_off, self.policy_off + POLICY_WINDOW
        if not (s0 < s1 <= a0 < a1 <= p0 < p1):
            raise ValueError(
                "layout must order SLTX < AMBA asset < POLICY without overlap: "
                f"SLTX [0x{s0:X},0x{s1:X}) asset [0x{a0:X},0x{a1:X}) POLICY [0x{p0:X},0x{p1:X})"
            )
        if partition_size is not None and p1 > partition_size:
            raise ValueError(
                f"POLICY end 0x{p1:X} exceeds partition size 0x{partition_size:X}"
            )
        return self

    @classmethod
    def for_5mib(cls) -> "SlotLayout":
        """Reno11-class 5 MiB work slot: SLTX@0x3B0000, asset@0x3D0000, POLICY@0x4F0000."""
        return cls(slot_off=0x3B0000, asset_off=0x3D0000, policy_off=0x4F0000).validate(
            partition_size=0x500000
        )

    @classmethod
    def from_profile(cls, prof: dict) -> "SlotLayout":
        """Build a layout from ``[device]`` keys (defaults = upstream 16 MiB layout)."""
        dev = prof.get("device") if isinstance(prof.get("device"), dict) else {}
        return cls(
            slot_off=int(dev.get("sltx_off", SLTX_DEFAULT_OFF)),
            asset_off=int(dev.get("ambient_asset_off", AMBIENT_ASSET_OFF)),
            policy_off=int(dev.get("policy_off", POLICY_DEFAULT_OFF)),
        )


if __name__ == "__main__":
    lay = SlotLayout.for_5mib()
    print("layout:", lay)
    print(mov_asm("x2", lay.policy_off))
    print("PASS core/layout.py selftest")
