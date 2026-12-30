#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/policy.py -- lk-forge POLICY switch page format (32 B, fail-closed).

Layout (little-endian, stored at the declared work slot, e.g. lk_a@0x7F0000):
  +0x00  4B  magic        = b"PLCY" (0x59434C50)
  +0x04  4B  version      = 1
  +0x08  4B  flags        bit0:  FLAG_SLOT_EXEC (allow executing slot module)
                          bit1:  FLAG_AUTO_BOOT (enable A/B-like misc successful_boot/tries auto-boot)
                          bit2:  FLAG_DEBUG_LOG (Debug master: key counters + reset diag + PL_LOG_STORE + UART0)
                          bit3:  FLAG_BOOT_BANNER (legacy master overlay switch)
                          bit4:  FLAG_LOCK_BADGE (first-screen open padlock)
                          bit5:  FLAG_BRAND_LOCKUP (first-screen LK-Forge lockup)
                          bit6:  FLAG_MODE_BANNER (boot-mode banner)
                          bit7:  FLAG_FBUI_FOOTER (fastboot menu brand footer; CLI/compile only, not in UI)
                          bit8:  FLAG_FALLBACK_RO (fallback slot read-only write guard; default 1)
                          bit9:  FLAG_PRELOADER_RO (preloader write guard; default 1)
                          bit10: FLAG_UI_CLASSIC (0=Ambient deep-space aurora UI, 1=Classic ABL UI)
                          Legacy: if bit3 is set and bits 4..7 are all 0, lock/brand/mode stay on.
                          Footer stays on whenever bits 4..7 are all 0.
  +0x0C  4B  active_slot  slot index (0 -> default slot offset 0x700000)
  +0x10  4B  boot_ticket  one-shot normal-boot ticket (>0: smart_fbgate decrements & persists before booting)
  +0x14  8B  reserved     zero
  +0x1C  4B  crc32        IEEE 802.3 CRC32 over bytes[0x00:0x1C]

Fail-closed rule:
  Any mismatch in magic, version, or crc32 => fail-closed (all switches & tickets treated as 0).
"""
from __future__ import annotations

import struct
import zlib

POLICY_MAGIC = b"PLCY"
POLICY_VERSION = 1
POLICY_SIZE = 32
POLICY_DEFAULT_OFF = 0x7F0000

FLAG_SLOT_EXEC = 1 << 0
FLAG_AUTO_BOOT = 1 << 1
FLAG_DEBUG_LOG = 1 << 2
FLAG_BOOT_BANNER = 1 << 3
FLAG_LOCK_BADGE = 1 << 4
FLAG_BRAND_LOCKUP = 1 << 5
FLAG_MODE_BANNER = 1 << 6
FLAG_FBUI_FOOTER = 1 << 7
FLAG_FALLBACK_RO = 1 << 8
FLAG_PRELOADER_RO = 1 << 9
FLAG_UI_CLASSIC = 1 << 10

# Runtime mirror capability bits advertised in L1ApiTable[0] bits[63:48] ([api + 0x06]).
CAP_WRITE_GUARD = 1 << 0

FLAG_OVERLAY_FINE = 0xF0
FLAG_OVERLAY_ALL = FLAG_LOCK_BADGE | FLAG_BRAND_LOCKUP | FLAG_MODE_BANNER | FLAG_FBUI_FOOTER
FLAG_OVERLAY_VISUAL = FLAG_LOCK_BADGE | FLAG_BRAND_LOCKUP | FLAG_MODE_BANNER
FLAG_PROTECT_ALL = FLAG_FALLBACK_RO | FLAG_PRELOADER_RO

# Fresh --enable policy defaults: overlays on, write guards on, Ambient UI selected.
DEFAULT_POLICY_FLAGS = (
    FLAG_SLOT_EXEC
    | FLAG_BOOT_BANNER
    | FLAG_OVERLAY_ALL
    | FLAG_PROTECT_ALL
)


def overlay_fine_used(flags: int) -> bool:
    return (flags & FLAG_OVERLAY_FINE) != 0


def show_lock_badge(flags: int) -> bool:
    if not overlay_fine_used(flags):
        return bool(flags & FLAG_BOOT_BANNER)
    return bool(flags & FLAG_LOCK_BADGE)


def show_brand_lockup(flags: int) -> bool:
    if not overlay_fine_used(flags):
        return bool(flags & FLAG_BOOT_BANNER)
    return bool(flags & FLAG_BRAND_LOCKUP)


def show_mode_banner(flags: int) -> bool:
    if not overlay_fine_used(flags):
        return bool(flags & FLAG_BOOT_BANNER)
    return bool(flags & FLAG_MODE_BANNER)


def show_fbui_footer(flags: int) -> bool:
    if not overlay_fine_used(flags):
        return True
    return bool(flags & FLAG_FBUI_FOOTER)


def fallback_ro_enabled(flags: int) -> bool:
    return bool(flags & FLAG_FALLBACK_RO)


def preloader_ro_enabled(flags: int) -> bool:
    return bool(flags & FLAG_PRELOADER_RO)


def any_write_protect_enabled(flags: int) -> bool:
    return bool(flags & FLAG_PROTECT_ALL)


def ui_classic_enabled(flags: int) -> bool:
    return bool(flags & FLAG_UI_CLASSIC)


def ui_theme_name(flags: int) -> str:
    return "classic" if ui_classic_enabled(flags) else "ambient"


def decode_policy_flags(flags: int) -> dict[str, bool | str]:
    """Return a normalized view of all POLICY flags (bits 0..10)."""
    flags &= 0xFFFFFFFF
    return {
        "slot_exec": bool(flags & FLAG_SLOT_EXEC),
        "auto_boot": bool(flags & FLAG_AUTO_BOOT),
        "debug_log": bool(flags & FLAG_DEBUG_LOG),
        "boot_banner": bool(flags & FLAG_BOOT_BANNER),
        "lock_badge": show_lock_badge(flags),
        "brand_lockup": show_brand_lockup(flags),
        "mode_banner": show_mode_banner(flags),
        "fbui_footer": show_fbui_footer(flags),
        "fallback_ro": fallback_ro_enabled(flags),
        "preloader_ro": preloader_ro_enabled(flags),
        "ui_classic": ui_classic_enabled(flags),
        "ui_theme": ui_theme_name(flags),
    }


def expand_legacy_overlay(flags: int) -> int:
    """Turn a legacy bit3-only page into explicit bits 4..7 while preserving bits 8..31."""
    flags &= 0xFFFFFFFF
    if overlay_fine_used(flags):
        return flags
    flags |= FLAG_FBUI_FOOTER
    if flags & FLAG_BOOT_BANNER:
        flags |= FLAG_OVERLAY_VISUAL
    return flags


def sync_legacy_banner_bit(flags: int) -> int:
    """Keep bit3 set while any first-screen overlay remains on, for old slot modules."""
    flags &= 0xFFFFFFFF
    if flags & FLAG_OVERLAY_VISUAL:
        return flags | FLAG_BOOT_BANNER
    return flags & ~FLAG_BOOT_BANNER


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def encode_policy(
    flags: int = 0,
    active_slot: int = 0,
    boot_ticket: int = 0,
    version: int = POLICY_VERSION,
) -> bytes:
    head = struct.pack(
        "<4sIIII8s",
        POLICY_MAGIC,
        version,
        flags & 0xFFFFFFFF,
        active_slot & 0xFFFFFFFF,
        boot_ticket & 0xFFFFFFFF,
        b"\x00" * 8,
    )
    crc = crc32_ieee(head)
    return head + struct.pack("<I", crc)


def decode_policy(raw: bytes) -> dict:
    """Fail-closed decoder: returns {valid, reason, flags, active_slot, boot_ticket}."""
    if len(raw) < POLICY_SIZE:
        return {"valid": False, "reason": "short", "flags": 0, "active_slot": 0, "boot_ticket": 0}
    buf = raw[:POLICY_SIZE]
    magic, ver, flags, active_slot, boot_ticket, _res, stored_crc = struct.unpack("<4sIIII8sI", buf)
    if magic != POLICY_MAGIC:
        return {"valid": False, "reason": "magic", "flags": 0, "active_slot": 0, "boot_ticket": 0}
    if ver != POLICY_VERSION:
        return {"valid": False, "reason": "version", "flags": 0, "active_slot": 0, "boot_ticket": 0}
    calc_crc = crc32_ieee(buf[:0x1C])
    if calc_crc != stored_crc:
        return {"valid": False, "reason": "crc", "flags": 0, "active_slot": 0, "boot_ticket": 0}
    return {
        "valid": True,
        "reason": "ok",
        "flags": flags,
        "active_slot": active_slot,
        "boot_ticket": boot_ticket,
    }


def selftest() -> None:
    p_on = encode_policy(flags=FLAG_SLOT_EXEC, active_slot=0, boot_ticket=1)
    assert len(p_on) == POLICY_SIZE
    d = decode_policy(p_on)
    assert d["valid"] and (d["flags"] & FLAG_SLOT_EXEC) == FLAG_SLOT_EXEC and d["boot_ticket"] == 1

    # Negative: flip 1 bit -> fail-closed
    bad = bytearray(p_on)
    bad[0x10] ^= 1
    d_bad = decode_policy(bytes(bad))
    assert not d_bad["valid"] and d_bad["flags"] == 0 and d_bad["boot_ticket"] == 0 and d_bad["reason"] == "crc"

    # Negative: bad magic -> fail-closed
    bad_m = b"XXXX" + p_on[4:]
    assert not decode_policy(bad_m)["valid"]

    legacy = FLAG_SLOT_EXEC | FLAG_BOOT_BANNER
    assert show_lock_badge(legacy) and show_brand_lockup(legacy) and show_mode_banner(legacy)
    assert show_fbui_footer(legacy) and show_fbui_footer(FLAG_SLOT_EXEC)
    assert not show_lock_badge(FLAG_SLOT_EXEC)

    expanded = expand_legacy_overlay(legacy)
    assert expanded & FLAG_OVERLAY_ALL == FLAG_OVERLAY_ALL
    only_brand = FLAG_SLOT_EXEC | FLAG_BRAND_LOCKUP
    assert show_brand_lockup(only_brand) and not show_lock_badge(only_brand)
    assert not show_mode_banner(only_brand) and not show_fbui_footer(only_brand)
    assert sync_legacy_banner_bit(only_brand) & FLAG_BOOT_BANNER
    assert sync_legacy_banner_bit(FLAG_SLOT_EXEC | FLAG_FBUI_FOOTER) & FLAG_BOOT_BANNER == 0

    # Extended v9.2 POLICY gates (bit8..10)
    assert DEFAULT_POLICY_FLAGS & FLAG_FALLBACK_RO
    assert DEFAULT_POLICY_FLAGS & FLAG_PRELOADER_RO
    assert (DEFAULT_POLICY_FLAGS & FLAG_UI_CLASSIC) == 0
    ext = encode_policy(flags=DEFAULT_POLICY_FLAGS | FLAG_DEBUG_LOG)
    d_ext = decode_policy(ext)
    assert d_ext["valid"]
    view = decode_policy_flags(d_ext["flags"])
    assert view["fallback_ro"] and view["preloader_ro"] and not view["ui_classic"]
    assert view["ui_theme"] == "ambient" and view["debug_log"] and view["fbui_footer"]
    assert any_write_protect_enabled(d_ext["flags"])

    classic_flags = (DEFAULT_POLICY_FLAGS & ~FLAG_PROTECT_ALL) | FLAG_UI_CLASSIC
    assert not any_write_protect_enabled(classic_flags)
    assert ui_classic_enabled(classic_flags) and ui_theme_name(classic_flags) == "classic"
    # Legacy expansion and banner sync must preserve bit8..10.
    legacy_with_ext = FLAG_SLOT_EXEC | FLAG_BOOT_BANNER | FLAG_FALLBACK_RO | FLAG_UI_CLASSIC
    assert (expand_legacy_overlay(legacy_with_ext) & (FLAG_FALLBACK_RO | FLAG_UI_CLASSIC)) == (
        FLAG_FALLBACK_RO | FLAG_UI_CLASSIC
    )
    assert (sync_legacy_banner_bit(classic_flags) & FLAG_UI_CLASSIC) == FLAG_UI_CLASSIC


if __name__ == "__main__":
    selftest()
    print("PASS core/policy.py selftest")
