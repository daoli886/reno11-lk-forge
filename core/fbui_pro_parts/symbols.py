#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro_parts/symbols.py -- L1 API offsets, FbuiProSymbols config, and asm helpers.

All platform-specific VAs and load coordinates used by Mode 3 (Boot UEFI) and
EVT_FASTBOOT_BOOT live here instead of being scattered across inline assembly.
Callers targeting another device must supply a complete FbuiProSymbols mapping;
missing or invalid entries fail closed with SymbolConfigError.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from pathlib import Path

from core.profile_loader import load_profile

# L1 API table offsets (populated by core/v24_patches.py & core/m3_payloads.py)
API_INFO = 0x08
API_BIO_OPEN = 0x10
API_BIO_READ = 0x18
API_BIO_CLOSE = 0x20
API_GD_PTR = 0x28
API_FBBASE_PTR = 0x30
API_DISP_UPD = 0x38
API_VARLIST_PTR = 0x40
API_KEY_PRESSED = 0x48
API_PWR_SEQ_PTR = 0x50
API_LOG_HDR_PTR = 0x58
API_LOG_BUF_PTR = 0x60
API_BOOT_REASON = 0x68
API_RC_BASE = 0x70
API_MTK_HALT = 0x78
API_SET_NONRST2 = 0x80
API_BIO_WRITE = 0x88
API_CUR_TIME = 0x90
API_UI_STATE = 0x98   # 0 = manual slotrun; non-zero = 64 B BSS UI_STATE
API_WDT_BASE = 0xA0   # TOPRGU base VA (platform-supplied via L1 API)
API_MEMALIGN = 0xC0   # void *memalign(size_t align, size_t size)
API_FB_FAIL = 0xC8    # void fastboot_fail(const char *reason)


class SymbolConfigError(ValueError):
    """Raised when a custom symbol configuration is missing required entries or invalid."""

    def __init__(self, message: str, *, missing: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.missing = missing


@dataclass(frozen=True)
class FbuiProSymbols:
    """Explicit platform symbol & memory-map table for fbui_pro advanced paths.

    Menu rendering and input use only the L1 API table in x2. The fields below
    parameterize the LK-specific targets still needed by Mode 3 (Boot UEFI) and
    EVT_FASTBOOT_BOOT (mblock staging, AvbOps hook, and EFI1 mailbox handoff).
    """

    # Shared mblock / VMM symbols (used by both Boot UEFI and fastboot boot)
    mblock_alloc: int
    vmm_alloc_physical: int
    kernel_aspace: int

    # fastboot boot staging bounds + AVB + EFI1 mailbox
    avb_ops: int
    efi_mailbox_va: int
    fb_boot_stage_min: int
    fb_boot_stage_max: int

    # Mode 3 Boot UEFI symbols & load coordinates
    memalign: int
    free: int
    va2pa: int
    decompress_kernel: int
    smc_stub: int
    smc_boot_fid: int
    boot_jump: int
    uefi_kernel_pa: int
    uefi_kernel_va: int
    uefi_dtb_pa: int
    uefi_dtb_va: int

    def __post_init__(self) -> None:
        bad: list[str] = []
        for f in fields(self):
            val = getattr(self, f.name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                bad.append(f"{f.name}={val!r}")
        if bad:
            raise SymbolConfigError(
                "Invalid FbuiProSymbols values (expected positive integers): " + ", ".join(bad)
            )
        if self.fb_boot_stage_min > self.fb_boot_stage_max:
            raise SymbolConfigError(
                f"fb_boot_stage_min (0x{self.fb_boot_stage_min:X}) > "
                f"fb_boot_stage_max (0x{self.fb_boot_stage_max:X})"
            )

    @classmethod
    def required_names(cls) -> tuple[str, ...]:
        return tuple(f.name for f in fields(cls))

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, int]) -> FbuiProSymbols:
        """Build from a caller-provided mapping; fail closed if any required symbol is missing."""
        if not isinstance(mapping, Mapping):
            raise SymbolConfigError(f"Expected symbol mapping, got {type(mapping).__name__}")
        req = cls.required_names()
        missing = tuple(name for name in req if name not in mapping or mapping[name] is None)
        if missing:
            raise SymbolConfigError(
                "Missing required fbui_pro symbol(s): " + ", ".join(missing),
                missing=missing,
            )
        kwargs: dict[str, int] = {}
        for name in req:
            raw = mapping[name]
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise SymbolConfigError(
                    f"Invalid value for fbui_pro symbol '{name}': {raw!r} (expected int)"
                )
            kwargs[name] = raw
        return cls(**kwargs)

    @classmethod
    def from_profile(cls, profile_path: Path) -> FbuiProSymbols:
        """Load FbuiProSymbols from a device profile TOML (fail-closed; no silent Z8 fallback)."""
        prof = load_profile(profile_path)
        image = prof.get("image")
        if not isinstance(image, Mapping) or "alias_base" not in image:
            raise SymbolConfigError(
                f"Profile {profile_path} is missing [image].alias_base"
            )
        alias = int(image["alias_base"])
        parsed: dict[str, int] = {}
        for entry in prof.get("sym", []):
            if "addr" not in entry or "name" not in entry:
                continue
            addr = int(entry["addr"])
            kind = entry.get("kind")
            if kind == "func":
                parsed[entry["name"]] = alias + addr
            elif kind == "global":
                parsed[entry["name"]] = (0xFFFF000000000000 | addr) if addr < 0x100000000 else addr
            else:
                parsed[entry["name"]] = addr
        fbui_sec = prof.get("fbui_pro")
        if isinstance(fbui_sec, Mapping):
            for k, v in fbui_sec.items():
                parsed[k] = v
        return cls.from_mapping(parsed)


REQUIRED_FBUI_PRO_SYMBOLS: tuple[str, ...] = FbuiProSymbols.required_names()

# Verified iQOO Z8 (MT6896 / OS5, lk-os5.elf) reference preset.
Z8_OS5_SYMBOLS = FbuiProSymbols(
    mblock_alloc=0xFFFF000080014710,       # mblock_alloc(size, align, limit, addr, mapping, name)
    vmm_alloc_physical=0xFFFF00008006A014, # vmm_alloc_physical(aspace, name, size, &va, align_log2, pa, vf, mf)
    kernel_aspace=0xFFFF000080231930,      # kernel vmm_aspace_t
    avb_ops=0xFFFF0000800CD5C8,            # AvbOps (+0x20 = get_preloaded_partition)
    efi_mailbox_va=0xFFFF00008F000000,     # EFI1 mailbox VA (PA 0x8F000000)
    fb_boot_stage_min=0x6000000,           # 96 MiB (boot partition size)
    fb_boot_stage_max=0x8000000,           # 128 MiB (fastboot max-download-size)
    memalign=0xFFFF00008006B5A4,           # memalign(align, size)
    free=0xFFFF00008006B650,               # free(ptr)
    va2pa=0xFFFF00008006991C,              # vmm va->pa query
    decompress_kernel=0xFFFF00008000B36C,  # decompress_kernel / gunzip
    smc_stub=0xFFFF00008000D4C8,           # SMC handoff stub
    smc_boot_fid=0xC2000115,               # MTK kernel boot SMC function ID
    boot_jump=0xFFFF00008001D338,          # boot_jump(stub, fid, kernel_pa, dtb_pa, 0)
    uefi_kernel_pa=0x40000000,             # UEFI kernel load PA
    uefi_kernel_va=0xFFFF000040000000,     # UEFI kernel load VA
    uefi_dtb_pa=0x47C80000,                # UEFI DTB load PA
    uefi_dtb_va=0xFFFF000047C80000,        # UEFI DTB load VA
)

# Legacy module-level constants kept for existing callers/emulators (e.g. verify/emu_fbboot_avb.py).
FB_BOOT_STAGE_MIN = Z8_OS5_SYMBOLS.fb_boot_stage_min
FB_BOOT_STAGE_MAX = Z8_OS5_SYMBOLS.fb_boot_stage_max
VA_MBLOCK_ALLOC = Z8_OS5_SYMBOLS.mblock_alloc
VA_VMM_ALLOC_PHYS = Z8_OS5_SYMBOLS.vmm_alloc_physical
VA_KERNEL_ASPACE = Z8_OS5_SYMBOLS.kernel_aspace
VA_AVB_OPS = Z8_OS5_SYMBOLS.avb_ops


def resolve_fbui_symbols(
    symbols: FbuiProSymbols | Mapping[str, int] | None,
) -> FbuiProSymbols:
    """Resolve explicit symbol configuration, defaulting to Z8_OS5_SYMBOLS only when None."""
    if symbols is None:
        return Z8_OS5_SYMBOLS
    if isinstance(symbols, FbuiProSymbols):
        return symbols
    return FbuiProSymbols.from_mapping(symbols)


def mov64(reg: str, val: int) -> str:
    """Emit movz + movk instructions to materialize a 64-bit constant."""
    val &= 0xFFFFFFFFFFFFFFFF
    lines = [f"movz {reg}, #{val & 0xFFFF}"]
    for shift in (16, 32, 48):
        part = (val >> shift) & 0xFFFF
        if part:
            lines.append(f"movk {reg}, #{part}, lsl #{shift}")
    return "\n".join(lines)


def db_blob(label: str, raw: bytes) -> str:
    """Emit a labeled .byte blob (16 bytes per line)."""
    chunks = []
    for i in range(0, len(raw), 16):
        chunks.append("    .byte " + ", ".join(f"0x{b:02X}" for b in raw[i : i + 16]))
    return f"{label}:\n" + "\n".join(chunks)
