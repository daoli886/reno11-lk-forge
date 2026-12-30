#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/m3_payloads.py -- Profile-driven ARM64 builders for M3 two-zone platform.

Generates:
  1. slotwrite payload (STG1RUN): safely writes data to the declared work slot
     @[0x300000..0x1000000) with dual safety fence (host + ARM64 runtime) and
     readback byte-compare.
  2. slotrun payload (STG1RUN): reads POLICY at work_slot@0x7F0000 (fail-closed IEEE CRC32),
     reads SLTX package at work_slot@0x700000 into an independent 2 MiB download-buffer block,
     verifies header & body CRC32, flips only that 2 MiB block to RO+X (0x789),
     invokes module with L1 API table in x2, then restores original PTE.
  3. PIC zero-hardcoded-address slot modules:
     - build_info_module(msg): prints msg via L1 API [x2, #0x08]
     - build_fbui_min_module(): minimal status screen via L1 API (zero hardcoded LK addrs)
"""
from __future__ import annotations

import struct
from collections.abc import Iterable, Mapping
from pathlib import Path

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

from core.policy import POLICY_DEFAULT_OFF
from core.slot_policy import DEFAULT_WORK_SLOT, load_merged_profile, normalize_slot
from core.slotfmt import SLOT_SAFE_MAX_END, SLOT_SAFE_MIN_OFF, SLTX_DEFAULT_OFF

STG1_MAGIC = b"STG1RUN\x00"
API_MAGIC = 0x0000315650414B4C  # "LKAPV1\0\0"


class MissingSymbolError(ValueError):
    """Raised fail-closed when a profile or symbol table lacks required addresses."""

    def __init__(self, missing: Iterable[str], context: str = "") -> None:
        self.missing: tuple[str, ...] = tuple(missing)
        self.context = context
        prefix = f"{context}: " if context else ""
        names = ", ".join(self.missing)
        super().__init__(
            f"{prefix}missing required profile symbol(s): {names}. "
            "Declare them as [[sym]] entries with an integer addr in the device profile."
        )


REQUIRED_SLOTWRITE_SYMS: tuple[str, ...] = (
    "bio_open_label",
    "bio_read",
    "bio_write",
    "bio_close",
    "memalign",
    "free",
    "info",
)

REQUIRED_SLOTRUN_SYMS: tuple[str, ...] = (
    "bio_open_label",
    "bio_read",
    "bio_write",
    "bio_close",
    "info",
    "dl_base",
    "dl_max",
    "gd_ptr",
    "fbbase_ptr",
    "disp_update",
    "varlist_ptr",
    "key_pressed",
    "pwr_seq_ptr",
    "log_hdr_ptr",
    "log_buf_ptr",
    "boot_reason_ptr",
    "rc_base",
    "mtk_halt",
    "set_nonrst2",
    "current_time",
    "wdt_base",
)

REQUIRED_UEFI_LAUNCH_SYMS: tuple[str, ...] = (
    "bio_open_label",
    "bio_read",
    "bio_close",
    "memalign",
    "free",
    "info",
    "mblock_alloc",
    "va2pa",
    "vmm_alloc_physical",
    "decompress_kernel",
    "boot_jump",
    "smc_stub",
    "kernel_aspace",
    "uefi_kernel_pa",
    "uefi_kernel_va",
    "uefi_dtb_pa",
    "uefi_dtb_va",
    "smc_boot_fid",
)

# Reference Z8 OS5 L1 API table (documentation/tests only; NEVER silently used as fallback).
DEFAULT_DISP: dict[str, int] = {
    "gd_ptr": 0xFFFF00008022E620,
    "fbbase_ptr": 0xFFFF000080231398,
    "disp_update": 0xFFFF00008004F2E0,
    "varlist_ptr": 0xFFFF0000801020B0,
    "key_pressed": 0xFFFF000080023D4C,
    "pwr_seq_ptr": 0xFFFF000080102674,
    "log_hdr_ptr": 0xFFFF000080107820,
    "log_buf_ptr": 0xFFFF000080107830,
    "boot_reason_ptr": 0xFFFF00008010203C,
    "rc_base": 0xFFFF000080124168,
    "mtk_halt": 0xFFFF00008001F430,
    "set_nonrst2": 0xFFFF00008003DF98,
    "current_time": 0xFFFF000080010870,
    "wdt_base": 0xFFFF00001C007000,
}

_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)


def _asm(src: str) -> bytes:
    enc, _cnt = _KS.asm(src)
    if enc is None:
        raise RuntimeError("keystone failed to assemble")
    return bytes(enc)


def _mov64(reg: str, val: int) -> str:
    """Emit movz + up to 3 movk to materialize any 64-bit constant."""
    val &= 0xFFFFFFFFFFFFFFFF
    lines = [f"movz {reg}, #{val & 0xFFFF}"]
    for shift in (16, 32, 48):
        part = (val >> shift) & 0xFFFF
        if part:
            lines.append(f"movk {reg}, #{part}, lsl #{shift}")
    return "\n".join(lines)


def require_syms(
    syms: Mapping[str, int],
    required: Iterable[str],
    *,
    context: str = "",
) -> dict[str, int]:
    """Validate that every symbol in `required` is present as an int (fail-closed)."""
    missing: list[str] = []
    out: dict[str, int] = {}
    for name in required:
        val = syms.get(name)
        if isinstance(val, bool) or not isinstance(val, int):
            missing.append(name)
        else:
            out[name] = val
    if missing:
        raise MissingSymbolError(missing, context=context)
    return out


def load_syms_from_profile(
    profile_path: Path,
    *,
    overlay_path: Path | None = None,
    required: Iterable[str] | None = None,
) -> dict[str, int]:
    """Load [[sym]] entries from a device TOML profile (+ optional overlay) without silent fallback."""
    prof = load_merged_profile(profile_path, overlay_path)
    alias = int(prof["image"]["alias_base"])
    out: dict[str, int] = {}
    for s in prof.get("sym", []):
        if "addr" not in s:
            continue
        addr = int(s["addr"])
        if s.get("kind") == "func":
            out[s["name"]] = alias + addr
        elif s.get("kind") == "global":
            out[s["name"]] = (0xFFFF000000000000 | addr) if addr < 0x100000000 else addr
        else:
            out[s["name"]] = addr
    if required is not None:
        require_syms(out, required, context=profile_path.name)
    return out


# ----------------------------------------------------------------------------
# 1. slotwrite payload (STG1RUN): write arbitrary bytes into the declared work slot
# ----------------------------------------------------------------------------
def build_slotwrite_payload(
    syms: dict[str, int],
    part_offset: int,
    data: bytes,
    part: str = DEFAULT_WORK_SLOT,
) -> bytes:
    """Build a STG1RUN payload that writes `data` to `part@part_offset` and readback-verifies."""
    part = normalize_slot(part)
    if not data:
        raise ValueError("data must be non-empty")
    if part_offset < SLOT_SAFE_MIN_OFF or (part_offset + len(data)) > SLOT_SAFE_MAX_END:
        raise ValueError(
            f"REFUSED: offset 0x{part_offset:X}..0x{part_offset+len(data):X} "
            f"violates slot safe range [0x{SLOT_SAFE_MIN_OFF:X}, 0x{SLOT_SAFE_MAX_END:X}]"
        )
    if len(data) > 0x10000:
        raise ValueError("slotwrite max single write is 64 KiB")

    req = require_syms(syms, REQUIRED_SLOTWRITE_SYMS, context="build_slotwrite_payload")
    bio_open = req["bio_open_label"]
    bio_read = req["bio_read"]
    bio_write = req["bio_write"]
    bio_close = req["bio_close"]
    memalign = req["memalign"]
    free_fn = req["free"]
    info_fn = req["info"]

    # Pad data to 4-byte boundary for clean payload layout (write exact len(data))
    data_len = len(data)
    src = f"""
    stp x29, x30, [sp, #-0x50]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]

    // Runtime safety fence: off >= 0x300000 and off + len <= 0x1000000
    {_mov64('x19', part_offset)}
    {_mov64('x20', data_len)}
    {_mov64('x9', SLOT_SAFE_MIN_OFF)}
    cmp x19, x9
    b.lo err_fence
    add x10, x19, x20
    {_mov64('x9', SLOT_SAFE_MAX_END)}
    cmp x10, x9
    b.hi err_fence

    // x21 = pointer to embedded data (RO page, read-only)
    adr x21, embedded_data

    // h = bio_open(work slot)
    adr x0, s_lkb
    {_mov64('x9', bio_open)}
    blr x9
    cbz x0, err_open
    mov x22, x0

    // n = bio_write(h, x21, x19, x20)
    mov x0, x22
    mov x1, x21
    mov x2, x19
    mov x3, x20
    {_mov64('x9', bio_write)}
    blr x9
    cmp x0, x20
    b.ne err_write

    // buf = memalign(64, x20)
    mov x0, #64
    mov x1, x20
    {_mov64('x9', memalign)}
    blr x9
    cbz x0, err_oom
    mov x23, x0

    // n = bio_read(h, x23, x19, x20)
    mov x0, x22
    mov x1, x23
    mov x2, x19
    mov x3, x20
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, x20
    b.ne err_read

    // Byte-by-byte readback verify (bounded loop)
    mov x24, #0
cmp_loop:
    cmp x24, x20
    b.hs cmp_ok
    ldrb w8, [x21, x24]
    ldrb w9, [x23, x24]
    cmp w8, w9
    b.ne err_verify
    add x24, x24, #1
    b cmp_loop

cmp_ok:
    mov x0, x23
    {_mov64('x9', free_fn)}
    blr x9
    mov x0, x22
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_ok
    {_mov64('x9', info_fn)}
    blr x9
    mov w0, #0
    b done

err_verify:
    mov x0, x23
    {_mov64('x9', free_fn)}
    blr x9
    mov x0, x22
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_err_ver
    b print_err

err_read:
    mov x0, x23
    {_mov64('x9', free_fn)}
    blr x9
    mov x0, x22
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_err_rd
    b print_err

err_oom:
    mov x0, x22
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_err_oom
    b print_err

err_write:
    mov x0, x22
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_err_wr
    b print_err

err_open:
    adr x0, s_err_open
    b print_err

err_fence:
    adr x0, s_err_fence

print_err:
    {_mov64('x9', info_fn)}
    blr x9
    mov w0, #1

done:
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

    .balign 4
s_lkb:       .asciz "{part}"
s_ok:        .asciz "M3WR:OK"
s_err_fence: .asciz "M3WR:ERR_FENCE"
s_err_open:  .asciz "M3WR:ERR_OPEN"
s_err_wr:    .asciz "M3WR:ERR_WRITE"
s_err_oom:   .asciz "M3WR:ERR_OOM"
s_err_rd:    .asciz "M3WR:ERR_READ"
s_err_ver:   .asciz "M3WR:ERR_VERIFY"
    .balign 8
embedded_data:
    """
    code = _asm(src)
    return STG1_MAGIC + code + data


# OS5 v24 boot handoff pins (IDA lk-v24.elf, imagebase 0xFFFF000080000000)
_ALIAS = 0xFFFF000080000000
UEFI_SLOT_OFF = 0x800000
UEFI_KERNEL_PA = 0x40000000
UEFI_KERNEL_VA = 0xFFFF000040000000
UEFI_DTB_PA = 0x47C80000
UEFI_DTB_VA = 0xFFFF000047C80000
UEFI_KERNEL_MAP = 0x7C80000
UEFI_DTB_MAP = 0x400000
_PMM_ALLOC = _ALIAS + 0x14710
_VA2PA = _ALIAS + 0x6991C
_VMM_MAP = _ALIAS + 0x6A014
_GUNZIP = _ALIAS + 0xB36C
_BOOT_JUMP = _ALIAS + 0x1D338
_SMC_STUB = _ALIAS + 0xD4C8
_ASPACE = _ALIAS + 0x231930
_ANDROID_MAGIC = 0x2144494F52444E41  # "ANDROID!"
_RAWBOOT_MAGIC = 0x2D544F4F42574152  # "RAWBOOT-"
_SHIM_WORD = 0x10000701
_FDT_MAGIC_LE = 0xEDFE0DD0


def build_uefi_launch_payload(
    syms: Mapping[str, int],
    jump: bool = False,
    part: str = DEFAULT_WORK_SLOT,
) -> bytes:
    """STG1RUN loader: read work_slot@0x800000, gunzip UEFI to kernel_pa, place DTB, optional jump.

    jump=False prepares and returns to fastboot (INFO UEFI:READY).
    jump=True calls the same boot_jump/SMC path LK uses for linux handoff.
    """
    part = normalize_slot(part)
    req = require_syms(syms, REQUIRED_UEFI_LAUNCH_SYMS, context="build_uefi_launch_payload")
    bio_open = req["bio_open_label"]
    bio_read = req["bio_read"]
    bio_close = req["bio_close"]
    memalign = req["memalign"]
    free_fn = req["free"]
    info_fn = req["info"]
    pmm_alloc = req["mblock_alloc"]
    va2pa = req["va2pa"]
    vmm_map = req["vmm_alloc_physical"]
    gunzip = req["decompress_kernel"]
    boot_jump = req["boot_jump"]
    smc_stub = req["smc_stub"]
    aspace = req["kernel_aspace"]
    kernel_pa = req["uefi_kernel_pa"]
    kernel_va = req["uefi_kernel_va"]
    dtb_pa = req["uefi_dtb_pa"]
    dtb_va = req["uefi_dtb_va"]
    smc_fid = req["smc_boot_fid"]
    jump_ins = "b do_jump" if jump else "b ready_only"

    src = f"""
    stp x29, x30, [sp, #-0x80]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]
    mov x19, xzr
    mov x20, xzr

    adr x0, s_start
    {_mov64('x9', info_fn)}
    blr x9

    // header scratch
    mov x0, #64
    mov x1, #2048
    {_mov64('x9', memalign)}
    blr x9
    cbz x0, err_oom
    mov x20, x0

    adr x0, s_lkb
    {_mov64('x9', bio_open)}
    blr x9
    cbz x0, err_open
    mov x19, x0

    mov x0, x19
    mov x1, x20
    {_mov64('x2', UEFI_SLOT_OFF)}
    mov x3, #2048
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, #2048
    b.ne err_read

    ldr x8, [x20]
    {_mov64('x9', _ANDROID_MAGIC)}
    cmp x8, x9
    b.ne err_hdr
    ldr x8, [x20, #48]
    {_mov64('x9', _RAWBOOT_MAGIC)}
    cmp x8, x9
    b.ne err_hdr

    ldr w23, [x20, #8]          // kernel_size
    ldr w8, [x20, #12]          // kernel_addr
    {_mov64('x9', kernel_pa)}
    cmp x8, x9
    b.ne err_hdr
    ldr w8, [x20, #32]          // tags_addr
    {_mov64('x9', dtb_pa)}
    cmp x8, x9
    b.ne err_hdr
    ldr w24, [x20, #36]         // page_size
    cmp w24, #0x800
    b.lo err_hdr
    mov w8, #0x10000
    cmp w24, w8
    b.hi err_hdr

    // dtb_off = align(page + kernel_size, page)
    add w8, w23, w24
    sub w9, w24, #1
    add w8, w8, w9
    bic w25, w8, w9

    // free header scratch, then read FDT totalsize
    mov x0, x20
    {_mov64('x9', free_fn)}
    blr x9
    mov x20, xzr

    mov x0, #64
    mov x1, #16
    {_mov64('x9', memalign)}
    blr x9
    cbz x0, err_oom
    mov x27, x0
    mov x0, x19
    mov x1, x27
    {_mov64('x2', UEFI_SLOT_OFF)}
    add x2, x2, x25
    mov x3, #8
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, #8
    b.ne err_read
    ldr w8, [x27]
    {_mov64('x9', _FDT_MAGIC_LE)}
    cmp w8, w9
    b.ne err_dtb
    ldr w8, [x27, #4]
    rev w26, w8                 // dtb size
    cbz w26, err_dtb
    {_mov64('x9', UEFI_DTB_MAP)}
    cmp w26, w9
    b.hi err_dtb
    mov x0, x27
    {_mov64('x9', free_fn)}
    blr x9

    add w21, w25, w26           // bytes to load
    {_mov64('x9', 0x800000)}
    cmp w21, w9
    b.hi err_hdr

    mov x0, #64
    mov x1, x21
    {_mov64('x9', memalign)}
    blr x9
    cbz x0, err_oom
    mov x20, x0

    mov x22, xzr
read_loop:
    cmp x22, x21
    b.hs read_done
    sub x3, x21, x22
    mov x8, #0x10000
    cmp x3, x8
    csel x3, x8, x3, hi
    mov x28, x3
    mov x0, x19
    add x1, x20, x22
    {_mov64('x2', UEFI_SLOT_OFF)}
    add x2, x2, x22
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, x28
    b.ne err_read
    add x22, x22, x28
    b read_loop
read_done:
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
    mov x19, xzr

    adr x0, s_read
    {_mov64('x9', info_fn)}
    blr x9

    // reserve + map kernel window
    {_mov64('x0', UEFI_KERNEL_MAP)}
    mov x1, #0x1000
    mov x2, #-1
    {_mov64('x3', kernel_pa)}
    mov w4, wzr
    adr x5, s_mbk
    {_mov64('x9', pmm_alloc)}
    blr x9
    {_mov64('x8', kernel_pa)}
    cmp x0, x8
    b.eq kernel_mapped_check
    {_mov64('x0', kernel_va)}
    {_mov64('x9', va2pa)}
    blr x9
    cbz x0, err_map
    b kernel_gunzip
kernel_mapped_check:
    {_mov64('x0', kernel_va)}
    {_mov64('x9', va2pa)}
    blr x9
    cbnz x0, kernel_gunzip
    {_mov64('x8', kernel_va)}
    str x8, [sp, #0x60]
    {_mov64('x0', aspace)}
    adr x1, s_vmk
    {_mov64('x2', UEFI_KERNEL_MAP)}
    add x3, sp, #0x60
    mov w4, #0xC
    {_mov64('x5', kernel_pa)}
    mov w6, #1
    mov w7, wzr
    {_mov64('x9', vmm_map)}
    blr x9
    cbnz w0, err_map

kernel_gunzip:
    add x0, x20, x24            // gzip kernel
    {_mov64('x1', kernel_va)}
    mov w2, w23
    {_mov64('x3', UEFI_KERNEL_MAP)}
    {_mov64('x9', gunzip)}
    blr x9
    cbnz w0, err_gunzip
    {_mov64('x8', kernel_va)}
    ldr w8, [x8]
    {_mov64('x9', _SHIM_WORD)}
    cmp w8, w9
    b.ne err_shim

    adr x0, s_gunzip
    {_mov64('x9', info_fn)}
    blr x9

    // reserve + map dtb window
    {_mov64('x0', UEFI_DTB_MAP)}
    mov x1, #0x1000
    mov x2, #-1
    {_mov64('x3', dtb_pa)}
    mov w4, wzr
    adr x5, s_mbd
    {_mov64('x9', pmm_alloc)}
    blr x9
    {_mov64('x8', dtb_pa)}
    cmp x0, x8
    b.eq dtb_mapped_check
    {_mov64('x0', dtb_va)}
    {_mov64('x9', va2pa)}
    blr x9
    cbz x0, err_map
    b dtb_copy
dtb_mapped_check:
    {_mov64('x0', dtb_va)}
    {_mov64('x9', va2pa)}
    blr x9
    cbnz x0, dtb_copy
    {_mov64('x8', dtb_va)}
    str x8, [sp, #0x60]
    {_mov64('x0', aspace)}
    adr x1, s_vmd
    {_mov64('x2', UEFI_DTB_MAP)}
    add x3, sp, #0x60
    mov w4, #0xC
    {_mov64('x5', dtb_pa)}
    mov w6, #1
    mov w7, wzr
    {_mov64('x9', vmm_map)}
    blr x9
    cbnz w0, err_map

dtb_copy:
    add x0, x20, x25
    {_mov64('x1', dtb_va)}
    mov w2, w26
copy_loop:
    cbz w2, copy_done
    ldrb w8, [x0], #1
    strb w8, [x1], #1
    sub w2, w2, #1
    b copy_loop
copy_done:
    {_mov64('x8', dtb_va)}
    ldr w8, [x8]
    {_mov64('x9', _FDT_MAGIC_LE)}
    cmp w8, w9
    b.ne err_dtb

    adr x0, s_dtb
    {_mov64('x9', info_fn)}
    blr x9

    {jump_ins}

ready_only:
    adr x0, s_ready
    {_mov64('x9', info_fn)}
    blr x9
    mov w0, wzr
    b done

do_jump:
    adr x0, s_jump
    {_mov64('x9', info_fn)}
    blr x9
    {_mov64('x0', smc_stub)}
    {_mov64('x1', smc_fid)}
    {_mov64('x2', kernel_pa)}
    {_mov64('x3', dtb_pa)}
    mov x4, xzr
    {_mov64('x9', boot_jump)}
    blr x9
    adr x0, s_ret
    {_mov64('x9', info_fn)}
    blr x9
    mov w0, #1
    b done

err_oom:
    adr x0, s_oom
    b print_err
err_open:
    adr x0, s_open
    b print_err
err_read:
    adr x0, s_readerr
    b print_err
err_hdr:
    adr x0, s_hdr
    b print_err
err_map:
    adr x0, s_map
    b print_err
err_gunzip:
    adr x0, s_gz
    b print_err
err_shim:
    adr x0, s_shim
    b print_err
err_dtb:
    adr x0, s_dtberr
print_err:
    mov x28, x0
    cbz x19, print_only
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
print_only:
    mov x0, x28
    {_mov64('x9', info_fn)}
    blr x9
    mov w0, #1

done:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x80
    ret

    .balign 4
s_lkb:     .asciz "{part}"
s_vmk:     .asciz "vm_kernel"
s_vmd:     .asciz "vm_dtb"
s_mbk:     .asciz "mb_kernel"
s_mbd:     .asciz "mb_dtb"
s_start:   .asciz "UEFI:START"
s_read:    .asciz "UEFI:READ"
s_gunzip:  .asciz "UEFI:GUNZIP"
s_dtb:     .asciz "UEFI:DTB"
s_ready:   .asciz "UEFI:READY"
s_jump:    .asciz "UEFI:JUMP"
s_ret:     .asciz "UEFI:JUMP_RET"
s_oom:     .asciz "UEFI:ERR_OOM"
s_open:    .asciz "UEFI:ERR_OPEN"
s_readerr: .asciz "UEFI:ERR_READ"
s_hdr:     .asciz "UEFI:ERR_HDR"
s_map:     .asciz "UEFI:ERR_MAP"
s_gz:      .asciz "UEFI:ERR_GUNZIP"
s_shim:    .asciz "UEFI:ERR_SHIM"
s_dtberr:  .asciz "UEFI:ERR_DTB"
    .balign 8
    """
    return STG1_MAGIC + _asm(src)


# ----------------------------------------------------------------------------
# 2. slotrun payload (STG1RUN): POLICY check + SLTX verify + isolated 2MiB exec
# ----------------------------------------------------------------------------
def build_slotrun_payload(
    syms: Mapping[str, int],
    policy_off: int = POLICY_DEFAULT_OFF,
    slot_off: int = SLTX_DEFAULT_OFF,
    part: str = DEFAULT_WORK_SLOT,
) -> bytes:
    """Build a STG1RUN payload that checks POLICY (fail-closed) and runs the SLTX slot module."""
    part = normalize_slot(part)
    req = require_syms(syms, REQUIRED_SLOTRUN_SYMS, context="build_slotrun_payload")
    bio_open = req["bio_open_label"]
    bio_read = req["bio_read"]
    bio_write = req["bio_write"]
    bio_close = req["bio_close"]
    info_fn = req["info"]
    dl_base_ptr = req["dl_base"]
    dl_max_ptr = req["dl_max"]
    gd_ptr = req["gd_ptr"]
    fbbase_ptr = req["fbbase_ptr"]
    disp_upd = req["disp_update"]
    varlist_ptr = req["varlist_ptr"]
    key_pressed = req["key_pressed"]
    pwr_seq_ptr = req["pwr_seq_ptr"]
    log_hdr_ptr = req["log_hdr_ptr"]
    log_buf_ptr = req["log_buf_ptr"]
    boot_reason_ptr = req["boot_reason_ptr"]
    rc_base = req["rc_base"]
    mtk_halt = req["mtk_halt"]
    set_nonrst2 = req["set_nonrst2"]
    current_time = req["current_time"]
    wdt_base = req["wdt_base"]

    # Stack frame layout (0x1A0 bytes):
    #   +0x00..+0x5F  saved regs (x29..x30, x19..x28)
    #   +0x60..+0x7F  32 B scratch (POLICY / SLTX header)
    #   +0x80..+0x11F 160 B L1 API table (passed in x2; first 64 B backwards compatible!)
    #   +0x120  u64 saved_pte_va
    #   +0x128  u64 saved_pte_orig
    #   +0x130  u64 exec_base
    src = f"""
    stp x29, x30, [sp, #-0x1A0]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]

    // Open work slot
    adr x0, s_lkb
    {_mov64('x9', bio_open)}
    blr x9
    cbz x0, err_open
    mov x19, x0                 // x19 = bio handle

    // 1) Read 32 B POLICY into [sp, #0x60]
    mov x0, x19
    add x1, sp, #0x60
    {_mov64('x2', policy_off)}
    mov x3, #32
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, #32
    b.ne deny_policy

    // Check magic == "PLCY" (0x59434C50)
    ldr w8, [sp, #0x60]
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16
    cmp w8, w9
    b.ne deny_policy

    // Check version == 1
    ldr w8, [sp, #0x64]
    cmp w8, #1
    b.ne deny_policy

    // Check CRC32(policy[0:0x1C]) == policy[0x1C]
    add x0, sp, #0x60
    mov x1, #0x1C
    bl crc32_fn
    ldr w9, [sp, #0x7C]
    cmp w0, w9
    b.ne deny_policy

    // Check FLAG_SLOT_EXEC (bit0) == 1
    ldr w8, [sp, #0x68]
    tbz w8, #0, deny_policy

    // 2) Verify download buffer capacity >= 0x400000 and compute isolated 2 MiB block
    {_mov64('x8', dl_max_ptr)}
    ldr w9, [x8]
    {_mov64('x10', 0x400000)}
    cmp x9, x10
    b.lo err_nomem

    {_mov64('x8', dl_base_ptr)}
    ldr x9, [x8]
    cbz x9, err_nomem
    {_mov64('x10', 0x200000)}
    add x9, x9, x10
    and x20, x9, #0xffffffffffe00000   // x20 = next 2 MiB aligned VA (e.g. 0xFFFF000080800000)
    str x20, [sp, #0x148]

    // 3) Read 32 B SLTX header into [sp, #0x60]
    mov x0, x19
    add x1, sp, #0x60
    {_mov64('x2', slot_off)}
    mov x3, #32
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, #32
    b.ne err_badhdr

    // Check magic == "SLTX" (0x58544C53)
    ldr w8, [sp, #0x60]
    movz w9, #0x4C53
    movk w9, #0x5854, lsl #16
    cmp w8, w9
    b.ne err_badhdr

    // Check version == 1
    ldr w8, [sp, #0x64]
    cmp w8, #1
    b.ne err_badhdr

    // Check hdr_crc32 == CRC32(hdr[0:0x18])
    add x0, sp, #0x60
    mov x1, #0x18
    bl crc32_fn
    ldr w9, [sp, #0x78]
    cmp w0, w9
    b.ne err_badhdr

    // Load body_len (x21), entry_off (x22), body_crc32 (w23)
    ldr w21, [sp, #0x6C]
    ldr w22, [sp, #0x70]
    ldr w23, [sp, #0x74]
    cmp w21, #4
    b.lo err_badhdr
    movz w9, #1, lsl #16
    cmp w21, w9
    b.hi err_badhdr
    tst w21, #3
    b.ne err_badhdr
    cmp w22, w21
    b.hs err_badhdr
    tst w22, #3
    b.ne err_badhdr

    // 4) Read body directly into RW exec_base (x20)
    mov x0, x19
    mov x1, x20
    {_mov64('x2', slot_off + 32)}
    mov x3, x21
    {_mov64('x9', bio_read)}
    blr x9
    cmp x0, x21
    b.ne err_badcrc

    // Close bio handle before touching page tables
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
    mov x19, #0

    // Verify body CRC32
    mov x0, x20
    mov x1, x21
    bl crc32_fn
    cmp w0, w23
    b.ne err_badcrc_closed

    // 5) Clean D-cache over [x20, x20 + x21)
    and x12, x20, #0xffffffffffffffc0
    add x13, x20, x21
    add x13, x13, #0x3F
    and x13, x13, #0xffffffffffffffc0
dc_loop:
    dc civac, x12
    add x12, x12, #0x40
    cmp x12, x13
    b.lo dc_loop
    dsb sy

    // 6) Walk TTBR1_EL1 to locate the 2 MiB block PTE covering x20
    mrs x1, ttbr1_el1
    and x3, x1, #0xfffffffff000        // table PA
    mrs x2, tcr_el1
    ubfx x2, x2, #16, #6               // T1SZ
    cmp x2, #16
    b.lo err_pte
    cmp x2, #32
    b.hi err_pte
    mov x8, #55
    sub x8, x8, x2                     // initial shift
    movz x6, #0xFFFF, lsl #48          // PA->VA alias prefix

walk_loop:
    lsr x5, x20, x8
    and x5, x5, #0x1FF
    lsl x5, x5, #3
    add x5, x3, x5                     // entry PA
    add x11, x5, x6                    // entry VA
    ldr x7, [x11]
    and x9, x7, #3
    cmp x9, #3
    b.eq walk_next
    cmp x9, #1
    b.eq walk_block
    b err_pte

walk_next:
    cmp x8, #12
    b.eq err_pte
    and x3, x7, #0xfffffffff000
    sub x8, x8, #9
    b walk_loop

walk_block:
    // Save entry VA (x11) and original PTE (x7) on stack
    str x11, [sp, #0x138]
    str x7,  [sp, #0x140]
    // Clear PXN(53)/UXN(54) and set AP[2](bit7) => RO+X (0x789)
    and x7, x7, #0xff9fffffffffffff
    orr x7, x7, #0x80
    str x7, [x11]
    dsb sy
    tlbi vmalle1
    dsb sy
    ic ialluis
    dsb sy
    isb

    // 7) Populate 160 B L1 API table at [sp, #0x80..+0x11F]
    {_mov64('x8', API_MAGIC)}
    str x8, [sp, #0x80]
    {_mov64('x8', info_fn)}
    str x8, [sp, #0x88]
    {_mov64('x8', bio_open)}
    str x8, [sp, #0x90]
    {_mov64('x8', bio_read)}
    str x8, [sp, #0x98]
    {_mov64('x8', bio_close)}
    str x8, [sp, #0xA0]
    {_mov64('x8', gd_ptr)}
    str x8, [sp, #0xA8]
    {_mov64('x8', fbbase_ptr)}
    str x8, [sp, #0xB0]
    {_mov64('x8', disp_upd)}
    str x8, [sp, #0xB8]
    {_mov64('x8', varlist_ptr)}
    str x8, [sp, #0xC0]
    {_mov64('x8', key_pressed)}
    str x8, [sp, #0xC8]
    {_mov64('x8', pwr_seq_ptr)}
    str x8, [sp, #0xD0]
    {_mov64('x8', log_hdr_ptr)}
    str x8, [sp, #0xD8]
    {_mov64('x8', log_buf_ptr)}
    str x8, [sp, #0xE0]
    {_mov64('x8', boot_reason_ptr)}
    str x8, [sp, #0xE8]
    {_mov64('x8', rc_base)}
    str x8, [sp, #0xF0]
    {_mov64('x8', mtk_halt)}
    str x8, [sp, #0xF8]
    {_mov64('x8', set_nonrst2)}
    str x8, [sp, #0x100]
    {_mov64('x8', bio_write)}
    str x8, [sp, #0x108]
    {_mov64('x8', current_time)}
    str x8, [sp, #0x110]
    str xzr, [sp, #0x118]              // api+0x98 ui_state = 0 (manual mode)
    {_mov64('x8', wdt_base)}
    str x8, [sp, #0x120]              // api+0xA0 wdt_base (TOPRGU)

    // 8) Invoke slot module: x0 = exec_base, w1 = body_len, x2 = &api_table, w3 = 0 (EVT_LEGACY_STG1)
    mov x0, x20
    mov w1, w21
    add x2, sp, #0x80
    mov w3, wzr
    add x9, x20, x22
    blr x9
    mov x24, x0                        // save module return code

    // 9) Restore original PTE of exec_base 2 MiB block
    ldr x11, [sp, #0x138]
    ldr x7,  [sp, #0x140]
    str x7, [x11]
    dsb sy
    tlbi vmalle1
    dsb sy
    isb

    adr x0, s_done
    {_mov64('x9', info_fn)}
    blr x9
    mov x0, x24
    b exit_ok

deny_policy:
    cbz x19, deny_closed
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
deny_closed:
    adr x0, s_deny
    b print_fail

err_nomem:
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_nomem
    b print_fail

err_badhdr:
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
    adr x0, s_badhdr
    b print_fail

err_badcrc:
    mov x0, x19
    {_mov64('x9', bio_close)}
    blr x9
err_badcrc_closed:
    adr x0, s_badcrc
    b print_fail

err_pte:
    adr x0, s_badpte
    b print_fail

err_open:
    adr x0, s_badopen

print_fail:
    {_mov64('x9', info_fn)}
    blr x9
    mov w0, #1

exit_ok:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x1A0
    ret

    // ---- Pure bitwise IEEE 802.3 CRC32(x0=buf, x1=len) -> w0 ----
crc32_fn:
    mvn w2, wzr                        // crc = 0xFFFFFFFF
    movz w5, #0x8320
    movk w5, #0xEDB8, lsl #16          // poly = 0xEDB88320
    cbz x1, crc_end
crc_byte:
    ldrb w3, [x0], #1
    eor w2, w2, w3
    mov w4, #8
crc_bit:
    and w6, w2, #1
    lsr w2, w2, #1
    cbz w6, crc_nobit
    eor w2, w2, w5
crc_nobit:
    subs w4, w4, #1
    b.ne crc_bit
    subs x1, x1, #1
    b.ne crc_byte
crc_end:
    mvn w0, w2
    ret

    .balign 4
s_lkb:     .asciz "{part}"
s_done:    .asciz "SLTX:DONE"
s_deny:    .asciz "PLCY:DENY"
s_nomem:   .asciz "SLTX:NOMEM"
s_badhdr:  .asciz "SLTX:BADHDR"
s_badcrc:  .asciz "SLTX:BADCRC"
s_badpte:  .asciz "SLTX:BADPTE"
s_badopen: .asciz "SLTX:BADOPEN"
    """
    return STG1_MAGIC + _asm(src)


# ----------------------------------------------------------------------------
# 3. Zero-hardcoded-address PIC slot modules (receive L1 API table in x2)
# ----------------------------------------------------------------------------
def build_info_module(message: str) -> bytes:
    """Build a tiny position-independent slot module that prints `message` via L1 API."""
    if len(message) > 50 or '"' in message or "\n" in message:
        raise ValueError("message must be <=50 ASCII chars without quotes/newlines")
    src = f"""
    stp x29, x30, [sp, #-0x10]!
    mov x29, sp
    ldr x9, [x2, #0x08]        // L1 API: fastboot_info
    adr x0, msg
    blr x9
    mov w0, #0
    ldp x29, x30, [sp], #0x10
    ret
    .balign 4
msg:
    .asciz "{message}"
    """
    return _asm(src)


# Compact 5x7 bitmap font for uppercase A-Z, 0-9, '-', '.', ':', ' ' (7 bytes per glyph)
_FONT_5X7: dict[str, tuple[int, ...]] = {
    " ": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
    "-": (0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00),
    ".": (0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C),
    ":": (0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00),
    "0": (0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E),
    "1": (0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "2": (0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F),
    "3": (0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E),
    "4": (0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02),
    "5": (0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E),
    "6": (0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E),
    "7": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08),
    "8": (0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E),
    "9": (0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C),
    "A": (0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "B": (0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E),
    "C": (0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E),
    "D": (0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C),
    "E": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F),
    "F": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10),
    "G": (0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F),
    "H": (0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "I": (0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "K": (0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11),
    "L": (0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F),
    "M": (0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11),
    "N": (0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11),
    "O": (0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "P": (0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10),
    "R": (0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11),
    "S": (0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E),
    "T": (0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
    "U": (0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "V": (0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04),
    "W": (0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11),
    "X": (0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11),
    "Y": (0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04),
    "Z": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F),
}
_FONT_ORDER = list(_FONT_5X7.keys())
_FONT_INDEX = {ch: i for i, ch in enumerate(_FONT_ORDER)}


def _encode_text_indices(text: str) -> bytes:
    return bytes([_FONT_INDEX[c] for c in text.upper()] + [0xFF])


def build_fbui_min_module(
    title: str = "LK-FORGE M3",
    subtitle: str = "SLOT-B V2.2 OK",
    corner_tl: str = "TL",
    corner_tr: str = "TR",
    corner_bl: str = "BL",
    corner_br: str = "BR",
) -> bytes:
    """Build a minimal, zero-hardcoded-address PIC framebuffer status screen module.

    Draws on multiple distinct positions (4 corners + top banner + center status)
    with dark navy background and bright text, then calls mt_disp_update(0,0,W,H).
    """
    font_blob = b"".join(bytes(_FONT_5X7[ch]) for ch in _FONT_ORDER)
    # Build data blob: 6 text strings (0xFF terminated) + font_blob
    texts = [
        _encode_text_indices(title),
        _encode_text_indices(subtitle),
        _encode_text_indices(corner_tl),
        _encode_text_indices(corner_tr),
        _encode_text_indices(corner_bl),
        _encode_text_indices(corner_br),
    ]
    # Emit as .byte directives so labels resolve cleanly inside keystone
    def db_lines(label: str, raw: bytes) -> str:
        chunks = []
        for i in range(0, len(raw), 16):
            vals = ", ".join(f"0x{b:02X}" for b in raw[i : i + 16])
            chunks.append(f"    .byte {vals}")
        return f"{label}:\n" + "\n".join(chunks)

    src = f"""
    stp x29, x30, [sp, #-0x60]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]

    mov x19, x2                        // x19 = L1 API table
    // Read gd = *(u64*)api.gd_ptr, fb = *(u64*)api.fbbase_ptr
    ldr x8, [x19, #0x28]
    cbz x8, err_nogd
    ldr x20, [x8]                      // x20 = gd
    cbz x20, err_nogd

    ldr x8, [x19, #0x30]
    cbz x8, err_nogd
    ldr x21, [x8]                      // x21 = fb_base
    cbz x21, err_nogd

    // Validate geometry: bpp==4, 200 <= W <= 4096, 200 <= H <= 4096
    ldr w8,  [x20, #0x10]              // bpp bytes
    cmp w8, #4
    b.ne err_nogd
    ldr w22, [x20, #0x14]              // W
    ldr w23, [x20, #0x18]              // H
    cmp w22, #200
    b.lo err_nogd
    movz w8, #4096
    cmp w22, w8
    b.hi err_nogd
    cmp w23, #200
    b.lo err_nogd
    cmp w23, w8
    b.hi err_nogd

    // stride_bytes = ((W + 31) & ~31) * 4  (x24)
    add w8, w22, #31
    and w8, w8, #0xFFFFFFE0
    lsl x24, x8, #2

    // 1) Fill full screen with dark navy 0xFF101828 (BGRA/ARGB little-endian 0xFF101828)
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x1828
    movk w4, #0xFF10, lsl #16
    bl fill_rect

    // 2) Draw bright cyan header accent bar (x=40, y=380, w=W-80, h=12)
    mov w0, #40
    mov w1, #380
    sub w2, w22, #80
    mov w3, #12
    movz w4, #0xD4FF
    movk w4, #0xFF00, lsl #16
    bl fill_rect

    // 3) Draw multi-position text (4 corners + top title + center subtitle)
    // Top-left corner: "TL" at (32, 40), scale=6, bright yellow
    mov w0, #32
    mov w1, #40
    mov w2, #6
    movz w3, #0xE040
    movk w3, #0xFFFF, lsl #16
    adr x4, txt_tl
    bl draw_str

    // Top-right corner: "TR" at (W - 140, 40), scale=6, bright yellow
    sub w0, w22, #140
    mov w1, #40
    mov w2, #6
    movz w3, #0xE040
    movk w3, #0xFFFF, lsl #16
    adr x4, txt_tr
    bl draw_str

    // Title: "LK-FORGE M3" at (60, 260), scale=12, pure white
    mov w0, #60
    mov w1, #260
    mov w2, #12
    movz w3, #0xFFFF
    movk w3, #0xFFFF, lsl #16
    adr x4, txt_title
    bl draw_str

    // Subtitle (center): "SLOT-B V2.2 OK" at (60, H/2 - 40), scale=10, bright green
    mov w0, #60
    lsr w1, w23, #1
    sub w1, w1, #40
    mov w2, #10
    movz w3, #0xF080
    movk w3, #0xFF30, lsl #16
    adr x4, txt_sub
    bl draw_str

    // Bottom-left corner: "BL" at (32, H - 100), scale=6, bright yellow
    mov w0, #32
    sub w1, w23, #100
    mov w2, #6
    movz w3, #0xE040
    movk w3, #0xFFFF, lsl #16
    adr x4, txt_bl
    bl draw_str

    // Bottom-right corner: "BR" at (W - 140, H - 100), scale=6, bright yellow
    sub w0, w22, #140
    sub w1, w23, #100
    mov w2, #6
    movz w3, #0xE040
    movk w3, #0xFFFF, lsl #16
    adr x4, txt_br
    bl draw_str

    // 4) Flush display via L1 API mt_disp_update(0, 0, W, H)
    ldr x9, [x19, #0x38]
    cbz x9, skip_upd
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    blr x9
skip_upd:
    adr x0, s_drawn
    ldr x9, [x19, #0x08]
    blr x9
    mov w0, #0
    b done

err_nogd:
    adr x0, s_nogd
    ldr x9, [x19, #0x08]
    blr x9
    mov w0, #1

done:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

    // ---- fill_rect(w0=x, w1=y, w2=rw, w3=rh, w4=color) uses x21=fb, w22=W, w23=H, x24=stride ----
fill_rect:
    cmp w2, #0
    b.le fr_end
    cmp w3, #0
    b.le fr_end
    add w5, w0, w2
    cmp w5, w22
    b.hi fr_end
    add w5, w1, w3
    cmp w5, w23
    b.hi fr_end
    mov w6, #0                         // dy
fr_y:
    cmp w6, w3
    b.hs fr_end
    add w7, w1, w6
    umull x8, w7, w24                  // y * stride
    add x8, x21, x8
    add x8, x8, w0, uxtw #2            // &fb[y][x]
    mov w9, #0                         // dx
fr_x:
    cmp w9, w2
    b.hs fr_next_y
    str w4, [x8, w9, uxtw #2]
    add w9, w9, #1
    b fr_x
fr_next_y:
    add w6, w6, #1
    b fr_y
fr_end:
    ret

    // ---- draw_str(w0=x, w1=y, w2=scale, w3=color, x4=idx_str) ----
draw_str:
    stp x29, x30, [sp, #-0x50]!
    mov x29, sp
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]
    stp x10, x11, [sp, #0x30]
    stp x12, x13, [sp, #0x40]

    mov w25, w0                        // cur_x
    mov w26, w1                        // base_y
    mov w27, w2                        // scale
    mov w28, w3                        // color
    mov x10, x4                        // str ptr
    adr x11, font_tbl
    mov w14, #0                        // max 32 chars guard
ds_char:
    cmp w14, #32
    b.hs ds_done
    ldrb w12, [x10], #1
    cmp w12, #0xFF
    b.eq ds_done
    // glyph ptr = font_tbl + idx * 7
    mov w13, #7
    umull x13, w12, w13
    add x13, x11, x13
    mov x15, #0                        // row 0..6
ds_row:
    cmp x15, #7
    b.hs ds_next_char
    ldrb w16, [x13, x15]               // 5-bit row mask (bit4..bit0)
    mov w17, #0                        // col 0..4
ds_col:
    cmp w17, #5
    b.hs ds_next_row
    mov w8, #4
    sub w8, w8, w17
    lsr w9, w16, w8
    tbz w9, #0, ds_next_col
    // draw scale x scale pixel block
    mul w0, w17, w27
    add w0, w25, w0
    mul w1, w15, w27
    add w1, w26, w1
    mov w2, w27
    mov w3, w27
    mov w4, w28
    stp x10, x11, [sp, #0x30]
    stp x12, x13, [sp, #0x40]
    // save loop counters on temp stack
    stp x14, x15, [sp, #-0x20]!
    stp x16, x17, [sp, #0x10]
    bl fill_rect
    ldp x16, x17, [sp, #0x10]
    ldp x14, x15, [sp], #0x20
    ldp x10, x11, [sp, #0x30]
    ldp x12, x13, [sp, #0x40]
ds_next_col:
    add w17, w17, #1
    b ds_col
ds_next_row:
    add x15, x15, #1
    b ds_row
ds_next_char:
    // advance x by 6 * scale
    mov w8, #6
    mul w8, w8, w27
    add w25, w25, w8
    add w14, w14, #1
    b ds_char
ds_done:
    ldp x12, x13, [sp, #0x40]
    ldp x10, x11, [sp, #0x30]
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

    .balign 4
s_drawn: .asciz "FBUI:DRAWN"
s_nogd:  .asciz "FBUI:NOGD"
{db_lines("txt_title", texts[0])}
{db_lines("txt_sub", texts[1])}
{db_lines("txt_tl", texts[2])}
{db_lines("txt_tr", texts[3])}
{db_lines("txt_bl", texts[4])}
{db_lines("txt_br", texts[5])}
{db_lines("font_tbl", font_blob)}
    .balign 4
    """
    return _asm(src)


# Extended 5x7 font covering uppercase, lowercase, digits, and punctuation for ABL layout
_FONT_ABL: dict[str, tuple[int, ...]] = {
    **_FONT_5X7,
    "J": (0x01, 0x01, 0x01, 0x01, 0x11, 0x11, 0x0E),
    "Q": (0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D),
    "_": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F),
    ",": (0x00, 0x00, 0x00, 0x00, 0x06, 0x04, 0x08),
    "(": (0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02),
    ")": (0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08),
    "a": (0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F),
    "b": (0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E),
    "c": (0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E),
    "d": (0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F),
    "e": (0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E),
    "f": (0x06, 0x08, 0x1E, 0x08, 0x08, 0x08, 0x08),
    "g": (0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E),
    "h": (0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x11),
    "i": (0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E),
    "k": (0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12),
    "l": (0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "m": (0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11),
    "n": (0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11),
    "o": (0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E),
    "p": (0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10),
    "r": (0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10),
    "s": (0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E),
    "t": (0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06),
    "u": (0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D),
    "v": (0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04),
    "w": (0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A),
    "x": (0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11),
    "y": (0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E),
    "z": (0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F),
}

ABL_DEFAULT_LINES: list[tuple[int, int, int, int, str]] = [
    # (x, y, scale, argb_color, text)
    (24, 148, 15, 0xFF00FF00, "START"),
    (24, 384, 4,  0xFFFFFFFF, "Press volume key to select, and press power"),
    (24, 432, 4,  0xFFFFFFFF, "key to select"),
    (24, 576, 4,  0xFFFF0000, "Fastboot Mode"),
    (24, 634, 4,  0xFFFFFFFF, "PRODUCT_NAME - iQOO Z8(PD2314)"),
    (24, 692, 4,  0xFFFFFFFF, "BOOTLOADER VERSION - lk-forge v2.2"),
    (24, 750, 4,  0xFF00BCD4, "ACTIVE SLOT - B (M3 TWO-ZONE)"),
    (24, 808, 4,  0xFFFFFFFF, "BASEBAND VERSION - unknown"),
    (24, 866, 4,  0xFFFFFFFF, "SECURE BOOT - yes"),
    (24, 924, 4,  0xFFFFFFFF, "Builder - CoolAPK_MengWanYu"),
    (24, 982, 4,  0xFF00E676, "DEVICE STATE - lk-forge ready"),
]


def build_fbui_abl_module(
    lines: list[tuple[int, int, int, int, str]] | None = None,
    rule_color: int = 0xFF00FF00,
) -> bytes:
    """Build classic Android ABL Fastboot START-style PIC slot module (data-table driven)."""
    items = lines if lines is not None else ABL_DEFAULT_LINES
    order = list(_FONT_ABL.keys())
    idx_map = {ch: i for i, ch in enumerate(order)}
    font_blob = b"".join(bytes(_FONT_ABL[ch]) for ch in order)

    # Pack string pool (0xFF terminated glyph indices) + 12-byte table entries:
    #   <HHHH I : x(u16), y(u16), scale(u16), str_off(u16), color(u32)
    str_pool = bytearray()
    tbl_blob = bytearray()
    for x, y, sc, col, text in items:
        soff = len(str_pool)
        for ch in text:
            if ch not in idx_map:
                raise ValueError(f"unsupported glyph {ch!r} in ABL fbui line {text!r}")
            str_pool.append(idx_map[ch])
        str_pool.append(0xFF)
        tbl_blob.extend(struct.pack("<HHHHI", x, y, sc, soff, col))
    tbl_blob.extend(b"\x00" * 12)  # sentinel (scale == 0)

    def db_lines(label: str, raw: bytes) -> str:
        chunks = []
        for i in range(0, len(raw), 16):
            vals = ", ".join(f"0x{b:02X}" for b in raw[i : i + 16])
            chunks.append(f"    .byte {vals}")
        return f"{label}:\n" + "\n".join(chunks)

    rc_lo = rule_color & 0xFFFF
    rc_hi = (rule_color >> 16) & 0xFFFF

    src = f"""
    stp x29, x30, [sp, #-0x60]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]

    mov x19, x2                        // L1 API table
    ldr x8, [x19, #0x28]
    cbz x8, err_nogd
    ldr x20, [x8]                      // gd
    cbz x20, err_nogd
    ldr x8, [x19, #0x30]
    cbz x8, err_nogd
    ldr x21, [x8]                      // fb_base
    cbz x21, err_nogd

    ldr w8,  [x20, #0x10]
    cmp w8, #4
    b.ne err_nogd
    ldr w22, [x20, #0x14]              // W
    ldr w23, [x20, #0x18]              // H
    cmp w22, #200
    b.lo err_nogd
    movz w8, #4096
    cmp w22, w8
    b.hi err_nogd
    cmp w23, #200
    b.lo err_nogd
    cmp w23, w8
    b.hi err_nogd

    add w8, w22, #31
    and w8, w8, #0xFFFFFFE0
    lsl x24, x8, #2                    // stride_bytes

    // 1) Pure black ABL background (0xFF000000)
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x0000
    movk w4, #0xFF00, lsl #16
    bl fill_rect

    // 2) Top & bottom START rules (y=96 and y=288, height=6, x=24, w=W-48)
    mov w0, #24
    mov w1, #96
    sub w2, w22, #48
    mov w3, #6
    movz w4, #{rc_lo}
    movk w4, #{rc_hi}, lsl #16
    bl fill_rect

    mov w0, #24
    mov w1, #288
    sub w2, w22, #48
    mov w3, #6
    movz w4, #{rc_lo}
    movk w4, #{rc_hi}, lsl #16
    bl fill_rect

    // 3) Table-driven text rendering loop (bounded max 32 lines)
    adr x25, abl_tbl
    adr x26, abl_strs
    mov w27, #0
line_loop:
    cmp w27, #32
    b.hs lines_done
    ldrh w2, [x25, #4]                 // scale (0 => sentinel)
    cbz w2, lines_done
    ldrh w0, [x25, #0]                 // x
    ldrh w1, [x25, #2]                 // y
    ldrh w5, [x25, #6]                 // str_off
    ldr  w3, [x25, #8]                 // color
    add  x4, x26, x5
    bl draw_str
    add x25, x25, #12
    add w27, w27, #1
    b line_loop

lines_done:
    // 4) Flush display via L1 API mt_disp_update(0, 0, W, H)
    ldr x9, [x19, #0x38]
    cbz x9, skip_upd
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    blr x9
skip_upd:
    adr x0, s_drawn
    ldr x9, [x19, #0x08]
    blr x9
    mov w0, #0
    b done

err_nogd:
    adr x0, s_nogd
    ldr x9, [x19, #0x08]
    blr x9
    mov w0, #1

done:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

fill_rect:
    cmp w2, #0
    b.le fr_end
    cmp w3, #0
    b.le fr_end
    add w5, w0, w2
    cmp w5, w22
    b.hi fr_end
    add w5, w1, w3
    cmp w5, w23
    b.hi fr_end
    mov w6, #0
fr_y:
    cmp w6, w3
    b.hs fr_end
    add w7, w1, w6
    umull x8, w7, w24
    add x8, x21, x8
    add x8, x8, w0, uxtw #2
    mov w9, #0
fr_x:
    cmp w9, w2
    b.hs fr_next_y
    str w4, [x8, w9, uxtw #2]
    add w9, w9, #1
    b fr_x
fr_next_y:
    add w6, w6, #1
    b fr_y
fr_end:
    ret

draw_str:
    stp x29, x30, [sp, #-0x50]!
    mov x29, sp
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]
    stp x10, x11, [sp, #0x30]
    stp x12, x13, [sp, #0x40]

    mov w25, w0
    mov w26, w1
    mov w27, w2
    mov w28, w3
    mov x10, x4
    adr x11, abl_font
    mov w14, #0                        // max 64 chars guard
ds_char:
    cmp w14, #64
    b.hs ds_done
    ldrb w12, [x10], #1
    cmp w12, #0xFF
    b.eq ds_done
    mov w13, #7
    umull x13, w12, w13
    add x13, x11, x13
    mov x15, #0
ds_row:
    cmp x15, #7
    b.hs ds_next_char
    ldrb w16, [x13, x15]
    mov w17, #0
ds_col:
    cmp w17, #5
    b.hs ds_next_row
    mov w8, #4
    sub w8, w8, w17
    lsr w9, w16, w8
    tbz w9, #0, ds_next_col
    mul w0, w17, w27
    add w0, w25, w0
    mul w1, w15, w27
    add w1, w26, w1
    mov w2, w27
    mov w3, w27
    mov w4, w28
    stp x10, x11, [sp, #0x30]
    stp x12, x13, [sp, #0x40]
    stp x14, x15, [sp, #-0x20]!
    stp x16, x17, [sp, #0x10]
    bl fill_rect
    ldp x16, x17, [sp, #0x10]
    ldp x14, x15, [sp], #0x20
    ldp x10, x11, [sp, #0x30]
    ldp x12, x13, [sp, #0x40]
ds_next_col:
    add w17, w17, #1
    b ds_col
ds_next_row:
    add x15, x15, #1
    b ds_row
ds_next_char:
    mov w8, #6
    mul w8, w8, w27
    add w25, w25, w8
    add w14, w14, #1
    b ds_char
ds_done:
    ldp x12, x13, [sp, #0x40]
    ldp x10, x11, [sp, #0x30]
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

    .balign 4
s_drawn: .asciz "FBUI:ABL_DRAWN"
s_nogd:  .asciz "FBUI:NOGD"
    .balign 4
{db_lines("abl_tbl", bytes(tbl_blob))}
    .balign 4
{db_lines("abl_strs", bytes(str_pool))}
    .balign 4
{db_lines("abl_font", font_blob)}
    .balign 4
    """
    return _asm(src)
