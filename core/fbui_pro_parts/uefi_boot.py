#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro_parts/uefi_boot.py -- Mode 3 Boot UEFI loader & handoff emitter."""
from __future__ import annotations

from core.fbui_pro_parts.symbols import (
    API_BIO_CLOSE,
    API_BIO_OPEN,
    API_BIO_READ,
    API_INFO,
    FbuiProSymbols,
    mov64,
)


def emit_uefi_launch_stub() -> str:
    """Menu-only build: Boot UEFI reports failure instead of calling unported symbols."""
    return """
uefi_launch:
    adr x1, s_uefi_none
    mov w0, #1
    b epilogue
"""


def emit_uefi_launch(syms: FbuiProSymbols) -> str:
    """Emit uefi_launch using explicit platform symbols (zero hardcoded VAs)."""
    return f"""
// uefi_launch: read stored ANDROID! RAWBOOT-UEFI, gunzip to kernel PA, place DTB, boot_jump.
// Returns w0=0 only if boot_jump comes back; w0=1 and x1=error string on failure.
// x19 remains the L1 API table.
uefi_launch:
    stp x29, x30, [sp, #-0x80]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]
    str x19, [sp, #0x70]
    str xzr, [sp, #0x68]

    mov x0, #64
    mov x1, #2048
    {mov64('x9', syms.memalign)}
    blr x9
    cbz x0, uefi_oom
    mov x20, x0

    ldr x9, [x19, #{API_BIO_OPEN}]
    adr x0, s_lkb
    blr x9
    cbz x0, uefi_open
    str x0, [sp, #0x68]

    ldr x0, [sp, #0x68]
    mov x1, x20
    {mov64('x2', 0x800000)}
    mov x3, #2048
    ldr x9, [x19, #{API_BIO_READ}]
    blr x9
    cmp x0, #2048
    b.ne uefi_read

    ldr x8, [x20]
    {mov64('x9', 0x2144494F52444E41)}
    cmp x8, x9
    b.ne uefi_hdr
    ldr x8, [x20, #48]
    {mov64('x9', 0x2D544F4F42574152)}
    cmp x8, x9
    b.ne uefi_hdr
    ldr w23, [x20, #8]
    ldr w8, [x20, #12]
    {mov64('x9', syms.uefi_kernel_pa)}
    cmp x8, x9
    b.ne uefi_hdr
    ldr w8, [x20, #32]
    {mov64('x9', syms.uefi_dtb_pa)}
    cmp x8, x9
    b.ne uefi_hdr
    ldr w24, [x20, #36]
    cmp w24, #0x800
    b.lo uefi_hdr
    mov w8, #0x10000
    cmp w24, w8
    b.hi uefi_hdr

    add w8, w23, w24
    sub w9, w24, #1
    add w8, w8, w9
    bic w25, w8, w9

    mov x0, x20
    {mov64('x9', syms.free)}
    blr x9
    mov x20, xzr

    mov x0, #64
    mov x1, #16
    {mov64('x9', syms.memalign)}
    blr x9
    cbz x0, uefi_oom
    mov x27, x0
    ldr x0, [sp, #0x68]
    mov x1, x27
    {mov64('x2', 0x800000)}
    add x2, x2, x25
    mov x3, #8
    ldr x9, [x19, #{API_BIO_READ}]
    blr x9
    cmp x0, #8
    b.ne uefi_read
    ldr w8, [x27]
    {mov64('x9', 0xEDFE0DD0)}
    cmp w8, w9
    b.ne uefi_dtb
    ldr w8, [x27, #4]
    rev w26, w8
    cbz w26, uefi_dtb
    {mov64('x9', 0x400000)}
    cmp w26, w9
    b.hi uefi_dtb
    mov x0, x27
    {mov64('x9', syms.free)}
    blr x9

    add w21, w25, w26
    {mov64('x9', 0x800000)}
    cmp w21, w9
    b.hi uefi_hdr

    mov x0, #64
    mov x1, x21
    {mov64('x9', syms.memalign)}
    blr x9
    cbz x0, uefi_oom
    mov x20, x0

    mov x22, xzr
uefi_read_loop:
    cmp x22, x21
    b.hs uefi_read_done
    sub x3, x21, x22
    mov x8, #0x10000
    cmp x3, x8
    csel x3, x8, x3, hi
    mov x28, x3
    ldr x0, [sp, #0x68]
    add x1, x20, x22
    {mov64('x2', 0x800000)}
    add x2, x2, x22
    ldr x9, [x19, #{API_BIO_READ}]
    blr x9
    cmp x0, x28
    b.ne uefi_read
    add x22, x22, x28
    b uefi_read_loop
uefi_read_done:
    ldr x0, [sp, #0x68]
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
    str xzr, [sp, #0x68]

    {mov64('x0', 0x7C80000)}
    mov x1, #0x1000
    mov x2, #-1
    {mov64('x3', syms.uefi_kernel_pa)}
    mov w4, wzr
    adr x5, s_mbk
    {mov64('x9', syms.mblock_alloc)}
    blr x9
    {mov64('x8', syms.uefi_kernel_pa)}
    cmp x0, x8
    b.eq uefi_kmap_check
    {mov64('x0', syms.uefi_kernel_va)}
    {mov64('x9', syms.va2pa)}
    blr x9
    cbz x0, uefi_map
    b uefi_gunzip
uefi_kmap_check:
    {mov64('x0', syms.uefi_kernel_va)}
    {mov64('x9', syms.va2pa)}
    blr x9
    cbnz x0, uefi_gunzip
    {mov64('x8', syms.uefi_kernel_va)}
    str x8, [sp, #0x60]
    {mov64('x0', syms.kernel_aspace)}
    adr x1, s_vmk
    {mov64('x2', 0x7C80000)}
    add x3, sp, #0x60
    mov w4, #0xC
    {mov64('x5', syms.uefi_kernel_pa)}
    mov w6, #1
    mov w7, wzr
    {mov64('x9', syms.vmm_alloc_physical)}
    blr x9
    cbnz w0, uefi_map

uefi_gunzip:
    add x0, x20, x24
    {mov64('x1', syms.uefi_kernel_va)}
    mov w2, w23
    {mov64('x3', 0x7C80000)}
    {mov64('x9', syms.decompress_kernel)}
    blr x9
    cbnz w0, uefi_gz
    {mov64('x8', syms.uefi_kernel_va)}
    ldr w8, [x8]
    {mov64('x9', 0x10000701)}
    cmp w8, w9
    b.ne uefi_shim

    {mov64('x0', 0x400000)}
    mov x1, #0x1000
    mov x2, #-1
    {mov64('x3', syms.uefi_dtb_pa)}
    mov w4, wzr
    adr x5, s_mbd
    {mov64('x9', syms.mblock_alloc)}
    blr x9
    {mov64('x8', syms.uefi_dtb_pa)}
    cmp x0, x8
    b.eq uefi_dmap_check
    {mov64('x0', syms.uefi_dtb_va)}
    {mov64('x9', syms.va2pa)}
    blr x9
    cbz x0, uefi_map
    b uefi_copy
uefi_dmap_check:
    {mov64('x0', syms.uefi_dtb_va)}
    {mov64('x9', syms.va2pa)}
    blr x9
    cbnz x0, uefi_copy
    {mov64('x8', syms.uefi_dtb_va)}
    str x8, [sp, #0x60]
    {mov64('x0', syms.kernel_aspace)}
    adr x1, s_vmd
    {mov64('x2', 0x400000)}
    add x3, sp, #0x60
    mov w4, #0xC
    {mov64('x5', syms.uefi_dtb_pa)}
    mov w6, #1
    mov w7, wzr
    {mov64('x9', syms.vmm_alloc_physical)}
    blr x9
    cbnz w0, uefi_map

uefi_copy:
    add x0, x20, x25
    {mov64('x1', syms.uefi_dtb_va)}
    mov w2, w26
uefi_copy_loop:
    cbz w2, uefi_copy_done
    ldrb w8, [x0], #1
    strb w8, [x1], #1
    sub w2, w2, #1
    b uefi_copy_loop
uefi_copy_done:
    {mov64('x8', syms.uefi_dtb_va)}
    ldr w8, [x8]
    {mov64('x9', 0xEDFE0DD0)}
    cmp w8, w9
    b.ne uefi_dtb

    ldr x19, [sp, #0x70]
    adr x0, s_uefi_jump
    ldr x9, [x19, #{API_INFO}]
    blr x9
    {mov64('x0', syms.smc_stub)}
    {mov64('x1', syms.smc_boot_fid)}
    {mov64('x2', syms.uefi_kernel_pa)}
    {mov64('x3', syms.uefi_dtb_pa)}
    mov x4, xzr
    {mov64('x9', syms.boot_jump)}
    blr x9
    adr x1, s_uefi_ret
    mov w0, #1
    b uefi_done

uefi_oom:
    adr x1, s_uefi_oom
    b uefi_fail
uefi_open:
    adr x1, s_uefi_open
    b uefi_fail
uefi_read:
    adr x1, s_uefi_read
    b uefi_fail
uefi_hdr:
    adr x1, s_uefi_none
    b uefi_fail
uefi_map:
    adr x1, s_uefi_map
    b uefi_fail
uefi_gz:
    adr x1, s_uefi_gz
    b uefi_fail
uefi_shim:
    adr x1, s_uefi_shim
    b uefi_fail
uefi_dtb:
    adr x1, s_uefi_dtb
uefi_fail:
    mov x28, x1
    ldr x0, [sp, #0x68]
    cbz x0, uefi_fail_print
    ldr x19, [sp, #0x70]
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
uefi_fail_print:
    ldr x19, [sp, #0x70]
    mov x0, x28
    ldr x9, [x19, #{API_INFO}]
    blr x9
    mov x1, x28
    mov w0, #1
uefi_done:
    ldr x19, [sp, #0x70]
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x80
    ret
"""
