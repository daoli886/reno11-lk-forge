#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro_parts/early_events.py -- Early boot overlay, boot banner, BCB/ticket/cache helpers."""
from __future__ import annotations

from core.brand_bitmaps import (
    LOCKUP_H,
    LOCKUP_SHIFT_LEFT,
    LOCKUP_W,
    LOCK_H,
    LOCK_W,
)
from core.layout import mov_asm as _mov_asm
from core.policy import POLICY_DEFAULT_OFF
from core.fbui_pro_parts.symbols import (
    API_BIO_CLOSE,
    API_BIO_OPEN,
    API_BIO_READ,
    API_BIO_WRITE,
    API_CUR_TIME,
    API_INFO,
    API_UI_STATE,
)


def emit_early_events(policy_off: int = POLICY_DEFAULT_OFF, hold_ms: int = 0) -> str:
    """Emit EVT_EARLY_INIT, EVT_BOOT_BANNER, BCB/ticket/CRC32/cache helpers, err_nogd, and epilogue.

    hold_ms > 0 keeps the finished first screen on display for that many
    milliseconds before EVT_EARLY_INIT returns, using the platform millisecond
    clock from the L1 API table (same unit as the manual-mode timeouts).
    """
    if hold_ms > 0:
        hold_code = f"""
    // Hold the first screen for {hold_ms} ms so the padlock/lockup stay visible
    // (replaces the stock Orange State screen that used to occupy this time).
    movz w26, #{hold_ms & 0xFFFF}
    movk w26, #{hold_ms >> 16}, lsl #16
    ldr x9, [x19, #{API_CUR_TIME}]
    cbz x9, eei_hold_done
    blr x9
    mov w27, w0
eei_hold_lp:
    ldr x9, [x19, #{API_CUR_TIME}]
    cbz x9, eei_hold_done
    blr x9
    sub w8, w0, w27
    cmp w8, w26
    b.lo eei_hold_lp
eei_hold_done:
"""
    else:
        hold_code = ""
    return f"""
// ============================================================================
// EVT_EARLY_INIT (x3=1): overlay first-screen marks onto the stock boot logo
// painted by bl2_ext (drv_video_init does NOT clear the framebuffer!).
//   * top-centre open-padlock badge (orange, anti-aliased 4bpp alpha)
//   * LK-Forge lockup right below it (optical centring via LOCKUP_SHIFT_LEFT)
// Legacy POLICY bit3 with bits 4..7 all 0 draws both. Fine bits gate each mark.
// Never touches the centre vivo logo.
// ============================================================================
evt_early_init:
    ldr x25, [x19, #{API_UI_STATE}]
    cbz x25, finish_clean
    ldr w8, [x25, #0x34]               // cached POLICY.flags
    and w9, w8, #0xF0
    cbnz w9, eei_fine
    tbz w8, #3, finish_clean           // legacy bit3 off -> keep pure stock logo
    mov w26, #1
    mov w27, #1
    b eei_have
eei_fine:
    ubfx w26, w8, #4, #1               // FLAG_LOCK_BADGE
    ubfx w27, w8, #5, #1               // FLAG_BRAND_LOCKUP
    orr w9, w26, w27
    cbz w9, finish_clean
eei_have:
    mov w25, #0                        // drew anything?

    // ---- 1) Orange open padlock, horizontally centred, y = 180 (clear of punch-hole) ----
    cbz w26, eei_brand
    cmp w22, #{LOCK_W}
    b.lo eei_brand
    cmp w23, #268
    b.lo eei_brand
    sub w0, w22, #{LOCK_W}
    lsr w0, w0, #1
    mov w1, #180
    mov w2, #{LOCK_W}
    mov w3, #{LOCK_H}
    movz w4, #0x923C
    movk w4, #0xFFFB, lsl #16          // #FB923C orange
    adr x5, lock_alpha_4bpp
    bl blend_4bpp
    mov w25, #1

    // ---- 2) LK-Forge lockup directly below the padlock (y = 300), optically centred ----
eei_brand:
    cbz w27, eei_flush
    cmp w23, #388
    b.lo eei_flush
    sub w0, w22, #{LOCKUP_W}
    lsr w0, w0, #1
    sub w0, w0, #{LOCKUP_SHIFT_LEFT}   // compensate optical weight of the wordmark
    mov w1, #300
    mov w2, #{LOCKUP_W}
    mov w3, #{LOCKUP_H}
    movz w4, #0xE3FF
    movk w4, #0xFF7D, lsl #16          // #7DE3FF cyan
    adr x5, lockup_alpha_4bpp
    bl blend_4bpp
    mov w25, #1

eei_flush:
    cbz w25, finish_clean
    bl flush_screen
{hold_code}
    b finish_clean

// ============================================================================
// EVT_BOOT_BANNER (x3=4, x28=boot_mode): centred ">> MODE <<" under the lockup
// Legacy POLICY bit3 with bits 4..7 all 0 draws it. Fine bit6 gates it alone.
// Leaves y=120..216 intact so the padlock and LK-Forge stay visible.
//   boot_mode == 2 and BCB boot-fastboot -> green  ">> FASTBOOTD MODE <<"
//   boot_mode == 2 otherwise             -> red    ">> RECOVERY MODE <<"
//   boot_mode == 0                       -> white  ">> NORMAL MODE <<"
//   other                                -> yellow ">> BOOTLOADER MODE <<"
// ============================================================================
evt_boot_banner:
    ldr x25, [x19, #{API_UI_STATE}]
    cbz x25, finish_clean
    ldr w8, [x25, #0x34]               // cached POLICY.flags
    and w9, w8, #0xF0
    cbnz w9, ebb_fine
    tbz w8, #3, finish_clean           // legacy bit3 off -> stay silent
    b ebb_go
ebb_fine:
    tbz w8, #6, finish_clean           // FLAG_MODE_BANNER off -> stay silent
ebb_go:
    cmp w23, #492
    b.lo finish_clean

    cmp w28, #2
    b.eq ebb_mode2
    cbz w28, ebb_norm
    adr x4, s_bm_other
    mov w5, #21                        // ">> BOOTLOADER MODE <<"
    movz w3, #0xCC15
    movk w3, #0xFFFA, lsl #16          // #FACC15 bright yellow
    b ebb_draw
ebb_norm:
    adr x4, s_bm_norm
    mov w5, #17                        // ">> NORMAL MODE <<"
    movz w3, #0xF5F5
    movk w3, #0xFFF5, lsl #16          // #F5F5F5 white
    b ebb_draw
ebb_mode2:
    // Distinguish FastbootD from Recovery via misc@0x000 BCB.
    stp x29, x30, [sp, #-0x40]!
    stp x25, x26, [sp, #0x10]
    stp xzr, xzr, [sp, #0x20]
    stp xzr, xzr, [sp, #0x30]
    adr x0, s_misc
    ldr x9, [x19, #{API_BIO_OPEN}]
    blr x9
    cbz x0, ebb_rec_pop
    mov x26, x0
    add x1, sp, #0x20
    mov x2, #0
    mov x3, #32
    ldr x9, [x19, #{API_BIO_READ}]
    blr x9
    mov x0, x26
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
    adr x8, s_bcb_fbd
    add x9, sp, #0x20
    mov w10, #13
ebb_cmp:
    ldrb w11, [x9], #1
    ldrb w12, [x8], #1
    cmp w11, w12
    b.ne ebb_rec_pop
    subs w10, w10, #1
    b.ne ebb_cmp
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    adr x4, s_bm_fbd
    mov w5, #20                        // ">> FASTBOOTD MODE <<"
    movz w3, #0xDE80
    movk w3, #0xFF4A, lsl #16          // #4ADE80 bright green
    b ebb_draw
ebb_rec_pop:
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    adr x4, s_bm_rec
    mov w5, #19                        // ">> RECOVERY MODE <<"
    movz w3, #0x7171
    movk w3, #0xFFF8, lsl #16          // #F87171 bright red
ebb_draw:
    lsl w5, w5, #5                     // tw = len * 32 (scale=4)
    sub w0, w22, w5
    lsr w0, w0, #1                     // horizontally centred
    mov w1, #428
    mov w2, #4
    bl draw_ascii
    bl flush_screen
    b finish_clean

// ============================================================================
// clear_misc_bcb: zeroes 32 B BCB at misc@0x000 so START never inherits boot-recovery
// ============================================================================
clear_misc_bcb:
    stp x29, x30, [sp, #-0x50]!
    str x25, [sp, #0x10]
    stp xzr, xzr, [sp, #0x20]
    stp xzr, xzr, [sp, #0x30]
    adr x0, s_misc
    ldr x9, [x19, #{API_BIO_OPEN}]
    blr x9
    cbz x0, cmb_ret
    mov x25, x0
    add x1, sp, #0x20
    mov x2, #0
    mov x3, #32
    ldr x9, [x19, #{API_BIO_WRITE}]
    cbz x9, cmb_close
    blr x9
cmb_close:
    mov x0, x25
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
cmb_ret:
    ldr x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// write_misc_bcb(x0=cmd_cstr): writes 32 B BCB string to misc@0x000
// ============================================================================
write_misc_bcb:
    stp x29, x30, [sp, #-0x50]!
    str x25, [sp, #0x10]
    stp xzr, xzr, [sp, #0x20]
    stp xzr, xzr, [sp, #0x30]
    mov x1, x0
    add x0, sp, #0x20
    bl buf_copy
    adr x0, s_misc
    ldr x9, [x19, #{API_BIO_OPEN}]
    blr x9
    cbz x0, wmb_ret
    mov x25, x0
    add x1, sp, #0x20
    mov x2, #0
    mov x3, #32
    ldr x9, [x19, #{API_BIO_WRITE}]
    cbz x9, wmb_close
    blr x9
wmb_close:
    mov x0, x25
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
wmb_ret:
    ldr x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// issue_boot_ticket: sets POLICY.boot_ticket=1 + recomputes IEEE CRC32 -> work_slot@0x7F0000
// ============================================================================
issue_boot_ticket:
    stp x29, x30, [sp, #-0x50]!
    stp x25, x26, [sp, #0x10]

    adr x0, s_lkb
    ldr x9, [x19, #{API_BIO_OPEN}]
    blr x9
    cbz x0, ibt_ret
    mov x25, x0

    add x1, sp, #0x20                  // 32 B POLICY scratch
    {_mov_asm("x2", policy_off)}
    mov x3, #32
    ldr x9, [x19, #{API_BIO_READ}]
    blr x9
    cmp x0, #32
    b.ne ibt_close
    ldr w8, [sp, #0x20]
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16
    cmp w8, w9
    b.ne ibt_close
    ldr w8, [sp, #0x24]
    cmp w8, #1
    b.ne ibt_close

    // Set boot_ticket (+0x10) = 1 and recompute IEEE CRC32 over first 28 bytes
    mov w8, #1
    str w8, [sp, #0x30]
    add x0, sp, #0x20
    mov w1, #28
    bl crc32_ieee
    str w0, [sp, #0x3C]

    mov x0, x25
    add x1, sp, #0x20
    {_mov_asm("x2", policy_off)}
    mov x3, #32
    ldr x9, [x19, #{API_BIO_WRITE}]
    cbz x9, ibt_close
    blr x9

ibt_close:
    mov x0, x25
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
ibt_ret:
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// crc32_ieee(x0=buf, w1=len) -> w0=crc32
crc32_ieee:
    mvn w2, wzr
    movz w5, #0x8320
    movk w5, #0xEDB8, lsl #16
c32_b:
    cbz w1, c32_end
    ldrb w3, [x0], #1
    eor w2, w2, w3
    mov w4, #8
c32_bit:
    and w6, w2, #1
    lsr w2, w2, #1
    cbz w6, c32_n
    eor w2, w2, w5
c32_n:
    subs w4, w4, #1
    b.ne c32_bit
    subs w1, w1, #1
    b.ne c32_b
c32_end:
    mvn w0, w2
    ret

// ============================================================================
// cache_save_meta / cache_restore_meta (avoids UFS reads on every key press!)
// ============================================================================
cache_save_meta:
    ldr x8, [x29, #0x280]
    cbz x8, csm_ret
    ldp x9, x10, [x29, #0x60]
    stp x9, x10, [x8, #0x100]
    ldp x9, x10, [x29, #0x70]
    stp x9, x10, [x8, #0x110]
    ldp x9, x10, [x29, #0x80]
    stp x9, x10, [x8, #0x120]
    ldp x9, x10, [x29, #0x90]
    stp x9, x10, [x8, #0x130]
    ldr w9, [x29, #0x204]
    ldr w10, [x29, #0x200]
    orr w9, w9, w10, lsl #1
    str w9, [x8, #0x140]
csm_ret:
    ret

cache_restore_meta:
    ldr x8, [x29, #0x280]
    cbz x8, crm_ret
    ldp x9, x10, [x8, #0x100]
    stp x9, x10, [x29, #0x60]
    ldp x9, x10, [x8, #0x110]
    stp x9, x10, [x29, #0x70]
    ldp x9, x10, [x8, #0x120]
    stp x9, x10, [x29, #0x80]
    ldp x9, x10, [x8, #0x130]
    stp x9, x10, [x29, #0x90]
    ldr w9, [x8, #0x140]
    and w10, w9, #1
    str w10, [x29, #0x204]
    ubfx w10, w9, #1, #1
    str w10, [x29, #0x200]
crm_ret:
    ret

err_nogd:
    adr x0, s_nogd
    ldr x9, [x19, #{API_INFO}]
    blr x9
    mov w0, #1

epilogue:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp]
    add sp, sp, #0x340
    ret
"""
