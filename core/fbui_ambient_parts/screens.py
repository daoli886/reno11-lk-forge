#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_ambient_parts/screens.py -- 1:1 v9.2 Ambient UI screen layouts (Phone, Submenus, Tablet).

Exact coordinates, typography weights, frosted wells, gradients, icons, circular avatar,
and smooth giant A/B watermarks matching the finalized Deep Space Aurora v9.2 specification.
"""
from __future__ import annotations

from core.fbui_ambient_parts.assets import (
    FN_CFG_34B,
    FN_DESC_22,
    FN_HERO_58B,
    FN_LABEL_29,
    FN_MENU_46B,
    FN_MONO_22B,
    FN_PILL_23B,
    FN_TAB_66B,
    FN_TITLE_56B,
    SP_ALERT3D_52,
    SP_ALERT3D_84,
    SP_ANDROID_92,
    SP_AVATAR_68,
    SP_AVATAR_72,
    SP_BACK_44,
    SP_BACK_84,
    SP_BUG_32,
    SP_BUG_52,
    SP_CHIP3D_96,
    SP_IOS_ALERT_32,
    SP_LAYERS_84,
    SP_LOCK_54_LOCK,
    SP_LOCK_54_OPEN,
    SP_LOCK_60_LOCK,
    SP_LOCK_60_OPEN,
    SP_LOCK_BARE_50,
    SP_LOGO_44_SKY,
    SP_LOGO_44_WHITE,
    SP_LOGO_58,
    SP_PALETTE_84,
    SP_PHONE3D_52,
    SP_PHONE3D_96,
    SP_SETTINGS_92,
    SP_SHIELD_52,
    SP_SHIELD_54_CR,
    SP_SHIELD_54_OK,
    SP_SHIELD_60_OK,
    SP_SLIDERS_84,
    SP_SYNC_84,
    SP_TERMINAL_52,
    SP_TWRP_92,
    SP_UEFI_92,
    SP_USB_92,
    SP_WORD_42,
)
from core.fbui_pro_parts.symbols import (
    API_BOOT_REASON,
    API_LOG_BUF_PTR,
    API_LOG_HDR_PTR,
    API_RC_BASE,
)


def emit_ambient_screens() -> str:
    """Emit all Ambient v9.2 screen drawing routines + amb_cfg_items table."""
    return f"""
// ============================================================================
// Boot Config item descriptor table (16 bytes per entry; +4 = bit_idx for event_loop.py!)
// ============================================================================
    .balign 8
amb_cfg_items:
    .word {SP_PHONE3D_52}, 1, 0, 0     // 0: FLAG_AUTO_BOOT (bit1)
    .word {SP_BUG_52},     2, 0, 0     // 1: FLAG_DEBUG_LOG (bit2)
    .word {SP_SHIELD_52},  8, 0, 0     // 2: FLAG_FALLBACK_RO (bit8)
    .word {SP_ALERT3D_52}, 9, 0, 0     // 3: FLAG_PRELOADER_RO (bit9)
    .word {SP_LOCK_BARE_50}, 4, 0, 0   // 4: FLAG_LOCK_BADGE (bit4)
    .word {SP_LOGO_44_SKY},  5, 0, 0   // 5: FLAG_BRAND_LOCKUP (bit5; switches to white on sel)
    .word {SP_TERMINAL_52},  6, 0, 0   // 6: FLAG_MODE_BANNER (bit6)

// ============================================================================
// Live hardware & policy state query helpers (all preserve x19, x21..x24, x29)
// ============================================================================
amb_is_crash:
    ldr x8, [x19, #{API_RC_BASE}]
    cbz x8, aic_no
    ldrb w9, [x8, #0]
    cbz w9, aic_no
    ldr w9, [x8, #0x0C]                // exp_type != 0 => panic/WDT crash
    cmp w9, #0
    cset w0, ne
    ret
aic_no:
    mov w0, #0
    ret

amb_is_debug:
    ldr w8, [x29, #0x200]
    cbz w8, aid_no
    ldr w8, [x29, #0x88]
    ubfx w0, w8, #2, #1                // FLAG_DEBUG_LOG (bit2)
    ret
aid_no:
    mov w0, #0
    ret

amb_is_slot_b:
    ldr w8, [x29, #0x204]
    cbz w8, aisb_no
    ldrb w8, [x29, #0x61]
    cmp w8, #0x62                      // 'b'
    cset w0, eq
    ret
aisb_no:
    mov w0, #0
    ret

amb_get_tries:
    ldr w8, [x29, #0x204]
    cbz w8, agt_def
    ldrb w9, [x29, #0x61]
    cmp w9, #0x62
    b.eq agt_b
    ldrb w8, [x29, #0x6C]              // slot_a byte
    b agt_ext
agt_b:
    ldrb w8, [x29, #0x6E]              // slot_b byte
agt_ext:
    lsr w0, w8, #4
    and w0, w0, #7
    ret
agt_def:
    mov w0, #7
    ret

amb_is_protect_on:
    ldr w8, [x29, #0x200]
    cbz w8, aipo_yes
    ldr w8, [x29, #0x88]
    tst w8, #0x300                     // bit8 | bit9
    cset w0, ne
    ret
aipo_yes:
    mov w0, #1
    ret

amb_is_bl_open:
    stp x29, x30, [sp, #-0x10]!
    adr x0, s_k_lock
    bl lookup_var
    cbz x0, aibo_open
    ldrb w8, [x0]
    cmp w8, #0x79                      // 'y'
    cset w0, eq
    ldp x29, x30, [sp], #0x10
    ret
aibo_open:
    mov w0, #1
    ldp x29, x30, [sp], #0x10
    ret

// amb_resolve_device_model() -> x0 = runtime getvar("product") if non-empty & != "unknown",
// else compile-time fallback as_hw_model_v (injected from profile [device].model).
amb_resolve_device_model:
    stp x29, x30, [sp, #-0x10]!
    adr x0, s_k_product
    bl lookup_var
    cbz x0, ardm_fb
    ldrb w8, [x0]
    cbz w8, ardm_fb
    // Case-insensitive compare against s_unknown ("unknown")
    mov x9, x0
    adr x10, s_unknown
ardm_cmp:
    ldrb w11, [x9], #1
    ldrb w12, [x10], #1
    // Fold ASCII 'A'..'Z' -> 'a'..'z'
    sub w13, w11, #0x41
    cmp w13, #26
    b.hs ardm_nolc
    add w11, w11, #0x20
ardm_nolc:
    cmp w11, w12
    b.ne ardm_ok
    cbnz w11, ardm_cmp
ardm_fb:
    adr x0, as_hw_model_v
ardm_ok:
    ldp x29, x30, [sp], #0x10
    ret

// Append decimal u32 (0..9999) in w1 to buffer x0 -> returns updated x0
amb_append_u32:
    mov w2, #10
    cmp w1, #10
    b.lo aau_1
    cmp w1, #100
    b.lo aau_2
    cmp w1, #1000
    b.lo aau_3
    mov w3, #1000
    udiv w4, w1, w3
    msub w1, w4, w3, w1
    add w4, w4, #0x30
    strb w4, [x0], #1
aau_3:
    mov w3, #100
    udiv w4, w1, w3
    msub w1, w4, w3, w1
    add w4, w4, #0x30
    strb w4, [x0], #1
aau_2:
    udiv w4, w1, w2
    msub w1, w4, w2, w1
    add w4, w4, #0x30
    strb w4, [x0], #1
aau_1:
    add w4, w1, #0x30
    strb w4, [x0], #1
    strb wzr, [x0]
    ret

// Copy NUL-terminated string x1 into buffer x0 -> returns pointer to trailing NUL
amb_append_str:
    ldrb w2, [x1], #1
    cbz w2, aas_done
    strb w2, [x0], #1
    b amb_append_str
aas_done:
    strb wzr, [x0]
    ret

// ============================================================================
// amb_draw_current_page: top-level Ambient page dispatcher
// ============================================================================
amb_draw_current_page:
    stp x29, x30, [sp, #-0x10]!
    ldr w8, [x29, #0x288]              // page_id
    cbz w8, adcp_main
    cmp w8, #1
    b.eq adcp_tools
    cmp w8, #2
    b.eq adcp_cfg
    cmp w8, #3
    b.eq adcp_slot_mod
    cmp w8, #4
    b.eq adcp_crash_det
    bl amb_draw_action_modal
    b adcp_ret
adcp_main:
    cmp w22, w23
    b.gt adcp_tablet
    bl amb_draw_main_phone
    b adcp_ret
adcp_tablet:
    bl amb_draw_main_tablet
    b adcp_ret
adcp_tools:
    bl amb_draw_tools
    b adcp_ret
adcp_cfg:
    bl amb_draw_boot_config
    b adcp_ret
adcp_slot_mod:
    bl amb_draw_slot_modal
    b adcp_ret
adcp_crash_det:
    bl amb_draw_crash_detail
adcp_ret:
    ldp x29, x30, [sp], #0x10
    ret

// ============================================================================
// amb_draw_topbar(w0=show_rail, w1=is_debug, w2=is_crash)
// Exact v9.2 phone topbar (cy=82) + optional right status rail (y=168, 238).
// ============================================================================
amb_draw_topbar:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w25, w0                        // show_rail
    mov w26, w1                        // is_debug
    mov w27, w2                        // is_crash

    // 1. Brand logo (h=58) at x=52, cy=82
    mov w0, #{SP_LOGO_58}
    bl amb_sprite_dims
    lsr w8, w0, #1
    add w1, w8, #52
    mov w0, #{SP_LOGO_58}
    mov w2, #82
    bl amb_blit_sprite

    // 2. Brand wordmark (h=42) at x=124, cy=82
    mov w0, #{SP_WORD_42}
    bl amb_sprite_dims
    mov w20, w0                        // word_w
    lsr w8, w0, #1
    add w1, w8, #124
    mov w0, #{SP_WORD_42}
    mov w2, #82
    bl amb_blit_sprite

    // 3. Frosted FASTBOOT pill: px0 = 124 + word_w + 22, w=168, h=46 (y=59..105)
    add w28, w20, #146                 // px0
    mov w0, w28
    mov w1, #59
    mov w2, #168
    mov w3, #46
    mov w4, #23
    cbnz w27, adt_fb_cr
    movz w5, #0xC8FF                   // (140,200,255)
    movk w5, #0xFF8C, lsl #16
    mov w6, #30
    b adt_fb_fill
adt_fb_cr:
    movz w5, #0x8280                   // (255,130,128)
    movk w5, #0xFFFF, lsl #16
    mov w6, #32
adt_fb_fill:
    bl amb_fill_rrect_a

    mov w0, w28
    mov w1, #59
    mov w2, #168
    mov w3, #46
    mov w4, #23
    cbnz w27, adt_fbb_cr
    movz w5, #0xDAFF                   // (168,218,255)
    movk w5, #0xFFA8, lsl #16
    b adt_fbb_go
adt_fbb_cr:
    movz w5, #0xA8A4                   // (255,168,164)
    movk w5, #0xFFFF, lsl #16
adt_fbb_go:
    mov w6, #108
    mov w7, #2
    bl amb_stroke_rrect_a

    adr x0, as_fastboot
    add w1, w28, #84
    mov w2, #82
    mov w3, #{FN_PILL_23B}
    cbnz w27, adt_fbt_cr
    movz w4, #0xF4FF                   // (232,244,255)
    movk w4, #0xFFE8, lsl #16
    b adt_fbt_go
adt_fbt_cr:
    movz w4, #0xE4E2                   // (255,228,226)
    movk w4, #0xFFFF, lsl #16
adt_fbt_go:
    bl amb_draw_text_center

    // 4. Circular Avatar (68x68) at (W - 86, 82) with 2px colored ring
    sub w28, w22, #86                  // av_cx
    mov w0, w28
    mov w1, #82
    mov w2, #36                        // 34 + 2 ring
    cbnz w27, adt_rc_cr
    cbnz w26, adt_rc_db
    movz w3, #0x8EFA                   // blue (68,142,250)
    movk w3, #0xFF44, lsl #16
    b adt_rc_go
adt_rc_db:
    movz w3, #0xB43C                   // amber (244,180,60)
    movk w3, #0xFFF4, lsl #16
    b adt_rc_go
adt_rc_cr:
    movz w3, #0x4C48                   // crimson (228,76,72)
    movk w3, #0xFFE4, lsl #16
adt_rc_go:
    bl amb_fill_circle

    mov w0, #{SP_AVATAR_68}
    mov w1, w28
    mov w2, #82
    bl amb_blit_sprite

    // 5. Status pill left of avatar (banner_xr = av_cx - 52)
    sub w20, w28, #52                  // banner_xr
    cbnz w27, adt_pill_crash
    cbz w26, adt_rail

    // Debug pill
    adr x0, as_debug_pill
    mov w1, #{FN_PILL_23B}
    bl amb_measure_text
    add w14, w0, #74                   // bw = 46 + tw + 28
    sub w15, w20, w14                  // bx0
    str w14, [sp, #0x38]
    str w15, [sp, #0x3C]
    mov w0, w15
    mov w1, #57
    mov w2, w14
    mov w3, #50
    mov w4, #25
    movz w5, #0x6212                   // (148,98,18)
    movk w5, #0xFF94, lsl #16
    mov w6, #145
    bl amb_fill_rrect_a
    ldr w14, [sp, #0x38]
    ldr w15, [sp, #0x3C]
    mov w0, w15
    mov w1, #57
    mov w2, w14
    mov w3, #50
    mov w4, #25
    movz w5, #0xC656                   // (252,198,86)
    movk w5, #0xFFFC, lsl #16
    mov w6, #185
    mov w7, #2
    bl amb_stroke_rrect_a
    ldr w15, [sp, #0x3C]
    mov w0, #{SP_BUG_32}
    add w1, w15, #28
    mov w2, #82
    bl amb_blit_sprite
    ldr w15, [sp, #0x3C]
    adr x0, as_debug_pill
    add w1, w15, #52
    mov w2, #82
    mov w3, #{FN_PILL_23B}
    movz w4, #0xE8A8                   // (255,232,168)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc
    b adt_rail

adt_pill_crash:
    adr x0, as_crash_pill
    mov w1, #{FN_PILL_23B}
    bl amb_measure_text
    add w14, w0, #76                   // bw = 42 + tw + 34
    sub w15, w20, w14                  // bx0
    str w14, [sp, #0x38]
    str w15, [sp, #0x3C]
    mov w0, w15
    mov w1, #57
    mov w2, w14
    mov w3, #50
    mov w4, #25
    movz w5, #0x242C                   // (186,36,44)
    movk w5, #0xFFBA, lsl #16
    mov w6, #155
    bl amb_fill_rrect_a
    ldr w14, [sp, #0x38]
    ldr w15, [sp, #0x3C]
    mov w0, w15
    mov w1, #57
    mov w2, w14
    mov w3, #50
    mov w4, #25
    movz w5, #0x8A84                   // (255,138,132)
    movk w5, #0xFFFF, lsl #16
    mov w6, #175
    mov w7, #2
    bl amb_stroke_rrect_a
    ldr w15, [sp, #0x3C]
    mov w0, #{SP_IOS_ALERT_32}
    add w1, w15, #27
    mov w2, #82
    bl amb_blit_sprite
    ldr w15, [sp, #0x3C]
    adr x0, as_crash_pill
    add w1, w15, #52
    mov w2, #82
    mov w3, #{FN_PILL_23B}
    movz w4, #0xF2F2                   // (255,242,242)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

    // 6. Optional right status rail (y=168 lock, y=238 shield)
adt_rail:
    cbz w25, adt_ret
    bl amb_is_bl_open
    cbnz w0, adt_lk_o
    mov w0, #{SP_LOCK_54_LOCK}
    b adt_lk_b
adt_lk_o:
    mov w0, #{SP_LOCK_54_OPEN}
adt_lk_b:
    mov w1, w28
    mov w2, #168
    bl amb_blit_sprite

    bl amb_is_protect_on
    cbz w0, adt_ret
    cbnz w27, adt_sh_cr
    mov w0, #{SP_SHIELD_54_OK}
    b adt_sh_b
adt_sh_cr:
    mov w0, #{SP_SHIELD_54_CR}
adt_sh_b:
    mov w1, w28
    mov w2, #238
    bl amb_blit_sprite

adt_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_draw_debug_keys_header(w0=x0, w1=y0, w2=x1, w3=clear_bg)
// Draws (or dirty-refreshes via rowbuf) "KEYS U:x D:x P:x | RST: ..." in the
// debug console header bar without redrawing the rest of the screen.
// ============================================================================
amb_draw_debug_keys_header:
    stp x29, x30, [sp, #-0xB0]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]

    mov w25, w0                        // x0
    mov w26, w1                        // y0
    mov w27, w2                        // x1
    mov w28, w3                        // clear_bg

    cbz w28, addkh_fmt
    add w0, w25, #64                   // rx = x0 + 64
    add w1, w26, #6                    // ry = y0 + 6
    sub w2, w27, #280
    sub w2, w2, w0                     // rw = (x1 - 280) - (x0 + 64)
    mov w3, #54                        // rh = 54
    str w0, [sp, #0x30]
    str w2, [sp, #0x34]
    bl amb_rowbuf_begin
    ldr w0, [sp, #0x30]
    add w1, w26, #6
    ldr w2, [sp, #0x34]
    mov w3, #54
    movz w4, #0x1A2A                   // (18,26,42) exact header bar fill
    movk w4, #0xFF12, lsl #16
    bl amb_fill_rect

addkh_fmt:
    // Build live "KEYS U:x D:x P:x . RST: COLD/WDT/PANIC" in [sp, #0x40..#0x9F]
    add x0, sp, #0x40
    adr x1, as_dbg_k_pre
    bl amb_append_str
    ldr x8, [x29, #0x280]
    mov w1, #0
    cbz x8, addkh_u0
    ldr w1, [x8, #0x144]
addkh_u0:
    bl amb_append_u32
    adr x1, as_dbg_k_d
    bl amb_append_str
    ldr x8, [x29, #0x280]
    mov w1, #0
    cbz x8, addkh_d0
    ldr w1, [x8, #0x148]
addkh_d0:
    bl amb_append_u32
    adr x1, as_dbg_k_p
    bl amb_append_str
    ldr x8, [x29, #0x280]
    mov w1, #0
    cbz x8, addkh_p0
    ldr w1, [x8, #0x14C]
addkh_p0:
    bl amb_append_u32

    str x0, [sp, #0x38]
    bl amb_is_crash
    mov w9, w0
    ldr x0, [sp, #0x38]
    cbnz w9, addkh_rst_p
    ldr x8, [x19, #{API_BOOT_REASON}]
    cbz x8, addkh_rst_c
    ldr w9, [x8]
    cmp w9, #4
    b.eq addkh_rst_w
addkh_rst_c:
    adr x1, as_dbg_rst_c
    b addkh_rst_ap
addkh_rst_w:
    adr x1, as_dbg_rst_w
    b addkh_rst_ap
addkh_rst_p:
    adr x1, as_dbg_rst_p
addkh_rst_ap:
    bl amb_append_str

    // Draw KEYS header amber (248,214,122)
    add x0, sp, #0x40
    add w1, w25, #66
    add w2, w26, #33
    mov w3, #{FN_MONO_22B}
    movz w4, #0xD67A
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    cbz w28, addkh_ret
    bl amb_rowbuf_commit
addkh_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0xB0
    ret

// ============================================================================
// amb_draw_debug_console(w0=x0, w1=y0, w2=x1, w3=y1, w4=line_step)
// Shared by Phone Debug & Tablet Debug: live KEYS + RST + 9-line PL_LOG_STORE.
// ============================================================================
amb_draw_debug_console:
    stp x29, x30, [sp, #-0x120]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w25, w0                        // x0
    mov w26, w1                        // y0
    mov w27, w2                        // x1
    mov w28, w3                        // y1
    str w4, [sp, #0x38]                // line_step

    // Outer card (10,14,22), border (44,64,98), r=36
    sub w2, w27, w25
    sub w3, w28, w26
    mov w4, #36
    movz w5, #0x0E16
    movk w5, #0xFF0A, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

    mov w0, w25
    mov w1, w26
    sub w2, w27, w25
    sub w3, w28, w26
    mov w4, #36
    movz w5, #0x4062
    movk w5, #0xFF2C, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    // Header bar (18,26,42), h=64
    add w0, w25, #2
    add w1, w26, #2
    sub w2, w27, w25
    sub w2, w2, #4
    mov w3, #62
    mov w4, #34
    movz w5, #0x1A2A
    movk w5, #0xFF12, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

    add w0, w25, #2
    add w1, w26, #34
    sub w2, w27, w25
    sub w2, w2, #4
    mov w3, #30
    movz w4, #0x1A2A
    movk w4, #0xFF12, lsl #16
    bl amb_fill_rect

    add w0, w25, #2
    add w1, w26, #64
    sub w2, w27, w25
    sub w2, w2, #4
    mov w3, #1
    movz w4, #0x344E                   // (36,52,78)
    movk w4, #0xFF24, lsl #16
    bl amb_fill_rect

    // Bug icon at (x0 + 38, y0 + 33)
    mov w0, #{SP_BUG_32}
    add w1, w25, #38
    add w2, w26, #33
    bl amb_blit_sprite

    // Draw live KEYS/RST header via shared helper (clear_bg=0)
    mov w0, w25
    mov w1, w26
    mov w2, w27
    mov w3, #0
    bl amb_draw_debug_keys_header

    // Draw right-aligned LOG_STORE / UART0 sky (112,174,244)
    adr x0, as_dbg_uart
    sub w1, w27, #30
    add w2, w26, #33
    mov w3, #{FN_MONO_22B}
    movz w4, #0xAEF4
    movk w4, #0xFF70, lsl #16
    bl amb_draw_text_right

    // Parse up to 9 lines from live PL_LOG_STORE ring buffer
    ldr x8, [x19, #{API_LOG_HDR_PTR}]
    cbz x8, addc_ret
    ldr x9, [x8]
    cbz x9, addc_ret
    ldr x8, [x19, #{API_LOG_BUF_PTR}]
    cbz x8, addc_ret
    ldr x10, [x8]
    cbz x10, addc_ret
    ldr w11, [x9, #0x48]               // start offset
    ldr w12, [x9, #0x4C]               // length
    cbz w12, addc_ret
    add x20, x10, w11, uxtw            // cursor
    add x13, x20, w12, uxtw            // end
    str x13, [sp, #0x108]

    add w14, w26, #100                 // ly
    mov w15, #0                        // line idx (0..8)

addc_ln:
    cmp w15, #9
    b.ge addc_ret
    ldr x13, [sp, #0x108]
    cmp x20, x13
    b.hs addc_ret

    // Copy one line (up to 64 chars) into [sp, #0xC0..#0x107]
    add x0, sp, #0xC0
    mov w1, #0
addc_cp:
    cmp x20, x13
    b.hs addc_cp_end
    ldrb w2, [x20], #1
    cmp w2, #0x0A                      // LF
    b.eq addc_cp_end
    cmp w2, #0x0D                      // CR
    b.eq addc_cp
    cmp w1, #62
    b.hs addc_cp
    strb w2, [x0, w1, uxtw]
    add w1, w1, #1
    b addc_cp
addc_cp_end:
    strb wzr, [x0, w1, uxtw]
    cbz w1, addc_ln

    str w14, [sp, #0x3C]
    str w15, [sp, #0x40]

    // Split leading "[x.xxx] " timestamp if line starts with '['
    ldrb w2, [sp, #0xC0]
    cmp w2, #0x5B                      // '['
    b.ne addc_plain_line
    // Find ']' within first 12 bytes
    mov w3, #1
addc_fbr:
    cmp w3, #12
    b.ge addc_plain_line
    add x4, sp, #0xC0
    ldrb w5, [x4, w3, uxtw]
    cbz w5, addc_plain_line
    cmp w5, #0x5D                      // ']'
    b.eq addc_split
    add w3, w3, #1
    b addc_fbr

addc_split:
    // Copy timestamp [0..w3] to [sp, #0x50]
    add x4, sp, #0xC0
    add x5, sp, #0x50
    mov w6, #0
addc_tsc:
    ldrb w7, [x4, w6, uxtw]
    strb w7, [x5, w6, uxtw]
    add w6, w6, #1
    cmp w6, w3
    b.le addc_tsc
    strb wzr, [x5, w6, uxtw]

    // Skip space after ']' -> x16 = msg ptr
    add x16, x4, w6, uxtw
    ldrb w7, [x16]
    cmp w7, #0x20
    b.ne addc_ts_draw
    add x16, x16, #1
addc_ts_draw:
    str x16, [sp, #0x110]
    add x0, sp, #0x50
    add w1, w25, #28
    ldr w2, [sp, #0x3C]
    mov w3, #{FN_MONO_22B}
    movz w4, #0x7AA2                   // dim blue (92,122,162)
    movk w4, #0xFF5C, lsl #16
    bl amb_draw_text_vc

    // Color-code message by line index (mirrors v9.2 semantic palette cleanly)
    ldr w15, [sp, #0x40]
    cmp w15, #1
    b.eq addc_col_grn
    cmp w15, #3
    b.eq addc_col_grn
    cmp w15, #2
    b.eq addc_col_sky
    cmp w15, #4
    b.eq addc_col_amb
    cmp w15, #7
    b.eq addc_col_sky
    cmp w15, #8
    b.eq addc_col_wht
    movz w4, #0xC0E0                   // (168,192,224)
    movk w4, #0xFFA8, lsl #16
    b addc_msg_go
addc_col_grn:
    movz w4, #0xE49C                   // (88,228,156)
    movk w4, #0xFF58, lsl #16
    b addc_msg_go
addc_col_sky:
    movz w4, #0xC4FF                   // (132,196,255)
    movk w4, #0xFF84, lsl #16
    b addc_msg_go
addc_col_amb:
    movz w4, #0xC860                   // (248,200,96)
    movk w4, #0xFFF8, lsl #16
    b addc_msg_go
addc_col_wht:
    movz w4, #0xEAFA                   // (222,234,250)
    movk w4, #0xFFDE, lsl #16
addc_msg_go:
    ldr x0, [sp, #0x110]
    add w1, w25, #140
    ldr w2, [sp, #0x3C]
    mov w3, #{FN_MONO_22B}
    bl amb_draw_text_vc
    b addc_next_ln

addc_plain_line:
    add x0, sp, #0xC0
    add w1, w25, #28
    ldr w2, [sp, #0x3C]
    mov w3, #{FN_MONO_22B}
    movz w4, #0xC0E0
    movk w4, #0xFFA8, lsl #16
    bl amb_draw_text_vc

addc_next_ln:
    ldr w14, [sp, #0x3C]
    ldr w8, [sp, #0x38]
    add w14, w14, w8
    ldr w15, [sp, #0x40]
    add w15, w15, #1
    b addc_ln

addc_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x120
    ret

// ============================================================================
// amb_draw_crash_card(w0=x0, w1=y0, w2=x1, w3=y1)
// Exact v9.2 crimson crash summary card with 2x2 grid & 4-line stack trace box.
// ============================================================================
amb_draw_crash_card:
    stp x29, x30, [sp, #-0x80]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w25, w0                        // x0
    mov w26, w1                        // y0
    mov w27, w2                        // x1
    mov w28, w3                        // y1

    // Vertical gradient (46,18,24) -> (20,11,15), r=38
    sub w2, w27, w25
    sub w3, w28, w26
    mov w4, #38
    movz w5, #0x1218
    movk w5, #0xFF2E, lsl #16
    movz w6, #0x0B0F
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_v

    mov w0, w25
    mov w1, w26
    sub w2, w27, w25
    sub w3, w28, w26
    mov w4, #38
    movz w5, #0x323C                   // (124,50,60)
    movk w5, #0xFF7C, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    // Header crash summary + view expdb pill
    adr x0, as_cr_hdr
    add w1, w25, #34
    add w2, w26, #50
    mov w3, #{FN_PILL_23B}
    movz w4, #0xECEC                   // (255,236,236)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

    sub w0, w27, #214
    add w1, w26, #26
    mov w2, #184
    mov w3, #48
    mov w4, #24
    movz w5, #0x2028                   // (88,32,40)
    movk w5, #0xFF58, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

    sub w0, w27, #214
    add w1, w26, #26
    mov w2, #184
    mov w3, #48
    mov w4, #24
    movz w5, #0x444E                   // (156,68,78)
    movk w5, #0xFF9C, lsl #16
    mov w6, #255
    mov w7, #1
    bl amb_stroke_rrect_a

    adr x0, as_cr_pill
    sub w1, w27, #122
    add w2, w26, #50
    mov w3, #{FN_PILL_23B}
    movz w4, #0xE0DE
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center

    // Divider at y0 + 96
    add w0, w25, #32
    add w1, w26, #96
    sub w2, w27, w25
    sub w2, w2, #64
    mov w3, #1
    movz w4, #0x2028                   // (76,32,40)
    movk w4, #0xFF4C, lsl #16
    bl amb_fill_rect

    // 2x2 info grid (left = x0+34, right = (x0+x1)/2 + 30)
    add w20, w25, w27
    lsr w20, w20, #1
    add w20, w20, #30                  // right_col_x

    // Cell (0,0): reset reason
    adr x0, as_cr_l0
    add w1, w25, #34
    add w2, w26, #132
    mov w3, #{FN_DESC_22}
    movz w4, #0x848A                   // (192,132,138)
    movk w4, #0xFFC0, lsl #16
    bl amb_draw_text_vc

    bl amb_is_crash
    cbnz w0, adcc_v0_cr
    adr x0, as_cr_v0_ok
    b adcc_v0_go
adcc_v0_cr:
    adr x0, as_cr_v0
adcc_v0_go:
    add w1, w25, #34
    add w2, w26, #168
    mov w3, #{FN_PILL_23B}
    movz w4, #0xE0DC
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

    // Cell (0,1): slot & retries (dynamic)
    adr x0, as_cr_l1
    mov w1, w20
    add w2, w26, #132
    mov w3, #{FN_DESC_22}
    movz w4, #0x848A
    movk w4, #0xFFC0, lsl #16
    bl amb_draw_text_vc

    add x0, sp, #0x40
    str x0, [sp, #0x38]
    bl amb_is_slot_b
    mov w9, w0
    ldr x0, [sp, #0x38]
    cbnz w9, adcc_sl_b
    adr x1, as_cr_v1_a
    b adcc_sl_cp
adcc_sl_b:
    adr x1, as_cr_v1_b
adcc_sl_cp:
    bl amb_append_str
    str x0, [sp, #0x38]
    bl amb_get_tries
    mov w1, w0
    ldr x0, [sp, #0x38]
    bl amb_append_u32
    mov w8, #0x2F                      // '/'
    strb w8, [x0], #1
    mov w8, #0x37                      // '7'
    strb w8, [x0], #1
    adr x1, as_cr_v1_suf
    bl amb_append_str

    add x0, sp, #0x40
    mov w1, w20
    add w2, w26, #168
    mov w3, #{FN_PILL_23B}
    movz w4, #0xC274                   // (255,194,116)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

    // Cell (1,0): fault PC
    adr x0, as_cr_l2
    add w1, w25, #34
    add w2, w26, #216
    mov w3, #{FN_DESC_22}
    movz w4, #0x848A
    movk w4, #0xFFC0, lsl #16
    bl amb_draw_text_vc

    adr x0, as_cr_v2
    add w1, w25, #34
    add w2, w26, #252
    mov w3, #{FN_MONO_22B}
    movz w4, #0xBAB2                   // (255,186,178)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

    // Cell (1,1): fault FAR
    adr x0, as_cr_l3
    mov w1, w20
    add w2, w26, #216
    mov w3, #{FN_DESC_22}
    movz w4, #0x848A
    movk w4, #0xFFC0, lsl #16
    bl amb_draw_text_vc

    adr x0, as_cr_v3
    mov w1, w20
    add w2, w26, #252
    mov w3, #{FN_MONO_22B}
    movz w4, #0xBAB2
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

    // Inner dark trace box [x0+30, y0+294, x1-30, y1-30], r=24
    add w0, w25, #30
    add w1, w26, #294
    sub w2, w27, w25
    sub w2, w2, #60
    sub w3, w28, w26
    sub w3, w3, #324
    mov w4, #24
    movz w5, #0x0A0E                   // (13,10,14)
    movk w5, #0xFF0D, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

    add w0, w25, #30
    add w1, w26, #294
    sub w2, w27, w25
    sub w2, w2, #60
    sub w3, w28, w26
    sub w3, w3, #324
    mov w4, #24
    movz w5, #0x222A                   // (72,34,42)
    movk w5, #0xFF48, lsl #16
    mov w6, #255
    mov w7, #1
    bl amb_stroke_rrect_a

    // 4 color-coded trace lines at ty = y0 + 332, step = 52
    add w20, w26, #332
    // Line 0
    adr x0, as_tr_ts0
    add w1, w25, #54
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0x6068                   // (138,96,104)
    movk w4, #0xFF8A, lsl #16
    bl amb_draw_text_vc
    adr x0, as_tr_m0
    add w1, w25, #164
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0x8880                   // (255,136,128)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc
    // Line 1
    add w20, w20, #52
    adr x0, as_tr_ts1
    add w1, w25, #54
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0x6068
    movk w4, #0xFF8A, lsl #16
    bl amb_draw_text_vc
    adr x0, as_tr_m1
    add w1, w25, #164
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0xB6AC                   // (255,182,172)
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc
    // Line 2
    add w20, w20, #52
    adr x0, as_tr_ts2
    add w1, w25, #54
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0x6068
    movk w4, #0xFF8A, lsl #16
    bl amb_draw_text_vc
    adr x0, as_tr_m2
    add w1, w25, #164
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0xDAE8                   // (212,218,232)
    movk w4, #0xFFD4, lsl #16
    bl amb_draw_text_vc
    // Line 3
    add w20, w20, #52
    adr x0, as_tr_ts3
    add w1, w25, #54
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0x6068
    movk w4, #0xFF8A, lsl #16
    bl amb_draw_text_vc
    adr x0, as_tr_m3
    add w1, w25, #164
    mov w2, w20
    mov w3, #{FN_MONO_22B}
    movz w4, #0xE0A4                   // (122,224,164)
    movk w4, #0xFF7A, lsl #16
    bl amb_draw_text_vc

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x80
    ret

// ============================================================================
// amb_draw_main_phone: Exact 1:1 v9.2 Portrait Main Screen (Normal / Debug / Crash)
// ============================================================================
amb_draw_main_phone:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    bl amb_is_crash
    mov w25, w0                        // is_crash
    bl amb_is_debug
    mov w26, w0                        // is_debug
    cbz w25, admp_dbg_ok
    mov w26, #0                        // crash takes visual precedence over debug
admp_dbg_ok:
    bl amb_is_slot_b
    mov w27, w0                        // is_slot_b

    // 1. Base background (7, 9, 13)
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x090D
    movk w4, #0xFF07, lsl #16
    bl amb_fill_rect

    // 2. Aurora radial glows + smooth giant A/B watermark
    cbnz w25, admp_bg_crash
    // Blue aurora glow (240, 150, 600, 420, (24,68,146), 0.72 -> 184)
    mov w0, #240
    mov w1, #150
    mov w2, #600
    mov w3, #420
    movz w4, #0x4492
    movk w4, #0xFF18, lsl #16
    mov w5, #184
    bl amb_add_radial_glow
    cbz w26, admp_bg_giant_blue
    // Extra teal debug aurora (800, 100, 360, 260, (24,118,136), 0.32 -> 82)
    mov w0, #800
    mov w1, #100
    mov w2, #360
    mov w3, #260
    movz w4, #0x7688
    movk w4, #0xFF18, lsl #16
    mov w5, #82
    bl amb_add_radial_glow
admp_bg_giant_blue:
    // Giant backdrop radial glow (W - 360, 303, 360, 290, (44,134,255), 0.45 -> 115)
    sub w0, w22, #360
    mov w1, #303
    mov w2, #360
    mov w3, #290
    movz w4, #0x86FF
    movk w4, #0xFF2C, lsl #16
    mov w5, #115
    bl amb_add_radial_glow
    // Smooth Giant Slot A/B (right_shift=240, top_y=138, vfade_bot=525)
    mov w0, w27
    mov w1, #0
    mov w2, #240
    mov w3, #138
    mov w4, #525
    movz w5, #0xCCFF                   // top (122,204,255)
    movk w5, #0xFF7A, lsl #16
    movz w6, #0x6CF2                   // mid (32,108,242)
    movk w6, #0xFF20, lsl #16
    movz w7, #0x86FF                   // glow (44,134,255)
    movk w7, #0xFF2C, lsl #16
    bl amb_draw_giant_slot
    b admp_topbar

admp_bg_crash:
    // Crimson aurora glow (240, 150, 620, 420, (148,28,38), 0.72 -> 184)
    mov w0, #240
    mov w1, #150
    mov w2, #620
    mov w3, #420
    movz w4, #0x1C26
    movk w4, #0xFF94, lsl #16
    mov w5, #184
    bl amb_add_radial_glow
    // Giant backdrop crimson glow
    sub w0, w22, #360
    mov w1, #303
    mov w2, #360
    mov w3, #290
    movz w4, #0x2C36
    movk w4, #0xFFD2, lsl #16
    mov w5, #115
    bl amb_add_radial_glow
    // Smooth Giant Slot A/B crimson
    mov w0, w27
    mov w1, #0
    mov w2, #240
    mov w3, #138
    mov w4, #525
    movz w5, #0x7670                   // top (255,118,112)
    movk w5, #0xFFFF, lsl #16
    movz w6, #0x222E                   // mid (194,34,46)
    movk w6, #0xFFC2, lsl #16
    movz w7, #0x2C36                   // glow (210,44,54)
    movk w7, #0xFFD2, lsl #16
    bl amb_draw_giant_slot

admp_topbar:
    mov w0, #1                         // show_rail = 1
    mov w1, w26
    mov w2, w25
    bl amb_draw_topbar

    // 3. Hero device & SoC specs (exact v9.2 coordinates!)
    mov w0, #{SP_PHONE3D_96}
    mov w1, #100
    mov w2, #232
    bl amb_blit_sprite
    adr x0, as_hw_model_l
    mov w1, #168
    mov w2, #199
    mov w3, #{FN_LABEL_29}
    movz w4, #0xEEF8                   // (232,238,248)
    movk w4, #0xFFE8, lsl #16
    bl amb_draw_text_vc
    bl amb_resolve_device_model
    mov w1, #168
    mov w2, #256
    mov w3, #{FN_HERO_58B}
    movz w4, #0xFAFF                   // (248,250,255)
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    mov w0, #{SP_CHIP3D_96}
    mov w1, #100
    mov w2, #378
    bl amb_blit_sprite
    adr x0, as_hw_chip_l
    mov w1, #168
    mov w2, #345
    mov w3, #{FN_LABEL_29}
    movz w4, #0xEEF8
    movk w4, #0xFFE8, lsl #16
    bl amb_draw_text_vc
    adr x0, as_hw_chip_v
    mov w1, #168
    mov w2, #402
    mov w3, #{FN_HERO_58B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    // Retry dots at (W - 56, 424)
    bl amb_get_tries
    mov w2, w0
    sub w0, w22, #56
    mov w1, #424
    mov w3, w25
    bl amb_draw_retry_dots

    // 4. Pixel-locked 5-item Menu Sheet: [52, 496, W-52, 1600], r=44
    mov w0, #52
    mov w1, #496
    sub w2, w22, #104
    mov w3, #1104                      // 1600 - 496
    mov w4, #44
    cbnz w25, admp_sh_cr
    movz w5, #0x141F                   // (15,20,31)
    movk w5, #0xFF0F, lsl #16
    b admp_sh_f
admp_sh_cr:
    movz w5, #0x1015                   // (20,16,21)
    movk w5, #0xFF14, lsl #16
admp_sh_f:
    mov w6, #255
    bl amb_fill_rrect_a

    mov w0, #52
    mov w1, #496
    sub w2, w22, #104
    mov w3, #1104
    mov w4, #44
    cbnz w25, admp_bd_cr
    movz w5, #0x2E44                   // (34,46,68)
    movk w5, #0xFF22, lsl #16
    b admp_bd_f
admp_bd_cr:
    movz w5, #0x242C                   // (66,36,44)
    movk w5, #0xFF42, lsl #16
admp_bd_f:
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    // 5 menu rows rendered via shared single-row helper (clear_bg=0)
    ldr w28, [x29, #0x1E0]             // sel_idx
    mov w20, #0                        // i = 0..4
admp_row:
    cmp w20, #5
    b.ge admp_bottom
    mov w0, w20
    mov w1, w28
    mov w2, w25
    mov w3, #0
    bl amb_draw_main_phone_row
    add w20, w20, #1
    b admp_row

admp_bottom:
    // 5. Conditional Debug Console or Crash Summary Card at y=1646..2204
    cbnz w25, admp_do_crash
    cbz w26, admp_footer
    mov w0, #52
    mov w1, #1646
    sub w2, w22, #52
    mov w3, #2204
    mov w4, #52
    bl amb_draw_debug_console
    b admp_footer
admp_do_crash:
    mov w0, #52
    mov w1, #1646
    sub w2, w22, #52
    mov w3, #2204
    bl amb_draw_crash_card

admp_footer:
    // 6. Hardware key hint (cy=2262) & GitHub signature (cy=2326)
    adr x0, as_kh_nav
    adr x1, as_kh_start
    lsr w2, w22, #1
    sub w3, w23, #126
    mov w4, w25                        // bit0 = crimson
    bl amb_draw_key_hint

    lsr w0, w22, #1
    sub w1, w23, #62
    mov w2, w25
    bl amb_draw_signature

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// ============================================================================
// amb_draw_main_tablet: Exact 1:1 v9.2 Tablet Landscape Split (2560x1600)
// ============================================================================
amb_draw_main_tablet:
    stp x29, x30, [sp, #-0x70]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    bl amb_is_debug
    mov w26, w0                        // is_debug
    bl amb_is_slot_b
    mov w27, w0                        // is_slot_b

    // 1. Background + aurora glows
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x090D
    movk w4, #0xFF07, lsl #16
    bl amb_fill_rect

    mov w0, #540
    mov w1, #260
    mov w2, #920
    mov w3, #620
    movz w4, #0x4492
    movk w4, #0xFF18, lsl #16
    mov w5, #184
    bl amb_add_radial_glow

    mov w0, #1980
    mov w1, #180
    mov w2, #720
    mov w3, #440
    movz w4, #0x5C92
    movk w4, #0xFF12, lsl #16
    mov w5, #77
    bl amb_add_radial_glow

    // Native 620pt smooth giant A/B in left pane (right_shift = W - 1020, top_y=190, vfade_bot=780)
    mov w0, #900
    mov w1, #355
    mov w2, #360
    mov w3, #290
    movz w4, #0x86FF
    movk w4, #0xFF2C, lsl #16
    mov w5, #115
    bl amb_add_radial_glow

    mov w0, w27
    mov w1, #1                         // is_tablet = 1 (620pt!)
    sub w2, w22, #1020
    mov w3, #190
    mov w4, #780
    movz w5, #0xCCFF
    movk w5, #0xFF7A, lsl #16
    movz w6, #0x6CF2
    movk w6, #0xFF20, lsl #16
    movz w7, #0x86FF
    movk w7, #0xFF2C, lsl #16
    bl amb_draw_giant_slot

    // 2. Tablet Topbar (cy=90)
    mov w0, #{SP_LOGO_58}
    bl amb_sprite_dims
    lsr w8, w0, #1
    add w1, w8, #76
    mov w0, #{SP_LOGO_58}
    mov w2, #90
    bl amb_blit_sprite

    mov w0, #{SP_WORD_42}
    bl amb_sprite_dims
    mov w20, w0
    lsr w8, w0, #1
    add w1, w8, #154
    mov w0, #{SP_WORD_42}
    mov w2, #90
    bl amb_blit_sprite

    add w28, w20, #180                 // px0 = 154 + ww + 26
    mov w0, w28
    mov w1, #65
    mov w2, #186
    mov w3, #50
    mov w4, #25
    movz w5, #0xC8FF
    movk w5, #0xFF8C, lsl #16
    mov w6, #30
    bl amb_fill_rrect_a
    mov w0, w28
    mov w1, #65
    mov w2, #186
    mov w3, #50
    mov w4, #25
    movz w5, #0xDAFF
    movk w5, #0xFFA8, lsl #16
    mov w6, #110
    mov w7, #2
    bl amb_stroke_rrect_a
    adr x0, as_fastboot
    add w1, w28, #93
    mov w2, #90
    mov w3, #{FN_PILL_23B}
    movz w4, #0xF4FF
    movk w4, #0xFFE8, lsl #16
    bl amb_draw_text_center

    // Right side: Avatar (72x72) at W-112, Shield (60) at av_cx-102, Lock (60) at sh_cx-78
    sub w28, w22, #112                 // av_cx
    mov w0, w28
    mov w1, #90
    mov w2, #38
    cbnz w26, admt_rc_db
    movz w3, #0x8EFA
    movk w3, #0xFF44, lsl #16
    b admt_rc_go
admt_rc_db:
    movz w3, #0xB43C
    movk w3, #0xFFF4, lsl #16
admt_rc_go:
    bl amb_fill_circle
    mov w0, #{SP_AVATAR_72}
    mov w1, w28
    mov w2, #90
    bl amb_blit_sprite

    mov w0, #{SP_SHIELD_60_OK}
    sub w1, w28, #102
    mov w2, #90
    bl amb_blit_sprite

    bl amb_is_bl_open
    cbnz w0, admt_lk_o
    mov w0, #{SP_LOCK_60_LOCK}
    b admt_lk_go
admt_lk_o:
    mov w0, #{SP_LOCK_60_OPEN}
admt_lk_go:
    sub w1, w28, #180
    mov w2, #90
    bl amb_blit_sprite

    cbz w26, admt_left_hero
    // Tablet Debug pill left of lock (bx1 = av_cx - 232)
    adr x0, as_debug_pill
    mov w1, #{FN_PILL_23B}
    bl amb_measure_text
    add w14, w0, #80
    sub w15, w28, #232
    sub w15, w15, w14
    str w14, [sp, #0x38]
    str w15, [sp, #0x3C]
    mov w0, w15
    mov w1, #63
    mov w2, w14
    mov w3, #54
    mov w4, #27
    movz w5, #0x6212
    movk w5, #0xFF94, lsl #16
    mov w6, #148
    bl amb_fill_rrect_a
    ldr w14, [sp, #0x38]
    ldr w15, [sp, #0x3C]
    mov w0, w15
    mov w1, #63
    mov w2, w14
    mov w3, #54
    mov w4, #27
    movz w5, #0xC656
    movk w5, #0xFFFC, lsl #16
    mov w6, #188
    mov w7, #2
    bl amb_stroke_rrect_a
    ldr w15, [sp, #0x3C]
    mov w0, #{SP_BUG_32}
    add w1, w15, #30
    mov w2, #90
    bl amb_blit_sprite
    ldr w15, [sp, #0x3C]
    adr x0, as_debug_pill
    add w1, w15, #56
    mov w2, #90
    mov w3, #{FN_PILL_23B}
    movz w4, #0xE8A8
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_vc

admt_left_hero:
    // 3. Left Pane Hero Specs (runtime product + profile SoC in FN_TAB_66B)
    mov w0, #{SP_PHONE3D_96}
    mov w1, #134
    mov w2, #340
    bl amb_blit_sprite
    adr x0, as_hw_model_l
    mov w1, #212
    mov w2, #302
    mov w3, #{FN_LABEL_29}
    movz w4, #0xEEF8
    movk w4, #0xFFE8, lsl #16
    bl amb_draw_text_vc
    bl amb_resolve_device_model
    mov w1, #212
    mov w2, #368
    mov w3, #{FN_TAB_66B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    mov w0, #{SP_CHIP3D_96}
    mov w1, #134
    mov w2, #514
    bl amb_blit_sprite
    adr x0, as_hw_chip_l
    mov w1, #212
    mov w2, #476
    mov w3, #{FN_LABEL_29}
    movz w4, #0xEEF8
    movk w4, #0xFFE8, lsl #16
    bl amb_draw_text_vc
    adr x0, as_hw_chip_v
    mov w1, #212
    mov w2, #542
    mov w3, #{FN_TAB_66B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    bl amb_get_tries
    mov w2, w0
    mov w0, #1020
    mov w1, #660
    mov w3, #0
    bl amb_draw_retry_dots

    // 4. Bottom-Left Card: Debug Console [76, 742, 1064, 1412] OR Frosted 2x2 Status Card [76, 994, 1064, 1412]
    cbz w26, admt_info_card
    mov w0, #76
    mov w1, #742
    mov w2, #1064
    mov w3, #1412
    mov w4, #59
    bl amb_draw_debug_console
    b admt_right_menu

admt_info_card:
    mov w0, #76
    mov w1, #994
    mov w2, #988                       // 1064 - 76
    mov w3, #418                       // 1412 - 994
    mov w4, #38
    movz w5, #0x1521                   // (15,21,33)
    movk w5, #0xFF0F, lsl #16
    mov w6, #225
    bl amb_fill_rrect_a
    mov w0, #76
    mov w1, #994
    mov w2, #988
    mov w3, #418
    mov w4, #38
    movz w5, #0x486C                   // (52,72,108)
    movk w5, #0xFF34, lsl #16
    mov w6, #130
    mov w7, #2
    bl amb_stroke_rrect_a

    // Crosshair dividers: mx=570, my=1203
    mov w0, #112
    mov w1, #1203
    mov w2, #916
    mov w3, #1
    movz w4, #0x2E46
    movk w4, #0xFF22, lsl #16
    bl amb_fill_rect
    mov w0, #570
    mov w1, #1028
    mov w2, #1
    mov w3, #350
    movz w4, #0x2E46
    movk w4, #0xFF22, lsl #16
    bl amb_fill_rect

    // Cell (0,0): active slot -> "Slot A / 7/7"
    adr x0, as_tab_l0
    mov w1, #120
    mov w2, #1044
    mov w3, #{FN_DESC_22}
    movz w4, #0xA0BC
    movk w4, #0xFF8E, lsl #16
    bl amb_draw_text_vc

    add x0, sp, #0x40
    cbnz w27, admt_sl_b
    adr x1, as_cr_v1_a
    b admt_sl_c
admt_sl_b:
    adr x1, as_cr_v1_b
admt_sl_c:
    bl amb_append_str
    str x0, [sp, #0x38]
    bl amb_get_tries
    mov w1, w0
    ldr x0, [sp, #0x38]
    bl amb_append_u32
    mov w8, #0x2F
    strb w8, [x0], #1
    mov w8, #0x37
    strb w8, [x0], #1
    strb wzr, [x0]
    add x0, sp, #0x40
    mov w1, #120
    mov w2, #1098
    mov w3, #{FN_CFG_34B}
    movz w4, #0xC6FF                   // (126,198,255)
    movk w4, #0xFF7E, lsl #16
    bl amb_draw_text_vc

    // Cell (0,1): protection policy
    adr x0, as_tab_l1
    mov w1, #614
    mov w2, #1044
    mov w3, #{FN_DESC_22}
    movz w4, #0xA0BC
    movk w4, #0xFF8E, lsl #16
    bl amb_draw_text_vc
    bl amb_is_protect_on
    cbnz w0, admt_pr_on
    adr x0, as_tab_v1_off
    b admt_pr_go
admt_pr_on:
    adr x0, as_tab_v1_on
admt_pr_go:
    mov w1, #614
    mov w2, #1098
    mov w3, #{FN_CFG_34B}
    movz w4, #0xE09E                   // (92,224,158)
    movk w4, #0xFF5C, lsl #16
    bl amb_draw_text_vc

    // Cell (1,0): BL lock state
    adr x0, as_tab_l2
    mov w1, #120
    mov w2, #1251
    mov w3, #{FN_DESC_22}
    movz w4, #0xA0BC
    movk w4, #0xFF8E, lsl #16
    bl amb_draw_text_vc
    bl amb_is_bl_open
    cbnz w0, admt_bl_o
    adr x0, as_tab_v2_lock
    b admt_bl_go
admt_bl_o:
    adr x0, as_tab_v2_open
admt_bl_go:
    mov w1, #120
    mov w2, #1305
    mov w3, #{FN_CFG_34B}
    movz w4, #0xCE72                   // (248,206,114)
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    // Cell (1,1): USB connection state
    adr x0, as_tab_l3
    mov w1, #614
    mov w2, #1251
    mov w3, #{FN_DESC_22}
    movz w4, #0xA0BC
    movk w4, #0xFF8E, lsl #16
    bl amb_draw_text_vc
    adr x0, as_tab_v3
    mov w1, #614
    mov w2, #1305
    mov w3, #{FN_CFG_34B}
    movz w4, #0xEEFC                   // (228,238,252)
    movk w4, #0xFFE4, lsl #16
    bl amb_draw_text_vc

admt_right_menu:
    // 5. Right Pane Menu Sheet: [1148, 212, W-76, 1412], r=46, row_h=230, pad_v=25, well=136
    mov w0, #1148
    mov w1, #212
    sub w2, w22, #1224                 // (W-76) - 1148
    mov w3, #1200
    mov w4, #46
    movz w5, #0x141F
    movk w5, #0xFF0F, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    mov w0, #1148
    mov w1, #212
    sub w2, w22, #1224
    mov w3, #1200
    mov w4, #46
    movz w5, #0x2E44
    movk w5, #0xFF22, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    ldr w28, [x29, #0x1E0]             // sel_idx
    mov w20, #0
admt_row:
    cmp w20, #5
    b.ge admt_footer
    mov w0, w20
    mov w1, w28
    mov w2, #0
    bl amb_draw_main_tablet_row
    add w20, w20, #1
    b admt_row

admt_footer:
    adr x0, as_kh_nav
    adr x1, as_kh_start
    mov w2, #76
    sub w3, w23, #78
    mov w4, #2                         // left-aligned, blue
    bl amb_draw_key_hint

    sub w0, w22, #76
    sub w1, w23, #78
    mov w2, #2                         // right-aligned, blue
    bl amb_draw_signature

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x70
    ret

// ============================================================================
// amb_draw_tools: Exact 1:1 v9.2 Submenu 1 - Tools & Settings (6 items)
// ============================================================================
amb_draw_tools:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x090D
    movk w4, #0xFF07, lsl #16
    bl amb_fill_rect

    mov w0, #240
    mov w1, #150
    mov w2, #600
    mov w3, #420
    movz w4, #0x4492
    movk w4, #0xFF18, lsl #16
    mov w5, #184
    bl amb_add_radial_glow

    mov w0, #800
    mov w1, #110
    mov w2, #380
    mov w3, #260
    movz w4, #0x6C94
    movk w4, #0xFF12, lsl #16
    mov w5, #72
    bl amb_add_radial_glow

    mov w0, #0                         // show_rail=0
    mov w1, #0
    mov w2, #0
    bl amb_draw_topbar

    // Breadcrumb & Page Title
    adr x0, as_t_crumb
    mov w1, #56
    mov w2, #174
    mov w3, #{FN_DESC_22}
    movz w4, #0xA2BC                   // (146,162,188)
    movk w4, #0xFF92, lsl #16
    bl amb_draw_text_vc

    adr x0, as_t_title
    mov w1, #54
    mov w2, #244
    mov w3, #{FN_TITLE_56B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    // Sheet [52, 342, W-52, 1610] (pad_v=22, 6*204=1224 -> h=1268), r=44
    mov w0, #52
    mov w1, #342
    sub w2, w22, #104
    mov w3, #1268
    mov w4, #44
    movz w5, #0x141F
    movk w5, #0xFF0F, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    mov w0, #52
    mov w1, #342
    sub w2, w22, #104
    mov w3, #1268
    mov w4, #44
    movz w5, #0x2E44
    movk w5, #0xFF22, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    ldr w28, [x29, #0x1E0]             // sel_idx (0..5)
    mov w20, #0
adt1_row:
    cmp w20, #6
    b.ge adt1_footer
    mov w0, w20
    mov w1, w28
    mov w2, #0
    bl amb_draw_tools_row
    add w20, w20, #1
    b adt1_row

adt1_footer:
    adr x0, as_kh_nav
    adr x1, as_kh_enter
    lsr w2, w22, #1
    sub w3, w23, #126
    mov w4, #0
    bl amb_draw_key_hint
    lsr w0, w22, #1
    sub w1, w23, #62
    mov w2, #0
    bl amb_draw_signature

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// ============================================================================
// amb_draw_boot_config: Exact 1:1 v9.2 Compact Grouped Boot Config (page=2)
//   Card 0: Back bar (sel=0), y=312..444
//   Section 1 (Boot & Guard) + Card 1: 4 switches (sel=1..4), y=516..1128
//   Section 2 (Splash)       + Card 2: 3 switches (sel=5..7), y=1200..1666
// ============================================================================
amb_draw_boot_config:
    stp x29, x30, [sp, #-0x70]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x090D
    movk w4, #0xFF07, lsl #16
    bl amb_fill_rect

    mov w0, #240
    mov w1, #150
    mov w2, #600
    mov w3, #420
    movz w4, #0x4492
    movk w4, #0xFF18, lsl #16
    mov w5, #184
    bl amb_add_radial_glow

    mov w0, #0
    mov w1, #0
    mov w2, #0
    bl amb_draw_topbar

    // Breadcrumb & Title
    adr x0, as_c_crumb
    mov w1, #56
    mov w2, #172
    mov w3, #{FN_DESC_22}
    movz w4, #0xA2BC
    movk w4, #0xFF92, lsl #16
    bl amb_draw_text_vc

    adr x0, as_c_title
    mov w1, #54
    mov w2, #240
    mov w3, #{FN_TITLE_56B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc

    // Frosted BL status pill [W-246, 214, W-52, 266], r=26
    bl amb_is_bl_open
    mov w25, w0
    sub w0, w22, #246
    mov w1, #214
    mov w2, #194
    mov w3, #52
    mov w4, #26
    cbnz w25, adbc_bl_o1
    movz w5, #0x202E
    movk w5, #0xFF14, lsl #16
    b adbc_bl_f
adbc_bl_o1:
    movz w5, #0x2612                   // (52,38,18)
    movk w5, #0xFF34, lsl #16
adbc_bl_f:
    mov w6, #185
    bl amb_fill_rrect_a

    sub w0, w22, #246
    mov w1, #214
    mov w2, #194
    mov w3, #52
    mov w4, #26
    cbnz w25, adbc_bl_o2
    movz w5, #0x94D2
    movk w5, #0xFF60, lsl #16
    b adbc_bl_b
adbc_bl_o2:
    movz w5, #0xA244                   // (212,162,68)
    movk w5, #0xFFD4, lsl #16
adbc_bl_b:
    mov w6, #175
    mov w7, #2
    bl amb_stroke_rrect_a

    cbnz w25, adbc_bl_ot
    adr x0, as_bl_lock
    movz w4, #0xDEFC
    movk w4, #0xFFC4, lsl #16
    b adbc_bl_tg
adbc_bl_ot:
    adr x0, as_bl_open
    movz w4, #0xD278                   // (248,210,120)
    movk w4, #0xFFF8, lsl #16
adbc_bl_tg:
    sub w1, w22, #149
    mov w2, #240
    mov w3, #{FN_PILL_23B}
    bl amb_draw_text_center

    ldr w28, [x29, #0x1E0]             // sel_idx (0..7)
    ldr w27, [x29, #0x88]              // current POLICY flags

    // ---- Card 0: Top compact Back bar [52, 312, W-52, 444] (h=132), sel=0 ----
    mov w0, #52
    mov w1, #312
    sub w2, w22, #104
    mov w3, #132
    mov w4, #36
    movz w5, #0x141F
    movk w5, #0xFF0F, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    mov w0, #52
    mov w1, #312
    sub w2, w22, #104
    mov w3, #132
    mov w4, #36
    movz w5, #0x2E44
    movk w5, #0xFF22, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    mov w0, #0
    mov w1, w28
    mov w2, w27
    mov w3, #0
    bl amb_draw_cfg_row

    // Runtime CAP_WRITE_GUARD (bit0 of [x19, #6]): compact Card 1 & shift Card 2 up when absent
    ldrh w25, [x19, #6]
    and w25, w25, #1

    // ---- Section 1: Boot & Guard (y=488) + Card 1 (h=612 w/ guard, h=320 w/o guard) ----
    adr x0, as_c_sec1
    mov w1, #74
    mov w2, #488
    mov w3, #{FN_PILL_23B}
    movz w4, #0x92B2                   // (124,146,178)
    movk w4, #0xFF7C, lsl #16
    bl amb_draw_text_vc

    mov w8, #612
    mov w9, #320
    cmp w25, #0
    csel w26, w8, w9, ne
    mov w0, #52
    mov w1, #516
    sub w2, w22, #104
    mov w3, w26
    mov w4, #36
    movz w5, #0x141F
    movk w5, #0xFF0F, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    mov w0, #52
    mov w1, #516
    sub w2, w22, #104
    mov w3, w26
    mov w4, #36
    movz w5, #0x2E44
    movk w5, #0xFF22, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    // ---- Section 2: Splash (y=1172 or 880) + Card 2 (y=1200 or 908, h=466) ----
    mov w8, #1172
    mov w9, #880
    cmp w25, #0
    csel w20, w8, w9, ne
    adr x0, as_c_sec2
    mov w1, #74
    mov w2, w20
    mov w3, #{FN_PILL_23B}
    movz w4, #0x92B2
    movk w4, #0xFF7C, lsl #16
    bl amb_draw_text_vc

    mov w8, #1200
    mov w9, #908
    cmp w25, #0
    csel w26, w8, w9, ne
    mov w0, #52
    mov w1, w26
    sub w2, w22, #104
    mov w3, #466
    mov w4, #36
    movz w5, #0x141F
    movk w5, #0xFF0F, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    mov w0, #52
    mov w1, w26
    sub w2, w22, #104
    mov w3, #466
    mov w4, #36
    movz w5, #0x2E44
    movk w5, #0xFF22, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    // Loop over all 7 switch items (global row = 1..7) via shared single-row helper
    mov w20, #1
adbc_sw_lp:
    cmp w20, #8
    b.ge adbc_footer
    mov w0, w20
    mov w1, w28
    mov w2, w27
    mov w3, #0
    bl amb_draw_cfg_row
    add w20, w20, #1
    b adbc_sw_lp

adbc_footer:
    adr x0, as_kh_cfg_nav
    adr x1, as_kh_cfg_ok
    lsr w2, w22, #1
    sub w3, w23, #126
    mov w4, #0
    bl amb_draw_key_hint
    lsr w0, w22, #1
    sub w1, w23, #62
    mov w2, #0
    bl amb_draw_signature

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x70
    ret

// ============================================================================
// amb_draw_slot_modal: Exact 1:1 v9.2 Narrow Centered Slot Switch Modal (page=3)
//   Backdrop: Tools dimmed 0.36x + subtle blue & amber aurora glows
//   Dialog  : [164, 824, W-164, 1564] (752 x 740), r=42
//   Stage   : [A >>> B] tiles (108x108), title, tactile 92px buttons, compact hint
// ============================================================================
amb_draw_slot_modal:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    // 1. Render Tools behind modal and dim 0.36x (92/255)
    bl amb_draw_tools
    mov w0, #92
    bl amb_dim_screen

    // Subtle backdrop aurora behind modal
    lsr w25, w22, #1                   // cx = W / 2
    sub w0, w25, #120
    mov w1, #1020
    mov w2, #380
    mov w3, #280
    movz w4, #0x4C9C                   // (28,76,156)
    movk w4, #0xFF1C, lsl #16
    mov w5, #56
    bl amb_add_radial_glow
    add w0, w25, #140
    mov w1, #1020
    mov w2, #300
    mov w3, #240
    movz w4, #0x761E                   // (190,118,30)
    movk w4, #0xFFBE, lsl #16
    mov w5, #38
    bl amb_add_radial_glow

    // Dialog coords: mx0 = cx - 376 (164), my0 = 824, w = 752, h = 740
    sub w26, w25, #376                 // mx0
    mov w27, #824                      // my0
    bl amb_is_slot_b
    mov w20, w0                        // is_slot_b
    ldr w28, [x29, #0x1E8]             // dlg_choice (0=Cancel, 1=Confirm)

    // Soft drop shadow behind dialog
    sub w0, w26, #10
    sub w1, w27, #8
    mov w2, #772
    mov w3, #762
    mov w4, #48
    mov w5, #0
    mov w6, #120
    bl amb_fill_rrect_a

    // Vertical gradient dialog (24,33,52) -> (14,19,30), r=42 + frosted border
    mov w0, w26
    mov w1, w27
    mov w2, #752
    mov w3, #740
    mov w4, #42
    movz w5, #0x2134
    movk w5, #0xFF18, lsl #16
    movz w6, #0x131E
    movk w6, #0xFF0E, lsl #16
    bl amb_grad_rrect_v
    mov w0, w26
    mov w1, w27
    mov w2, #752
    mov w3, #740
    mov w4, #42
    movz w5, #0xB8F0                   // (148,184,240)
    movk w5, #0xFF94, lsl #16
    mov w6, #88
    mov w7, #2
    bl amb_stroke_rrect_a

    // Visual stage [mx0+40, my0+42, w=672, h=210], r=28
    add w0, w26, #40
    add w1, w27, #42
    mov w2, #672
    mov w3, #210
    mov w4, #28
    movz w5, #0x0C16                   // (8,12,22)
    movk w5, #0xFF08, lsl #16
    mov w6, #155
    bl amb_fill_rrect_a
    add w0, w26, #40
    add w1, w27, #42
    mov w2, #672
    mov w3, #210
    mov w4, #28
    movz w5, #0x7AAC                   // (92,122,172)
    movk w5, #0xFF5C, lsl #16
    mov w6, #68
    mov w7, #2
    bl amb_stroke_rrect_a

    // Glows behind A & B tiles (tile_cy = my0 + 42 + 88 = 954)
    sub w0, w25, #146
    mov w1, #954
    mov w2, #96
    mov w3, #80
    movz w4, #0x7EFF
    movk w4, #0xFF26, lsl #16
    mov w5, #72
    bl amb_add_radial_glow
    add w0, w25, #146
    mov w1, #954
    mov w2, #96
    mov w3, #80
    movz w4, #0xA62C
    movk w4, #0xFFF5, lsl #16
    mov w5, #76
    bl amb_add_radial_glow

    // Left (Current) blue tile 108x108 at (cx-146, 954)
    sub w0, w25, #200
    mov w1, #900
    mov w2, #108
    mov w3, #108
    mov w4, #26
    movz w5, #0x74F5                   // (36,116,245)
    movk w5, #0xFF24, lsl #16
    movz w6, #0x42B2                   // (18,66,178)
    movk w6, #0xFF12, lsl #16
    bl amb_grad_rrect_v
    sub w0, w25, #200
    mov w1, #900
    mov w2, #108
    mov w3, #108
    mov w4, #26
    movz w5, #0xC6FF                   // (132,198,255)
    movk w5, #0xFF84, lsl #16
    mov w6, #155
    mov w7, #2
    bl amb_stroke_rrect_a

    // Right (Target) amber tile 108x108 at (cx+146, 954)
    add w0, w25, #92
    mov w1, #900
    mov w2, #108
    mov w3, #108
    mov w4, #26
    movz w5, #0x9C26                   // (238,156,38)
    movk w5, #0xFFEE, lsl #16
    movz w6, #0x6212                   // (176,98,18)
    movk w6, #0xFFB0, lsl #16
    bl amb_grad_rrect_v
    add w0, w25, #92
    mov w1, #900
    mov w2, #108
    mov w3, #108
    mov w4, #26
    movz w5, #0xDA86                   // (255,218,134)
    movk w5, #0xFFFF, lsl #16
    mov w6, #170
    mov w7, #2
    bl amb_stroke_rrect_a

    // Letters inside tiles + current / target labels
    cbnz w20, adsm_ba_l
    adr x0, as_mod_a
    b adsm_l1
adsm_ba_l:
    adr x0, as_mod_b
adsm_l1:
    sub w1, w25, #146
    mov w2, #952
    mov w3, #{FN_HERO_58B}
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center
    adr x0, as_mod_cur
    sub w1, w25, #146
    mov w2, #1046                      // st_y1 - 30 = 1076 - 30
    mov w3, #{FN_DESC_22}
    movz w4, #0xC0F8                   // (148,192,248)
    movk w4, #0xFF94, lsl #16
    bl amb_draw_text_center

    cbnz w20, adsm_ba_r
    adr x0, as_mod_b
    b adsm_l2
adsm_ba_r:
    adr x0, as_mod_a
adsm_l2:
    add w1, w25, #146
    mov w2, #952
    mov w3, #{FN_HERO_58B}
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center
    adr x0, as_mod_tgt
    add w1, w25, #146
    mov w2, #1046
    mov w3, #{FN_DESC_22}
    movz w4, #0xCC76                   // (250,204,118)
    movk w4, #0xFFFA, lsl #16
    bl amb_draw_text_center

    // 3 colored chevrons >>> between tiles
    sub w0, w25, #32
    mov w1, #954
    mov w2, #14
    movz w3, #0xA8FF                   // (94,168,255)
    movk w3, #0xFF5E, lsl #16
    bl amb_draw_chevron
    mov w0, w25
    mov w1, #954
    mov w2, #14
    movz w3, #0xCAE8                   // (176,202,232)
    movk w3, #0xFFB0, lsl #16
    bl amb_draw_chevron
    add w0, w25, #32
    mov w1, #954
    mov w2, #14
    movz w3, #0xBC4E                   // (248,188,78)
    movk w3, #0xFFF8, lsl #16
    bl amb_draw_chevron

    // Modal Title at my0 + 324 = 1148
    cbnz w20, adsm_tt_a
    adr x0, as_mod_to_b
    b adsm_tt_go
adsm_tt_a:
    adr x0, as_mod_to_a
adsm_tt_go:
    mov w1, w25
    mov w2, #1148
    mov w3, #{FN_MENU_46B}
    movz w4, #0xF9FF
    movk w4, #0xFFF6, lsl #16
    bl amb_draw_text_center

    mov w0, w28
    mov w1, #0
    bl amb_draw_slot_modal_btns

adsm_hint:
    adr x0, as_kh_mod_nav
    adr x1, as_kh_mod_ok
    mov w2, w25
    mov w3, #1496                      // my1 - 68 = 1564 - 68
    mov w4, #0
    bl amb_draw_key_hint

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_draw_crash_detail (page=4) & amb_draw_action_modal (page=5)
// ============================================================================
amb_draw_crash_detail:
    stp x29, x30, [sp, #-0x20]!
    mov w0, #0
    mov w1, #0
    mov w2, w22
    mov w3, w23
    movz w4, #0x090D
    movk w4, #0xFF07, lsl #16
    bl amb_fill_rect
    mov w0, #240
    mov w1, #150
    mov w2, #620
    mov w3, #420
    movz w4, #0x1C26
    movk w4, #0xFF94, lsl #16
    mov w5, #184
    bl amb_add_radial_glow
    mov w0, #0
    mov w1, #0
    mov w2, #1
    bl amb_draw_topbar
    adr x0, as_cd_crumb
    mov w1, #56
    mov w2, #174
    mov w3, #{FN_DESC_22}
    movz w4, #0x848A
    movk w4, #0xFFC0, lsl #16
    bl amb_draw_text_vc
    adr x0, as_cd_title
    mov w1, #54
    mov w2, #244
    mov w3, #{FN_TITLE_56B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_vc
    mov w0, #52
    mov w1, #342
    sub w2, w22, #52
    mov w3, #920
    bl amb_draw_crash_card
    mov w0, #52
    mov w1, #964
    sub w2, w22, #52
    mov w3, #1560
    mov w4, #52
    bl amb_draw_debug_console
    adr x0, as_kh_back
    lsr w1, w22, #1
    mov w2, #2262
    mov w3, #{FN_DESC_22}
    movz w4, #0x868C
    movk w4, #0xFFB0, lsl #16
    bl amb_draw_text_center
    lsr w0, w22, #1
    sub w1, w23, #62
    mov w2, #1
    bl amb_draw_signature
    ldp x29, x30, [sp], #0x20
    ret

amb_draw_action_modal:
    stp x29, x30, [sp, #-0x40]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]

    ldr w8, [x29, #0x2A4]              // prev_page
    cbz w8, adam_bg_main
    bl amb_draw_tools
    b adam_dim
adam_bg_main:
    bl amb_draw_main_phone
adam_dim:
    mov w0, #92
    bl amb_dim_screen

    lsr w25, w22, #1
    sub w26, w25, #376
    mov w27, #920
    ldr w28, [x29, #0x1E8]

    mov w0, w26
    mov w1, w27
    mov w2, #752
    mov w3, #520
    mov w4, #42
    movz w5, #0x2134
    movk w5, #0xFF18, lsl #16
    movz w6, #0x131E
    movk w6, #0xFF0E, lsl #16
    bl amb_grad_rrect_v
    mov w0, w26
    mov w1, w27
    mov w2, #752
    mov w3, #520
    mov w4, #42
    movz w5, #0xB8F0
    movk w5, #0xFF94, lsl #16
    mov w6, #88
    mov w7, #2
    bl amb_stroke_rrect_a

    // Action title from pending_action (0..4)
    ldr w8, [x29, #0x2A8]
    cbz w8, adam_a0
    cmp w8, #1
    b.eq adam_a1
    cmp w8, #2
    b.eq adam_a2
    cmp w8, #3
    b.eq adam_a3
    adr x0, as_t4
    b adam_ago
adam_a0:
    adr x0, as_m0
    b adam_ago
adam_a1:
    adr x0, as_m1
    b adam_ago
adam_a2:
    adr x0, as_m2
    b adam_ago
adam_a3:
    adr x0, as_m3
adam_ago:
    mov w1, w25
    add w2, w27, #96
    mov w3, #{FN_MENU_46B}
    movz w4, #0xFAFF
    movk w4, #0xFFF8, lsl #16
    bl amb_draw_text_center

    mov w0, w28
    mov w1, #0
    bl amb_draw_action_modal_btns

    adr x0, as_kh_mod_nav
    adr x1, as_kh_mod_ok
    mov w2, w25
    add w3, w27, #456
    mov w4, #0
    bl amb_draw_key_hint

    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    ret

// ============================================================================
// Shared Single-Row / Modal-Button Renderers & Dirty-Row Partial Redraw Engine
// Every routine is shared 1:1 between full-screen draw (clear_bg=0) and
// flicker-free dirty-row redraw (clear_bg=1, composed offscreen via rowbuf).
// ============================================================================

// amb_draw_main_phone_row(w0=row_idx, w1=sel_idx, w2=is_crash, w3=clear_bg)
amb_draw_main_phone_row:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w20, w0                        // row_idx (0..4)
    mov w28, w1                        // sel_idx
    mov w25, w2                        // is_crash
    mov w26, w3                        // clear_bg

    mov w8, #212
    mul w9, w20, w8
    add w9, w9, #518                   // ry0 = 518 + i*212
    add w10, w9, #106                  // cy = ry0 + 106
    str w9, [sp, #0x38]
    str w10, [sp, #0x3C]

    cbz w26, admpr_body
    // Dirty rect: [72, ry0, W-144, (i<4 ? 214 : 212)]
    cmp w20, #4
    mov w8, #214
    mov w11, #212
    csel w27, w8, w11, lt              // dirty_h
    mov w0, #72
    mov w1, w9
    sub w2, w22, #144
    mov w3, w27
    bl amb_rowbuf_begin
    ldr w9, [sp, #0x38]
    mov w0, #72
    mov w1, w9
    sub w2, w22, #144
    mov w3, w27
    cbnz w25, admpr_bg_cr
    movz w4, #0x141F                   // (15,20,31)
    movk w4, #0xFF0F, lsl #16
    b admpr_bg_f
admpr_bg_cr:
    movz w4, #0x1015                   // (20,16,21)
    movk w4, #0xFF14, lsl #16
admpr_bg_f:
    bl amb_fill_rect

    // Restore top separator at y=ry0 if i > 0 and (i-1) != sel and i != sel
    cbz w20, admpr_body
    cmp w20, w28
    b.eq admpr_body
    sub w8, w20, #1
    cmp w8, w28
    b.eq admpr_body
    ldr w9, [sp, #0x38]
    mov w0, #270
    mov w1, w9
    sub w2, w22, #362
    mov w3, #2
    cbnz w25, admpr_tsp_cr
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    b admpr_tsp_go
admpr_tsp_cr:
    movz w4, #0x1E26
    movk w4, #0xFF2E, lsl #16
admpr_tsp_go:
    bl amb_fill_rect

admpr_body:
    ldr w9, [sp, #0x38]
    ldr w10, [sp, #0x3C]
    cmp w20, w28
    b.ne admpr_unsel

    // Selected row: gradient rrect [72, ry0+10, W-72, ry0+202], r=30 + border + frosted well
    mov w0, #72
    add w1, w9, #10
    sub w2, w22, #144
    mov w3, #192
    mov w4, #30
    cbnz w25, admpr_gr_cr
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    b admpr_gr_go
admpr_gr_cr:
    movz w5, #0x3836
    movk w5, #0xFFC4, lsl #16
    movz w6, #0x1E26
    movk w6, #0xFF8A, lsl #16
admpr_gr_go:
    bl amb_grad_rrect_h

    ldr w9, [sp, #0x38]
    mov w0, #72
    add w1, w9, #10
    sub w2, w22, #144
    mov w3, #192
    mov w4, #30
    cbnz w25, admpr_gb_cr
    movz w5, #0xA6FF
    movk w5, #0xFF60, lsl #16
    b admpr_gb_go
admpr_gb_cr:
    movz w5, #0x7C76
    movk w5, #0xFFFF, lsl #16
admpr_gb_go:
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    ldr w10, [sp, #0x3C]
    mov w0, #104
    sub w1, w10, #64
    mov w2, #128
    mov w3, #128
    mov w4, #30
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #44
    bl amb_fill_rrect_a
    ldr w10, [sp, #0x3C]
    mov w0, #104
    sub w1, w10, #64
    mov w2, #128
    mov w3, #128
    mov w4, #30
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #96
    mov w7, #2
    bl amb_stroke_rrect_a
    b admpr_icon

admpr_unsel:
    mov w0, #104
    sub w1, w10, #64
    mov w2, #128
    mov w3, #128
    mov w4, #30
    cbnz w25, admpr_wl_cr
    movz w5, #0x2030
    movk w5, #0xFF18, lsl #16
    b admpr_wl_go
admpr_wl_cr:
    movz w5, #0x1920
    movk w5, #0xFF21, lsl #16
admpr_wl_go:
    mov w6, #255
    bl amb_fill_rrect_a

admpr_icon:
    ldr w10, [sp, #0x3C]
    add w0, w20, #{SP_ANDROID_92}
    mov w1, #168
    mov w2, w10
    bl amb_blit_sprite

    cmp w20, #0
    b.eq admpr_t0
    cmp w20, #1
    b.eq admpr_t1
    cmp w20, #2
    b.eq admpr_t2
    cmp w20, #3
    b.eq admpr_t3
    adr x0, as_m4
    b admpr_t_go
admpr_t0:
    adr x0, as_m0
    b admpr_t_go
admpr_t1:
    adr x0, as_m1
    b admpr_t_go
admpr_t2:
    adr x0, as_m2
    b admpr_t_go
admpr_t3:
    adr x0, as_m3
admpr_t_go:
    ldr w10, [sp, #0x3C]
    mov w1, #270
    mov w2, w10
    mov w3, #{FN_MENU_46B}
    cmp w20, w28
    b.eq admpr_tc_sel
    movz w4, #0xF0FA
    movk w4, #0xFFEA, lsl #16
    b admpr_tc_go
admpr_tc_sel:
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
admpr_tc_go:
    bl amb_draw_text_vc

    ldr w10, [sp, #0x3C]
    sub w0, w22, #108
    mov w1, w10
    mov w2, #14
    cmp w20, w28
    b.eq admpr_ch_sel
    movz w3, #0x6680
    movk w3, #0xFF56, lsl #16
    b admpr_ch_go
admpr_ch_sel:
    movz w3, #0xFFFF
    movk w3, #0xFFFF, lsl #16
admpr_ch_go:
    bl amb_draw_chevron

    // Bottom separator line if i < 4 and i != sel and i+1 != sel
    cmp w20, #4
    b.ge admpr_commit
    cmp w20, w28
    b.eq admpr_commit
    add w8, w20, #1
    cmp w8, w28
    b.eq admpr_commit
    ldr w9, [sp, #0x38]
    mov w0, #270
    add w1, w9, #212
    sub w2, w22, #362
    mov w3, #2
    cbnz w25, admpr_sp_cr
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    b admpr_sp_go
admpr_sp_cr:
    movz w4, #0x1E26
    movk w4, #0xFF2E, lsl #16
admpr_sp_go:
    bl amb_fill_rect

admpr_commit:
    cbz w26, admpr_ret
    bl amb_rowbuf_commit
admpr_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// amb_draw_main_tablet_row(w0=row_idx, w1=sel_idx, w2=clear_bg)
amb_draw_main_tablet_row:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w20, w0                        // row_idx (0..4)
    mov w28, w1                        // sel_idx
    mov w26, w2                        // clear_bg

    mov w8, #230
    mul w9, w20, w8
    add w9, w9, #237                   // ry0 = 237 + i*230
    add w10, w9, #115                  // cy
    str w9, [sp, #0x38]
    str w10, [sp, #0x3C]

    cbz w26, admtr_body
    cmp w20, #4
    mov w8, #232
    mov w11, #230
    csel w27, w8, w11, lt
    mov w0, #1170
    mov w1, w9
    sub w2, w22, #1268
    mov w3, w27
    bl amb_rowbuf_begin
    ldr w9, [sp, #0x38]
    mov w0, #1170
    mov w1, w9
    sub w2, w22, #1268
    mov w3, w27
    movz w4, #0x141F
    movk w4, #0xFF0F, lsl #16
    bl amb_fill_rect

    cbz w20, admtr_body
    cmp w20, w28
    b.eq admtr_body
    sub w8, w20, #1
    cmp w8, w28
    b.eq admtr_body
    ldr w9, [sp, #0x38]
    mov w0, #1386
    mov w1, w9
    sub w2, w22, #1506
    mov w3, #2
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    bl amb_fill_rect

admtr_body:
    ldr w9, [sp, #0x38]
    ldr w10, [sp, #0x3C]
    cmp w20, w28
    b.ne admtr_unsel

    mov w0, #1170
    add w1, w9, #12
    sub w2, w22, #1268
    mov w3, #206
    mov w4, #32
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    ldr w9, [sp, #0x38]
    mov w0, #1170
    add w1, w9, #12
    sub w2, w22, #1268
    mov w3, #206
    mov w4, #32
    movz w5, #0xA6FF
    movk w5, #0xFF60, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    ldr w10, [sp, #0x3C]
    mov w0, #1206
    sub w1, w10, #68
    mov w2, #136
    mov w3, #136
    mov w4, #32
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #44
    bl amb_fill_rrect_a
    ldr w10, [sp, #0x3C]
    mov w0, #1206
    sub w1, w10, #68
    mov w2, #136
    mov w3, #136
    mov w4, #32
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #96
    mov w7, #2
    bl amb_stroke_rrect_a
    b admtr_icon

admtr_unsel:
    mov w0, #1206
    sub w1, w10, #68
    mov w2, #136
    mov w3, #136
    mov w4, #32
    movz w5, #0x2030
    movk w5, #0xFF18, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

admtr_icon:
    ldr w10, [sp, #0x3C]
    add w0, w20, #{SP_ANDROID_92}
    mov w1, #1274
    mov w2, w10
    bl amb_blit_sprite

    cmp w20, #0
    b.eq admtr_t0
    cmp w20, #1
    b.eq admtr_t1
    cmp w20, #2
    b.eq admtr_t2
    cmp w20, #3
    b.eq admtr_t3
    adr x0, as_m4
    b admtr_t_go
admtr_t0:
    adr x0, as_m0
    b admtr_t_go
admtr_t1:
    adr x0, as_m1
    b admtr_t_go
admtr_t2:
    adr x0, as_m2
    b admtr_t_go
admtr_t3:
    adr x0, as_m3
admtr_t_go:
    ldr w10, [sp, #0x3C]
    mov w1, #1386
    mov w2, w10
    mov w3, #{FN_MENU_46B}
    cmp w20, w28
    b.eq admtr_tc_s
    movz w4, #0xF0FA
    movk w4, #0xFFEA, lsl #16
    b admtr_tc_g
admtr_tc_s:
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
admtr_tc_g:
    bl amb_draw_text_vc

    ldr w10, [sp, #0x3C]
    sub w0, w22, #140
    mov w1, w10
    mov w2, #16
    cmp w20, w28
    b.eq admtr_ch_s
    movz w3, #0x6680
    movk w3, #0xFF56, lsl #16
    b admtr_ch_g
admtr_ch_s:
    movz w3, #0xFFFF
    movk w3, #0xFFFF, lsl #16
admtr_ch_g:
    bl amb_draw_chevron

    cmp w20, #4
    b.ge admtr_commit
    cmp w20, w28
    b.eq admtr_commit
    add w8, w20, #1
    cmp w8, w28
    b.eq admtr_commit
    ldr w9, [sp, #0x38]
    mov w0, #1386
    add w1, w9, #230
    sub w2, w22, #1506
    mov w3, #2
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    bl amb_fill_rect

admtr_commit:
    cbz w26, admtr_ret
    bl amb_rowbuf_commit
admtr_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// amb_draw_tools_row(w0=row_idx, w1=sel_idx, w2=clear_bg)
amb_draw_tools_row:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w20, w0                        // row_idx (0..5)
    mov w28, w1                        // sel_idx
    mov w26, w2                        // clear_bg

    mov w8, #204
    mul w9, w20, w8
    add w9, w9, #364                   // ry0 = 364 + i*204
    add w10, w9, #102                  // cy
    str w9, [sp, #0x38]
    str w10, [sp, #0x3C]

    cbz w26, adt1r_body
    cmp w20, #5
    mov w8, #206
    mov w11, #204
    csel w27, w8, w11, lt
    mov w0, #72
    mov w1, w9
    sub w2, w22, #144
    mov w3, w27
    bl amb_rowbuf_begin
    ldr w9, [sp, #0x38]
    mov w0, #72
    mov w1, w9
    sub w2, w22, #144
    mov w3, w27
    movz w4, #0x141F
    movk w4, #0xFF0F, lsl #16
    bl amb_fill_rect

    cbz w20, adt1r_body
    cmp w20, w28
    b.eq adt1r_body
    sub w8, w20, #1
    cmp w8, w28
    b.eq adt1r_body
    ldr w9, [sp, #0x38]
    mov w0, #256
    mov w1, w9
    sub w2, w22, #348
    mov w3, #2
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    bl amb_fill_rect

adt1r_body:
    ldr w9, [sp, #0x38]
    ldr w10, [sp, #0x3C]
    cmp w20, w28
    b.ne adt1r_unsel

    mov w0, #72
    add w1, w9, #10
    sub w2, w22, #144
    mov w3, #184
    mov w4, #28
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    ldr w9, [sp, #0x38]
    mov w0, #72
    add w1, w9, #10
    sub w2, w22, #144
    mov w3, #184
    mov w4, #28
    movz w5, #0xA6FF
    movk w5, #0xFF60, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a

    ldr w10, [sp, #0x3C]
    mov w0, #102
    sub w1, w10, #59
    mov w2, #118
    mov w3, #118
    mov w4, #28
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #48
    bl amb_fill_rrect_a
    ldr w10, [sp, #0x3C]
    mov w0, #102
    sub w1, w10, #59
    mov w2, #118
    mov w3, #118
    mov w4, #28
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #102
    mov w7, #2
    bl amb_stroke_rrect_a
    b adt1r_icon

adt1r_unsel:
    mov w0, #102
    sub w1, w10, #59
    mov w2, #118
    mov w3, #118
    mov w4, #28
    movz w5, #0x2030
    movk w5, #0xFF18, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

adt1r_icon:
    ldr w10, [sp, #0x3C]
    add w0, w20, #{SP_LAYERS_84}
    mov w1, #161
    mov w2, w10
    bl amb_blit_sprite

    cmp w20, #0
    b.eq adt1r_s0
    cmp w20, #1
    b.eq adt1r_s1
    cmp w20, #2
    b.eq adt1r_s2
    cmp w20, #3
    b.eq adt1r_s3
    cmp w20, #4
    b.eq adt1r_s4
    adr x0, as_t5
    b adt1r_sgo
adt1r_s0:
    adr x0, as_t0
    b adt1r_sgo
adt1r_s1:
    adr x0, as_t1
    b adt1r_sgo
adt1r_s2:
    adr x0, as_t2
    b adt1r_sgo
adt1r_s3:
    adr x0, as_t3
    b adt1r_sgo
adt1r_s4:
    adr x0, as_t4
adt1r_sgo:
    ldr w10, [sp, #0x3C]
    mov w1, #256
    mov w2, w10
    mov w3, #{FN_MENU_46B}
    cmp w20, w28
    b.eq adt1r_tc_s
    movz w4, #0xF0FA
    movk w4, #0xFFEA, lsl #16
    b adt1r_tc_g
adt1r_tc_s:
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
adt1r_tc_g:
    bl amb_draw_text_vc

    cbz w20, adt1r_r_slot
    cmp w20, #1
    b.eq adt1r_r_chev
    cmp w20, #2
    b.eq adt1r_r_chev
    cmp w20, #3
    b.eq adt1r_r_theme
    cmp w20, #4
    b.eq adt1r_r_tries
    ldr w10, [sp, #0x3C]
    adr x0, as_esc
    sub w1, w22, #104
    mov w2, w10
    mov w3, #{FN_MONO_22B}
    movz w4, #0x6E86
    movk w4, #0xFF60, lsl #16
    bl amb_draw_text_right
    b adt1r_sep

adt1r_r_slot:
    bl amb_is_slot_b
    cbnz w0, adt1r_p_ba
    adr x0, as_pill_ab
    b adt1r_draw_pill
adt1r_p_ba:
    adr x0, as_pill_ba
    b adt1r_draw_pill

adt1r_r_theme:
    adr x0, as_pill_amb
    b adt1r_draw_pill

adt1r_r_tries:
    bl amb_get_tries
    add w8, w0, #0x30
    strb w8, [sp, #0x48]
    mov w8, #0x2F
    strb w8, [sp, #0x49]
    mov w8, #0x37
    strb w8, [sp, #0x4A]
    strb wzr, [sp, #0x4B]
    add x0, sp, #0x48

adt1r_draw_pill:
    str x0, [sp, #0x40]
    mov w1, #{FN_PILL_23B}
    bl amb_measure_text
    add w14, w0, #42
    sub w15, w22, #98
    sub w16, w15, w14
    str w14, [sp, #0x50]
    str w16, [sp, #0x54]
    ldr w10, [sp, #0x3C]
    mov w0, w16
    sub w1, w10, #24
    mov w2, w14
    mov w3, #48
    mov w4, #24
    movz w5, #0x2132
    movk w5, #0xFF18, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    ldr w14, [sp, #0x50]
    ldr w16, [sp, #0x54]
    ldr w10, [sp, #0x3C]
    mov w0, w16
    sub w1, w10, #24
    mov w2, w14
    mov w3, #48
    mov w4, #24
    movz w5, #0x3A56
    movk w5, #0xFF2C, lsl #16
    mov w6, #255
    mov w7, #1
    bl amb_stroke_rrect_a
    ldr x0, [sp, #0x40]
    ldr w14, [sp, #0x50]
    ldr w16, [sp, #0x54]
    ldr w10, [sp, #0x3C]
    add w1, w16, w14, lsr #1
    mov w2, w10
    mov w3, #{FN_PILL_23B}
    movz w4, #0xC2DE
    movk w4, #0xFFB0, lsl #16
    bl amb_draw_text_center
    b adt1r_sep

adt1r_r_chev:
    ldr w10, [sp, #0x3C]
    sub w0, w22, #108
    mov w1, w10
    mov w2, #13
    cmp w20, w28
    b.eq adt1r_ch_s
    movz w3, #0x7C98
    movk w3, #0xFF6C, lsl #16
    b adt1r_ch_g
adt1r_ch_s:
    movz w3, #0xFFFF
    movk w3, #0xFFFF, lsl #16
adt1r_ch_g:
    bl amb_draw_chevron

adt1r_sep:
    cmp w20, #5
    b.ge adt1r_commit
    cmp w20, w28
    b.eq adt1r_commit
    add w8, w20, #1
    cmp w8, w28
    b.eq adt1r_commit
    ldr w9, [sp, #0x38]
    mov w0, #256
    add w1, w9, #204
    sub w2, w22, #348
    mov w3, #2
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    bl amb_fill_rect

adt1r_commit:
    cbz w26, adt1r_ret
    bl amb_rowbuf_commit
adt1r_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// amb_draw_cfg_row(w0=global_row_0_7, w1=sel_idx, w2=policy_flags, w3=clear_bg)
amb_draw_cfg_row:
    stp x29, x30, [sp, #-0x70]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w28, w1                        // sel_idx
    mov w27, w2                        // policy_flags
    str w3, [sp, #0x48]                // clear_bg

    cbnz w0, adcr_switch

    // ---- Global row 0: Card 0 Back bar ----
    cbz w3, adcr_bk_body
    mov w0, #66
    mov w1, #332
    sub w2, w22, #132
    mov w3, #92
    bl amb_rowbuf_begin
    mov w0, #66
    mov w1, #332
    sub w2, w22, #132
    mov w3, #92
    movz w4, #0x141F
    movk w4, #0xFF0F, lsl #16
    bl amb_fill_rect

adcr_bk_body:
    cbnz w28, adcr_bk_unsel
    mov w0, #66
    mov w1, #332
    sub w2, w22, #132
    mov w3, #92
    mov w4, #24
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    mov w0, #66
    mov w1, #332
    sub w2, w22, #132
    mov w3, #92
    mov w4, #24
    movz w5, #0xA6FF
    movk w5, #0xFF60, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a
    mov w0, #90
    mov w1, #344
    mov w2, #68
    mov w3, #68
    mov w4, #20
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #48
    bl amb_fill_rrect_a
    mov w0, #90
    mov w1, #344
    mov w2, #68
    mov w3, #68
    mov w4, #20
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #102
    mov w7, #2
    bl amb_stroke_rrect_a
    b adcr_bk_ic
adcr_bk_unsel:
    mov w0, #90
    mov w1, #344
    mov w2, #68
    mov w3, #68
    mov w4, #20
    movz w5, #0x2030
    movk w5, #0xFF18, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
adcr_bk_ic:
    mov w0, #{SP_BACK_44}
    mov w1, #124
    mov w2, #378
    bl amb_blit_sprite
    adr x0, as_c_back
    mov w1, #182
    mov w2, #378
    mov w3, #{FN_CFG_34B}
    cbz w28, adcr_bk_ts
    movz w4, #0xEAF6
    movk w4, #0xFFE2, lsl #16
    b adcr_bk_tg
adcr_bk_ts:
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
adcr_bk_tg:
    bl amb_draw_text_vc
    adr x0, as_esc
    sub w1, w22, #94
    mov w2, #378
    mov w3, #{FN_MONO_22B}
    movz w4, #0x7C98
    movk w4, #0xFF6C, lsl #16
    bl amb_draw_text_right
    b adcr_commit

    // ---- Global row 1..7: switch idx = row - 1 (0..6) ----
adcr_switch:
    sub w20, w0, #1                    // idx = 0..6
    ldrh w13, [x19, #6]
    and w13, w13, #1                   // CAP_WRITE_GUARD
    cbnz w13, adcr_vis_ok
    cmp w20, #2
    b.eq adcr_ret
    cmp w20, #3
    b.eq adcr_ret
adcr_vis_ok:
    cmp w20, #4
    b.ge adcr_g2_y
    mov w8, #146
    mul w9, w20, w8
    add w9, w9, #530
    mov w11, #0                        // grp_first
    mov w8, #3
    mov w12, #1
    cmp w13, #0
    csel w26, w8, w12, ne              // grp_last (3 w/ guard, 1 w/o guard)
    b adcr_y_ok
adcr_g2_y:
    sub w8, w20, #4
    mov w10, #146
    mul w9, w8, w10
    mov w11, #1214
    mov w12, #922
    cmp w13, #0
    csel w11, w11, w12, ne
    add w9, w9, w11
    mov w11, #4                        // grp_first
    mov w26, #6                        // grp_last
adcr_y_ok:
    add w10, w9, #73                   // cy = ry0 + 73
    cmp w0, w28
    cset w25, eq                       // is_sel
    str w9, [sp, #0x38]
    str w10, [sp, #0x3C]
    str w11, [sp, #0x4C]               // grp_first

    ldr w8, [sp, #0x48]
    cbz w8, adcr_sw_body
    cmp w20, w26
    mov w8, #148
    mov w12, #146
    csel w12, w8, w12, lt              // dirty_h
    str w12, [sp, #0x50]
    mov w0, #66
    mov w1, w9
    sub w2, w22, #132
    mov w3, w12
    bl amb_rowbuf_begin
    ldr w9, [sp, #0x38]
    ldr w12, [sp, #0x50]
    mov w0, #66
    mov w1, w9
    sub w2, w22, #132
    mov w3, w12
    movz w4, #0x141F
    movk w4, #0xFF0F, lsl #16
    bl amb_fill_rect

    // Restore group-internal top separator at y=ry0 if idx > grp_first and (row-1)!=sel and row!=sel
    ldr w11, [sp, #0x4C]
    cmp w20, w11
    b.le adcr_sw_body
    cbnz w25, adcr_sw_body
    cmp w20, w28                       // previous row's global_sel == idx == w20!
    b.eq adcr_sw_body
    ldr w9, [sp, #0x38]
    mov w0, #192
    mov w1, w9
    sub w2, w22, #278
    mov w3, #2
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    bl amb_fill_rect

adcr_sw_body:
    ldr w9, [sp, #0x38]
    ldr w10, [sp, #0x3C]
    cbz w25, adcr_sw_unsel
    mov w0, #66
    add w1, w9, #6
    sub w2, w22, #132
    mov w3, #134
    mov w4, #24
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    ldr w9, [sp, #0x38]
    mov w0, #66
    add w1, w9, #6
    sub w2, w22, #132
    mov w3, #134
    mov w4, #24
    movz w5, #0xA6FF
    movk w5, #0xFF60, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a
    ldr w10, [sp, #0x3C]
    mov w0, #90
    sub w1, w10, #39
    mov w2, #78
    mov w3, #78
    mov w4, #20
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #48
    bl amb_fill_rrect_a
    ldr w10, [sp, #0x3C]
    mov w0, #90
    sub w1, w10, #39
    mov w2, #78
    mov w3, #78
    mov w4, #20
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #102
    mov w7, #2
    bl amb_stroke_rrect_a
    b adcr_sw_icon

adcr_sw_unsel:
    mov w0, #90
    sub w1, w10, #39
    mov w2, #78
    mov w3, #78
    mov w4, #20
    movz w5, #0x2030
    movk w5, #0xFF18, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a

adcr_sw_icon:
    adr x8, amb_cfg_items
    add x8, x8, w20, uxtw #4
    ldr w0, [x8, #0]
    cmp w20, #5
    b.ne adcr_ic_go
    cbz w25, adcr_ic_go
    mov w0, #{SP_LOGO_44_WHITE}
adcr_ic_go:
    ldr w10, [sp, #0x3C]
    mov w1, #129
    mov w2, w10
    bl amb_blit_sprite

    cmp w20, #0
    b.eq adcr_l0
    cmp w20, #1
    b.eq adcr_l1
    cmp w20, #2
    b.eq adcr_l2
    cmp w20, #3
    b.eq adcr_l3
    cmp w20, #4
    b.eq adcr_l4
    cmp w20, #5
    b.eq adcr_l5
    adr x0, as_c6
    adr x1, as_cd6
    b adcr_l_go
adcr_l0:
    adr x0, as_c0
    adr x1, as_cd0
    b adcr_l_go
adcr_l1:
    adr x0, as_c1
    adr x1, as_cd1
    b adcr_l_go
adcr_l2:
    adr x0, as_c2
    adr x1, as_cd2
    b adcr_l_go
adcr_l3:
    adr x0, as_c3
    adr x1, as_cd3
    b adcr_l_go
adcr_l4:
    adr x0, as_c4
    adr x1, as_cd4
    b adcr_l_go
adcr_l5:
    adr x0, as_c5
    adr x1, as_cd5
adcr_l_go:
    str x1, [sp, #0x40]
    ldr w10, [sp, #0x3C]
    mov w1, #192
    sub w2, w10, #21
    mov w3, #{FN_CFG_34B}
    cbnz w25, adcr_tt_s
    movz w4, #0xF2FC
    movk w4, #0xFFEE, lsl #16
    b adcr_tt_g
adcr_tt_s:
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
adcr_tt_g:
    bl amb_draw_text_vc

    ldr x0, [sp, #0x40]
    ldr w10, [sp, #0x3C]
    mov w1, #192
    add w2, w10, #22
    mov w3, #{FN_DESC_22}
    cbnz w25, adcr_td_s
    movz w4, #0x9AB4
    movk w4, #0xFF8A, lsl #16
    b adcr_td_g
adcr_td_s:
    movz w4, #0xE8FF
    movk w4, #0xFFD6, lsl #16
adcr_td_g:
    bl amb_draw_text_vc

    adr x8, amb_cfg_items
    add x8, x8, w20, uxtw #4
    ldr w9, [x8, #4]
    lsr w2, w27, w9
    and w2, w2, #1
    ldr w10, [sp, #0x3C]
    sub w0, w22, #90
    mov w1, w10
    mov w3, w25
    bl amb_draw_ios_switch

    // Group-internal bottom hairline separator
    cmp w20, w26
    b.ge adcr_commit
    cbnz w25, adcr_commit
    add w8, w20, #2
    cmp w8, w28
    b.eq adcr_commit
    ldr w9, [sp, #0x38]
    mov w0, #192
    add w1, w9, #146
    sub w2, w22, #278
    mov w3, #2
    movz w4, #0x2434
    movk w4, #0xFF1C, lsl #16
    bl amb_fill_rect

adcr_commit:
    ldr w8, [sp, #0x48]
    cbz w8, adcr_ret
    bl amb_rowbuf_commit
adcr_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x70
    ret

// amb_draw_slot_modal_btns(w0=dlg_choice, w1=clear_bg)
amb_draw_slot_modal_btns:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]

    mov w28, w0                        // dlg_choice (0=Cancel, 1=Confirm)
    mov w27, w1                        // clear_bg
    lsr w25, w22, #1                   // cx = W / 2
    sub w26, w25, #376                 // mx0

    // ---- Button 0: Cancel [mx0+52, 1216, 648, 92] ----
    cbz w27, adsmb_b0
    add w0, w26, #52
    mov w1, #1216
    mov w2, #648
    mov w3, #92
    bl amb_rowbuf_begin
    add w0, w26, #52
    mov w1, #1216
    mov w2, #648
    mov w3, #92
    mov w4, #824                       // dialog grad_y0
    mov w5, #740                       // dialog grad_h
    movz w6, #0x2134
    movk w6, #0xFF18, lsl #16
    movz w7, #0x131E
    movk w7, #0xFF0E, lsl #16
    bl amb_restore_vgrad_band
adsmb_b0:
    cbnz w28, adsmb_b0_off
    add w0, w26, #52
    mov w1, #1216
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    add w0, w26, #52
    mov w1, #1216
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0xC0FF
    movk w5, #0xFF84, lsl #16
    mov w6, #170
    mov w7, #2
    bl amb_stroke_rrect_a
    adr x0, as_mod_cancel
    mov w1, w25
    mov w2, #1262
    mov w3, #{FN_CFG_34B}
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center
    b adsmb_b0_done
adsmb_b0_off:
    add w0, w26, #52
    mov w1, #1216
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #14
    bl amb_fill_rrect_a
    add w0, w26, #52
    mov w1, #1216
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0xB8F0
    movk w5, #0xFF94, lsl #16
    mov w6, #90
    mov w7, #2
    bl amb_stroke_rrect_a
    adr x0, as_mod_cancel
    mov w1, w25
    mov w2, #1262
    mov w3, #{FN_CFG_34B}
    movz w4, #0xDCE8
    movk w4, #0xFFC8, lsl #16
    bl amb_draw_text_center
adsmb_b0_done:
    cbz w27, adsmb_b1
    bl amb_rowbuf_commit

    // ---- Button 1: Confirm Switch [mx0+52, 1330, 648, 92] ----
    add w0, w26, #52
    mov w1, #1330
    mov w2, #648
    mov w3, #92
    bl amb_rowbuf_begin
    add w0, w26, #52
    mov w1, #1330
    mov w2, #648
    mov w3, #92
    mov w4, #824
    mov w5, #740
    movz w6, #0x2134
    movk w6, #0xFF18, lsl #16
    movz w7, #0x131E
    movk w7, #0xFF0E, lsl #16
    bl amb_restore_vgrad_band
adsmb_b1:
    cbz w28, adsmb_b1_off
    add w0, w26, #52
    mov w1, #1330
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0x9C26
    movk w5, #0xFFEE, lsl #16
    movz w6, #0x6212
    movk w6, #0xFFB0, lsl #16
    bl amb_grad_rrect_h
    add w0, w26, #52
    mov w1, #1330
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0xDA86
    movk w5, #0xFFFF, lsl #16
    mov w6, #180
    mov w7, #2
    bl amb_stroke_rrect_a
    adr x0, as_mod_ok
    mov w1, w25
    mov w2, #1376
    mov w3, #{FN_CFG_34B}
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center
    b adsmb_b1_done
adsmb_b1_off:
    add w0, w26, #52
    mov w1, #1330
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #14
    bl amb_fill_rrect_a
    add w0, w26, #52
    mov w1, #1330
    mov w2, #648
    mov w3, #92
    mov w4, #26
    movz w5, #0xBA4E
    movk w5, #0xFFF6, lsl #16
    mov w6, #115
    mov w7, #2
    bl amb_stroke_rrect_a
    adr x0, as_mod_ok
    mov w1, w25
    mov w2, #1376
    mov w3, #{FN_CFG_34B}
    movz w4, #0xCE70
    movk w4, #0xFFFC, lsl #16
    bl amb_draw_text_center
adsmb_b1_done:
    cbz w27, adsmb_ret
    bl amb_rowbuf_commit
adsmb_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// amb_draw_action_modal_btns(w0=dlg_choice, w1=clear_bg)
amb_draw_action_modal_btns:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]

    mov w28, w0
    mov w27, w1
    lsr w25, w22, #1
    sub w26, w25, #376

    // ---- Button 0: Cancel [mx0+52, 920+174=1094, 648, 92] ----
    cbz w27, adamb_b0
    add w0, w26, #52
    mov w1, #1094
    mov w2, #648
    mov w3, #92
    bl amb_rowbuf_begin
    add w0, w26, #52
    mov w1, #1094
    mov w2, #648
    mov w3, #92
    mov w4, #920
    mov w5, #520
    movz w6, #0x2134
    movk w6, #0xFF18, lsl #16
    movz w7, #0x131E
    movk w7, #0xFF0E, lsl #16
    bl amb_restore_vgrad_band
adamb_b0:
    add w0, w26, #52
    mov w1, #1094
    mov w2, #648
    mov w3, #92
    mov w4, #26
    cbnz w28, adamb_b0_off
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    b adamb_b0_t
adamb_b0_off:
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #16
    bl amb_fill_rrect_a
adamb_b0_t:
    adr x0, as_mod_cancel
    mov w1, w25
    mov w2, #1140
    mov w3, #{FN_CFG_34B}
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center
    cbz w27, adamb_b1
    bl amb_rowbuf_commit

    // ---- Button 1: Confirm [mx0+52, 920+288=1208, 648, 92] ----
    add w0, w26, #52
    mov w1, #1208
    mov w2, #648
    mov w3, #92
    bl amb_rowbuf_begin
    add w0, w26, #52
    mov w1, #1208
    mov w2, #648
    mov w3, #92
    mov w4, #920
    mov w5, #520
    movz w6, #0x2134
    movk w6, #0xFF18, lsl #16
    movz w7, #0x131E
    movk w7, #0xFF0E, lsl #16
    bl amb_restore_vgrad_band
adamb_b1:
    add w0, w26, #52
    mov w1, #1208
    mov w2, #648
    mov w3, #92
    mov w4, #26
    cbz w28, adamb_b1_off
    movz w5, #0x72FF
    movk w5, #0xFF22, lsl #16
    movz w6, #0x4AC6
    movk w6, #0xFF14, lsl #16
    bl amb_grad_rrect_h
    b adamb_b1_t
adamb_b1_off:
    movz w5, #0xFFFF
    movk w5, #0xFFFF, lsl #16
    mov w6, #16
    bl amb_fill_rrect_a
adamb_b1_t:
    adr x0, as_mod_ok_act
    mov w1, w25
    mov w2, #1254
    mov w3, #{FN_CFG_34B}
    movz w4, #0xFFFF
    movk w4, #0xFFFF, lsl #16
    bl amb_draw_text_center
    cbz w27, adamb_ret
    bl amb_rowbuf_commit
adamb_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_redraw_dirty(w0=old_val, w1=mode)
// mode=0: same-page focus move (VOL+/VOL-); mode=1: Boot Config switch toggle.
// Zero full-screen clear, zero background redraw, 0-diff-pixel vs full draw.
// ============================================================================
amb_redraw_dirty:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]

    mov w25, w0                        // old_val
    mov w26, w1                        // mode

    // Classic ABL keeps its original full-screen path (0 byte regression)
    ldr w8, [x29, #0x28C]
    cbnz w8, ard_classic

    cmp w26, #1
    b.eq ard_cfg_toggle

    ldr w8, [x29, #0x288]              // page_id
    cbz w8, ard_main
    cmp w8, #1
    b.eq ard_tools
    cmp w8, #2
    b.eq ard_cfg
    cmp w8, #3
    b.eq ard_slot_mod
    cmp w8, #4
    b.eq ard_crash_det
    // Page 5: Action Confirm Modal
    ldr w0, [x29, #0x1E8]
    mov w1, #1
    bl amb_draw_action_modal_btns
    b ard_ret

ard_main:
    ldr w27, [x29, #0x1E0]             // new_sel
    cmp w22, w23
    b.gt ard_tablet
    // Portrait Main
    bl amb_is_crash
    mov w28, w0                        // is_crash
    cmp w25, w27
    b.eq ard_phone_dbg
    mov w0, w25
    mov w1, w27
    mov w2, w28
    mov w3, #1
    bl amb_draw_main_phone_row
    mov w0, w27
    mov w1, w27
    mov w2, w28
    mov w3, #1
    bl amb_draw_main_phone_row
ard_phone_dbg:
    cbnz w28, ard_ret                  // crash card replaces debug console
    bl amb_is_debug
    cbz w0, ard_ret
    mov w0, #52
    mov w1, #1646
    sub w2, w22, #52
    mov w3, #1
    bl amb_draw_debug_keys_header
    b ard_ret

ard_tablet:
    cmp w25, w27
    b.eq ard_tab_dbg
    mov w0, w25
    mov w1, w27
    mov w2, #1
    bl amb_draw_main_tablet_row
    mov w0, w27
    mov w1, w27
    mov w2, #1
    bl amb_draw_main_tablet_row
ard_tab_dbg:
    bl amb_is_debug
    cbz w0, ard_ret
    mov w0, #76
    mov w1, #742
    mov w2, #1064
    mov w3, #1
    bl amb_draw_debug_keys_header
    b ard_ret

ard_tools:
    ldr w27, [x29, #0x1E0]
    cmp w25, w27
    b.eq ard_ret
    mov w0, w25
    mov w1, w27
    mov w2, #1
    bl amb_draw_tools_row
    mov w0, w27
    mov w1, w27
    mov w2, #1
    bl amb_draw_tools_row
    b ard_ret

ard_cfg:
    ldr w27, [x29, #0x1E0]
    ldr w28, [x29, #0x88]
    cmp w25, w27
    b.eq ard_ret
    mov w0, w25
    mov w1, w27
    mov w2, w28
    mov w3, #1
    bl amb_draw_cfg_row
    mov w0, w27
    mov w1, w27
    mov w2, w28
    mov w3, #1
    bl amb_draw_cfg_row
    b ard_ret

ard_cfg_toggle:
    ldr w27, [x29, #0x1E0]
    ldr w28, [x29, #0x88]
    mov w0, w27
    mov w1, w27
    mov w2, w28
    mov w3, #1
    bl amb_draw_cfg_row
    b ard_ret

ard_slot_mod:
    ldr w0, [x29, #0x1E8]
    mov w1, #1
    bl amb_draw_slot_modal_btns
    b ard_ret

ard_crash_det:
    mov w0, #52
    mov w1, #964
    sub w2, w22, #52
    mov w3, #1
    bl amb_draw_debug_keys_header
    b ard_ret

ard_classic:
    ldr w8, [x29, #0x1E4]
    cmp w8, #2
    b.eq ard_cl_cfg
    cmp w8, #1
    b.eq ard_cl_dlg
    // Classic carousel move: partial banner + key counters (no full-screen clear!)
    bl draw_mode_banner
    bl draw_key_counters
    b ard_ret
ard_cl_dlg:
    bl draw_key_counters
    bl draw_dialog
    b ard_ret
ard_cl_cfg:
    cbnz w26, ard_cl_cfg_tog
    mov w0, w25
    bl draw_boot_config_row
    ldr w0, [x29, #0x1E8]
    bl draw_boot_config_row
    bl draw_key_counters
    b ard_ret
ard_cl_cfg_tog:
    ldr w0, [x29, #0x1E8]
    bl draw_boot_config_row
    bl classic_refresh_key_counters

ard_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret
"""
