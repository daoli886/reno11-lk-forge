#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_ambient_parts/event_loop.py -- Unified Ambient+Classic dispatcher, key FSM, and storage helpers."""
from __future__ import annotations

from core.brand_bitmaps import (
    LOCKUP_H,
    LOCKUP_SHIFT_LEFT,
    LOCKUP_W,
    LOCK_H,
    LOCK_W,
)
from core.fbui_ambient_parts.assets import (
    AMBIENT_ASSET_MAGIC,
    AMBIENT_ASSET_MAX_LEN,
    AMBIENT_ASSET_OFF,
    AMBIENT_ASSET_VERSION,
)
from core.fbui_pro_parts.symbols import (
    API_BIO_CLOSE,
    API_BIO_OPEN,
    API_BIO_READ,
    API_BIO_WRITE,
    API_CUR_TIME,
    API_FBBASE_PTR,
    API_GD_PTR,
    API_INFO,
    API_KEY_PRESSED,
    API_MEMALIGN,
    API_MTK_HALT,
    API_PWR_SEQ_PTR,
    API_SET_NONRST2,
    API_UI_STATE,
    mov64,
)
from core.layout import mov_asm as _mov_asm
from core.policy import POLICY_DEFAULT_OFF


def emit_ambient_event_loop(
    *,
    interactive_ms: int = 15000,
    hard_cap_ms: int = 32000,
    initial_page: int = 0,
    initial_sel: int = 0,
    memalign_va: int = 0,
    asset_off: int = AMBIENT_ASSET_OFF,
    policy_off: int = POLICY_DEFAULT_OFF,
    vol_up: int = 1,
    vol_down: int = 6,
    stride_align: int = 32,
    early_hold_ms: int = 0,
) -> str:
    """Emit unified entry dispatcher, AMBA fail-closed guard, Ambient+Classic key loops, and early events."""
    inter_lo = interactive_ms & 0xFFFF
    inter_hi = (interactive_ms >> 16) & 0xFFFF
    hard_lo = hard_cap_ms & 0xFFFF
    hard_hi = (hard_cap_ms >> 16) & 0xFFFF
    init_page = initial_page & 0x7
    init_sel = initial_sel & 0x7

    if stride_align == 1:
        stride_code = "    lsl x24, x22, #2                   // x24 = width * 4 bytes (no row alignment)"
    else:
        stride_code = (
            "    add w8, w22, #31\n"
            "    and w8, w8, #0xFFFFFFE0\n"
            "    lsl x24, x8, #2                    // stride_bytes"
        )

    if early_hold_ms > 0:
        hold_code = f"""
    // Hold the first screen for {early_hold_ms} ms (same as the Classic build).
    movz w26, #{early_hold_ms & 0xFFFF}
    movk w26, #{early_hold_ms >> 16}, lsl #16
    ldr x9, [x19, #{API_CUR_TIME}]
    cbz x9, aeei_hold_done
    blr x9
    mov w27, w0
aeei_hold_lp:
    ldr x9, [x19, #{API_CUR_TIME}]
    cbz x9, aeei_hold_done
    blr x9
    sub w8, w0, w27
    cmp w8, w26
    b.lo aeei_hold_lp
aeei_hold_done:
"""
    else:
        hold_code = ""
    return f"""
    sub sp, sp, #0x340
    stp x29, x30, [sp]
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]

    mov x19, x2                        // x19 = L1 API table
    mov x28, x4                        // x28 = event arg / boot_mode
    cmp w3, #2                         // EVT_FASTBOOT_LOGO
    b.eq evt_fb_logo
    cmp w3, #5                         // EVT_FASTBOOT_BOOT
    b.eq evt_fastboot_boot
    cmp w3, #6                         // EVT_ISSUE_TICKET
    b.eq evt_issue_ticket

    // Validate display geometry via L1 API
    ldr x8, [x19, #{API_GD_PTR}]
    cbz x8, err_nogd
    ldr x20, [x8]
    cbz x20, err_nogd
    ldr x8, [x19, #{API_FBBASE_PTR}]
    cbz x8, err_nogd
    ldr x21, [x8]
    cbz x21, err_nogd

    ldr w8, [x20, #0x10]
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

{stride_code}

    cmp w3, #1                         // EVT_EARLY_INIT
    b.eq evt_early_init
    cmp w3, #4                         // EVT_BOOT_BANNER
    b.eq evt_boot_banner

    // Initialize stack state
    mov w8, #{init_sel}
    str w8, [sp, #0x1E0]               // sel
    str wzr, [sp, #0x1E4]              // in_dialog (classic)
    str wzr, [sp, #0x1E8]              // dlg_choice (0=Cancel in Ambient; 1=NO in Classic)
    str wzr, [sp, #0x200]              // policy_valid
    str wzr, [sp, #0x204]              // misc_valid
    str xzr, [sp, #0x280]              // rw_arena
    mov w8, #{init_page}
    str w8, [sp, #0x288]               // page_id
    str wzr, [sp, #0x28C]              // active_theme (0=Ambient, 1=Classic)
    str wzr, [sp, #0x2A4]              // prev_page
    str wzr, [sp, #0x2A8]              // pending_action
    str wzr, [sp, #0x2B0]              // amba_ok
    str wzr, [sp, #0x2B4]              // dual_latched
    str xzr, [sp, #0x2B8]              // amba_ptr (external AMBA v2 payload in RAM)
    str xzr, [sp, #0x2C0]              // rowbuf_ptr (cached single-row offscreen backbuffer)
    str wzr, [sp, #0x2C8]              // rowbuf_cap (bytes)
    str wzr, [sp, #0x2CC]              // rowbuf_oom (1 if memalign failed)
    str wzr, [sp, #0x2F0]              // rb_active (0 = direct FB, 1 = redirected)
    str wzr, [sp, #0x2F4]              // old_sel / old_dlg_choice

    ldr x25, [x19, #{API_UI_STATE}]
    cbz x25, amb_manual_mode

    // Compute RW arena = slot_base + 0x200000
    ldr x8, [x25, #0x20]
    cbz x8, amb_res_norw
    movz x9, #0x20, lsl #16
    add x8, x8, x9
    str x8, [sp, #0x280]
amb_res_norw:
    ldr w8, [x25, #0x1C]
    cbnz w8, amb_resident_tick

    // ---- FIRST RESIDENT TICK ----
    mov w8, #1
    str w8, [x25, #0x1C]               // drawn = 1
    mov w9, #{init_sel}
    str w9, [x25, #0x04]               // sel
    str wzr, [x25, #0x08]              // in_dialog
    str wzr, [x25, #0x0C]              // dlg_choice
    ldr x9, [x19, #{API_PWR_SEQ_PTR}]
    mov w10, #0
    cbz x9, amb_res_nopwr
    ldr w10, [x9]
amb_res_nopwr:
    str w10, [x25, #0x10]
    str wzr, [x25, #0x14]
    str wzr, [x25, #0x18]

    ldr x9, [sp, #0x280]
    cbz x9, amb_res_meta
    stp xzr, xzr, [x9, #0x140]
    stp xzr, xzr, [x9, #0x150]
    stp xzr, xzr, [x9, #0x160]
    stp xzr, xzr, [x9, #0x170]
    stp xzr, xzr, [x9, #0x180]
amb_res_meta:
    bl load_flash_meta
    bl cache_save_meta
    bl amb_select_theme
    bl amb_save_ui_state
    bl amb_draw_active_ui
    bl flush_screen
    b finish_clean

amb_resident_tick:
    bl amb_load_ui_state
    bl cache_restore_meta

    // Poll Vol-Up and Vol-Down
    ldr x9, [x19, #{API_KEY_PRESSED}]
    cbz x9, amb_res_pwr
    mov w0, #{vol_up}
    blr x9
    and w26, w0, #1                    // cur_vup
    ldr x9, [x19, #{API_KEY_PRESSED}]
    mov w0, #{vol_down}
    blr x9
    and w27, w0, #1                    // cur_vdn

    ldr w8, [sp, #0x1F0]               // prev_vup
    ldr w9, [sp, #0x1F4]               // prev_vdn
    str w26, [sp, #0x1F0]
    str w27, [sp, #0x1F4]
    str w26, [x25, #0x14]
    str w27, [x25, #0x18]

    // Check simultaneous VOL+ & VOL- hardware force-back
    and w10, w26, w27
    cbnz w10, amb_res_dual
    orr w10, w26, w27
    cbnz w10, amb_res_single
    str wzr, [sp, #0x2B4]              // release dual latch when both up
    b amb_res_pwr

amb_res_dual:
    ldr w10, [sp, #0x2B4]
    cbnz w10, amb_res_save_ret
    mov w10, #1
    str w10, [sp, #0x2B4]
    bl amb_handle_dual_key
    mov w26, w0
    cbz w26, amb_res_save_ret
    bl amb_save_ui_state
    cmp w26, #3
    b.eq amb_res_dual_flush
    bl amb_draw_active_ui
amb_res_dual_flush:
    bl flush_screen
    b finish_clean

amb_res_single:
    ldr w10, [sp, #0x2B4]
    cbnz w10, amb_res_save_ret         // ignore release after dual combo
    // Vol-Up rising edge?
    cbz w26, amb_res_chk_vdn
    cbnz w8, amb_res_chk_vdn
    bl amb_capture_old_focus
    bl amb_inc_vup
    bl amb_handle_vup
    bl amb_save_ui_state
    ldr w0, [sp, #0x2F4]
    mov w1, #0
    bl amb_redraw_dirty
    bl flush_screen
    b finish_clean

amb_res_chk_vdn:
    cbz w27, amb_res_pwr
    cbnz w9, amb_res_pwr
    bl amb_capture_old_focus
    bl amb_inc_vdn
    bl amb_handle_vdn
    bl amb_save_ui_state
    ldr w0, [sp, #0x2F4]
    mov w1, #0
    bl amb_redraw_dirty
    bl flush_screen
    b finish_clean

amb_res_pwr:
    ldr x8, [x19, #{API_PWR_SEQ_PTR}]
    cbz x8, amb_res_save_ret
    ldr w9, [x8]
    ldr w10, [sp, #0x1EC]
    cmp w9, w10
    b.eq amb_res_save_ret
    str w9, [sp, #0x1EC]
    str w9, [x25, #0x10]
    bl amb_inc_pwr
    bl amb_handle_power
    mov w26, w0                        // preserve redraw code (0=none, 1=full, 2=dirty row, 3=already partial)
    bl amb_save_ui_state
    cbz w26, finish_clean
    cmp w26, #2
    b.eq amb_res_pwr_dirty
    cmp w26, #3
    b.eq amb_res_pwr_flush
    bl amb_draw_active_ui
amb_res_pwr_flush:
    bl flush_screen
    b finish_clean
amb_res_pwr_dirty:
    ldr w0, [sp, #0x1E0]
    mov w1, #1
    bl amb_redraw_dirty
    bl flush_screen
    b finish_clean

amb_res_save_ret:
    bl amb_save_ui_state
    b finish_clean

// ============================================================================
// MANUAL MODE (non-resident test / oem stg1 interactive loop)
// ============================================================================
amb_manual_mode:
    ldr x8, [x19, #{API_PWR_SEQ_PTR}]
    cbz x8, amm_nopwr
    ldr w9, [x8]
    str w9, [sp, #0x1EC]
    b amm_pwr_ok
amm_nopwr:
    str wzr, [sp, #0x1EC]
amm_pwr_ok:
    str wzr, [sp, #0x1F0]
    str wzr, [sp, #0x1F4]

    bl load_flash_meta
    bl amb_select_theme
    bl amb_draw_active_ui
    bl flush_screen

    movz w25, #{inter_lo}
    movk w25, #{inter_hi}, lsl #16
    cbz w25, amb_finish_drawn

    ldr x9, [x19, #{API_CUR_TIME}]
    cbz x9, amb_finish_drawn
    blr x9
    str w0, [sp, #0x1F8]               // t_start
    str w0, [sp, #0x1FC]               // t_last_act

amm_loop:
    ldr x9, [x19, #{API_CUR_TIME}]
    blr x9
    mov w28, w0                        // now
    ldr w8, [sp, #0x1FC]
    sub w8, w28, w8
    cmp w8, w25
    b.hs amb_finish_drawn
    ldr w8, [sp, #0x1F8]
    sub w8, w28, w8
    movz w9, #{hard_lo}
    movk w9, #{hard_hi}, lsl #16
    cmp w8, w9
    b.hs amb_finish_drawn

    ldr x9, [x19, #{API_KEY_PRESSED}]
    cbz x9, amm_pwr
    mov w0, #{vol_up}
    blr x9
    and w26, w0, #1                    // cur_vup
    ldr x9, [x19, #{API_KEY_PRESSED}]
    mov w0, #{vol_down}
    blr x9
    and w27, w0, #1                    // cur_vdn

    ldr w8, [sp, #0x1F0]
    ldr w9, [sp, #0x1F4]
    str w26, [sp, #0x1F0]
    str w27, [sp, #0x1F4]

    and w10, w26, w27
    cbnz w10, amm_dual
    orr w10, w26, w27
    cbnz w10, amm_single
    str wzr, [sp, #0x2B4]
    b amm_pwr

amm_dual:
    ldr w10, [sp, #0x2B4]
    cbnz w10, amm_delay
    mov w10, #1
    str w10, [sp, #0x2B4]
    str w28, [sp, #0x1FC]
    bl amb_handle_dual_key
    cbz w0, amm_delay
    cmp w0, #3
    b.eq amm_dual_flush
    bl amb_draw_active_ui
amm_dual_flush:
    bl flush_screen
    b amm_loop

amm_single:
    ldr w10, [sp, #0x2B4]
    cbnz w10, amm_delay
    cbz w26, amm_chk_vdn
    cbnz w8, amm_chk_vdn
    str w28, [sp, #0x1FC]
    bl amb_capture_old_focus
    bl amb_inc_vup
    bl amb_handle_vup
    ldr w0, [sp, #0x2F4]
    mov w1, #0
    bl amb_redraw_dirty
    bl flush_screen
    b amm_loop

amm_chk_vdn:
    cbz w27, amm_pwr
    cbnz w9, amm_pwr
    str w28, [sp, #0x1FC]
    bl amb_capture_old_focus
    bl amb_inc_vdn
    bl amb_handle_vdn
    ldr w0, [sp, #0x2F4]
    mov w1, #0
    bl amb_redraw_dirty
    bl flush_screen
    b amm_loop

amm_pwr:
    ldr x8, [x19, #{API_PWR_SEQ_PTR}]
    cbz x8, amm_delay
    ldr w9, [x8]
    ldr w10, [sp, #0x1EC]
    cmp w9, w10
    b.eq amm_delay
    str w9, [sp, #0x1EC]
    str w28, [sp, #0x1FC]
    bl amb_inc_pwr
    bl amb_handle_power
    cbz w0, amb_finish_drawn
    cmp w0, #2
    b.eq amm_pwr_dirty
    cmp w0, #3
    b.eq amm_pwr_flush
    bl amb_draw_active_ui
amm_pwr_flush:
    bl flush_screen
    b amm_loop
amm_pwr_dirty:
    ldr w0, [sp, #0x1E0]
    mov w1, #1
    bl amb_redraw_dirty
    bl flush_screen
    b amm_loop

amm_delay:
    movz w8, #1, lsl #16
amm_dly_lp:
    subs w8, w8, #1
    b.ne amm_dly_lp
    b amm_loop

amb_finish_drawn:
    ldr w8, [sp, #0x28C]
    cbnz w8, finish_drawn              // Classic ABL logs FBUI:PRO_DONE
    adr x0, s_amb_drawn
    ldr x9, [x19, #{API_INFO}]
    cbz x9, finish_clean
    blr x9
    b finish_clean

// ============================================================================
// amb_verify_asset_pack() -> w0 = 1 if external AMBA v2 @ work_slot:0x720000
// loads, passes magic/version/len/IEEE CRC32, and stores payload ptr in [x25+#0x2B8].
// Caller: x25 = main stack frame pointer (x29 of entry).
// ============================================================================
amb_verify_asset_pack:
    stp x29, x30, [sp, #-0x50]!
    stp x21, x22, [sp, #0x10]
    stp x23, x24, [sp, #0x20]
    // [sp, #0x30..#0x3F] = 16 B AMBA header scratch
    // Already cached in RAM?
    ldr x8, [x25, #0x2B8]
    cbz x8, avap_load
    ldr w9, [x25, #0x2B0]
    cbnz w9, avap_cached_ok
avap_load:
    // Open work_slot via bio_open
    ldr x9, [x19, #{API_BIO_OPEN}]
    cbz x9, avap_bad
    adr x0, s_lkb
    blr x9
    cbz x0, avap_bad
    mov x21, x0                        // x21 = bio handle

    // Read 16 B AMBA header at parameterized offset asset_off
    ldr x9, [x19, #{API_BIO_READ}]
    cbz x9, avap_close_bad
    mov x0, x21
    add x1, sp, #0x30
    {mov64('x2', asset_off)}
    mov x3, #16
    blr x9
    cmp x0, #16
    b.ne avap_close_bad

    // Check magic == "AMBA" (0x41424D41)
    ldr w8, [sp, #0x30]
    movz w9, #{AMBIENT_ASSET_MAGIC & 0xFFFF}
    movk w9, #{(AMBIENT_ASSET_MAGIC >> 16) & 0xFFFF}, lsl #16
    cmp w8, w9
    b.ne avap_close_bad

    // Check version == 2
    ldr w8, [sp, #0x34]
    cmp w8, #{AMBIENT_ASSET_VERSION}
    b.ne avap_close_bad

    // Check 64 <= payload_len <= AMBIENT_ASSET_MAX_LEN (0xC0000)
    ldr w22, [sp, #0x38]               // w22 = payload_len
    cmp w22, #64
    b.lo avap_close_bad
    movz w9, #{(AMBIENT_ASSET_MAX_LEN >> 16) & 0xFFFF}, lsl #16
    cmp w22, w9
    b.hi avap_close_bad

    // Resolve memalign: L1 API +0xC0 in resident mode; explicit syms.memalign in manual slotrun
    ldr x8, [x19, #{API_UI_STATE}]
    cbz x8, avap_sym_memalign
    ldr x9, [x19, #{API_MEMALIGN}]
    cbnz x9, avap_do_alloc
avap_sym_memalign:
    {mov64('x9', memalign_va)}
    cbz x9, avap_close_bad
avap_do_alloc:
    mov x0, #64
    mov w1, w22
    blr x9
    cbz x0, avap_close_bad
    mov x23, x0                        // x23 = RAM payload buffer

    // Read payload_len bytes from asset_off + 16
    ldr x9, [x19, #{API_BIO_READ}]
    mov x0, x21
    mov x1, x23
    {mov64('x2', asset_off + 16)}
    mov w3, w22
    blr x9
    mov x24, x0                        // bytes read

    // Close bio handle
    mov x0, x21
    ldr x9, [x19, #{API_BIO_CLOSE}]
    cbz x9, avap_after_close
    blr x9
avap_after_close:
    cmp x24, x22
    b.ne avap_bad

    // Verify IEEE CRC32 over payload
    mov x0, x23
    mov w1, w22
    bl crc32_ieee
    ldr w9, [sp, #0x3C]                // expected crc32
    cmp w0, w9
    b.ne avap_bad

    // Valid! Save RAM pointer in frame + RW arena cache
    str x23, [x25, #0x2B8]
    ldr x10, [x25, #0x280]
    cbz x10, avap_cached_ok
    str x23, [x10, #0x170]
avap_cached_ok:
    mov w0, #1
    ldp x23, x24, [sp, #0x20]
    ldp x21, x22, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

avap_close_bad:
    mov x0, x21
    ldr x9, [x19, #{API_BIO_CLOSE}]
    cbz x9, avap_bad
    blr x9
avap_bad:
    str xzr, [x25, #0x2B8]
    mov w0, #0
    ldp x23, x24, [sp, #0x20]
    ldp x21, x22, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_select_theme: sets [x29+#0x28C] = 0 (Ambient) or 1 (Classic ABL fallback)
// Fail-closed rule:
//   1) If POLICY valid && FLAG_UI_CLASSIC (bit10) == 1 -> Classic ABL
//   2) Else if AMBA CRC32 check fails -> Classic ABL + log FBUI:AMB_FALLBACK_CLASSIC
//   3) Else -> Ambient Deep Space Aurora
// ============================================================================
amb_select_theme:
    stp x29, x30, [sp, #-0x20]!
    str x25, [sp, #0x10]
    mov x25, x29

    bl amb_verify_asset_pack
    str w0, [x25, #0x2B0]              // amba_ok

    // Check POLICY.flags bit10 (FLAG_UI_CLASSIC)
    ldr w8, [x25, #0x200]
    cbz w8, ast_chk_amba
    ldr w8, [x25, #0x88]
    tbnz w8, #10, ast_use_classic

ast_chk_amba:
    // Small-screen safety gate: portrait requires W >= 720 && H >= 1280;
    // landscape requires W >= 1280 && H >= 720. Otherwise fail-closed to Classic ABL.
    cmp w22, w23
    b.ge ast_chk_land
    cmp w22, #720
    b.lo ast_fail_closed
    cmp w23, #1280
    b.lo ast_fail_closed
    b ast_chk_pack
ast_chk_land:
    cmp w22, #1280
    b.lo ast_fail_closed
    cmp w23, #720
    b.lo ast_fail_closed
ast_chk_pack:
    ldr w8, [x25, #0x2B0]
    cbnz w8, ast_use_ambient
ast_fail_closed:
    // Fail-closed: missing/corrupt AMBA pack or too-small display -> Classic ABL!
    adr x0, s_amb_fb_cl
    ldr x9, [x19, #{API_INFO}]
    cbz x9, ast_use_classic
    blr x9

ast_use_classic:
    mov w8, #1
    str w8, [x25, #0x28C]
    mov w8, #1
    str w8, [x25, #0x1E8]              // Classic default dialog choice = 1 (NO)
    b ast_ret

ast_use_ambient:
    str wzr, [x25, #0x28C]
    bl amb_alloc_rowbuf

ast_ret:
    ldr x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

// ============================================================================
// amb_alloc_rowbuf: allocates a single reusable offscreen row backbuffer once
// via memalign(64, size) so dirty-row partial redraws compose offscreen without
// scanout flicker. If memalign returns NULL (OOM), leaves rowbuf_ptr=0 so all
// dirty-row redraws degrade safely to direct framebuffer writes.
// Caller: x25 = main stack frame pointer (x29 of entry).
// ============================================================================
amb_alloc_rowbuf:
    stp x29, x30, [sp, #-0x30]!
    stp x21, x22, [sp, #0x10]
    str x23, [sp, #0x20]

    ldr x8, [x25, #0x2C0]
    cbnz x8, aarb_ret
    ldr w8, [x25, #0x2CC]
    cbnz w8, aarb_ret

    // Compute max single-row dirty rect bytes for active geometry
    cmp w22, w23
    b.gt aarb_land
    // Portrait: max row width = W - 132 (Boot Config), max dirty_h = 214 (Main)
    sub w8, w22, #132
    mov w9, #214
    b aarb_calc
aarb_land:
    // Landscape tablet: max row width = max(752, W - 1268), max dirty_h = 232
    sub w8, w22, #1268
    mov w10, #752
    cmp w8, w10
    csel w8, w10, w8, lt
    mov w9, #232
aarb_calc:
    lsl w8, w8, #2
    mul w21, w8, w9                    // w21 = ideal rowbuf bytes
    movz w10, #0x000A, lsl #16         // floor 640 KiB (0xA0000)
    cmp w21, w10
    csel w21, w10, w21, lo
    movz w10, #0x0018, lsl #16         // cap 1.5 MiB (0x180000)
    cmp w21, w10
    csel w21, w10, w21, hi

    // Resolve memalign: L1 API +0xC0 in resident mode; explicit syms.memalign in manual mode
    ldr x8, [x19, #{API_UI_STATE}]
    cbz x8, aarb_sym_ma
    ldr x23, [x19, #{API_MEMALIGN}]
    cbnz x23, aarb_try_full
aarb_sym_ma:
    {mov64('x23', memalign_va)}
    cbz x23, aarb_oom

aarb_try_full:
    mov x0, #64
    mov w1, w21
    blr x23
    cbnz x0, aarb_ok

    // Fallback: try smaller 640 KiB buffer if full-row allocation OOMed
    movz w22, #0x000A, lsl #16
    cmp w21, w22
    b.ls aarb_oom
    mov w21, w22
    mov x0, #64
    mov w1, w21
    blr x23
    cbz x0, aarb_oom

aarb_ok:
    str x0,  [x25, #0x2C0]             // rowbuf_ptr
    str w21, [x25, #0x2C8]             // rowbuf_cap
    str wzr, [x25, #0x2CC]             // rowbuf_oom = 0
    ldr x10, [x25, #0x280]
    cbz x10, aarb_ret
    str x0,  [x10, #0x178]
    str w21, [x10, #0x180]
    str wzr, [x10, #0x184]
    b aarb_ret

aarb_oom:
    mov w8, #1
    str xzr, [x25, #0x2C0]
    str wzr, [x25, #0x2C8]
    str w8,  [x25, #0x2CC]
    ldr x10, [x25, #0x280]
    cbz x10, aarb_ret
    str xzr, [x10, #0x178]
    str wzr, [x10, #0x180]
    str w8,  [x10, #0x184]

aarb_ret:
    ldr x23, [sp, #0x20]
    ldp x21, x22, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// amb_capture_old_focus: saves current sel (or dlg_choice/cfg_sel on modals/Classic Boot Config) to [x29, #0x2F4]
amb_capture_old_focus:
    ldr w8, [x29, #0x28C]
    cbnz w8, acof_classic
    ldr w8, [x29, #0x288]
    cmp w8, #3
    b.eq acof_dlg
    cmp w8, #5
    b.eq acof_dlg
    ldr w9, [x29, #0x1E0]
    str w9, [x29, #0x2F4]
    ret
acof_classic:
    ldr w8, [x29, #0x1E4]
    cbnz w8, acof_dlg
    ldr w9, [x29, #0x1E0]
    str w9, [x29, #0x2F4]
    ret
acof_dlg:
    ldr w9, [x29, #0x1E8]
    str w9, [x29, #0x2F4]
    ret

// amb_log_audit(w0=tag4cc, w1=arg0, w2=arg1):
// Appends a 16-byte audit record to RW arena (+0x200..+0x2FF, 16-entry ring)
// and increments audit_count at RW arena +0x188. Preserves x19..x29.
amb_log_audit:
    ldr x8, [x29, #0x280]
    cbz x8, ala_ret
    ldr w9, [x8, #0x188]               // old count
    and w10, w9, #15                   // slot = count & 15
    add w9, w9, #1
    str w9, [x8, #0x188]               // new monotonic seq
    add x11, x8, #0x200
    add x11, x11, w10, uxtw #4
    stp w9, w0, [x11, #0]              // seq, tag
    stp w1, w2, [x11, #8]              // arg0, arg1
ala_ret:
    ret

// ============================================================================
// amb_draw_active_ui: dispatches to Ambient renderer or Classic ABL renderer
// ============================================================================
amb_draw_active_ui:
    stp x29, x30, [sp, #-0x10]!
    ldr w8, [x29, #0x28C]
    cbnz w8, adau_classic
    bl amb_draw_current_page
    b adau_ret
adau_classic:
    bl draw_full_screen
    ldr w8, [x29, #0x1E4]
    cmp w8, #1
    b.ne adau_ret
    bl draw_dialog
adau_ret:
    ldp x29, x30, [sp], #0x10
    ret

// ============================================================================
// Persistent UI state save/load across resident ticks (UI_STATE + RW arena)
// ============================================================================
amb_save_ui_state:
    ldr x8, [x19, #{API_UI_STATE}]
    cbz x8, asus_ret
    ldr w9, [x29, #0x1E0]
    str w9, [x8, #0x04]
    ldr w9, [x29, #0x1E4]
    str w9, [x8, #0x08]
    ldr w9, [x29, #0x1E8]
    str w9, [x8, #0x0C]
    ldr x10, [x29, #0x280]
    cbz x10, asus_ret
    ldr w9, [x29, #0x288]
    str w9, [x10, #0x154]              // page_id
    ldr w9, [x29, #0x2A4]
    str w9, [x10, #0x158]              // prev_page
    ldr w9, [x29, #0x2A8]
    str w9, [x10, #0x15C]              // pending_action
    ldr w9, [x29, #0x2B0]
    str w9, [x10, #0x160]              // amba_ok
    ldr w9, [x29, #0x28C]
    str w9, [x10, #0x164]              // active_theme
    ldr w9, [x29, #0x2B4]
    str w9, [x10, #0x168]              // dual_latched
    ldr x9, [x29, #0x2B8]
    str x9, [x10, #0x170]              // amba_ptr
    ldr x9, [x29, #0x2C0]
    str x9, [x10, #0x178]              // rowbuf_ptr
    ldr w9, [x29, #0x2C8]
    str w9, [x10, #0x180]              // rowbuf_cap
    ldr w9, [x29, #0x2CC]
    str w9, [x10, #0x184]              // rowbuf_oom
asus_ret:
    ret

amb_load_ui_state:
    ldr x8, [x19, #{API_UI_STATE}]
    cbz x8, alus_ret
    ldr w9, [x8, #0x04]
    str w9, [x29, #0x1E0]
    ldr w9, [x8, #0x08]
    str w9, [x29, #0x1E4]
    ldr w9, [x8, #0x0C]
    str w9, [x29, #0x1E8]
    ldr w9, [x8, #0x10]
    str w9, [x29, #0x1EC]
    ldr w9, [x8, #0x14]
    str w9, [x29, #0x1F0]
    ldr w9, [x8, #0x18]
    str w9, [x29, #0x1F4]
    ldr x10, [x29, #0x280]
    cbz x10, alus_ret
    ldr w9, [x10, #0x154]
    str w9, [x29, #0x288]
    ldr w9, [x10, #0x158]
    str w9, [x29, #0x2A4]
    ldr w9, [x10, #0x15C]
    str w9, [x29, #0x2A8]
    ldr w9, [x10, #0x160]
    str w9, [x29, #0x2B0]
    ldr w9, [x10, #0x164]
    str w9, [x29, #0x28C]
    ldr w9, [x10, #0x168]
    str w9, [x29, #0x2B4]
    ldr x9, [x10, #0x170]
    str x9, [x29, #0x2B8]              // amba_ptr
    ldr x9, [x10, #0x178]
    str x9, [x29, #0x2C0]              // rowbuf_ptr
    ldr w9, [x10, #0x180]
    str w9, [x29, #0x2C8]              // rowbuf_cap
    ldr w9, [x10, #0x184]
    str w9, [x29, #0x2CC]              // rowbuf_oom
alus_ret:
    ret

// Key counter increment helpers (RW arena +0x144/+0x148/+0x14C)
amb_inc_vup:
    ldr x8, [x29, #0x280]
    cbz x8, aic_ret
    ldr w9, [x8, #0x144]
    add w9, w9, #1
    str w9, [x8, #0x144]
aic_ret:
    ret

amb_inc_vdn:
    ldr x8, [x29, #0x280]
    cbz x8, aic_ret
    ldr w9, [x8, #0x148]
    add w9, w9, #1
    str w9, [x8, #0x148]
    ret

amb_inc_pwr:
    ldr x8, [x29, #0x280]
    cbz x8, aic_ret
    ldr w9, [x8, #0x14C]
    add w9, w9, #1
    str w9, [x8, #0x14C]
    ret

// ============================================================================
// amb_page_count(w0=page_id) -> w0 = item count N
// ============================================================================
amb_page_count:
    cmp w0, #0
    b.ne apc_1
    mov w0, #5
    ret
apc_1:
    cmp w0, #1
    b.ne apc_2
    mov w0, #6
    ret
apc_2:
    cmp w0, #2
    b.ne apc_def
    mov w0, #8
    ret
apc_def:
    mov w0, #1
    ret

// ============================================================================
// Key handlers: amb_handle_dual_key, amb_handle_vup, amb_handle_vdn, amb_handle_power
// ============================================================================
amb_handle_dual_key:
    stp x29, x30, [sp, #-0x10]!
    ldr w8, [x29, #0x28C]
    cbnz w8, ahdk_classic              // Classic mode -> Boot Config/dialog escape or ticket shortcut
    ldr w8, [x29, #0x288]
    cbz w8, ahdk_combo                 // Main page -> legacy ticket shortcut

    // Pop back one level cleanly (hardware escape anti-deadlock!)
    cmp w8, #2                         // Boot Config -> Tools
    b.eq ahdk_to_tools
    cmp w8, #3                         // Slot Modal -> Tools
    b.eq ahdk_to_tools
    cmp w8, #1                         // Tools -> Main
    b.eq ahdk_to_main
    // Crash Detail (4) or Action Modal (5) -> prev_page
    ldr w9, [x29, #0x2A4]
    str w9, [x29, #0x288]
    str wzr, [x29, #0x1E0]
    mov w0, #1
    ldp x29, x30, [sp], #0x10
    ret
ahdk_to_tools:
    mov w9, #1
    str w9, [x29, #0x288]
    str wzr, [x29, #0x1E0]
    mov w0, #1
    ldp x29, x30, [sp], #0x10
    ret
ahdk_to_main:
    str wzr, [x29, #0x288]
    mov w9, #4
    str w9, [x29, #0x1E0]
    mov w0, #1
    ldp x29, x30, [sp], #0x10
    ret
ahdk_classic:
    ldr w9, [x29, #0x1E4]
    cbz w9, ahdk_combo
    cmp w9, #2
    b.eq ahdk_cl_cfg
    // in_dialog == 1: close YES/NO dialog
    str wzr, [x29, #0x1E4]
    mov w10, #1
    str w10, [x29, #0x1E8]
    mov w0, #1
    ldp x29, x30, [sp], #0x10
    ret
ahdk_cl_cfg:
    // Classic Boot Config force-back -> restore Product Info in-place
    str wzr, [x29, #0x1E4]
    mov w10, #1
    str w10, [x29, #0x1E8]
    bl restore_product_info_panel
    mov w0, #3
    ldp x29, x30, [sp], #0x10
    ret
ahdk_combo:
    bl issue_boot_ticket
    adr x0, s_combo_hit
    ldr x9, [x19, #{API_INFO}]
    cbz x9, ahdk_no_redraw
    blr x9
ahdk_no_redraw:
    mov w0, #0
    ldp x29, x30, [sp], #0x10
    ret

amb_handle_vup:
    stp x29, x30, [sp, #-0x10]!
    ldr w8, [x29, #0x28C]
    cbnz w8, ahvu_classic
    ldr w8, [x29, #0x288]
    cmp w8, #3
    b.eq ahvu_modal
    cmp w8, #5
    b.eq ahvu_modal
    mov w0, w8
    bl amb_page_count
    mov w9, w0
    ldr w8, [x29, #0x1E0]
    cbnz w8, ahvu_dec
    mov w8, w9
ahvu_dec:
    sub w8, w8, #1
    ldr w10, [x29, #0x288]
    cmp w10, #2
    b.ne ahvu_store
    ldrh w11, [x19, #6]
    tbnz w11, #0, ahvu_store
    cmp w8, #3
    b.eq ahvu_cfg_skip
    cmp w8, #4
    b.ne ahvu_store
ahvu_cfg_skip:
    mov w8, #2
ahvu_store:
    str w8, [x29, #0x1E0]
    b ahvu_ret
ahvu_modal:
    ldr w8, [x29, #0x1E8]
    eor w8, w8, #1
    str w8, [x29, #0x1E8]
    b ahvu_ret
ahvu_classic:
    ldr w8, [x29, #0x1E4]
    cmp w8, #1
    b.eq ahvu_modal
    cmp w8, #2
    b.eq ahvu_cl_cfg
    ldr w8, [x29, #0x1E0]
    cbnz w8, ahvu_cdec
    mov w8, #5
ahvu_cdec:
    sub w8, w8, #1
    str w8, [x29, #0x1E0]
    b ahvu_ret
ahvu_cl_cfg:
    ldr w0, [x29, #0x1E8]
    mov w1, #0
    bl classic_cfg_step
    str w0, [x29, #0x1E8]
ahvu_ret:
    ldp x29, x30, [sp], #0x10
    ret

amb_handle_vdn:
    stp x29, x30, [sp, #-0x10]!
    ldr w8, [x29, #0x28C]
    cbnz w8, ahvd_classic
    ldr w8, [x29, #0x288]
    cmp w8, #3
    b.eq ahvd_modal
    cmp w8, #5
    b.eq ahvd_modal
    mov w0, w8
    bl amb_page_count
    mov w9, w0
    ldr w8, [x29, #0x1E0]
    add w8, w8, #1
    cmp w8, w9
    csel w8, wzr, w8, hs
    ldr w10, [x29, #0x288]
    cmp w10, #2
    b.ne ahvd_store
    ldrh w11, [x19, #6]
    tbnz w11, #0, ahvd_store
    cmp w8, #3
    b.eq ahvd_cfg_skip
    cmp w8, #4
    b.ne ahvd_store
ahvd_cfg_skip:
    mov w8, #5
ahvd_store:
    str w8, [x29, #0x1E0]
    b ahvd_ret
ahvd_modal:
    ldr w8, [x29, #0x1E8]
    eor w8, w8, #1
    str w8, [x29, #0x1E8]
    b ahvd_ret
ahvd_classic:
    ldr w8, [x29, #0x1E4]
    cmp w8, #1
    b.eq ahvd_modal
    cmp w8, #2
    b.eq ahvd_cl_cfg
    ldr w8, [x29, #0x1E0]
    add w8, w8, #1
    cmp w8, #5
    csel w8, wzr, w8, hs
    str w8, [x29, #0x1E0]
    b ahvd_ret
ahvd_cl_cfg:
    ldr w0, [x29, #0x1E8]
    mov w1, #1
    bl classic_cfg_step
    str w0, [x29, #0x1E8]
ahvd_ret:
    ldp x29, x30, [sp], #0x10
    ret

// amb_handle_power() -> w0 = 1 if UI should redraw, 0 if action already exited/handled
amb_handle_power:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    str x27, [sp, #0x20]
    mov x25, x29

    ldr w8, [x25, #0x28C]
    cbnz w8, ahp_classic

    ldr w8, [x25, #0x288]
    cmp w8, #1
    b.eq ahp_tools
    cmp w8, #2
    b.eq ahp_cfg
    cmp w8, #3
    b.eq ahp_slot_mod
    cmp w8, #4
    b.eq ahp_crash_det
    cmp w8, #5
    b.eq ahp_act_mod

    // ---- Page 0: Main Menu ----
    ldr w9, [x25, #0x1E0]
    cmp w9, #4
    b.eq ahp_open_tools
    str wzr, [x25, #0x2A4]             // prev_page = 0
    str w9,  [x25, #0x2A8]             // pending_action = sel (0..3)
    mov w8, #5
    str w8,  [x25, #0x288]             // page_id = Action Confirm Modal
    str wzr, [x25, #0x1E8]             // choice = 0 (Cancel default)
    b ahp_redraw

ahp_open_tools:
    mov w8, #1
    str w8, [x25, #0x288]
    str wzr, [x25, #0x1E0]
    b ahp_redraw

    // ---- Page 1: Tools & Settings ----
ahp_tools:
    ldr w9, [x25, #0x1E0]
    cbz w9, ahp_t_slot
    cmp w9, #1
    b.eq ahp_t_cfg
    cmp w9, #2
    b.eq ahp_t_crash
    cmp w9, #3
    b.eq ahp_t_theme
    cmp w9, #4
    b.eq ahp_t_reset
    // 5: Back to Main
    str wzr, [x25, #0x288]
    mov w8, #4
    str w8, [x25, #0x1E0]
    b ahp_redraw

ahp_t_slot:
    mov w8, #1
    str w8, [x25, #0x2A4]
    mov w8, #3
    str w8, [x25, #0x288]
    str wzr, [x25, #0x1E8]             // default = 0 (Cancel)
    b ahp_redraw

ahp_t_cfg:
    mov w8, #2
    str w8, [x25, #0x288]
    str wzr, [x25, #0x1E0]             // focus fixed Back bar at 0 (Vol-Dn enters rows 1..7)
    b ahp_redraw

ahp_t_crash:
    mov w8, #1
    str w8, [x25, #0x2A4]
    mov w8, #4
    str w8, [x25, #0x288]
    str wzr, [x25, #0x1E0]
    b ahp_redraw

ahp_t_theme:
    // Toggle FLAG_UI_CLASSIC (bit10) in POLICY -> persist -> switch immediately to Classic ABL!
    mov w0, #10
    bl amb_toggle_policy_bit
    mov w8, #1
    str w8, [x25, #0x28C]              // active_theme = Classic ABL
    str wzr, [x25, #0x288]             // page_id = 0
    str wzr, [x25, #0x1E0]             // sel = 0 (START)
    str wzr, [x25, #0x1E4]             // in_dialog = 0
    mov w8, #1
    str w8, [x25, #0x1E8]              // Classic default dialog choice = 1 (NO)
    movz w0, #0x4854                   // "THME"
    movk w0, #0x454D, lsl #16
    mov w1, #1
    ldr w2, [x25, #0x88]
    bl amb_log_audit
    adr x0, s_amb_sw_cl
    ldr x9, [x19, #{API_INFO}]
    cbz x9, ahp_redraw
    blr x9
    b ahp_redraw

ahp_t_reset:
    mov w8, #1
    str w8, [x25, #0x2A4]
    mov w8, #4                         // pending_action = 4 (Reset Retries)
    str w8, [x25, #0x2A8]
    mov w8, #5
    str w8, [x25, #0x288]
    str wzr, [x25, #0x1E8]
    b ahp_redraw

    // ---- Page 2: Boot Config ----
ahp_cfg:
    ldr w9, [x25, #0x1E0]
    cbnz w9, ahp_cfg_toggle
    // Row 0: fixed Back bar -> Tools (sel=1)
    mov w8, #1
    str w8, [x25, #0x288]
    mov w8, #1
    str w8, [x25, #0x1E0]
    b ahp_redraw
ahp_cfg_toggle:
    ldrh w11, [x19, #6]
    tbnz w11, #0, ahp_cfg_tog_ok
    cmp w9, #3
    b.eq ahp_partial
    cmp w9, #4
    b.eq ahp_partial
ahp_cfg_tog_ok:
    sub w9, w9, #1
    adr x10, amb_cfg_items
    add x10, x10, w9, uxtw #4
    ldr w0, [x10, #4]                  // bit_idx
    bl amb_toggle_policy_bit
    b ahp_dirty                        // partial single-row redraw (no full-screen flicker!)

    // ---- Page 3: Slot Switch Modal ----
ahp_slot_mod:
    ldr w9, [x25, #0x1E8]
    cbz w9, ahp_slot_cancel
    bl amb_switch_active_slot
ahp_slot_cancel:
    mov w8, #1
    str w8, [x25, #0x288]
    str wzr, [x25, #0x1E0]
    b ahp_redraw

    // ---- Page 4: Crash Detail ----
ahp_crash_det:
    ldr w8, [x25, #0x2A4]
    str w8, [x25, #0x288]
    mov w9, #2
    cmp w8, #1
    csel w9, w9, wzr, eq
    str w9, [x25, #0x1E0]
    b ahp_redraw

    // ---- Page 5: Action Confirm Modal ----
ahp_act_mod:
    ldr w9, [x25, #0x1E8]
    cbnz w9, ahp_act_exec
    ldr w8, [x25, #0x2A4]
    str w8, [x25, #0x288]
    b ahp_redraw
ahp_act_exec:
    ldr w8, [x25, #0x2A8]
    cmp w8, #4
    b.ne ahp_exec_boot_act
    bl amb_reset_retries
    mov w8, #1
    str w8, [x25, #0x288]
    mov w8, #4
    str w8, [x25, #0x1E0]
    b ahp_redraw
ahp_exec_boot_act:
    // Close modal, then execute boot action (0=Android, 1=UEFI, 2=Recovery, 3=RebootBL)
    str wzr, [x25, #0x288]
    mov w0, w8
    bl amb_exec_action
    b ahp_redraw

    // ---- Classic ABL Power handler ----
ahp_classic:
    ldr w8, [x25, #0x1E4]
    cmp w8, #1
    b.eq ahp_c_cfm
    cmp w8, #2
    b.eq ahp_c_cfg
    // Top carousel: sel == 4 enters Boot Config in-place; sel 0..3 opens YES/NO dialog
    ldr w9, [x25, #0x1E0]
    cmp w9, #4
    b.eq ahp_c_enter_cfg
    mov w8, #1
    str w8, [x25, #0x1E4]
    str w8, [x25, #0x1E8]              // default NO
    bl draw_key_counters
    bl draw_dialog
    b ahp_partial

ahp_c_enter_cfg:
    mov w8, #2
    str w8, [x25, #0x1E4]
    str wzr, [x25, #0x1E8]             // focus row 0 (AUTO_BOOT)
    bl draw_boot_config_panel
    b ahp_partial

ahp_c_cfg:
    ldr w26, [x25, #0x1E8]             // cfg_sel (0..8)
    cmp w26, #8
    b.eq ahp_c_cfg_back
    cmp w26, #7
    b.eq ahp_c_cfg_modern
    ldrh w11, [x19, #6]
    tbnz w11, #0, ahp_c_cfg_go
    cmp w26, #2
    b.eq ahp_partial
    cmp w26, #3
    b.eq ahp_partial
ahp_c_cfg_go:
    // Rows 0..6: flip POLICY bit & persist CRC32, then dirty-row redraw
    adr x10, classic_cfg_tbl
    add x10, x10, w26, uxtw #2
    ldrb w27, [x10, #0]                // bit_idx
    mov w0, w27
    mov w1, #0
    bl classic_mutate_policy
    mov w2, w0                         // new_flags
    mov w1, w27                        // bit_idx
    movz w0, #0x4C50                   // "PLCY"
    movk w0, #0x5943, lsl #16
    bl amb_log_audit
    adr x0, s_amb_ptog
    ldr x9, [x19, #{API_INFO}]
    cbz x9, ahp_dirty
    blr x9
    b ahp_dirty

ahp_c_cfg_modern:
    // Clear FLAG_UI_CLASSIC (bit10), persist POLICY with CRC32, then re-evaluate AMBA/geometry
    mov w0, #10
    mov w1, #1
    bl classic_mutate_policy
    mov w2, w0                         // new_flags
    mov w1, #10
    movz w0, #0x4C50                   // "PLCY"
    movk w0, #0x5943, lsl #16
    bl amb_log_audit
    bl amb_select_theme
    ldr w8, [x25, #0x28C]
    cbnz w8, ahp_c_cfg_mod_fail
    // Valid AMBA + display geometry: switch immediately to Ambient Main Menu!
    str wzr, [x25, #0x288]             // page_id = 0
    str wzr, [x25, #0x1E0]             // sel = 0
    str wzr, [x25, #0x1E4]             // in_dialog = 0
    str wzr, [x25, #0x1E8]             // dlg_choice = 0
    movz w0, #0x4854                   // "THME"
    movk w0, #0x454D, lsl #16
    mov w1, #0
    ldr w2, [x25, #0x88]
    bl amb_log_audit
    adr x0, s_amb_sw_am
    ldr x9, [x19, #{API_INFO}]
    cbz x9, ahp_redraw
    blr x9
    b ahp_redraw

ahp_c_cfg_mod_fail:
    // Fail-closed: AMBA missing/corrupt or small screen -> stay in Classic Boot Config row 7
    mov w8, #2
    str w8, [x25, #0x1E4]
    mov w8, #7
    str w8, [x25, #0x1E8]
    adr x0, s_cfg_no_mod
    bl draw_boot_config_notice
    bl draw_key_counters
    b ahp_partial

ahp_c_cfg_back:
    str wzr, [x25, #0x1E4]
    mov w8, #1
    str w8, [x25, #0x1E8]
    bl restore_product_info_panel
    b ahp_partial

ahp_c_cfm:
    str wzr, [x25, #0x1E4]
    ldr w8, [x25, #0x1E8]
    cbnz w8, ahp_redraw                // NO -> close dialog
    // Classic sel mapping: 0=START(0), 1=Recovery(2), 2=FastbootD(5), 3=UEFI(1)
    ldr w9, [x25, #0x1E0]
    cmp w9, #1
    b.eq ahp_c_rec
    cmp w9, #2
    b.eq ahp_c_fbd
    cmp w9, #3
    b.eq ahp_c_uefi
    mov w0, #0
    b ahp_c_go
ahp_c_rec:
    mov w0, #2
    b ahp_c_go
ahp_c_fbd:
    mov w0, #5
    b ahp_c_go
ahp_c_uefi:
    mov w0, #1
ahp_c_go:
    bl amb_exec_action

ahp_redraw:
    mov w0, #1
    b ahp_ret
ahp_dirty:
    mov w0, #2
    b ahp_ret
ahp_partial:
    mov w0, #3
ahp_ret:
    ldr x27, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_exec_action(w0=act): 0=Android, 1=UEFI, 2=Recovery, 3=RebootBL, 5=FastbootD
// ============================================================================
amb_exec_action:
    stp x29, x30, [sp, #-0x20]!
    str x25, [sp, #0x10]
    mov x25, x29

    cmp w0, #1
    b.eq aea_uefi
    cmp w0, #2
    b.eq aea_rec
    cmp w0, #3
    b.eq aea_rbbl
    cmp w0, #5
    b.eq aea_fbd

    // 0: Boot Android
    adr x0, s_cfm_start
    ldr x9, [x19, #{API_INFO}]
    cbz x9, aea_s1
    blr x9
aea_s1:
    bl clear_misc_bcb
    bl issue_boot_ticket
    mov w0, #0
    b aea_reboot

aea_rec:
    adr x0, s_cfm_rec
    ldr x9, [x19, #{API_INFO}]
    cbz x9, aea_r1
    blr x9
aea_r1:
    adr x0, s_bcb_rec
    bl write_misc_bcb
    bl issue_boot_ticket
    mov w0, #2
    b aea_reboot

aea_fbd:
    adr x0, s_cfm_fbd
    ldr x9, [x19, #{API_INFO}]
    cbz x9, aea_f1
    blr x9
aea_f1:
    adr x0, s_bcb_fbd
    bl write_misc_bcb
    bl issue_boot_ticket
    mov w0, #2
    b aea_reboot

aea_rbbl:
    adr x0, s_exec_rbbl
    ldr x9, [x19, #{API_INFO}]
    cbz x9, aea_b1
    blr x9
aea_b1:
    mov w0, #3

aea_reboot:
    mov w28, w0
    ldr x9, [x19, #{API_SET_NONRST2}]
    cbz x9, aea_halt
    mov w0, w28
    blr x9
aea_halt:
    ldr x9, [x19, #{API_MTK_HALT}]
    cbz x9, aea_ret
    mov w0, #1
    mov w1, #7
    blr x9
    b aea_ret

aea_uefi:
    adr x0, s_exec_uefi
    ldr x9, [x19, #{API_INFO}]
    cbz x9, aea_u1
    blr x9
aea_u1:
    bl uefi_launch

aea_ret:
    ldr x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

// ============================================================================
// amb_toggle_policy_bit(w0=bit_idx):
// Flips bit_idx in cached POLICY@0x7F0000, syncs legacy bit3 if bit4..6 changed,
// recomputes IEEE CRC32, updates UI_STATE+0x34 and RW arena cache, writes UFS.
// ============================================================================
amb_toggle_policy_bit:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    str w0, [sp, #0x20]                // save bit_idx for audit ring
    mov x25, x29

    // Ensure POLICY buffer has valid v1 header if flash was blank
    ldr w8, [x25, #0x200]
    cbnz w8, atpb_have
    stp xzr, xzr, [x25, #0x80]
    stp xzr, xzr, [x25, #0x90]
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16          // "PLYC"
    str w9, [x25, #0x80]
    mov w9, #1
    str w9, [x25, #0x84]
    movz w9, #0x0377                   // DEFAULT_POLICY_FLAGS
    str w9, [x25, #0x88]
    mov w9, #1
    str w9, [x25, #0x200]
atpb_have:
    ldr w8, [x25, #0x88]
    mov w9, #1
    lsl w9, w9, w0
    eor w8, w8, w9
    // Keep legacy bit3 (FLAG_BOOT_BANNER) synced with bit4|bit5|bit6
    tst w8, #0x70
    bic w8, w8, #0x08
    b.eq atpb_no_b3
    orr w8, w8, #0x08
atpb_no_b3:
    str w8, [x25, #0x88]

    // Update UI_STATE+0x34 live copy if present
    ldr x10, [x19, #{API_UI_STATE}]
    cbz x10, atpb_crc
    str w8, [x10, #0x34]

atpb_crc:
    add x0, x25, #0x80
    mov w1, #28
    bl crc32_ieee
    str w0, [x25, #0x9C]
    bl cache_save_meta

    // Save bit_idx across crc32/bio calls using sp+#0x20 -> note stack frame is 0x30!
    // Record in-memory audit ring ("PLCY", bit_idx, new_flags) + API_INFO log
    ldr w1, [sp, #0x20]
    ldr w2, [x25, #0x88]
    movz w0, #0x4C50                   // "PLCY"
    movk w0, #0x5943, lsl #16
    bl amb_log_audit
    adr x0, s_amb_ptog
    ldr x9, [x19, #{API_INFO}]
    cbz x9, atpb_io
    blr x9

atpb_io:
    // Persist 32 B POLICY to work_slot@0x7F0000
    adr x0, s_lkb
    ldr x9, [x19, #{API_BIO_OPEN}]
    cbz x9, atpb_ret
    blr x9
    cbz x0, atpb_ret
    mov x26, x0
    add x1, x25, #0x80
    {_mov_asm("x2", policy_off)}
    mov x3, #32
    ldr x9, [x19, #{API_BIO_WRITE}]
    cbz x9, atpb_close
    blr x9
atpb_close:
    mov x0, x26
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
atpb_ret:
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_switch_active_slot & amb_reset_retries: mutate misc@0x800 + CRC32 + write
// ============================================================================
amb_switch_active_slot:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    mov x25, x29

    ldr w8, [x25, #0x204]
    cbz w8, asas_ret
    ldrb w9, [x25, #0x61]              // 'a' or 'b'
    cmp w9, #0x62
    b.eq asas_to_a
    // A -> B
    mov w9, #0x62
    strb w9, [x25, #0x61]
    mov w9, #0x7E                      // slot_a: retry=7, prio=14
    strb w9, [x25, #0x6C]
    mov w9, #0x7F                      // slot_b: retry=7, prio=15 (active)
    strb w9, [x25, #0x6E]
    adr x26, s_amb_sl_b
    mov w1, #0x62
    b asas_write
asas_to_a:
    mov w9, #0x61
    strb w9, [x25, #0x61]
    mov w9, #0x7F                      // slot_a: retry=7, prio=15 (active)
    strb w9, [x25, #0x6C]
    mov w9, #0x7E                      // slot_b: retry=7, prio=14
    strb w9, [x25, #0x6E]
    adr x26, s_amb_sl_a
    mov w1, #0x61
asas_write:
    movz w0, #0x4C53                   // "SLOT"
    movk w0, #0x544F, lsl #16
    ldr w2, [x25, #0x6C]
    bl amb_log_audit
    mov x0, x26
    ldr x9, [x19, #{API_INFO}]
    cbz x9, asas_persist
    blr x9
asas_persist:
    bl amb_persist_misc
asas_ret:
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

amb_reset_retries:
    stp x29, x30, [sp, #-0x20]!
    str x25, [sp, #0x10]
    mov x25, x29
    ldr w8, [x25, #0x204]
    cbz w8, arr_ret
    ldrb w9, [x25, #0x6C]
    orr w9, w9, #0x70
    strb w9, [x25, #0x6C]
    ldrb w9, [x25, #0x6E]
    orr w9, w9, #0x70
    strb w9, [x25, #0x6E]
    movz w0, #0x5352                   // "RSET"
    movk w0, #0x5445, lsl #16
    mov w1, #7
    ldr w2, [x25, #0x6C]
    bl amb_log_audit
    adr x0, s_amb_rtry
    ldr x9, [x19, #{API_INFO}]
    cbz x9, arr_persist
    blr x9
arr_persist:
    bl amb_persist_misc
arr_ret:
    ldr x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

amb_persist_misc:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    mov x25, x29
    add x0, x25, #0x60
    mov w1, #28
    bl crc32_ieee
    str w0, [x25, #0x7C]
    bl cache_save_meta
    adr x0, s_misc
    ldr x9, [x19, #{API_BIO_OPEN}]
    cbz x9, apm_ret
    blr x9
    cbz x0, apm_ret
    mov x26, x0
    add x1, x25, #0x60
    mov x2, #0x800
    mov x3, #32
    ldr x9, [x19, #{API_BIO_WRITE}]
    cbz x9, apm_close
    blr x9
apm_close:
    mov x0, x26
    ldr x9, [x19, #{API_BIO_CLOSE}]
    blr x9
apm_ret:
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// EVT_EARLY_INIT (x3=1): RLE-decoded 4bpp open padlock + LK-Forge lockup overlay
// ============================================================================
evt_early_init:
    ldr x25, [x19, #{API_UI_STATE}]
    cbz x25, finish_clean
    ldr w8, [x25, #0x34]
    and w9, w8, #0xF0
    cbnz w9, eei_fine
    tst w8, #0x08
    b.eq finish_clean
    mov w26, #1
    mov w27, #1
    b eei_have
eei_fine:
    ubfx w26, w8, #4, #1
    ubfx w27, w8, #5, #1
    orr w9, w26, w27
    cbz w9, finish_clean
eei_have:
    mov w25, #0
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
    movk w4, #0xFFFB, lsl #16
    adr x5, lock_rle_4bpp
    bl amb_blend_rle_4bpp
    mov w25, #1

eei_brand:
    cbz w27, eei_flush
    cmp w23, #388
    b.lo eei_flush
    sub w0, w22, #{LOCKUP_W}
    lsr w0, w0, #1
    sub w0, w0, #{LOCKUP_SHIFT_LEFT}
    mov w1, #300
    mov w2, #{LOCKUP_W}
    mov w3, #{LOCKUP_H}
    movz w4, #0xE3FF
    movk w4, #0xFF7D, lsl #16
    adr x5, lockup_rle_4bpp
    bl amb_blend_rle_4bpp
    mov w25, #1

eei_flush:
    cbz w25, finish_clean
    bl flush_screen
{hold_code}
    b finish_clean

// ============================================================================
// EVT_BOOT_BANNER (x3=4, x28=boot_mode): centered mode banner under lockup
// ============================================================================
evt_boot_banner:
    ldr x25, [x19, #{API_UI_STATE}]
    cbz x25, finish_clean
    ldr w8, [x25, #0x34]
    and w9, w8, #0xF0
    cbnz w9, ebb_fine
    tst w8, #0x08
    b.eq finish_clean
    b ebb_go
ebb_fine:
    tst w8, #0x40
    b.eq finish_clean
ebb_go:
    cmp w23, #492
    b.lo finish_clean
    cmp w28, #2
    b.eq ebb_mode2
    cbz w28, ebb_norm
    adr x4, s_bm_other
    mov w5, #21
    movz w3, #0xCC15
    movk w3, #0xFFFA, lsl #16
    b ebb_draw
ebb_norm:
    adr x4, s_bm_norm
    mov w5, #17
    movz w3, #0xF5F5
    movk w3, #0xFFF5, lsl #16
    b ebb_draw
ebb_mode2:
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
    mov w5, #20
    movz w3, #0xDE80
    movk w3, #0xFF4A, lsl #16
    b ebb_draw
ebb_rec_pop:
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    adr x4, s_bm_rec
    mov w5, #19
    movz w3, #0x7171
    movk w3, #0xFFF8, lsl #16
ebb_draw:
    lsl w5, w5, #5
    sub w0, w22, w5
    lsr w0, w0, #1
    mov w1, #428
    mov w2, #4
    bl draw_ascii
    bl flush_screen
    b finish_clean

// ============================================================================
// Shared BCB, ticket, CRC32, cache, err_nogd, and epilogue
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

issue_boot_ticket:
    stp x29, x30, [sp, #-0x50]!
    stp x25, x26, [sp, #0x10]
    adr x0, s_lkb
    ldr x9, [x19, #{API_BIO_OPEN}]
    blr x9
    cbz x0, ibt_ret
    mov x25, x0
    add x1, sp, #0x20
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


__all__ = ["emit_ambient_event_loop"]
