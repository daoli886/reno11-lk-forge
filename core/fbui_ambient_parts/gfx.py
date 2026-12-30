#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_ambient_parts/gfx.py -- High-fidelity ARM64 graphics engine for AMBA v2 (v9.2 1:1).

All primitives preserve x19 (L1 API), x21 (FB base), w22 (W), w23 (H), x24 (stride_bytes),
and x29 (main stack frame pointer holding [x29, #0x2B8] = verified AMBA v2 payload VA).
"""
from __future__ import annotations

from core.fbui_ambient_parts.assets import (
    FN_DESC_22,
    FN_MONO_22B,
    SP_GITHUB_BLUE,
    SP_GITHUB_RED,
    SP_KEY_PW_BLUE,
    SP_KEY_PW_RED,
    SP_KEY_UD_BLUE,
    SP_KEY_UD_RED,
)


def emit_ambient_gfx() -> str:
    """Emit all Ambient v9.2 ARM64 rendering primitives reading external AMBA v2 at [x29, #0x2B8]."""
    return f"""
// ============================================================================
// amb_blend_px(x0=fb_ptr, w1=fg_xrgb, w2=alpha_0_255)
// Alpha-blends fg_xrgb over *fb_ptr. Clobbers w3..w7 only. Preserves x0, w1, w2, x8..x18.
// ============================================================================
amb_blend_px:
    cbz w2, abp_ret
    cmp w2, #255
    b.hs abp_solid
    ldr w3, [x0]
    mov w7, #255
    sub w7, w7, w2                     // inv_a = 255 - a
    // B
    and w4, w3, #0xFF
    and w5, w1, #0xFF
    mul w5, w5, w2
    madd w5, w4, w7, w5
    add w5, w5, #128
    lsr w6, w5, #8
    // G
    ubfx w4, w3, #8, #8
    ubfx w5, w1, #8, #8
    mul w5, w5, w2
    madd w5, w4, w7, w5
    add w5, w5, #128
    lsr w5, w5, #8
    orr w6, w6, w5, lsl #8
    // R
    ubfx w4, w3, #16, #8
    ubfx w5, w1, #16, #8
    mul w5, w5, w2
    madd w5, w4, w7, w5
    add w5, w5, #128
    lsr w5, w5, #8
    orr w6, w6, w5, lsl #16
    orr w6, w6, #0xFF000000
    str w6, [x0]
abp_ret:
    ret
abp_solid:
    orr w3, w1, #0xFF000000
    str w3, [x0]
    ret

// ============================================================================
// amb_add_px(x0=fb_ptr, w1=rgb_xrgb, w2=alpha_0_255)
// Saturating additive blend: dst = min(255, dst + ((rgb * a + 128) >> 8)).
// Clobbers w3..w7 only.
// ============================================================================
amb_add_px:
    cbz w2, aap_ret
    ldr w3, [x0]
    mov w7, #255
    // B
    and w4, w3, #0xFF
    and w5, w1, #0xFF
    mul w5, w5, w2
    add w5, w5, #128
    add w4, w4, w5, lsr #8
    cmp w4, w7
    csel w6, w7, w4, hi
    // G
    ubfx w4, w3, #8, #8
    ubfx w5, w1, #8, #8
    mul w5, w5, w2
    add w5, w5, #128
    add w4, w4, w5, lsr #8
    cmp w4, w7
    csel w4, w7, w4, hi
    orr w6, w6, w4, lsl #8
    // R
    ubfx w4, w3, #16, #8
    ubfx w5, w1, #16, #8
    mul w5, w5, w2
    add w5, w5, #128
    add w4, w4, w5, lsr #8
    cmp w4, w7
    csel w4, w7, w4, hi
    orr w6, w6, w4, lsl #16
    orr w6, w6, #0xFF000000
    str w6, [x0]
aap_ret:
    ret

// ============================================================================
// amb_fill_rect(w0=x, w1=y, w2=w, w3=h, w4=color)
// ============================================================================
amb_fill_rect:
    cmp w2, #1
    b.lt afr_ret
    cmp w3, #1
    b.lt afr_ret
    add w5, w0, w2                     // x1
    add w6, w1, w3                     // y1
    cmp w0, #0
    csel w0, wzr, w0, lt
    cmp w1, #0
    csel w1, wzr, w1, lt
    cmp w5, w22
    csel w5, w22, w5, gt
    cmp w6, w23
    csel w6, w23, w6, gt
    cmp w0, w5
    b.ge afr_ret
    cmp w1, w6
    b.ge afr_ret
    orr w4, w4, #0xFF000000
    mov w7, w1
afr_y:
    cmp w7, w6
    b.ge afr_ret
    umull x8, w7, w24
    add x8, x21, x8
    add x8, x8, w0, uxtw #2
    sub w9, w5, w0
afr_x:
    cbz w9, afr_ny
    str w4, [x8], #4
    sub w9, w9, #1
    b afr_x
afr_ny:
    add w7, w7, #1
    b afr_y
afr_ret:
    ret

// ============================================================================
// amb_dim_screen(w0=factor_0_255)
// Multiplies every framebuffer pixel RGB by factor/255 (modal backdrop dim).
// ============================================================================
amb_dim_screen:
    mov w1, w0
    mov w2, #0                         // y
ads_y:
    cmp w2, w23
    b.ge ads_ret
    umull x8, w2, w24
    add x8, x21, x8
    mov w3, w22
ads_x:
    cbz w3, ads_ny
    ldr w4, [x8]
    and w5, w4, #0xFF
    mul w5, w5, w1
    lsr w6, w5, #8
    ubfx w5, w4, #8, #8
    mul w5, w5, w1
    lsr w5, w5, #8
    orr w6, w6, w5, lsl #8
    ubfx w5, w4, #16, #8
    mul w5, w5, w1
    lsr w5, w5, #8
    orr w6, w6, w5, lsl #16
    orr w6, w6, #0xFF000000
    str w6, [x8], #4
    sub w3, w3, #1
    b ads_x
ads_ny:
    add w2, w2, #1
    b ads_y
ads_ret:
    ret

// ============================================================================
// amb_rrect_cov(w0=px, w1=py, w2=x0, w3=y0, w4=x1, w5=y1, w6=r) -> w0 = cov (0..255)
// Smooth 1px anti-aliased rounded-rectangle coverage helper.
// Clobbers w0, w8..w12 only.
// ============================================================================
amb_rrect_cov:
    // Horizontal corner distance dx
    add w8, w2, w6                     // x0 + r
    cmp w0, w8
    b.lt arc_dx_l
    sub w9, w4, w6                     // x1 - r
    sub w9, w9, #1
    cmp w0, w9
    b.gt arc_dx_r
    mov w0, #255
    ret
arc_dx_l:
    sub w8, w8, w0                     // dx > 0
    b arc_chk_y
arc_dx_r:
    sub w8, w0, w9                     // dx > 0
arc_chk_y:
    add w9, w3, w6                     // y0 + r
    cmp w1, w9
    b.lt arc_dy_t
    sub w10, w5, w6                    // y1 - r
    sub w10, w10, #1
    cmp w1, w10
    b.gt arc_dy_b
    mov w0, #255
    ret
arc_dy_t:
    sub w9, w9, w1                     // dy > 0
    b arc_eval
arc_dy_b:
    sub w9, w1, w10                    // dy > 0
arc_eval:
    mul w8, w8, w8
    madd w8, w9, w9, w8                // d2 = dx^2 + dy^2
    sub w9, w6, #1
    mul w9, w9, w9                     // (r-1)^2
    cmp w8, w9
    b.le arc_full
    add w10, w6, #1
    mul w10, w10, w10                  // (r+1)^2
    cmp w8, w10
    b.ge arc_zero
    sub w11, w10, w8
    mov w12, #255
    mul w11, w11, w12
    lsl w12, w6, #2                    // 4*r
    udiv w0, w11, w12
    cmp w0, #255
    mov w12, #255
    csel w0, w12, w0, hi
    ret
arc_full:
    mov w0, #255
    ret
arc_zero:
    mov w0, #0
    ret

// ============================================================================
// amb_fill_rrect_a(w0=x, w1=y, w2=w, w3=h, w4=r, w5=color, w6=alpha)
// ============================================================================
amb_fill_rrect_a:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    cmp w2, #1
    b.lt afra_ret
    cmp w3, #1
    b.lt afra_ret
    cbz w6, afra_ret

    mov w25, w0                        // x0
    mov w26, w1                        // y0
    add w27, w0, w2                    // x1
    add w28, w1, w3                    // y1
    mov w20, w4                        // r
    str w5, [sp, #0x38]                // color
    str w6, [sp, #0x3C]                // alpha

    // Clamp r <= min(w, h) / 2
    lsr w8, w2, #1
    cmp w20, w8
    csel w20, w8, w20, hi
    lsr w8, w3, #1
    cmp w20, w8
    csel w20, w8, w20, hi

    // Clipped y loop
    mov w14, w26
    cmp w14, #0
    csel w14, wzr, w14, lt
    mov w15, w28
    cmp w15, w23
    csel w15, w23, w15, gt
    mov w16, w25
    cmp w16, #0
    csel w16, wzr, w16, lt
    mov w17, w27
    cmp w17, w22
    csel w17, w22, w17, gt

afra_y:
    cmp w14, w15
    b.ge afra_ret
    umull x18, w14, w24
    add x18, x21, x18                  // row_ptr

    // Fast path for middle band (y0+r <= y < y1-r)
    add w8, w26, w20
    cmp w14, w8
    b.lt afra_corner_row
    sub w8, w28, w20
    cmp w14, w8
    b.ge afra_corner_row

    // Middle band: full horizontal span [w16..w17)
    ldr w1, [sp, #0x38]
    ldr w2, [sp, #0x3C]
    add x0, x18, w16, uxtw #2
    sub w9, w17, w16
    cmp w2, #255
    b.hs afra_mid_solid
afra_mid_blend:
    cbz w9, afra_ny
    bl amb_blend_px
    add x0, x0, #4
    sub w9, w9, #1
    b afra_mid_blend
afra_mid_solid:
    orr w1, w1, #0xFF000000
afra_mid_sol_lp:
    cbz w9, afra_ny
    str w1, [x0], #4
    sub w9, w9, #1
    b afra_mid_sol_lp

afra_corner_row:
    mov w13, w16                       // px
afra_cx:
    cmp w13, w17
    b.ge afra_ny
    mov w0, w13
    mov w1, w14
    mov w2, w25
    mov w3, w26
    mov w4, w27
    mov w5, w28
    mov w6, w20
    bl amb_rrect_cov
    cbz w0, afra_ncx
    ldr w2, [sp, #0x3C]
    cmp w0, #255
    b.hs afra_c_put
    mul w2, w2, w0
    add w2, w2, #128
    lsr w2, w2, #8
afra_c_put:
    add x0, x18, w13, uxtw #2
    ldr w1, [sp, #0x38]
    bl amb_blend_px
afra_ncx:
    add w13, w13, #1
    b afra_cx

afra_ny:
    add w14, w14, #1
    b afra_y

afra_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_stroke_rrect_a(w0=x, w1=y, w2=w, w3=h, w4=r, w5=color, w6=alpha, w7=bw)
// Draws a crisp anti-aliased rounded border (bw=1 or 2) with optional alpha.
// ============================================================================
amb_stroke_rrect_a:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    cmp w2, #4
    b.lt asra_ret
    cmp w3, #4
    b.lt asra_ret
    cbz w6, asra_ret
    cmp w7, #1
    mov w8, #1
    csel w7, w8, w7, lt

    mov w25, w0                        // x0
    mov w26, w1                        // y0
    add w27, w0, w2                    // x1
    add w28, w1, w3                    // y1
    mov w20, w4                        // r
    str w5, [sp, #0x38]                // color
    str w6, [sp, #0x3C]                // alpha
    str w7, [sp, #0x40]                // bw

    lsr w8, w2, #1
    cmp w20, w8
    csel w20, w8, w20, hi
    lsr w8, w3, #1
    cmp w20, w8
    csel w20, w8, w20, hi

    // Inner box = [x0+bw, y0+bw, x1-bw, y1-bw], inner_r = max(0, r-bw)
    add w8, w25, w7
    str w8, [sp, #0x44]                // ix0
    add w8, w26, w7
    str w8, [sp, #0x48]                // iy0
    sub w8, w27, w7
    str w8, [sp, #0x4C]                // ix1
    sub w8, w28, w7
    str w8, [sp, #0x50]                // iy1
    subs w8, w20, w7
    csel w8, wzr, w8, lt
    str w8, [sp, #0x54]                // ir

    mov w14, w26
    cmp w14, #0
    csel w14, wzr, w14, lt
    mov w15, w28
    cmp w15, w23
    csel w15, w23, w15, gt
    mov w16, w25
    cmp w16, #0
    csel w16, wzr, w16, lt
    mov w17, w27
    cmp w17, w22
    csel w17, w22, w17, gt

asra_y:
    cmp w14, w15
    b.ge asra_ret
    umull x18, w14, w24
    add x18, x21, x18

    // Fast path for middle vertical sides (y0+r <= y < y1-r): only draw left bw and right bw!
    add w8, w26, w20
    cmp w14, w8
    b.lt asra_full_row
    sub w8, w28, w20
    cmp w14, w8
    b.ge asra_full_row

    ldr w7, [sp, #0x40]                // bw
    ldr w1, [sp, #0x38]
    ldr w2, [sp, #0x3C]
    // Left side [x0 .. x0+bw)
    mov w13, w25
    add w9, w25, w7
asra_l_lp:
    cmp w13, w9
    b.ge asra_r_side
    cmp w13, #0
    b.lt asra_l_nx
    cmp w13, w22
    b.ge asra_r_side
    add x0, x18, w13, uxtw #2
    bl amb_blend_px
asra_l_nx:
    add w13, w13, #1
    b asra_l_lp
asra_r_side:
    ldr w7, [sp, #0x40]                // reload bw (amb_blend_px clobbers w7!)
    sub w13, w27, w7
    mov w9, w27
asra_r_lp:
    cmp w13, w9
    b.ge asra_ny
    cmp w13, #0
    b.lt asra_r_nx
    cmp w13, w22
    b.ge asra_ny
    add x0, x18, w13, uxtw #2
    bl amb_blend_px
asra_r_nx:
    add w13, w13, #1
    b asra_r_lp

asra_full_row:
    mov w13, w16
asra_fx:
    cmp w13, w17
    b.ge asra_ny
    // Skip solid interior span quickly when strictly inside inner rect & not in corner x-zone
    ldr w8, [sp, #0x48]                // iy0
    cmp w14, w8
    b.lt asra_eval
    ldr w8, [sp, #0x50]                // iy1
    cmp w14, w8
    b.ge asra_eval
    add w8, w25, w20
    cmp w13, w8
    b.lt asra_eval
    sub w8, w27, w20
    cmp w13, w8
    b.ge asra_eval
    // Jump directly to right corner zone!
    mov w13, w8
    b asra_fx

asra_eval:
    // Outer cov
    mov w0, w13
    mov w1, w14
    mov w2, w25
    mov w3, w26
    mov w4, w27
    mov w5, w28
    mov w6, w20
    bl amb_rrect_cov
    cbz w0, asra_nfx
    mov w12, w0                        // outer_cov (preserve across inner call in sp+0x58)
    str w12, [sp, #0x58]

    // Inner cov (0 if outside inner box)
    ldr w2, [sp, #0x44]
    cmp w13, w2
    b.lt asra_in0
    ldr w4, [sp, #0x4C]
    cmp w13, w4
    b.ge asra_in0
    ldr w3, [sp, #0x48]
    cmp w14, w3
    b.lt asra_in0
    ldr w5, [sp, #0x50]
    cmp w14, w5
    b.ge asra_in0
    mov w0, w13
    mov w1, w14
    ldr w6, [sp, #0x54]
    bl amb_rrect_cov
    b asra_sub
asra_in0:
    mov w0, #0
asra_sub:
    ldr w12, [sp, #0x58]
    subs w0, w12, w0
    b.le asra_nfx
    ldr w2, [sp, #0x3C]
    mul w2, w2, w0
    add w2, w2, #128
    lsr w2, w2, #8
    cbz w2, asra_nfx
    add x0, x18, w13, uxtw #2
    ldr w1, [sp, #0x38]
    bl amb_blend_px
asra_nfx:
    add w13, w13, #1
    b asra_fx

asra_ny:
    add w14, w14, #1
    b asra_y

asra_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// ============================================================================
// amb_lerp_rgb(w0=c0, w1=c1, w2=t_0_255) -> w0 = blended 0xFFRRGGBB
// Clobbers w3..w7 only.
// ============================================================================
amb_lerp_rgb:
    mov w7, #255
    sub w7, w7, w2
    and w3, w0, #0xFF
    and w4, w1, #0xFF
    mul w4, w4, w2
    madd w4, w3, w7, w4
    add w4, w4, #128
    lsr w6, w4, #8
    ubfx w3, w0, #8, #8
    ubfx w4, w1, #8, #8
    mul w4, w4, w2
    madd w4, w3, w7, w4
    add w4, w4, #128
    lsr w4, w4, #8
    orr w6, w6, w4, lsl #8
    ubfx w3, w0, #16, #8
    ubfx w4, w1, #16, #8
    mul w4, w4, w2
    madd w4, w3, w7, w4
    add w4, w4, #128
    lsr w4, w4, #8
    orr w6, w6, w4, lsl #16
    orr w0, w6, #0xFF000000
    ret

// ============================================================================
// amb_grad_rrect_h(w0=x, w1=y, w2=w, w3=h, w4=r, w5=c_left, w6=c_right)
// ============================================================================
amb_grad_rrect_h:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    cmp w2, #2
    b.lt agrh_ret
    cmp w3, #2
    b.lt agrh_ret
    mov w25, w0
    mov w26, w1
    add w27, w0, w2
    add w28, w1, w3
    mov w20, w4
    str w5, [sp, #0x38]
    str w6, [sp, #0x3C]
    sub w8, w2, #1
    str w8, [sp, #0x40]                // denom = w - 1

    mov w14, w26
    cmp w14, #0
    csel w14, wzr, w14, lt
    mov w15, w28
    cmp w15, w23
    csel w15, w23, w15, gt
    mov w16, w25
    cmp w16, #0
    csel w16, wzr, w16, lt
    mov w17, w27
    cmp w17, w22
    csel w17, w22, w17, gt

agrh_y:
    cmp w14, w15
    b.ge agrh_ret
    umull x18, w14, w24
    add x18, x21, x18
    mov w13, w16
agrh_x:
    cmp w13, w17
    b.ge agrh_ny
    mov w0, w13
    mov w1, w14
    mov w2, w25
    mov w3, w26
    mov w4, w27
    mov w5, w28
    mov w6, w20
    bl amb_rrect_cov
    cbz w0, agrh_nx
    str w0, [sp, #0x44]
    sub w2, w13, w25
    mov w8, #255
    mul w2, w2, w8
    ldr w8, [sp, #0x40]
    udiv w2, w2, w8
    ldr w0, [sp, #0x38]
    ldr w1, [sp, #0x3C]
    bl amb_lerp_rgb
    mov w1, w0
    ldr w2, [sp, #0x44]
    add x0, x18, w13, uxtw #2
    bl amb_blend_px
agrh_nx:
    add w13, w13, #1
    b agrh_x
agrh_ny:
    add w14, w14, #1
    b agrh_y
agrh_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_grad_rrect_v(w0=x, w1=y, w2=w, w3=h, w4=r, w5=c_top, w6=c_bot)
// ============================================================================
amb_grad_rrect_v:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    cmp w2, #2
    b.lt agrv_ret
    cmp w3, #2
    b.lt agrv_ret
    mov w25, w0
    mov w26, w1
    add w27, w0, w2
    add w28, w1, w3
    mov w20, w4
    str w5, [sp, #0x38]
    str w6, [sp, #0x3C]
    sub w8, w3, #1
    str w8, [sp, #0x40]

    mov w14, w26
    cmp w14, #0
    csel w14, wzr, w14, lt
    mov w15, w28
    cmp w15, w23
    csel w15, w23, w15, gt
    mov w16, w25
    cmp w16, #0
    csel w16, wzr, w16, lt
    mov w17, w27
    cmp w17, w22
    csel w17, w22, w17, gt

agrv_y:
    cmp w14, w15
    b.ge agrv_ret
    // Compute row color once per scanline!
    sub w2, w14, w26
    mov w8, #255
    mul w2, w2, w8
    ldr w8, [sp, #0x40]
    udiv w2, w2, w8
    ldr w0, [sp, #0x38]
    ldr w1, [sp, #0x3C]
    bl amb_lerp_rgb
    str w0, [sp, #0x44]                // row_color

    umull x18, w14, w24
    add x18, x21, x18

    // Fast path for middle band
    add w8, w26, w20
    cmp w14, w8
    b.lt agrv_crow
    sub w8, w28, w20
    cmp w14, w8
    b.ge agrv_crow
    ldr w1, [sp, #0x44]
    add x0, x18, w16, uxtw #2
    sub w9, w17, w16
agrv_mid:
    cbz w9, agrv_ny
    str w1, [x0], #4
    sub w9, w9, #1
    b agrv_mid

agrv_crow:
    mov w13, w16
agrv_x:
    cmp w13, w17
    b.ge agrv_ny
    mov w0, w13
    mov w1, w14
    mov w2, w25
    mov w3, w26
    mov w4, w27
    mov w5, w28
    mov w6, w20
    bl amb_rrect_cov
    cbz w0, agrv_nx
    mov w2, w0
    ldr w1, [sp, #0x44]
    add x0, x18, w13, uxtw #2
    bl amb_blend_px
agrv_nx:
    add w13, w13, #1
    b agrv_x
agrv_ny:
    add w14, w14, #1
    b agrv_y
agrv_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_add_radial_glow(w0=cx, w1=cy, w2=rx, w3=ry, w4=rgb, w5=strength_0_255)
// Uses pre-baked exp(-2.2 * d2) LUT in AMBA v2 (zero divides inside pixel loop!).
// ============================================================================
amb_add_radial_glow:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    cmp w2, #4
    b.lt aarg_ret
    cmp w3, #4
    b.lt aarg_ret
    cbz w5, aarg_ret

    ldr x8, [x29, #0x2B8]              // amba_ptr
    cbz x8, aarg_ret
    ldr w9, [x8, #0x18]                // lut_off
    add x20, x8, w9, uxtw
    add x20, x20, #256                 // x20 = exp_lut[0..255]

    mov w25, w0                        // cx
    mov w26, w1                        // cy
    str w4, [sp, #0x38]                // rgb
    str w5, [sp, #0x3C]                // strength

    // Fixed-point reciprocals: inv_rx2 = (100 << 20) / (rx*rx), inv_ry2 = (100 << 20) / (ry*ry)
    movz x10, #100
    lsl x10, x10, #20
    umull x11, w2, w2
    udiv x27, x10, x11                 // x27 = inv_rx2
    umull x11, w3, w3
    udiv x28, x10, x11                 // x28 = inv_ry2

    // Bounding box = [cx - rx*3/2 .. cx + rx*3/2] x [cy - ry*3/2 .. cy + ry*3/2]
    add w8, w2, w2, lsr #1             // rx * 1.5
    sub w16, w25, w8
    cmp w16, #0
    csel w16, wzr, w16, lt
    add w17, w25, w8
    cmp w17, w22
    csel w17, w22, w17, gt

    add w8, w3, w3, lsr #1             // ry * 1.5
    sub w14, w26, w8
    cmp w14, #0
    csel w14, wzr, w14, lt
    add w15, w26, w8
    cmp w15, w23
    csel w15, w23, w15, gt

aarg_y:
    cmp w14, w15
    b.ge aarg_ret
    sub w8, w14, w26
    smull x8, w8, w8
    mul x12, x8, x28                   // y_term (20-bit frac)
    lsr x9, x12, #20
    cmp x9, #255
    b.hi aarg_ny

    umull x18, w14, w24
    add x18, x21, x18
    ldr w1, [sp, #0x38]
    ldr w11, [sp, #0x3C]               // strength
    mov w13, w16
aarg_x:
    cmp w13, w17
    b.ge aarg_ny
    sub w8, w13, w25
    smull x8, w8, w8
    madd x9, x8, x27, x12
    lsr x9, x9, #20
    cmp x9, #255
    b.hi aarg_nx
    ldrb w2, [x20, x9]
    cbz w2, aarg_nx
    mul w2, w2, w11
    add w2, w2, #128
    lsr w2, w2, #8
    cbz w2, aarg_nx
    add x0, x18, w13, uxtw #2
    bl amb_add_px
aarg_nx:
    add w13, w13, #1
    b aarg_x
aarg_ny:
    add w14, w14, #1
    b aarg_y
aarg_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// ============================================================================
// amb_fill_circle(w0=cx, w1=cy, w2=r, w3=color) & amb_stroke_circle(w0..w3, w4=bw)
// ============================================================================
amb_fill_circle:
    stp x29, x30, [sp, #-0x10]!
    sub w8, w0, w2
    sub w9, w1, w2
    lsl w10, w2, #1
    mov w5, w3
    mov w4, w2
    mov w0, w8
    mov w1, w9
    mov w2, w10
    mov w3, w10
    mov w6, #255
    bl amb_fill_rrect_a
    ldp x29, x30, [sp], #0x10
    ret

amb_stroke_circle:
    stp x29, x30, [sp, #-0x10]!
    sub w8, w0, w2
    sub w9, w1, w2
    lsl w10, w2, #1
    mov w7, w4
    mov w5, w3
    mov w4, w2
    mov w0, w8
    mov w1, w9
    mov w2, w10
    mov w3, w10
    mov w6, #255
    bl amb_stroke_rrect_a
    ldp x29, x30, [sp], #0x10
    ret

// ============================================================================
// amb_draw_chevron(w0=cx, w1=cy, w2=sz, w3=color)
// Draws crisp 3px right-pointing chevron '>' centered at (cx, cy).
// ============================================================================
amb_draw_chevron:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]
    mov w25, w0                        // cx
    mov w26, w1                        // cy
    mov w27, w2                        // sz
    mov w28, w3                        // color
    neg w13, w27                       // dy = -sz .. +sz
adc_lp:
    cmp w13, w27
    b.gt adc_ret
    cmp w13, #0
    cneg w8, w13, lt                   // abs(dy)
    sub w9, w27, w8                    // sz - abs(dy)
    lsr w10, w27, #1                   // sz / 2
    sub w11, w9, w10                   // x_off = (sz - |dy|) - sz/2
    add w0, w25, w11
    sub w0, w0, #1
    add w1, w26, w13
    mov w2, #3
    mov w3, #1
    mov w4, w28
    bl amb_fill_rect
    add w13, w13, #1
    b adc_lp
adc_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_sprite_dims(w0=sprite_id) -> w0=w, w1=h (0,0 if invalid)
// ============================================================================
amb_sprite_dims:
    ldr x8, [x29, #0x2B8]
    cbz x8, asd_zero
    ldr w9, [x8, #0x00]                // sprite_count
    cmp w0, w9
    b.hs asd_zero
    ldr w10, [x8, #0x04]               // sprite_tbl_off
    add x10, x8, w10, uxtw
    ldr w11, [x10, w0, uxtw #2]        // sprite_off
    add x11, x8, w11, uxtw
    ldrh w0, [x11, #0]
    ldrh w1, [x11, #2]
    ret
asd_zero:
    mov w0, #0
    mov w1, #0
    ret

// ============================================================================
// amb_blit_sprite(w0=sprite_id, w1=cx, w2=cy)
// Blits any AMBA v2 sprite centered at (cx, cy).
// Supports fmt=1 (indexed-256 PackBits RLE BGRA) and fmt=2 (lossless BGRA32).
// ============================================================================
amb_blit_sprite:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    ldr x8, [x29, #0x2B8]
    cbz x8, abs_ret
    ldr w9, [x8, #0x00]
    cmp w0, w9
    b.hs abs_ret
    ldr w10, [x8, #0x04]
    add x10, x8, w10, uxtw
    ldr w11, [x10, w0, uxtw #2]
    add x11, x8, w11, uxtw             // x11 = sprite record

    ldrh w25, [x11, #0]                // w
    ldrh w26, [x11, #2]                // h
    ldrh w12, [x11, #4]                // fmt
    ldrh w13, [x11, #6]                // pal_count
    ldr w14, [x11, #8]                 // data_len

    sub w27, w1, w25, lsr #1           // x0 = cx - w/2
    sub w28, w2, w26, lsr #1           // y0 = cy - h/2

    cmp w12, #2
    b.eq abs_fmt2
    cmp w12, #1
    b.ne abs_ret

    // ---- fmt=1: Indexed-256 PackBits RLE BGRA ----
    add x20, x11, #16                  // x20 = palette base (u32 BGRA)
    add x15, x20, w13, uxtw #2         // x15 = RLE cursor
    add x16, x15, w14, uxtw            // x16 = RLE end
    mov w9, #0                         // rx
    mov w10, #0                        // ry

abs_tok:
    cmp x15, x16
    b.hs abs_ret
    cmp w10, w26
    b.ge abs_ret
    ldrb w11, [x15], #1
    cmp w11, #128
    b.hs abs_run
    // Literal run of (w11 + 1) pixels
    add w12, w11, #1
abs_lit_lp:
    cbz w12, abs_tok
    cmp x15, x16
    b.hs abs_ret
    cmp w10, w26
    b.ge abs_ret
    ldrb w8, [x15], #1
    cbz w8, abs_lit_adv
    add w0, w27, w9                    // px
    add w1, w28, w10                   // py
    cmp w0, #0
    b.lt abs_lit_adv
    cmp w0, w22
    b.ge abs_lit_adv
    cmp w1, #0
    b.lt abs_lit_adv
    cmp w1, w23
    b.ge abs_lit_adv
    ldr w3, [x20, w8, uxtw #2]         // BGRA
    lsr w2, w3, #24                    // alpha
    cbz w2, abs_lit_adv
    umull x4, w1, w24
    add x4, x21, x4
    add x0, x4, w0, uxtw #2
    mov w1, w3
    bl amb_blend_px
abs_lit_adv:
    add w9, w9, #1
    cmp w9, w25
    b.lt abs_lit_nx
    mov w9, #0
    add w10, w10, #1
abs_lit_nx:
    sub w12, w12, #1
    b abs_lit_lp

abs_run:
    mov w8, #257
    sub w12, w8, w11                   // count 2..129
    cmp x15, x16
    b.hs abs_ret
    ldrb w8, [x15], #1                 // repeat palette index
    cbnz w8, abs_run_draw
    // O(1) fast skip of transparent run!
    add w9, w9, w12
abs_skip_wrap:
    cmp w9, w25
    b.lt abs_tok
    sub w9, w9, w25
    add w10, w10, #1
    b abs_skip_wrap

abs_run_draw:
    ldr w17, [x20, w8, uxtw #2]        // BGRA
    lsr w18, w17, #24                  // alpha
    cbz w18, abs_skip_zero_run
abs_run_lp:
    cbz w12, abs_tok
    cmp w10, w26
    b.ge abs_ret
    add w0, w27, w9
    add w1, w28, w10
    cmp w0, #0
    b.lt abs_run_adv
    cmp w0, w22
    b.ge abs_run_adv
    cmp w1, #0
    b.lt abs_run_adv
    cmp w1, w23
    b.ge abs_run_adv
    umull x4, w1, w24
    add x4, x21, x4
    add x0, x4, w0, uxtw #2
    mov w1, w17
    mov w2, w18
    bl amb_blend_px
abs_run_adv:
    add w9, w9, #1
    cmp w9, w25
    b.lt abs_run_nx
    mov w9, #0
    add w10, w10, #1
abs_run_nx:
    sub w12, w12, #1
    b abs_run_lp

abs_skip_zero_run:
    add w9, w9, w12
    b abs_skip_wrap

    // ---- fmt=2: Lossless raw BGRA32 (circular avatar) ----
abs_fmt2:
    add x20, x11, #16                  // pixel base
    mov w10, #0                        // ry
abs_f2_y:
    cmp w10, w26
    b.ge abs_ret
    add w11, w28, w10                  // py
    cmp w11, #0
    b.lt abs_f2_skip_row
    cmp w11, w23
    b.ge abs_ret
    umull x15, w11, w24
    add x15, x21, x15
    mov w9, #0                         // rx
abs_f2_x:
    cmp w9, w25
    b.ge abs_f2_ny
    ldr w1, [x20], #4                  // BGRA
    lsr w2, w1, #24
    cbz w2, abs_f2_nx
    add w12, w27, w9                   // px
    cmp w12, #0
    b.lt abs_f2_nx
    cmp w12, w22
    b.ge abs_f2_nx
    add x0, x15, w12, uxtw #2
    bl amb_blend_px
abs_f2_nx:
    add w9, w9, #1
    b abs_f2_x
abs_f2_skip_row:
    add x20, x20, w25, uxtw #2
abs_f2_ny:
    add w10, w10, #1
    b abs_f2_y

abs_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// ============================================================================
// amb_draw_giant_slot(w0=is_slot_b, w1=is_tablet, w2=right_shift, w3=top_y,
//                     w4=vfade_bot, w5=top_rgb, w6=mid_rgb, w7=glow_rgb)
// Exact 3-pass smooth v9.2 watermark:
//   Pass 1: 4x bilinear bloom * vfade * 0.24 (additive glow_rgb)
//   Pass 2: 1x native 8bpp RLE mask * vfade * 0.50 (vertical lerp top_rgb->mid_rgb)
//   Pass 3: 1x native 8bpp RLE 4px top rim * vfade * 0.44 (additive top_rgb+68)
// ============================================================================
amb_draw_giant_slot:
    stp x29, x30, [sp, #-0x80]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    ldr x8, [x29, #0x2B8]
    cbz x8, adgs_ret
    // Select giant record offset from AMBA v2 directory
    cbnz w1, adgs_tab
    cbnz w0, adgs_ph_b
    ldr w9, [x8, #0x10]                // giant_a_off
    b adgs_got_rec
adgs_ph_b:
    ldr w9, [x8, #0x14]                // giant_b_off
    b adgs_got_rec
adgs_tab:
    cbnz w0, adgs_tb_b
    ldr w9, [x8, #0x1C]                // giant_a_tab_off
    b adgs_got_rec
adgs_tb_b:
    ldr w9, [x8, #0x20]                // giant_b_tab_off
adgs_got_rec:
    add x20, x8, w9, uxtw              // x20 = giant record
    ldr w9, [x8, #0x18]
    add x28, x8, w9, uxtw              // x28 = vfade_lut[0..255]

    ldrh w25, [x20, #0]                // mask_w
    ldrh w26, [x20, #2]                // mask_h
    // gx = W - mask_w - right_shift
    sub w27, w22, w25
    sub w27, w27, w2                   // x0 = gx

    str w3, [sp, #0x38]                // top_y
    str w4, [sp, #0x3C]                // vfade_bot
    sub w9, w4, w3
    cmp w9, #1
    mov w10, #1
    csel w9, w10, w9, lt
    str w9, [sp, #0x40]                // vfade_span = vfade_bot - top_y
    str w5, [sp, #0x44]                // top_rgb
    str w6, [sp, #0x48]                // mid_rgb
    str w7, [sp, #0x4C]                // glow_rgb

    // Compute rim_rgb = min(255, top_rgb + 68) per channel
    mov w10, #255
    and w11, w5, #0xFF
    add w11, w11, #68
    cmp w11, w10
    csel w12, w10, w11, hi
    ubfx w11, w5, #8, #8
    add w11, w11, #68
    cmp w11, w10
    csel w11, w10, w11, hi
    orr w12, w12, w11, lsl #8
    ubfx w11, w5, #16, #8
    add w11, w11, #68
    cmp w11, w10
    csel w11, w10, w11, hi
    orr w12, w12, w11, lsl #16
    orr w12, w12, #0xFF000000
    str w12, [sp, #0x50]               // rim_rgb

    // ---- Pass 1: 4x bilinear bloom (additive glow_rgb * bloom * vfade * 0.24) ----
    ldrh w13, [x20, #4]                // bw
    ldrh w14, [x20, #6]                // bh
    ldrsh w8, [x20, #8]                // bloom_dx (-48)
    ldrsh w9, [x20, #10]               // bloom_dy (-48)
    add w8, w27, w8                    // bx0
    ldr w10, [sp, #0x38]
    add w9, w10, w9                    // by0
    ldr w10, [x20, #28]                // bloom_off
    add x15, x20, w10, uxtw            // bloom_ptr
    lsl w10, w13, #2                   // full_bw = bw * 4
    lsl w11, w14, #2                   // full_bh = bh * 4
    str w8, [sp, #0x54]                // bx0
    str w9, [sp, #0x58]                // by0
    str w13, [sp, #0x5C]               // bw
    str w14, [sp, #0x60]               // bh
    str x15, [sp, #0x68]               // bloom_ptr

    mov w16, #0                        // dy = 0..full_bh-1
adgs_b_y:
    cmp w16, w11
    b.ge adgs_pass2
    ldr w9, [sp, #0x58]
    add w12, w9, w16                   // py
    cmp w12, #0
    b.lt adgs_b_ny
    cmp w12, w23
    b.ge adgs_pass2
    ldr w8, [sp, #0x3C]                // vfade_bot
    cmp w12, w8
    b.ge adgs_pass2

    // vfade_u8 = vfade_lut[clamp((py - top_y) * 255 / span, 0, 255)]
    ldr w8, [sp, #0x38]
    subs w9, w12, w8
    csel w9, wzr, w9, lt
    mov w8, #255
    mul w9, w9, w8
    ldr w8, [sp, #0x40]
    udiv w9, w9, w8
    cmp w9, #255
    mov w8, #255
    csel w9, w8, w9, hi
    ldrb w8, [x28, w9, uxtw]           // vfade (0..255)
    cbz w8, adgs_b_ny
    // scale_y = (vfade * 61) >> 8  (0.24 * vfade)
    mov w9, #61
    mul w8, w8, w9
    lsr w8, w8, #8
    cbz w8, adgs_b_ny
    str w8, [sp, #0x70]                // row_bloom_scale

    lsr w9, w16, #2                    // sy = dy >> 2
    ldr w13, [sp, #0x5C]               // bw
    ldr x15, [sp, #0x68]
    umull x8, w9, w13
    add x15, x15, x8                   // bloom row ptr
    umull x18, w12, w24
    add x18, x21, x18                  // fb row ptr

    mov w17, #0                        // dx = 0..full_bw-1
adgs_b_x:
    cmp w17, w10
    b.ge adgs_b_ny
    lsr w9, w17, #2                    // sx = dx >> 2
    ldrb w2, [x15, w9, uxtw]
    cbz w2, adgs_b_nx
    ldr w8, [sp, #0x54]
    add w8, w8, w17                    // px
    cmp w8, #0
    b.lt adgs_b_nx
    cmp w8, w22
    b.ge adgs_b_ny
    ldr w9, [sp, #0x70]
    mul w2, w2, w9
    add w2, w2, #128
    lsr w2, w2, #8
    cbz w2, adgs_b_nx
    add x0, x18, w8, uxtw #2
    ldr w1, [sp, #0x4C]                // glow_rgb
    bl amb_add_px
adgs_b_nx:
    add w17, w17, #1
    b adgs_b_x
adgs_b_ny:
    add w16, w16, #1
    b adgs_b_y

    // ---- Pass 2: 1x native 8bpp RLE sharp glyph mask ----
adgs_pass2:
    ldr w8, [x20, #12]                 // mask_rle_off
    ldr w9, [x20, #16]                 // mask_rle_len
    add x15, x20, w8, uxtw             // cursor
    add x16, x15, w9, uxtw             // end
    mov w9, #0                         // rx
    mov w10, #0                        // ry
    mov w17, #-1                       // cached_ry
    mov w18, #0                        // cached_row_color
    str wzr, [sp, #0x70]               // cached_vfade_50

adgs_m_tok:
    cmp x15, x16
    b.hs adgs_pass3
    cmp w10, w26
    b.ge adgs_pass3
    ldrb w11, [x15], #1
    cmp w11, #128
    b.hs adgs_m_run
    add w12, w11, #1                   // literal count
    mov w13, #0
    b adgs_m_emit
adgs_m_run:
    mov w8, #257
    sub w12, w8, w11
    cmp x15, x16
    b.hs adgs_pass3
    ldrb w14, [x15], #1
    mov w13, #1
    cbnz w14, adgs_m_emit
    // Fast skip transparent run!
    add w9, w9, w12
adgs_m_skip:
    cmp w9, w25
    b.lt adgs_m_tok
    sub w9, w9, w25
    add w10, w10, #1
    b adgs_m_skip

adgs_m_emit:
    cbz w12, adgs_m_tok
    cmp w10, w26
    b.ge adgs_pass3
    cbnz w13, adgs_m_got
    cmp x15, x16
    b.hs adgs_pass3
    ldrb w14, [x15], #1
adgs_m_got:
    cbz w14, adgs_m_adv
    // Recompute row color & vfade only when ry changes!
    cmp w10, w17
    b.eq adgs_m_row_ok
    mov w17, w10
    ldr w8, [sp, #0x38]
    add w0, w8, w10                    // py
    ldr w8, [sp, #0x3C]
    cmp w0, w8
    b.ge adgs_m_zero_row
    mov w8, #255
    mul w2, w10, w8
    ldr w8, [sp, #0x40]
    udiv w2, w2, w8
    cmp w2, #255
    mov w8, #255
    csel w2, w8, w2, hi
    ldrb w8, [x28, w2, uxtw]           // vfade
    lsr w8, w8, #1                     // * 0.50
    str w8, [sp, #0x70]
    ldr w0, [sp, #0x44]                // top_rgb
    ldr w1, [sp, #0x48]                // mid_rgb
    bl amb_lerp_rgb
    mov w18, w0
    b adgs_m_row_ok
adgs_m_zero_row:
    str wzr, [sp, #0x70]
adgs_m_row_ok:
    ldr w8, [sp, #0x70]
    cbz w8, adgs_m_adv
    add w0, w27, w9                    // px
    cmp w0, #0
    b.lt adgs_m_adv
    cmp w0, w22
    b.ge adgs_m_adv
    ldr w1, [sp, #0x38]
    add w1, w1, w10                    // py
    cmp w1, #0
    b.lt adgs_m_adv
    cmp w1, w23
    b.ge adgs_m_adv
    mul w2, w14, w8
    add w2, w2, #128
    lsr w2, w2, #8
    cbz w2, adgs_m_adv
    umull x4, w1, w24
    add x4, x21, x4
    add x0, x4, w0, uxtw #2
    mov w1, w18
    bl amb_blend_px
adgs_m_adv:
    add w9, w9, #1
    cmp w9, w25
    b.lt adgs_m_nx
    mov w9, #0
    add w10, w10, #1
adgs_m_nx:
    sub w12, w12, #1
    b adgs_m_emit

    // ---- Pass 3: 1x native 8bpp RLE 4px top rim highlight (additive rim_rgb * rim * vfade * 0.44) ----
adgs_pass3:
    ldr w8, [x20, #20]                 // rim_rle_off
    ldr w9, [x20, #24]                 // rim_rle_len
    add x15, x20, w8, uxtw
    add x16, x15, w9, uxtw
    mov w9, #0
    mov w10, #0
    mov w17, #-1
    str wzr, [sp, #0x70]

adgs_r_tok:
    cmp x15, x16
    b.hs adgs_ret
    cmp w10, w26
    b.ge adgs_ret
    ldrb w11, [x15], #1
    cmp w11, #128
    b.hs adgs_r_run
    add w12, w11, #1
    mov w13, #0
    b adgs_r_emit
adgs_r_run:
    mov w8, #257
    sub w12, w8, w11
    cmp x15, x16
    b.hs adgs_ret
    ldrb w14, [x15], #1
    mov w13, #1
    cbnz w14, adgs_r_emit
    add w9, w9, w12
adgs_r_skip:
    cmp w9, w25
    b.lt adgs_r_tok
    sub w9, w9, w25
    add w10, w10, #1
    b adgs_r_skip

adgs_r_emit:
    cbz w12, adgs_r_tok
    cmp w10, w26
    b.ge adgs_ret
    cbnz w13, adgs_r_got
    cmp x15, x16
    b.hs adgs_ret
    ldrb w14, [x15], #1
adgs_r_got:
    cbz w14, adgs_r_adv
    cmp w10, w17
    b.eq adgs_r_row_ok
    mov w17, w10
    ldr w8, [sp, #0x38]
    add w0, w8, w10
    ldr w8, [sp, #0x3C]
    cmp w0, w8
    b.ge adgs_r_zrow
    mov w8, #255
    mul w2, w10, w8
    ldr w8, [sp, #0x40]
    udiv w2, w2, w8
    cmp w2, #255
    mov w8, #255
    csel w2, w8, w2, hi
    ldrb w8, [x28, w2, uxtw]
    mov w0, #112                       // 0.44 * 255
    mul w8, w8, w0
    lsr w8, w8, #8
    str w8, [sp, #0x70]
    b adgs_r_row_ok
adgs_r_zrow:
    str wzr, [sp, #0x70]
adgs_r_row_ok:
    ldr w8, [sp, #0x70]
    cbz w8, adgs_r_adv
    add w0, w27, w9
    cmp w0, #0
    b.lt adgs_r_adv
    cmp w0, w22
    b.ge adgs_r_adv
    ldr w1, [sp, #0x38]
    add w1, w1, w10
    cmp w1, #0
    b.lt adgs_r_adv
    cmp w1, w23
    b.ge adgs_r_adv
    mul w2, w14, w8
    add w2, w2, #128
    lsr w2, w2, #8
    cbz w2, adgs_r_adv
    umull x4, w1, w24
    add x4, x21, x4
    add x0, x4, w0, uxtw #2
    ldr w1, [sp, #0x50]                // rim_rgb
    bl amb_add_px
adgs_r_adv:
    add w9, w9, #1
    cmp w9, w25
    b.lt adgs_r_nx
    mov w9, #0
    add w10, w10, #1
adgs_r_nx:
    sub w12, w12, #1
    b adgs_r_emit

adgs_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x80
    ret

// ============================================================================
// amb_utf8_next(x0=ptr) -> w0=codepoint (0 at NUL), x1=next_ptr
// Clobbers w2, w3 only.
// ============================================================================
amb_utf8_next:
    mov x4, x0
    ldrb w2, [x4]
    cbz w2, aun_nul
    cmp w2, #0x80
    b.lo aun_1
    cmp w2, #0xE0
    b.lo aun_2
    // 3-byte UTF-8 (BMP CJK / arrows / symbols)
    and w0, w2, #0x0F
    ldrb w3, [x4, #1]
    and w3, w3, #0x3F
    orr w0, w3, w0, lsl #6
    ldrb w3, [x4, #2]
    and w3, w3, #0x3F
    orr w0, w3, w0, lsl #6
    add x1, x4, #3
    ret
aun_2:
    and w0, w2, #0x1F
    ldrb w3, [x4, #1]
    and w3, w3, #0x3F
    orr w0, w3, w0, lsl #6
    add x1, x4, #2
    ret
aun_1:
    mov w0, w2
    add x1, x4, #1
    ret
aun_nul:
    mov w0, #0
    mov x1, x4
    ret

// ============================================================================
// amb_get_font_ptr(w0=font_id) -> x0 = font_ptr (or 0)
// Clobbers w8..w11 only.
// ============================================================================
amb_get_font_ptr:
    ldr x8, [x29, #0x2B8]
    cbz x8, agfp_z
    ldr w9, [x8, #0x08]                // font_count
    cmp w0, w9
    b.hs agfp_z
    ldr w10, [x8, #0x0C]               // font_tbl_off
    add x10, x8, w10, uxtw
    ldr w11, [x10, w0, uxtw #2]
    add x0, x8, w11, uxtw
    ret
agfp_z:
    mov x0, #0
    ret

// ============================================================================
// amb_find_glyph(x0=font_ptr, w1=cp) -> x0 = GlyphRec ptr (or 0)
// Binary search in sorted u16 cp_tbl. Clobbers w2..w7, x8, x9.
// ============================================================================
amb_find_glyph:
    ldrh w2, [x0, #0]                  // glyph_count
    cbz w2, afg_none
    ldr w3, [x0, #8]                   // cp_tbl_off
    add x8, x0, w3, uxtw               // cp_tbl base
    mov w4, #0                         // lo
    sub w5, w2, #1                     // hi
afg_lp:
    cmp w4, w5
    b.gt afg_none
    add w6, w4, w5
    lsr w6, w6, #1                     // mid
    ldrh w7, [x8, w6, uxtw #1]
    cmp w7, w1
    b.eq afg_hit
    b.lo afg_up
    sub w5, w6, #1
    b afg_lp
afg_up:
    add w4, w6, #1
    b afg_lp
afg_hit:
    ldr w3, [x0, #12]                  // rec_tbl_off
    add x9, x0, w3, uxtw
    mov w7, #12
    umull x3, w6, w7
    add x0, x9, x3
    ret
afg_none:
    mov x0, #0
    ret

// ============================================================================
// amb_measure_text(x0=utf8_ptr, w1=font_id) -> w0 = pixel width
// ============================================================================
amb_measure_text:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    str x27, [sp, #0x20]
    mov x25, x0                        // str cursor
    mov w0, w1
    bl amb_get_font_ptr
    cbz x0, amt_z
    mov x26, x0                        // font_ptr
    mov w27, #0                        // total_w
amt_lp:
    mov x0, x25
    bl amb_utf8_next
    cbz w0, amt_done
    mov x25, x1
    mov w1, w0
    mov x0, x26
    bl amb_find_glyph
    cbz x0, amt_sp
    ldrb w8, [x0, #8]                  // advance
    add w27, w27, w8
    b amt_lp
amt_sp:
    ldrh w8, [x26, #6]                 // space_adv
    add w27, w27, w8
    b amt_lp
amt_done:
    mov w0, w27
    b amt_ret
amt_z:
    mov w0, #0
amt_ret:
    ldr x27, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_draw_text_vc(x0=utf8_ptr, w1=x, w2=cy, w3=font_id, w4=color)
// Draws 4bpp anti-aliased UTF-8 string vertically centered on cy.
// ============================================================================
amb_draw_text_vc:
    stp x29, x30, [sp, #-0x60]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov x25, x0                        // str cursor
    mov w26, w1                        // pen_x
    mov w27, w2                        // cy
    str w4, [sp, #0x38]                // color
    mov w0, w3
    bl amb_get_font_ptr
    cbz x0, adtv_ret
    mov x20, x0                        // font_ptr
    ldr w8, [x20, #16]                 // data_off
    add x28, x20, w8, uxtw             // font pix data base

adtv_ch:
    mov x0, x25
    bl amb_utf8_next
    cbz w0, adtv_ret
    mov x25, x1
    mov w1, w0
    mov x0, x20
    bl amb_find_glyph
    cbz x0, adtv_sp
    mov x15, x0                        // GlyphRec ptr
    ldrb w12, [x15, #4]                // bw
    ldrb w13, [x15, #5]                // bh
    ldrb w14, [x15, #8]                // advance
    cbz w12, adtv_adv
    cbz w13, adtv_adv

    ldr w8, [x15, #0]                  // pix_off
    add x16, x28, w8, uxtw             // glyph data ptr
    ldrsb w8, [x15, #6]                // xoff
    ldrsb w9, [x15, #7]                // yoff (relative to cy!)
    ldrb w17, [x15, #9]                // row_bytes
    add w8, w26, w8                    // gx0
    add w9, w27, w9                    // gy0
    str w8, [sp, #0x3C]
    str w14, [sp, #0x40]

    mov w10, #0                        // ry
adtv_gy:
    cmp w10, w13
    b.ge adtv_done_g
    add w11, w9, w10                   // py
    cmp w11, #0
    b.lt adtv_gny
    cmp w11, w23
    b.ge adtv_done_g
    umull x18, w11, w24
    add x18, x21, x18
    umull x3, w10, w17
    add x3, x16, x3                    // glyph row ptr
    ldr w1, [sp, #0x38]                // color
    ldr w8, [sp, #0x3C]                // gx0
    mov w11, #0                        // rx
adtv_gx:
    cmp w11, w12
    b.ge adtv_gny
    lsr w4, w11, #1
    ldrb w5, [x3, w4, uxtw]
    tst w11, #1
    b.ne adtv_lo
    lsr w2, w5, #4
    b adtv_got_a
adtv_lo:
    and w2, w5, #0x0F
adtv_got_a:
    cbz w2, adtv_gnx
    add w4, w8, w11                    // px
    cmp w4, #0
    b.lt adtv_gnx
    cmp w4, w22
    b.ge adtv_gny
    // Map 4-bit alpha (0..15) -> exact 8-bit alpha (a | (a << 4)) = 0..255!
    orr w2, w2, w2, lsl #4
    add x0, x18, w4, uxtw #2
    // Preserve x3, w8, w9, w10, w11, w12, w13 across amb_blend_px (clobbers w3..w7 -> save x3!)
    str x3, [sp, #0x48]
    bl amb_blend_px
    ldr x3, [sp, #0x48]
adtv_gnx:
    add w11, w11, #1
    b adtv_gx
adtv_gny:
    add w10, w10, #1
    b adtv_gy

adtv_done_g:
    ldr w14, [sp, #0x40]
adtv_adv:
    add w26, w26, w14
    b adtv_ch
adtv_sp:
    ldrh w14, [x20, #6]
    add w26, w26, w14
    b adtv_ch

adtv_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

// ============================================================================
// amb_draw_text_center(x0=utf8_ptr, w1=cx, w2=cy, w3=font_id, w4=color)
// amb_draw_text_right (x0=utf8_ptr, w1=xr, w2=cy, w3=font_id, w4=color)
// ============================================================================
amb_draw_text_center:
    stp x29, x30, [sp, #-0x30]!
    str x0, [sp, #0x10]
    stp w1, w2, [sp, #0x18]
    stp w3, w4, [sp, #0x20]
    mov w1, w3
    bl amb_measure_text
    mov w8, w0
    ldr x0, [sp, #0x10]
    ldp w1, w2, [sp, #0x18]
    ldp w3, w4, [sp, #0x20]
    sub w1, w1, w8, lsr #1
    bl amb_draw_text_vc
    ldp x29, x30, [sp], #0x30
    ret

amb_draw_text_right:
    stp x29, x30, [sp, #-0x30]!
    str x0, [sp, #0x10]
    stp w1, w2, [sp, #0x18]
    stp w3, w4, [sp, #0x20]
    mov w1, w3
    bl amb_measure_text
    mov w8, w0
    ldr x0, [sp, #0x10]
    ldp w1, w2, [sp, #0x18]
    ldp w3, w4, [sp, #0x20]
    sub w1, w1, w8
    bl amb_draw_text_vc
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_draw_ios_switch(w0=xr, w1=cy, w2=is_on, w3=is_sel)
// Exact v9.2 compact iOS toggle switch: 84 x 44, knob r=15.
// ============================================================================
amb_draw_ios_switch:
    stp x29, x30, [sp, #-0x30]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]
    mov w25, w0                        // xr
    mov w26, w1                        // cy
    mov w27, w2                        // is_on
    mov w28, w3                        // is_sel

    sub w0, w25, #84                   // x0
    sub w1, w26, #22                   // y0
    mov w2, #84
    mov w3, #44
    mov w4, #22
    cbz w27, adis_off
    // ON fill: selected (56,214,138)=0x38D68A, normal (42,186,116)=0x2ABA74
    cbnz w28, adis_on_sel
    movz w5, #0xBA74
    movk w5, #0xFF2A, lsl #16
    b adis_on_fill
adis_on_sel:
    movz w5, #0xD68A
    movk w5, #0xFF38, lsl #16
adis_on_fill:
    mov w6, #255
    bl amb_fill_rrect_a
    // ON border (128,236,178) = 0x80ECB2
    sub w0, w25, #84
    sub w1, w26, #22
    mov w2, #84
    mov w3, #44
    mov w4, #22
    movz w5, #0xECB2
    movk w5, #0xFF80, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a
    // ON knob right: cx = xr - 22, r = 15, white
    sub w0, w25, #22
    mov w1, w26
    mov w2, #15
    movz w3, #0xFFFF
    movk w3, #0xFFFF, lsl #16
    bl amb_fill_circle
    b adis_ret

adis_off:
    // OFF fill (34,44,64)=0x222C40, border (58,72,100)=0x3A4864
    movz w5, #0x2C40
    movk w5, #0xFF22, lsl #16
    mov w6, #255
    bl amb_fill_rrect_a
    sub w0, w25, #84
    sub w1, w26, #22
    mov w2, #84
    mov w3, #44
    mov w4, #22
    movz w5, #0x4864
    movk w5, #0xFF3A, lsl #16
    mov w6, #255
    mov w7, #2
    bl amb_stroke_rrect_a
    // OFF knob left: cx = xr - 62, r = 15, (164,180,204)=0xA4B4CC
    sub w0, w25, #62
    mov w1, w26
    mov w2, #15
    movz w3, #0xB4CC
    movk w3, #0xFFA4, lsl #16
    bl amb_fill_circle

adis_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ============================================================================
// amb_draw_retry_dots(w0=xr, w1=cy, w2=tries, w3=is_crash)
// Exact v9.2 retry indicator: 7 dots (r=6, gap=19) + "N/7" right-aligned at xr.
// ============================================================================
amb_draw_retry_dots:
    stp x29, x30, [sp, #-0x40]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]

    mov w25, w0                        // xr
    mov w26, w1                        // cy
    cmp w2, #7
    mov w8, #7
    csel w27, w8, w2, hi               // tries clamped 0..7
    mov w28, w3                        // is_crash

    // Build "N/7" NUL-terminated on stack [sp, #0x30]
    add w8, w27, #0x30
    strb w8, [sp, #0x30]
    mov w8, #0x2F                      // '/'
    strb w8, [sp, #0x31]
    mov w8, #0x37                      // '7'
    strb w8, [sp, #0x32]
    strb wzr, [sp, #0x33]

    // Measure "N/7" in FN_MONO_22B
    add x0, sp, #0x30
    mov w1, #{FN_MONO_22B}
    bl amb_measure_text
    str w0, [sp, #0x34]                // lw

    // Draw "N/7" right-aligned at xr
    add x0, sp, #0x30
    mov w1, w25
    mov w2, w26
    mov w3, #{FN_MONO_22B}
    cbnz w28, adrd_tc_cr
    movz w4, #0xD4EC                   // (196,212,236)
    movk w4, #0xFFC4, lsl #16
    b adrd_tc_go
adrd_tc_cr:
    movz w4, #0xC6B0                   // (255,198,176)
    movk w4, #0xFFFF, lsl #16
adrd_tc_go:
    bl amb_draw_text_right

    // start_x = xr - lw - 22 - 6*19
    ldr w8, [sp, #0x34]
    sub w14, w25, w8
    sub w14, w14, #136
    mov w15, #0                        // i = 0..6
adrd_lp:
    cmp w15, #7
    b.ge adrd_ret
    mov w8, #19
    madd w0, w15, w8, w14              // cx
    mov w1, w26
    mov w2, #6
    cmp w15, w27
    b.ge adrd_empty
    cbnz w28, adrd_fc_cr
    movz w3, #0xB6FF                   // (98,182,255)
    movk w3, #0xFF62, lsl #16
    b adrd_f_go
adrd_fc_cr:
    movz w3, #0x7C6C                   // (255,124,108)
    movk w3, #0xFFFF, lsl #16
adrd_f_go:
    str w14, [sp, #0x38]
    str w15, [sp, #0x3C]
    bl amb_fill_circle
    ldr w14, [sp, #0x38]
    ldr w15, [sp, #0x3C]
    b adrd_nx
adrd_empty:
    cbnz w28, adrd_ec_cr
    movz w3, #0x4A60                   // (62,74,96)
    movk w3, #0xFF3E, lsl #16
    b adrd_e_go
adrd_ec_cr:
    movz w3, #0x3E44                   // (128,62,68)
    movk w3, #0xFF80, lsl #16
adrd_e_go:
    mov w4, #2
    str w14, [sp, #0x38]
    str w15, [sp, #0x3C]
    bl amb_stroke_circle
    ldr w14, [sp, #0x38]
    ldr w15, [sp, #0x3C]
adrd_nx:
    add w15, w15, #1
    b adrd_lp

adrd_ret:
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    ret

// ============================================================================
// amb_draw_key_hint(x0=nav_str, x1=cfm_str, w2=cx_or_left, w3=cy, w4=flags)
// flags: bit0=crimson, bit1=left_aligned (w2 is left_x instead of center)
// ============================================================================
amb_draw_key_hint:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov x25, x0                        // nav_str
    mov x26, x1                        // cfm_str
    mov w27, w2                        // cx_or_left
    mov w28, w3                        // cy
    mov w20, w4                        // flags

    mov x0, x25
    mov w1, #{FN_DESC_22}
    bl amb_measure_text
    str w0, [sp, #0x38]                // w_nav
    mov x0, x26
    mov w1, #{FN_DESC_22}
    bl amb_measure_text
    str w0, [sp, #0x3C]                // w_cfm

    // total_w = 72 + 12 + w_nav + 36 + 50 + 12 + w_cfm = 182 + w_nav + w_cfm
    ldr w8, [sp, #0x38]
    ldr w9, [sp, #0x3C]
    add w10, w8, w9
    add w10, w10, #182
    tbnz w20, #1, adkh_left
    sub w14, w27, w10, lsr #1          // x = cx - total_w/2
    b adkh_go
adkh_left:
    mov w14, w27
adkh_go:
    str w14, [sp, #0x40]
    // Up/Down keycap (72x40)
    tbnz w20, #0, adkh_ud_r
    mov w0, #{SP_KEY_UD_BLUE}
    b adkh_ud_b
adkh_ud_r:
    mov w0, #{SP_KEY_UD_RED}
adkh_ud_b:
    add w1, w14, #36
    mov w2, w28
    bl amb_blit_sprite

    // nav_label
    ldr w14, [sp, #0x40]
    add w14, w14, #84                  // 72 + 12
    str w14, [sp, #0x40]
    mov x0, x25
    mov w1, w14
    mov w2, w28
    mov w3, #{FN_DESC_22}
    tbnz w20, #0, adkh_tc_r1
    movz w4, #0x9EB8                   // (142,158,184)
    movk w4, #0xFF8E, lsl #16
    b adkh_tc_g1
adkh_tc_r1:
    movz w4, #0x868C                   // (176,134,140)
    movk w4, #0xFFB0, lsl #16
adkh_tc_g1:
    bl amb_draw_text_vc

    // Center dot
    ldr w14, [sp, #0x40]
    ldr w8, [sp, #0x38]
    add w14, w14, w8
    add w14, w14, #18
    str w14, [sp, #0x40]
    mov w0, w14
    mov w1, w28
    mov w2, #3
    tbnz w20, #0, adkh_dc_r
    movz w3, #0x5C76                   // (76,92,118)
    movk w3, #0xFF4C, lsl #16
    b adkh_dc_g
adkh_dc_r:
    movz w3, #0x484E                   // (116,72,78)
    movk w3, #0xFF74, lsl #16
adkh_dc_g:
    bl amb_fill_circle

    // Power keycap (50x40)
    ldr w14, [sp, #0x40]
    add w14, w14, #18
    str w14, [sp, #0x40]
    tbnz w20, #0, adkh_pw_r
    mov w0, #{SP_KEY_PW_BLUE}
    b adkh_pw_b
adkh_pw_r:
    mov w0, #{SP_KEY_PW_RED}
adkh_pw_b:
    add w1, w14, #25
    mov w2, w28
    bl amb_blit_sprite

    // confirm_label
    ldr w14, [sp, #0x40]
    add w1, w14, #62                   // 50 + 12
    mov x0, x26
    mov w2, w28
    mov w3, #{FN_DESC_22}
    tbnz w20, #0, adkh_tc_r2
    movz w4, #0x9EB8
    movk w4, #0xFF8E, lsl #16
    b adkh_tc_g2
adkh_tc_r2:
    movz w4, #0x868C
    movk w4, #0xFFB0, lsl #16
adkh_tc_g2:
    bl amb_draw_text_vc

    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_draw_signature(w0=cx_or_right, w1=cy, w2=flags)
// Draws "Designed by MengWanYu" + GitHub Octocat on the RIGHT.
// flags: bit0=crimson, bit1=right_aligned
// ============================================================================
amb_draw_signature:
    stp x29, x30, [sp, #-0x40]!
    stp x25, x26, [sp, #0x10]
    stp x27, x28, [sp, #0x20]
    mov w25, w0                        // cx_or_right
    mov w26, w1                        // cy
    mov w27, w2                        // flags

    adr x0, as_sig
    mov w1, #{FN_DESC_22}
    bl amb_measure_text
    mov w28, w0                        // tw
    add w9, w28, #34                   // total_w = tw + 10 + 24

    tbnz w27, #1, adsg_right
    sub w14, w25, w9, lsr #1
    b adsg_go
adsg_right:
    sub w14, w25, w9
adsg_go:
    str w14, [sp, #0x30]
    adr x0, as_sig
    mov w1, w14
    mov w2, w26
    mov w3, #{FN_DESC_22}
    tbnz w27, #0, adsg_cr
    movz w4, #0x86A2                   // (118,134,162)
    movk w4, #0xFF76, lsl #16
    b adsg_tx
adsg_cr:
    movz w4, #0x6A70                   // (144,106,112)
    movk w4, #0xFF90, lsl #16
adsg_tx:
    bl amb_draw_text_vc

    ldr w14, [sp, #0x30]
    add w1, w14, w28
    add w1, w1, #22                    // gap 10 + half(24)
    mov w2, w26
    tbnz w27, #0, adsg_gh_r
    mov w0, #{SP_GITHUB_BLUE}
    b adsg_gh_go
adsg_gh_r:
    mov w0, #{SP_GITHUB_RED}
adsg_gh_go:
    bl amb_blit_sprite

    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    ret

// ============================================================================
// Offscreen single-row backbuffer redirect:
//   amb_rowbuf_begin(w0=rx, w1=ry, w2=rw, w3=rh)
//   amb_rowbuf_commit()
// Redirects (x21=fb_va, x24=stride_bytes) to the cached row backbuffer so every
// existing primitive draws offscreen with 0 pixel formula changes, then copies
// scanlines into the real framebuffer via 16-byte ldp/stp bursts.
// Gracefully falls back to direct-to-FB drawing if rowbuf_ptr == 0 or need > cap.
// ============================================================================
amb_rowbuf_begin:
    str wzr, [x29, #0x2F0]             // rb_active = 0 (default: direct-to-FB)
    cmp w2, #1
    b.lt arbb_ret
    cmp w3, #1
    b.lt arbb_ret
    cmp w0, #0
    b.lt arbb_ret
    cmp w1, #0
    b.lt arbb_ret
    add w8, w0, w2
    cmp w8, w22
    b.gt arbb_ret
    add w8, w1, w3
    cmp w8, w23
    b.gt arbb_ret

    ldr x9, [x29, #0x2C0]              // rowbuf_ptr
    cbz x9, arbb_ret
    ldr w10, [x29, #0x2C8]             // rowbuf_cap
    lsl w11, w2, #2                    // stride_buf = rw * 4
    umull x12, w11, w3                 // need = rw * rh * 4
    cmp x12, x10
    b.hi arbb_ret

    str x21, [x29, #0x2D0]             // saved_fb_va
    str x24, [x29, #0x2D8]             // saved_stride
    str w0, [x29, #0x2E0]              // rb_rx
    str w1, [x29, #0x2E4]              // rb_ry
    str w2, [x29, #0x2E8]              // rb_rw
    str w3, [x29, #0x2EC]              // rb_rh
    mov w8, #1
    str w8, [x29, #0x2F0]              // rb_active = 1

    mov x24, x11                       // stride_bytes = rw * 4
    umull x12, w1, w11                 // ry * stride_buf
    add x12, x12, w0, uxtw #2          // + rx * 4
    sub x21, x9, x12                   // virtual fb_va so fb + py*stride + px*4 == buf + (py-ry)*stride_buf + (px-rx)*4
arbb_ret:
    ret

amb_rowbuf_commit:
    ldr w8, [x29, #0x2F0]
    cbz w8, arbc_ret
    str wzr, [x29, #0x2F0]
    ldr x21, [x29, #0x2D0]             // restore real fb_va
    ldr x24, [x29, #0x2D8]             // restore real stride_bytes

    ldr x0, [x29, #0x2C0]              // src cursor in rowbuf
    ldr w1, [x29, #0x2E0]              // rx
    ldr w2, [x29, #0x2E4]              // ry
    ldr w3, [x29, #0x2E8]              // rw
    ldr w4, [x29, #0x2EC]              // rh
    umull x5, w2, w24
    add x5, x21, x5
    add x5, x5, w1, uxtw #2            // dst_row = real_fb + ry*stride + rx*4

arbc_y:
    cbz w4, arbc_ret
    mov x6, x5                         // dst cursor
    mov w7, w3                         // remaining pixels
arbc_x4:
    cmp w7, #4
    b.lo arbc_x1
    ldp x8, x9, [x0], #16
    stp x8, x9, [x6], #16
    sub w7, w7, #4
    b arbc_x4
arbc_x1:
    cbz w7, arbc_ny
    ldr w8, [x0], #4
    str w8, [x6], #4
    sub w7, w7, #1
    b arbc_x1
arbc_ny:
    add x5, x5, x24
    sub w4, w4, #1
    b arbc_y
arbc_ret:
    ret

// ============================================================================
// amb_restore_vgrad_band(w0=rx, w1=ry, w2=rw, w3=rh, w4=grad_y0, w5=grad_h, w6=c_top, w7=c_bot)
// Restores exact pixel-identical vertical gradient backdrop inside a modal button band.
// ============================================================================
amb_restore_vgrad_band:
    stp x29, x30, [sp, #-0x50]!
    stp x20, x25, [sp, #0x10]
    stp x26, x27, [sp, #0x20]
    str x28, [sp, #0x30]

    mov w25, w0                        // rx
    mov w26, w1                        // ry
    mov w27, w2                        // rw
    add w28, w1, w3                    // y_end
    mov w20, w4                        // grad_y0
    sub w8, w5, #1
    str w8, [sp, #0x38]                // denom = grad_h - 1
    str w6, [sp, #0x3C]                // c_top
    str w7, [sp, #0x40]                // c_bot

    mov w14, w26
arvb_y:
    cmp w14, w28
    b.ge arvb_ret
    sub w2, w14, w20
    mov w8, #255
    mul w2, w2, w8
    ldr w8, [sp, #0x38]
    udiv w2, w2, w8
    ldr w0, [sp, #0x3C]
    ldr w1, [sp, #0x40]
    bl amb_lerp_rgb
    umull x18, w14, w24
    add x18, x21, x18
    add x18, x18, w25, uxtw #2
    mov w9, w27
arvb_x:
    cbz w9, arvb_ny
    str w0, [x18], #4
    sub w9, w9, #1
    b arvb_x
arvb_ny:
    add w14, w14, #1
    b arvb_y
arvb_ret:
    ldr x28, [sp, #0x30]
    ldp x26, x27, [sp, #0x20]
    ldp x20, x25, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// amb_blend_rle_4bpp(w0=x, w1=y, w2=w, w3=h, w4=color, x5=rle_ptr)
// Zero-RAM streaming PackBits RLE 4-bit alpha blitter (for EVT_EARLY_INIT).
// Produces pixel-identical output to Classic ABL blend_4bpp.
// ============================================================================
amb_blend_rle_4bpp:
    stp x29, x30, [sp, #-0x60]!
    stp x19, x20, [sp, #0x10]
    stp x25, x26, [sp, #0x20]
    stp x27, x28, [sp, #0x30]

    cmp w2, #1
    b.lt abr4_done
    cmp w3, #1
    b.lt abr4_done
    add w6, w0, w2
    cmp w6, w22
    b.hi abr4_done
    add w6, w1, w3
    cmp w6, w23
    b.hi abr4_done

    mov w25, w0
    mov w26, w1
    mov w27, w2
    add w28, w2, #1
    lsr w28, w28, #1
    mul w19, w28, w3
    str w4, [sp, #0x40]
    mov x20, x5
    mov w10, #0

abr4_tok:
    cmp w10, w19
    b.hs abr4_done
    ldrb w11, [x20], #1
    cmp w11, #128
    b.hs abr4_run
    add w12, w11, #1
    mov w13, #0
    b abr4_emit
abr4_run:
    mov w8, #257
    sub w12, w8, w11
    ldrb w14, [x20], #1
    mov w13, #1
    cbnz w14, abr4_emit
    add w10, w10, w12
    b abr4_tok

abr4_emit:
    cbz w12, abr4_tok
    cmp w10, w19
    b.hs abr4_done
    cbnz w13, abr4_got_b
    ldrb w14, [x20], #1
abr4_got_b:
    cbz w14, abr4_next_b
    udiv w0, w10, w28
    msub w1, w0, w28, w10
    add w2, w26, w0
    umull x8, w2, w24
    add x8, x21, x8
    lsl w3, w1, #1
    add w4, w25, w3
    ldr w5, [sp, #0x40]
    and w5, w5, #0x00FFFFFF

    lsr w2, w14, #4
    cbz w2, abr4_lo_nib
    add x0, x8, w4, uxtw #2
    mov w1, w5
    bl abr4_blend_nib
abr4_lo_nib:
    and w2, w14, #0x0F
    cbz w2, abr4_next_b
    udiv w0, w10, w28
    msub w1, w0, w28, w10
    lsl w3, w1, #1
    add w3, w3, #1
    cmp w3, w27
    b.hs abr4_next_b
    add w4, w25, w3
    ldr w1, [sp, #0x40]
    add x0, x8, w4, uxtw #2
    bl abr4_blend_nib

abr4_next_b:
    add w10, w10, #1
    sub w12, w12, #1
    b abr4_emit

abr4_done:
    ldp x27, x28, [sp, #0x30]
    ldp x25, x26, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

abr4_blend_nib:
    ldr w3, [x0]
    and w4, w3, #0xFF
    and w5, w1, #0xFF
    sub w5, w5, w4
    mul w5, w5, w2
    lsr w5, w5, #4
    add w4, w4, w5
    and w6, w4, #0xFF
    ubfx w4, w3, #8, #8
    ubfx w5, w1, #8, #8
    sub w5, w5, w4
    mul w5, w5, w2
    lsr w5, w5, #4
    add w4, w4, w5
    and w4, w4, #0xFF
    orr w6, w6, w4, lsl #8
    ubfx w4, w3, #16, #8
    ubfx w5, w1, #16, #8
    sub w5, w5, w4
    mul w5, w5, w2
    lsr w5, w5, #4
    add w4, w4, w5
    and w4, w4, #0xFF
    orr w6, w6, w4, lsl #16
    orr w6, w6, #0xFF000000
    str w6, [x0]
    ret
"""
