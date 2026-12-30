#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_pro_parts/gfx.py -- Var lookup, formatting, and framebuffer drawing primitives."""
from __future__ import annotations

from core.fbui_pro_parts.symbols import API_VARLIST_PTR


def emit_gfx_primitives() -> str:
    """Emit lookup_var, fmt_u32_dec, buf_copy, fill_rect, draw_ascii, draw_1bpp, blend_4bpp."""
    return f"""
// ============================================================================
// lookup_var(x0=key_cstr) -> x0 = value_cstr or 0 (walks fastboot_publish varlist)
// ============================================================================
lookup_var:
    ldr x8, [x19, #{API_VARLIST_PTR}]
    cbz x8, lv_null
    ldr x9, [x8]
    mov w10, #64
lv_node:
    cbz x9, lv_null
    cbz w10, lv_null
    sub w10, w10, #1
    ldr x11, [x9, #8]
    cbz x11, lv_next
    mov x12, x0
    mov x13, x11
    mov w14, #32
lv_cmp:
    cbz w14, lv_next
    ldrb w15, [x12], #1
    ldrb w16, [x13], #1
    cmp w15, w16
    b.ne lv_next
    cbz w15, lv_hit
    sub w14, w14, #1
    b lv_cmp
lv_hit:
    ldr x0, [x9, #16]
    ret
lv_next:
    ldr x9, [x9]
    b lv_node
lv_null:
    mov x0, #0
    ret

// ============================================================================
// fmt_u32_dec(x0=dst, w9=val) -> x0 = new dst (decimal up to 6 digits)
// ============================================================================
fmt_u32_dec:
    mov w10, #10
    sub sp, sp, #0x20
    mov x11, sp
    mov w12, #0
fud_div:
    udiv w13, w9, w10
    msub w14, w13, w10, w9
    add w14, w14, #0x30
    strb w14, [x11, w12, uxtw]
    add w12, w12, #1
    mov w9, w13
    cbz w9, fud_emit
    cmp w12, #6
    b.lo fud_div
fud_emit:
    sub w12, w12, #1
    ldrb w14, [x11, w12, uxtw]
    strb w14, [x0], #1
    cbnz w12, fud_emit
    strb wzr, [x0]
    add sp, sp, #0x20
    ret

// ============================================================================
// buf_copy(x0=dst, x1=src) -> x0 = new dst at NUL (bounded 48 chars)
// ============================================================================
buf_copy:
    mov w8, #48
bc_lp:
    cbz w8, bc_end
    ldrb w9, [x1], #1
    cbz w9, bc_end
    strb w9, [x0], #1
    sub w8, w8, #1
    b bc_lp
bc_end:
    strb wzr, [x0]
    ret

// ============================================================================
// fill_rect(w0=x, w1=y, w2=rw, w3=rh, w4=color)
// ============================================================================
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

// ============================================================================
// draw_ascii(w0=x, w1=y, w2=scale, w3=color, x4=cstr) using 8x16 OPPO/ABL font
// ============================================================================
draw_ascii:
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
    adr x11, font_8x16
    mov w14, #0
da_char:
    cmp w14, #64
    b.hs da_done
    ldrb w12, [x10], #1
    cbz w12, da_done
    cmp w12, #0x20
    b.lo da_space
    cmp w12, #0x7E
    b.hi da_space
    sub w12, w12, #0x20
    b da_glyph
da_space:
    mov w12, #0
da_glyph:
    lsl x13, x12, #4
    add x13, x11, x13
    mov x15, #0
da_row:
    cmp x15, #16
    b.hs da_next_char
    ldrb w16, [x13, x15]
    cbz w16, da_next_row
    mov w17, #0
da_col:
    cmp w17, #8
    b.hs da_next_row
    mov w8, #7
    sub w8, w8, w17
    lsr w9, w16, w8
    tbz w9, #0, da_next_col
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
da_next_col:
    add w17, w17, #1
    b da_col
da_next_row:
    add x15, x15, #1
    b da_row
da_next_char:
    lsl w8, w27, #3
    add w25, w25, w8
    add w14, w14, #1
    b da_char
da_done:
    ldp x12, x13, [sp, #0x40]
    ldp x10, x11, [sp, #0x30]
    ldp x27, x28, [sp, #0x20]
    ldp x25, x26, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret

// ============================================================================
// draw_1bpp(w0=x, w1=y, w2=w, w3=h, w4=color, x5=bmp_ptr)
// Transparent-background 1bpp MSB-first bitmap blit into fb_base (x21/w22/w23/x24).
// ============================================================================
draw_1bpp:
    cmp w2, #0
    b.le d1_end
    cmp w3, #0
    b.le d1_end
    add w6, w0, w2
    cmp w6, w22
    b.hi d1_end
    add w6, w1, w3
    cmp w6, w23
    b.hi d1_end
    add w10, w2, #7
    lsr w10, w10, #3                   // w10 = row_bytes
    mov w6, #0                         // w6 = ry
d1_y:
    cmp w6, w3
    b.hs d1_end
    add w7, w1, w6
    umull x8, w7, w24
    add x8, x21, x8
    add x8, x8, w0, uxtw #2            // x8 = row_fb
    umull x11, w6, w10
    add x11, x5, x11                   // x11 = row_src
    mov w9, #0                         // w9 = rx
d1_x:
    cmp w9, w2
    b.hs d1_ny
    lsr w12, w9, #3
    ldrb w13, [x11, w12, uxtw]
    cbz w13, d1_zero_byte
    and w14, w9, #7
    mov w15, #7
    sub w15, w15, w14
    lsr w13, w13, w15
    tbz w13, #0, d1_nx
    str w4, [x8, w9, uxtw #2]
d1_nx:
    add w9, w9, #1
    b d1_x
d1_zero_byte:
    tst w9, #7
    b.ne d1_nx
    add w9, w9, #8
    b d1_x
d1_ny:
    add w6, w6, #1
    b d1_y
d1_end:
    ret

// ============================================================================
// blend_4bpp(w0=x, w1=y, w2=w, w3=h, w4=color, x5=bmp_ptr)
// Anti-aliased blit: source is w*h 4-bit alpha (MSB nibble first), blended
// against the live framebuffer so curves stay smooth on the boot logo.
// ============================================================================
blend_4bpp:
    cmp w2, #0
    b.le b4_end0
    cmp w3, #0
    b.le b4_end0
    add w6, w0, w2
    cmp w6, w22
    b.hi b4_end0
    add w6, w1, w3
    cmp w6, w23
    b.hi b4_end0

    sub sp, sp, #32
    str w0, [sp, #0]                   // x must survive the per-pixel blend maths
    stp x19, x20, [sp, #8]             // x19 = L1 API table, x20 = gd: MUST be preserved
    and w9, w4, #0xFF                  // w9  = src B
    ubfx w10, w4, #8, #8               // w10 = src G
    ubfx w11, w4, #16, #8              // w11 = src R

    add w13, w2, #1
    lsr w13, w13, #1                   // w13 = row_bytes (nibbles packed)
    mov w6, #0                         // w6 = ry
b4_y:
    cmp w6, w3
    b.hs b4_done
    add w7, w1, w6
    umull x8, w7, w24
    add x8, x21, x8
    ldr w0, [sp, #0]
    add x8, x8, w0, uxtw #2            // x8 = row_fb
    umull x12, w6, w13
    add x12, x5, x12                   // x12 = row_src
    mov w7, #0                         // w7 = rx
b4_x:
    cmp w7, w2
    b.hs b4_ny
    lsr w14, w7, #1
    ldrb w15, [x12, w14, uxtw]
    tst w7, #1
    b.eq b4_hi
    and w15, w15, #0x0F
    b b4_alpha
b4_hi:
    lsr w15, w15, #4
b4_alpha:
    cbz w15, b4_nx
    ldr w16, [x8, w7, uxtw #2]         // dst pixel (ARGB)
    and w17, w16, #0xFF                // dst B
    sub w17, w9, w17
    mul w17, w17, w15
    lsr w17, w17, #4
    and w18, w16, #0xFF
    add w18, w18, w17
    and w18, w18, #0xFF
    ubfx w17, w16, #8, #8              // dst G
    sub w17, w10, w17
    mul w17, w17, w15
    lsr w17, w17, #4
    ubfx w20, w16, #8, #8
    add w20, w20, w17
    and w20, w20, #0xFF
    orr w18, w18, w20, lsl #8
    ubfx w17, w16, #16, #8             // dst R
    sub w17, w11, w17
    mul w17, w17, w15
    lsr w17, w17, #4
    ubfx w20, w16, #16, #8
    add w20, w20, w17
    and w20, w20, #0xFF
    orr w18, w18, w20, lsl #16
    orr w18, w18, #0xFF000000
    str w18, [x8, w7, uxtw #2]
b4_nx:
    add w7, w7, #1
    b b4_x
b4_ny:
    add w6, w6, #1
    b b4_y
b4_done:
    ldp x19, x20, [sp, #8]
    add sp, sp, #32
b4_end0:
    ret
"""
