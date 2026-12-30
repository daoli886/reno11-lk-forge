#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/reno11_patches.py -- OPPO Reno11 (PJH110 / ossi, MT6895/MT6896) mirror patch set.

Source base: stock ``PJH11016.0.3.500/images/lk.img`` (lk payload bin@0x200, size 0x1102F0).
All addresses below are bin offsets unless named VA_*.  Evidence is recorded in the
porting notes; entries marked ``candidate`` still need runtime confirmation.

What this emits (all zero-cave bodies are checked by check_placement):
  * smart_fbgate @ bin 0x370        (cave 0x370..0x800, 1168 B)
  * boot_slot_loader @ bin 0x1788   (cave 0x1788..0x2000, 2168 B)
  * L1 API table + guard helpers    (cave 0x2788..0x3400, 3192 B)
  * hooks: early boot (0x3674), fastboot split (0x12F60), key-poll ticks
    (0xB43C, 0xB6EC), write gate (0xC864, standalone POLICY-aware return)
  * the 3 OPPO gate patches are kept verbatim from the port profile.
"""
from __future__ import annotations

import struct

from core.layout import SlotLayout
from core.plat import platform_addrs
from core.policy import CAP_WRITE_GUARD, POLICY_DEFAULT_OFF
from core.reno11_addrs import RENO11_ALIAS, RENO11_V23, RENO11_V24
from core.slot_policy import DEFAULT_FALLBACK_SLOT, DEFAULT_WORK_SLOT, normalize_slot
from core.slotfmt import SLTX_DEFAULT_OFF
from core.v23_patches import _enc_b, _enc_bl
from core.v24_patches import (
    build_api_table,
    build_boot_slot_ui,
    build_write_guard,
)

SHIM_OFF = 0x1C00          # tail of the 0x1788..0x2000 loader cave (loader ~932 B)
BIN_MALLOC = 0x7EE28       # malloc(size)


def memalign_shim(v24: dict) -> bytes:
    """2 MiB-capable memalign(align, size) on top of this build's malloc.

    Stores the raw malloc pointer at ``aligned - 0x10`` and returns the aligned
    pointer.  Only truthy results are ever passed on by the loader.
    """
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    src = f"""
memalign_shim:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov x19, x0                        // align
    add x0, x1, x0                     // size + align
    add x0, x0, #0x10
    bl #{RENO11_ALIAS + BIN_MALLOC}
    cbz x0, ma_fail
    add x9, x0, x19
    sub x9, x9, #1
    sub x19, x19, #1
    bic x9, x9, x19
    stp x0, xzr, [x9, #-0x10]
    mov x0, x9
ma_fail:
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
    .balign 4
"""
    enc, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        src, RENO11_ALIAS + v24["BIN_MEMALIGN"]
    )
    return bytes(enc)


# ---- fastboot idle-loop tick trampoline -----------------------------------------
# The stock fastboot command loop polls USB without any key polling.  The head path
# 0x9BD8 -> 0x9BFC (bl dprintf "fastboot: waiting commands") runs on every idle
# iteration, so the hook below turns that call into a tick: save the call's argument
# registers, poll power/volume keys, dispatch EVT_FASTBOOT_TICK on an edge (or on the
# first frame), then restore and tail-branch into the original dprintf.
FB_TICK_CALL = 0x9BFC          # bl dprintf("fastboot: waiting commands")
FB_TICK_ORIG = 0x7F9E4         # dprintf
FB_TICK_EXPECT = "7ad70194"
FB_TICK_WORK_OFF = 0x2A00
FB_TRAMP_OFF = 0x3300
USBD_WAIT_WRAP_OFF = 0x3380          # free tail of the loader cave (shim @0x1C00..0x1C40)


def build_tick_work(v24: dict, trace_va: int | None = None) -> bytes:
    """Key polling / edge detection / EVT_FASTBOOT_TICK dispatch (callable from any thread).

    Preserves the AAPCS64 callee-saved registers (only x19 is used and restored).
    Called from the fastboot command loop trampoline and from the USB wait wrapper.
    """
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    ui = v24["VA_UI_STATE"]
    pw = v24["VA_PWR_SEQ"]
    key = RENO11_ALIAS + v24["BIN_KEY_PRESSED"]
    T = trace_va
    if T is None:
        pre = ""
        pub = ""
        disp_cnt = ""
        ktr = {"2": "", "3": "", "8": ""}
        pub_data = ""
        key_latch = ""
    else:
        lo = T & 0xFFF
        page = T & ~0xFFF
        # trace_va layout (all words):
        #   +0x00 trace milestone   +0x04 packed compare   +0x14 disp calls
        #   +0x1C drawn             +0x20 loaded           +0x28 k3 result
        #   +0x2C k8 result         +0x30 kpwr result      +0x34 tickcalls
        #   +0x38 poll count        +0x44 kpd mode (0x140934)
        #   +0x48 kpd ops ptr != 0  +0x50 drawn|loaded<<4  +0x54 k3|k8<<1|kp<<2
        #   +0x58 k3 seen latch     +0x5C k8 seen latch    +0x60 kpwr seen latch
        #   +0x64 raw key-matrix halfword (0x1c00e004)     +0x80 hex string
        # getvar forge string is length-limited in the stock fastboot var path;
        # dump only the fields needed for the key/GPO diagnostic (<= 22 bytes).
        fields = (0x34, 0x38, 0x100, 0x104, 0x108, 0x110, 0x114, 0x118, 0x11C, 0x68,
                  0x6C, 0x70, 0x74, 0x7C, 0x80, 0x98, 0xA4, 0xA8,
                  0xAC, 0xB0, 0xB4, 0xB8, 0x50, 0x54)
        cmp_code = "    mov  w15, #31\n    ldr  w17, [x16, #%d]\n" % fields[0]
        for off in fields[1:]:
            cmp_code += f"    ldr  w18, [x16, #{off}]\n    madd w17, w17, w15, w18\n"
        hex_code = ""
        for i, off in enumerate(fields):
            hex_code += (
                f"    ldr  w17, [x16, #{off}]\n"
                "    and  w17, w17, #0xFF\n"
                "    lsr  w12, w17, #4\n"
                "    and  w13, w17, #0xF\n"
                "    ldrb w12, [x14, x12]\n"
                "    ldrb w13, [x14, x13]\n"
                f"    strb w12, [x11, #{i * 2}]\n"
                f"    strb w13, [x11, #{i * 2 + 1}]\n"
            )
        pre = f"""
    adrp x16, #{page}
    add  x16, x16, #{lo}
    ldr  w17, [x16, #0x38]
    add  w17, w17, #1
    str  w17, [x16, #0x38]
    adrp x18, #{RENO11_ALIAS + 0x140000}
    ldr  w17, [x18, #0x934]
    str  w17, [x16, #0x44]
    ldr  x17, [x18, #0xec8]
    cmp  x17, #0
    cset w17, ne
    str  w17, [x16, #0x48]
    movz x18, #0xe004
    movk x18, #0x1c00, lsl #16
    movk x18, #0xffff, lsl #48
    ldrh w17, [x18]
    str  w17, [x16, #0x64]
    ldrh w17, [x18, #0x20]          // KP_EN (0x1C00E024)
    and  w15, w17, #0xFF
    str  w15, [x16, #0x74]
    lsr  w15, w17, #8
    str  w15, [x16, #0x78]
    ldrh w17, [x18, #0x14]          // KP_DEBOUNCE (0x1C00E018)
    and  w15, w17, #0xFF
    str  w15, [x16, #0x7C]
    lsr  w15, w17, #8
    str  w15, [x16, #0x80]
    ldurh w17, [x18, #-4]           // KP_STA (0x1C00E000)
    and  w15, w17, #0xFF
    str  w15, [x16, #0x84]
    lsr  w15, w17, #8
    str  w15, [x16, #0x88]
    ldrh w17, [x18, #4]             // KP_MEM2 (0x1C00E008)
    str  w17, [x16, #0x8C]
    adrp x15, #{RENO11_ALIAS + 0x140000}
    ldr  w17, [x15, #0x930]         // gpio_key_index (0x140930)
    str  w17, [x16, #0x90]
    ldr  w17, [x15, #0x934]         // factory-key-type / kpd mode (0x140934)
    str  w17, [x16, #0x94]
    movz x15, #0x5230
    movk x15, #0x1000, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]                 // DIN bank word covering pins 96..127
    lsr  w15, w17, #24
    str  w15, [x16, #0x98]          // top byte; bit7 (0x80) = GPIO127 level
    and  w15, w17, #0xFF
    str  w15, [x16, #0x9C]
    movz x15, #0x53FC
    movk x15, #0x1000, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]                 // GPIO mode word for pins 120..127
    lsr  w15, w17, #28
    str  w15, [x16, #0xA0]          // nibble for pin 127 (mode | 8)
    adrp x15, #{RENO11_ALIAS + 0x140000}
    movz x18, #0x5230
    movk x18, #0x1000, lsl #16
    movk x18, #0xffff, lsl #48
    ldr  w17, [x18]                 // re-read DIN word
    lsr  w17, w17, #31
    cmp  w17, #0
    cset w17, eq                    // 1 -> GPIO127 seen LOW (pressed)
    ldr  w18, [x16, #0xA4]
    orr  w18, w18, w17
    str  w18, [x16, #0xA4]
    // GPIO127 pinctrl verification fields
    movz x15, #0x53F0               // PIO 0x3F0 value: MODE nibble bits 28..31
    movk x15, #0x1000, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]
    lsr  w15, w17, #28
    str  w15, [x16, #0xA8]
    movz x15, #0x5030               // PIO 0x030: DIR bit31
    movk x15, #0x1000, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]
    lsr  w15, w17, #31
    str  w15, [x16, #0xAC]
    movz x15, #0xC060               // IOCFG_RT 0x060: IES bit21
    movk x15, #0x11C3, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]
    lsr  w15, w17, #21
    and  w15, w15, #1
    str  w15, [x16, #0xB0]
    movz x15, #0xC0A0               // IOCFG_RT 0x0A0: PU bit21
    movk x15, #0x11C3, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]
    lsr  w15, w17, #21
    and  w15, w15, #1
    str  w15, [x16, #0xB4]
    movz x15, #0xC100               // IOCFG_RT 0x100: SMT bit19
    movk x15, #0x11C3, lsl #16
    movk x15, #0xffff, lsl #48
    ldr  w17, [x15]
    lsr  w15, w17, #19
    and  w15, w15, #1
    str  w15, [x16, #0xB8]
    adrp x15, #{ui & ~0xFFF}
    add  x15, x15, #{ui & 0xFFF}
    ldr  w17, [x15, #0x04]
    str  w17, [x16, #0x68]
    ldr  w17, [x15, #0x08]
    str  w17, [x16, #0x6C]
    ldr  w17, [x16, #0x1C]
    ldr  w18, [x16, #0x20]
    orr  w17, w17, w18, lsl #4
    and  w17, w17, #0xFF
    str  w17, [x16, #0x50]
    ldr  w17, [x16, #0x28]
    ldr  w18, [x16, #0x2C]
    orr  w17, w17, w18, lsl #1
    ldr  w18, [x16, #0x30]
    orr  w17, w17, w18, lsl #2
    and  w17, w17, #0xFF
    str  w17, [x16, #0x54]
    // probe: varlist devstate value first byte (0xff = not found)
    adrp x15, #{RENO11_ALIAS + 0x114000}
    ldr  x18, [x15, #0x1e0]
    mov  w11, #0xff
    cbz  x18, up_done
    mov  w13, #64
up_node:
    cbz  w13, up_done
    sub  w13, w13, #1
    ldr  x15, [x18, #8]
    cbz  x15, up_next
    adr  x14, s_unlk
    mov  w12, #8
up_cmp:
    ldrb w19, [x15], #1
    ldrb w17, [x14], #1
    cmp  w19, w17
    b.ne up_next
    subs w12, w12, #1
    b.ne up_cmp
    ldr  x15, [x18, #16]
    cbz  x15, up_done
    ldrb w11, [x15]
    b    up_done
up_next:
    ldr  x18, [x18]
    cbnz x18, up_node
up_done:
    str  w11, [x16, #0xBC]

    // gate left the fastboot path based on these two: get_boot_reason() and
    // ram_console exp_type (out param at +0x104, fn return at +0x108)
    mov  x19, x16
    bl   #{RENO11_ALIAS + 0x3AA8}
    mov  x16, x19
    str  w0, [x16, #0x100]
    str  wzr, [x16, #0x104]
    add  x0, x16, #0x104
    bl   #{RENO11_ALIAS + 0x1DBDC}
    mov  x16, x19
    str  w0, [x16, #0x108]
{cmp_code}    ldr  w18, [x16, #0x04]
    cmp  w17, w18
    b.eq pub_skip
    str  w17, [x16, #0x04]
    adr  x14, hexdigits
    add  x11, x16, #0xC0
{hex_code}    strb wzr, [x11, #{len(fields) * 2}]
    adr  x0, s_forge
    mov  x1, x11
    bl   #{RENO11_ALIAS + 0x96FC}
pub_skip:
"""
        pub = ""
        disp_cnt = f"""
    adrp x16, #{page}
    add  x16, x16, #{lo}
    ldr  w17, [x16, #0x14]
    add  w17, w17, #1
    str  w17, [x16, #0x14]
    ldr  w17, [x16, #0x34]
    add  w17, w17, #1
    str  w17, [x16, #0x34]
    ldr  w17, [x19, #0x1C]
    str  w17, [x16, #0x1C]
    ldr  w17, [x19, #0x00]
    str  w17, [x16, #0x20]
"""
        ktr = {}
        for k, off, latch in (("2", 0x30, 0x60), ("3", 0x28, 0x58), ("8", 0x2C, 0x5C)):
            ktr[k] = f"""
    adrp x16, #{page}
    add  x16, x16, #{lo}
    str  w{'8' if k == '2' else '0'}, [x16, #{off}]
    cbnz w{'8' if k == '2' else '0'}, ktr{k}_hit
    b    ktr{k}_end
ktr{k}_hit:
    mov  w17, #1
    str  w17, [x16, #{latch}]
ktr{k}_end:
"""
        pub_data = """
    .balign 4
s_forge: .asciz "forge"
    .balign 4
s_unlk: .byte 0x75,0x6e,0x6c,0x6f,0x63,0x6b,0x65,0x64,0x00
    .balign 4
hexdigits: .asciz "0123456789abcdef"
"""
        key_latch = ""
        for code, bit in ((1, 0x01), (2, 0x02), (3, 0x04), (6, 0x08), (8, 0x10)):
            key_latch += f"""
    mov  w0, #{code}
    bl   #{key}
    tst  w0, #1
    b.eq kl{code}_done
    adrp x16, #{page}
    add  x16, x16, #{lo}
    ldr  w17, [x16, #0x70]
    orr  w17, w17, #{bit}
    str  w17, [x16, #0x70]
kl{code}_done:
"""

    src = f"""
fb_tick_work:
    stp x29, x30, [sp, #-0x30]!
    str x19, [sp, #0x10]
{pre}{pub}
    adrp x19, #{ui & ~0xFFF}
    add  x19, x19, #{ui & 0xFFF}
    ldr  w8, [x19, #0x00]
    cmp  w8, #1
    b.ne ftw_done

    // power key edge -> bump pwr_seq
    mov  w0, #2
    bl   #{key}
    and  w8, w0, #1
{ktr["2"]}
    and  w8, w8, #1
    adrp x10, #{pw & ~0xFFF}
    add  x10, x10, #{pw & 0xFFF}
    ldr  w12, [x10, #8]
    cmp  w8, w12
    b.eq ftw_after_pwr
    str  w8, [x10, #8]
    cbz  w8, ftw_after_pwr
    ldr  w11, [x10]
    add  w11, w11, #1
    str  w11, [x10]
ftw_after_pwr:
{key_latch}

    // The menu (fbui) polls the volume keys itself; polling them here too made
    // two consumers race for the same key state and the menu never saw an edge.
    // This helper only forwards the power key through pwr_seq and dispatches a
    // non-blocking EVT_FASTBOOT_TICK on every idle slice.
    b    ftw_call

ftw_call:
    bl   ensure_devstate_var
{disp_cnt}
    ldr  x0, [x19, #0x20]
    ldr  w1, [x19, #0x30]
    ldr  x9, [x19, #0x28]
    adrp x2, #{RENO11_ALIAS & ~0xFFF}
    add  x2, x2, #{v24["BIN_API_TBL"]}
    mov  w3, #3
    blr  x9

ftw_done:
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// The stock device-state fastboot variable (name bytes below) is created lazily
// by its getvar handler; on a fresh cold boot the Product Info page's lookup_var()
// misses it and falls back to showing the locked label.  Create it once from the
// stock state query (0x377B0: *out = 1 when open) via the stock add-var (0x96FC).
ensure_devstate_var:
    stp  x29, x30, [sp, #-0x20]!
    stp  x19, x20, [sp, #0x10]
    adrp x9, #{RENO11_ALIAS + 0x114000}
    ldr  x19, [x9, #0x1e0]
    mov  w20, #64
eu_node:
    cbz  x19, eu_make
    cbz  w20, eu_done
    sub  w20, w20, #1
    ldr  x1, [x19, #8]
    cbz  x1, eu_next
    adr  x0, s_devstate
    bl   #{RENO11_ALIAS + 0x80860}
    cbz  w0, eu_done
eu_next:
    ldr  x19, [x19]
    b    eu_node
eu_make:
    sub  sp, sp, #0x10
    add  x0, sp, #0
    bl   #{RENO11_ALIAS + 0x377B0}
    ldr  w9, [sp]
    add  sp, sp, #0x10
    cbnz w0, eu_done
    adr  x0, s_devstate
    adr  x1, s_no
    adr  x2, s_yes
    cmp  w9, #0
    csel x1, x2, x1, ne
    bl   #{RENO11_ALIAS + 0x96FC}
eu_done:
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x20
    ret
{pub_data}
    .balign 4
s_devstate: .byte 0x75,0x6e,0x6c,0x6f,0x63,0x6b,0x65,0x64,0x00
    .balign 4
s_yes: .asciz "yes"
    .balign 4
s_no: .asciz "no"
"""
    enc, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        src, RENO11_ALIAS + FB_TICK_WORK_OFF
    )
    return bytes(enc)


def build_fb_tick_tramp(v24: dict) -> bytes:
    """Hook body for the fastboot command loop (0x9BFC: bl dprintf waiting-commands).

    Menu loaded: run fb_tick_work, return to the caller (stock dprintf swallowed).
    Menu not loaded: restore every register and tail-branch to dprintf.
    """
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    ui = v24["VA_UI_STATE"]
    src = f"""
fb_tick_tramp:
    stp x29, x30, [sp, #-0x60]!
    stp x0, x1, [sp, #0x10]
    stp x2, x3, [sp, #0x20]
    stp x4, x5, [sp, #0x30]
    stp x6, x7, [sp, #0x40]
    str x19, [sp, #0x50]
    adrp x19, #{ui & ~0xFFF}
    add  x19, x19, #{ui & 0xFFF}
    ldr  w8, [x19, #0x00]
    cmp  w8, #1
    b.ne fbt_passthru
    bl   #{RENO11_ALIAS + FB_TICK_WORK_OFF}
    b    fbt_ret

fbt_passthru:
    ldr x19, [sp, #0x50]
    ldp x6, x7, [sp, #0x40]
    ldp x4, x5, [sp, #0x30]
    ldp x2, x3, [sp, #0x20]
    ldp x0, x1, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    b    #{RENO11_ALIAS + FB_TICK_ORIG}

fbt_ret:
    ldr x19, [sp, #0x50]
    ldp x6, x7, [sp, #0x40]
    ldp x4, x5, [sp, #0x30]
    ldp x2, x3, [sp, #0x20]
    ldp x0, x1, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret
"""
    enc, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        src, RENO11_ALIAS + FB_TRAMP_OFF
    )
    return bytes(enc)


def build_usbd_wait_wrap(v24: dict) -> bytes:
    """Make the USB fastboot read's blocking event wait poll for keys.

    Stock call site (bin 0xDFD0) is ``bl event_wait`` with x0 = event, w1 = -1
    (block forever).  The event's signalled flag lives at +0x04 and is set by the
    USB completion interrupt.  This wrapper polls that flag; while it is clear it
    runs fb_tick_work then sleeps 10 ms, so EVT_FASTBOOT_TICK keeps being
    dispatched while fastboot sits idle.  As soon as the flag is set it calls the
    stock event_wait once (to consume the signal exactly like stock) and returns.
    """
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    src = f"""
usbd_wait_wrap:
    stp x29, x30, [sp, #-0x30]!
    str x19, [sp, #0x10]
    mov  x19, x0
wpt_loop:
    ldrb w8, [x19, #4]
    cbnz w8, wpt_sig
    bl   #{RENO11_ALIAS + FB_TICK_WORK_OFF}
    mov  w0, #10000
    bl   #{RENO11_ALIAS + 0x7E850}
    b    wpt_loop
wpt_sig:
    mov  x0, x19
    mov  w1, #-1
    bl   #{RENO11_ALIAS + BIN_EVENT_WAIT}
    mov  w0, #0
    ldr  x19, [sp, #0x10]
    ldp  x29, x30, [sp], #0x30
    ret
"""
    enc, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        src, RENO11_ALIAS + USBD_WAIT_WRAP_OFF
    )
    return bytes(enc)


# ---- Hooks (bin offsets into the stock payload) ---------------------------------
BIN_EVENT_WAIT = 0x1791C

# GPIO127 volume-down wrapper (verified on PJH110 by YukinoXNU input.c):
# volume-down is main GPIO 127 active low, *not* the AP KPD matrix.  Pinctrl must be
# programmed first (MODE=GPIO, DIR=input, IES/PU=1, PD=0, SMT=1), otherwise DIN stays 1.
KEY_WRAP_OFF = 0x2788         # free cave before guard_policy_read @0x2860
KEY_WRAP_MAX = 0x2860 - KEY_WRAP_OFF


def build_key_wrap() -> bytes:
    """key_pressed(code) wrapper: code 8 reads GPIO127; everything else is stock."""
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    src = f"""
key_wrap:
    cmp  w0, #8
    b.ne kw_other
    // --- GPIO127 input setup (idempotent; SET/CLR registers are race-free) ---
    movz x9, #0x53FC          // GPIO 0x3F0 MWR
    movk x9, #0x1000, lsl #16
    movk x9, #0xffff, lsl #48
    mov  w10, #0x80000000     // MWR: modify-enable, MODE field = 0 (GPIO)
    str  w10, [x9]
    movz x9, #0x5038          // DIR 0x030 CLR
    movk x9, #0x1000, lsl #16
    movk x9, #0xffff, lsl #48
    str  w10, [x9]            // bit31 -> input
    mov  w10, #0x00200000     // bit21
    movz x9, #0xC064          // IOCFG_RT 0x060 IES SET
    movk x9, #0x11C3, lsl #16
    movk x9, #0xffff, lsl #48
    str  w10, [x9]
    movz x9, #0xC0A4          // IOCFG_RT 0x0A0 PU SET
    movk x9, #0x11C3, lsl #16
    movk x9, #0xffff, lsl #48
    str  w10, [x9]
    movz x9, #0xC088          // IOCFG_RT 0x080 PD CLR
    movk x9, #0x11C3, lsl #16
    movk x9, #0xffff, lsl #48
    str  w10, [x9]
    mov  w10, #0x00080000     // bit19
    movz x9, #0xC104          // IOCFG_RT 0x100 SMT SET
    movk x9, #0x11C3, lsl #16
    movk x9, #0xffff, lsl #48
    str  w10, [x9]
    dsb  sy
    movz x9, #0x5230          // DIN 0x230
    movk x9, #0x1000, lsl #16
    movk x9, #0xffff, lsl #48
    ldr  w10, [x9]
    lsr  w10, w10, #31
    eor  w0, w10, #1          // active low
    ret

kw_other:
    cmp  w0, #3
    b.eq kw_vup
    cmp  w0, #6
    b.eq kw_vup
    b    kw_stock
kw_vup:
    // While volume-down (GPIO127) is held the stock PMIC key read also reports
    // vol-up (codes 3/6) as pressed, which would put the menu into its
    // VOL+&VOL- combo branch.  Suppress them only while GPIO127 is low; when
    // volume-up is pressed on its own it still takes the stock path.
    movz x9, #0x5230
    movk x9, #0x1000, lsl #16
    movk x9, #0xffff, lsl #48
    ldr  w10, [x9]
    tbnz w10, #31, kw_stock
    mov  w0, #0
    ret
kw_stock:
    movz x16, #0xC9F8         // stock key_pressed
    movk x16, #0x50F2, lsl #16
    movk x16, #0xffff, lsl #48
    br   x16
    .balign 4
"""
    enc, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(src, RENO11_ALIAS + KEY_WRAP_OFF)
    return bytes(enc)

BIN_USBD_WAIT_CALL = 0xDFD0       # bl event_wait inside USB fastboot read (w1=-1)
# ---- Hooks (bin offsets into the stock payload) ---------------------------------
BIN_EARLY_CALL = 0x3674          # bl drv_video_init (0x4D584)
BIN_EARLY_ORIG = 0x4D584
BIN_VIDEO_PRINTF = 0x4D330       # stock on-screen white-text printf (video_printf)
VIDEO_PRINTF_STUB = 0x1F80       # free tail of the loader cave (0x1F80..0x2000)
VIDEO_PRINTF_EXPECT = "ffc306d1"  # sub sp, sp, #0x1b0
VIDEO_PRINTF_RESUME = 0x4D334


def build_video_printf_stub(v24: dict) -> bytes:
    """Swallow stock on-screen text once the menu owns the screen.

    Replaces the first instruction of video_printf (0x4D330, ``sub sp,sp,#0x1b0``)
    with a branch here.  When UI_STATE.loaded == 1 the call is dropped; otherwise
    the original first instruction is replayed and control returns to 0x4D334.
    """
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    ui = v24["VA_UI_STATE"]
    src = f"""
video_printf_stub:
    adrp x16, #{ui & ~0xFFF}
    add  x16, x16, #{ui & 0xFFF}
    ldr  w17, [x16]
    cmp  w17, #1
    b.eq vp_quiet
    sub  sp, sp, #0x1b0
    b    #{RENO11_ALIAS + VIDEO_PRINTF_RESUME}
vp_quiet:
    mov  w0, #0
    ret
"""
    enc, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        src, RENO11_ALIAS + VIDEO_PRINTF_STUB
    )
    return bytes(enc)
BIN_FBGATE_SPLIT = 0x12F60       # cmp w8,#0x63 ; b.ne 0x12F70 ; bl 0xA0A8
BIN_TICK_CALLS = (0xB43C, 0xB6EC)  # bl delay(0x7E850) inside the two key-poll loops
BIN_TICK_ORIG = 0x7E850
BIN_WRITE_GATE = 0xC864          # mov w0,#1 ; ret
ORANGE_STATE_BRANCH = 0x640F8    # cmp w8,#2 ; b.ne 0x64170 (state==2 Orange State screen)

EXPECT_EARLY = "c4270194"
EXPECT_FBGATE_SPLIT = "1f8d01716100005450dcff97"
EXPECT_TICK = ("05cd0194", "59cc0194")
# The gate function is `mov w0,#1 ; ret` (8 B).  Hook ONLY its first instruction
# with a tail branch: the guard body returns with `ret` and the original `ret`
# stays in place for callers.  (A `bl body ; nop` hook lost the `ret` and made
# the caller fall through into the following function -> hang on flash/erase.)
EXPECT_WRITE_GATE = "20008052"


def _zero(n: int) -> str:
    return "00" * n


def _bl_expect(pc: int, target: int) -> str:
    return _enc_bl(pc, target).hex()


def emit_reno11_patches(
    work_slot: str = DEFAULT_WORK_SLOT,
    fallback_slot: str = DEFAULT_FALLBACK_SLOT,
    *,
    enable_write_guard: bool = True,
    layout: SlotLayout | None = None,
    vol_up: int = 3,
    vol_down: int = 8,
    trace_va: int | None = None,
    rawboot: bool = False,        # RAWBOOT fastboot boot: opt-in until hardware-verified
) -> dict[str, dict]:
    """Return ``{name: patch_spec}`` for the Reno11 mirror (no OPPO gate patches)."""
    work_slot = normalize_slot(work_slot)
    fallback_slot = normalize_slot(fallback_slot)
    layout = layout or SlotLayout.for_5mib()
    # Key wrapper: API table + tick/loader call sites use GPIO127 for volume-down (code 8);
    # all other codes tail-branch to the stock key_pressed.
    v24 = dict(RENO11_V24)
    v24["BIN_KEY_PRESSED"] = KEY_WRAP_OFF

    v23 = dict(RENO11_V23)
    v23["BIN_KEY_PRESSED"] = KEY_WRAP_OFF      # fbgate emergency vol-down -> GPIO127 too
    with platform_addrs({"v23": v23, "v24": v24}):
        from core.v23_patches import build_smart_fbgate

        fbgate = build_smart_fbgate(
            wdt_sw_ok=True,
            banner_dispatch_bin=None,
            work_slot=work_slot,
            policy_off=layout.policy_off,
            vol_down_key=vol_down,
            diag_va=(trace_va + 0x110) if trace_va is not None else None,
        )
        crc_rel = fbgate.index(bytes.fromhex("e2033f2a"))
        fbgate_bin = RENO11_V23["BIN_SPARE_C"]
        crc_bin = fbgate_bin + crc_rel
        loader, logo_off, tick_off = build_boot_slot_ui(
            crc32_bin=crc_bin,
            work_slot=work_slot,
            policy_off=layout.policy_off,
            slot_off=layout.slot_off,
            vol_up=vol_up,
            vol_down=vol_down,
            power_key=2,
            pwr_seq_va=v24["VA_PWR_SEQ"],
            trace_va=trace_va,
            canary_va=(trace_va + 0x24) if trace_va is not None else None,
        )
        api = build_api_table(cap_flags=CAP_WRITE_GUARD if enable_write_guard else 0)

    out: dict[str, dict] = {}

    def cave(name: str, off: int, blob: bytes) -> None:
        out[name] = {
            "body_off": off,
            "file": off + 0x200,
            "expect_bytes": _zero(len(blob)),
            "write_bytes": blob.hex(),
            "kind": "cave",
        }

    cave("smart_fbgate_0x370", RENO11_V23["BIN_SPARE_C"], fbgate)
    cave("boot_slot_ui_0x1788", v24["BIN_CAVE"], loader)
    cave("memalign_shim_0x1C00", SHIM_OFF, memalign_shim(v24))
    tick_work = build_tick_work(v24, trace_va)
    assert FB_TICK_WORK_OFF + len(tick_work) <= FB_TRAMP_OFF, "tick work overlaps trampoline"
    cave("fb_tick_work_0x2A00", FB_TICK_WORK_OFF, tick_work)
    tramp = build_fb_tick_tramp(v24)
    assert FB_TRAMP_OFF + len(tramp) <= USBD_WAIT_WRAP_OFF, "trampoline overlaps usb wait wrapper"
    cave("fb_tick_tramp_0x2F00", FB_TRAMP_OFF, tramp)
    usbd_wrap = build_usbd_wait_wrap(v24)
    assert USBD_WAIT_WRAP_OFF + len(usbd_wrap) <= 0x3400, "usb wait wrapper overruns guard cave"
    cave("usbd_wait_wrap_0x3000", USBD_WAIT_WRAP_OFF, usbd_wrap)
    video_stub = build_video_printf_stub(v24)
    assert VIDEO_PRINTF_STUB + len(video_stub) <= 0x2000, "video_printf stub overlaps cave end"
    cave("video_printf_stub_0x1F80", VIDEO_PRINTF_STUB, video_stub)
    cave("l1_api_table_0x2788", v24["BIN_API_TBL"], api)
    key_wrap = build_key_wrap()
    assert len(key_wrap) <= KEY_WRAP_MAX, f"key wrap {len(key_wrap)} B > {KEY_WRAP_MAX} B"
    cave("key_wrap_0x2788", KEY_WRAP_OFF, key_wrap)

    # fastboot idle loop: replace bl dprintf("fastboot: waiting commands") with the tick
    out["fb_tick_hook_0x9BFC"] = {
        "body_off": FB_TICK_CALL,
        "file": FB_TICK_CALL + 0x200,
        "expect_bytes": FB_TICK_EXPECT,
        "write_bytes": _enc_bl(FB_TICK_CALL, FB_TRAMP_OFF).hex(),
        "kind": "patch",
    }
    # USB fastboot read blocks in event_wait(-1): route it through the polling wrapper
    out["usbd_wait_hook_0xDFD0"] = {
        "body_off": BIN_USBD_WAIT_CALL,
        "file": BIN_USBD_WAIT_CALL + 0x200,
        "expect_bytes": _enc_bl(BIN_USBD_WAIT_CALL, BIN_EVENT_WAIT).hex(),
        "write_bytes": _enc_bl(BIN_USBD_WAIT_CALL, USBD_WAIT_WRAP_OFF).hex(),
        "kind": "patch",
    }
    # stock white console text (video_printf): dropped once the menu has loaded
    out["video_printf_hook_0x4D330"] = {
        "body_off": BIN_VIDEO_PRINTF,
        "file": BIN_VIDEO_PRINTF + 0x200,
        "expect_bytes": VIDEO_PRINTF_EXPECT,
        "write_bytes": _enc_b(BIN_VIDEO_PRINTF, VIDEO_PRINTF_STUB).hex(),
        "kind": "patch",
    }

    out["early_boot_hook"] = {
        "body_off": BIN_EARLY_CALL,
        "file": BIN_EARLY_CALL + 0x200,
        "expect_bytes": EXPECT_EARLY,
        "write_bytes": _enc_bl(BIN_EARLY_CALL, v24["BIN_CAVE"]).hex(),
        "kind": "patch",
    }
    # Orange State warning screen (state==2 branch of the boot-state painter at
    # 0x640E0) clears the framebuffer, prints three lines and waits 5 s -- that
    # wipes the open-padlock badge rendered by fbui_pro EVT_EARLY_INIT.
    # Skip only that branch; states 1/3 (b 0x16018) are left untouched.
    out["orange_skip_0x640F8"] = {
        "body_off": ORANGE_STATE_BRANCH,
        "file": ORANGE_STATE_BRANCH + 0x200,
        "expect_bytes": "1f090071a1030054",   # cmp w8,#2 ; b.ne 0x64170
        "write_bytes": "1e0000141f2003d5",    # b 0x64170 ; nop
        "kind": "patch",
    }
    out["smart_fbgate_hook"] = {
        "body_off": BIN_FBGATE_SPLIT,
        "file": BIN_FBGATE_SPLIT + 0x200,
        "expect_bytes": EXPECT_FBGATE_SPLIT,
        "write_bytes": (
            _enc_bl(BIN_FBGATE_SPLIT, RENO11_V23["BIN_SPARE_C"]).hex()
            + "1f2003d5"  # NOP
            + "1f2003d5"  # NOP
        ),
        "kind": "patch",
    }
    for i, call in enumerate(BIN_TICK_CALLS):
        out[f"ui_tick_hook_{i}"] = {
            "body_off": call,
            "file": call + 0x200,
            "expect_bytes": EXPECT_TICK[i],
            "write_bytes": _enc_bl(call, v24["BIN_CAVE"] + tick_off).hex(),
            "kind": "patch",
        }

    if enable_write_guard:
        with platform_addrs({"v23": RENO11_V23, "v24": v24}):
            pol_blob, body_blob = build_write_guard(
                work_slot=work_slot,
                fallback_slot=fallback_slot,
                crc32_bin=crc_bin,
                policy_off=layout.policy_off,
                standalone_return=True,
            )
        cave("guard_policy_read", v24["BIN_GUARD_POL_CAVE"], pol_blob)
        cave("guard_body", v24["BIN_GUARD_BODY_CAVE"], body_blob)
        out["guard_hook_0xC864"] = {
            "body_off": BIN_WRITE_GATE,
            "file": BIN_WRITE_GATE + 0x200,
            "expect_bytes": EXPECT_WRITE_GATE,
            "write_bytes": _enc_b(BIN_WRITE_GATE, v24["BIN_GUARD_BODY_CAVE"]).hex(),
            "kind": "patch",
        }
    if rawboot:
        from core.reno11_rawboot import emit_rawboot_patches

        out.update(emit_rawboot_patches())
    return out


def check_stock(patches: dict[str, dict], stock: bytes, payload_off: int = 0x200) -> list[str]:
    """Return a list of mismatches against a stock image (empty list = all hooks match)."""
    errs: list[str] = []
    for name, spec in patches.items():
        off = payload_off + spec["body_off"]
        exp = bytes.fromhex(spec["expect_bytes"])
        got = stock[off : off + len(exp)]
        if got != exp:
            errs.append(f"{name}: stock bytes differ at file 0x{off:X}")
    return errs


if __name__ == "__main__":
    ps = emit_reno11_patches()
    for k, v in ps.items():
        print(f"{k:24s} bin@0x{v['body_off']:05X} len={len(v['write_bytes']) // 2:4d} B")
    print(struct.pack("<I", 0).hex(), len(ps))
