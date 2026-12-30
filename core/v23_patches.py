#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/v23_patches.py -- Deterministic ARM64 code generators for v2.3 mirror patches.

Generates three verified mirror-zone upgrades (all addresses derived from profile/constants):
  1. pwrkey_stub (20 B @ bin 0x22C4..0x22D8) + 2 action-table pointers (0x89350/0x89368):
     intercepts power key in fastboot menu thread so pressing power increments pwr_seq
     instead of calling power_key_func -> mtk_halt (no black screen).
  2. Unified mtk_halt watchdog trampoline (T1+T2 @ bin 0x1348..0x1380, 56 B):
     moves T2 hook from fastboot-only bin@0x6098 to mtk_halt universal merge point bin@0x1F47C
     (after IRQ disable, before shutdown_callback loop) so EVERY halt/reboot path is protected
     by a 45s WDT even if a shutdown callback stalls.
  3. smart_fbgate (@ spare_c bin 0x7D0..0xA30, <=608 B) + hook at bin@0xE048 (same-kind `bl`):
     keeps file@0xE244 (bin@0xE044) as `nop` (G2 stays green). Fail-closed decision chain:
       a) boot_mode == 0x63 (FASTBOOT)           -> enter fastboot (b 0x5840)
       b) Volume-Down key pressed (key_pressed 6)-> enter fastboot (physical panic override)
       c) get_boot_reason() == 4 (WDT/AEE reset) -> enter fastboot (hardware crash catch)
       d) Read POLICY @ work_slot:0x7F0000 (magic+ver+IEEE CRC32); invalid -> enter fastboot
          - Channel A: boot_ticket > 0 -> decrement, recompute CRC32, persist via bio_write
            (write fail -> enter fastboot!), then allow boot (b 0xE050 notify_boot_linux)
          - Channel B: flags & FLAG_AUTO_BOOT (bit1) -> read misc@0x800 (BCAB + IEEE CRC32);
            invalid -> enter fastboot; check slot_b byte @+0x0E:
              * successful_boot (bit7) == 1 -> allow boot
              * tries_remaining (bits[6:4]) >= 2 -> allow boot
              * otherwise (tries <= 1) -> enter fastboot (catch before Preloader zeros slots!)
       e) Default -> enter fastboot (identical to v2.2 when no ticket / no auto-boot)
"""
from __future__ import annotations

import struct
from pathlib import Path

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

from core.layout import mov_asm as _mov_asm
from core.slot_policy import DEFAULT_WORK_SLOT, normalize_slot

ALIAS = 0xFFFF000080000000
_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# Fixed OS5 Z8 verified addresses (bin offsets)
BIN_SPARE_C = 0x007D0
SPARE_C_MAX = 608  # 0x7D0..0xA30

BIN_T1T2 = 0x01348
BIN_T2 = 0x01364

BIN_PWRKEY_STUB = 0x022C4
BIN_PWRKEY_PTR1 = 0x89350
BIN_PWRKEY_PTR2 = 0x89368
VA_PWRKEY_ORIG = ALIAS + 0x07F04
VA_PWR_SEQ = ALIAS + 0x102674

BIN_HALT_MERGE = 0x1F47C       # adrp x24, #0xFFFF0000800B4000 (after daifset,#2)
BIN_HALT_TAIL = 0x1F558        # msr daifset,#2 before b .

BIN_SMART_HOOK = 0x0E048       # bl 0x5840 (notify_enter_fastboot)
BIN_NOTIFY_FB = 0x05840
BIN_NOTIFY_LINUX = 0x0E050

# Verified OS5 primitives (bin offsets)
BIN_KEY_PRESSED = 0x23D4C
BIN_GET_BOOT_REASON = 0x02A50
BIN_RC_WDT_STATUS = 0x18984
BIN_RC_EXP_TYPE = 0x189B4
BIN_BIO_OPEN = 0x6A48C
BIN_BIO_READ = 0x6A518
BIN_BIO_WRITE = 0x6A588
BIN_BIO_CLOSE = 0x6A41C
BIN_WDT_SETLEN = 0x3E0A8
BIN_WDT_PET = 0x3E090
BIN_WDT_ARM = 0x3E048

POLICY_OFF = 0x7F0000
MISC_AB_OFF = 0x800


def _enc_bl(pc_bin: int, target_bin: int) -> bytes:
    diff = target_bin - pc_bin
    assert diff % 4 == 0
    imm26 = (diff >> 2) & 0x03FFFFFF
    return struct.pack("<I", 0x94000000 | imm26)


def _enc_b(pc_bin: int, target_bin: int) -> bytes:
    diff = target_bin - pc_bin
    assert diff % 4 == 0
    imm26 = (diff >> 2) & 0x03FFFFFF
    return struct.pack("<I", 0x14000000 | imm26)


def _enc_adrp(rd: int, pc_va: int, target_page_va: int) -> bytes:
    imm = ((target_page_va & ~0xFFF) - (pc_va & ~0xFFF)) >> 12
    assert -(1 << 20) <= imm < (1 << 20)
    return struct.pack(
        "<I",
        0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | (rd & 0x1F),
    )


def build_pwrkey_stub() -> bytes:
    """20 B power-key interceptor at bin@0x22C4 (clobbers only x8/x9)."""
    code = bytearray()
    code += _enc_adrp(8, ALIAS + BIN_PWRKEY_STUB, VA_PWR_SEQ & ~0xFFF)
    off = VA_PWR_SEQ & 0xFFF
    code += struct.pack("<I", 0xB9400000 | ((off // 4) << 10) | (8 << 5) | 9)  # ldr w9,[x8,#0x674]
    code += struct.pack("<I", 0x11000400 | (9 << 5) | 9)                        # add w9,w9,#1
    code += struct.pack("<I", 0xB9000000 | ((off // 4) << 10) | (8 << 5) | 9)  # str w9,[x8,#0x674]
    code += struct.pack("<I", 0xD65F03C0)                                       # ret
    assert len(code) == 20
    return bytes(code)


def build_t1t2_trampoline() -> bytes:
    """56 B dual WDT trampoline at bin@0x1348..0x1380:
      T1 (0x1348..0x1364): halt tail (0x1F558) -> arm 45s WDT -> replay msr daifset,#2 -> b 0x1F55C
      T2 (0x1364..0x1380): mtk_halt universal merge (0x1F47C) -> arm 45s WDT -> replay adrp x24,#0xB4000 -> b 0x1F480
    """
    t1 = bytearray()
    t1 += struct.pack("<I", 0x528005A0)                      # 0x1348: mov w0, #45
    t1 += _enc_bl(0x134C, BIN_WDT_SETLEN)                    # 0x134C: bl wdt_setlen
    t1 += _enc_bl(0x1350, BIN_WDT_PET)                       # 0x1350: bl wdt_pet
    t1 += struct.pack("<I", 0x52800020)                      # 0x1354: mov w0, #1
    t1 += _enc_bl(0x1358, BIN_WDT_ARM)                       # 0x1358: bl wdt_arm
    t1 += struct.pack("<I", 0xD50342DF)                      # 0x135C: msr daifset, #2
    t1 += _enc_b(0x1360, 0x1F55C)                            # 0x1360: b 0x1F55C
    assert len(t1) == 28

    t2 = bytearray()
    t2 += struct.pack("<I", 0x528005A0)                      # 0x1364: mov w0, #45
    t2 += _enc_bl(0x1368, BIN_WDT_SETLEN)                    # 0x1368: bl wdt_setlen
    t2 += _enc_bl(0x136C, BIN_WDT_PET)                       # 0x136C: bl wdt_pet
    t2 += struct.pack("<I", 0x52800020)                      # 0x1370: mov w0, #1
    t2 += _enc_bl(0x1374, BIN_WDT_ARM)                       # 0x1374: bl wdt_arm
    t2 += _enc_adrp(24, ALIAS + 0x1378, ALIAS + 0xB4000)     # 0x1378: replay adrp x24, #0xFFFF0000800B4000
    t2 += _enc_b(0x137C, 0x1F480)                            # 0x137C: b 0x1F480
    assert len(t2) == 28

    return bytes(t1 + t2)


def build_smart_fbgate(
    wdt_sw_ok: bool = False,
    banner_dispatch_bin: int | None = None,
    work_slot: str = DEFAULT_WORK_SLOT,
    policy_off: int = POLICY_OFF,
    vol_down_key: int = 6,
    diag_va: int | None = None,
) -> bytes:
    """Assemble smart_fbgate at VA = ALIAS + 0x7D0 (must fit inside 608 B spare_c).

    Called via `bl 0x7D0` at bin@0xE048 with w8 = (boot_mode & 0xFF).
    Exit paths:
      - enter_fb:   restores frame & x30 (0xE04C), tail-branches to notify_enter_fastboot (0x5840).
      - allow_boot: restores frame, optionally dispatches EVT_BOOT_BANNER, branches to notify_boot_linux (0xE050).
    """
    work_slot = normalize_slot(work_slot)
    wdt_block = "" if wdt_sw_ok else f"""chk_rc_wdt:
    str wzr, [sp, #0x50]
    add x0, sp, #0x50
    bl #{ALIAS + BIN_RC_WDT_STATUS}
    cbz w0, reason_ok
    ldr w8, [sp, #0x50]
    cbnz w8, enter_fb"""
    save_bm = "mov w22, w8" if banner_dispatch_bin is not None else ""
    call_banner = (
        f"mov w0, w22\n    bl #{ALIAS + banner_dispatch_bin}"
        if banner_dispatch_bin is not None
        else ""
    )
    # Optional gate-stage diagnostic: a callee-saved register (w22, saved by the
    # gate prologue) carries the last decision point and is stored to diag_va on
    # both exits (enter_fb / allow_boot).  w22 is free only when the gate does not
    # already use it for the boot-mode banner dispatch, so fall back to w20 there.
    if diag_va is not None:
        if banner_dispatch_bin is not None:
            raise ValueError("gate stage diag requires banner_dispatch_bin=None (w22 is the stage reg)")
        _dg_reg = "w22"
        _dg_base = diag_va & ~0xFFF
        _dg_off = diag_va & 0xFFF
        dg_store = (
            f"    adrp x11, #{_dg_base}\n"
            f"    add  x11, x11, #{_dg_off}\n"
            f"    str  {_dg_reg}, [x11]\n"
        )
        # diag_va+4 additionally captures the raw bio_write return value
        dg_wret = (
            f"    adrp x11, #{_dg_base}\n"
            f"    add  x11, x11, #{_dg_off}\n"
            f"    str  w21, [x11, #4]\n"
        )
        # diag_va+8/+12: bdev struct fields [x0,#0x20] (read size) and [x0,#0x38] (write limit)
        dg_sizes = (
            f"    adrp x11, #{_dg_base}\n"
            f"    add  x11, x11, #{_dg_off}\n"
            f"    ldr  w21, [x19, #0x20]\n"
            f"    str  w21, [x11, #8]\n"
            f"    ldr  w21, [x19, #0x38]\n"
            f"    str  w21, [x11, #12]\n"
        )

        def _sg(n: int) -> str:
            return f"    mov {_dg_reg}, #{n}\n"
    else:
        dg_store = ""
        dg_wret = ""
        dg_sizes = ""

        def _sg(n: int) -> str:
            return ""
    src = f"""
    // Fast path 1: explicit FASTBOOT boot_mode (0x63) -> enter fastboot immediately
{_sg(99)}    cmp w8, #0x63
    b.eq fast_fb

    // Save callee-saved regs + 64 B scratch buffer at [sp, #0x30..0x6F]
    stp x29, x30, [sp, #-0x70]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    {save_bm}
{_sg(1)}
    // Fast path 2: physical emergency override -- Volume-Down (keycode 6) pressed -> enter fastboot
    mov w0, #{vol_down_key}
    bl #{ALIAS + BIN_KEY_PRESSED}
{_sg(20)}    tbnz w0, #0, enter_fb

    // Fast path 3: hardware abnormal reset catch
    //   - Unconditional crash reasons: 3 (wdt), 9 (wdt_sw), 10 (wdt_hw), 33 (BR_REBOOT_EXCEPTION)
    //   - Reason 4 (BR_WDT_BY_PASS_PWK): normal software reboot has exp_type==0 && wdt_status==0;
    //     only treat as crash if ram_console_get_exp_type / ram_console_get_wdt_status returns non-zero!
    bl #{ALIAS + BIN_GET_BOOT_REASON}
{_sg(21)}    cmp w0, #3
    b.eq enter_fb
    cmp w0, #9
    b.eq enter_fb
    cmp w0, #10
    b.eq enter_fb
    cmp w0, #33
    b.eq enter_fb
    cmp w0, #4
    b.ne reason_ok

    str wzr, [sp, #0x50]
    add x0, sp, #0x50
    bl #{ALIAS + BIN_RC_EXP_TYPE}
{_sg(22)}    cbz w0, reason_ok
    ldr w8, [sp, #0x50]
    cbnz w8, enter_fb
    {wdt_block}
reason_ok:
{_sg(2)}
    // Open the declared work slot and read 32 B POLICY from part@0x7F0000 into [sp, #0x30]
    adr x0, s_lkb
    bl #{ALIAS + BIN_BIO_OPEN}
{_sg(3)}    cbz x0, enter_fb
    mov x19, x0                        // x19 = work-slot handle
{dg_sizes}

    mov x0, x19
    add x1, sp, #0x30
    {_mov_asm("x2", policy_off)}
    mov x3, #32
    bl #{ALIAS + BIN_BIO_READ}
{_sg(4)}    cmp x0, #32
    b.ne close_lkb_fb

    // Validate POLICY: magic == "PLCY" (0x59434C50) && version == 1 && IEEE CRC32
    ldr w8, [sp, #0x30]
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16
    cmp w8, w9
{_sg(5)}    b.ne close_lkb_fb

    ldr w8, [sp, #0x34]
    cmp w8, #1
{_sg(6)}    b.ne close_lkb_fb

    add x0, sp, #0x30
    mov x1, #0x1C
    bl crc32_fn
    ldr w9, [sp, #0x4C]
    cmp w0, w9
{_sg(7)}    b.ne close_lkb_fb

    // Channel A: one-shot boot_ticket at POLICY+0x10 ([sp, #0x40])
    ldr w20, [sp, #0x40]
{_sg(8)}    cbz w20, check_autoboot

    // Consume ticket FIRST (decrement, recompute CRC32, persist to work_slot@0x7F0000)
    sub w20, w20, #1
    str w20, [sp, #0x40]
    add x0, sp, #0x30
    mov x1, #0x1C
    bl crc32_fn
    str w0, [sp, #0x4C]

    mov x0, x19
    add x1, sp, #0x30
    {_mov_asm("x2", policy_off)}
    mov x3, #32
    bl #{ALIAS + BIN_BIO_WRITE}
    mov x21, x0                        // save bytes written
{dg_wret}    mov x0, x19
    bl #{ALIAS + BIN_BIO_CLOSE}
{_sg(9)}    cmp x21, #32
    b.ne enter_fb                      // fail-closed if tearing ticket failed!
{_sg(10)}    b allow_boot

check_autoboot:
{_sg(11)}
    // Save POLICY flags (w20) then close the work slot
    ldr w20, [sp, #0x38]
    mov x0, x19
    bl #{ALIAS + BIN_BIO_CLOSE}
{_sg(12)}    tbz w20, #1, enter_fb              // FLAG_AUTO_BOOT (bit1) must be set

    // Channel B: A/B-style fallback using stock Android misc@0x800 metadata
    adr x0, s_misc
    bl #{ALIAS + BIN_BIO_OPEN}
{_sg(13)}    cbz x0, enter_fb
    mov x19, x0                        // x19 = misc handle

    mov x0, x19
    add x1, sp, #0x30
    mov x2, #0x800
    mov x3, #32
    bl #{ALIAS + BIN_BIO_READ}
    mov x21, x0
    mov x0, x19
    bl #{ALIAS + BIN_BIO_CLOSE}
{_sg(14)}    cmp x21, #32
    b.ne enter_fb

    // Validate misc: magic @+0x04 == "BCAB" (0x42414342) && IEEE CRC32(misc[0:28]) == @+0x1C
    ldr w8, [sp, #0x34]
    movz w9, #0x4342
    movk w9, #0x4241, lsl #16
    cmp w8, w9
{_sg(15)}    b.ne enter_fb

    add x0, sp, #0x30
    mov x1, #0x1C
    bl crc32_fn
    ldr w9, [sp, #0x4C]
    cmp w0, w9
{_sg(16)}    b.ne enter_fb

    // Inspect slot_b metadata byte @+0x0E ([sp, #0x3E]):
    //   bit7 = successful_boot, bits[6:4] = tries_remaining, bits[3:0] = priority
    ldrb w8, [sp, #0x3E]
    and w10, w8, #0xF
{_sg(17)}    cbz w10, enter_fb                  // priority == 0 -> unbootable -> enter fastboot
{_sg(19)}    tbnz w8, #7, allow_boot            // Android already stamped successful_boot == 1 -> boot!
    ubfx w9, w8, #4, #3                // tries_remaining
    cmp w9, #2
{_sg(19)}    b.hs allow_boot                    // tries >= 2 -> still within boot budget -> boot!
{_sg(18)}    b enter_fb                         // tries <= 1 -> catch BEFORE Preloader zeros both slots!

close_lkb_fb:
    mov x0, x19
    bl #{ALIAS + BIN_BIO_CLOSE}

enter_fb:
{dg_store}    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x70
fast_fb:
    b #{ALIAS + BIN_NOTIFY_FB}

allow_boot:
{dg_store}    {call_banner}
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x70
    b #{ALIAS + BIN_NOTIFY_LINUX}

    // ---- Pure bitwise IEEE 802.3 CRC32(x0=buf, x1=len) -> w0 ----
crc32_fn:
    mvn w2, wzr
    movz w5, #0x8320
    movk w5, #0xEDB8, lsl #16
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
s_lkb:  .asciz "{work_slot}"
s_misc: .asciz "misc"
    .balign 4
    """
    enc, _cnt = _KS.asm(src, ALIAS + BIN_SPARE_C)
    if enc is None:
        raise RuntimeError("failed to assemble smart_fbgate")
    code = bytes(enc)
    assert len(code) <= SPARE_C_MAX, f"smart_fbgate {len(code)} B > {SPARE_C_MAX} B"
    return code


def emit_all_v23_patches(work_slot: str = DEFAULT_WORK_SLOT) -> dict[str, dict]:
    pwr_code = build_pwrkey_stub()
    t1t2_code = build_t1t2_trampoline()
    smart_code = build_smart_fbgate(work_slot=work_slot)
    return {
        "pwrkey_stub_0x22C4": {
            "body_off": BIN_PWRKEY_STUB,
            "file": BIN_PWRKEY_STUB + 0x200,
            "expect": bytes(len(pwr_code)).hex(),
            "write": pwr_code.hex(),
            "kind": "cave",
        },
        "pwrkey_ptr_1": {
            "body_off": BIN_PWRKEY_PTR1,
            "file": BIN_PWRKEY_PTR1 + 0x200,
            "expect": struct.pack("<Q", VA_PWRKEY_ORIG).hex(),
            "write": struct.pack("<Q", ALIAS + BIN_PWRKEY_STUB).hex(),
            "kind": "patch",
        },
        "pwrkey_ptr_2": {
            "body_off": BIN_PWRKEY_PTR2,
            "file": BIN_PWRKEY_PTR2 + 0x200,
            "expect": struct.pack("<Q", VA_PWRKEY_ORIG).hex(),
            "write": struct.pack("<Q", ALIAS + BIN_PWRKEY_STUB).hex(),
            "kind": "patch",
        },
        "halt_entry_hook": {
            "body_off": BIN_HALT_MERGE,
            "file": BIN_HALT_MERGE + 0x200,
            "expect": _enc_adrp(24, ALIAS + BIN_HALT_MERGE, ALIAS + 0xB4000).hex(),
            "write": _enc_bl(BIN_HALT_MERGE, BIN_T2).hex(),
            "kind": "patch",
        },
        "dog_tramp_T1T2_0x1348": {
            "body_off": BIN_T1T2,
            "file": BIN_T1T2 + 0x200,
            "expect": bytes(len(t1t2_code)).hex(),
            "write": t1t2_code.hex(),
            "kind": "cave",
        },
        "smart_fbgate_0x7D0": {
            "body_off": BIN_SPARE_C,
            "file": BIN_SPARE_C + 0x200,
            "expect": bytes(len(smart_code)).hex(),
            "write": smart_code.hex(),
            "kind": "cave",
        },
        "smart_fbgate_hook": {
            "body_off": BIN_SMART_HOOK,
            "file": BIN_SMART_HOOK + 0x200,
            "expect": _enc_bl(BIN_SMART_HOOK, BIN_NOTIFY_FB).hex(),
            "write": _enc_bl(BIN_SMART_HOOK, BIN_SPARE_C).hex(),
            "kind": "patch",
        },
    }


if __name__ == "__main__":
    ps = emit_all_v23_patches()
    for k, v in ps.items():
        print(f"  {k:24s} bin@0x{v['body_off']:05X}  len={len(v['write'])//2:3d} B  expect={v['expect'][:16]}.. write={v['write'][:16]}..")
    print("OK core/v23_patches.py")
