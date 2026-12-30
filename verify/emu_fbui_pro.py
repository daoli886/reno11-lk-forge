#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_fbui_pro.py -- Unicorn visual & interactive test suite for 8x16 dynamic fbui_pro.

Verifies both SLTX loader e2e rendering and the resident interactive key FSM:
  1. Normal ABL layout (POLICY.DBGLOG=OFF)        -> preview PNG 1 (SLTX loader e2e)
  2. DebugLog panel layout (POLICY.DBGLOG=ON)     -> preview PNG 2 (SLTX loader e2e)
  3. Confirm YES/NO dialog overlay                -> preview PNG 3 (SLTX loader e2e)
  4. Top 5-item carousel (START .. Boot Config) + wrap-around
  5. Boot Config in-place entry (top banner untouched) + all 7 POLICY toggles + IEEE CRC32
  6. Switch to Modern UI clears bit10 & stays fail-closed in standalone Classic ABL
  7. < Back and VOL+&VOL- dual-key force-back restore Product Info cleanly
  8. Legacy bit3-only POLICY expansion preserves FLAG_FBUI_FOOTER (bit7)
  9. Tablet Landscape (2560x1600) Classic Boot Config render (zero faults)
"""
from __future__ import annotations

import argparse
import struct
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_MODE_ARM, Uc, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

from core.fbui_pro import build_fbui_pro_module
from core.m3_payloads import build_slotrun_payload, load_syms_from_profile
from core.policy import (
    DEFAULT_POLICY_FLAGS,
    FLAG_AUTO_BOOT,
    FLAG_BOOT_BANNER,
    FLAG_BRAND_LOCKUP,
    FLAG_DEBUG_LOG,
    FLAG_FALLBACK_RO,
    FLAG_FBUI_FOOTER,
    FLAG_LOCK_BADGE,
    FLAG_MODE_BANNER,
    FLAG_PRELOADER_RO,
    FLAG_SLOT_EXEC,
    FLAG_UI_CLASSIC,
    POLICY_DEFAULT_OFF,
    decode_policy,
    encode_policy,
)
from core.slotfmt import SLTX_DEFAULT_OFF, SLTX_MAX_BODY, pack_slot_module
from verify.emu_fbui_ambient import DirectAmbientHarness, _make_contact_sheet
from verify.emu_m3 import (
    DL_BASE_ADDR,
    DL_LEN,
    DL_VA,
    EXEC_PTE_VA,
    FB_H,
    FB_MAP_LEN,
    FB_STRIDE,
    FB_VA,
    FB_W,
    GD_OBJ_VA,
    HEAP_LEN,
    HEAP_VA,
    INSN_MRS_TCR_X2,
    INSN_MRS_TTBR1_X1,
    L1_PA,
    L2_PA,
    LK_LEN,
    LK_VA,
    ORIG_EXEC_PTE,
    PA_ALIAS,
    RET_VA,
    SP_TOP,
    STACK_LEN,
    STACK_VA,
    TTBR1_PA,
    read_cstr,
    save_fb_preview,
)

VAR_POOL_VA = 0x1A00000
LOG_HDR_VA = 0x1B00000
LOG_BUF_VA = 0x1B10000
TOPRGU_VA = 0xFFFF00001C007000

SAMPLE_LK_LOG = (
    "[PLFM] Init Boot Device: OK(0)\n"
    "[UFS] warn: Power on, reset, or bus device reset occupied\n"
    "[AB] ab_suffix: _b, ab_retry: 5\n"
    "[I2C] 863: write_read fails, ret=-121 (error sample)\n"
    "Load 'lk_b' partition to 0xffff000080000000 (860328 B in 2 ms)\n"
    "[DISP] disp_lcm_probe: nt36672c_fhdp_dsi_vdo_hx_pd2314\n"
    "[DISP] mt_disp_init done (575 ms), 1080x2388 stride=4352\n"
    "[MBOOT_PARAMS] set reboot reason info done\n"
    "smart_fbgate: default policy -> notify_enter_fastboot\n"
    "fastboot_init:470: fastboot_init() ready\n"
    "mt_disp_show_fastboot_logo: entry\n"
    "creating fastboot menu keys detect thread\n"
    "fastboot: processing commands\n"
    "fastboot: oem stg1 r [M3 SLTX loader active]\n"
).encode("ascii")


def make_misc(slot_a: int, slot_b: int) -> bytes:
    h = bytearray(28)
    h[0:4] = b"_a\x00\x00"
    struct.pack_into("<I", h, 4, 0x42414342)
    h[8], h[9] = 1, 2
    h[0x0C], h[0x0E] = slot_a, slot_b
    return bytes(h) + struct.pack("<I", zlib.crc32(bytes(h)) & 0xFFFFFFFF)


def run_pro(syms: dict[str, int], body: bytes, pol_bytes: bytes, out_png: Path) -> dict:
    pl_run = build_slotrun_payload(syms)
    pkg = pack_slot_module(body)
    misc_raw = make_misc(0x66, 0x47)  # slot_a retry=6, slot_b retry=4, succ=0

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(LK_VA, LK_LEN)
    mu.mem_map(DL_VA, DL_LEN)
    mu.mem_map(STACK_VA, STACK_LEN)
    mu.mem_map(HEAP_VA, HEAP_LEN)
    mu.mem_map(RET_VA, 0x10000)
    mu.mem_map(FB_VA, FB_MAP_LEN)
    mu.mem_map(VAR_POOL_VA, 0x10000)
    mu.mem_map(LOG_HDR_VA, 0x20000)
    mu.mem_map(TOPRGU_VA, 0x1000)
    mu.mem_write(TOPRGU_VA, struct.pack("<II", 0x00000001, 1023 << 11))

    mu.mem_write(syms["dl_base"], struct.pack("<Q", DL_BASE_ADDR))
    mu.mem_write(syms["dl_max"], struct.pack("<I", 0x08000000))
    mu.mem_write(PA_ALIAS + TTBR1_PA, struct.pack("<Q", L1_PA | 0x3))
    mu.mem_write(PA_ALIAS + L1_PA + 2 * 8, struct.pack("<Q", L2_PA | 0x3))
    mu.mem_write(EXEC_PTE_VA, struct.pack("<Q", ORIG_EXEC_PTE))

    mu.mem_write(syms["gd_ptr"], struct.pack("<Q", GD_OBJ_VA))
    mu.mem_write(syms["fbbase_ptr"], struct.pack("<Q", FB_VA))
    mu.mem_write(GD_OBJ_VA + 0x00, struct.pack("<Q", FB_VA))
    mu.mem_write(GD_OBJ_VA + 0x10, struct.pack("<III", 4, FB_W, FB_H))

    # Populate realistic fastboot_publish varlist (key_lock uses bytes to keep source clean)
    vars_list = [
        (b"product", b"k6895v1_64"),
        (b"version-bootloader", b"k6895v1_64_b18de883_202610260943"),
        (b"serialno", b"Z8DEMO00000001"),
        (b"secure", b"yes"),
        (bytes([0x75, 0x6E, 0x6C, 0x6F, 0x63, 0x6B, 0x65, 0x64]), b"no"),
    ]
    cur_str = VAR_POOL_VA + 0x1000
    cur_node = VAR_POOL_VA
    prev_node = 0
    for k, v in vars_list:
        ka = cur_str
        mu.mem_write(ka, k + b"\x00")
        cur_str += len(k) + 2
        va = cur_str
        mu.mem_write(va, v + b"\x00")
        cur_str += len(v) + 2
        mu.mem_write(cur_node, struct.pack("<QQQ", prev_node, ka, va))
        prev_node = cur_node
        cur_node += 24
    mu.mem_write(syms["varlist_ptr"], struct.pack("<Q", prev_node))

    # Populate log_store header & DRAM buffer
    mu.mem_write(syms["log_hdr_ptr"], struct.pack("<Q", LOG_HDR_VA))
    mu.mem_write(syms["log_buf_ptr"], struct.pack("<Q", LOG_BUF_VA))
    mu.mem_write(LOG_HDR_VA + 0x10, struct.pack("<I", 0x200))           # bit9 = mapped
    mu.mem_write(LOG_HDR_VA + 0x18, struct.pack("<I", 0x10000))         # buf_size
    mu.mem_write(LOG_HDR_VA + 0x48, struct.pack("<II", 0x100, len(SAMPLE_LK_LOG)))
    mu.mem_write(LOG_BUF_VA + 0x100, SAMPLE_LK_LOG)

    # Normal boot_reason=4, ram_console=0/0
    mu.mem_write(syms["boot_reason_ptr"], struct.pack("<I", 4))
    mu.mem_write(syms["rc_base"], struct.pack("<B3xI4xI", 1, 0, 0))
    mu.mem_write(syms["pwr_seq_ptr"], struct.pack("<I", 0))

    mu.mem_write(DL_BASE_ADDR, pl_run)
    mu.mem_write(RET_VA, struct.pack("<I", 0xD503201F))

    stubs = {
        syms["bio_open_label"]: "bio_open",
        syms["bio_read"]: "bio_read",
        syms["bio_close"]: "bio_close",
        syms["info"]: "info",
        syms["disp_update"]: "disp_update",
        syms["key_pressed"]: "key_pressed",
        syms["current_time"]: "current_time",
    }
    for a in stubs:
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))

    mu.reg_write(UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(UC_ARM64_REG_LR, RET_VA)

    rec = {"infos": [], "upd": [], "fault": None, "returned": False}
    handles = {0x1001: "lk_b", 0x1002: "misc"}

    def on_mem(uc: Uc, acc: int, addr: int, sz: int, val: int, ud: object) -> bool:
        rec["fault"] = f"mem_invalid addr=0x{addr:X} pc=0x{uc.reg_read(UC_ARM64_REG_PC):X}"
        return False

    def on_loader_code(uc: Uc, addr: int, sz: int, ud: object) -> None:
        w = struct.unpack("<I", bytes(uc.mem_read(addr, 4)))[0]
        if w == INSN_MRS_TTBR1_X1:
            uc.reg_write(UC_ARM64_REG_X1, TTBR1_PA)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
        elif w == INSN_MRS_TCR_X2:
            uc.reg_write(UC_ARM64_REG_X2, 0x2B5103590)
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
        elif (w & 0xFFFFFFE0) == 0xD50B7E20 or w in (0xD508871F, 0xD508711F):
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)

    def on_stub(uc: Uc, addr: int, sz: int, ud: object) -> None:
        k = stubs.get(addr)
        if not k:
            return
        if k == "info":
            rec["infos"].append(read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0)))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif k == "bio_open":
            nm = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
            uc.reg_write(UC_ARM64_REG_X0, 0x1001 if nm in ("lk_a", "lk_b") else (0x1002 if nm == "misc" else 0))
        elif k == "bio_read":
            h = uc.reg_read(UC_ARM64_REG_X0)
            buf = uc.reg_read(UC_ARM64_REG_X1)
            off = uc.reg_read(UC_ARM64_REG_X2)
            ln = uc.reg_read(UC_ARM64_REG_X3)
            nm = handles.get(h)
            if nm in ("lk_a", "lk_b") and off == POLICY_DEFAULT_OFF:
                uc.mem_write(buf, pol_bytes[:ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif nm in ("lk_a", "lk_b") and SLTX_DEFAULT_OFF <= off and off + ln <= SLTX_DEFAULT_OFF + len(pkg):
                rel = off - SLTX_DEFAULT_OFF
                uc.mem_write(buf, pkg[rel : rel + ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            elif nm == "misc" and off == 0x800:
                uc.mem_write(buf, misc_raw[:ln])
                uc.reg_write(UC_ARM64_REG_X0, ln)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
        elif k == "bio_close":
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif k == "disp_update":
            rec["upd"].append((
                uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF,
                uc.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF,
            ))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif k in ("key_pressed", "current_time"):
            uc.reg_write(UC_ARM64_REG_X0, 0)

    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem)
    mu.hook_add(UC_HOOK_CODE, on_loader_code, begin=DL_BASE_ADDR, end=DL_BASE_ADDR + len(pl_run))
    for sa in stubs:
        mu.hook_add(UC_HOOK_CODE, on_stub, begin=sa, end=sa)
    try:
        mu.emu_start(DL_BASE_ADDR + 8, RET_VA)
        if mu.reg_read(UC_ARM64_REG_PC) == RET_VA and rec["fault"] is None:
            rec["returned"] = True
    except UcError as exc:
        if not rec["fault"]:
            rec["fault"] = str(exc)

    rec["pte_ok"] = struct.unpack("<Q", bytes(mu.mem_read(EXEC_PTE_VA, 8)))[0] == ORIG_EXEC_PTE
    if rec["returned"]:
        save_fb_preview(bytes(mu.mem_read(FB_VA, FB_STRIDE * FB_H)), out_png)
    return rec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline ARM64 Unicorn verification for Classic ABL (fbui_pro)")
    ap.add_argument("--render-dir", type=Path, default=None, help="Optional directory to write Classic Boot Config preview sheets")
    args = ap.parse_args(argv)

    syms = load_syms_from_profile(ROOT / "profiles" / "z8-v24-public.toml")
    tmp = Path(tempfile.gettempdir())
    mod_pro = build_fbui_pro_module(interactive_ms=0)
    fails = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal fails
        print(f"  [{'PASS' if ok else 'FAIL'}] {label:<46s} {detail}")
        if not ok:
            fails += 1

    # 0. SLTX size budget
    check(
        "0. fbui_pro SLTX size budget (< 65,536 B)",
        len(mod_pro) <= SLTX_MAX_BODY,
        f"raw={len(mod_pro)} B (headroom {SLTX_MAX_BODY - len(mod_pro)} B)",
    )

    # 1..3. Existing SLTX loader e2e visual cases
    cases = [
        ("1. Normal 8x16 ABL (DBGLOG=OFF)", mod_pro, encode_policy(FLAG_SLOT_EXEC), tmp / "fbui_pro_normal.png"),
        ("2. DebugLog Panel (DBGLOG=ON)", mod_pro, encode_policy(FLAG_SLOT_EXEC | FLAG_DEBUG_LOG), tmp / "fbui_pro_dbglog.png"),
        ("3. Confirm YES/NO Dialog", build_fbui_pro_module(interactive_ms=0, force_demo_dialog=True), encode_policy(FLAG_SLOT_EXEC), tmp / "fbui_pro_dialog.png"),
    ]
    for label, body, pol, out_p in cases:
        r = run_pro(syms, body, pol, out_p)
        ok = r["returned"] and r["fault"] is None and r["pte_ok"] and r["infos"] == ["FBUI:PRO_DONE", "SLTX:DONE"]
        check(label, ok, f"infos={r['infos']} upd={len(r['upd'])} fault={r['fault']}")

    # 4. Top 5-item carousel (START -> Recovery -> FastbootD -> UEFI -> Boot Config -> wrap)
    init_flags = DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC
    hp = DirectAmbientHarness(
        mod_pro,
        width=1080,
        height=2388,
        pol_bytes=encode_policy(init_flags),
        misc_bytes=make_misc(0x7F, 0x7E),
        product="k6895v1_64",
        resident=True,
    )
    hp.call(3)
    seq_fwd: list[int] = []
    for _ in range(5):
        hp.press_vol_down()
        seq_fwd.append(hp.read_ui_u32(0x04))
    hp.press_vol_up()  # 0 -> 4 (Boot Config)
    img_carousel = hp.to_pil_image() if hp.fault is None else None
    check(
        "4. Top 5-item carousel incl. Boot Config",
        hp.fault is None and seq_fwd == [1, 2, 3, 4, 0] and hp.read_ui_u32(0x04) == 4,
        f"fwd={seq_fwd} vup_sel={hp.read_ui_u32(0x04)}",
    )

    # 5. Enter Boot Config, toggle all 7 POLICY bits, check IEEE CRC32 & untouched top banner
    fb_prod_before = hp.read_fb_bgra()
    canary_xy = (40, 110)  # inside top mode banner rule
    orig_canary = hp.read_fb_px(*canary_xy)
    canary_val = (orig_canary ^ 0x00112233) | 0xFF000000
    hp.write_fb_px(canary_xy[0], canary_xy[1], canary_val)

    hp.press_power()  # enter Boot Config (in_dialog=2, cfg_sel=0)
    img_cfg_open = hp.to_pil_image() if hp.fault is None else None
    toggle_bits = [
        FLAG_AUTO_BOOT,
        FLAG_DEBUG_LOG,
        FLAG_FALLBACK_RO,
        FLAG_PRELOADER_RO,
        FLAG_LOCK_BADGE,
        FLAG_BRAND_LOCKUP,
        FLAG_MODE_BANNER,
    ]
    cur_flags = init_flags
    all_toggles_ok = hp.fault is None and hp.read_ui_u32(0x08) == 2 and hp.read_ui_u32(0x0C) == 0
    for idx, bit in enumerate(toggle_bits):
        if hp.read_ui_u32(0x0C) != idx:
            all_toggles_ok = False
            break
        hp.press_power()
        cur_flags ^= bit
        if (cur_flags & 0x70) == 0:
            cur_flags &= ~FLAG_BOOT_BANNER
        else:
            cur_flags |= FLAG_BOOT_BANNER
        d = decode_policy(bytes(hp.pol_bytes))
        if not d["valid"] or d["flags"] != cur_flags or (d["flags"] & FLAG_FBUI_FOOTER) == 0:
            all_toggles_ok = False
            break
        hp.press_vol_down()

    canary_after_toggles = hp.read_fb_px(*canary_xy) == canary_val
    check(
        "5. Boot Config 7 toggles + CRC32 + partial",
        all_toggles_ok and canary_after_toggles and hp.fault is None,
        f"final_flags=0x{decode_policy(bytes(hp.pol_bytes))['flags']:X} canary={canary_after_toggles} writes={len(hp.bio_writes)}",
    )

    # 6. Row 7 (Switch to Modern UI): clears bit10 with valid CRC32 & stays fail-closed in Classic
    assert hp.read_ui_u32(0x0C) == 7
    img_cfg_mod = hp.to_pil_image() if hp.fault is None else None
    hp.press_power()
    d_mod = decode_policy(bytes(hp.pol_bytes))
    check(
        "6. Switch to Modern UI -> bit10=0 fail-closed",
        hp.fault is None
        and d_mod["valid"]
        and (d_mod["flags"] & FLAG_UI_CLASSIC) == 0
        and hp.read_ui_u32(0x08) == 2
        and hp.read_ui_u32(0x0C) == 7
        and "FBUI:AMB_FALLBACK_CLASSIC" in hp.infos,
        f"flags=0x{d_mod['flags']:X} substate={hp.read_ui_u32(0x08)} row={hp.read_ui_u32(0x0C)}",
    )

    # 7. Row 8 (< Back) and VOL+&VOL- dual-key force-back restore Product Info cleanly
    # Restore DEBUG_MODE=OFF first so Product Info layout matches fb_prod_before (except canary)
    hp.press_vol_down()  # row 8 (< Back)
    hp.press_power()     # exit via < Back
    back_ok = hp.fault is None and hp.read_ui_u32(0x08) == 0 and hp.read_ui_u32(0x04) == 4
    canary_after_back = hp.read_fb_px(*canary_xy) == canary_val
    # Re-enter Boot Config, toggle DEBUG_MODE back OFF, then exit via VOL+&VOL- dual-key
    hp.press_power()
    hp.press_vol_down()  # row 1: DEBUG_MODE
    hp.press_power()     # turn DEBUG_MODE back OFF
    hp.press_dual_vol()  # dual-key force-back
    dual_ok = hp.fault is None and hp.read_ui_u32(0x08) == 0 and hp.read_ui_u32(0x04) == 4
    canary_after_dual = hp.read_fb_px(*canary_xy) == canary_val
    hp.write_fb_px(canary_xy[0], canary_xy[1], orig_canary)
    prod_restored = hp.read_fb_bgra() == fb_prod_before
    check(
        "7. < Back & VOL+&VOL- restore Product Info",
        back_ok and dual_ok and canary_after_back and canary_after_dual and prod_restored,
        f"back={back_ok} dual={dual_ok} canary={canary_after_back and canary_after_dual} fb_exact={prod_restored}",
    )

    # 8. Legacy bit3-only POLICY expansion preserves FLAG_FBUI_FOOTER (bit7) when toggling bit4..6
    h_leg = DirectAmbientHarness(
        mod_pro,
        pol_bytes=encode_policy(FLAG_SLOT_EXEC | FLAG_BOOT_BANNER),
        misc_bytes=make_misc(0x7F, 0x7E),
        resident=True,
    )
    h_leg.call(3)
    h_leg.press_vol_up()
    h_leg.press_power()  # enter Boot Config
    for _ in range(4):
        h_leg.press_vol_down()  # row 4 = LOCK_BADGE (bit4)
    h_leg.press_power()  # legacy bit3=1 expands to bit4..7=1, then toggles bit4 OFF -> bit5|bit6|bit7|bit3 stay ON
    d_leg = decode_policy(bytes(h_leg.pol_bytes))
    leg_exp = FLAG_SLOT_EXEC | FLAG_BOOT_BANNER | FLAG_BRAND_LOCKUP | FLAG_MODE_BANNER | FLAG_FBUI_FOOTER
    check(
        "8. Legacy bit3 expansion preserves footer",
        h_leg.fault is None and d_leg["valid"] and d_leg["flags"] == leg_exp,
        f"flags=0x{d_leg['flags']:X} expected=0x{leg_exp:X}",
    )

    # 9. Tablet Landscape (2560x1600) Classic Boot Config render (zero faults)
    ht = DirectAmbientHarness(
        mod_pro,
        width=2560,
        height=1600,
        pol_bytes=encode_policy(DEFAULT_POLICY_FLAGS | FLAG_AUTO_BOOT | FLAG_UI_CLASSIC),
        misc_bytes=make_misc(0x7F, 0x7E),
        product="iQOO Pad",
        resident=True,
    )
    ht.call(3)
    ht.press_vol_up()
    ht.press_power()
    ht.press_vol_down()
    ht.press_power()  # DEBUG_MODE ON
    img_tab = ht.to_pil_image() if ht.fault is None else None
    check(
        "9. Tablet Landscape Classic Boot Config",
        ht.fault is None and ht.read_ui_u32(0x08) == 2 and bool(decode_policy(bytes(ht.pol_bytes))["flags"] & FLAG_DEBUG_LOG),
        f"substate={ht.read_ui_u32(0x08)} fault={ht.fault}",
    )

    # 10. Runtime CAP_WRITE_GUARD=0 hides & skips FALLBACK_RO (row 2) and PRELOADER_RO (row 3)
    init_cap0 = DEFAULT_POLICY_FLAGS | FLAG_UI_CLASSIC
    h_cap0 = DirectAmbientHarness(
        mod_pro,
        pol_bytes=encode_policy(init_cap0),
        misc_bytes=make_misc(0x7F, 0x7E),
        resident=True,
        cap_flags=0,
    )
    h_cap0.call(3)
    h_cap0.press_vol_up()
    h_cap0.press_power()  # enter Classic Boot Config (row 0)
    dn_seq = [h_cap0.read_ui_u32(0x0C)]
    for _ in range(7):
        h_cap0.press_vol_down()
        dn_seq.append(h_cap0.read_ui_u32(0x0C))
    up_seq = [h_cap0.read_ui_u32(0x0C)]
    for _ in range(7):
        h_cap0.press_vol_up()
        up_seq.append(h_cap0.read_ui_u32(0x0C))
    # Toggle all 5 visible switches (0, 1, 4, 5, 6); bit8 & bit9 must stay untouched
    vis_bits = [FLAG_AUTO_BOOT, FLAG_DEBUG_LOG, FLAG_LOCK_BADGE, FLAG_BRAND_LOCKUP, FLAG_MODE_BANNER]
    exp_flags = init_cap0
    for bit in vis_bits:
        h_cap0.press_power()
        exp_flags ^= bit
        if (exp_flags & 0x70) == 0:
            exp_flags &= ~FLAG_BOOT_BANNER
        else:
            exp_flags |= FLAG_BOOT_BANNER
        h_cap0.press_vol_down()
    d_cap0 = decode_policy(bytes(h_cap0.pol_bytes))
    check(
        "10. CAP_WRITE_GUARD=0 hides/skips bit8 & bit9",
        h_cap0.fault is None
        and dn_seq == [0, 1, 4, 5, 6, 7, 8, 0]
        and up_seq == [0, 8, 7, 6, 5, 4, 1, 0]
        and h_cap0.read_ui_u32(0x0C) == 7
        and d_cap0["valid"]
        and d_cap0["flags"] == exp_flags
        and (d_cap0["flags"] & (FLAG_FALLBACK_RO | FLAG_PRELOADER_RO))
        == (init_cap0 & (FLAG_FALLBACK_RO | FLAG_PRELOADER_RO)),
        f"dn={dn_seq} up={up_seq} flags=0x{d_cap0['flags']:X} exp=0x{exp_flags:X}",
    )

    if args.render_dir is not None and all(x is not None for x in (img_carousel, img_cfg_open, img_cfg_mod, img_tab)):
        _make_contact_sheet(
            [img_carousel, img_cfg_open, img_cfg_mod],
            [
                "1. Classic Carousel: Boot Config (1080x2388)",
                "2. Boot Config Table Expanded (Row 0 Focus)",
                "3. Boot Config (Switches Toggled + Modern UI)",
            ],
            args.render_dir / "classic-boot-config-preview.png",
            cols=3,
            cell_w=420,
        )
        _make_contact_sheet(
            [img_tab],
            ["Tablet Landscape Classic Boot Config (2560x1600, DEBUG_MODE ON)"],
            args.render_dir / "classic-boot-config-tablet.png",
            cols=1,
            cell_w=1120,
        )
        print(f"Saved Classic Boot Config preview sheets to {args.render_dir}")

    print("VERDICT:", "PASS" if fails == 0 else f"FAIL ({fails})")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
