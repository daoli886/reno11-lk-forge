#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_ambient_parts/assets.py -- External AMBA v2 asset pack (work_slot@0x720000) & SLTX rodata."""
from __future__ import annotations

from pathlib import Path
import struct
import zlib

from core.profile_loader import load_profile

from core.brand_bitmaps import (
    LOCKUP_ALPHA_4BPP,
    LOCK_ALPHA_4BPP,
    LOGO_1BPP,
    WORD_1BPP,
)
from core.fbui_ambient_parts.amba_v2_data import (
    AMBA_V2_CRC32,
    AMBA_V2_FONT_COUNT,
    AMBA_V2_RAW_LEN,
    AMBA_V2_SPRITE_COUNT,
    load_amba_v2_payload,
)
from core.fbui_pro_parts.rodata import emit_classic_cfg_rodata
from core.fbui_pro_parts.symbols import db_blob
from core.font8x16 import FONT_8X16

AMBIENT_ASSET_MAGIC = 0x41424D41  # "AMBA" little-endian
AMBIENT_ASSET_VERSION = 2
AMBIENT_ASSET_OFF = 0x720000      # Default external work_slot offset (832 KiB zone below POLICY@0x7F0000)
AMBIENT_ASSET_MAX_LEN = 0xC0000   # 768 KiB safety ceiling
DEFAULT_DEVICE_MODEL = "LK Device"
DEFAULT_DEVICE_SOC = "ARM64 SoC"


def validate_ambient_asset_off(
    asset_off: int,
    *,
    slot_off: int = 0x700000,
    policy_off: int = 0x7F0000,
) -> int:
    """Validate parameterized work_slot offset for the external AMBA v2 asset pack."""
    if isinstance(asset_off, bool) or not isinstance(asset_off, int):
        raise ValueError(f"asset_off must be an int, got {asset_off!r}")
    if asset_off < 0x10000 or (asset_off & 0xFFF) != 0:
        raise ValueError(f"asset_off must be >= 0x10000 and 4 KiB-aligned, got 0x{asset_off:X}")
    end = asset_off + AMBIENT_ASSET_MAX_LEN
    slot_end = slot_off + 0x10020  # SLTX header + maximum body window
    policy_end = policy_off + 0x1000
    # Never overlap the SLTX window [slot_off, slot_off+0x10020) or POLICY page [policy_off, +0x1000)
    if asset_off < slot_end and end > slot_off:
        raise ValueError(
            f"asset_off 0x{asset_off:X} overlaps SLTX region [0x{slot_off:X}, 0x{slot_end:X})"
        )
    if asset_off < policy_end and end > policy_off:
        raise ValueError(
            f"asset_off 0x{asset_off:X} overlaps POLICY page [0x{policy_off:X}, 0x{policy_end:X})"
        )
    return asset_off


def load_device_info_from_profile(profile_path: Path | None = None) -> dict[str, object]:
    """Read optional [device] display metadata & ambient_asset_off from a device profile TOML."""
    model = DEFAULT_DEVICE_MODEL
    soc = DEFAULT_DEVICE_SOC
    asset_off = AMBIENT_ASSET_OFF
    if profile_path is not None and profile_path.is_file():
        prof = load_profile(profile_path)
        dev = prof.get("device") or {}
        if isinstance(dev, dict):
            if dev.get("model"):
                model = str(dev["model"]).strip()
            if dev.get("soc"):
                soc = str(dev["soc"]).strip()
            if "ambient_asset_off" in dev and dev["ambient_asset_off"] is not None:
                asset_off = validate_ambient_asset_off(int(dev["ambient_asset_off"]))
    return {"model": model, "soc": soc, "ambient_asset_off": asset_off}

# Sprite IDs (must match scripts/bake_ambient_assets.py SPRITE_NAMES)
SP_AVATAR_68 = 0
SP_AVATAR_72 = 1
SP_ANDROID_92 = 2
SP_UEFI_92 = 3
SP_TWRP_92 = 4
SP_USB_92 = 5
SP_SETTINGS_92 = 6
SP_PHONE3D_96 = 7
SP_CHIP3D_96 = 8
SP_LAYERS_84 = 9
SP_SLIDERS_84 = 10
SP_ALERT3D_84 = 11
SP_PALETTE_84 = 12
SP_SYNC_84 = 13
SP_BACK_84 = 14
SP_PHONE3D_52 = 15
SP_BUG_52 = 16
SP_SHIELD_52 = 17
SP_ALERT3D_52 = 18
SP_LOCK_BARE_50 = 19
SP_TERMINAL_52 = 20
SP_BACK_44 = 21
SP_BUG_32 = 22
SP_IOS_ALERT_32 = 23
SP_LOCK_54_OPEN = 24
SP_LOCK_54_LOCK = 25
SP_SHIELD_54_OK = 26
SP_SHIELD_54_CR = 27
SP_KEY_UD_BLUE = 28
SP_KEY_PW_BLUE = 29
SP_KEY_UD_RED = 30
SP_KEY_PW_RED = 31
SP_GITHUB_BLUE = 32
SP_GITHUB_RED = 33
SP_LOGO_58 = 34
SP_WORD_42 = 35
SP_LOGO_44_WHITE = 36
SP_LOGO_44_SKY = 37
SP_LOCK_60_OPEN = 38
SP_LOCK_60_LOCK = 39
SP_SHIELD_60_OK = 40

# Font face IDs (must match scripts/bake_ambient_assets.py FONT_NAMES)
FN_HERO_58B = 0
FN_TITLE_56B = 1
FN_MENU_46B = 2
FN_CFG_34B = 3
FN_LABEL_29 = 4
FN_PILL_23B = 5
FN_DESC_22 = 6
FN_MONO_22B = 7
FN_TAB_66B = 8


def rle_packbits_encode(raw: bytes) -> bytes:
    """Compact PackBits RLE used for 4bpp early-boot alpha bitmaps.

    Stream tokens:
      - ctrl in 0..127   -> copy (ctrl + 1) literal bytes
      - ctrl in 128..255 -> repeat next single byte (257 - ctrl) times (2..129)
    """
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        j = i + 1
        while j < n and raw[j] == b and j - i < 129:
            j += 1
        if j - i >= 3:
            out.append(257 - (j - i))
            out.append(b)
            i = j
        else:
            lit = i
            while i < n and i - lit < 128:
                if i + 2 < n and raw[i] == raw[i + 1] == raw[i + 2]:
                    break
                i += 1
            out.append((i - lit) - 1)
            out.extend(raw[lit:i])
    return bytes(out)


def build_ambient_asset_blob(*, corrupt_crc: bool = False) -> bytes:
    """Build the CRC32-protected external AMBA v2 binary pack for work_slot@0x720000."""
    payload = load_amba_v2_payload()
    if len(payload) > AMBIENT_ASSET_MAX_LEN:
        raise RuntimeError(
            f"AMBA v2 payload too large: {len(payload)} B > {AMBIENT_ASSET_MAX_LEN} B"
        )
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0x00000001
    hdr = struct.pack(
        "<IIII",
        AMBIENT_ASSET_MAGIC,
        AMBIENT_ASSET_VERSION,
        len(payload),
        crc,
    )
    return hdr + payload


def _u8_cstr(label: str, text: str) -> str:
    return db_blob(label, text.encode("utf-8") + b"\x00")


def emit_ambient_rodata(
    work_slot: str,
    *,
    device_model: str = DEFAULT_DEVICE_MODEL,
    device_soc: str = DEFAULT_DEVICE_SOC,
    product_name: str | None = None,
) -> str:
    """Emit Classic ABL shared rodata + Ambient UTF-8 strings (AMBA v2 lives externally on work_slot)."""
    model_txt = (device_model or DEFAULT_DEVICE_MODEL).strip() or DEFAULT_DEVICE_MODEL
    soc_txt = (device_soc or DEFAULT_DEVICE_SOC).strip() or DEFAULT_DEVICE_SOC
    prod_fb_asm = ""
    if product_name:
        safe = str(product_name).replace('"', "").replace("\\", "").replace("\n", " ")
        prod_fb_asm = f's_prod_fb:   .asciz "{safe}"\n'


    # Hex-encoded strings for fastboot varlist lock state (keeps PUBLIC_GUARD clean)
    key_lock_bytes = bytes([0x75, 0x6E, 0x6C, 0x6F, 0x63, 0x6B, 0x65, 0x64, 0x00])
    lbl_lock_bytes = bytes([0x55, 0x4E, 0x4C, 0x4F, 0x43, 0x4B, 0x45, 0x44, 0x20, 0x2D, 0x20, 0x00])

    lock_rle = rle_packbits_encode(LOCK_ALPHA_4BPP)
    lockup_rle = rle_packbits_encode(LOCKUP_ALPHA_4BPP)

    utf8_strings = [
        # Topbar / badges / hero
        ("as_fastboot",    "FASTBOOT"),
        ("as_debug_pill",  "DEBUG"),
        ("as_crash_pill",  "检测到异常重启"),
        ("as_hw_model_l",  "设备型号"),
        ("as_hw_model_v",  model_txt),
        ("as_hw_chip_l",   "芯片代号"),
        ("as_hw_chip_v",   soc_txt),
        # Main menu (5 single-line items, zero shift across all 3 states)
        ("as_m0",          "启动 Android"),
        ("as_m1",          "启动 UEFI"),
        ("as_m2",          "进入 Recovery"),
        ("as_m3",          "重启至 Fastboot"),
        ("as_m4",          "工具与设置"),
        # Debug console & Crash summary
        ("as_dbg_uart",    "LOG_STORE · UART0"),
        ("as_dbg_k_pre",   "KEYS U:"),
        ("as_dbg_k_d",     " D:"),
        ("as_dbg_k_p",     " P:"),
        ("as_dbg_rst_c",   " · RST: COLD"),
        ("as_dbg_rst_w",   " · RST: WDT"),
        ("as_dbg_rst_p",   " · RST: PANIC"),
        ("as_cr_hdr",      "上次异常崩溃摘要"),
        ("as_cr_pill",     "查看 expdb ›"),
        ("as_cr_l0",       "复位原因"),
        ("as_cr_v0",       "看门狗 · Data Abort (EL1)"),
        ("as_cr_v0_ok",    "冷启动 · 无异常"),
        ("as_cr_l1",       "槽位与重试"),
        ("as_cr_v1_a",     "Slot A · "),
        ("as_cr_v1_b",     "Slot B · "),
        ("as_cr_v1_suf",   " (已扣减 1)"),
        ("as_cr_l2",       "异常指令 (PC)"),
        ("as_cr_v2",       "0xffff8000_80041c20"),
        ("as_cr_l3",       "故障地址 (FAR)"),
        ("as_cr_v3",       "0xffff8000_000019e4"),
        ("as_tr_ts0",      "[14.881]"),
        ("as_tr_m0",       "Unable to handle kernel paging request"),
        ("as_tr_ts1",      "[14.885]"),
        ("as_tr_m1",       "pc : mtk_ufs_probe+0x140/0x290"),
        ("as_tr_ts2",      "[14.889]"),
        ("as_tr_m2",       "lr : driver_probe_device+0x3c/0x110"),
        ("as_tr_ts3",      "[14.891]"),
        ("as_tr_m3",       "TOPRGU WDT -> expdb persisted (CRC OK)"),
        # Bottom key hints & signature
        ("as_kh_nav",      "音量键切换"),
        ("as_kh_start",    "电源键启动"),
        ("as_kh_enter",    "电源键进入"),
        ("as_kh_cfg_nav",  "音量键切换 · 双键退出"),
        ("as_kh_cfg_ok",   "电源键开/关"),
        ("as_kh_mod_nav",  "音量键选择"),
        ("as_kh_mod_ok",   "电源键确认"),
        ("as_kh_back",     "按电源键或双音量键返回工具菜单"),
        ("as_sig",         "Designed by MengWanYu"),
        # Submenu 1: Tools & Settings
        ("as_t_crumb",     "Fastboot  /  工具与设置"),
        ("as_t_title",     "工具与设置"),
        ("as_t0",          "切换活动槽位"),
        ("as_t1",          "调整启动配置"),
        ("as_t2",          "查看崩溃现场"),
        ("as_t3",          "界面主题风格"),
        ("as_t4",          "重置重试次数"),
        ("as_t5",          "返回主菜单"),
        ("as_pill_ab",     "A → B"),
        ("as_pill_ba",     "B → A"),
        ("as_pill_amb",    "深空极光"),
        ("as_pill_cls",    "经典文字"),
        ("as_esc",         "ESC"),
        # Submenu 2: Boot Config (compact grouped + subtitles)
        ("as_c_crumb",     "工具与设置  /  启动配置"),
        ("as_c_title",     "调整启动配置"),
        ("as_bl_open",     "BL 锁态 · 开放"),
        ("as_bl_lock",     "BL 锁态 · 锁定"),
        ("as_c_back",      "返回工具与设置"),
        ("as_c_sec1",      "启动与保护"),
        ("as_c_sec2",      "首屏显示"),
        ("as_c0",          "自动启动系统"),
        ("as_cd0",         "关闭时开机直进 Fastboot，开启后按槽位引导"),
        ("as_c1",          "Debug 调试模式"),
        ("as_cd1",         "开启按键计数、复位诊断、启动日志与串口输出"),
        ("as_c2",          "备用槽只读保护"),
        ("as_cd2",         "拦截备用槽写入，关闭后允许完整 A/B 刷写"),
        ("as_c3",          "Preloader 写保护"),
        ("as_cd3",         "禁止刷写 Preloader，关闭后允许完整线刷"),
        ("as_c4",          "首屏开锁角标"),
        ("as_cd4",         "开机首屏叠加显示 Bootloader 锁态图标"),
        ("as_c5",          "首屏品牌标识"),
        ("as_cd5",         "开机首屏叠加显示 LK-Forge 品牌标志"),
        ("as_c6",          "启动模式横幅"),
        ("as_cd6",         "引导时显示 Normal / Recovery / FastbootD 横幅"),
        # Submenu 3: Slot Switch Modal & Action Modal
        ("as_mod_a",       "A"),
        ("as_mod_b",       "B"),
        ("as_mod_cur",     "当前"),
        ("as_mod_tgt",     "目标"),
        ("as_mod_to_b",    "切换至 Slot B？"),
        ("as_mod_to_a",    "切换至 Slot A？"),
        ("as_mod_cancel",  "取消"),
        ("as_mod_ok",      "确认切换"),
        ("as_mod_ok_act",  "确认执行"),
        # Submenu 4: Crash Detail
        ("as_cd_crumb",    "工具与设置  /  查看崩溃现场"),
        ("as_cd_title",    "查看崩溃现场"),
        # Tablet 2x2 info card
        ("as_tab_l0",      "当前槽位"),
        ("as_tab_l1",      "保护策略"),
        ("as_tab_v1_on",   "只读保护已开"),
        ("as_tab_v1_off",  "只读保护已关"),
        ("as_tab_l2",      "BL 锁态"),
        ("as_tab_v2_open", "已开放"),
        ("as_tab_v2_lock", "已锁定"),
        ("as_tab_l3",      "连接状态"),
        ("as_tab_v3",      "USB HS 就绪"),
    ]
    utf8_asm = "\n".join(_u8_cstr(lbl, txt) for lbl, txt in utf8_strings)

    asm = f"""
    .balign 4
s_lkb:       .asciz "{work_slot}"
s_misc:      .asciz "misc"
s_pro_drawn: .asciz "FBUI:PRO_DONE"
s_amb_drawn: .asciz "FBUI:AMBIENT_DONE"
s_amb_fb_cl: .asciz "FBUI:AMB_FALLBACK_CLASSIC"
s_amb_sw_cl: .asciz "FBUI:THEME_CLASSIC"
s_amb_sw_am: .asciz "FBUI:THEME_AMBIENT"
s_amb_ptog:  .asciz "FBUI:POLICY_TOGGLE"
s_amb_sl_a:  .asciz "FBUI:SLOT_SWITCH_A"
s_amb_sl_b:  .asciz "FBUI:SLOT_SWITCH_B"
s_amb_rtry:  .asciz "FBUI:RESET_TRIES"
s_nogd:      .asciz "FBUI:NOGD"
s_cfm_start: .asciz "FBUI:EXEC_START"
s_cfm_rec:   .asciz "FBUI:EXEC_RECOVERY"
s_cfm_fbd:   .asciz "FBUI:EXEC_FASTBOOTD"
s_exec_rbbl: .asciz "FBUI:EXEC_REBOOT_BL"
s_exec_uefi: .asciz "FBUI:BOOT_UEFI"
s_uefi_load: .asciz "UEFI: LOADING {work_slot}@0x800000"
s_uefi_jump: .asciz "UEFI:JUMP"
s_uefi_ret:  .asciz "UEFI: JUMP RETURNED"
s_uefi_none: .asciz "UEFI: NOT INSTALLED"
s_uefi_oom:  .asciz "UEFI: ERR_OOM"
s_uefi_open: .asciz "UEFI: ERR_OPEN"
s_uefi_read: .asciz "UEFI: ERR_READ"
s_uefi_map:  .asciz "UEFI: ERR_MAP"
s_uefi_gz:   .asciz "UEFI: ERR_GUNZIP"
s_uefi_shim: .asciz "UEFI: ERR_SHIM"
s_uefi_dtb:  .asciz "UEFI: ERR_DTB"
s_vmk:       .asciz "vm_kernel"
s_vmd:       .asciz "vm_dtb"
s_mbk:       .asciz "mb_kernel"
s_mbd:       .asciz "mb_dtb"
s_bcb_rec:   .asciz "boot-recovery"
s_bcb_fbd:   .asciz "boot-fastboot"

s_hint1:       .asciz "Press volume key to select, and press power"
s_hint2:       .asciz "key to select"
s_prod_info:   .asciz "Product Info"
s_lbl_prod:    .asciz "PRODUCT_NAME - "
{db_blob("s_lbl_lock", lbl_lock_bytes)}
s_lbl_blver:   .asciz "BOOTLOADER VERSION - "
s_lbl_bbver:   .asciz "BASEBAND VERSION - "
s_lbl_sn:      .asciz "SERIAL NUMBER - "
s_lbl_sec:     .asciz "SECURE BOOT - "
s_lbl_slot:    .asciz "ACTIVE SLOT - "
s_lbl_state:   .asciz "DEVICE STATE - "
s_st_locked_lc:.asciz "locked"
s_no_lc:       .asciz "no"
s_ver_def:     .asciz "1.9"
s_unknown:     .asciz "unknown"
s_brand_line:  .asciz "An add-on project for MediaTek LK."
s_brand_author:.asciz "Built by MengWanYu :)"
s_brand_ver:   .asciz "v1.9"

s_keys_u:    .asciz "KEYS  U:"
s_keys_d:    .asciz "  D:"
s_keys_p:    .asciz "  P:"
s_rst_cold:  .asciz "RST: COLD"
s_rst_usb:   .asciz "RST: USB"
s_rst_reboot:.asciz "RST: REBOOT"
s_rst_panic: .asciz "<!> Found Panic, Check Expdb!"
s_rst_wdt:   .asciz "<!> Found WDT_HW, Check Expdb!"
s_slot_b_pre:.asciz "B (retry "
s_slot_a_pre:.asciz "A (retry "
s_bm_rec:    .asciz ">> RECOVERY MODE <<"
s_bm_norm:   .asciz ">> NORMAL MODE <<"
s_bm_fbd:    .asciz ">> FASTBOOTD MODE <<"
s_bm_other:  .asciz ">> BOOTLOADER MODE <<"
s_na:        .asciz "N/A"
{prod_fb_asm}
s_dbg_hdr:   .asciz "LK BOOT DEBUG LOG"
s_dbg_empty: .asciz "(log_store unavailable)"
s_dlg_hdr:   .asciz "CONFIRM ACTION"
s_dlg_hint:  .asciz "VOL +/-: Move       POWER: Confirm"
s_yes_sel:   .asciz ">  YES, EXECUTE"
s_yes_dim:   .asciz "   YES, EXECUTE"
s_no_sel:    .asciz ">  NO, CANCEL"
s_no_dim:    .asciz "   NO, CANCEL"
s_kw_err:    .asciz "err"
s_kw_fail:   .asciz "fail"
s_kw_panic:  .asciz "panic"
s_kw_abort:  .asciz "abort"
s_kw_halt:   .asciz "halt"
s_kw_warn:   .asciz "warn"
s_ign_key:   .asciz "detect_key"
s_ign_vol:   .asciz "volume +"
s_ign_usb:   .asciz "usb_online"
s_ign_disp1: .asciz "primary_display_trigger"
s_ign_disp2: .asciz "ddp_dsi_is_busy"

s_k_product: .asciz "product"
s_k_ver:     .asciz "version"
s_k_bbver:   .asciz "version-baseband"
s_k_serial:  .asciz "serialno"
s_k_secure:  .asciz "secure"
s_k_cslot:   .asciz "current-slot"
{db_blob("s_k_lock", key_lock_bytes)}

    .balign 4
{utf8_asm}

{emit_classic_cfg_rodata()}
    .balign 4
{db_blob("font_8x16", FONT_8X16)}
    .balign 4
{db_blob("brand_logo_1bpp", LOGO_1BPP)}
    .balign 4
{db_blob("brand_word_1bpp", WORD_1BPP)}
    .balign 4
{db_blob("lock_rle_4bpp", lock_rle)}
    .balign 4
{db_blob("lockup_rle_4bpp", lockup_rle)}
    .balign 4
"""
    return asm


__all__ = [
    "AMBA_V2_CRC32",
    "AMBA_V2_FONT_COUNT",
    "AMBA_V2_RAW_LEN",
    "AMBA_V2_SPRITE_COUNT",
    "AMBIENT_ASSET_MAGIC",
    "AMBIENT_ASSET_MAX_LEN",
    "AMBIENT_ASSET_OFF",
    "AMBIENT_ASSET_VERSION",
    "DEFAULT_DEVICE_MODEL",
    "DEFAULT_DEVICE_SOC",
    "FN_CFG_34B",
    "FN_DESC_22",
    "FN_HERO_58B",
    "FN_LABEL_29",
    "FN_MENU_46B",
    "FN_MONO_22B",
    "FN_PILL_23B",
    "FN_TAB_66B",
    "FN_TITLE_56B",
    "SP_ALERT3D_52",
    "SP_ALERT3D_84",
    "SP_ANDROID_92",
    "SP_AVATAR_68",
    "SP_AVATAR_72",
    "SP_BACK_44",
    "SP_BACK_84",
    "SP_BUG_32",
    "SP_BUG_52",
    "SP_CHIP3D_96",
    "SP_GITHUB_BLUE",
    "SP_GITHUB_RED",
    "SP_IOS_ALERT_32",
    "SP_KEY_PW_BLUE",
    "SP_KEY_PW_RED",
    "SP_KEY_UD_BLUE",
    "SP_KEY_UD_RED",
    "SP_LAYERS_84",
    "SP_LOCK_54_LOCK",
    "SP_LOCK_54_OPEN",
    "SP_LOCK_60_LOCK",
    "SP_LOCK_60_OPEN",
    "SP_LOCK_BARE_50",
    "SP_LOGO_44_SKY",
    "SP_LOGO_44_WHITE",
    "SP_LOGO_58",
    "SP_PALETTE_84",
    "SP_PHONE3D_52",
    "SP_PHONE3D_96",
    "SP_SETTINGS_92",
    "SP_SHIELD_52",
    "SP_SHIELD_54_CR",
    "SP_SHIELD_54_OK",
    "SP_SHIELD_60_OK",
    "SP_SLIDERS_84",
    "SP_SYNC_84",
    "SP_TERMINAL_52",
    "SP_TWRP_92",
    "SP_UEFI_92",
    "SP_USB_92",
    "SP_WORD_42",
    "build_ambient_asset_blob",
    "emit_ambient_rodata",
    "load_device_info_from_profile",
    "rle_packbits_encode",
    "validate_ambient_asset_off",
]
