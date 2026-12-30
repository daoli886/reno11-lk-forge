#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/bake_ambient_assets.py -- Offline asset baker for AMBA v2 external asset pack.

Produces `core/fbui_ambient_parts/amba_v2_data.py` containing the zlib-compressed
AMBA v2 payload (CRC32-protected when unpacked by `build_ambient_asset_blob()`),
so builds and CI tests run deterministically on any OS without local fonts or
external icon directories.

Usage:
  python scripts/bake_ambient_assets.py \
      --icons-w11 <dir> --icons-old <dir> --icons-sub <dir> \
      --avatar <jpeg-or-png> --fonts-dir <ttf-dir>
"""
from __future__ import annotations

import argparse
import base64
import os
import re
import struct
import sys
import zlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.brand_bitmaps import (
    LOGO_1BPP,
    LOGO_H,
    LOGO_ROW_BYTES,
    LOGO_W,
    WORD_1BPP,
    WORD_H,
    WORD_ROW_BYTES,
    WORD_W,
)

# Sprite IDs (must stay in sync with core/fbui_ambient_parts/assets.py)
SPRITE_NAMES: tuple[str, ...] = (
    "avatar_68",           # 0: lossless 68x68 circular BGRA32 avatar (phone)
    "avatar_72",           # 1: lossless 72x72 circular BGRA32 avatar (tablet)
    "android_92",          # 2: main menu flat Android head
    "uefi_92",             # 3: main menu UEFI
    "twrp_92",             # 4: main menu TWRP
    "usb_92",              # 5: main menu Fastboot USB
    "settings_92",         # 6: main menu Tools & Settings
    "phone3d_96",          # 7: hero device model icon
    "chip3d_96",           # 8: hero SoC icon
    "layers_84",           # 9: tools slot switch
    "sliders_84",          # 10: tools boot config
    "alert3d_84",          # 11: tools crash forensics
    "palette_84",          # 12: tools theme style
    "sync_84",             # 13: tools reset retry count
    "back_84",             # 14: tools back to main
    "phone3d_52",          # 15: config autoboot
    "bug_52",              # 16: config debug
    "shield_52",           # 17: config fallback RO
    "alert3d_52",          # 18: config preloader RO
    "lock_bare_50",        # 19: config splash lock badge
    "terminal_52",         # 20: config boot mode banner
    "back_44",             # 21: config back bar
    "bug_32",              # 22: topbar debug pill & console header
    "ios_alert_32",        # 23: topbar crash red exclamation circle
    "lock_circle_54_open", # 24: rail BL open circle
    "lock_circle_54_lock", # 25: rail BL closed circle
    "shield_circle_54_ok", # 26: rail shield green circle
    "shield_circle_54_cr", # 27: rail shield crimson circle
    "keycap_ud_40_blue",   # 28: hardware vol up/down keycap (blue)
    "keycap_pw_40_blue",   # 29: hardware power keycap (blue)
    "keycap_ud_40_red",    # 30: hardware vol up/down keycap (crimson)
    "keycap_pw_40_red",    # 31: hardware power keycap (crimson)
    "github_24_blue",      # 32: GitHub octocat tinted slate-blue
    "github_24_red",       # 33: GitHub octocat tinted crimson
    "logo_58_white",       # 34: LK-Forge logo anti-aliased h=58 white
    "word_42_white",       # 35: LK-Forge wordmark anti-aliased h=42 white
    "logo_44_white",       # 36: LK-Forge logo anti-aliased h=44 white (selected config)
    "logo_44_sky",         # 37: LK-Forge logo anti-aliased h=44 sky (unselected config)
    "lock_circle_60_open", # 38: tablet topbar BL open circle
    "lock_circle_60_lock", # 39: tablet topbar BL closed circle
    "shield_circle_60_ok", # 40: tablet topbar shield green circle
)

# Font face IDs (0..8)
FONT_NAMES: tuple[str, ...] = (
    "hero_58b",    # 0: 58px bold (full printable ASCII for runtime product/SoC, A, B)
    "title_56b",   # 1: 56px bold (工具与设置, 调整启动配置, 查看崩溃现场)
    "menu_46b",    # 2: 46px bold (Main menu, Tools menu, Modal title)
    "cfg_34b",     # 3: 34px bold (Boot Config titles, Modal buttons, Tablet info values)
    "label_29",    # 4: 29px regular (设备型号, 芯片代号)
    "pill_23b",    # 5: 23px bold (FASTBOOT, DEBUG, 检测到异常重启, BL 锁态 · 开放, sections, pills, crash vals)
    "desc_22",     # 6: 22px regular (Boot Config subtitles, Breadcrumbs, Key hints, Signature, Crash labels)
    "mono_22b",    # 7: 22px bold mono (Full printable ASCII + · › → for console, keys, hex, ESC, 7/7)
    "tab_66b",     # 8: 66px bold (full printable ASCII for tablet hero product/SoC)
)


def rle_packbits_encode(raw: bytes) -> bytes:
    """PackBits RLE: 0..127 -> copy (ctrl+1) literals; 128..255 -> repeat next byte (257-ctrl) times."""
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


def load_font(fonts_dir: Path, names: list[str], size: int) -> ImageFont.FreeTypeFont:
    for n in names:
        p = fonts_dir / n
        if p.is_file():
            return ImageFont.truetype(str(p), size)
    raise FileNotFoundError(f"None of fonts {names} found in {fonts_dir}")


def load_icon_fit(path: Path, box_size: int) -> Image.Image:
    im = Image.open(path).convert("RGBA")
    bbox = im.getbbox()
    if bbox:
        im = im.crop(bbox)
    im.thumbnail((box_size, box_size), Image.Resampling.LANCZOS)
    return im


def load_android_head(path: Path, box_size: int) -> Image.Image:
    """Load flat official Android head, stripping any lower dark wordmark if present."""
    im = Image.open(path).convert("RGBA")
    arr = np.array(im, dtype=np.uint8)
    green_rows = np.where((arr[:, :, 1] > 80) & (arr[:, :, 3] > 8))[0]
    if len(green_rows) > 0:
        im = im.crop((0, int(green_rows.min()), im.width, int(green_rows.max()) + 1))
    bbox = im.getbbox()
    if bbox:
        im = im.crop(bbox)
    im.thumbnail((box_size, box_size), Image.Resampling.LANCZOS)
    return im


def load_tinted_icon(path: Path, box_size: int, rgb: tuple[int, int, int]) -> Image.Image:
    im = load_icon_fit(path, box_size)
    alpha = im.split()[3]
    out = Image.new("RGBA", im.size, (*rgb, 255))
    out.putalpha(alpha)
    return out


def render_1bpp_aa(data: bytes, bw: int, bh: int, row_bytes: int, target_h: int, rgb: tuple[int, int, int]) -> Image.Image:
    mask = Image.new("L", (bw, bh), 0)
    mpx = mask.load()
    for y in range(bh):
        row_off = y * row_bytes
        for x in range(bw):
            if data[row_off + (x >> 3)] & (0x80 >> (x & 7)):
                mpx[x, y] = 255
    tw = max(1, int(round(bw * target_h / bh)))
    mask = mask.resize((tw, target_h), Image.Resampling.LANCZOS)
    patch = Image.new("RGBA", (tw, target_h), (*rgb, 255))
    patch.putalpha(mask)
    return patch


def make_circular_avatar(path: Path, size: int = 68) -> Image.Image:
    s = 4
    S = size * s
    av = Image.open(path).convert("RGBA")
    av = ImageOps.fit(av, (S, S), method=Image.Resampling.LANCZOS)
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).ellipse([0, 0, S - 1, S - 1], fill=255)
    out = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    out.paste(av, (0, 0), mask)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def make_ios_alert_circle(r: int = 16) -> Image.Image:
    s = 4
    S = r * 2 * s
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.ellipse([0, 0, S - 1, S - 1], fill=(242, 74, 68, 255))
    d.ellipse([s * 2, s * 2, S - s * 2, S - s * 2], outline=(255, 255, 255, 52), width=s * 2)
    bw = int(S * 0.115)
    d.rounded_rectangle([S // 2 - bw // 2, int(S * 0.23), S // 2 + bw // 2, int(S * 0.58)], radius=bw // 2, fill=(255, 255, 255, 255))
    dr = int(S * 0.068)
    d.ellipse([S // 2 - dr, int(S * 0.72) - dr, S // 2 + dr, int(S * 0.72) + dr], fill=(255, 255, 255, 255))
    return im.resize((r * 2, r * 2), Image.Resampling.LANCZOS)


def make_minimal_lock_circle(sz: int = 54, *, is_open: bool = True, bare: bool = False) -> Image.Image:
    s = 4
    S = sz * s
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    if is_open:
        bg_c = (34, 28, 18, 225)
        bd_c = (212, 162, 68, 200)
        fg_c = (248, 208, 114, 255)
    else:
        bg_c = (20, 32, 46, 225)
        bd_c = (96, 148, 210, 190)
        fg_c = (196, 222, 252, 255)
    if not bare:
        d.ellipse([s, s, S - s - 1, S - s - 1], fill=bg_c, outline=bd_c, width=int(1.8 * s))
    cx = S // 2
    scale = 1.25 if bare else 1.0
    sw = int(2.6 * s * scale)
    bx0 = cx - int(10.5 * s * scale)
    bx1 = cx + int(10.5 * s * scale)
    by0 = int(S * (0.48 if not bare else 0.46))
    by1 = int(S * (0.76 if not bare else 0.82))
    d.rounded_rectangle([bx0, by0, bx1, by1], radius=int(3.6 * s * scale), outline=fg_c, width=sw)
    kr = int(2.2 * s * scale)
    kcy = (by0 + by1) // 2
    d.ellipse([cx - kr, kcy - kr, cx + kr, kcy + kr], fill=fg_c)
    sr = int(6.5 * s * scale)
    if is_open:
        scx = cx - int(1.0 * s * scale)
        sy_top = int(S * (0.23 if not bare else 0.16))
        d.arc([scx - sr, sy_top, scx + sr, sy_top + sr * 2], start=180, end=330, fill=fg_c, width=sw)
        d.line([(scx - sr, sy_top + sr), (scx - sr, by0 + int(1.2 * s))], fill=fg_c, width=sw)
    else:
        sy_top = int(S * 0.25)
        d.arc([cx - sr, sy_top, cx + sr, sy_top + sr * 2], start=180, end=360, fill=fg_c, width=sw)
        d.line([(cx - sr, sy_top + sr), (cx - sr, by0 + int(1.2 * s))], fill=fg_c, width=sw)
        d.line([(cx + sr, sy_top + sr), (cx + sr, by0 + int(1.2 * s))], fill=fg_c, width=sw)
    return im.resize((sz, sz), Image.Resampling.LANCZOS)


def make_minimal_shield_circle(shield_path: Path, sz: int = 54, *, crimson: bool = False) -> Image.Image:
    s = 4
    S = sz * s
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    if crimson:
        bg_c, bd_c = (46, 18, 24, 225), (176, 62, 72, 200)
    else:
        bg_c, bd_c = (15, 40, 34, 225), (56, 166, 118, 205)
    d.ellipse([s, s, S - s - 1, S - s - 1], fill=bg_c, outline=bd_c, width=int(1.8 * s))
    out = im.resize((sz, sz), Image.Resampling.LANCZOS)
    sh = load_icon_fit(shield_path, int(sz * 0.62))
    out.paste(sh, ((sz - sh.width) // 2, (sz - sh.height) // 2), sh)
    return out


def make_updown_keycap(*, crimson: bool = False) -> Image.Image:
    w, h, s = 72, 40, 4
    if crimson:
        fill, border, fg = (44, 20, 26, 235), (112, 52, 62, 255), (244, 202, 206, 255)
    else:
        fill, border, fg = (20, 28, 44, 235), (60, 78, 110, 255), (208, 224, 248, 255)
    im = Image.new("RGBA", (w * s, h * s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([s, s, w * s - s - 1, h * s - s - 1], radius=(h // 2) * s, fill=fill, outline=border, width=int(1.6 * s))
    sw = int(2.5 * s)
    cy = (h * s) // 2
    ah, hw = int(8.8 * s), int(5.2 * s)
    ux = int(w * 0.34 * s)
    d.line([(ux, cy + ah), (ux, cy - ah + s)], fill=fg, width=sw)
    d.line([(ux - hw, cy - ah + hw + s), (ux, cy - ah + s), (ux + hw, cy - ah + hw + s)], fill=fg, width=sw, joint="curve")
    dx = int(w * 0.66 * s)
    d.line([(dx, cy - ah), (dx, cy + ah - s)], fill=fg, width=sw)
    d.line([(dx - hw, cy + ah - hw - s), (dx, cy + ah - s), (dx + hw, cy + ah - hw - s)], fill=fg, width=sw, joint="curve")
    return im.resize((w, h), Image.Resampling.LANCZOS)


def make_power_keycap(*, crimson: bool = False) -> Image.Image:
    w, h, s = 50, 40, 4
    if crimson:
        fill, border, fg = (44, 20, 26, 235), (112, 52, 62, 255), (244, 202, 206, 255)
    else:
        fill, border, fg = (20, 28, 44, 235), (60, 78, 110, 255), (208, 224, 248, 255)
    im = Image.new("RGBA", (w * s, h * s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([s, s, w * s - s - 1, h * s - s - 1], radius=(h // 2) * s, fill=fill, outline=border, width=int(1.6 * s))
    cx, cy = (w * s) // 2, (h * s) // 2 + int(0.8 * s)
    r, sw = int(8.8 * s), int(2.5 * s)
    d.arc([cx - r, cy - r, cx + r, cy + r], start=-50, end=230, fill=fg, width=sw)
    d.line([(cx, cy - r - int(2.2 * s)), (cx, cy - int(1.0 * s))], fill=fg, width=sw)
    return im.resize((w, h), Image.Resampling.LANCZOS)


def encode_sprite_record(im: Image.Image, *, lossless: bool = False) -> bytes:
    """Encode an RGBA PIL Image into AMBA v2 Sprite Record (fmt=1 indexed-256 RLE or fmt=2 raw BGRA32)."""
    rgba = im.convert("RGBA")
    w, h = rgba.size
    arr = np.array(rgba, dtype=np.uint8)

    if lossless:
        bgra = arr[:, :, [2, 1, 0, 3]].tobytes()
        hdr = struct.pack("<HHHHII", w, h, 2, 0, len(bgra), 0)
        return hdr + bgra

    alpha = arr[:, :, 3]
    arr_clean = arr.copy()
    arr_clean[alpha < 4] = 0
    clean_im = Image.fromarray(arr_clean, mode="RGBA")
    q = clean_im.quantize(colors=255, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
    pal_raw = q.getpalette(rawmode="RGBA")
    q_idx = np.array(q, dtype=np.uint8)

    pal_entries: list[tuple[int, int, int, int]] = [(0, 0, 0, 0)]
    remap = np.zeros(256, dtype=np.uint8)
    for u in np.unique(q_idx):
        ui = int(u)
        r = pal_raw[ui * 4 + 0]
        g = pal_raw[ui * 4 + 1]
        b = pal_raw[ui * 4 + 2]
        a = pal_raw[ui * 4 + 3]
        if a < 4:
            remap[ui] = 0
        else:
            if len(pal_entries) < 256:
                remap[ui] = len(pal_entries)
                pal_entries.append((b, g, r, a))  # Native BGRA order!
            else:
                remap[ui] = 255

    mapped = remap[q_idx]
    mapped[arr_clean[:, :, 3] < 4] = 0
    rle = rle_packbits_encode(mapped.tobytes())
    pal_bytes = b"".join(struct.pack("<BBBB", *e) for e in pal_entries)
    hdr = struct.pack("<HHHHII", w, h, 1, len(pal_entries), len(rle), 0)
    return hdr + pal_bytes + rle


def encode_font_face(font: ImageFont.FreeTypeFont, chars: str, line_height: int) -> bytes:
    """Bake a 4bpp anti-aliased multi-glyph font face with exact visual-center yoff."""
    uniq = sorted(set(ord(c) for c in chars))
    tmp = Image.new("L", (4, 4), 0)
    td = ImageDraw.Draw(tmp)
    ref_str = "Hg设备启动0A" if any(cp >= 0x4E00 for cp in uniq) else "Hg0A"
    rbb = td.textbbox((0, 0), ref_str, font=font)
    ref_mid = (rbb[1] + rbb[3]) / 2.0
    sp_adv = max(4, int(round(td.textlength(" ", font=font))))

    cp_bytes = bytearray()
    rec_bytes = bytearray()
    pix_data = bytearray()

    for cp in uniq:
        ch = chr(cp)
        adv = max(1, min(255, int(round(td.textlength(ch, font=font)))))
        bb = td.textbbox((0, 0), ch, font=font)
        gw = bb[2] - bb[0]
        gh = bb[3] - bb[1]
        if gw <= 0 or gh <= 0 or ch == " ":
            cp_bytes.extend(struct.pack("<H", cp))
            rec_bytes.extend(struct.pack("<IBBbbBBH", 0, 0, 0, 0, 0, adv, 0, 0))
            continue

        pad = 2
        cw = gw + pad * 2
        ch_h = gh + pad * 2
        gim = Image.new("L", (cw, ch_h), 0)
        gd = ImageDraw.Draw(gim)
        gd.text((pad - bb[0], pad - bb[1]), ch, font=font, fill=255)
        garr = np.array(gim, dtype=np.uint8)
        nz = np.argwhere(garr >= 8)
        if len(nz) == 0:
            cp_bytes.extend(struct.pack("<H", cp))
            rec_bytes.extend(struct.pack("<IBBbbBBH", 0, 0, 0, 0, 0, adv, 0, 0))
            continue

        y0, x0 = int(nz[:, 0].min()), int(nz[:, 1].min())
        y1, x1 = int(nz[:, 0].max()) + 1, int(nz[:, 1].max()) + 1
        crop = garr[y0:y1, x0:x1]
        bw, bh = crop.shape[1], crop.shape[0]
        xoff = max(-128, min(127, bb[0] + x0 - pad))
        yoff = max(-128, min(127, int(round((bb[1] + y0 - pad) - ref_mid))))

        pix_off = len(pix_data)
        row_bytes = (bw + 1) // 2
        q4 = ((crop.astype(np.uint16) * 15 + 127) // 255).astype(np.uint8)
        for ry in range(bh):
            row = q4[ry]
            for rx in range(0, bw, 2):
                hi = int(row[rx]) & 0xF
                lo = int(row[rx + 1]) & 0xF if (rx + 1 < bw) else 0
                pix_data.append((hi << 4) | lo)

        cp_bytes.extend(struct.pack("<H", cp))
        rec_bytes.extend(struct.pack("<IBBbbBBH", pix_off, bw, bh, xoff, yoff, adv, row_bytes, 0))

    hdr_sz = 20
    cp_off = hdr_sz
    pad_cp = (-len(cp_bytes)) % 4
    rec_off = cp_off + len(cp_bytes) + pad_cp
    data_off = rec_off + len(rec_bytes)
    hdr = struct.pack(
        "<HHHHIII",
        len(uniq),
        line_height,
        int(round(ref_mid)),
        sp_adv,
        cp_off,
        rec_off,
        data_off,
    )
    return hdr + bytes(cp_bytes) + (b"\x00" * pad_cp) + bytes(rec_bytes) + bytes(pix_data)


def encode_giant_slot(fonts_dir: Path, letter: str, font_sz: int = 480, max_vis_h: int = 392) -> bytes:
    """Bake 1x smooth 8bpp RLE glyph mask + 1x 8bpp RLE 4px top rim + 1/4-res Gaussian bloom."""
    f_giant = load_font(fonts_dir, ["segoeuib.ttf", "arialbd.ttf"], font_sz)
    tmp = Image.new("L", (4, 4), 0)
    td = ImageDraw.Draw(tmp)
    bb = td.textbbox((0, 0), letter, font=f_giant)
    gw, gh = bb[2] - bb[0], bb[3] - bb[1]
    vis_h = min(gh, max_vis_h)
    margin = 48

    full_w = gw + margin * 2
    full_h = vis_h + margin * 2
    canvas = Image.new("L", (full_w, full_h), 0)
    cd = ImageDraw.Draw(canvas)
    cd.text((margin - bb[0], margin - bb[1]), letter, font=f_giant, fill=255)

    bloom_full = canvas.filter(ImageFilter.GaussianBlur(radius=24))
    bw = (full_w + 3) // 4
    bh = (full_h + 3) // 4
    bloom_q = bloom_full.resize((bw, bh), Image.Resampling.BILINEAR)

    mask_crop = canvas.crop((margin, margin, margin + gw, margin + vis_h))
    mask_arr = np.array(mask_crop, dtype=np.uint8)
    shifted = np.zeros_like(mask_arr)
    shifted[4:, :] = mask_arr[:-4, :]
    rim_arr = np.clip(mask_arr.astype(np.int16) - shifted.astype(np.int16), 0, 255).astype(np.uint8)

    mask_arr[mask_arr < 3] = 0
    rim_arr[rim_arr < 4] = 0

    mask_rle = rle_packbits_encode(mask_arr.tobytes())
    rim_rle = rle_packbits_encode(rim_arr.tobytes())
    bloom_raw = np.array(bloom_q, dtype=np.uint8).tobytes()

    hdr_sz = 32
    mask_off = hdr_sz
    pad1 = (-len(mask_rle)) % 4
    rim_off = mask_off + len(mask_rle) + pad1
    pad2 = (-len(rim_rle)) % 4
    bloom_off = rim_off + len(rim_rle) + pad2

    hdr = struct.pack(
        "<HHHHhhIIIII",
        gw,
        vis_h,
        bw,
        bh,
        -margin,
        -margin,
        mask_off,
        len(mask_rle),
        rim_off,
        len(rim_rle),
        bloom_off,
    )
    return hdr + mask_rle + (b"\x00" * pad1) + rim_rle + (b"\x00" * pad2) + bloom_raw


def collect_font_charsets() -> dict[str, str]:
    """Exact character sets for all 9 font faces covering 100% of v9.2 UI strings."""
    ascii_all = "".join(chr(c) for c in range(0x20, 0x7F))
    return {
        "hero_58b": ascii_all,
        "title_56b": "工具与设置调整启动配置查看崩溃现场 ",
        "menu_46b": (
            "启动 AndroidUEFI进入 Recovery重启至 Fastboot工具与设置"
            "切换活动槽位调整启动配置查看崩溃现场界面主题风格重置重试次数返回主菜单"
            "切换至 Slot AB？ "
        ),
        "cfg_34b": (
            "返回工具与设置自动启动系统Debug 调试模式备用槽只读保护Preloader 写保护"
            "首屏开锁角标首屏品牌标识启动模式横幅取消确认切换执行"
            "当前槽位Slot AB · 0123456789/保护策略只读保护已开关BL 锁态已开放锁定"
            "连接状态USB HS 就绪上次异常崩溃摘要 "
        ),
        "label_29": "设备型号芯片代号 ",
        "pill_23b": (
            "FASTBOOTDEBUG检测到异常重启BL 锁态 · 开放锁定"
            "启动与保护首屏显示A → B深空极光经典文字0123456789/"
            "上次异常崩溃摘要查看 expdb ›"
            "看门狗Data Abort (EL1)Slot AB已扣减无异常冷启动热复位崩溃详情"
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ:._-() "
        ),
        "desc_22": (
            "Fastboot / 工具与设置启动配置"
            "关闭时开机直进 Fastboot，开启后按槽位引导"
            "开启按键计数、复位诊断、启动日志与串口输出"
            "拦截备用槽写入，关闭后允许完整 A/B 刷写"
            "禁止刷写 Preloader，关闭后允许完整线刷"
            "开机首屏叠加显示 Bootloader 锁态图标"
            "开机首屏叠加显示 LK-Forge 品牌标志"
            "引导时显示 Normal / Recovery / FastbootD 横幅"
            "音量键切换 · 双键退出电源键启动进入开关选择确认返回"
            "Designed by MengWanYu"
            "当前目标复位原因槽位与重试异常指令 (PC)故障地址 (FAR)查看 expdb ›"
            "当前槽位保护策略BL 锁态连接状态按电源键或双音量键返回工具菜单"
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ:/.-_ ()"
        ),
        "mono_22b": ascii_all + "·›→",
        "tab_66b": ascii_all,
    }


def build_amba_v2_payload(
    *,
    icons_w11: Path,
    icons_old: Path,
    icons_sub: Path,
    avatar_path: Path,
    fonts_dir: Path,
) -> tuple[bytes, dict[str, int]]:
    """Build the raw AMBA v2 payload (without the 16 B AMBA header) and report section sizes."""
    sprite_imgs: list[tuple[str, Image.Image, bool]] = [
        ("avatar_68",           make_circular_avatar(avatar_path, 68), True),
        ("avatar_72",           make_circular_avatar(avatar_path, 72), True),
        ("android_92",          load_android_head(icons_old / "android_2019.png", 92), False),
        ("uefi_92",             load_icon_fit(icons_old / "uefi.png", 92), False),
        ("twrp_92",             load_icon_fit(icons_old / "twrp_splash.png", 92), False),
        ("usb_92",              load_icon_fit(icons_w11 / "win11_usb.png", 92), False),
        ("settings_92",         load_icon_fit(icons_w11 / "win11_settings.png", 92), False),
        ("phone3d_96",          load_icon_fit(icons_w11 / "win11_phone3d.png", 96), False),
        ("chip3d_96",           load_icon_fit(icons_w11 / "win11_chip3d.png", 96), False),
        ("layers_84",           load_icon_fit(icons_w11 / "win11_layers.png", 84), False),
        ("sliders_84",          load_icon_fit(icons_w11 / "win11_sliders.png", 84), False),
        ("alert3d_84",          load_icon_fit(icons_w11 / "win11_alert3d.png", 84), False),
        ("palette_84",          load_icon_fit(icons_w11 / "win11_palette.png", 84), False),
        ("sync_84",             load_icon_fit(icons_w11 / "win11_sync.png", 84), False),
        ("back_84",             load_icon_fit(icons_w11 / "win11_back.png", 84), False),
        ("phone3d_52",          load_icon_fit(icons_w11 / "win11_phone3d.png", 52), False),
        ("bug_52",              load_icon_fit(icons_w11 / "win11_bug.png", 52), False),
        ("shield_52",           load_icon_fit(icons_sub / "shield.png", 52), False),
        ("alert3d_52",          load_icon_fit(icons_w11 / "win11_alert3d.png", 52), False),
        ("lock_bare_50",        make_minimal_lock_circle(50, is_open=True, bare=True), False),
        ("terminal_52",         load_icon_fit(icons_w11 / "win11_terminal.png", 52), False),
        ("back_44",             load_icon_fit(icons_w11 / "win11_back.png", 44), False),
        ("bug_32",              load_icon_fit(icons_w11 / "win11_bug.png", 32), False),
        ("ios_alert_32",        make_ios_alert_circle(16), False),
        ("lock_circle_54_open", make_minimal_lock_circle(54, is_open=True), False),
        ("lock_circle_54_lock", make_minimal_lock_circle(54, is_open=False), False),
        ("shield_circle_54_ok", make_minimal_shield_circle(icons_sub / "shield.png", 54, crimson=False), False),
        ("shield_circle_54_cr", make_minimal_shield_circle(icons_sub / "shield.png", 54, crimson=True), False),
        ("keycap_ud_40_blue",   make_updown_keycap(crimson=False), False),
        ("keycap_pw_40_blue",   make_power_keycap(crimson=False), False),
        ("keycap_ud_40_red",    make_updown_keycap(crimson=True), False),
        ("keycap_pw_40_red",    make_power_keycap(crimson=True), False),
        ("github_24_blue",      load_tinted_icon(icons_w11 / "github_white.png", 24, (118, 134, 162)), False),
        ("github_24_red",       load_tinted_icon(icons_w11 / "github_white.png", 24, (144, 106, 112)), False),
        ("logo_58_white",       render_1bpp_aa(LOGO_1BPP, LOGO_W, LOGO_H, LOGO_ROW_BYTES, 58, (248, 250, 255)), False),
        ("word_42_white",       render_1bpp_aa(WORD_1BPP, WORD_W, WORD_H, WORD_ROW_BYTES, 42, (248, 250, 255)), False),
        ("logo_44_white",       render_1bpp_aa(LOGO_1BPP, LOGO_W, LOGO_H, LOGO_ROW_BYTES, 44, (255, 255, 255)), False),
        ("logo_44_sky",         render_1bpp_aa(LOGO_1BPP, LOGO_W, LOGO_H, LOGO_ROW_BYTES, 44, (152, 206, 255)), False),
        ("lock_circle_60_open", make_minimal_lock_circle(60, is_open=True), False),
        ("lock_circle_60_lock", make_minimal_lock_circle(60, is_open=False), False),
        ("shield_circle_60_ok", make_minimal_shield_circle(icons_sub / "shield.png", 60, crimson=False), False),
    ]
    assert tuple(n for n, _, _ in sprite_imgs) == SPRITE_NAMES
    sprite_blobs = [encode_sprite_record(im, lossless=ll) for _, im, ll in sprite_imgs]

    charsets = collect_font_charsets()
    font_specs = [
        ("hero_58b",  ["segoeuib.ttf", "msyhbd.ttc"], 58),
        ("title_56b", ["msyhbd.ttc", "segoeuib.ttf"], 56),
        ("menu_46b",  ["msyhbd.ttc", "msyh.ttc"],     46),
        ("cfg_34b",   ["msyhbd.ttc", "msyh.ttc"],     34),
        ("label_29",  ["msyh.ttc", "segoeui.ttf"],    29),
        ("pill_23b",  ["msyhbd.ttc", "segoeuib.ttf"], 23),
        ("desc_22",   ["msyh.ttc", "segoeui.ttf"],    22),
        ("mono_22b",  ["consolab.ttf", "consola.ttf"], 22),
        ("tab_66b",   ["segoeuib.ttf", "msyhbd.ttc"], 66),
    ]
    assert tuple(n for n, _, _ in font_specs) == FONT_NAMES
    font_blobs = [
        encode_font_face(load_font(fonts_dir, fnames, fsz), charsets[name], fsz)
        for name, fnames, fsz in font_specs
    ]

    giant_a = encode_giant_slot(fonts_dir, "A", 480, max_vis_h=392)
    giant_b = encode_giant_slot(fonts_dir, "B", 480, max_vis_h=392)
    giant_a_tab = encode_giant_slot(fonts_dir, "A", 620, max_vis_h=592)
    giant_b_tab = encode_giant_slot(fonts_dir, "B", 620, max_vis_h=592)

    vfade_lut = bytes(int(round(((255 - i) / 255.0) ** 1.28 * 255.0)) for i in range(256))
    exp_lut = bytes(int(round(np.exp(-2.2 * (i / 100.0)) * 255.0)) for i in range(256))
    luts = vfade_lut + exp_lut

    payload = bytearray(64)

    def append_aligned(data: bytes, align: int = 4) -> int:
        pad = (-len(payload)) % align
        if pad:
            payload.extend(b"\x00" * pad)
        off = len(payload)
        payload.extend(data)
        return off

    sprite_tbl_off = append_aligned(b"\x00" * (4 * len(sprite_blobs)))
    font_tbl_off = append_aligned(b"\x00" * (4 * len(font_blobs)))
    lut_off = append_aligned(luts)

    sprite_offs = [append_aligned(b) for b in sprite_blobs]
    font_offs = [append_aligned(b) for b in font_blobs]
    giant_a_off = append_aligned(giant_a)
    giant_b_off = append_aligned(giant_b)
    giant_a_tab_off = append_aligned(giant_a_tab)
    giant_b_tab_off = append_aligned(giant_b_tab)

    pad_end = (-len(payload)) % 4
    if pad_end:
        payload.extend(b"\x00" * pad_end)

    for i, off in enumerate(sprite_offs):
        struct.pack_into("<I", payload, sprite_tbl_off + i * 4, off)
    for i, off in enumerate(font_offs):
        struct.pack_into("<I", payload, font_tbl_off + i * 4, off)

    # 64-byte payload directory:
    # +0x00 sprite_count, +0x04 sprite_tbl_off, +0x08 font_count, +0x0C font_tbl_off,
    # +0x10 giant_a_off, +0x14 giant_b_off, +0x18 lut_off,
    # +0x1C giant_a_tab_off, +0x20 giant_b_tab_off
    struct.pack_into(
        "<IIIIIIIII",
        payload,
        0,
        len(sprite_blobs),
        sprite_tbl_off,
        len(font_blobs),
        font_tbl_off,
        giant_a_off,
        giant_b_off,
        lut_off,
        giant_a_tab_off,
        giant_b_tab_off,
    )

    stats = {
        "sprites": sum(len(b) for b in sprite_blobs),
        "fonts": sum(len(b) for b in font_blobs),
        "giants": len(giant_a) + len(giant_b) + len(giant_a_tab) + len(giant_b_tab),
        "total_raw": len(payload),
    }
    return bytes(payload), stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bake AMBA v2 external asset pack into core/fbui_ambient_parts/amba_v2_data.py")
    ap.add_argument("--icons-w11", type=Path, required=True, help="Directory with Win11 3D icons & github_white.png")
    ap.add_argument("--icons-old", type=Path, required=True, help="Directory with uefi.png & twrp_splash.png")
    ap.add_argument("--icons-sub", type=Path, required=True, help="Directory with shield.png")
    ap.add_argument("--avatar", type=Path, required=True, help="Avatar image path (JPEG/PNG)")
    ap.add_argument("--fonts-dir", type=Path, default=Path(os.environ.get("WINDIR", "/usr/share")) / "Fonts",
                    help="Directory containing msyhbd.ttc / msyh.ttc / segoeuib.ttf / consolab.ttf")
    ap.add_argument("--out", type=Path, default=ROOT / "core" / "fbui_ambient_parts" / "amba_v2_data.py")
    args = ap.parse_args(argv)

    payload, stats = build_amba_v2_payload(
        icons_w11=args.icons_w11,
        icons_old=args.icons_old,
        icons_sub=args.icons_sub,
        avatar_path=args.avatar,
        fonts_dir=args.fonts_dir,
    )
    zdata = zlib.compress(payload, level=9)
    b64 = base64.b64encode(zdata).decode("ascii")
    crc = zlib.crc32(payload) & 0xFFFFFFFF

    from verify.check_public import DENY_WORDS_RE
    assert not DENY_WORDS_RE.search(b64), "Unexpected deny-word substring in base64 payload!"

    lines = [
        "#!/usr/bin/env python3",
        "# -*- coding: utf-8 -*-",
        '"""core/fbui_ambient_parts/amba_v2_data.py -- Pre-baked AMBA v2 external asset pack (work_slot@0x720000).',
        "",
        "Generated by `scripts/bake_ambient_assets.py`. Contains high-res 3D icons, lossless circular",
        "avatars, 9 multi-size 4bpp anti-aliased CJK/Latin/Mono fonts, smooth phone/tablet giant A/B",
        "masks + bloom + top rim, and vfade/aurora LUTs. Loaded at runtime from work_slot@0x720000",
        "with IEEE CRC32 verification.",
        '"""',
        "from __future__ import annotations",
        "",
        "import base64",
        "import zlib",
        "",
        f"AMBA_V2_RAW_LEN = {len(payload)}",
        f"AMBA_V2_CRC32 = 0x{crc:08X}",
        f"AMBA_V2_SPRITE_COUNT = {len(SPRITE_NAMES)}",
        f"AMBA_V2_FONT_COUNT = {len(FONT_NAMES)}",
        "",
        "_AMBA_V2_ZLIB_B64 = (",
    ]
    for i in range(0, len(b64), 100):
        lines.append(f'    "{b64[i : i + 100]}"')
    lines.extend(
        [
            ")",
            "",
            "",
            "def load_amba_v2_payload() -> bytes:",
            '    """Decompress and return the verified AMBA v2 payload bytes."""',
            "    raw = zlib.decompress(base64.b64decode(_AMBA_V2_ZLIB_B64))",
            "    if len(raw) != AMBA_V2_RAW_LEN or (zlib.crc32(raw) & 0xFFFFFFFF) != AMBA_V2_CRC32:",
            '        raise RuntimeError("AMBA v2 baked payload integrity mismatch")',
            "    return raw",
            "",
        ]
    )

    args.out.write_text("\n".join(lines), encoding="utf-8")
    print(f"Baked {args.out}")
    print(f"  sprites   : {stats['sprites']:>8,d} B ({len(SPRITE_NAMES)} sprites)")
    print(f"  fonts     : {stats['fonts']:>8,d} B ({len(FONT_NAMES)} faces, 4bpp AA)")
    print(f"  giants    : {stats['giants']:>8,d} B (phone 480pt + tablet 620pt A/B)")
    print(f"  total raw : {stats['total_raw']:>8,d} B ({stats['total_raw']/1024:.1f} KiB / 768 KiB cap)")
    print(f"  zlib b64  : {len(b64):>8,d} chars ({len(zdata):,d} B zlib)")
    print(f"  crc32     : 0x{crc:08X}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
