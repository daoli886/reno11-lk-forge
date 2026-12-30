#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/reno11_addrs.py -- Reno11 (PJH110 16.0.3.500) address globals for the generators.

Every value is a bin offset (or full VA for VA_*), verified against the stock payload
unless flagged ``candidate``.  ``0`` means "not located yet" -- it is only used where
the surrounding template never calls it on this build path.
"""
from __future__ import annotations

# Link/runtime base of the Reno11 stock LK image.  Evidence: 1787 absolute qwords in the
# payload point into [base, base+len) at 0xFFFF000050F00000 (e.g. the self-referencing
# list head at bin@0xED7E0 = 0xFFFF000050FED7E0); zero point into a 0xFFFF000080000000
# based window.  The Z8 image uses 0xFFFF000080000000 -- do not inherit that here.
RENO11_ALIAS = 0xFFFF000050F00000
ALIAS = RENO11_ALIAS  # VA_* expressions below use this base

__all__ = ["RENO11_ALIAS", "RENO11_V23", "RENO11_V24"]

# ---- v24_patches globals --------------------------------------------------------
RENO11_V24: dict[str, int] = {
    "ALIAS": RENO11_ALIAS,
    # caves (all zero in stock, see pjh110-16.0.3.500.claims.json).
    # BIN_API_TBL must live in the first page: the loader materialises it with
    # `adrp x2,#ALIAS ; add x2,x2,#BIN_API_TBL` (12-bit unsigned immediate).
    # The gate grows when the debug trace stages are enabled, so the 208 B API
    # table sits at 0x690..0x760 and the gate may use 0x370..0x690.
    "BIN_API_TBL": 0x690,
    "BIN_CAVE": 0x1788,
    "CAVE_MAX": 0x878,
    "BIN_DPUTC_CAVE": 0x29B0,
    "DPUTC_CAVE_MAX": 156,
    "BIN_RBTICKET_CAVE": 0x2A50,
    "RBTICKET_CAVE_MAX": 56,
    "BIN_FBBOOT_DISP_CAVE": 0x2A90,
    "BIN_FBBOOT_REG_CAVE": 0x2AF0,
    "BIN_FBBOOT_REG_HOOK": 0,
    "BIN_GUARD_POL_CAVE": 0x2860,
    "GUARD_POL_CAVE_MAX": 124,
    "BIN_GUARD_BODY_CAVE": 0x28E0,
    "GUARD_BODY_CAVE_MAX": 196,
    "BIN_GUARD_FLASH_FAIL": 0,
    "BIN_GUARD_ERASE_FAIL": 0,
    "BIN_GUARD_FLASH_CALL": 0,
    "BIN_GUARD_ERASE_CALL": 0,
    "BIN_GUARD_ORIG_FN": 0,
    # hook sites
    "BIN_VINIT_CALL": 0x3674,
    "BIN_VINIT_ORIG": 0x4D584,
    "BIN_LOGO_CALL": 0,
    "BIN_LOGO_ORIG": 0,          # candidate: fastboot logo call not located yet
    "BIN_TICK_CALL": 0xB43C,
    "BIN_TICK_ORIG": 0x7E850,
    "BIN_DPUTC_CALL": 0,
    "BIN_DPUTC_ORIG": 0,
    "BIN_RBTICKET_CALL": 0,
    "BIN_STG1_REARM_LEN": 0,
    "BIN_FBGATE_NOP": 0,
    "BIN_FLASH_DOOR": 0,
    "BIN_ERASE_DOOR": 0,
    "BIN_CRC32_FN": 0,
    # primitives
    "BIN_STRNCMP": 0x80384,
    "BIN_INFO": 0x98F8,
    "BIN_BIO_OPEN": 0x7DAAC,
    "BIN_BIO_READ": 0x7DB38,     # byte-offset read dispatcher (bounds [dev+0x20], -> [dev+0x70])
    "BIN_BIO_WRITE": 0x7DBA8,    # byte-offset write dispatcher (bounds [dev+0x20], -> [dev+0x80])
    # NOTE: 0x7DB70 is NOT bio_write -- it is the block-unit dispatcher (bounds [dev+0x38],
    # -> [dev+0x78], the low-level block READ callback).  Feeding it a byte offset (e.g.
    # POLICY 0x4F0000 with only 0x500 blocks) makes it return 0 silently.
    "BIN_BIO_CLOSE": 0x7DA3C,
    # 0x7EEB0 is calloc(n, size) on this build; the loader needs align-first
    # semantics, so it is served by memalign_shim (see core/reno11_patches.py).
    "BIN_MEMALIGN": 0x1C00,
    "BIN_KEY_PRESSED": 0x2C9F8,
    "BIN_DISP_UPD": 0x5F874,     # stock console flush wrapper: cache clean (0x73D0) + commit (0x608AC)
    "BIN_MTK_HALT": 0x27E20,
    "BIN_SET_NONRST2": 0x4D7DC,
    "BIN_CUR_TIME": 0x16D48,
    "BIN_VIDEO_PUTC": 0,
    "BIN_VIDEO_CLS": 0,
    "BIN_FASTBOOT_REG": 0x961C,
    "BIN_FASTBOOT_FAIL": 0x9998,
    "BIN_CMD_CONTINUE": 0,
    # globals (full VAs)
    "VA_UI_STATE": ALIAS + 0x114600,   # 64 B inside the taint-scan free run 0x1144AC..0x114AC8 of the fastboot BSS page
    "VA_PWR_SEQ": ALIAS + 0x1141C4,    # self-owned counter, bumped by loader/fastboot tick on power edge
    "VA_VIDEO_CTX": 0,                 # candidate: console globals not located yet
    "VA_GD": ALIAS + 0x1CB180,
    "VA_FBBASE": ALIAS + 0x1CB178,
    "VA_VARLIST": ALIAS + 0x1141E0,
    # NULL -> fbui hides the DebugLog panel (real ring-log globals not located yet).
    "VA_LOG_HDR": 0,
    "VA_LOG_BUF": 0,
    "VA_BOOT_REASON": ALIAS + 0x11402C,
    "VA_RC_BASE": ALIAS + 0x13FC70,
    "VA_TOPRGU": 0xFFFF00001C007000,
}

# ---- v23_patches globals (smart_fbgate only) --------------------------------------
RENO11_V23: dict[str, int] = {
    "ALIAS": RENO11_ALIAS,
    "BIN_SPARE_C": 0x370,
    "SPARE_C_MAX": 0x490,        # 0x370..0x800
    "BIN_KEY_PRESSED": 0x2C9F8,
    "BIN_GET_BOOT_REASON": 0x3AA8,
    "BIN_RC_WDT_STATUS": 0x1DBAC,
    "BIN_RC_EXP_TYPE": 0x1DBDC,
    "BIN_BIO_OPEN": 0x7DAAC,
    "BIN_BIO_READ": 0x7DB38,
    "BIN_BIO_WRITE": 0x7DBA8,   # byte-offset dispatcher (0x7DB70 is block-read, not write)
    "BIN_BIO_CLOSE": 0x7DA3C,
    "BIN_NOTIFY_FB": 0xA0A8,
    "BIN_NOTIFY_LINUX": 0x12F70,
    "POLICY_OFF": 0x4F0000,
}
