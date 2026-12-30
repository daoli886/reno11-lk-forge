#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_ambient_parts/__init__.py -- Modular parts for Ambient Deep Space Aurora FBUI (v9.2)."""
from __future__ import annotations

from core.fbui_ambient_parts.assets import (
    AMBIENT_ASSET_MAGIC,
    AMBIENT_ASSET_MAX_LEN,
    AMBIENT_ASSET_OFF,
    AMBIENT_ASSET_VERSION,
    DEFAULT_DEVICE_MODEL,
    DEFAULT_DEVICE_SOC,
    build_ambient_asset_blob,
    emit_ambient_rodata,
    load_device_info_from_profile,
    rle_packbits_encode,
    validate_ambient_asset_off,
)
from core.fbui_ambient_parts.event_loop import emit_ambient_event_loop
from core.fbui_ambient_parts.gfx import emit_ambient_gfx
from core.fbui_ambient_parts.screens import emit_ambient_screens

__all__ = [
    "AMBIENT_ASSET_MAGIC",
    "AMBIENT_ASSET_MAX_LEN",
    "AMBIENT_ASSET_OFF",
    "AMBIENT_ASSET_VERSION",
    "DEFAULT_DEVICE_MODEL",
    "DEFAULT_DEVICE_SOC",
    "build_ambient_asset_blob",
    "emit_ambient_event_loop",
    "emit_ambient_gfx",
    "emit_ambient_rodata",
    "emit_ambient_screens",
    "load_device_info_from_profile",
    "rle_packbits_encode",
    "validate_ambient_asset_off",
]
