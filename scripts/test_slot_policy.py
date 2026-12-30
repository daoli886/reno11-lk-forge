#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline tests for core.slot_policy."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.slot_policy import (  # noqa: E402
    DEFAULT_FALLBACK_SLOT,
    DEFAULT_WORK_SLOT,
    SlotPolicyError,
    load_slot_policy,
    refuse_fallback_write,
    resolve_work_slot,
    validate_pair,
)


def expect_error(fn, *args) -> None:
    try:
        fn(*args)
    except SlotPolicyError:
        return
    raise AssertionError(f"{fn.__name__}{args} should have failed")


def main() -> int:
    policy = load_slot_policy(None)
    assert policy["work"] == DEFAULT_WORK_SLOT == "lk_a"
    assert policy["fallback"] == DEFAULT_FALLBACK_SLOT == "lk_b"
    assert resolve_work_slot(None) == "lk_a"

    profile = ROOT / "profiles" / "z8-v24-public.toml"
    loaded = load_slot_policy(profile)
    assert loaded["work"] == "lk_a"
    assert loaded["fallback"] == "lk_b"
    assert loaded["work_letter"] == "a"

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "device.toml"
        path.write_text(
            '[slot_policy]\nwork = "lk_b"\nfallback = "lk_a"\n',
            encoding="utf-8",
        )
        inverted = load_slot_policy(path)
        assert inverted["work"] == "lk_b"
        assert inverted["fallback"] == "lk_a"
        assert resolve_work_slot(path) == "lk_b"
        expect_error(resolve_work_slot, path, "lk_a")

    expect_error(validate_pair, "lk_a", "lk_a")
    expect_error(validate_pair, "preloader", "lk_b")
    expect_error(refuse_fallback_write, "lk_b", "lk_b")
    refuse_fallback_write("lk_a", "lk_b")

    # Verify builders embed the declared work slot and not the fallback slot.
    from core.v23_patches import build_smart_fbgate
    from core.v24_patches import build_boot_slot_ui
    from core.fbui_pro import build_fbui_pro_module

    for slot, other in (("lk_a", "lk_b"), ("lk_b", "lk_a")):
        gate = build_smart_fbgate(work_slot=slot)
        assert f"{slot}\x00".encode() in gate and f"{other}\x00".encode() not in gate
        loader, _, _ = build_boot_slot_ui(work_slot=slot)
        assert f"{slot}\x00".encode() in loader and f"{other}\x00".encode() not in loader
        ui = build_fbui_pro_module(work_slot=slot)
        assert f"{slot}\x00".encode() in ui and f"{other}\x00".encode() not in ui

    print("PASS test_slot_policy.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
