#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/check_skeleton.py -- Verify lk-forge six-layer public repository skeleton (ASCII output)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

LAYERS = [
    ("core", "mechanism layer"),
    ("slot_c", "C slot module layer"),
    ("profiles", "device profile layer"),
    ("build", "build/orchestration layer"),
    ("verify", "verification & emulation layer"),
    ("docs", "living guides"),
]

REQUIRED_FILES = [
    "README.md",
    "AGENTS.md",
    ".gitignore",
    "core/paths.py",
    "build/orchestrate.py",
    "build/claims.json",
    "verify/run_all.py",
    "verify/check_public.py",
    "verify/diff_gate.py",
    "docs/COMPATIBILITY.md",
    "docs/COMPATIBILITY_zh-CN.md",
    "docs/PORTING.md",
    "docs/PORTING_zh-CN.md",
    "docs/HOW-IT-WORKS.md",
    "docs/HOW-IT-WORKS_zh-CN.md",
    "docs/FASTBOOT-BOOT.md",
    "docs/FASTBOOT-BOOT_zh-CN.md",
    "docs/SLOT-C-GUIDE.md",
    "docs/SLOT-C-GUIDE_zh-CN.md",
    "docs/JOURNEY.md",
    "docs/JOURNEY_zh-CN.md",
    "core/slot_policy.py",
    "LICENSE",
]


def main() -> int:
    print(f"check_skeleton.py -- root: {ROOT}")
    missing = 0
    for d, desc in LAYERS:
        ok = (ROOT / d).is_dir()
        print(f"[{'OK' if ok else 'MISSING':<7s}] dir   {d}/ ({desc})")
        if not ok:
            missing += 1
    for rel in REQUIRED_FILES:
        ok = (ROOT / rel).is_file()
        print(f"[{'OK' if ok else 'MISSING':<7s}] file  {rel}")
        if not ok:
            missing += 1
    total = len(LAYERS) + len(REQUIRED_FILES)
    if missing:
        print(f"FAIL: {missing}/{total} missing")
        return 1
    print(f"PASS: {total}/{total} skeleton items present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
