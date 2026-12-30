#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline checks for write_uefi_slot readback compare. No device, no fetch, no write."""
from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.write_uefi_slot import (
    compare_readback,
    fetch_argv,
    fetch_bound_serial,
    default_fetch_tool,
    readback_path_for,
    self_check_readback_compare,
)


def main() -> int:
    failed = 0
    payload = b"packed-uefi-image-bytes"
    digest = hashlib.sha256(payload).hexdigest()

    with tempfile.TemporaryDirectory(prefix="test-uefi-slot-readback-") as tmp:
        tmp_dir = Path(tmp)
        match = tmp_dir / "match.bin"
        mismatch = tmp_dir / "mismatch.bin"
        match.write_bytes(payload)
        mismatch.write_bytes(b"packed-uefi-image-byteS")

        ok, detail = compare_readback(match, digest, len(payload))
        print(("PASS" if ok else "FAIL") + f": matching file accepted ({detail})")
        if not ok:
            failed += 1

        ok, detail = compare_readback(mismatch, digest, len(payload))
        rejected = not ok
        print(("PASS" if rejected else "FAIL") + f": mismatched file rejected ({detail})")
        if not rejected:
            failed += 1

        short = tmp_dir / "short.bin"
        short.write_bytes(payload[:-1])
        ok, detail = compare_readback(short, digest, len(payload))
        rejected = not ok
        print(("PASS" if rejected else "FAIL") + f": short file rejected ({detail})")
        if not rejected:
            failed += 1

    image = ROOT / "out" / "uefi-msm-fb0d-nvtpeek.img"
    expected_out = ROOT / "out" / "lk_a-uefi-msm-fb0d-nvtpeek-readback.bin"
    got_out = readback_path_for(image)
    name_ok = got_out == expected_out
    print(("PASS" if name_ok else "FAIL") + f": deterministic readback name {got_out}")
    if not name_ok:
        failed += 1

    fetch_tool = default_fetch_tool()
    argv = fetch_argv(fetch_tool, expected_out, 0x800000, 4132864, digest)
    cli_ok = (
        argv[1] == str(fetch_tool)
        and argv[2] == "lk_a"
        and argv[3] == str(expected_out)
        and argv[4:8] == ["--offset", "0x800000", "--len", "4132864"]
        and argv[8] == "--verify-sha"
        and argv[9] == digest
        and "--serial" not in argv
    )
    print(("PASS" if cli_ok else "FAIL") + f": fetch CLI {argv}")
    if not cli_ok:
        failed += 1

    bound = fetch_bound_serial(fetch_tool)
    serial_ok = bool(bound)
    print(("PASS" if serial_ok else "FAIL") + f": fetch tool bound serial {bound!r}")
    if not serial_ok:
        failed += 1

    helper_rc = self_check_readback_compare()
    print(("PASS" if helper_rc == 0 else "FAIL") + f": writer --self-check helper rc={helper_rc}")
    if helper_rc != 0:
        failed += 1

    if failed:
        print(f"RESULT: {failed} FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
