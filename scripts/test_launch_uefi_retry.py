#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline parser/gate checks for launch_uefi.py. No device, no fastboot."""
from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.launch_uefi import (
    build_fetch_cmd,
    check_slot_hash,
    default_fetch_tool,
    launch_refuse_reason,
    parse_getvar,
    parse_retry_count,
    serial_binding_refuse_reason,
    slot_bytes_refuse_reason,
    slot_hash_precheck,
)
from scripts.write_uefi_slot import (
    DEFAULT_IMAGE,
    DEFAULT_SHA256,
    UEFI_SLOT_OFF,
    fetch_bound_serial,
)


CASES = [
    (
        "platform-tools slot a retry 4",
        "current-slot: a\nFinished. Total time: 0.001s\n",
        "slot-retry-count:a: 4\nFinished. Total time: 0.000s\n",
        None,
    ),
    (
        "bootloader prefix retry 2",
        "(bootloader) current-slot: a\nOKAY [  0.001s]\n",
        "(bootloader) slot-retry-count:a: 2\nOKAY [  0.002s]\n",
        None,
    ),
    (
        "retry 1 refuses",
        "current-slot: a\n",
        "slot-retry-count:a: 1\n",
        "<= 1",
    ),
    (
        "retry 0 refuses",
        "current-slot: a\n",
        "slot-retry-count:a: 0\n",
        "<= 1",
    ),
    (
        "slot b refuses",
        "current-slot: b\n",
        "slot-retry-count:a: 6\n",
        "not a",
    ),
    (
        "missing retry refuses",
        "current-slot: a\n",
        "FAILED (remote: Get slot-retry-count:a fail)\n",
        "missing/unreadable",
    ),
    (
        "empty retry refuses",
        "current-slot: a\n",
        "slot-retry-count:a:\nFinished. Total time: 0.001s\n",
        "missing/unreadable",
    ),
    (
        "garbage retry refuses",
        "current-slot: a\n",
        "slot-retry-count:a: yes\n",
        "missing/unreadable",
    ),
    (
        "missing current-slot refuses",
        "FAILED (remote: unknown variable)\n",
        "slot-retry-count:a: 4\n",
        "missing/unreadable",
    ),
]


class FetchProbe:
    def __init__(self, payload: bytes | None, rc: int = 0, out: str = "fake-fetch"):
        self.payload = payload
        self.rc = rc
        self.out = out
        self.calls = 0
        self.last_len = None
        self.last_sha = None

    def __call__(self, tool, out_path, image_len, expect_sha256, timeout=90, work_slot="lk_a"):
        self.calls += 1
        self.last_len = image_len
        self.last_sha = expect_sha256
        if self.payload is not None:
            Path(out_path).write_bytes(self.payload)
        return self.rc, self.out


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_hash_tests() -> tuple[int, int]:
    failed = 0
    passed = 0
    payload = b"UEFI-SLOT-HASH-TEST-BYTES-0123456789"
    digest = _sha(payload)
    mismatch = _sha(b"other-bytes")

    with tempfile.TemporaryDirectory(prefix="launch_uefi_hash_") as tmp:
        tmp_path = Path(tmp)
        image_path = tmp_path / "expected.img"
        image_path.write_bytes(payload)
        missing_path = tmp_path / "missing.img"
        bad_image = tmp_path / "bad.img"
        bad_image.write_bytes(b"stale-or-partial-slot-bytes")

        reason, length, expect = slot_hash_precheck(image_path, digest, hash_explicit=False)
        ok = reason is None and length == len(payload) and expect == digest
        print(("PASS" if ok else "FAIL") + ": local image hash precheck allow")
        print(f"  reason={reason!r} len={length} expect={expect}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        reason, length, expect = slot_hash_precheck(bad_image, digest, hash_explicit=True)
        ok = reason is not None and "local image sha256 mismatch" in reason
        print(("PASS" if ok else "FAIL") + ": local image hash mismatch refuse")
        print(f"  reason={reason!r}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        reason, length, expect = slot_hash_precheck(
            missing_path, DEFAULT_SHA256, hash_explicit=False
        )
        ok = reason is not None and "explicit --expect-sha256" in reason
        print(("PASS" if ok else "FAIL") + ": missing local image without explicit hash refuse")
        print(f"  reason={reason!r}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        reason, length, expect = slot_hash_precheck(missing_path, None, hash_explicit=False)
        ok = reason is not None and "missing/invalid" in reason
        print(("PASS" if ok else "FAIL") + ": missing hash refuse")
        print(f"  reason={reason!r}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        reason, length, expect = slot_hash_precheck(
            missing_path, digest, hash_explicit=True, image_len=None
        )
        ok = reason is not None and "without --len" in reason
        print(("PASS" if ok else "FAIL") + ": missing local image explicit hash without --len refuse")
        print(f"  reason={reason!r}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        reason, length, expect = slot_hash_precheck(
            missing_path, digest, hash_explicit=True, image_len=len(payload)
        )
        ok = reason is None and length == len(payload) and expect == digest
        print(("PASS" if ok else "FAIL") + ": missing local image explicit hash + --len allow precheck")
        print(f"  reason={reason!r} len={length}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(payload)
        rc = check_slot_hash(
            image_path,
            digest,
            hash_explicit=True,
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 0 and probe.calls == 1 and probe.last_len == len(payload)
        print(("PASS" if ok else "FAIL") + ": hash-match allow")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(b"X" * len(payload))
        rc = check_slot_hash(
            image_path,
            digest,
            hash_explicit=True,
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 2 and probe.calls == 1
        print(("PASS" if ok else "FAIL") + ": hash-mismatch refuse")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(payload)
        rc = check_slot_hash(
            missing_path,
            None,
            hash_explicit=False,
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 2 and probe.calls == 0
        print(("PASS" if ok else "FAIL") + ": missing-hash refuse before fetch")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(payload)
        rc = check_slot_hash(
            missing_path,
            digest,
            hash_explicit=True,
            image_len=len(payload),
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 0 and probe.calls == 1
        print(("PASS" if ok else "FAIL") + ": missing local image explicit hash fetch allow")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(payload[:8])
        rc = check_slot_hash(
            image_path,
            digest,
            hash_explicit=True,
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 2 and probe.calls == 1
        print(("PASS" if ok else "FAIL") + ": short read refuse")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(None, rc=3, out="transport fail")
        rc = check_slot_hash(
            image_path,
            digest,
            hash_explicit=True,
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 2 and probe.calls == 1
        print(("PASS" if ok else "FAIL") + ": fetch failure refuse")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        probe = FetchProbe(payload)
        rc = check_slot_hash(
            bad_image,
            digest,
            hash_explicit=True,
            fetch_tool=tmp_path / "unused-fetch.py",
            fetch_runner=probe,
        )
        ok = rc == 2 and probe.calls == 0
        print(("PASS" if ok else "FAIL") + ": local mismatch refuses before device fetch")
        print(f"  rc={rc} fetch_calls={probe.calls}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        bytes_reason = slot_bytes_refuse_reason(payload, len(payload), digest)
        ok = bytes_reason is None
        print(("PASS" if ok else "FAIL") + ": slot bytes match")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        bytes_reason = slot_bytes_refuse_reason(payload, len(payload), mismatch)
        ok = bytes_reason is not None and "mismatch" in bytes_reason
        print(("PASS" if ok else "FAIL") + ": slot bytes mismatch")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        cmd = build_fetch_cmd(default_fetch_tool(), tmp_path / "out.bin", len(payload), digest)
        ok = (
            cmd[2] == "lk_a"
            and "--offset" in cmd
            and cmd[cmd.index("--offset") + 1] == f"0x{UEFI_SLOT_OFF:X}"
            and "--len" in cmd
            and cmd[cmd.index("--len") + 1] == str(len(payload))
            and "--verify-sha" in cmd
            and cmd[cmd.index("--verify-sha") + 1] == digest
            and "--serial" not in cmd
        )
        print(("PASS" if ok else "FAIL") + ": fetch CLI uses real private-tool flags")
        print(f"  cmd={cmd}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        ok = DEFAULT_IMAGE.name == "uefi-msm-fb0d-nvtpeek.img"
        print(("PASS" if ok else "FAIL") + ": imported default image is nvtpeek")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        ok = DEFAULT_SHA256 == "62d983dc4a72a8d0b79f283473807fbbbcca4dfdc055440aebcc2dc9eedd47ea"
        print(("PASS" if ok else "FAIL") + ": imported default sha256 is nvtpeek")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        if DEFAULT_IMAGE.is_file():
            live = hashlib.sha256(DEFAULT_IMAGE.read_bytes()).hexdigest()
            ok = live == DEFAULT_SHA256
            print(("PASS" if ok else "FAIL") + ": default nvtpeek image matches imported sha256")
            print(f"  live={live}")
            failed += 0 if ok else 1
            passed += 1 if ok else 0
        else:
            print("FAIL: default nvtpeek image missing")
            failed += 1

        bound = fetch_bound_serial(default_fetch_tool())
        mismatch_reason = serial_binding_refuse_reason("FAKE-SERIAL", default_fetch_tool())
        ok = mismatch_reason is not None and "no --serial" in mismatch_reason
        print(("PASS" if ok else "FAIL") + ": mismatched launch serial refuse")
        print(f"  reason={mismatch_reason!r}")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

        match_reason = (
            serial_binding_refuse_reason(bound, default_fetch_tool()) if bound else "missing-bound"
        )
        ok = bound is not None and match_reason is None
        print(("PASS" if ok else "FAIL") + ": bound launch serial allow")
        failed += 0 if ok else 1
        passed += 1 if ok else 0

    return failed, passed


def main() -> int:
    failed = 0
    for title, slot_out, retry_out, expect_substr in CASES:
        slot = parse_getvar(slot_out, "current-slot")
        retry = parse_getvar(retry_out, "slot-retry-count:a")
        reason = launch_refuse_reason(slot, retry, "lk_a")
        if expect_substr is None:
            ok = reason is None
        else:
            ok = reason is not None and expect_substr in reason
        status = "PASS" if ok else "FAIL"
        print(f"{status}: {title}")
        print(f"  parsed current-slot={slot!r} slot-retry-count:a={retry!r}")
        print(f"  refuse={reason!r}")
        if not ok:
            failed += 1

    extra = [
        (parse_retry_count("4") == 4, "parse_retry_count 4"),
        (parse_retry_count("1") == 1, "parse_retry_count 1"),
        (parse_retry_count(None) is None, "parse_retry_count None"),
        (parse_getvar("", "current-slot") is None, "empty output"),
    ]
    for ok, title in extra:
        print(("PASS" if ok else "FAIL") + f": {title}")
        if not ok:
            failed += 1

    hash_failed, hash_passed = run_hash_tests()
    failed += hash_failed

    if failed:
        print(f"RESULT: {failed} FAIL")
        return 1
    print(f"RESULT: {len(CASES) + len(extra) + hash_passed} PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
