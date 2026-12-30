#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Manual fastboot launcher for the UEFI image stored at the declared work slot @0x800000.

  python scripts/launch_uefi.py --serial <SN> --prepare
  python scripts/launch_uefi.py --serial <SN> --jump

Before --prepare or --jump, the launcher reads current-slot and
slot-retry-count:<work letter>. It then fetches the work slot at 0x800000 for
the expected image length and refuses unless sha256 matches. oem stg1 is sent
only after both gates pass. Misc is never written here.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.m3_payloads import build_uefi_launch_payload, load_syms_from_profile
from core.paths import env_with_fastboot, resolve_fastboot, resolve_path
from core.slot_policy import load_slot_policy, resolve_work_slot, slot_letter
from scripts.slot_ctl import default_fastboot, run_stg1
from scripts.write_uefi_slot import (
    DEFAULT_IMAGE,
    DEFAULT_SHA256,
    UEFI_SLOT_OFF,
    default_fetch_tool,
    fetch_bound_serial,
)

GETVAR_TIMEOUT = 15
FETCH_TIMEOUT = 180
RETRY_RESTORE_HINT = "misc retry must be restored before another jump"
SLOT_PART = "lk_a"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_getvar(output: str, name: str) -> str | None:
    """Extract a fastboot getvar value from combined stdout/stderr.

    Accepts common host formats:
      current-slot: b
      (bootloader) current-slot: b
      slot-retry-count:b: 4
    Returns None when the named variable is missing or the reply is FAILED.
    """
    if not output:
        return None
    pattern = re.compile(
        rf"^[ \t]*(?:\(bootloader\)[ \t]*)?{re.escape(name)}[ \t]*:[ \t]*(.*?)[ \t]*$",
        re.IGNORECASE | re.MULTILINE,
    )
    found: str | None = None
    for match in pattern.finditer(output):
        value = match.group(1).strip()
        if not value:
            continue
        if value.upper().startswith("FAILED"):
            continue
        found = value
    if found is not None:
        return found
    if re.search(r"\bFAILED\b", output, re.IGNORECASE):
        return None
    return None


def parse_retry_count(value: str | None) -> int | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if not re.fullmatch(r"-?\d+", text):
        return None
    return int(text, 10)


def launch_refuse_reason(
    current_slot: str | None,
    retry_text: str | None,
    work_slot: str = SLOT_PART,
) -> str | None:
    """Return a refuse reason, or None when launch is allowed."""
    want = slot_letter(work_slot)
    retry_name = f"slot-retry-count:{want}"
    if current_slot is None or not current_slot.strip():
        return (
            "current-slot is missing/unreadable; "
            + RETRY_RESTORE_HINT
        )
    slot = current_slot.strip().lower()
    if slot != want:
        return (
            f"current-slot is {current_slot.strip()!r}, not {want}; "
            + RETRY_RESTORE_HINT
        )
    retry = parse_retry_count(retry_text)
    if retry is None:
        shown = "<missing>" if retry_text is None else repr(retry_text)
        return (
            f"{retry_name} is missing/unreadable ({shown}); "
            + RETRY_RESTORE_HINT
        )
    if retry <= 1:
        return (
            f"{retry_name} is {retry} (<= 1); "
            + RETRY_RESTORE_HINT
        )
    return None


def normalize_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not SHA256_RE.fullmatch(text):
        return None
    return text.lower()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_image_path(image: str | Path) -> Path:
    path = Path(image)
    if path.is_file():
        return path
    cand = ROOT / path
    if cand.is_file():
        return cand
    if path.is_absolute():
        return path
    return cand


def parse_len(text: str) -> int:
    return int(text, 0)


def slot_hash_precheck(
    image_path: Path,
    expect_sha256: str | None,
    hash_explicit: bool,
    image_len: int | None = None,
) -> tuple[str | None, int | None, str | None]:
    """Local checks before any device fetch.

    Returns (refuse_reason, expected_len, expected_sha256).
    """
    expect = normalize_sha256(expect_sha256)
    if expect is None:
        shown = "<missing>" if not expect_sha256 else repr(expect_sha256)
        return f"expected sha256 is missing/invalid ({shown})", None, None

    if image_path.is_file():
        size = image_path.stat().st_size
        if size <= 0:
            return f"local image is empty: {image_path}", None, None
        digest = sha256_file(image_path)
        if digest != expect:
            return (
                f"local image sha256 mismatch: got {digest} expected {expect} ({image_path})",
                None,
                None,
            )
        if image_len is not None and image_len != size:
            return (
                f"--len {image_len} does not match local image size {size} ({image_path})",
                None,
                None,
            )
        return None, size, expect

    if not hash_explicit:
        return (
            f"local image not found: {image_path}; "
            "device fetch requires an explicit --expect-sha256",
            None,
            None,
        )
    if image_len is None or image_len <= 0:
        return (
            f"local image not found: {image_path}; "
            "cannot determine expected image length without --len",
            None,
            None,
        )
    return None, image_len, expect


def serial_binding_refuse_reason(serial: str, fetch_tool: Path) -> str | None:
    """fetchfast_pull_private.py has no --serial; refuse a mismatched launch serial."""
    bound = fetch_bound_serial(fetch_tool)
    if not bound:
        return (
            "could not read fetch-tool serial binding from "
            f"{fetch_tool.parent / 'fetch_pull.py'}"
        )
    if serial != bound:
        return (
            f"--serial {serial} does not match fetch tool binding {bound}; "
            "fetchfast_pull_private.py has no --serial and would read a different device"
        )
    return None


def slot_bytes_refuse_reason(
    data: bytes | None,
    expected_len: int,
    expect_sha256: str,
) -> str | None:
    if data is None:
        return "slot fetch produced no bytes"
    if len(data) != expected_len:
        return (
            f"slot fetch short/long read: got {len(data)} B expected {expected_len} B "
            f"at {SLOT_PART}@0x{UEFI_SLOT_OFF:X}"
        )
    digest = sha256_bytes(data)
    if digest != expect_sha256.lower():
        return (
            f"slot sha256 mismatch: got {digest} expected {expect_sha256.lower()} "
            f"at {SLOT_PART}@0x{UEFI_SLOT_OFF:X}"
        )
    return None


def build_fetch_cmd(
    tool: Path,
    out_path: Path,
    image_len: int,
    expect_sha256: str,
    work_slot: str = SLOT_PART,
) -> list[str]:
    """Real CLI of fetchfast_pull_private.py. That tool has no --serial."""
    return [
        sys.executable,
        str(tool),
        work_slot,
        str(out_path),
        "--offset",
        f"0x{UEFI_SLOT_OFF:X}",
        "--len",
        str(image_len),
        "--verify-sha",
        expect_sha256.lower(),
        "--quiet",
    ]


def run_slot_fetch(
    tool: Path,
    out_path: Path,
    image_len: int,
    expect_sha256: str,
    timeout: int = FETCH_TIMEOUT,
    work_slot: str = SLOT_PART,
    fastboot: Path | None = None,
) -> tuple[int, str]:
    if not tool.is_file():
        return 2, f"fetch tool not found: {tool}"
    cmd = build_fetch_cmd(tool, out_path, image_len, expect_sha256, work_slot)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env_with_fastboot(fastboot),
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        out = ""
        if exc.stdout:
            out += exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode("utf-8", "replace")
        if exc.stderr:
            out += exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode("utf-8", "replace")
        return 124, out + f"\nslot fetch timed out after {timeout}s"
    except OSError as exc:
        return 2, f"slot fetch failed: {exc}"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def check_slot_hash(
    image: str | Path,
    expect_sha256: str | None,
    hash_explicit: bool,
    image_len: int | None = None,
    fetch_tool: Path | None = None,
    fetch_runner=None,
    fetch_timeout: int = FETCH_TIMEOUT,
    work_slot: str = SLOT_PART,
) -> int:
    """Fetch work_slot@0x800000 and refuse unless sha256 matches. Return 0 to continue."""
    image_path = resolve_image_path(image)
    reason, expected_len, expect = slot_hash_precheck(
        image_path, expect_sha256, hash_explicit, image_len
    )
    if reason:
        print(f"REFUSED: {reason}")
        print("This launcher does not send oem stg1 after a slot hash refuse.")
        return 2

    assert expected_len is not None and expect is not None
    print(f"[launch_uefi] expected image: {image_path}")
    print(f"[launch_uefi] expected length: {expected_len}")
    print(f"[launch_uefi] expected sha256: {expect}")
    print(f"[launch_uefi] fetch {work_slot}@0x{UEFI_SLOT_OFF:X} len={expected_len}")

    tool = fetch_tool if fetch_tool is not None else default_fetch_tool()
    runner = fetch_runner if fetch_runner is not None else run_slot_fetch

    with tempfile.TemporaryDirectory(prefix="launch_uefi_slot_") as tmp:
        out_path = Path(tmp) / f"{work_slot}-slot.bin"
        rc, out = runner(tool, out_path, expected_len, expect, timeout=fetch_timeout, work_slot=work_slot)
        if out.strip():
            print(out.strip())
        if rc != 0:
            print(f"REFUSED: slot fetch failed rc={rc}")
            print("This launcher does not send oem stg1 after a slot hash refuse.")
            return 2
        if not out_path.is_file():
            print("REFUSED: slot fetch produced no output file")
            print("This launcher does not send oem stg1 after a slot hash refuse.")
            return 2
        data = out_path.read_bytes()
        bytes_reason = slot_bytes_refuse_reason(data, expected_len, expect)
        if bytes_reason:
            print(f"REFUSED: {bytes_reason}")
            print("This launcher does not send oem stg1 after a slot hash refuse.")
            return 2
        print(f"[launch_uefi] slot sha256 match: {expect}")
    return 0


def run_getvar(fb: Path, serial: str, name: str, timeout: int = GETVAR_TIMEOUT) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            [str(fb), "-s", serial, "getvar", name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        out = ""
        if exc.stdout:
            out += exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode("utf-8", "replace")
        if exc.stderr:
            out += exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode("utf-8", "replace")
        return 124, out + f"\ngetvar {name} timed out after {timeout}s"
    except OSError as exc:
        return 2, f"getvar {name} failed: {exc}"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def check_slot_retry(fb: Path, serial: str, work_slot: str = SLOT_PART) -> int:
    """Read and print slot getvars. Return 0 to continue, non-zero to refuse."""
    retry_name = f"slot-retry-count:{slot_letter(work_slot)}"
    slot_rc, slot_out = run_getvar(fb, serial, "current-slot")
    retry_rc, retry_out = run_getvar(fb, serial, retry_name)

    current_slot = parse_getvar(slot_out, "current-slot") if slot_rc == 0 else None
    retry_text = parse_getvar(retry_out, retry_name) if retry_rc == 0 else None

    print(f"[launch_uefi] current-slot: {current_slot if current_slot is not None else '<unreadable>'}")
    print(
        f"[launch_uefi] {retry_name}: "
        f"{retry_text if retry_text is not None else '<unreadable>'}"
    )

    if slot_rc != 0 and current_slot is None:
        print(f"[launch_uefi] current-slot getvar rc={slot_rc}")
        if slot_out.strip():
            print(slot_out.strip())
    if retry_rc != 0 and retry_text is None:
        print(f"[launch_uefi] {retry_name} getvar rc={retry_rc}")
        if retry_out.strip():
            print(retry_out.strip())

    reason = launch_refuse_reason(current_slot, retry_text, work_slot)
    if reason:
        print(f"REFUSED: {reason}")
        print("This launcher does not write misc.")
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Launch stored UEFI via fastboot oem stg1")
    ap.add_argument("--serial", required=True)
    ap.add_argument("--profile", default="profiles/z8-v24-public.toml")
    ap.add_argument("--overlay", default=None, help="Optional local TOML overlay (merged like orchestrate.py)")
    ap.add_argument("--work-slot", default=None, help="Override profile work slot: lk_a or lk_b")
    ap.add_argument(
        "--fastboot",
        default=None,
        help="Path to fastboot binary (default: LK_FORGE_FASTBOOT -> vendored -> PATH)",
    )
    ap.add_argument(
        "--image",
        default=str(DEFAULT_IMAGE),
        help="Packed UEFI boot image used for length and local sha256 (default: write_uefi_slot.py)",
    )
    ap.add_argument(
        "--expect-sha256",
        default=None,
        help="Required slot/image sha256; default comes from write_uefi_slot.py",
    )
    ap.add_argument(
        "--len",
        dest="image_len",
        type=parse_len,
        default=None,
        help="Expected image length in bytes; required when the local image file is missing",
    )
    ap.add_argument(
        "--fetch-tool",
        default=str(default_fetch_tool()),
        help="Private fetch tool path (fetchfast_pull_private.py)",
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true", help="Load/gunzip/place DTB, stay in fastboot")
    mode.add_argument("--jump", action="store_true", help="Load and hand off to UEFI")
    ap.add_argument("--timeout", type=int, default=45)
    ap.add_argument(
        "--skip-retry-check",
        action="store_true",
        help="Skip current-slot / slot-retry-count gate (default: check and refuse)",
    )
    a = ap.parse_args(argv)

    fb, fb_err = resolve_fastboot(a.fastboot)
    if fb is None:
        print(f"ERROR: {fb_err}")
        return 2

    profile = resolve_path(a.profile)
    if not profile.is_file():
        profile = ROOT / a.profile
    overlay: Path | None = None
    if a.overlay:
        overlay = resolve_path(a.overlay)
        if not overlay.is_file():
            overlay = ROOT / a.overlay
    try:
        policy = load_slot_policy(profile, overlay_path=overlay)
        work_slot = resolve_work_slot(profile, a.work_slot, overlay_path=overlay)
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}")
        return 2
    print(f"[launch_uefi] work={work_slot} fallback={policy['fallback']}")

    if a.skip_retry_check:
        print("[launch_uefi] WARNING: --skip-retry-check set; slot retry gate skipped")
    else:
        gate_rc = check_slot_retry(fb, a.serial, work_slot)
        if gate_rc != 0:
            return gate_rc

    fetch_tool = Path(a.fetch_tool)
    serial_reason = serial_binding_refuse_reason(a.serial, fetch_tool)
    if serial_reason:
        print(f"REFUSED: {serial_reason}")
        print("This launcher does not send oem stg1 after a slot hash refuse.")
        return 2

    hash_explicit = a.expect_sha256 is not None
    expect_sha256 = a.expect_sha256 if hash_explicit else DEFAULT_SHA256
    hash_rc = check_slot_hash(
        a.image,
        expect_sha256,
        hash_explicit=hash_explicit,
        image_len=a.image_len,
        fetch_tool=fetch_tool,
        fetch_runner=lambda t, o, l, s, timeout, work_slot=work_slot: run_slot_fetch(
            t, o, l, s, timeout=timeout, work_slot=work_slot, fastboot=fb
        ),
        work_slot=work_slot,
    )
    if hash_rc != 0:
        return hash_rc

    syms = load_syms_from_profile(profile, overlay_path=overlay)
    payload = build_uefi_launch_payload(syms, jump=a.jump, part=work_slot)
    print(f"[launch_uefi] jump={int(a.jump)} payload={len(payload)} B -> {a.serial}")
    rc, out = run_stg1(fb, a.serial, payload, timeout=a.timeout)
    print(out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
