#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Host writer: place the packed UEFI boot image at the declared work slot @0x800000 via oem stg1.

Default mode is dry-run. Device writes require --yes-really.

  python scripts/write_uefi_slot.py
  python scripts/write_uefi_slot.py --self-check
  python scripts/write_uefi_slot.py --serial <SN> --yes-really

Each chunk is at most 64 KiB and is sent with build_slotwrite_payload + run_stg1.
After a successful --yes-really write, the written range is fetched with
fetchfast_pull_private.py. Success requires the readback sha256 to equal the
image sha256. Dry-run does not fetch or write.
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

from core.m3_payloads import build_slotwrite_payload, load_syms_from_profile
from core.paths import env_with_fastboot, resolve_fastboot, resolve_path, work_root
from core.slot_policy import load_slot_policy, refuse_fallback_write, resolve_work_slot
from core.slotfmt import SLOT_SAFE_MAX_END, SLOT_SAFE_MIN_OFF

DEFAULT_IMAGE = ROOT / "out" / "uefi-msm-fb0d-nvtpeek.img"
DEFAULT_SHA256 = "62d983dc4a72a8d0b79f283473807fbbbcca4dfdc055440aebcc2dc9eedd47ea"
# Known-crashing packed image from the pre-free() guard build. Refuse it even
# when --image is passed without updating --expect-sha256, and even if that
# flag is set to this same digest. Dualpipe remains allowed as an explicit
# --image rollback when passed with matching --expect-sha256.
CRASHING_SHA256 = "1c8f0c2e9a2a94018b1b1872098720fa936d0f6f32ada65e7ce939080ede4711"
DEFAULT_PROFILE = "profiles/z8-v24-public.toml"
UEFI_SLOT_OFF = 0x800000
LK_B_PART_SIZE = 0x1000000
CHUNK_MAX = 0x10000
MIN_WRITE_OFF = 0x800000
FETCH_TIMEOUT_SEC = 180
SN_WANT_RE = re.compile(r'^SN_WANT\s*=\s*"([^"]+)"', re.M)


def parse_int(text: str) -> int:
    return int(text, 0)


def refuse(msg: str, code: int = 2) -> int:
    print(f"REFUSED: {msg}")
    return code


def unverified(msg: str, code: int = 1) -> int:
    print(f"SLOT UNVERIFIED: {msg}")
    return code


def default_fetch_tool() -> Path:
    return work_root() / "iqooz8-uefi-2026-11-02" / "tools" / "fetchfast_pull_private.py"


def fetch_bound_serial(fetch_tool: Path) -> str | None:
    """fetchfast_pull_private.py has no --serial; Session binds SN_WANT in fetch_pull.py."""
    pull = fetch_tool.parent / "fetch_pull.py"
    if not pull.is_file():
        return None
    match = SN_WANT_RE.search(pull.read_text(encoding="utf-8", errors="replace"))
    return match.group(1) if match else None


def readback_path_for(image_path: Path, work_slot: str = "lk_a") -> Path:
    return ROOT / "out" / f"{work_slot}-{image_path.stem}-readback.bin"


def fetch_argv(
    fetch_tool: Path,
    out_path: Path,
    offset: int,
    length: int,
    digest: str,
    work_slot: str = "lk_a",
) -> list[str]:
    return [
        sys.executable,
        str(fetch_tool),
        work_slot,
        str(out_path),
        "--offset",
        f"0x{offset:X}",
        "--len",
        str(length),
        "--verify-sha",
        digest,
    ]


def compare_readback(
    readback_file: Path,
    expect_sha256: str,
    expect_size: int | None = None,
) -> tuple[bool, str]:
    """Return (ok, detail). Matching sha256 is required; size is checked when given."""
    if not readback_file.is_file():
        return False, f"readback file missing: {readback_file}"
    data = readback_file.read_bytes()
    if expect_size is not None and len(data) != expect_size:
        return False, f"readback size {len(data)} != expected {expect_size}"
    digest = hashlib.sha256(data).hexdigest()
    if digest.lower() != expect_sha256.lower():
        return False, f"readback sha256 {digest} != expected {expect_sha256.lower()}"
    return True, digest


def self_check_readback_compare() -> int:
    """Offline helper check: matching file accepted, mismatched file rejected."""
    payload = b"uefi-slot-readback-self-check\n"
    digest = hashlib.sha256(payload).hexdigest()
    failed = 0
    with tempfile.TemporaryDirectory(prefix="uefi-slot-readback-") as tmp:
        tmp_dir = Path(tmp)
        match = tmp_dir / "match.bin"
        mismatch = tmp_dir / "mismatch.bin"
        missing = tmp_dir / "missing.bin"
        match.write_bytes(payload)
        mismatch.write_bytes(payload + b"x")

        ok, detail = compare_readback(match, digest, len(payload))
        print(("PASS" if ok else "FAIL") + f": matching readback accepted ({detail})")
        if not ok:
            failed += 1

        ok, detail = compare_readback(mismatch, digest, len(payload))
        rejected = not ok
        print(("PASS" if rejected else "FAIL") + f": mismatched readback rejected ({detail})")
        if not rejected:
            failed += 1

        ok, detail = compare_readback(missing, digest, len(payload))
        rejected = not ok
        print(("PASS" if rejected else "FAIL") + f": missing readback rejected ({detail})")
        if not rejected:
            failed += 1

        wrong_digest = hashlib.sha256(payload + b"y").hexdigest()
        ok, detail = compare_readback(match, wrong_digest, len(payload))
        rejected = not ok
        print(("PASS" if rejected else "FAIL") + f": wrong expected sha256 rejected ({detail})")
        if not rejected:
            failed += 1

    if failed:
        print(f"SELF-CHECK FAIL: {failed}")
        return 1
    print("SELF-CHECK PASS: readback compare helper")
    return 0


def plan_chunks(image: bytes, base_off: int) -> list[tuple[int, int, int, int]]:
    """Return (index, part_offset, file_offset, length) for sequential chunks."""
    chunks: list[tuple[int, int, int, int]] = []
    file_off = 0
    idx = 0
    while file_off < len(image):
        length = min(CHUNK_MAX, len(image) - file_off)
        part_off = base_off + file_off
        chunks.append((idx, part_off, file_off, length))
        file_off += length
        idx += 1
    return chunks


def validate_plan(
    image_path: Path,
    image: bytes,
    digest: str,
    expect_sha256: str,
    offset: int,
) -> str | None:
    if digest.lower() == CRASHING_SHA256:
        return (
            f"image sha256 {digest} is the known-crashing fb0d image; refuse "
            f"({image_path})"
        )
    if digest.lower() != expect_sha256.lower():
        return (
            f"image sha256 mismatch: got {digest} expected {expect_sha256.lower()} "
            f"({image_path})"
        )
    if offset < MIN_WRITE_OFF:
        return f"offset 0x{offset:X} is below 0x{MIN_WRITE_OFF:X}"
    if offset != UEFI_SLOT_OFF:
        return f"offset 0x{offset:X} is not the UEFI slot 0x{UEFI_SLOT_OFF:X}"
    if not image:
        return "image is empty"
    end = offset + len(image)
    if end > LK_B_PART_SIZE:
        return (
            f"image does not fit: 0x{offset:X}+{len(image)} = 0x{end:X} "
            f"> partition 0x{LK_B_PART_SIZE:X}"
        )
    if offset < SLOT_SAFE_MIN_OFF or end > SLOT_SAFE_MAX_END:
        return (
            f"range 0x{offset:X}..0x{end:X} violates slot safe range "
            f"[0x{SLOT_SAFE_MIN_OFF:X}, 0x{SLOT_SAFE_MAX_END:X})"
        )
    for idx, part_off, _file_off, length in plan_chunks(image, offset):
        if part_off < MIN_WRITE_OFF:
            return f"chunk {idx} offset 0x{part_off:X} is below 0x{MIN_WRITE_OFF:X}"
        if length <= 0 or length > CHUNK_MAX:
            return f"chunk {idx} length {length} exceeds 64 KiB"
        if part_off + length > LK_B_PART_SIZE:
            return f"chunk {idx} exceeds partition end"
    return None


def print_plan(
    image_path: Path,
    image: bytes,
    digest: str,
    offset: int,
    chunks: list[tuple[int, int, int, int]],
    mode: str,
    fetch_tool: Path,
    readback_out: Path,
    work_slot: str,
) -> None:
    end = offset + len(image)
    print(f"[write_uefi_slot] mode={mode}")
    print(f"image={image_path}")
    print(f"size={len(image)}")
    print(f"sha256={digest}")
    print(f"target={work_slot}@0x{offset:X}")
    print(f"end=0x{end:X}")
    print(f"partition=0x{LK_B_PART_SIZE:X}")
    print(f"chunk_max={CHUNK_MAX}")
    print(f"chunks={len(chunks)}")
    for idx, part_off, file_off, length in chunks:
        print(
            f"chunk[{idx:02d}] part=0x{part_off:X} file=0x{file_off:X} "
            f"len={length} (0x{length:X})"
        )
    print(f"expected_sha256={digest}")
    print(f"readback_out={readback_out}")
    print("readback_fetch=" + " ".join(fetch_argv(fetch_tool, readback_out, offset, len(image), digest, work_slot)))
    print("full_readback=after_successful_write")


def chunk_ok(rc: int, out: str) -> bool:
    text = out or ""
    if rc != 0:
        return False
    if "M3WR:OK" not in text:
        return False
    if "M3WR:ERR" in text:
        return False
    return True


def write_chunks(
    fb: Path,
    serial: str,
    profile: Path,
    image: bytes,
    chunks: list[tuple[int, int, int, int]],
    timeout: int,
    work_slot: str,
    overlay: Path | None = None,
) -> int:
    from scripts.slot_ctl import run_stg1

    if not fb.is_file():
        return refuse(f"fastboot binary not found: {fb}")

    syms = load_syms_from_profile(profile, overlay_path=overlay)
    ok_count = 0
    for idx, part_off, file_off, length in chunks:
        if part_off < MIN_WRITE_OFF:
            print(f"FAILED: chunk {idx} offset 0x{part_off:X} is below 0x{MIN_WRITE_OFF:X}")
            return 1
        data = image[file_off : file_off + length]
        try:
            payload = build_slotwrite_payload(syms, part_off, data, part=work_slot)
        except ValueError as exc:
            print(f"FAILED: chunk {idx} payload refused: {exc}")
            return 1
        print(
            f"[write_uefi_slot] chunk {idx + 1}/{len(chunks)} "
            f"{work_slot}@0x{part_off:X} len={length} payload={len(payload)} B"
        )
        rc, out = run_stg1(fb, serial, payload, timeout=timeout)
        print(out)
        if not chunk_ok(rc, out):
            print(
                f"FAILED: chunk {idx} {work_slot}@0x{part_off:X} "
                f"rc={rc} ok_chunks={ok_count}/{len(chunks)}"
            )
            print("WRITE INCOMPLETE: not every chunk returned success")
            return 1
        ok_count += 1

    if ok_count != len(chunks):
        print(f"WRITE INCOMPLETE: {ok_count}/{len(chunks)} chunks returned success")
        return 1

    digest = hashlib.sha256(image).hexdigest()
    print(f"WRITE COMPLETE: {ok_count}/{len(chunks)} chunks returned M3WR:OK")
    print(f"expected_sha256={digest}")
    print("full_readback=starting")
    return 0


def fetch_written_range(
    fetch_tool: Path,
    out_path: Path,
    offset: int,
    length: int,
    digest: str,
    timeout: int,
    work_slot: str,
    fastboot: Path | None = None,
) -> int:
    if not fetch_tool.is_file():
        return unverified(f"fetch tool not found: {fetch_tool}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = fetch_argv(fetch_tool, out_path, offset, length, digest, work_slot)
    print("[write_uefi_slot] fetch " + " ".join(cmd))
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
    except subprocess.TimeoutExpired:
        return unverified(f"readback fetch timed out after {timeout}s")
    except OSError as exc:
        return unverified(f"readback fetch could not start: {exc}")
    if proc.stdout:
        print(proc.stdout, end="" if proc.stdout.endswith("\n") else "\n")
    if proc.stderr:
        print(proc.stderr, end="" if proc.stderr.endswith("\n") else "\n")
    if proc.returncode != 0:
        return unverified(f"readback fetch failed rc={proc.returncode}")
    ok, detail = compare_readback(out_path, digest, length)
    if not ok:
        return unverified(detail)
    print(f"READBACK MATCH: sha256={detail}")
    print(f"readback_out={out_path}")
    print("WRITE VERIFIED: stored bytes match the packed image")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Write packed UEFI image to the declared work slot @0x800000 via oem stg1 (dry-run by default)"
    )
    ap.add_argument("--image", default=str(DEFAULT_IMAGE), help="Packed UEFI boot image")
    ap.add_argument(
        "--expect-sha256",
        default=DEFAULT_SHA256,
        help="Required image sha256; mismatch refuses before any device command",
    )
    ap.add_argument(
        "--offset",
        type=parse_int,
        default=UEFI_SLOT_OFF,
        help="work-slot write offset; only 0x800000 is accepted",
    )
    ap.add_argument("--profile", default=DEFAULT_PROFILE)
    ap.add_argument("--overlay", default=None, help="Optional local TOML overlay (merged like orchestrate.py)")
    ap.add_argument("--work-slot", default=None, help="Override profile work slot: lk_a or lk_b")
    ap.add_argument("--serial", default="", help="Target fastboot serial; required with --yes-really")
    ap.add_argument("--fastboot", default="", help="fastboot binary path; used only with --yes-really")
    ap.add_argument("--timeout", type=int, default=60, help="Per-chunk oem stg1 timeout in seconds")
    ap.add_argument(
        "--fetch-timeout",
        type=int,
        default=FETCH_TIMEOUT_SEC,
        help="Post-write fetch timeout in seconds; used only with --yes-really",
    )
    ap.add_argument(
        "--yes-really",
        action="store_true",
        help="Talk to the device, write chunks, then fetch and verify. Default is dry-run.",
    )
    ap.add_argument(
        "--self-check",
        action="store_true",
        help="Offline readback-compare helper check. Does not fetch or write.",
    )
    a = ap.parse_args(argv)

    if a.self_check:
        if a.yes_really:
            return refuse("--self-check cannot be combined with --yes-really")
        return self_check_readback_compare()

    image_path = Path(a.image)
    if not image_path.is_file():
        cand = ROOT / a.image
        if cand.is_file():
            image_path = cand
        else:
            return refuse(f"image not found: {a.image}")

    image = image_path.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    reason = validate_plan(image_path, image, digest, a.expect_sha256, a.offset)
    if reason:
        return refuse(reason)

    profile = resolve_path(a.profile)
    if not profile.is_file():
        profile = ROOT / a.profile
    if not profile.is_file():
        return refuse(f"profile not found: {a.profile}")
    overlay: Path | None = None
    if a.overlay:
        overlay = resolve_path(a.overlay)
        if not overlay.is_file():
            cand = ROOT / a.overlay
            if cand.is_file():
                overlay = cand
            else:
                return refuse(f"overlay not found: {a.overlay}")
    try:
        policy = load_slot_policy(profile, overlay_path=overlay)
        work_slot = resolve_work_slot(profile, a.work_slot, overlay_path=overlay)
        refuse_fallback_write(work_slot, policy["fallback"])
    except (ValueError, FileNotFoundError) as exc:
        return refuse(str(exc))

    fetch_tool = default_fetch_tool()
    readback_out = readback_path_for(image_path, work_slot)
    chunks = plan_chunks(image, a.offset)
    mode = "device" if a.yes_really else "dry-run"
    print_plan(image_path, image, digest, a.offset, chunks, mode, fetch_tool, readback_out, work_slot)

    if not a.yes_really:
        print("DRY-RUN: device I/O refused; pass --yes-really to write")
        print("DRY-RUN: fetch refused")
        return 0

    if not a.serial:
        return refuse("--serial is required with --yes-really")

    if not fetch_tool.is_file():
        return refuse(f"fetch tool not found: {fetch_tool}")
    bound = fetch_bound_serial(fetch_tool)
    if not bound:
        return refuse(f"could not read fetch-tool serial binding from {fetch_tool.parent / 'fetch_pull.py'}")
    if a.serial != bound:
        return refuse(
            f"--serial {a.serial} does not match fetch tool binding {bound}; "
            "fetchfast_pull_private.py has no --serial and would read a different device"
        )

    fb, fb_err = resolve_fastboot(a.fastboot or None)
    if fb is None:
        return refuse(fb_err)

    rc = write_chunks(
        fb,
        a.serial,
        profile,
        image,
        chunks,
        timeout=max(1, a.timeout),
        work_slot=work_slot,
        overlay=overlay,
    )
    if rc != 0:
        return rc
    return fetch_written_range(
        fetch_tool,
        readback_out,
        a.offset,
        len(image),
        digest,
        timeout=max(1, a.fetch_timeout),
        work_slot=work_slot,
        fastboot=fb,
    )


if __name__ == "__main__":
    sys.exit(main())
