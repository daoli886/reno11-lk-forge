#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/scan_holes.py -- Generic MTK LK all-zero cave scanner (read-only).

Scans the primary LK payload of any MTK container image (magic 0x58881688) for
contiguous all-zero runs >= threshold, deducts occupied intervals (from optional
--profile [[patch]] and --claims), and checks for AArch64 PC-relative references
pointing into each zero run.

Every discovered hole is strictly labeled `exec_verified = false` (static scan
cannot prove runtime executability or MMU RO+X page attributes).

Usage:
  python scripts/scan_holes.py --stock <lk.img> [--min 256] [--profile <p.toml>] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.lkprofile import MtkImageError, MtkLkImage, scan_refs
from core.profile_loader import ProfileError, load_profile


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def zero_runs(payload: bytes, min_len: int) -> list[tuple[int, int]]:
    """Return all contiguous all-zero intervals [lo, hi) with (hi - lo) >= min_len."""
    runs: list[tuple[int, int]] = []
    i = 0
    n = len(payload)
    while i < n:
        if payload[i] == 0:
            j = i
            while j < n and payload[j] == 0:
                j += 1
            if j - i >= min_len:
                runs.append((i, j))
            i = j
        else:
            i += 1
    return runs


def collect_occupied(
    *,
    profile_path: Path | None = None,
    claims_path: Path | None = None,
    extra_excludes: list[tuple[int, int, str]] | None = None,
) -> list[tuple[int, int, str]]:
    """Gather occupied bin intervals from profile [[patch]], claims.json, and caller overrides."""
    occ: list[tuple[int, int, str]] = list(extra_excludes or [])

    if claims_path is not None and claims_path.is_file():
        cl = json.loads(claims_path.read_text(encoding="utf-8"))
        for r in cl.get("regions", []):
            kind = r.get("kind")
            is_free = (kind in ("free", None)) or str(r.get("status", "")).lower() == "free"
            if is_free:
                continue
            lo = int(r.get("bin_start", (r.get("bin") or [0, 0])[0]))
            hi = int(r.get("bin_end", (r.get("bin") or [0, 0])[1]))
            if hi > lo:
                occ.append((lo, hi, f"claims:{r.get('name', '?')}"))

    if profile_path is not None:
        prof = load_profile(profile_path)
        for pt in prof.get("patch", []):
            if not isinstance(pt, dict):
                continue
            if "body_off" in pt and "write_bytes" in pt:
                lo = int(pt["body_off"])
                ln = len(bytes.fromhex(str(pt["write_bytes"])))
                if ln > 0:
                    occ.append((lo, lo + ln, f"patch:{pt.get('name', '?')}"))

    return occ


def scan_zero_holes(
    img: MtkLkImage,
    *,
    min_len: int = 256,
    occupied: list[tuple[int, int, str]] | None = None,
    check_pc_refs: bool = True,
) -> list[dict[str, Any]]:
    """Scan LK payload for >= min_len all-zero candidate caves (always exec_verified=False)."""
    occ = occupied or []
    ref_targets: list[int] = []
    if check_pc_refs:
        refs = scan_refs(img)
        for bucket in ("br", "mat", "lit"):
            for _site, tgt, _kind in refs[bucket]:
                if 0 <= tgt < img.end:
                    ref_targets.append(tgt)
        ref_targets.sort()

    def _count_refs(lo: int, hi: int) -> int:
        if not ref_targets:
            return 0
        import bisect
        a = bisect.bisect_left(ref_targets, lo)
        b = bisect.bisect_left(ref_targets, hi)
        return max(0, b - a)

    holes: list[dict[str, Any]] = []
    for lo, hi in zero_runs(img.payload, min_len):
        raw_len = hi - lo
        aligned_lo = (lo + 3) & ~3
        aligned_hi = hi & ~3
        usable = max(0, aligned_hi - aligned_lo)
        notes: list[str] = []

        for olo, ohi, oname in occ:
            ov = min(aligned_hi, ohi) - max(aligned_lo, olo)
            if ov > 0:
                usable = max(0, usable - ov)
                notes.append(f"occupied {ov} B by {oname}")

        pc_refs = _count_refs(lo, hi)
        if pc_refs > 0:
            notes.append(f"{pc_refs} PC-relative ref(s) point inside run")
            usable = 0

        if lo != aligned_lo:
            notes.append(f"start 0x{lo:X} rounded up to 4-byte aligned 0x{aligned_lo:X}")

        status = "INFERRED" if usable >= min_len else ("REFERENCED" if pc_refs > 0 else "OCCUPIED")
        holes.append(
            {
                "raw_bin": lo,
                "raw_end": hi,
                "bin": aligned_lo,
                "end": aligned_hi,
                "file_bin": img.payload_off + aligned_lo,
                "file_end": img.payload_off + aligned_hi,
                "raw_bytes": raw_len,
                "usable_bytes": usable,
                "pc_refs": pc_refs,
                "status": status,
                "exec_verified": False,
                "notes": notes,
            }
        )

    return holes


def main(argv: list[str] | None = None) -> int:
    _harden_streams()
    ap = argparse.ArgumentParser(description="Generic MTK LK all-zero cave scanner (read-only)")
    ap.add_argument("--stock", "--base", dest="stock", required=True, help="Path to stock MTK LK image")
    ap.add_argument("--min", type=int, default=256, help="Minimum contiguous zero bytes (default: 256)")
    ap.add_argument("--profile", default=None, help="Optional profile TOML to deduct [[patch]] spans")
    ap.add_argument("--claims", default=None, help="Optional claims.json to deduct occupied regions")
    ap.add_argument("--no-pc-refs", action="store_true", help="Skip AArch64 PC-relative reference scan")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    try:
        img = MtkLkImage(args.stock)
    except (FileNotFoundError, MtkImageError) as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        return 2

    try:
        occ = collect_occupied(
            profile_path=Path(args.profile) if args.profile else None,
            claims_path=Path(args.claims) if args.claims else None,
        )
    except (OSError, ProfileError, ValueError) as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        return 2

    is_armv7 = img.arch == "armv7"
    do_pc_refs = (not args.no_pc_refs) and (not is_armv7)
    arch_warning = (
        "ARMv7 32-bit LK detected: skipped AArch64 PC-relative reference scan. "
        "One-click mirror porting targets ARM64 LK2; for ARMv7 see docs/SLOT-C-GUIDE_zh-CN.md."
        if is_armv7
        else None
    )

    holes = scan_zero_holes(
        img,
        min_len=args.min,
        occupied=occ,
        check_pc_refs=do_pc_refs,
    )
    candidates = [h for h in holes if h["status"] == "INFERRED"]

    if args.json:
        print(
            json.dumps(
                {
                    "stock": str(img.path or img.label),
                    "sha256": img.sha256,
                    "arch": img.arch,
                    "arch_detail": img.arch_detail,
                    "pc_refs_checked": do_pc_refs,
                    "arch_warning": arch_warning,
                    "payload": {"file_off": img.payload_off, "size": img.payload_size},
                    "min_bytes": args.min,
                    "candidate_count": len(candidates),
                    "total_usable_bytes": sum(h["usable_bytes"] for h in candidates),
                    "holes": holes,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    print(f"== scan_holes (read-only): {img.label}")
    print(f"   arch    : {img.arch_detail}")
    print(f"   sha256  : {img.sha256}")
    print(f"   payload : file@0x{img.payload_off:X}..0x{img.payload_off + img.end:X} ({img.end} B), min={args.min} B")
    if arch_warning:
        print(f"   [WARN]  : {arch_warning}")
    if occ:
        print(f"   occupied: {len(occ)} span(s) deducted")
    print(f"\n{'bin range':<22s} {'raw':>6s} {'usable':>8s} {'status':<12s} notes")
    for h in holes:
        rng = f"0x{h['bin']:05X}..0x{h['end']:05X}"
        note = "; ".join(h["notes"]) if h["notes"] else "exec_verified=false (inferred)"
        print(f"{rng:<22s} {h['raw_bytes']:>6d} {h['usable_bytes']:>8d} {h['status']:<12s} {note}")
    print(
        f"\nSUMMARY: {len(candidates)} inferred candidate(s) >= {args.min} B, "
        f"{sum(h['usable_bytes'] for h in candidates)} B total usable (all exec_verified=false)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
