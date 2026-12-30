#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/lkprofile.py -- CLI wrapper for core/lkprofile.py (read-only scan & profile validation).

Usage:
  python scripts/lkprofile.py scan --stock <lk.img> [--json]
  python scripts/lkprofile.py validate --profile <profile.toml> [--strict-cave]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.lkprofile import MtkImageError, MtkLkImage, scan_candidates, validate_profile
from core.profile_loader import ProfileError, load_profile_with_meta


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        img = MtkLkImage(args.stock)
    except (FileNotFoundError, MtkImageError) as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        return 2
    syms, hooks = scan_candidates(img)
    if args.json:
        payload = {
            "stock": str(img.path or img.label),
            "sha256": img.sha256,
            "payload": {"bin": img.payload_off, "size": img.payload_size},
            "parts": [{"name": p.name, "dsize": p.dsize, "data_off": p.data_off} for p in img.parts],
            "symbols": [
                {
                    "name": s.name,
                    "kind": s.kind,
                    "hits": s.hits,
                    "status": s.status,
                    "candidates": [f"0x{c:X}" for c in s.candidates],
                    "sig": s.sig,
                }
                for s in syms
            ],
            "hooks": [
                {
                    "name": h.name,
                    "hits": h.hits,
                    "status": h.status,
                    "candidates": [f"0x{c:X}" for c in h.candidates],
                    "sig": h.sig,
                }
                for h in hooks
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"== lkprofile scan (read-only): {img.label}")
    print(f"   sha256  : {img.sha256}")
    print(f"   payload : file@0x{img.payload_off:X} size=0x{img.payload_size:X} ({img.payload_size} B)")
    print(f"   parts   : {', '.join(f'{p.name}(0x{p.dsize:X})' for p in img.parts)}")
    print("\n-- L1 API & core symbol candidates (hits != 1 => UNKNOWN; verify in IDA/Ghidra) --")
    for s in syms:
        cstr = " ".join(f"0x{c:X}" for c in s.candidates[:6]) or "-"
        print(f"  [{s.status:<9s}] {s.name:<18s} {s.kind:<7s} hits={s.hits:<2d} {cstr:<24s} {s.sig}")
    print("\n-- Hook string-xref candidates --")
    for h in hooks:
        cstr = " ".join(f"0x{c:X}" for c in h.candidates[:6]) or "-"
        print(f"  [{h.status:<9s}] {h.name:<22s} hits={h.hits:<2d} {cstr:<24s} {h.sig}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        prof, chain = load_profile_with_meta(args.profile)
    except ProfileError as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        return 2
    rep = validate_profile(
        prof,
        require_patches=args.require_patches,
        allow_unverified_cave=args.allow_unverified_cave,
        strict_cave=args.strict_cave,
    )
    print(f"== lkprofile validate: {args.profile}")
    if len(chain) > 1:
        print("   extends : " + " -> ".join(p.name for p in chain))
    for w in rep.warnings:
        print(f"   [WARN]  {w}")
    for e in rep.errors:
        print(f"   [FAIL]  {e}")
    print(f"   RESULT  : {'PASS' if rep.ok else 'FAIL'} (errors={len(rep.errors)}, warnings={len(rep.warnings)}, unknown_syms={len(rep.unknown_syms)})")
    return 0 if rep.ok else 1


def main(argv: list[str] | None = None) -> int:
    _harden_streams()
    ap = argparse.ArgumentParser(description="MTK LK profile read-only scanner & validator")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Read-only candidate scan on a stock MTK LK image")
    p_scan.add_argument("--stock", required=True, help="Path to stock lk.img")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.set_defaults(func=cmd_scan)

    p_val = sub.add_parser("validate", help="Fail-closed validation of a TOML profile (flat or tiered)")
    p_val.add_argument("--profile", required=True, help="Path to profile TOML")
    p_val.add_argument("--require-patches", action="store_true", help="Fail if [[patch]] list is empty")
    p_val.add_argument("--strict-cave", action="store_true", help="Fail on any cave with exec_verified=false")
    p_val.add_argument("--allow-unverified-cave", action="store_true", help="Allow exec_verified=false caves")
    p_val.set_defaults(func=cmd_validate)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
