#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/check_placement.py -- Generic patch placement conflict, capacity boundary & superset checker.

Read-only verification tool covering two complementary checks:
  1. Profile placement check (--profile <toml> [--stock <lk.img>] [--no-write-guard]):
       - Validates every active [[patch]] has equal-length, non-empty hex expect_bytes / write_bytes.
       - Checks capacity boundaries against [image].allow_bin and [image].payload (and real MTK container
         part sizes when --stock is supplied).
       - Detects any byte-range overlap between two [[patch]] entries (per container).
       - Checks [cave] / [[cave]] bounds and exec_verified + provenance discipline.
       - Checks [arena] / [[slot]] alignment, capacity, and container_end clearance.
       - Verifies [slot_policy] (work != fallback, neither is preloader).
       - When --stock is provided: verifies [image].sha256 and each patch's expect_bytes against stock.
  2. Superset ("add-only") check (--against <base.img> --image <new.img> [--profile <toml>]):
       - V1: Every non-zero byte in --against that changed in --image must fall inside a declared
             [[patch]] / [[trampoline]] site (matching write_bytes when declared) or CERT2 part data.
       - V2: len(new) >= len(old).
       - V3: MTK container part names and order match (non-CERT2 image parts keep identical dsize).

Exit codes:
  0 = PASS (0 errors)
  1 = FAIL (overlap, boundary violation, expect mismatch, or superset breach)
  2 = Usage / unreadable input
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.lkprofile import MTK_PART_HDR_SIZE, MtkImageError, MtkLkImage, parse_mtk_parts
from core.profile_loader import ProfileError, load_profile
from core.slot_policy import SlotPolicyError, validate_pair

IMG_TYPE_CERT2 = 0x02000002
SLOT_HDR_LEN = 32


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _out(line: str = "") -> None:
    print(str(line), flush=True)


def _as_int(val: Any, label: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{label} must be an integer, got bool {val!r}")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val, 0)
    raise ValueError(f"{label} must be an integer, got {val!r}")


@dataclass
class PlacementSpan:
    name: str
    container: str
    start: int
    end: int
    file_off: int | None
    length: int
    feature: str | None = None


@dataclass
class PlacementReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    spans: list[PlacementSpan] = field(default_factory=list)
    skipped_patches: int = 0

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def check_profile_placement(
    prof: dict[str, Any],
    *,
    img: MtkLkImage | None = None,
    enable_write_guard: bool | None = None,
) -> PlacementReport:
    """Validate patch placement, overlaps, capacity boundaries, cave/slot/arena & optional stock match."""
    rep = PlacementReport()

    # 1. [slot_policy]
    sp = prof.get("slot_policy") or {}
    if isinstance(sp, dict):
        try:
            validate_pair(str(sp.get("work", "lk_a")), str(sp.get("fallback", "lk_b")))
        except SlotPolicyError as exc:
            rep.errors.append(f"[slot_policy] invalid: {exc}")
    else:
        rep.errors.append("[slot_policy] must be a TOML table")

    feats = prof.get("features") or {}
    wg_on = (
        bool(feats.get("write_guard", True))
        if enable_write_guard is None
        else bool(enable_write_guard)
    )

    # 2. Image / payload capacity bounds
    img_sec = prof.get("image") or {}
    payload_sec = img_sec.get("payload") or {}
    payload_bin = _as_int(payload_sec.get("bin", MTK_PART_HDR_SIZE), "image.payload.bin") if isinstance(payload_sec, dict) else MTK_PART_HDR_SIZE
    payload_size = _as_int(payload_sec.get("size", 0), "image.payload.size") if isinstance(payload_sec, dict) else 0

    allow_lo: int | None = None
    allow_hi: int | None = None
    raw_allow = img_sec.get("allow_bin")
    if raw_allow is not None:
        if isinstance(raw_allow, list) and len(raw_allow) == 2:
            allow_lo = _as_int(raw_allow[0], "image.allow_bin[0]")
            allow_hi = _as_int(raw_allow[1], "image.allow_bin[1]")
            if allow_lo >= allow_hi:
                rep.errors.append(
                    f"[image].allow_bin invalid: [0x{allow_lo:X}, 0x{allow_hi:X})"
                )
        else:
            rep.errors.append(f"[image].allow_bin must be a 2-element list, got {raw_allow!r}")

    parts_by_name: dict[str, tuple[int, int]] = {}
    if img is not None:
        for pt in img.parts:
            parts_by_name.setdefault(pt.name, (pt.data_off, pt.dsize))
        want_sha = str(img_sec.get("sha256", "")).strip().lower()
        if want_sha and want_sha != "unknown" and img.sha256 != want_sha:
            rep.errors.append(
                f"Stock image sha256 mismatch: image={img.sha256[:16]}... != profile={want_sha[:16]}..."
            )
        if payload_size == 0:
            payload_size = img.payload_size

    # 3. Parse every active [[patch]] and check length + boundaries + stock bytes
    seen_names: set[str] = set()
    for idx, pt in enumerate(prof.get("patch") or []):
        if not isinstance(pt, dict):
            rep.errors.append(f"patch[{idx}] is not a TOML table")
            continue
        name = str(pt.get("name") or f"patch_{idx}")
        if name in seen_names:
            rep.errors.append(f"Duplicate [[patch]] name: {name!r}")
        seen_names.add(name)

        feat = pt.get("feature")
        if feat == "write_guard" and not wg_on:
            rep.skipped_patches += 1
            continue

        try:
            exp = bytes.fromhex(str(pt["expect_bytes"]))
            new = bytes.fromhex(str(pt["write_bytes"]))
        except (KeyError, ValueError) as exc:
            rep.errors.append(f"patch {name!r}: invalid expect_bytes/write_bytes ({exc})")
            continue

        if len(exp) == 0:
            rep.errors.append(f"patch {name!r}: empty expect_bytes/write_bytes")
            continue
        if len(exp) != len(new):
            rep.errors.append(
                f"patch {name!r}: write_bytes ({len(new)} B) != expect_bytes ({len(exp)} B)"
            )
            continue

        container = str(pt.get("container") or "lk")
        has_body = "body_off" in pt and pt["body_off"] is not None
        has_file = "file" in pt and pt["file"] is not None
        if not has_body and not has_file:
            rep.errors.append(f"patch {name!r}: missing both body_off and file coordinates")
            continue

        file_off = _as_int(pt["file"], f"patch.{name}.file") if has_file else None
        if has_body:
            start = _as_int(pt["body_off"], f"patch.{name}.body_off")
        else:
            assert file_off is not None
            start = file_off - payload_bin
        end = start + len(new)

        if start < 0:
            rep.errors.append(f"patch {name!r}: negative body offset {start}")
            continue

        # Boundary checks for primary lk container
        if container == "lk":
            if allow_lo is not None and allow_hi is not None:
                if start < allow_lo or end > allow_hi:
                    rep.errors.append(
                        f"patch {name!r} [0x{start:X}..0x{end:X}) exceeds [image].allow_bin "
                        f"[0x{allow_lo:X}..0x{allow_hi:X})"
                    )
            if payload_size > 0 and end > payload_size:
                rep.errors.append(
                    f"patch {name!r} [0x{start:X}..0x{end:X}) exceeds payload capacity 0x{payload_size:X}"
                )
            if file_off is not None and has_body and file_off != start + payload_bin:
                rep.errors.append(
                    f"patch {name!r}: file=0x{file_off:X} != body_off(0x{start:X}) + payload.bin(0x{payload_bin:X})"
                )

        # Stock image cross-check (container bounds & expect_bytes)
        if img is not None:
            if container not in parts_by_name:
                rep.errors.append(
                    f"patch {name!r}: container {container!r} not found in stock image parts "
                    f"({', '.join(parts_by_name)})"
                )
            else:
                c_doff, c_dsize = parts_by_name[container]
                if end > c_dsize:
                    rep.errors.append(
                        f"patch {name!r} [0x{start:X}..0x{end:X}) exceeds container {container!r} "
                        f"size 0x{c_dsize:X}"
                    )
                else:
                    real_off = c_doff + start
                    got = img.data[real_off : real_off + len(exp)]
                    if got != exp:
                        rep.errors.append(
                            f"patch {name!r} @file 0x{real_off:X}: expect_bytes mismatch "
                            f"(expect {exp[:16].hex()}..., got {got[:16].hex()}...)"
                        )

        rep.spans.append(
            PlacementSpan(
                name=name,
                container=container,
                start=start,
                end=end,
                file_off=file_off,
                length=len(new),
                feature=str(feat) if feat else None,
            )
        )

    if not rep.spans and rep.skipped_patches == 0:
        rep.warnings.append("no [[patch]] entries found (nothing checked)")

    # 4. Pairwise overlap detection (grouped by container)
    by_cont: dict[str, list[PlacementSpan]] = {}
    for sp_item in rep.spans:
        by_cont.setdefault(sp_item.container, []).append(sp_item)

    for cont, items in by_cont.items():
        ordered = sorted(items, key=lambda x: (x.start, x.end, x.name))
        for i in range(len(ordered)):
            a = ordered[i]
            for j in range(i + 1, len(ordered)):
                b = ordered[j]
                if b.start >= a.end:
                    break
                ov_lo = max(a.start, b.start)
                ov_hi = min(a.end, b.end)
                rep.errors.append(
                    f"OVERLAP in container {cont!r}: patch {a.name!r} [0x{a.start:X}..0x{a.end:X}) "
                    f"and patch {b.name!r} [0x{b.start:X}..0x{b.end:X}) overlap on "
                    f"[0x{ov_lo:X}..0x{ov_hi:X}) ({ov_hi - ov_lo} B)"
                )

    # 5. [cave] / [[cave]] checks
    raw_caves = prof.get("cave")
    caves = [raw_caves] if isinstance(raw_caves, dict) else (list(raw_caves) if isinstance(raw_caves, list) else [])
    for c in caves:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name", "cave"))
        clo = _as_int(c.get("bin", 0), f"cave.{cname}.bin")
        chi = _as_int(c.get("end", 0), f"cave.{cname}.end")
        if clo > chi:
            rep.errors.append(f"[cave] {cname!r}: bin 0x{clo:X} > end 0x{chi:X}")
        if clo < chi and allow_lo is not None and allow_hi is not None:
            if clo < allow_lo or chi > allow_hi:
                rep.errors.append(
                    f"[cave] {cname!r} [0x{clo:X}..0x{chi:X}) exceeds allow_bin "
                    f"[0x{allow_lo:X}..0x{allow_hi:X})"
                )
        if bool(c.get("exec_verified", False)) and not str(c.get("provenance", "")).strip():
            rep.errors.append(f"[cave] {cname!r}: exec_verified=true without provenance")

    # 6. [arena] capacity & alignment check
    arena = prof.get("arena")
    if isinstance(arena, dict):
        ram_va = _as_int(arena.get("ram_va", 0), "arena.ram_va")
        asz = _as_int(arena.get("size", 0), "arena.size")
        blk = _as_int(arena.get("block", 0), "arena.block")
        if blk <= 0 or asz <= 0:
            rep.errors.append(f"[arena]: size (0x{asz:X}) and block (0x{blk:X}) must be > 0")
        elif (ram_va % blk) != 0 or (asz % blk) != 0:
            rep.errors.append(
                f"[arena]: ram_va=0x{ram_va:X} and size=0x{asz:X} must be aligned to block=0x{blk:X}"
            )

    # 7. [[slot]] capacity & container_end clearance check
    raw_slots = prof.get("slot")
    slots = [raw_slots] if isinstance(raw_slots, dict) else (list(raw_slots) if isinstance(raw_slots, list) else [])
    for sl in slots:
        if not isinstance(sl, dict):
            continue
        sname = str(sl.get("name", "slot"))
        sfile = _as_int(sl.get("file", 0), f"slot.{sname}.file")
        ssize = _as_int(sl.get("size", 0), f"slot.{sname}.size")
        bmax = _as_int(sl.get("body_max", 0), f"slot.{sname}.body_max")
        salign = _as_int(sl.get("align", 1), f"slot.{sname}.align")
        if salign > 0 and (sfile % salign) != 0:
            rep.errors.append(f"slot {sname!r}: file=0x{sfile:X} not aligned to 0x{salign:X}")
        if bmax > 0 and ssize > 0 and (SLOT_HDR_LEN + bmax) > ssize:
            rep.warnings.append(
                f"slot {sname!r}: header(32) + body_max(0x{bmax:X}) > window size(0x{ssize:X})"
            )
        if img is not None and sfile < img.container_end:
            rep.errors.append(
                f"slot {sname!r}: file=0x{sfile:X} overlaps MTK container (end=0x{img.container_end:X})"
            )

    return rep


def check_superset(
    old_bytes: bytes,
    new_bytes: bytes,
    *,
    prof: dict[str, Any] | None = None,
) -> tuple[bool, list[str], dict[str, int]]:
    """Verify new_bytes is a valid superset of old_bytes (only declared sites & CERT2 may change)."""
    fails: list[str] = []

    try:
        old_parts = parse_mtk_parts(old_bytes)
        new_parts = parse_mtk_parts(new_bytes)
    except MtkImageError as exc:
        return False, [f"V3 MTK part parse failed: {exc}"], {}

    old_sig = [(p.name, p.img_type, None if p.img_type == IMG_TYPE_CERT2 else p.dsize) for p in old_parts]
    new_sig = [(p.name, p.img_type, None if p.img_type == IMG_TYPE_CERT2 else p.dsize) for p in new_parts]
    if old_sig != new_sig:
        fails.append(f"V3 MTK part chain mismatch: old={old_sig} vs new={new_sig}")

    if len(new_bytes) < len(old_bytes):
        fails.append(f"V2 image shrank: new {len(new_bytes)} B < old {len(old_bytes)} B")

    # Build per-container allowlist (part-local body offsets) so CERT2 hash-override growth
    # shifting downstream parts does not cause false-positive raw-offset diffs.
    allow_by_part: dict[str, list[tuple[int, int, str, bytes | None]]] = {}
    lk_part = next((p for p in new_parts if p.name == "lk"), new_parts[0])
    if prof:
        for pt in prof.get("patch") or []:
            if not isinstance(pt, dict) or "write_bytes" not in pt:
                continue
            want = bytes.fromhex(str(pt["write_bytes"]))
            cont = str(pt.get("container") or lk_part.name)
            if "body_off" in pt:
                boff = _as_int(pt["body_off"], "body_off")
            elif "file" in pt:
                boff = _as_int(pt["file"], "file") - lk_part.data_off
            else:
                continue
            allow_by_part.setdefault(cont, []).append(
                (boff, boff + len(want), f"patch:{pt.get('name', '?')}", want)
            )
        for tr in prof.get("trampoline") or []:
            if isinstance(tr, dict) and "file" in tr:
                boff = _as_int(tr["file"], "trampoline.file") - lk_part.data_off
                allow_by_part.setdefault(lk_part.name, []).append(
                    (boff, boff + 4, f"trampoline:{tr.get('name', '?')}", None)
                )

    total_diff = 0
    nz_diff = 0
    in_site = 0
    in_cert = 0
    unexpected: list[str] = []

    if old_sig == new_sig:
        for op, np in zip(old_parts, new_parts):
            if np.img_type == IMG_TYPE_CERT2:
                o_slice = old_bytes[op.data_off : op.data_off + op.dsize]
                n_slice = new_bytes[np.data_off : np.data_off + np.dsize]
                if o_slice != n_slice:
                    in_cert += abs(len(n_slice) - len(o_slice)) + sum(
                        1 for a, b in zip(o_slice, n_slice) if a != b
                    )
                continue
            o_slice = old_bytes[op.data_off : op.data_off + op.dsize]
            n_slice = new_bytes[np.data_off : np.data_off + np.dsize]
            if o_slice == n_slice:
                continue
            part_allow = allow_by_part.get(np.name, [])
            for boff in range(len(o_slice)):
                ob = o_slice[boff]
                nb = n_slice[boff]
                if ob == nb:
                    continue
                total_diff += 1
                if ob == 0:
                    continue
                nz_diff += 1
                hit = next(((lo, hi, nm, want) for lo, hi, nm, want in part_allow if lo <= boff < hi), None)
                if hit is not None:
                    lo, hi, _nm, want = hit
                    if want is not None and n_slice[lo:hi] != want:
                        unexpected.append(f"{np.name}@0x{boff:X}")
                    else:
                        in_site += 1
                else:
                    unexpected.append(f"{np.name}@0x{boff:X}")

    if unexpected:
        sample = ", ".join(unexpected[:8])
        fails.append(
            f"V1 {len(unexpected)} undeclared non-zero byte(s) modified (first: {sample})"
        )

    stats = {
        "total_diff": total_diff,
        "changed_bytes": total_diff,
        "nonzero_diff": nz_diff,
        "in_declared_site": in_site,
        "in_cert2": in_cert,
        "unexpected": len(unexpected),
    }
    return len(fails) == 0, fails, stats


def main(argv: list[str] | None = None) -> int:
    _harden_streams()
    ap = argparse.ArgumentParser(
        description="Generic patch placement conflict, capacity boundary & superset checker"
    )
    ap.add_argument("--profile", default=None, help="Profile TOML to check (tiered or flat)")
    ap.add_argument("--stock", default=None, help="Optional stock MTK LK image for expect/bound check")
    ap.add_argument("--no-write-guard", action="store_true", help="Check with write_guard disabled")
    ap.add_argument("--against", default=None, help="Baseline image for superset check")
    ap.add_argument("--image", default=None, help="Built image for superset check")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = ap.parse_args(argv)

    if not args.profile and not (args.against and args.image):
        ap.error("Specify --profile <toml> and/or --against <old.img> --image <new.img>")

    prof = None
    if args.profile:
        try:
            prof = load_profile(args.profile)
        except ProfileError as exc:
            _out(f"ERROR: {exc}")
            return 2

    overall_ok = True
    json_out: dict[str, Any] = {}

    if prof is not None:
        img = None
        if args.stock:
            try:
                img = MtkLkImage(args.stock)
            except (FileNotFoundError, MtkImageError) as exc:
                _out(f"ERROR: {exc}")
                return 2
        rep = check_profile_placement(
            prof,
            img=img,
            enable_write_guard=(False if args.no_write_guard else None),
        )
        overall_ok = overall_ok and rep.ok
        json_out["placement"] = {
            "ok": rep.ok,
            "patches_checked": len(rep.spans),
            "patches_skipped": rep.skipped_patches,
            "total_patch_bytes": sum(s.length for s in rep.spans),
            "errors": rep.errors,
            "warnings": rep.warnings,
        }
        if not args.json:
            _out(f"== check_placement (profile): {args.profile}")
            _out(
                f"   patches checked: {len(rep.spans)} ({sum(s.length for s in rep.spans)} B total"
                + (f", skipped {rep.skipped_patches}" if rep.skipped_patches else "")
                + ")"
            )
            for w in rep.warnings:
                _out(f"   [WARN] {w}")
            for e in rep.errors:
                _out(f"   [FAIL] {e}")
            _out(f"   PLACEMENT: {'PASS' if rep.ok else 'FAIL'}")

    if args.against and args.image:
        p_old, p_new = Path(args.against), Path(args.image)
        if not p_old.is_file() or not p_new.is_file():
            _out("ERROR: --against and --image must both be existing files")
            return 2
        old_b, new_b = p_old.read_bytes(), p_new.read_bytes()
        sup_ok, sup_fails, stats = check_superset(old_b, new_b, prof=prof)
        overall_ok = overall_ok and sup_ok
        json_out["superset"] = {
            "ok": sup_ok,
            "against_sha256": hashlib.sha256(old_b).hexdigest(),
            "image_sha256": hashlib.sha256(new_b).hexdigest(),
            "stats": stats,
            "errors": sup_fails,
        }
        if not args.json:
            _out(f"== check_placement (superset): {p_old.name} -> {p_new.name}")
            _out(f"   stats: {stats}")
            for f in sup_fails:
                _out(f"   [FAIL] {f}")
            _out(f"   SUPERSET: {'PASS' if sup_ok else 'FAIL'}")

    if args.json:
        json_out["ok"] = overall_ok
        print(json.dumps(json_out, indent=2, ensure_ascii=False))
    else:
        _out(f"RESULT: {'PASS' if overall_ok else 'FAIL'}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
